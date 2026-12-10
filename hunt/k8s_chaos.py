"""Kubernetes fault injection and reconciliation checks (round 3, 2026-12-10).

Needs: setup.sh, kgate.sh, the server started with HUNT_K8S_CONFIG=k8s-kgate.toml
(run_server.sh), and NO controller running: this script owns the controller
process (built by run_controller.sh into ~/.cache/osb-hunt/controller) so it
can kill and restart it.

    HUNT_PORT=18081 hunt/.venv/bin/python -m hunt.k8s_chaos [--scenarios a,b] [--rounds 2]

Scenarios (each round: a fresh sandbox, the fault during an operation, recovery, checks)
  ctrl_kill:<op>      SIGKILL the controller at a random point of op, restart it
  api_5xx:<who>:<op>  kgate answers 500 to 50% of <who>'s (server|controller) writes during op
  api_close:<who>:<op> kgate drops <who>'s connections during op
  api_slow:<who>:<op> kgate delays <who>'s calls 8 s during op
  api_cut:<op>        kgate closes every in-flight request (watches too) mid-op
  pod_delete / pod_evict   the sandbox Pod is deleted / evicted (Running and Paused)
  bs_edit:<what>      BatchSandbox edited behind the server's back (replicas, pause, expireTime, image, finalizers)
  server_restart:<op> the server container is killed mid-op and started again
ops: create, pause, resume, delete, snapshot, renew

Checks after recovery (with a settle window):
  * every Pod in the namespace has a live BatchSandbox owner; every BatchSandbox has an API record;
  * no sandbox stuck in Pending/Pausing/Resuming/Stopping past --stuck seconds;
  * GET state agrees with the BatchSandbox/Pod (Running => a Ready pod, Paused => no pod);
  * the sandbox can be deleted and leaves no BatchSandbox, Pod, Job or deleting SandboxSnapshot;
  * a sandbox created during the round with a 60 s timeout is gone after expiry.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import random
import signal
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from hunt.common import API_KEY, create_body, log

OUT = Path(os.environ.get("OUT", Path.home() / ".cache/osb-hunt"))
KUBE = str(OUT / "kube/kind.kubeconfig")
NS = "opensandbox"
KGATE = "http://127.0.0.1:16444/__hunt"
ROOT = Path(__file__).resolve().parents[1]


def kubectl(*a, check=False, timeout=60):
    r = subprocess.run(["kubectl", "--kubeconfig", KUBE, "-n", NS, *a], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(r.stderr)
    return r.stdout


def kjson(kind):
    out = kubectl("get", kind, "-o", "json")
    return json.loads(out or '{"items":[]}')["items"]


class Controller:
    def __init__(self, kube="kgate"):
        reg = (OUT / "kube/registry_ip").read_text().strip()
        self.cmd = [str(OUT / "controller"), "--health-probe-bind-address=:18091",
                    "--metrics-bind-address=:18092", "--metrics-secure=false",
                    "--image-committer-image=osb-hunt/image-committer:dev",
                    f"--snapshot-registry={reg}:5000/sandboxes", "--snapshot-registry-insecure=true",
                    "--commit-job-timeout=5m"]
        self.env = {**os.environ, "KUBECONFIG": str(OUT / f"kube/{kube}.kubeconfig")}
        self.proc = None
        self.logf = open("/tmp/osb-hunt/controller-chaos.log", "ab")

    def start(self):
        self.proc = subprocess.Popen(self.cmd, env=self.env, stdout=self.logf, stderr=subprocess.STDOUT,
                                     start_new_session=True)
        deadline = time.time() + 60
        while time.time() < deadline:
            with contextlib.suppress(httpx.HTTPError):
                if httpx.get("http://127.0.0.1:18091/readyz", timeout=2).status_code == 200:
                    return
            time.sleep(0.5)
        raise RuntimeError("controller not ready")

    def kill(self):
        if self.proc and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGKILL)
            self.proc.wait()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGTERM)
            with contextlib.suppress(subprocess.TimeoutExpired):
                self.proc.wait(20)
        self.kill()


def gate(endpoint, **body):
    with contextlib.suppress(httpx.HTTPError):
        return httpx.request("DELETE" if endpoint == "clear" else "POST",
                             f"{KGATE}/rules" if endpoint in ("rules", "clear") else f"{KGATE}/{endpoint}",
                             json=body or None, timeout=5)


AGENT = {"server": "openapi", "controller": "controller"}


def api(c, method, path, **kw):
    try:
        return c.request(method, path, **kw)
    except httpx.HTTPError as e:
        return type(e).__name__


def code(r):
    return r if isinstance(r, str) else r.status_code


def state(c, sid):
    r = api(c, "GET", f"/sandboxes/{sid}")
    if isinstance(r, str):
        return r
    return "<404>" if r.status_code == 404 else r.json().get("status", {}).get("state", f"<{r.status_code}>")


def wait_for(c, sid, states, timeout):
    deadline = time.time() + timeout
    s = None
    while time.time() < deadline:
        s = state(c, sid)
        if s in states:
            return s
        time.sleep(1)
    return s


def prepare(c, op):
    """A sandbox ready for op; returns sid (or None for create)."""
    if op == "create":
        return None
    r = c.post("/sandboxes", json=create_body(metadata={"hunt-chaos": "1"}, timeout=1800))
    assert r.status_code == 202, r.text
    sid = r.json()["id"]
    if op == "resume":
        assert c.post(f"/sandboxes/{sid}/pause").status_code == 202
        assert wait_for(c, sid, {"Paused"}, 240) == "Paused"
    return sid


def fire(c, op, sid):
    """Start op in the background; returns (future-like thread result holder)."""
    import concurrent.futures as cf
    pool = cf.ThreadPoolExecutor(1)
    if op == "create":
        f = pool.submit(api, c, "POST", "/sandboxes", json=create_body(metadata={"hunt-chaos": "1"}, timeout=1800))
    elif op == "pause":
        f = pool.submit(api, c, "POST", f"/sandboxes/{sid}/pause")
    elif op == "resume":
        f = pool.submit(api, c, "POST", f"/sandboxes/{sid}/resume")
    elif op == "delete":
        f = pool.submit(api, c, "DELETE", f"/sandboxes/{sid}")
    elif op == "snapshot":
        f = pool.submit(api, c, "POST", f"/sandboxes/{sid}/snapshots", json={"name": "chaos"})
    elif op == "renew":
        exp = (datetime.now(timezone.utc) + timedelta(minutes=50)).isoformat().replace("+00:00", "Z")
        f = pool.submit(api, c, "POST", f"/sandboxes/{sid}/renew-expiration", json={"expiresAt": exp})
    else:
        raise ValueError(op)
    return f


def check(c, ctrl_alive, stuck, tag) -> list[str]:
    v = []
    items = []
    r = api(c, "GET", "/sandboxes", params={"pageSize": 200})
    if isinstance(r, str) or r.status_code != 200:
        return [f"list failed: {code(r)}"]
    items = r.json()["items"]
    ids = {i["id"] for i in items}
    bss = kjson("batchsandboxes")
    pods = kjson("pods")
    bs_uids = {b["metadata"]["uid"] for b in bss}
    job_uids = {j["metadata"]["uid"] for j in kjson("jobs")}
    for p in pods:
        owners = [o["uid"] for o in p["metadata"].get("ownerReferences", [])]
        if not owners or not set(owners) & (bs_uids | job_uids):
            v.append(f"orphan pod {p['metadata']['name']} owners={owners}")
    # commit Job pods (pause / snapshot) are not sandbox pods
    pods = [p for p in pods if not any(o.get("kind") == "Job" for o in p["metadata"].get("ownerReferences", []))]
    for b in bss:
        name = b["metadata"]["name"]
        if not any(i in name or name in i for i in ids) and not b["metadata"].get("deletionTimestamp"):
            v.append(f"BatchSandbox {name} has no API record")
    for it in items:
        st = it["status"]["state"]
        lt = it["status"].get("lastTransitionAt")
        if st in ("Pending", "Pausing", "Resuming", "Stopping") and lt:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(lt.replace("Z", "+00:00"))).total_seconds()
            if age > stuck:
                v.append(f"{it['id']} stuck in {st} for {age:.0f}s ({it['status'].get('reason')})")
        mine = [p for p in pods if it["id"] in json.dumps(p["metadata"])]
        if st == "Running" and not any(p.get("status", {}).get("phase") == "Running" for p in mine):
            v.append(f"{it['id']} Running but pods={[p.get('status', {}).get('phase') for p in mine]}")
        if st == "Paused" and any(not p["metadata"].get("deletionTimestamp") for p in mine):
            v.append(f"{it['id']} Paused but live pods={[p['metadata']['name'] for p in mine]}")
    return v


def delete_all(c) -> list[str]:
    v = []
    r = api(c, "GET", "/sandboxes", params={"pageSize": 200})
    items = r.json()["items"] if not isinstance(r, str) and r.status_code == 200 else []
    for it in items:
        d = api(c, "DELETE", f"/sandboxes/{it['id']}")
        if code(d) not in (204, 404):
            v.append(f"delete {it['id']} ({it['status']['state']}) -> {code(d)} {getattr(d, 'text', '')[:150]}")
    deadline = time.time() + 180
    while time.time() < deadline:
        left = [b["metadata"]["name"] for b in kjson("batchsandboxes")] + \
               [p["metadata"]["name"] for p in kjson("pods")] + \
               [j["metadata"]["name"] for j in kjson("jobs") if not j.get("status", {}).get("succeeded")]
        if not left:
            break
        time.sleep(3)
    else:
        v.append(f"leftovers 180s after delete: {left}")
    snaps = api(c, "GET", "/snapshots", params={"pageSize": 200})
    for s in snaps.json().get("items", []) if not isinstance(snaps, str) and snaps.status_code == 200 else []:
        if s["status"]["state"] in ("Creating", "Deleting"):
            v.append(f"snapshot {s['id']} stuck {s['status']['state']}")
        api(c, "DELETE", f"/snapshots/{s['id']}")
    return v


def pod_of(sid):
    return [p for p in kjson("pods") if sid in json.dumps(p["metadata"])]


def bs_of(sid):
    return [b for b in kjson("batchsandboxes") if sid in json.dumps(b["metadata"])]


def scenario(c, ctrl: Controller, name: str, rnd: random.Random, stuck: float) -> dict:
    parts = name.split(":")
    kind = parts[0]
    row = {"scenario": name, "violations": [], "events": []}
    ev = row["events"].append
    gate("clear")
    # an expiry canary: must be gone ~60 s after its expiry whatever happens to the cluster
    canary = c.post("/sandboxes", json=create_body(metadata={"hunt-chaos": "canary"}, timeout=60)).json().get("id")
    sid = None
    try:
        if kind == "ctrl_kill":
            op = parts[1]
            sid = prepare(c, op)
            f = fire(c, op, sid)
            time.sleep(rnd.uniform(0.2, 6))
            ctrl.kill()
            ev(f"controller killed; op done={f.done()}")
            time.sleep(rnd.uniform(1, 10))
            ctrl.start()
            res = f.result(timeout=400)
            ev(f"{op} -> {code(res)} {getattr(res, 'text', '')[:200]}")
            if op == "create" and not isinstance(res, str) and res.status_code == 202:
                sid = res.json()["id"]
        elif kind in ("api_5xx", "api_close", "api_slow"):
            who, op = parts[1], parts[2]
            sid = prepare(c, op)
            action = {"api_5xx": "error", "api_close": "close", "api_slow": "delay"}[kind]
            gate("rules", agent=AGENT[who], action=action, status=500, prob=0.5 if action != "delay" else 1,
                 delayMs=8000, method="" if action == "delay" else "", count=-1,
                 path="" if who == "controller" else r"/(batchsandboxes|pods|sandboxsnapshots|jobs)")
            f = fire(c, op, sid)
            res = f.result(timeout=400)
            ev(f"{op} under {action}/{who} -> {code(res)} {getattr(res, 'text', '')[:200]}")
            time.sleep(rnd.uniform(5, 20))
            gate("clear")
            if op == "create" and not isinstance(res, str) and res.status_code == 202:
                sid = res.json()["id"]
        elif kind == "api_cut":
            op = parts[1]
            sid = prepare(c, op)
            f = fire(c, op, sid)
            time.sleep(rnd.uniform(0.2, 4))
            gate("cut")
            ev("cut all")
            res = f.result(timeout=400)
            ev(f"{op} -> {code(res)} {getattr(res, 'text', '')[:200]}")
            if op == "create" and not isinstance(res, str) and res.status_code == 202:
                sid = res.json()["id"]
        elif kind in ("pod_delete", "pod_evict"):
            start = parts[1] if len(parts) > 1 else "running"
            sid = prepare(c, "pause" if start == "running" else "resume")
            if start == "paused":
                pass  # already paused by prepare("resume")
            pods = pod_of(sid)
            ev(f"pods before: {[p['metadata']['name'] for p in pods]}")
            for p in pods:
                if kind == "pod_delete":
                    kubectl("delete", "pod", p["metadata"]["name"], "--wait=false")
                else:
                    ev_body = json.dumps({"apiVersion": "policy/v1", "kind": "Eviction",
                                          "metadata": {"name": p["metadata"]["name"], "namespace": NS}})
                    subprocess.run(["kubectl", "--kubeconfig", KUBE, "create", "--raw",
                                    f"/api/v1/namespaces/{NS}/pods/{p['metadata']['name']}/eviction", "-f", "-"],
                                   input=ev_body, text=True, capture_output=True)
            time.sleep(20)
            ev(f"after: state={state(c, sid)} pods={[(p['metadata']['name'], p.get('status', {}).get('phase')) for p in pod_of(sid)]}")
            if start == "running":
                # can it still be used?
                r = api(c, "POST", f"/sandboxes/{sid}/pause")
                ev(f"pause after pod loss -> {code(r)}")
                if code(r) == 202:
                    ev(f"-> {wait_for(c, sid, {'Paused', 'Failed'}, 240)}")
            else:
                r = api(c, "POST", f"/sandboxes/{sid}/resume")
                ev(f"resume -> {code(r)}; then {wait_for(c, sid, {'Running', 'Failed'}, 240)}")
        elif kind == "bs_edit":
            what = parts[1]
            sid = prepare(c, "pause")
            b = bs_of(sid)[0]
            n = b["metadata"]["name"]
            patches = {
                "replicas0": '{"spec":{"replicas":0}}',
                "replicas2": '{"spec":{"replicas":2}}',
                "pause": '{"spec":{"pause":true}}',
                "expire_past": json.dumps({"spec": {"expireTime": (datetime.now(timezone.utc) - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}}),
                "expire_drop": '{"spec":{"expireTime":null}}',
                "image": '{"spec":{"template":{"spec":{"containers":[{"name":"sandbox","image":"busybox:1.36"}]}}}}',
                "finalizers": '{"metadata":{"finalizers":null}}',
                "label": '{"metadata":{"labels":{"opensandbox.io/id":"someone-else"}}}',
            }
            out = subprocess.run(["kubectl", "--kubeconfig", KUBE, "-n", NS, "patch", "batchsandbox", n,
                                  "--type=merge", "-p", patches[what]], capture_output=True, text=True)
            ev(f"patch {what}: rc={out.returncode} {out.stderr.strip()[:200]}")
            time.sleep(20)
            g = api(c, "GET", f"/sandboxes/{sid}")
            ev(f"GET -> {code(g)} {getattr(g, 'text', '')[:250]}")
            ev(f"pods: {[(p['metadata']['name'], p.get('status', {}).get('phase')) for p in pod_of(sid)]}")
            r = api(c, "POST", f"/sandboxes/{sid}/pause")
            ev(f"pause -> {code(r)} {getattr(r, 'text', '')[:200]}")
            if code(r) == 202:
                ev(f"-> {wait_for(c, sid, {'Paused', 'Failed'}, 240)}")
                r = api(c, "POST", f"/sandboxes/{sid}/resume")
                ev(f"resume -> {code(r)} then {wait_for(c, sid, {'Running', 'Failed'}, 240)}")
        elif kind == "server_restart":
            op = parts[1]
            sid = prepare(c, op)
            f = fire(c, op, sid)
            time.sleep(rnd.uniform(0.3, 4))
            subprocess.run(["docker", "kill", "osb-hunt-k8s-server"], capture_output=True)
            res = f.result(timeout=60)
            ev(f"{op} while server killed -> {code(res)}")
            subprocess.run(["docker", "start", "osb-hunt-k8s-server"], capture_output=True)
            deadline = time.time() + 180
            while time.time() < deadline:
                with contextlib.suppress(httpx.HTTPError):
                    if httpx.get(str(c.base_url).replace("/v1", "/health"), timeout=2).status_code == 200:
                        break
                time.sleep(1)
            ev("server back")
            if op == "create":
                items = c.get("/sandboxes", params={"metadata": "hunt-chaos=1", "pageSize": 50}).json()["items"]
                ev(f"after restart, create-op sandboxes: {[(i['id'][:8], i['status']['state']) for i in items]}")
        else:
            raise ValueError(name)
        if sid:
            ev(f"settled: {wait_for(c, sid, {'Running', 'Paused', 'Failed', '<404>', 'Terminated'}, 240)}")
        time.sleep(10)
        row["violations"] += check(c, True, stuck, name)
        # canary expiry
        if canary:
            s = wait_for(c, canary, {"<404>"}, 150)
            if s != "<404>":
                row["violations"].append(f"expiry canary still {s} after its expiry")
            elif bs_of(canary) or pod_of(canary):
                row["violations"].append("expired canary left BatchSandbox/Pod")
    except Exception as e:  # noqa: BLE001
        row["error"] = repr(e)[:300]
    finally:
        gate("clear")
        if ctrl.proc is None or ctrl.proc.poll() is not None:
            ctrl.start()
        row["violations"] += delete_all(c)
    return row


DEFAULT = ("ctrl_kill:create,ctrl_kill:pause,ctrl_kill:resume,ctrl_kill:delete,ctrl_kill:snapshot,"
           "api_5xx:server:create,api_5xx:server:pause,api_5xx:server:resume,api_5xx:server:delete,"
           "api_5xx:controller:create,api_5xx:controller:pause,api_5xx:controller:resume,api_5xx:controller:delete,"
           "api_close:server:create,api_close:controller:pause,api_slow:server:create,api_slow:server:delete,"
           "api_slow:controller:pause,api_cut:create,api_cut:pause,api_cut:resume,"
           "pod_delete:running,pod_delete:paused,pod_evict:running,"
           "bs_edit:replicas0,bs_edit:replicas2,bs_edit:pause,bs_edit:expire_past,bs_edit:expire_drop,"
           "bs_edit:image,bs_edit:label,server_restart:create,server_restart:pause,server_restart:delete")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenarios", default=DEFAULT)
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--stuck", type=float, default=300)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="/tmp/osb-hunt/k8s-chaos.jsonl")
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    c = httpx.Client(base_url=f"http://127.0.0.1:{os.environ.get('HUNT_PORT', '18081')}/v1",
                     headers={"OPEN-SANDBOX-API-KEY": API_KEY}, timeout=600)
    ctrl = Controller()
    ctrl.start()
    try:
        with open(a.out, "a") as fh:
            for _ in range(a.rounds):
                for name in a.scenarios.split(","):
                    row = scenario(c, ctrl, name, rnd, a.stuck)
                    fh.write(json.dumps(row) + "\n")
                    fh.flush()
                    flag = "!!" if row["violations"] or row.get("error") else "ok"
                    log(f"{flag} {name}: {row['events']} {row['violations']} {row.get('error', '')}")
    finally:
        ctrl.stop()


if __name__ == "__main__":
    main()
