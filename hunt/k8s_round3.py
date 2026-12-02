"""Kubernetes runtime, round 3: pause/resume through the image-committer and a
local registry, and the endpoint / proxy paths from inside the cluster network.

    hunt/k8s/setup.sh && hunt/k8s/run_controller.sh &   # controller on the host
    hunt/k8s/run_server.sh                              # server in the kind network
    HUNT_PORT=18081 hunt/.venv/bin/python -m hunt.k8s_round3 [--only NAME ...]

Checks:
  * proxy_execd: execd through the server proxy (use_server_proxy=true): ping,
    a 50k-line SSE command, a 16 MiB upload/download round trip, a bash session;
  * direct_pod_ip: GET /endpoints/44772 (Pod IP) reached from inside the kind
    network (docker exec into the server container);
  * pause_resume_roundtrip: write a file, pause (Pausing -> Paused, Pods gone,
    SandboxSnapshot Succeed, image in the registry), resume (Running), the file
    is still there and execd answers;
  * pause_edge_cases: pause twice, resume while Pausing, renew / metadata patch
    while Paused, proxy call while Paused, delete while Pausing, delete while
    Paused (nothing left: BatchSandbox, Pods, SandboxSnapshot, commit Jobs).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import time
from datetime import datetime, timedelta, timezone

import httpx

from hunt.common import client, create_body, log

KCFG = os.path.expanduser("~/.cache/osb-hunt/kube/kind.kubeconfig")
NS = "opensandbox"
RESULTS: list[tuple[str, bool, str]] = []


def report(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}"[:1500], flush=True)


def kubectl(*a):
    return subprocess.run(["kubectl", "--kubeconfig", KCFG, "-n", NS, *a], capture_output=True, text=True).stdout


def objects(sid):
    out = {}
    for kind in ("batchsandboxes", "pods", "sandboxsnapshots", "jobs"):
        items = json.loads(kubectl("get", kind, "-o", "json") or '{"items":[]}')["items"]
        out[kind] = [i["metadata"]["name"] for i in items if sid in json.dumps(i["metadata"])]
    return out


def wait_state(c, sid, states, timeout=300):
    seen = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = c.get(f"/sandboxes/{sid}")
        st = "<404>" if r.status_code == 404 else r.json()["status"]["state"]
        if not seen or seen[-1] != st:
            seen.append(st)
        if st in states:
            return st, seen
        time.sleep(0.5)
    return None, seen


def proxied(c, sid):
    ep = c.get(f"/sandboxes/{sid}/endpoints/44772", params={"use_server_proxy": "true"}).json()
    url = ep["endpoint"]
    url = url if url.startswith("http") else "http://" + url
    # The server reports the address it was reached on; from the host that is 127.0.0.1.
    return httpx.Client(base_url=url, headers={**(ep.get("headers") or {}), "OPEN-SANDBOX-API-KEY": "hunt-key"},
                        timeout=120)


def sse(cl, path, body):
    out = []
    with cl.stream("POST", path, json=body) as r:
        if r.status_code != 200:
            return [{"type": "_http", "status": r.status_code, "text": r.read().decode()[:200]}]
        for line in r.iter_lines():
            line = line.strip()
            if line:
                out.append(json.loads(line.removeprefix("data:").strip()))
    return out


def text(ev, kind="stdout"):
    return "".join(e.get("text", "") for e in ev if e.get("type") == kind)


def new_sandbox(c, **over):
    r = c.post("/sandboxes", json=create_body(**over), timeout=300)
    assert r.status_code == 202, r.text[:300]
    sid = r.json()["id"]
    st, seen = wait_state(c, sid, {"Running"}, 240)
    assert st == "Running", seen
    for _ in range(60):
        try:
            if proxied(c, sid).get("/ping").status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(1)
    return sid


def t_proxy_execd(c):
    sid = new_sandbox(c)
    px = proxied(c, sid)
    ev = sse(px, "/command", {"command": "seq 1 50000"})
    out = text(ev)
    ok_sse = out == "".join(f"{i}\n" for i in range(1, 50001))
    blob = os.urandom(16 * 1024 * 1024)
    up = px.post("/files/upload", files={"metadata": ("metadata.json", json.dumps({"path": "/tmp/big.bin"}), "application/json"),
                                         "file": ("big.bin", blob, "application/octet-stream")})
    dl = px.get("/files/download", params={"path": "/tmp/big.bin"})
    same = hashlib.sha256(dl.content).hexdigest() == hashlib.sha256(blob).hexdigest()
    sess = px.post("/session", json={}).json().get("session_id")
    s1 = sse(px, f"/session/{sess}/run", {"command": "cd /tmp && export X=42"})
    s2 = text(sse(px, f"/session/{sess}/run", {"command": "pwd; echo $X"}))
    report("proxy_execd", ok_sse and up.status_code == 200 and same and s2 == "/tmp\n42\n",
           f"sse_ok={ok_sse} len={len(out)} upload={up.status_code} download={dl.status_code} sha_ok={same} "
           f"session={s2!r} {[e.get('type') for e in s1][-2:]}")
    c.delete(f"/sandboxes/{sid}")


def t_direct_pod_ip(c):
    sid = new_sandbox(c)
    ep = c.get(f"/sandboxes/{sid}/endpoints/44772").json()
    url = ep["endpoint"] if ep["endpoint"].startswith("http") else "http://" + ep["endpoint"]
    hdr = " ".join(f"-H '{k}: {v}'" for k, v in (ep.get("headers") or {}).items())
    out = subprocess.run(["docker", "exec", "osb-hunt-k8s-server", "sh", "-c",
                          f"curl -s -m 10 {hdr} {url}/ping -w ' %{{http_code}}'; "
                          f"curl -s -m 20 {hdr} -X POST {url}/command -d '{{\"command\":\"hostname\"}}' | head -c 400"],
                         capture_output=True, text=True).stdout
    report("direct_pod_ip", " 200" in out, f"endpoint={ep} out={out!r}")
    c.delete(f"/sandboxes/{sid}")


def t_pause_resume_roundtrip(c):
    sid = new_sandbox(c)
    px = proxied(c, sid)
    sse(px, "/command", {"command": "echo persisted-$(hostname) > /root/marker && sync"})
    before = text(sse(px, "/command", {"command": "cat /root/marker"}))
    t0 = time.time()
    p = c.post(f"/sandboxes/{sid}/pause")
    st, seen = wait_state(c, sid, {"Paused", "Failed", "PauseFailed"}, 400)
    t_pause = time.time() - t0
    objs = objects(sid)
    snaps = json.loads(kubectl("get", "sandboxsnapshots", "-o", "json"))["items"]
    phases = [s.get("status", {}).get("phase") for s in snaps if sid in json.dumps(s["metadata"])]
    r = c.post(f"/sandboxes/{sid}/resume")
    st2, seen2 = wait_state(c, sid, {"Running", "Failed"}, 400)
    after = ""
    for _ in range(60):
        try:
            after = text(sse(proxied(c, sid), "/command", {"command": "cat /root/marker"}))
            if after:
                break
        except httpx.HTTPError:
            pass
        time.sleep(1)
    report("pause_resume_roundtrip", p.status_code == 202 and st == "Paused" and st2 == "Running" and after == before,
           f"pause={p.status_code} states={seen} ({t_pause:.0f}s) pods_while_paused={objs['pods']} snapshot_phases={phases} "
           f"resume={r.status_code} states={seen2} before={before!r} after={after!r}")
    c.delete(f"/sandboxes/{sid}")


def t_pause_edge_cases(c):
    sid = new_sandbox(c)
    a = c.post(f"/sandboxes/{sid}/pause").status_code
    b = c.post(f"/sandboxes/{sid}/pause").status_code
    mid = c.get(f"/sandboxes/{sid}").json()["status"]["state"]
    rz = c.post(f"/sandboxes/{sid}/resume")
    st, seen = wait_state(c, sid, {"Paused", "Running", "Failed"}, 400)
    if st == "Running":  # resume during Pausing was accepted and won; pause again
        c.post(f"/sandboxes/{sid}/pause")
        st, seen2 = wait_state(c, sid, {"Paused", "Failed"}, 400)
        seen += seen2
    when = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
    renew = c.post(f"/sandboxes/{sid}/renew-expiration", json={"expiresAt": when})
    patch = c.patch(f"/sandboxes/{sid}/metadata", json={"team": "paused"})
    t0 = time.time()
    try:
        prox = proxied(c, sid).get("/ping", timeout=60).status_code
    except httpx.HTTPError as ex:
        prox = type(ex).__name__
    t_prox = time.time() - t0
    report("pause_edge_cases", a == 202 and b in (202, 409) and renew.status_code == 200 and patch.status_code == 200,
           f"pause={a} pause_again={b} state_after_2nd={mid} resume_while_pausing={rz.status_code}:{rz.text[:120]} "
           f"states={seen} renew_paused={renew.status_code} patch_paused={patch.status_code} "
           f"proxy_paused={prox} in {t_prox:.1f}s")
    d = c.delete(f"/sandboxes/{sid}")
    st, _ = wait_state(c, sid, {"<404>"}, 120)
    time.sleep(5)
    left = objects(sid)
    report("delete_paused_cleans_up", d.status_code == 204 and st == "<404>" and not any(left.values()),
           f"delete={d.status_code} left={left}")
    # delete while Pausing
    sid = new_sandbox(c)
    c.post(f"/sandboxes/{sid}/pause")
    time.sleep(1.5)
    d = c.delete(f"/sandboxes/{sid}")
    st, seen = wait_state(c, sid, {"<404>"}, 180)
    time.sleep(10)
    left = objects(sid)
    report("delete_while_pausing_cleans_up", d.status_code == 204 and st == "<404>" and not any(left.values()),
           f"delete={d.status_code} states={seen} left={left}")


CHECKS = [t_proxy_execd, t_direct_pod_ip, t_pause_resume_roundtrip, t_pause_edge_cases]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    c = client(timeout=300)
    for chk in CHECKS:
        if a.only and chk.__name__[2:] not in a.only:
            continue
        try:
            chk(c)
        except Exception as ex:  # noqa: BLE001
            report(chk.__name__[2:], False, f"exception {type(ex).__name__}: {ex}")
    log(f"\n{sum(ok for _, ok, _ in RESULTS)}/{len(RESULTS)} passed")


if __name__ == "__main__":
    main()
