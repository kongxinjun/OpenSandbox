"""Long churn soak with periodic resource sampling (Docker or Kubernetes runtime).

    hunt/.venv/bin/python -m hunt.soak --runtime docker --minutes 30 [--workers 6] [--max-live 10]
    HUNT_PORT=18081 hunt/.venv/bin/python -m hunt.soak --runtime k8s --minutes 30 --server-pid-cmd "docker top osb-hunt-k8s-server"

Workers loop over a weighted mix: create, create-with-egress (docker), delete,
pause, resume, renew, metadata, snapshot, restore, snapshot delete, endpoint +
execd ping, and expiry (create with the minimum timeout and let it lapse). The
number of live sandboxes is bounded, so every resource count should oscillate,
not climb. Every --every seconds a sample is written to --out (JSONL):

  docker: labelled containers, sidecars, execd cache containers, volumes,
          networks, opensandbox-snapshots images, snapshot records, server
          fd count / RSS / threads (the uvicorn python process)
  k8s:    pods, batchsandboxes, sandboxsnapshots, jobs; controller goroutines
          and RSS from its metrics endpoint (run_controller.sh METRICS=1)

The Docker server uses config/docker-soak.toml: a 100-port host range, so a
leaked port reservation turns into failed creates within the run. At the end
everything is deleted and the "idle floor" is sampled again: after a full
cleanup the counts must return to the starting values; for fds / RSS /
goroutines a least-squares slope over the second half of the run is reported.
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import json
import os
import random
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from hunt.common import API_KEY, create_body, log

STOP = threading.Event()
STATS = collections.Counter()
ERRORS = collections.Counter()
LOCK = threading.Lock()


def now_plus(s):
    return (datetime.now(timezone.utc) + timedelta(seconds=s)).isoformat().replace("+00:00", "Z")


class Soak:
    def __init__(self, c, runtime, max_live, egress):
        self.c, self.runtime, self.max_live, self.egress = c, runtime, max_live, egress
        self.snaps: list[str] = []

    def live(self):
        r = self.c.get("/sandboxes", params={"metadata": "hunt-soak=1", "pageSize": 200})
        return r.json().get("items", []) if r.status_code == 200 else []

    def record(self, op, r):
        code = r.status_code if hasattr(r, "status_code") else r
        with LOCK:
            STATS[f"{op}:{code}"] += 1
            if isinstance(code, int) and code >= 500:
                ERRORS[f"{op}:{code}:{getattr(r, 'text', '')[:120]}"] += 1

    def step(self, rnd: random.Random):
        items = self.live()
        ops = ["create"] * 4 + ["delete"] * 3 + ["pause", "resume", "renew", "metadata", "snapshot",
                                                 "restore", "snap_delete", "ping", "expire"]
        if self.egress:
            ops += ["create_egress"] * 2
        op = rnd.choice(ops)
        if op.startswith("create") or op in ("expire", "restore"):
            if len(items) >= self.max_live:
                op = "delete"
        pick = rnd.choice(items)["id"] if items else None
        c = self.c
        if op in ("create", "create_egress", "expire"):
            body = create_body(metadata={"hunt-soak": "1"}, timeout=60 if op == "expire" else 900)
            if op == "create_egress":
                body["networkPolicy"] = {"defaultAction": "deny", "egress": [{"action": "allow", "target": "example.com"}]}
            self.record(op, c.post("/sandboxes", json=body))
        elif op == "restore":
            if self.snaps:
                body = create_body(metadata={"hunt-soak": "1"}, timeout=900)
                body.pop("image")
                body["snapshotId"] = rnd.choice(self.snaps)
                self.record(op, c.post("/sandboxes", json=body))
        elif pick is None:
            return
        elif op == "delete":
            self.record(op, c.delete(f"/sandboxes/{pick}"))
        elif op == "pause":
            self.record(op, c.post(f"/sandboxes/{pick}/pause"))
        elif op == "resume":
            self.record(op, c.post(f"/sandboxes/{pick}/resume"))
        elif op == "renew":
            self.record(op, c.post(f"/sandboxes/{pick}/renew-expiration", json={"expiresAt": now_plus(900)}))
        elif op == "metadata":
            self.record(op, c.patch(f"/sandboxes/{pick}/metadata", json={"k": str(rnd.randint(0, 9))}))
        elif op == "snapshot":
            with LOCK:
                too_many = len(self.snaps) >= 6
            if too_many:
                op = "snap_delete"
            else:
                r = c.post(f"/sandboxes/{pick}/snapshots", json={"name": "soak"})
                self.record(op, r)
                if r.status_code == 202:
                    with LOCK:
                        self.snaps.append(r.json()["id"])
                return
        if op == "snap_delete":
            with LOCK:
                sid = self.snaps.pop(0) if self.snaps else None
            if sid:
                r = c.delete(f"/snapshots/{sid}")
                self.record(op, r)
                if r.status_code == 409:  # in use by a restored sandbox; retry later
                    with LOCK:
                        self.snaps.append(sid)
        elif op == "ping":
            r = c.get(f"/sandboxes/{pick}/endpoints/44772")
            self.record("endpoint", r)
            if r.status_code == 200:
                ep = r.json()
                url = ep["endpoint"] if ep["endpoint"].startswith("http") else "http://" + ep["endpoint"]
                with contextlib.suppress(httpx.HTTPError):
                    self.record("ping", httpx.get(url + "/ping", headers=ep.get("headers") or {}, timeout=5))

    def worker(self, seed):
        rnd = random.Random(seed)
        while not STOP.is_set():
            try:
                self.step(rnd)
            except Exception as e:  # noqa: BLE001
                with LOCK:
                    ERRORS[f"exc:{type(e).__name__}:{str(e)[:80]}"] += 1
            time.sleep(rnd.uniform(0.1, 0.6))

    def drain(self):
        for _ in range(5):
            items = self.live()
            for it in items:
                self.c.delete(f"/sandboxes/{it['id']}")
            if not items:
                break
            time.sleep(3)
        r = self.c.get("/snapshots", params={"pageSize": 200})
        for s in r.json().get("items", []) if r.status_code == 200 else []:
            self.c.delete(f"/snapshots/{s['id']}")


def sh(cmd: str) -> str:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60).stdout


def server_pid() -> int | None:
    # the uvicorn process is the one listening on the server port
    out = sh(f"lsof -nP -iTCP:{os.environ.get('HUNT_PORT', '18080')} -sTCP:LISTEN -t").split()
    if not out:
        return None
    # `python -m opensandbox_server.main` runs uvicorn with reload: the listener is the
    # reloader, the app lives in its multiprocessing spawn child
    for child in sh(f"pgrep -P {out[0]}").split():
        if "spawn_main" in sh(f"ps -o command= -p {child}"):
            return int(child)
    return int(out[0])


def proc_stats(pid: int | None) -> dict:
    if not pid:
        return {}
    rss = sh(f"ps -o rss= -p {pid}").strip()
    fds = sh(f"lsof -p {pid} 2>/dev/null | wc -l").strip()
    thr = sh(f"ps -M -p {pid} 2>/dev/null | wc -l").strip()
    return {"rss_kb": int(rss or 0), "fds": int(fds or 0), "threads": max(int(thr or 1) - 1, 0)}


def sample_docker(dc, c) -> dict:
    for _ in range(5):
        try:
            return _sample_docker(dc, c)
        except Exception:  # noqa: BLE001 - a container vanished mid-listing; sample again
            time.sleep(1)
    return {"sample_error": True}


def _sample_docker(dc, c) -> dict:
    cs = dc.containers.list(all=True, sparse=True)
    for x in cs:
        x.reload()
    lab = [x for x in cs if "opensandbox.io/id" in (x.labels or {})]
    snaps = c.get("/snapshots", params={"pageSize": 200})
    return {
        "containers": len(lab),
        # sidecars carry opensandbox.io/egress-sidecar-for, not opensandbox.io/id
        "sidecars": sum("opensandbox.io/egress-sidecar-for" in (x.labels or {}) for x in cs),
        "orphan_sidecars": sum(1 for x in cs if (x.labels or {}).get("opensandbox.io/egress-sidecar-for")
                               and not any((y.labels or {}).get("opensandbox.io/id") == x.labels["opensandbox.io/egress-sidecar-for"] for y in lab)),
        "execd_cache": sum(x.name.startswith("sandbox-execd-") for x in cs),
        "exited": sum(x.status == "exited" for x in lab),
        "volumes": len(dc.volumes.list()),
        "networks": len(dc.networks.list()),
        "snap_images": len(dc.images.list(name="opensandbox-snapshots")),
        "snap_records": len(snaps.json().get("items", [])) if snaps.status_code == 200 else -1,
        "api_live": len(c.get("/sandboxes", params={"pageSize": 200}).json().get("items", [])),
        **proc_stats(server_pid()),
    }


def sample_k8s(kube, c) -> dict:
    out = {}
    for kind in ("pods", "batchsandboxes", "sandboxsnapshots", "jobs"):
        txt = sh(f"kubectl --kubeconfig {kube} -n opensandbox get {kind} --no-headers 2>/dev/null")
        out[kind] = len([x for x in txt.splitlines() if x.strip()])
    m = ""
    with contextlib.suppress(httpx.HTTPError):
        m = httpx.get("http://127.0.0.1:18092/metrics", timeout=5).text
    for key, name in (("goroutines", "go_goroutines"), ("ctrl_rss", "process_resident_memory_bytes")):
        mm = re.search(rf"^{name} (\S+)", m, re.M)
        out[key] = float(mm.group(1)) if mm else None
    snaps = c.get("/snapshots", params={"pageSize": 200})
    out["snap_records"] = len(snaps.json().get("items", [])) if snaps.status_code == 200 else -1
    out["api_live"] = len(c.get("/sandboxes", params={"pageSize": 200}).json().get("items", []))
    st = sh("docker stats --no-stream --format '{{.MemUsage}}' osb-hunt-k8s-server").strip()
    out["server_mem"] = st.split("/")[0].strip() if st else None
    pids = sh("docker exec osb-hunt-k8s-server sh -c 'ls /proc/$(pgrep -f opensandbox_server.main | tail -1)/fd | wc -l'").strip()
    out["server_fds"] = int(pids) if pids.isdigit() else None
    return out


def slope(ys):
    n = len(ys)
    if n < 3:
        return 0.0
    xs = list(range(n))
    mx, my = sum(xs) / n, sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs) or 1
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", default="docker", choices=["docker", "k8s"])
    ap.add_argument("--minutes", type=float, default=30)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--max-live", type=int, default=10)
    ap.add_argument("--every", type=float, default=30)
    ap.add_argument("--egress", action="store_true")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    out = Path(a.out or f"/tmp/osb-hunt/soak-{a.runtime}.jsonl")
    ctx = contextlib.nullcontext()
    if a.runtime == "docker":
        from hunt.common import client, docker_client, purge, server
        purge()
        ctx = server(config="docker-soak-egress.toml" if a.egress else "docker-soak.toml",
                     log="/tmp/osb-hunt/server-soak.log")
    with ctx:
        if a.runtime == "docker":
            c = client(300)
            dc = docker_client()
            sample = lambda: sample_docker(dc, c)  # noqa: E731
        else:
            c = httpx.Client(base_url=f"http://127.0.0.1:{os.environ.get('HUNT_PORT', '18081')}/v1",
                             headers={"OPEN-SANDBOX-API-KEY": API_KEY}, timeout=600)
            kube = os.environ.get("HUNT_KUBECONFIG", str(Path.home() / ".cache/osb-hunt/kube/kind.kubeconfig"))
            sample = lambda: sample_k8s(kube, c)  # noqa: E731
        s = Soak(c, a.runtime, a.max_live, a.egress)
        base = {"t": 0, "phase": "start", **sample()}
        rows = [base]
        out.write_text(json.dumps(base) + "\n")
        threads = [threading.Thread(target=s.worker, args=(i,), daemon=True) for i in range(a.workers)]
        for t in threads:
            t.start()
        t0 = time.time()
        while time.time() - t0 < a.minutes * 60:
            time.sleep(a.every)
            row = {"t": round(time.time() - t0), "phase": "run", **sample(),
                   "ops": dict(STATS), "errors": dict(ERRORS)}
            rows.append(row)
            with out.open("a") as fh:
                fh.write(json.dumps(row) + "\n")
            log({k: v for k, v in row.items() if k not in ("ops", "errors")}, "5xx:", sum(ERRORS.values()))
        STOP.set()
        for t in threads:
            t.join(60)
        s.drain()
        time.sleep(30 if a.runtime == "docker" else 120)
        end = {"t": round(time.time() - t0), "phase": "idle", **sample(), "ops": dict(STATS), "errors": dict(ERRORS)}
        rows.append(end)
        with out.open("a") as fh:
            fh.write(json.dumps(end) + "\n")
        log("start:", base)
        log("idle :", {k: v for k, v in end.items() if k not in ("ops", "errors")})
        run = [r for r in rows if r["phase"] == "run"]
        half = run[len(run) // 2:]
        for k in ("fds", "rss_kb", "threads", "goroutines", "ctrl_rss", "server_fds"):
            ys = [r.get(k) for r in half if isinstance(r.get(k), (int, float))]
            if ys:
                log(f"slope {k} per sample (2nd half): {slope(ys):.2f}  first={ys[0]} last={ys[-1]}")
        log("ops:", dict(STATS))
        log("5xx/exceptions:", dict(ERRORS))


if __name__ == "__main__":
    main()
