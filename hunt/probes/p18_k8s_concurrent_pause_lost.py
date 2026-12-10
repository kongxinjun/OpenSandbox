"""Kubernetes: two concurrent pause requests are both accepted (202) and the sandbox
ends up Running instead of Paused.

    HUNT_PORT=18081 hunt/.venv/bin/python -m hunt.probes.p18_k8s_concurrent_pause_lost [--trials 5] [--gap 0]

Each trial: a fresh Running sandbox, two POST /pause released by a barrier (the
second delayed by --gap seconds), then the BatchSandbox spec.pause / status.phase /
conditions and the API state are sampled every 0.5 s until the sandbox settles.
"""
import argparse
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import httpx

from hunt.common import API_KEY, create_body, log

BASE = f"http://127.0.0.1:{os.environ.get('HUNT_PORT', '18081')}/v1"
KUBE = str(Path.home() / ".cache/osb-hunt/kube/kind.kubeconfig")
H = {"OPEN-SANDBOX-API-KEY": API_KEY}


def bs(sid):
    out = subprocess.run(["kubectl", "--kubeconfig", KUBE, "-n", "opensandbox", "get", "batchsandboxes", "-o", "json"],
                         capture_output=True, text=True).stdout
    for b in json.loads(out or '{"items":[]}')["items"]:
        if sid in json.dumps(b["metadata"]):
            st = b.get("status", {})
            conds = sorted(f"{c['type']}={c['status']}" for c in st.get("conditions", []) if c.get("status") == "True")
            return {"spec.pause": b["spec"].get("pause"), "phase": st.get("phase"), "conds": conds,
                    "gen": b["metadata"].get("generation"), "obsGen": st.get("observedGeneration")}
    return None


def trial(c, gap):
    sid = c.post("/sandboxes", json=create_body(timeout=1800)).json()["id"]
    while c.get(f"/sandboxes/{sid}").json()["status"]["state"] != "Running":
        time.sleep(1)
    time.sleep(2)
    bar = threading.Barrier(2)
    res = {}

    def go(i):
        bar.wait()
        if i:
            time.sleep(gap)
        res[i] = httpx.post(f"{BASE}/sandboxes/{sid}/pause", headers=H, timeout=120)

    ts = [threading.Thread(target=go, args=(i,)) for i in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    log("pause codes:", {i: (r.status_code, r.text[:120]) for i, r in res.items()})
    t0 = time.time()
    last = None
    final = None
    while time.time() - t0 < 120:
        api = c.get(f"/sandboxes/{sid}").json()["status"]["state"]
        cur = (api, json.dumps(bs(sid), sort_keys=True))
        if cur != last:
            log(f"+{time.time() - t0:5.1f}s api={api} bs={cur[1]}")
            last = cur
        if api in ("Paused", "Failed") or (api == "Running" and time.time() - t0 > 60):
            final = api
            break
        time.sleep(0.5)
    final = final or c.get(f"/sandboxes/{sid}").json()["status"]["state"]
    c.delete(f"/sandboxes/{sid}")
    return final, [r.status_code for r in res.values()]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--gap", type=float, default=0.0)
    a = ap.parse_args()
    c = httpx.Client(base_url=BASE, headers=H, timeout=600)
    out = []
    for i in range(a.trials):
        log(f"=== trial {i}")
        out.append(trial(c, a.gap))
    log("results (final state, codes):", out)
    log(f"lost pauses: {sum(1 for f, codes in out if f != 'Paused' and codes.count(202) >= 1)}/{len(out)}")
