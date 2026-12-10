"""Kubernetes: pause is accepted (202) for a sandbox that is being deleted (state Stopping).

The pause handler only looks at BatchSandbox status.phase (still Succeed while the
Pod terminates); the deletionTimestamp that makes GET report Stopping is not
checked, unlike resume (phase) and snapshot (API state), which answer 409.

    HUNT_PORT=18081 hunt/.venv/bin/python -m hunt.probes.p17_k8s_pause_while_stopping

The sandbox's entrypoint ignores SIGTERM, so the Pod lingers for its grace period
and the sandbox stays Stopping long enough to send the pause. Afterwards the
probe records what the controller did with spec.pause on a deleting
BatchSandbox: commit Jobs, SandboxSnapshots, how long deletion took, leftovers.
"""
import json
import os
import subprocess
import time
from pathlib import Path

import httpx

from hunt.common import API_KEY, create_body, log

BASE = f"http://127.0.0.1:{os.environ.get('HUNT_PORT', '18081')}/v1"
KUBE = str(Path.home() / ".cache/osb-hunt/kube/kind.kubeconfig")


def objs(kind, sid):
    out = subprocess.run(["kubectl", "--kubeconfig", KUBE, "-n", "opensandbox", "get", kind, "-o", "json"],
                         capture_output=True, text=True).stdout
    return [o for o in json.loads(out or '{"items":[]}')["items"] if sid in json.dumps(o["metadata"])]


c = httpx.Client(base_url=BASE, headers={"OPEN-SANDBOX-API-KEY": API_KEY}, timeout=600)
sid = c.post("/sandboxes", json=create_body(timeout=1800, entrypoint=["sh", "-c", "trap '' TERM; sleep 3600"])).json()["id"]
while c.get(f"/sandboxes/{sid}").json()["status"]["state"] != "Running":
    time.sleep(1)
time.sleep(2)
t0 = time.time()
log("delete:", c.delete(f"/sandboxes/{sid}").status_code)
time.sleep(1)
log("GET:", c.get(f"/sandboxes/{sid}").json()["status"])
for op in ("pause", "resume"):
    r = c.post(f"/sandboxes/{sid}/{op}")
    log(f"{op} while Stopping:", r.status_code, r.text[:200])
r = c.post(f"/sandboxes/{sid}/snapshots", json={"name": "x"})
log("snapshot while Stopping:", r.status_code, r.text[:200])
bs = objs("batchsandboxes", sid)
log("BatchSandbox spec.pause:", bs and bs[0]["spec"].get("pause"), "phase:", bs and bs[0].get("status", {}).get("phase"))
seen_jobs, seen_snaps = set(), set()
while time.time() - t0 < 180:
    for j in objs("jobs", sid):
        seen_jobs.add(j["metadata"]["name"])
    for s in objs("sandboxsnapshots", sid):
        seen_snaps.add(s["metadata"]["name"])
    g = c.get(f"/sandboxes/{sid}")
    if g.status_code == 404 and not objs("pods", sid) and not objs("batchsandboxes", sid):
        break
    time.sleep(2)
log(f"gone after {time.time() - t0:.0f}s; commit Jobs seen: {sorted(seen_jobs)}; SandboxSnapshots seen: {sorted(seen_snaps)}")
log("leftovers:", [o["metadata"]["name"] for k in ("pods", "batchsandboxes", "jobs", "sandboxsnapshots") for o in objs(k, sid)])
