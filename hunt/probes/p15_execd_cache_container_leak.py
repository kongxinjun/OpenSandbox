"""Docker runtime: the temporary `sandbox-execd-<uuid>` container the server
starts to read execd artifacts (runtime.py, `tail -f /dev/null`, no labels)
is removed only in a `finally`. If the server dies while it exists, or the
remove call fails, it keeps running forever: it has no opensandbox.io/*
label, so startup reconciliation and purge never see it.

Kills the server (SIGKILL) as soon as the log shows the cache container was
created on the first create after start, restarts, and lists such containers.

    hunt/.venv/bin/python -m hunt.probes.p15_execd_cache_container_leak
"""
import os
import signal
import threading
import time
from pathlib import Path

import httpx

from hunt.chaos import Server
from hunt.common import client, create_body, docker_client, log, purge

LOG = Path("/tmp/osb-hunt/server-chaos.log")
dc = docker_client()


def cache_containers():
    return [(c.name, c.status) for c in dc.containers.list(all=True) if c.name.startswith("sandbox-execd-")]


purge(dc)
before = cache_containers()
LOG.parent.mkdir(exist_ok=True)
start_size = LOG.stat().st_size if LOG.exists() else 0
srv = Server("docker.toml", None)
srv.start()
threading.Thread(target=lambda: client(timeout=60).post("/sandboxes", json=create_body()), daemon=True).start()
deadline = time.time() + 60
while time.time() < deadline:
    tail = LOG.read_bytes()[start_size:].decode(errors="replace")
    if "execd cache create container" in tail:
        break
    time.sleep(0.05)
os.killpg(srv.proc.pid, signal.SIGKILL)
srv.proc.wait()
log("killed the server right after the execd cache container was created")
log("cache containers now:", [c for c in cache_containers() if c not in before])
srv.start()
c = client(timeout=120)
r = c.post("/sandboxes", json=create_body())
log("create after restart:", r.status_code)
time.sleep(30)
left = [x for x in cache_containers() if x not in before]
log("30 s after restart, leftover cache containers:", left)
c.delete(f"/sandboxes/{r.json()['id']}")
srv.stop()
purge(dc)
for name, _ in left:
    dc.containers.get(name).remove(force=True)
