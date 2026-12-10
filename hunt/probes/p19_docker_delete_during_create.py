"""Docker: a sandbox deleted while its create is still running makes the create
answer 500 (SANDBOX_START_FAILED / SANDBOX_EXECD_DISTRIBUTION_FAILED) after the
DELETE already answered 204. The Kubernetes runtime answers 409 here since #3118.

    HUNT_PORT=18083 hunt/.venv/bin/python -m hunt.probes.p19_docker_delete_during_create

The sandbox is visible to GET/list as soon as its container exists; the gate holds
the create at one Engine API call (the execd archive copy, then container start),
the probe deletes the sandbox it finds by metadata, releases the hold, and records
both answers plus anything left on the daemon. Found by the soak (6 of ~100 creates
in the first minute, workers delete random listed sandboxes).
"""
import os
import time
from datetime import datetime, timedelta, timezone

import httpx

from hunt.common import client, create_body, docker_client, log, server
from hunt.gate import Gate

POINTS = {
    "copy execd archive": ("PUT", r"^/v[\d.]+/containers/[0-9a-f]+/archive"),
    "start container": ("POST", r"^/v[\d.]+/containers/[0-9a-f]+/start$"),
}

gate = Gate(path="/tmp/osb-hunt/gate-p19.sock").start()
dc = docker_client()
try:
    with server(config=os.environ.get("HUNT_P19_CONFIG", "docker-alt.toml"), env={"DOCKER_HOST": gate.docker_host},
                log="/tmp/osb-hunt/server-p19.log"):
        c = client(300)
        warm = c.post("/sandboxes", json=create_body()).json()["id"]  # fills the execd cache
        time.sleep(2)
        c.delete(f"/sandboxes/{warm}")
        for name, (method, path) in POINTS.items():
            tag = f"p19-{int(time.time())}"
            rule = gate.add(path, method=method, count=1)
            fut = __import__("concurrent.futures").futures.ThreadPoolExecutor(1).submit(
                lambda: httpx.Client(base_url=str(c.base_url), headers=dict(c.headers), timeout=300)
                .post("/sandboxes", json=create_body(metadata={"p19": tag})))
            assert rule.hit.wait(60)
            items = c.get("/sandboxes", params={"metadata": f"p19={tag}"}).json()["items"]
            sid = items[0]["id"]
            log(f"[{name}] held; listed as {items[0]['status']['state']}")
            # in the background: with create holding the sandbox's lifecycle lock, DELETE waits for it
            dfut = __import__("concurrent.futures").futures.ThreadPoolExecutor(1).submit(
                lambda: httpx.Client(base_url=str(c.base_url), headers=dict(c.headers), timeout=300)
                .delete(f"/sandboxes/{sid}"))
            time.sleep(1)
            gate.release(rule)
            d = dfut.result(120)
            log(f"[{name}] DELETE -> {d.status_code} {d.text[:120]}")
            r = fut.result(120)
            log(f"[{name}] create -> {r.status_code} {r.text[:300]}")
            time.sleep(2)
            left = [x.name for x in dc.containers.list(all=True, filters={"label": f"opensandbox.io/id={sid}"})]
            left += [x.name for x in dc.containers.list(all=True, filters={"label": f"opensandbox.io/egress-sidecar-for={sid}"})]
            log(f"[{name}] GET -> {c.get(f'/sandboxes/{sid}').status_code}; containers left: {left}")
        # renew while create holds at container start: create must not undo it
        tag = f"p19r-{int(time.time())}"
        rule = gate.add(POINTS["start container"][1], method="POST", count=1)
        fut = __import__("concurrent.futures").futures.ThreadPoolExecutor(1).submit(
            lambda: httpx.Client(base_url=str(c.base_url), headers=dict(c.headers), timeout=300)
            .post("/sandboxes", json=create_body(metadata={"p19": tag}, timeout=60)))
        assert rule.hit.wait(60)
        sid = c.get("/sandboxes", params={"metadata": f"p19={tag}"}).json()["items"][0]["id"]
        want = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
        rr = __import__("concurrent.futures").futures.ThreadPoolExecutor(1).submit(
            lambda: c.post(f"/sandboxes/{sid}/renew-expiration", json={"expiresAt": want}))
        time.sleep(1)
        gate.release(rule)
        log(f"[renew] create -> {fut.result(120).status_code}; renew -> {rr.result(120).status_code} (asked {want})")
        log(f"[renew] GET expiresAt right after create: {c.get(f'/sandboxes/{sid}').json().get('expiresAt')}")
        time.sleep(75)
        g = c.get(f"/sandboxes/{sid}")
        log(f"[renew] 75 s later (original timeout was 60 s): GET -> {g.status_code} {g.json().get('expiresAt') if g.status_code == 200 else ''}")
        c.delete(f"/sandboxes/{sid}")
finally:
    gate.stop()
