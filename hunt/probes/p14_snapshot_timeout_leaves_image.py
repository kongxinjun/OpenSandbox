"""Docker snapshot vs. the server's Docker API timeout (regression check, no bug).

Hypothesis: when `docker commit` outlives the API timeout, the snapshot is
recorded Failed but the daemon finishes the commit, leaving the image.
Result on Docker 29.5 (2026-12-01): the daemon cancels the commit when the
client disconnects, so no image is left and the source keeps running. The
leak only happens when the commit succeeds and the image inspect right after
it fails (fault_sweep --op snapshot, k=10); deleting the Failed record then
removes the image.

Uses config/docker-short-timeout.toml (api_timeout = 5) and a sandbox with
~1.5 GiB written to its root filesystem so the commit takes longer than 5 s.

    hunt/.venv/bin/python -m hunt.probes.p14_snapshot_timeout_leaves_image
"""
import time

from hunt.common import client, create_body, docker_client, log, server, wait_state
from hunt.sbx import Execd, endpoint_of, wait_execd

with server("docker-short-timeout.toml"):
    c = client(timeout=300)
    dc = docker_client()
    sid = c.post("/sandboxes", json=create_body(resourceLimits={"cpu": "1", "memory": "512Mi"})).json()["id"]
    wait_state(c, sid, {"Running"})
    url, hdr = endpoint_of(c, sid)
    wait_execd(url, hdr)
    e = Execd(url, hdr, timeout=600)
    t0 = time.time()
    e.run("dd if=/dev/urandom of=/root/blob bs=1M count=1536 2>&1 | tail -1; sync", timeout=600000)
    log(f"wrote 1.5 GiB in {time.time() - t0:.0f}s")
    t0 = time.time()
    snap = c.post(f"/sandboxes/{sid}/snapshots", json={"name": "p14"}).json()
    snap_id = snap["id"]
    state = None
    for _ in range(600):
        s = c.get(f"/snapshots/{snap_id}").json()
        state = s["status"]["state"]
        if state not in ("Creating", "Pending"):
            break
        time.sleep(0.5)
    log(f"snapshot {snap_id}: {state} after {time.time() - t0:.0f}s, reason={s['status'].get('reason')}, image={s.get('image')}")
    for i in range(60):
        imgs = [t for img in dc.images.list() for t in img.tags if t == f"opensandbox-snapshots:{snap_id}"]
        if imgs:
            break
        time.sleep(2)
    log(f"image for the {state} snapshot after {time.time() - t0:.0f}s: {imgs}",
        f"size={dc.images.get(imgs[0]).attrs['Size'] / 2**30:.2f} GiB" if imgs else "")
    log("sandbox after:", c.get(f"/sandboxes/{sid}").json()["status"]["state"],
        "container paused:", dc.containers.list(filters={"label": f"opensandbox.io/id={sid}"})[0].attrs["State"]["Paused"])
    d = c.delete(f"/snapshots/{snap_id}")
    still = [t for img in dc.images.list() for t in img.tags if t == f"opensandbox-snapshots:{snap_id}"]
    log(f"DELETE failed snapshot -> {d.status_code}; image left afterwards: {still}")
    c.delete(f"/sandboxes/{sid}")
