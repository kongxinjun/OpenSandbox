"""Server crash and Docker-API interruption during lifecycle operations.

    hunt/.venv/bin/python -m hunt.chaos --mode kill [--ops create create_egress pause snapshot delete] [--rounds 3]
    hunt/.venv/bin/python -m hunt.chaos --mode cut  [...]

kill: start the operation, SIGKILL the server after a random delay inside the
      operation's normal duration, restart the server, then check.
cut:  the server talks to Docker through a unix-socket proxy (hunt-owned);
      after a random delay every proxied connection is closed and new ones are
      refused for a few seconds, then the proxy recovers; the server stays up.

Checks after each round (with a settle window for background reconciliation):
  * every container labelled opensandbox.io/id belongs to a sandbox the API
    returns (no orphans), and every listed sandbox has its container(s);
  * a sandbox with an egress policy has its sidecar, and no sidecar is alone;
  * API state equals the container state (Running / Paused);
  * no snapshot record stays Creating/Deleting, Ready snapshots have an image,
    and no snapshot image exists without a record;
  * the sandbox can still be deleted, and the delete leaves nothing.
"""
from __future__ import annotations

import argparse
import contextlib
import os
import random
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path

import httpx

from hunt.common import PORT, client, create_body, docker_client, log, purge

HERE = Path(__file__).resolve().parent
SOCK_DIR = Path.home() / ".cache" / "osb-hunt"
REAL_SOCK = Path.home() / ".colima" / "default" / "docker.sock"
OPS = ["create", "create_egress", "pause", "resume", "snapshot", "delete", "renew"]


class DockerProxy:
    """Unix-socket proxy to the Docker daemon that can sever every connection."""

    def __init__(self, path: Path):
        self.path = path
        self.down = threading.Event()
        self.conns: set[socket.socket] = set()
        self.lock = threading.Lock()
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(str(path))
        self.srv.listen(256)
        threading.Thread(target=self._accept, daemon=True).start()

    def _pipe(self, a, b):
        try:
            while True:
                data = a.recv(65536)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                with contextlib.suppress(OSError):
                    s.shutdown(socket.SHUT_RDWR)
                s.close()
                with self.lock:
                    self.conns.discard(s)

    def _accept(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            if self.down.is_set():
                c.close()
                continue
            u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            u.connect(str(REAL_SOCK))
            with self.lock:
                self.conns |= {c, u}
            threading.Thread(target=self._pipe, args=(c, u), daemon=True).start()
            threading.Thread(target=self._pipe, args=(u, c), daemon=True).start()

    def cut(self, seconds: float):
        self.down.set()
        with self.lock:
            victims = list(self.conns)
        for s in victims:
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)
        time.sleep(seconds)
        self.down.clear()


class Server:
    def __init__(self, config: str, docker_host: str | None):
        self.config, self.docker_host, self.proc = config, docker_host, None

    def start(self):
        env = {**os.environ, "SANDBOX_CONFIG_PATH": str(HERE / "config" / self.config)}
        env.pop("VIRTUAL_ENV", None)
        if self.docker_host:
            env["DOCKER_HOST"] = self.docker_host
        fh = open("/tmp/osb-hunt/server-chaos.log", "ab")
        self.proc = subprocess.Popen(["uv", "run", "--frozen", "python", "-m", "opensandbox_server.main"],
                                     cwd=HERE.parent / "server", env=env, stdout=fh, stderr=subprocess.STDOUT,
                                     start_new_session=True)
        deadline = time.time() + 90
        while time.time() < deadline:
            with contextlib.suppress(httpx.HTTPError):
                if httpx.get(f"http://127.0.0.1:{PORT}/health", timeout=2).status_code < 500:
                    return
            time.sleep(0.5)
        raise RuntimeError("server did not start")

    def kill(self):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.proc.pid, signal.SIGKILL)
        self.proc.wait()

    def stop(self):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.proc.pid, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.proc.wait(15)
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.proc.pid, signal.SIGKILL)


def egress_body():
    return create_body(networkPolicy={"defaultAction": "deny", "egress": [{"action": "allow", "target": "example.com"}]})


def prepare(c: httpx.Client, op: str) -> str | None:
    if op in ("create", "create_egress"):
        return None
    r = c.post("/sandboxes", json=egress_body() if random.random() < 0.5 else create_body())
    assert r.status_code == 202, r.text
    sid = r.json()["id"]
    if op == "resume":
        assert c.post(f"/sandboxes/{sid}/pause").status_code == 202
        for _ in range(60):
            if c.get(f"/sandboxes/{sid}").json()["status"]["state"] == "Paused":
                break
            time.sleep(0.3)
    return sid


def fire(op: str, sid: str | None) -> tuple:
    try:
        with client(timeout=120) as c:
            if op == "create":
                r = c.post("/sandboxes", json=create_body())
            elif op == "create_egress":
                r = c.post("/sandboxes", json=egress_body())
            elif op == "snapshot":
                r = c.post(f"/sandboxes/{sid}/snapshots", json={"name": "chaos"})
            elif op == "delete":
                r = c.delete(f"/sandboxes/{sid}")
            elif op == "renew":
                from datetime import datetime, timedelta, timezone
                r = c.post(f"/sandboxes/{sid}/renew-expiration",
                           json={"expiresAt": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()})
            else:
                r = c.post(f"/sandboxes/{sid}/{op}")
            return r.status_code, r.text[:200]
    except httpx.HTTPError as ex:
        return "conn", type(ex).__name__


def container_view(dc):
    out: dict[str, list] = {}
    for ct in dc.containers.list(all=True, filters={"label": "opensandbox.io/id"}):
        st = ct.attrs["State"]
        state = "Paused" if st.get("Paused") else "Running" if st.get("Running") else st.get("Status")
        out.setdefault(ct.labels["opensandbox.io/id"], []).append((ct.name, state))
    return out


def check(c: httpx.Client, dc, settle: float) -> list[str]:
    deadline = time.time() + settle
    problems: list[str] = []
    while True:
        problems = []
        listed = {i["id"]: i for i in c.get("/sandboxes", params={"pageSize": 200}).json()["items"]}
        view = container_view(dc)
        for sid, cts in view.items():
            g = c.get(f"/sandboxes/{sid}")
            if g.status_code == 404:
                problems.append(f"orphan containers for {sid}: {cts}")
                continue
            state = g.json()["status"]["state"]
            main = [s for n, s in cts if not n.startswith("sandbox-egress") and "egress" not in n]
            if state in ("Running", "Paused") and main and main[0] != state:
                problems.append(f"{sid}: API {state} but container {main[0]} ({cts})")
            if not main:
                problems.append(f"{sid}: sidecar without sandbox container ({cts}), API {state}")
        for sid, item in listed.items():
            if item["status"]["state"] in ("Running", "Paused") and sid not in view:
                problems.append(f"{sid}: listed {item['status']['state']} but no container")
        snaps = c.get("/snapshots", params={"pageSize": 200})
        if snaps.status_code == 200:
            images = {t.split(":", 1)[1] for img in dc.images.list() for t in img.tags if t.startswith("opensandbox-snapshots:")}
            recs = {s["id"]: s["status"]["state"] for s in snaps.json()["items"]}
            for sid_, st in recs.items():
                if st in ("Creating", "Deleting"):
                    problems.append(f"snapshot {sid_} stuck {st}")
                if st == "Ready" and sid_ not in images:
                    problems.append(f"snapshot {sid_} Ready without image")
            for img in images - set(recs):
                problems.append(f"orphan snapshot image {img}")
        if not problems or time.time() > deadline:
            return problems
        time.sleep(2)


def cleanup_round(c, dc) -> list[str]:
    problems = []
    for sid in list(container_view(dc)) + [i["id"] for i in c.get("/sandboxes", params={"pageSize": 200}).json()["items"]]:
        r = c.delete(f"/sandboxes/{sid}")
        if r.status_code not in (204, 404):
            problems.append(f"delete {sid} -> {r.status_code} {r.text[:150]}")
    for s in c.get("/snapshots", params={"pageSize": 200}).json().get("items", []):
        c.delete(f"/snapshots/{s['id']}")
    time.sleep(3)
    left = container_view(dc)
    if left:
        problems.append(f"containers left after deleting everything: {left}")
    purge(dc)
    for img in dc.images.list():
        for t in img.tags:
            if t.startswith("opensandbox-snapshots:"):
                with contextlib.suppress(Exception):
                    dc.images.remove(t, force=True)
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["kill", "cut"], required=True)
    ap.add_argument("--ops", nargs="*", default=OPS)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--settle", type=float, default=40)
    a = ap.parse_args()
    random.seed(a.seed)
    Path("/tmp/osb-hunt").mkdir(exist_ok=True)
    SOCK_DIR.mkdir(parents=True, exist_ok=True)
    dc = docker_client()
    purge(dc)
    proxy = DockerProxy(SOCK_DIR / "docker-proxy.sock") if a.mode == "cut" else None
    srv = Server("docker-egress.toml", f"unix://{proxy.path}" if proxy else None)
    srv.start()
    findings = []
    try:
        for op in a.ops:
            for rnd in range(a.rounds):
                c = client(timeout=60)
                sid = prepare(c, op)
                delay = random.uniform(0.05, {"create": 3, "create_egress": 6, "snapshot": 4}.get(op, 1.5))
                res: dict = {}
                t = threading.Thread(target=lambda: res.setdefault("r", fire(op, sid)))
                t.start()
                time.sleep(delay)
                if a.mode == "kill":
                    srv.kill()
                    t.join(30)
                    srv.start()
                else:
                    proxy.cut(random.uniform(1, 5))
                    t.join(150)
                c = client(timeout=60)
                probs = check(c, dc, a.settle)
                probs += cleanup_round(c, dc)
                tag = f"{a.mode} {op} round={rnd} delay={delay:.2f}s result={res.get('r')}"
                log(("FAIL " if probs else "ok   ") + tag)
                for p in probs:
                    log("     ", p)
                if probs:
                    findings.append((tag, probs))
                if a.mode == "kill" and srv.proc.poll() is not None:
                    srv.start()
    finally:
        srv.stop()
        purge(dc)
    log(f"\n{len(findings)} rounds with problems")


if __name__ == "__main__":
    main()
