"""Live sandbox helpers shared by the round-3 probes.

`live_sandbox()` creates a sandbox through the real server, waits for Running,
and yields a `Sbx` with the execd base URL and headers (host port, no proxy),
deleting it on exit. `Execd` is a small client for execd's SSE routes.
"""
from __future__ import annotations

import contextlib
import json
import time
from dataclasses import dataclass, field

import httpx

from hunt.common import client, create_body, wait_state


@dataclass
class Sbx:
    id: str
    execd: str
    headers: dict = field(default_factory=dict)
    body: dict = field(default_factory=dict)

    def endpoint(self, port: int) -> tuple[str, dict]:
        with client() as c:
            ep = c.get(f"/sandboxes/{self.id}/endpoints/{port}").json()
        url = ep["endpoint"] if ep["endpoint"].startswith("http") else "http://" + ep["endpoint"]
        return url, ep.get("headers") or {}


def endpoint_of(c: httpx.Client, sid: str, port: int = 44772) -> tuple[str, dict]:
    ep = c.get(f"/sandboxes/{sid}/endpoints/{port}").json()
    url = ep["endpoint"] if ep["endpoint"].startswith("http") else "http://" + ep["endpoint"]
    return url, ep.get("headers") or {}


def wait_execd(url: str, headers: dict, timeout: float = 60) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with contextlib.suppress(httpx.HTTPError):
            if httpx.get(url + "/ping", headers=headers, timeout=3).status_code == 200:
                return
        time.sleep(0.5)
    raise TimeoutError(f"execd at {url} not ready")


@contextlib.contextmanager
def live_sandbox(keep: bool = False, **over):
    body = create_body(**over)
    with client() as c:
        r = c.post("/sandboxes", json=body)
        if r.status_code != 202:
            raise RuntimeError(f"create {r.status_code}: {r.text[:500]}")
        sid = r.json()["id"]
        try:
            wait_state(c, sid, {"Running"}, timeout=180)
            url, hdr = endpoint_of(c, sid)
            wait_execd(url, hdr)
            yield Sbx(sid, url, hdr, body)
        finally:
            if not keep:
                c.delete(f"/sandboxes/{sid}")


class Execd:
    def __init__(self, base: str, headers: dict | None = None, timeout: float = 120):
        self.base = base
        self.c = httpx.Client(base_url=base, headers=headers or {}, timeout=timeout)

    def sse(self, path: str, body: dict | None, method: str = "POST") -> list[dict]:
        events: list[dict] = []
        with self.c.stream(method, path, json=body) as r:
            if r.status_code != 200 or "event-stream" not in r.headers.get("content-type", "") and \
                    "json" in r.headers.get("content-type", ""):
                return [{"type": "_http", "status": r.status_code, "body": r.read().decode(errors="replace")}]
            for line in r.iter_lines():
                line = line.strip()
                if not line:
                    continue
                if line.startswith("data:"):
                    line = line[5:].strip()
                with contextlib.suppress(json.JSONDecodeError):
                    events.append(json.loads(line))
        return events

    @staticmethod
    def text(events, kind="stdout") -> str:
        return "".join(e.get("text", "") for e in events if e.get("type") == kind)

    def run(self, cmd: str, **kw) -> list[dict]:
        return self.sse("/command", {"command": cmd, **kw})

    def close(self):
        self.c.close()
