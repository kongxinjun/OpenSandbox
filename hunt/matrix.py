"""Lifecycle matrix: every operation x every lifecycle state, on Docker or Kubernetes.

Round 3 (2026-12-10). No hand-picked combinations: for each state in STATES a fresh sandbox is
driven into that state (transient states are held open: on Docker the gate
proxy holds the Engine API call, on Kubernetes the state is naturally slow or
held by the K8s API gate), then one operation from OPS is fired. Per cell:

  * the status code is one the spec documents for that operation;
  * error bodies are ErrorResponse ({code, message}) and the code is recorded;
  * whether the call blocked while the state was held (lifecycle lock);
  * GET, list (metadata filter) and the runtime (container / BatchSandbox+Pod)
    agree right after the call and again after the hold is released;
  * a 2xx has its effect (pause -> Paused, renew -> expiresAt, metadata, delete -> 404);
  * the sandbox can still be deleted and nothing is left behind.

    hunt/.venv/bin/python -m hunt.matrix --runtime docker [--states a,b] [--ops x,y] [--out f.jsonl]
    HUNT_PORT=18081 hunt/.venv/bin/python -m hunt.matrix --runtime k8s

Rows go to --out (JSONL); `--summary f.jsonl` prints the tables used in reports.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import contextlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import yaml

from hunt.common import API_KEY, ROOT, create_body, log

SPEC = yaml.safe_load((ROOT / "specs/sandbox-lifecycle.yml").read_text())
HOLD_BLOCK = float(os.environ.get("HUNT_HOLD_BLOCK", "4"))  # seconds before a call counts as blocked
EGRESS = os.environ.get("HUNT_MATRIX_EGRESS") == "1"  # every sandbox gets an egress sidecar
POLICY = {"defaultAction": "deny", "egress": [{"action": "allow", "target": "example.com"}]}


def body_for(tag, **over):
    if EGRESS:
        over.setdefault("networkPolicy", POLICY)
    return create_body(metadata={"hunt-tag": tag}, timeout=900, **over)


def documented(method: str, template: str) -> set[int]:
    op = SPEC["paths"][template][method.lower()]
    out = set()
    for k in op.get("responses", {}):
        if str(k).isdigit():
            out.add(int(k))
    return out


# op name -> (method, spec path template, request builder)
def _renew_body():
    return {"expiresAt": (datetime.now(timezone.utc) + timedelta(minutes=20)).isoformat().replace("+00:00", "Z")}


OPS = {
    "get": ("GET", "/sandboxes/{sandboxId}", None),
    "list": ("GET", "/sandboxes", None),
    "delete": ("DELETE", "/sandboxes/{sandboxId}", None),
    "pause": ("POST", "/sandboxes/{sandboxId}/pause", None),
    "resume": ("POST", "/sandboxes/{sandboxId}/resume", None),
    "renew": ("POST", "/sandboxes/{sandboxId}/renew-expiration", _renew_body),
    "metadata": ("PATCH", "/sandboxes/{sandboxId}/metadata", lambda: {"hunt-op": "set"}),
    "snapshot": ("POST", "/sandboxes/{sandboxId}/snapshots", lambda: {"name": "mx"}),
    "endpoints": ("GET", "/sandboxes/{sandboxId}/endpoints/{port}", None),
    "proxy": ("GET", "/sandboxes/{sandboxId}/proxy/{port}/{path}", None),
    "networkpolicy": ("GET", "/sandboxes/{sandboxId}/networkpolicy", None),
    "vault": ("GET", "/sandboxes/{sandboxId}/credential-vault", None),
    "execd_cmd": (None, None, None),
    "execd_file": (None, None, None),
}
# The reverse proxy route is served by the server but is not in the lifecycle spec
# (contract_diff: missing-in-spec), so only its server-generated errors are checked.
UNSPECCED = {"proxy"}

ERR_KEYS = {"code", "message"}


class Runtime:
    """Driver for one runtime: sandbox creation, state setup, runtime truth."""

    name = "?"

    def __init__(self, c: httpx.Client):
        self.c = c

    # runtime truth: a short string like "running", "paused", "exited:3", "absent"
    def truth(self, sid: str) -> str:
        raise NotImplementedError

    def leftovers(self, sid: str) -> list[str]:
        raise NotImplementedError

    proxy_execd = False  # K8s: Pod IPs are unreachable from the macOS host, go through the server

    def execd(self, sid: str) -> tuple[str, dict] | None:
        params = {"use_server_proxy": "true"} if self.proxy_execd else None
        r = self.c.get(f"/sandboxes/{sid}/endpoints/44772", params=params)
        if r.status_code != 200:
            return None
        ep = r.json()
        url = ep["endpoint"] if ep["endpoint"].startswith("http") else "http://" + ep["endpoint"]
        return url, ep.get("headers") or {}


class Held:
    """A sandbox in some state; release() lets a held transition finish."""

    def __init__(self, sid: str | None, tag: str, release=lambda: None, bg: cf.Future | None = None,
                 note: str = ""):
        self.sid, self.tag, self._release, self.bg, self.note = sid, tag, release, bg, note

    def release(self):
        self._release()
        if self.bg is not None:
            with contextlib.suppress(Exception):
                self.bg.result(timeout=180)


POOL = cf.ThreadPoolExecutor(32)


def find_by_tag(c: httpx.Client, tag: str, timeout: float = 15) -> str | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = c.get("/sandboxes", params={"metadata": f"hunt-tag={tag}", "pageSize": 50})
        if r.status_code == 200 and r.json().get("items"):
            return r.json()["items"][0]["id"]
        time.sleep(0.3)
    return None


def wait_state(c, sid, states, timeout=90):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        r = c.get(f"/sandboxes/{sid}")
        last = "<404>" if r.status_code == 404 else r.json().get("status", {}).get("state")
        if last in states:
            return last
        time.sleep(0.4)
    raise TimeoutError(f"{sid}: never reached {states}, last={last}")


def wait_execd(rt: Runtime, sid: str, timeout: float = 60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        ep = rt.execd(sid)
        if ep:
            with contextlib.suppress(httpx.HTTPError):
                if httpx.get(ep[0] + "/ping", headers=ep[1], timeout=3).status_code == 200:
                    return
        time.sleep(0.5)
    raise TimeoutError(f"{sid}: execd not ready")


# --------------------------------------------------------------------------
# Docker
# --------------------------------------------------------------------------
class DockerRT(Runtime):
    name = "docker"

    def __init__(self, c, gate, dc):
        super().__init__(c)
        self.gate, self.dc = gate, dc
        self.seed_snapshot: str | None = None

    def containers(self, sid):
        return self.dc.containers.list(all=True, filters={"label": f"opensandbox.io/id={sid}"})

    def truth(self, sid):
        cs = [x for x in self.containers(sid) if "egress" not in x.name]
        if not cs:
            return "absent" if not self.containers(sid) else "sidecar-only"
        st = cs[0].attrs["State"]
        if st.get("Paused"):
            return "paused"
        if st.get("Running"):
            return "running"
        if st.get("Status") == "created":
            return "created"
        return f"exited:{st.get('ExitCode')}"

    def leftovers(self, sid):
        out = [f"container {x.name}" for x in self.containers(sid)]
        out += [f"sidecar {x.name}" for x in self.dc.containers.list(all=True, filters={"label": f"opensandbox.io/egress-sidecar-for={sid}"})]
        out += [f"volume {v.name}" for v in self.dc.volumes.list(filters={"label": f"opensandbox.io/id={sid}"})]
        return out

    def cid(self, sid):
        cs = [x for x in self.containers(sid) if "egress" not in x.name]
        return cs[0].id if cs else "NONE"

    def create(self, tag, **over) -> str:
        body = body_for(tag, **over)
        r = self.c.post("/sandboxes", json=body)
        assert r.status_code == 202, r.text
        return r.json()["id"]

    def setup(self, state: str) -> Held:
        tag = uuid.uuid4().hex[:10]
        g, c = self.gate, self.c
        if state == "running":
            sid = self.create(tag)
            wait_execd(self, sid)
            return Held(sid, tag)
        if state == "paused":
            sid = self.create(tag)
            wait_execd(self, sid)
            assert c.post(f"/sandboxes/{sid}/pause").status_code == 202
            wait_state(c, sid, {"Paused"})
            return Held(sid, tag)
        if state in ("failed", "terminated"):
            code = 3 if state == "failed" else 0
            sid = self.create(tag, entrypoint=["sh", "-c", f"sleep 1; exit {code}"])
            wait_state(c, sid, {"Failed" if code else "Terminated"}, timeout=30)
            return Held(sid, tag)
        if state in ("pending", "restoring", "creating"):
            path = r"^/v[\d.]+/containers/create" if state == "creating" else r"^/v[\d.]+/containers/[0-9a-f]+/start$"
            if state == "restoring":
                self.seed()  # before the hold, or the seed's own start is the one held
            rule = g.add(path, method="POST", count=1)
            if state == "restoring":
                body = body_for(tag)
                body.pop("image")
                body["snapshotId"] = self.seed()
            else:
                body = body_for(tag)
            bg = POOL.submit(lambda: httpx.Client(base_url=str(c.base_url), headers=dict(c.headers), timeout=300)
                             .post("/sandboxes", json=body))
            assert rule.hit.wait(60), f"{state}: create never reached the held call"
            sid = find_by_tag(c, tag, timeout=4)
            return Held(sid, tag, lambda: g.release(rule), bg, note="" if sid else "invisible while held")
        sid = self.create(tag)
        wait_execd(self, sid)
        cid = self.cid(sid)
        bgc = httpx.Client(base_url=str(c.base_url), headers=dict(c.headers), timeout=300)
        if state == "pausing":
            rule = g.add(rf"/containers/{cid}/pause$", method="POST")
            bg = POOL.submit(lambda: bgc.post(f"/sandboxes/{sid}/pause"))
        elif state == "resuming":
            assert c.post(f"/sandboxes/{sid}/pause").status_code == 202
            wait_state(c, sid, {"Paused"})
            rule = g.add(rf"/containers/{cid}/unpause$", method="POST")
            bg = POOL.submit(lambda: bgc.post(f"/sandboxes/{sid}/resume"))
        elif state == "deleting":
            rule = g.add(rf"/containers/{cid}/kill$", method="POST")
            bg = POOL.submit(lambda: bgc.delete(f"/sandboxes/{sid}"))
        elif state == "snapshotting":
            rule = g.add(r"/commit\?", method="POST")
            bg = POOL.submit(lambda: bgc.post(f"/sandboxes/{sid}/snapshots", json={"name": "held"}))
        elif state == "expiring":
            rule = g.add(rf"/containers/{cid}/kill$", method="POST")
            soon = (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat().replace("+00:00", "Z")
            r = c.post(f"/sandboxes/{sid}/renew-expiration", json={"expiresAt": soon})
            assert r.status_code == 200, r.text
            bg = None
        else:
            raise ValueError(state)
        assert rule.hit.wait(60), f"{state}: held call never arrived"
        return Held(sid, tag, lambda: g.release(rule), bg)

    def seed(self) -> str:
        if self.seed_snapshot:
            return self.seed_snapshot
        sid = self.create("seed")
        wait_execd(self, sid)
        r = self.c.post(f"/sandboxes/{sid}/snapshots", json={"name": "seed"})
        assert r.status_code == 202, r.text
        snap = r.json()["id"]
        deadline = time.time() + 120
        while self.c.get(f"/snapshots/{snap}").json()["status"]["state"] != "Ready":
            assert time.time() < deadline
            time.sleep(0.5)
        self.c.delete(f"/sandboxes/{sid}")
        self.seed_snapshot = snap
        return snap


# --------------------------------------------------------------------------
# Kubernetes (BatchSandbox provider, controller on the host)
# --------------------------------------------------------------------------
class K8sRT(Runtime):
    name = "k8s"
    proxy_execd = True
    NS = os.environ.get("HUNT_K8S_NS", "opensandbox")

    def __init__(self, c, kubeconfig, kgate=None):
        super().__init__(c)
        self.kube = kubeconfig
        self.kgate = kgate
        self.seed_snapshot = None

    def kubectl(self, *args, check=False) -> str:
        r = subprocess.run(["kubectl", "--kubeconfig", self.kube, "-n", self.NS, *args],
                           capture_output=True, text=True, timeout=60)
        if check and r.returncode:
            raise RuntimeError(r.stderr)
        return r.stdout

    def objs(self, kind, sid):
        out = self.kubectl("get", kind, "-o", "json")
        items = json.loads(out or '{"items":[]}')["items"]
        return [i for i in items if sid in json.dumps(i.get("metadata", {}))]

    def truth(self, sid):
        bs = self.objs("batchsandboxes", sid)
        pods = self.objs("pods", sid)
        if not bs and not pods:
            return "absent"
        parts = []
        if bs:
            b = bs[0]
            parts.append("bs" + (":deleting" if b["metadata"].get("deletionTimestamp") else ""))
            ann = b["metadata"].get("annotations") or {}
            pa = [v for k, v in ann.items() if "pause" in k.lower() and len(v) < 30]
            if pa:
                parts.append("ann=" + ",".join(sorted(pa)))
        for p in pods:
            ph = p.get("status", {}).get("phase")
            parts.append(f"pod:{ph}" + (":deleting" if p["metadata"].get("deletionTimestamp") else ""))
        return " ".join(parts)

    def leftovers(self, sid):
        out = []
        for kind in ("batchsandboxes", "pods", "sandboxsnapshots", "jobs"):
            for o in self.objs(kind, sid):
                if kind == "sandboxsnapshots" and not o["metadata"].get("deletionTimestamp"):
                    continue  # snapshots outlive their sandbox by design
                out.append(f"{kind}/{o['metadata']['name']}")
        return out

    def create(self, tag, **over):
        body = body_for(tag, **over)
        r = self.c.post("/sandboxes", json=body)
        assert r.status_code == 202, r.text
        return r.json()["id"]

    def setup(self, state: str) -> Held:
        tag = uuid.uuid4().hex[:10]
        c = self.c
        bgc = httpx.Client(base_url=str(c.base_url), headers=dict(c.headers), timeout=600)
        if state == "running":
            sid = self.create(tag)
            wait_execd(self, sid, timeout=120)
            return Held(sid, tag)
        if state == "paused":
            sid = self.create(tag)
            assert c.post(f"/sandboxes/{sid}/pause").status_code == 202
            wait_state(c, sid, {"Paused"}, timeout=180)
            return Held(sid, tag)
        if state in ("failed", "terminated"):
            code = 3 if state == "failed" else 0
            body = body_for(tag,
                               entrypoint=["sh", "-c", f"sleep 8; exit {code}"])
            r = c.post("/sandboxes", json=body)
            sid = r.json().get("id") if r.status_code == 202 else find_by_tag(c, tag)
            with contextlib.suppress(TimeoutError):
                wait_state(c, sid, {"Failed", "Terminated"}, timeout=90)
            return Held(sid, tag, note=f"create={r.status_code}")
        if state in ("pending", "creating"):
            # an image that never pulls: Pending (IMAGE_PULL_FAILING) while create waits
            body = body_for(tag,
                               image={"uri": "osb-hunt-registry.invalid/none:never"})
            bg = POOL.submit(lambda: bgc.post("/sandboxes", json=body))
            sid = find_by_tag(c, tag, timeout=20)
            if state == "pending" and sid:
                # wait for create to give up (POD_READY_TIMEOUT) so only the Pending sandbox remains
                with contextlib.suppress(Exception):
                    bg.result(timeout=240)
                bg = None
            return Held(sid, tag, bg=bg)
        if state == "restoring":
            body = body_for(tag)
            body.pop("image")
            body["snapshotId"] = self.seed()
            bg = POOL.submit(lambda: bgc.post("/sandboxes", json=body))
            sid = find_by_tag(c, tag, timeout=30)
            return Held(sid, tag, bg=bg)
        sid = self.create(tag)
        if state == "pausing":
            assert c.post(f"/sandboxes/{sid}/pause").status_code == 202
            with contextlib.suppress(TimeoutError):
                wait_state(c, sid, {"Pausing"}, timeout=20)
            return Held(sid, tag)
        if state == "resuming":
            assert c.post(f"/sandboxes/{sid}/pause").status_code == 202
            wait_state(c, sid, {"Paused"}, timeout=180)
            assert c.post(f"/sandboxes/{sid}/resume").status_code == 202
            with contextlib.suppress(TimeoutError):
                wait_state(c, sid, {"Resuming"}, timeout=20)
            return Held(sid, tag)
        if state == "deleting":
            # entrypoint ignores SIGTERM, so the pod lingers for its grace period
            self.c.delete(f"/sandboxes/{sid}")
            return Held(sid, tag)
        if state == "snapshotting":
            r = c.post(f"/sandboxes/{sid}/snapshots", json={"name": "held"})
            return Held(sid, tag, note=f"snapshot={r.status_code}")
        if state == "expiring":
            soon = (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat().replace("+00:00", "Z")
            r = c.post(f"/sandboxes/{sid}/renew-expiration", json={"expiresAt": soon})
            time.sleep(3)
            return Held(sid, tag, note=f"renew={r.status_code}")
        raise ValueError(state)

    def seed(self):
        if self.seed_snapshot:
            return self.seed_snapshot
        sid = self.create("seed")
        r = self.c.post(f"/sandboxes/{sid}/snapshots", json={"name": "seed"})
        assert r.status_code == 202, r.text
        snap = r.json()["id"]
        deadline = time.time() + 300
        while self.c.get(f"/snapshots/{snap}").json()["status"]["state"] != "Ready":
            assert time.time() < deadline, "seed snapshot never Ready"
            time.sleep(1)
        self.c.delete(f"/sandboxes/{sid}")
        self.seed_snapshot = snap
        return snap


# --------------------------------------------------------------------------
STATES = ["running", "paused", "pending", "creating", "pausing", "resuming", "deleting",
          "snapshotting", "restoring", "expiring", "failed", "terminated"]


def fire(rt: Runtime, op: str, sid: str, tag: str) -> httpx.Response | dict:
    c = rt.c
    method, template, builder = OPS[op]
    if op == "list":
        return c.get("/sandboxes", params={"metadata": f"hunt-tag={tag}", "pageSize": 50})
    if op == "execd_cmd":
        ep = rt.execd(sid)
        if not ep:
            return {"status": "no-endpoint"}
        try:
            r = httpx.post(ep[0] + "/command", headers=ep[1], json={"command": "echo mx"}, timeout=15)
            return {"status": r.status_code, "ok": "mx" in r.text}
        except httpx.HTTPError as e:
            return {"status": type(e).__name__}
    if op == "execd_file":
        ep = rt.execd(sid)
        if not ep:
            return {"status": "no-endpoint"}
        try:
            meta = json.dumps({"path": "/tmp/mx.txt"})
            r = httpx.post(ep[0] + "/files/upload", headers=ep[1], timeout=15,
                           files={"metadata": ("metadata", meta, "application/json"), "file": ("f", b"mx")})
            if r.status_code >= 300:
                return {"status": r.status_code}
            d = httpx.get(ep[0] + "/files/download", params={"path": "/tmp/mx.txt"}, headers=ep[1], timeout=15)
            return {"status": d.status_code, "ok": d.content == b"mx"}
        except httpx.HTTPError as e:
            return {"status": type(e).__name__}
    path = template.replace("{sandboxId}", sid).replace("{port}", "44772").replace("{path}", "ping")
    body = builder() if builder else None
    return c.request(method, path, json=body) if body is not None else c.request(method, path)


def observe(rt: Runtime, sid: str, tag: str) -> dict:
    g = rt.c.get(f"/sandboxes/{sid}") if sid else None
    lst = rt.c.get("/sandboxes", params={"metadata": f"hunt-tag={tag}", "pageSize": 50})
    items = lst.json().get("items", []) if lst.status_code == 200 else []
    gs = None
    if g is not None:
        gs = "<404>" if g.status_code == 404 else (g.json().get("status", {}).get("state") if g.status_code == 200 else f"<{g.status_code}>")
    ls = items[0]["status"]["state"] if items else "<absent>"
    gj = g.json() if g is not None and g.status_code == 200 else {}
    return {"get": gs, "list": ls, "truth": rt.truth(sid) if sid else "?",
            "meta": (gj.get("metadata") or {}).get("hunt-op"), "expiresAt": gj.get("expiresAt")}


CONSISTENT = {  # API state -> acceptable runtime truths (prefix match)
    "docker": {"Running": ("running",), "Paused": ("paused",), "Pending": ("created",),
               "Failed": ("exited",), "Terminated": ("exited",), "<404>": ("absent",),
               "Stopping": ("running", "paused", "exited", "absent")},
}


def cell(rt: Runtime, state: str, op: str) -> dict:
    row = {"runtime": rt.name, "state": state, "op": op, "violations": []}
    v = row["violations"]
    try:
        h = rt.setup(state)
    except Exception as e:  # noqa: BLE001
        row["setup_error"] = repr(e)[:300]
        return row
    sid, tag = h.sid, h.tag
    row["sid"], row["note"] = sid, h.note
    try:
        row["before"] = observe(rt, sid, tag)
        if sid is None:
            row["code"] = "no-sid"
            h.release()
            sid = find_by_tag(rt.c, tag, timeout=10)
            row["sid"] = sid
            row["after_release"] = observe(rt, sid, tag) if sid else None
            return row
        t0 = time.time()
        fut = POOL.submit(fire, rt, op, sid, tag)
        try:
            r = fut.result(timeout=HOLD_BLOCK)
            row["blocked"] = False
        except cf.TimeoutError:
            row["blocked"] = True
            row["during_block"] = observe(rt, sid, tag)
            h.release()
            r = fut.result(timeout=300)
        row["latency"] = round(time.time() - t0, 2)
        if isinstance(r, dict):
            row["code"] = r.get("status")
            row["ok"] = r.get("ok")
        else:
            row["code"] = r.status_code
            method, template, _ = OPS[op]
            if op not in UNSPECCED and r.status_code not in documented(method, template):
                v.append(f"undocumented status {r.status_code}")
            if r.status_code >= 400:
                try:
                    j = r.json()
                    row["err"] = j.get("code") if isinstance(j, dict) else None
                    row["msg"] = (j.get("message") or "")[:160] if isinstance(j, dict) else None
                    if not isinstance(j, dict) or set(j) - {"code", "message"} or "code" not in j:
                        v.append(f"error body not ErrorResponse: {str(j)[:120]}")
                except ValueError:
                    if op not in UNSPECCED:  # proxied upstream errors pass through as-is
                        v.append(f"error body not JSON: {r.text[:120]!r}")
            elif op == "snapshot" and r.status_code == 202:
                row["snapshot_id"] = r.json().get("id")
        row["after"] = observe(rt, sid, tag)
        a = row["after"]
        if a["get"] not in ("<404>",) and a["list"] != a["get"] and not row.get("blocked"):
            v.append(f"GET {a['get']} != list {a['list']}")
        h.release()
        time.sleep(1.5)
        row["settled"] = s = observe(rt, sid, tag)
        if s["get"] != "<404>" and s["list"] != s["get"]:
            # lists are served from the same source as GET; allow one re-read for in-flight transitions
            time.sleep(2)
            s = row["settled"] = observe(rt, sid, tag)
            if s["get"] != "<404>" and s["list"] != s["get"]:
                v.append(f"settled GET {s['get']} != list {s['list']}")
        cons = CONSISTENT.get(rt.name, {}).get(s["get"])
        if cons and not s["truth"].startswith(cons):
            time.sleep(3)
            s = row["settled"] = observe(rt, sid, tag)
            cons = CONSISTENT.get(rt.name, {}).get(s["get"])
            if cons and not s["truth"].startswith(cons):
                v.append(f"API {s['get']} but runtime {s['truth']}")
        code = row.get("code")
        if isinstance(code, int) and 200 <= code < 300:
            if op == "delete" and s["get"] != "<404>":
                with contextlib.suppress(TimeoutError):
                    wait_state(rt.c, sid, {"<404>"}, timeout=60)
                if rt.c.get(f"/sandboxes/{sid}").status_code != 404:
                    v.append("delete 2xx but sandbox still exists after 60s")
            if op == "metadata" and s["get"] not in ("<404>",) and s["meta"] != "set":
                v.append(f"metadata 2xx but GET metadata hunt-op={s['meta']}")
            if op == "renew" and s["get"] not in ("<404>",):
                want = r.request.content and json.loads(r.request.content)["expiresAt"]
                got = s["expiresAt"]
                if want and got and abs(datetime.fromisoformat(want.replace("Z", "+00:00")).timestamp()
                                        - datetime.fromisoformat(got.replace("Z", "+00:00")).timestamp()) > 2:
                    v.append(f"renew 2xx {want} but GET expiresAt {got}")
            if op == "pause":
                try:
                    st = wait_state(rt.c, sid, {"Paused", "<404>", "Failed", "Terminated"}, timeout=120)
                    row["pause_end"] = st
                    if st == "<404>" and state not in ("deleting", "expiring"):
                        v.append("pause 2xx then sandbox vanished")
                except TimeoutError as e:
                    v.append(f"pause 2xx but never Paused: {e}")
            if op == "resume":
                try:
                    row["resume_end"] = wait_state(rt.c, sid, {"Running", "<404>", "Failed"}, timeout=180)
                except TimeoutError as e:
                    v.append(f"resume 2xx but never Running: {e}")
    except Exception as e:  # noqa: BLE001
        row["error"] = repr(e)[:400]
        with contextlib.suppress(Exception):
            h.release()
    finally:
        teardown(rt, row, sid, tag)
    return row


def teardown(rt: Runtime, row: dict, sid: str | None, tag: str):
    v = row["violations"]
    sids = {sid} if sid else set()
    late = find_by_tag(rt.c, tag, timeout=0.1)
    if late:
        sids.add(late)
    for s in sids:
        d = rt.c.delete(f"/sandboxes/{s}")
        row.setdefault("final_delete", []).append(d.status_code)
        if d.status_code not in (204, 404):
            v.append(f"final delete {d.status_code} {d.text[:120]}")
        deadline = time.time() + (120 if rt.name == "k8s" else 20)
        left = rt.leftovers(s)
        while left and time.time() < deadline:
            time.sleep(1)
            left = rt.leftovers(s)
        if left:
            v.append(f"leftovers after delete: {left}")
        if rt.c.get(f"/sandboxes/{s}").status_code != 404:
            v.append("GET not 404 after final delete")
    if row.get("snapshot_id"):
        with contextlib.suppress(Exception):
            deadline = time.time() + 120
            while rt.c.get(f"/snapshots/{row['snapshot_id']}").json().get("status", {}).get("state") == "Creating" \
                    and time.time() < deadline:
                time.sleep(1)
            row["snapshot_end"] = rt.c.get(f"/snapshots/{row['snapshot_id']}").json().get("status", {}).get("state")
            rt.c.delete(f"/snapshots/{row['snapshot_id']}")


def summary(path: str):
    rows = [json.loads(x) for x in open(path)]
    states = [s for s in STATES if any(r["state"] == s for r in rows)]
    ops = [o for o in OPS if any(r["op"] == o for r in rows)]
    print("| state \\ op | " + " | ".join(ops) + " |")
    print("|---" * (len(ops) + 1) + "|")
    for s in states:
        cells = []
        for o in ops:
            r = next((x for x in reversed(rows) if x["state"] == s and x["op"] == o), None)
            if r is None:
                cells.append("")
                continue
            if r.get("setup_error"):
                cells.append("setup!")
                continue
            t = str(r.get("code"))
            if r.get("err"):
                t += " " + r["err"].split("::")[-1]
            if r.get("blocked"):
                t += " (blk)"
            if r.get("violations") or r.get("error"):
                t += " ⚠"
            cells.append(t)
        print(f"| {s} | " + " | ".join(cells) + " |")
    print()
    for r in rows:
        if r.get("violations") or r.get("error") or r.get("setup_error"):
            print(f"- {r['state']} x {r['op']}: code={r.get('code')} {r.get('violations')} "
                  f"{r.get('error') or r.get('setup_error') or ''}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", default="docker", choices=["docker", "k8s"])
    ap.add_argument("--states", default=",".join(STATES))
    ap.add_argument("--ops", default=",".join(OPS))
    ap.add_argument("--out", default=None)
    ap.add_argument("--summary", default=None)
    ap.add_argument("--jobs", type=int, default=4, help="parallel cells (k8s only)")
    a = ap.parse_args()
    if a.summary:
        summary(a.summary)
        return
    out = a.out or f"/tmp/osb-hunt/matrix-{a.runtime}.jsonl"
    states, ops = a.states.split(","), a.ops.split(",")
    wlock = threading.Lock()
    with runtime(a.runtime) as rt, open(out, "a") as fh:
        def one(so):
            s, o = so
            row = cell(rt, s, o)
            with wlock:
                fh.write(json.dumps(row, default=str) + "\n")
                fh.flush()
            flag = "!!" if row.get("violations") or row.get("error") or row.get("setup_error") else "ok"
            log(f"{flag} {s:13} x {o:13} code={row.get('code')} err={row.get('err')} "
                f"blk={row.get('blocked')} {row.get('violations') or ''} {row.get('error') or row.get('setup_error') or ''}")
        cells = [(s, o) for s in states for o in ops]
        # Docker holds are matched by Engine API path, so Docker cells run one at a time.
        jobs = a.jobs if a.runtime == "k8s" else 1
        with cf.ThreadPoolExecutor(jobs) as ex:
            list(ex.map(one, cells))
    summary(out)


@contextlib.contextmanager
def runtime(name: str):
    from hunt.common import client, docker_client, purge, server
    if name == "docker":
        from hunt.gate import Gate
        gate = Gate().start()
        # HUNT_NO_PURGE=1: share the daemon with another hunt run (e.g. a soak)
        no_purge = os.environ.get("HUNT_NO_PURGE") == "1"
        if not no_purge:
            purge()
        try:
            with server(config=os.environ.get("HUNT_DOCKER_CONFIG") or ("docker-egress.toml" if EGRESS else "docker.toml"),
                        env={"DOCKER_HOST": gate.docker_host}, log="/tmp/osb-hunt/server-matrix.log"):
                c = client(300)
                rt = DockerRT(c, gate, docker_client())
                # warm the execd cache so its container does not trip the start/create holds
                warm = rt.create("warm")
                wait_execd(rt, warm)
                c.delete(f"/sandboxes/{warm}")
                yield rt
        finally:
            gate.stop()
            if not no_purge:
                purge()
    else:
        kube = os.environ.get("HUNT_KUBECONFIG", str(Path.home() / ".cache/osb-hunt/kube/kind.kubeconfig"))
        yield K8sRT(httpx.Client(base_url=f"http://127.0.0.1:{os.environ.get('HUNT_PORT', '18081')}/v1",
                                 headers={"OPEN-SANDBOX-API-KEY": API_KEY}, timeout=600), kube)


if __name__ == "__main__":
    main()
