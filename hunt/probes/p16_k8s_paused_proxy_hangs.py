"""Kubernetes: a Paused (or Resuming) sandbox still resolves to its old Pod IP, so
server-proxied calls (/proxy/{port}, /networkpolicy, /credential-vault) wait for the
shared client's 180 s read timeout and answer 504; meanwhile they hold connections of
the shared proxy pool. The Docker runtime answers 409 here since #3162.

    HUNT_PORT=18081 hunt/.venv/bin/python -m hunt.probes.p16_k8s_paused_proxy_hangs [--flood 100] [--watch 90]

Part 1 (timeline): after the sandbox reports Paused, every 2 s for --watch seconds:
GET /endpoints/44772, the BatchSandbox endpoints annotation, the Pod phase, and a
proxied /ping with a 5 s client timeout.
Part 2 (impact): --flood concurrent proxied calls to the Paused sandbox, then one
proxied call to another, Running sandbox; its latency is the damage.
"""
import argparse
import asyncio
import json
import os
import subprocess
import time
from pathlib import Path

import httpx

from hunt.common import API_KEY, create_body, log

PORT = os.environ.get("HUNT_PORT", "18081")
BASE = f"http://127.0.0.1:{PORT}/v1"
KUBE = str(Path.home() / ".cache/osb-hunt/kube/kind.kubeconfig")
H = {"OPEN-SANDBOX-API-KEY": API_KEY}


def k(*a):
    return subprocess.run(["kubectl", "--kubeconfig", KUBE, "-n", "opensandbox", *a], capture_output=True, text=True).stdout


def bs_view(sid):
    items = json.loads(k("get", "batchsandboxes", "-o", "json") or '{"items":[]}')["items"]
    for b in items:
        if sid in json.dumps(b["metadata"]):
            ann = {kk: v for kk, v in (b["metadata"].get("annotations") or {}).items() if "endpoint" in kk.lower()}
            return b.get("status", {}).get("phase"), ann
    return None, {}


def pods(sid):
    items = json.loads(k("get", "pods", "-o", "json") or '{"items":[]}')["items"]
    return [(p["metadata"]["name"], p["status"].get("phase"), p["status"].get("podIP")) for p in items
            if sid in json.dumps(p["metadata"])]


def state(c, sid):
    return c.get(f"/sandboxes/{sid}").json()["status"]["state"]


def wait(c, sid, want, t=240):
    d = time.time() + t
    while time.time() < d:
        if state(c, sid) == want:
            return
        time.sleep(1)
    raise TimeoutError(want)


async def main(flood, watch):
    c = httpx.Client(base_url=BASE, headers=H, timeout=600)
    paused = c.post("/sandboxes", json=create_body(timeout=1800)).json()["id"]
    running = c.post("/sandboxes", json=create_body(timeout=1800)).json()["id"]
    try:
        wait(c, paused, "Running"); wait(c, running, "Running")
        time.sleep(3)
        t = time.time(); r = c.get(f"/sandboxes/{running}/proxy/44772/ping")
        log(f"baseline proxied ping to the running sandbox: {r.status_code} in {time.time() - t:.2f}s")
        c.post(f"/sandboxes/{paused}/pause")
        wait(c, paused, "Paused")
        t0 = time.time()
        log("--- timeline after Paused")
        while time.time() - t0 < watch:
            ep = c.get(f"/sandboxes/{paused}/endpoints/44772")
            try:
                pr = httpx.get(f"{BASE}/sandboxes/{paused}/proxy/44772/ping", headers=H, timeout=5)
                pcode = f"{pr.status_code} {pr.text[:80]}"
            except httpx.TimeoutException:
                pcode = "client timeout (5 s)"
            log(f"+{time.time() - t0:5.1f}s state={state(c, paused)} endpoints={ep.status_code} {ep.text[:70]} "
                f"| bs={bs_view(paused)} pods={pods(paused)} | proxied ping: {pcode}")
            time.sleep(2)
        log("--- timeline during Resuming / Pausing (fresh transitions)")
        for action, until in (("resume", "Running"), ("pause", "Paused")):
            c.post(f"/sandboxes/{paused}/{action}")
            t1 = time.time()
            while time.time() - t1 < 240:
                st = state(c, paused)
                ep = c.get(f"/sandboxes/{paused}/endpoints/44772")
                t2 = time.time()
                try:
                    pr = httpx.get(f"{BASE}/sandboxes/{paused}/networkpolicy", headers=H, timeout=5)
                    pcode = f"{pr.status_code} {pr.text[:70]}"
                except httpx.TimeoutException:
                    pcode = "client timeout (5 s)"
                log(f"{action} +{t2 - t1:5.1f}s state={st} endpoints={ep.status_code} {ep.text[:50]} "
                    f"bs={bs_view(paused)} pods={pods(paused)} | proxied networkpolicy: {pcode}")
                if st == until:
                    break
                time.sleep(1)
        log("--- impact")
        async with httpx.AsyncClient(base_url=BASE, headers=H, timeout=400,
                                     limits=httpx.Limits(max_connections=flood + 10)) as ac:
            hung = [asyncio.create_task(ac.get(f"/sandboxes/{paused}/networkpolicy")) for _ in range(flood)]
            await asyncio.sleep(3)
            t = time.time()
            r = await ac.get(f"/sandboxes/{running}/proxy/44772/ping")
            log(f"proxied ping to the RUNNING sandbox while {flood} calls wait on the paused one: "
                f"{r.status_code} in {time.time() - t:.1f}s")
            done = await asyncio.gather(*hung, return_exceptions=True)
            codes = {}
            for x in done:
                kk = getattr(x, "status_code", repr(x)[:40]); codes[kk] = codes.get(kk, 0) + 1
            log(f"calls to the paused sandbox: {codes} after {time.time() - t:.0f}s; sample: "
                f"{getattr(done[0], 'text', '')[:200]}")
    finally:
        for s in (paused, running):
            c.delete(f"/sandboxes/{s}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--flood", type=int, default=100)
    ap.add_argument("--watch", type=float, default=90)
    a = ap.parse_args()
    asyncio.run(main(a.flood, a.watch))
