"""Pairwise concurrent operations on one sandbox, checked against serial executions.

    hunt/.venv/bin/python -m hunt.pairs --runtime docker [--starts running,paused] [--repeat 2]
    HUNT_PORT=18081 hunt/.venv/bin/python -m hunt.pairs --runtime k8s

Every unordered pair {A, B} of mutating operations (self-pairs included) is
fired concurrently (barrier-released) on a fresh sandbox in each start state.
The oracle is empirical, no model: on other fresh sandboxes the harness runs
A;B and B;A serially and A, B alone. The concurrent run is accepted when its
settled observation (exists, state, metadata, expiresAt, snapshot outcome) is
one of those serial observations, with each call's code consistent with that
order (a refused call must be a clean 4xx ErrorResponse, never 5xx). Every
response code must be in the spec; the sandbox must delete cleanly afterwards.
"""
from __future__ import annotations

import argparse
import contextlib
import itertools
import json
import threading
import time
from datetime import datetime, timedelta, timezone

from hunt import matrix as M
from hunt.common import log

EXP = (datetime.now(timezone.utc) + timedelta(minutes=40)).replace(microsecond=0)
OPS = {
    "pause": lambda c, s: c.post(f"/sandboxes/{s}/pause"),
    "resume": lambda c, s: c.post(f"/sandboxes/{s}/resume"),
    "renew": lambda c, s: c.post(f"/sandboxes/{s}/renew-expiration",
                                 json={"expiresAt": EXP.isoformat().replace("+00:00", "Z")}),
    "meta_a": lambda c, s: c.patch(f"/sandboxes/{s}/metadata", json={"p": "a", "only-a": "1"}),
    "meta_b": lambda c, s: c.patch(f"/sandboxes/{s}/metadata", json={"p": "b", "only-a": None}),
    "snapshot": lambda c, s: c.post(f"/sandboxes/{s}/snapshots", json={"name": "pair"}),
    "delete": lambda c, s: c.delete(f"/sandboxes/{s}"),
}
TEMPLATES = {"pause": ("POST", "/sandboxes/{sandboxId}/pause"), "resume": ("POST", "/sandboxes/{sandboxId}/resume"),
             "renew": ("POST", "/sandboxes/{sandboxId}/renew-expiration"),
             "meta_a": ("PATCH", "/sandboxes/{sandboxId}/metadata"), "meta_b": ("PATCH", "/sandboxes/{sandboxId}/metadata"),
             "snapshot": ("POST", "/sandboxes/{sandboxId}/snapshots"), "delete": ("DELETE", "/sandboxes/{sandboxId}")}
STABLE = {"Running", "Paused", "<404>", "Failed", "Terminated"}


def settle(rt, sid, snaps: list[str]) -> dict:
    c = rt.c
    # K8s GET is served from the informer cache and can still say Running right
    # after a 202 pause; settle only when GET and list (live) agree twice in a row.
    time.sleep(2)
    deadline = time.time() + 240
    prev = None
    while True:
        st = M.wait_state(c, sid, STABLE, timeout=240)
        lst = c.get("/sandboxes", params={"pageSize": 200}).json().get("items", [])
        ls = next((i["status"]["state"] for i in lst if i["id"] == sid), "<404>")
        if st == ls and (st, ls) == prev or time.time() > deadline:
            break
        prev = (st, ls)
        time.sleep(1.5)
    g = c.get(f"/sandboxes/{sid}")
    j = g.json() if g.status_code == 200 else {}
    meta = {k: v for k, v in (j.get("metadata") or {}).items() if k not in ("hunt-tag",)}
    snap_states = []
    for sn in snaps:
        deadline = time.time() + 240
        while True:
            r = c.get(f"/snapshots/{sn}")
            s = r.json().get("status", {}).get("state") if r.status_code == 200 else "<404>"
            if s not in ("Creating",) or time.time() > deadline:
                break
            time.sleep(1)
        snap_states.append(s)
    exp = j.get("expiresAt")
    return {"state": st, "meta": meta, "renewed": bool(exp and exp.startswith(EXP.strftime("%Y-%m-%dT%H:%M"))),
            "snapshots": sorted(snap_states)}


def run(rt, start, seq, concurrent=False):
    h = rt.setup(start)
    sid = h.sid
    codes, snaps = {}, []
    try:
        if concurrent:
            barrier = threading.Barrier(len(seq))
            res = {}

            def go(name):
                barrier.wait()
                res[name] = OPS[name.split("#")[0]](M.httpx.Client(base_url=str(rt.c.base_url),
                                                                   headers=dict(rt.c.headers), timeout=300), sid)
            names = [f"{n}#{i}" for i, n in enumerate(seq)]
            ts = [threading.Thread(target=go, args=(n,)) for n in names]
            for t in ts:
                t.start()
            for t in ts:
                t.join(320)
            for n in names:
                codes[n] = res[n]
        else:
            for i, n in enumerate(seq):
                codes[f"{n}#{i}"] = OPS[n](rt.c, sid)
                with contextlib.suppress(TimeoutError):
                    M.wait_state(rt.c, sid, STABLE, timeout=240)
        out = {}
        for n, r in codes.items():
            out[n] = r.status_code
            if r.status_code == 202 and n.startswith("snapshot"):
                snaps.append(r.json()["id"])
        obs = settle(rt, sid, snaps)
        problems = []
        for n, r in codes.items():
            m, t = TEMPLATES[n.split("#")[0]]
            if r.status_code not in M.documented(m, t):
                problems.append(f"{n}: undocumented {r.status_code} {r.text[:150]}")
            if r.status_code >= 500:
                problems.append(f"{n}: {r.status_code} {r.text[:150]}")
            if r.status_code >= 400:
                with contextlib.suppress(ValueError):
                    j = r.json()
                    if not isinstance(j, dict) or "code" not in j:
                        problems.append(f"{n}: not ErrorResponse {r.text[:100]}")
        return {"codes": out, "obs": obs, "problems": problems, "sid": sid}
    finally:
        row = {"violations": []}
        M.teardown(rt, row, sid, h.tag)
        for sn in snaps:
            with contextlib.suppress(Exception):
                rt.c.delete(f"/snapshots/{sn}")
        if row["violations"]:
            log("teardown:", row["violations"])


def key(o):
    return json.dumps(o, sort_keys=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", default="docker", choices=["docker", "k8s"])
    ap.add_argument("--starts", default="running,paused")
    ap.add_argument("--ops", default=",".join(OPS))
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--out", default=None)
    ap.add_argument("--jobs", type=int, default=4, help="parallel pairs (k8s only)")
    a = ap.parse_args()
    out = a.out or f"/tmp/osb-hunt/pairs-{a.runtime}.jsonl"
    ops = a.ops.split(",")
    pairs = list(itertools.combinations_with_replacement(ops, 2))
    bad = 0
    import concurrent.futures as cf
    wlock = threading.Lock()
    with M.runtime(a.runtime) as rt, open(out, "a") as fh:
        single = {}
        jobs = a.jobs if a.runtime == "k8s" else 1
        with cf.ThreadPoolExecutor(jobs) as ex:
            for start in a.starts.split(","):
                for o, r in zip(ops, ex.map(lambda o: run(rt, start, [o]), ops)):
                    single[(start, o)] = r

        def one(job):
            nonlocal bad
            start, x, y = job
            refs = {"AB": run(rt, start, [x, y]), "BA": run(rt, start, [y, x]),
                    "A": single[(start, x)], "B": single[(start, y)]}
            for rep in range(a.repeat):
                if True:
                    conc = run(rt, start, [x, y], concurrent=True)
                    allowed = {key(r["obs"]) for r in refs.values()}
                    ok = key(conc["obs"]) in allowed and not conc["problems"]
                    row = {"runtime": a.runtime, "start": start, "pair": [x, y], "rep": rep, "ok": ok,
                           "concurrent": conc, "refs": {k: {"codes": v["codes"], "obs": v["obs"]} for k, v in refs.items()}}
                    with wlock:
                        fh.write(json.dumps(row, default=str) + "\n")
                        fh.flush()
                        if not ok:
                            bad += 1
                    log(f"{'ok' if ok else '!!'} {start:8} {x:8}||{y:8} codes={conc['codes']} obs={conc['obs']}"
                        + ("" if ok else f" problems={conc['problems']} refs={[r['obs'] for r in refs.values()]}"))

        todo = [(start, x, y) for start in a.starts.split(",") for x, y in pairs]
        with cf.ThreadPoolExecutor(jobs) as ex:
            list(ex.map(one, todo))
    log(f"done: {bad} failing pairs -> {out}")


if __name__ == "__main__":
    main()
