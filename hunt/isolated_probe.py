"""Isolated sessions (OSEP-0013, bwrap) on a real Docker sandbox.

Needs the round-3 execd image (bwrap, session gate, launcher; see
execd-image/build.sh) and a sandbox image with bash and python3
(osb-hunt/jupyter:dev is used). Each check prints PASS / FAIL with evidence.

    hunt/.venv/bin/python -m hunt.isolated_probe [--only NAME ...]
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import time
import uuid

from hunt.common import server
from hunt.sbx import Execd, live_sandbox

RESULTS: list[tuple[str, bool, str]] = []
OVL = {"overlays": [{"path": "/workspace", "mode": "overlay"}]}


def report(name: str, ok: bool, detail: str = ""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}"[:1500], flush=True)


class Iso:
    def __init__(self, e: Execd):
        self.e = e

    def create(self, **body) -> str:
        r = self.e.c.post("/v1/isolated/session", json={**OVL, **body})
        assert r.status_code == 201, (r.status_code, r.text)
        return r.json()["session_id"]

    def run(self, sid: str, code: str, **kw) -> list[dict]:
        return self.e.sse(f"/v1/isolated/session/{sid}/run", {"code": code, **kw})

    def out(self, sid: str, code: str, **kw) -> str:
        return Execd.text(self.run(sid, code, **kw))

    def delete(self, sid: str) -> int:
        return self.e.c.delete(f"/v1/isolated/session/{sid}").status_code

    def outside(self, cmd: str) -> str:
        return Execd.text(self.e.run(cmd)) + Execd.text(self.e.run(cmd), "stderr")[:0]


def exit_code(events) -> int | None:
    for ev in events:
        if ev.get("type") == "execution_complete":
            return ev.get("exit_code")
        if ev.get("type") == "error":
            return ev.get("error", {}).get("evalue") or -1
    return None


def t_overlay_isolation(iso: Iso):
    sid = iso.create()
    iso.out(sid, "mkdir -p /workspace && echo inside > /workspace/ovl.txt && echo tmp > /tmp/iso_tmp.txt")
    seen_in = iso.out(sid, "cat /workspace/ovl.txt /tmp/iso_tmp.txt")
    outside = iso.outside("ls /workspace/ovl.txt /tmp/iso_tmp.txt 2>&1 | wc -l; cat /workspace/ovl.txt 2>/dev/null")
    info = iso.e.c.get(f"/v1/isolated/session/{sid}/files/info", params={"path": "/workspace/ovl.txt"})
    dl = iso.e.c.get(f"/v1/isolated/session/{sid}/files/download", params={"path": "/workspace/ovl.txt"})
    # Isolated stdout events carry lines without their line ending (unlike
    # /command and /session); compare ignoring that, reported separately.
    report("line_endings_preserved", seen_in == "inside\ntmp\n", repr(seen_in))
    ok = seen_in.replace("\n", "") == "insidetmp" and "inside" not in outside and dl.status_code == 200 and dl.text == "inside\n"
    report("overlay_isolation", ok, f"in={seen_in!r} outside={outside!r} info={info.status_code} dl={dl.status_code}:{dl.text!r}")
    iso.delete(sid)


def t_output_fidelity(iso: Iso):
    """/command and /session keep line endings and blank lines (#2033, #2318)."""
    sid = iso.create()
    want = "a\n\nb\r\nc"
    ev = iso.run(sid, "printf 'a\\n\\nb\\r\\nc'")
    texts = [e.get("text") for e in ev if e.get("type") == "stdout"]
    report("output_fidelity_like_session", "".join(texts) == want,
           f"events={texts!r} joined={''.join(texts)!r} want={want!r}")
    iso.delete(sid)


def t_env_passthrough(iso: Iso):
    sid = iso.create()
    env = iso.out(sid, "env | grep -E '^(HUNT_|EXECD_|JUPYTER_)' | sort")
    leaked = [l for l in env.splitlines() if l.startswith(("HUNT_SECRET_TOKEN", "HUNT_API_KEY", "EXECD_ACCESS", "JUPYTER_TOKEN"))]
    report("env_passthrough_strict_hides_secrets", not leaked, f"session env={env!r}")
    over = iso.out(sid, "echo $HUNT_PLAIN:$X", envs={"X": "from-run", "HUNT_PLAIN": "override"})
    report("run_envs_override", over.strip() == "override:from-run", repr(over))
    iso.delete(sid)


def t_concurrent_runs(iso: Iso):
    sid = iso.create()
    def one(i):
        return i, iso.out(sid, f"for j in 1 2 3; do echo r{i}-$j; sleep 0.05; done")
    with cf.ThreadPoolExecutor(8) as ex:
        res = list(ex.map(one, range(8)))
    bad = [(i, o) for i, o in res if o.replace("\n", "") != "".join(f"r{i}-{j}" for j in (1, 2, 3))]
    report("concurrent_runs_same_session", not bad, f"bad={bad[:3]}")
    iso.delete(sid)


def t_background_and_logs(iso: Iso):
    sid = iso.create()
    r = iso.e.c.post(f"/v1/isolated/session/{sid}/run",
                     json={"code": "for i in $(seq 1 5000); do echo line$i; done; exit 7", "background": True})
    if r.status_code != 202:
        report("background_run", False, f"{r.status_code} {r.text}")
        return
    rid = r.json()["run_id"]
    st = {}
    for _ in range(100):
        st = iso.e.c.get(f"/v1/isolated/session/{sid}/runs/{rid}").json()
        if not st.get("running"):
            break
        time.sleep(0.1)
    full = iso.e.c.get(f"/v1/isolated/session/{sid}/runs/{rid}/logs")
    want = "".join(f"line{i}\n" for i in range(1, 5001))
    cur = int(full.headers.get("EXECD-ISOLATED-TAIL-CURSOR", "-1"))
    tail = iso.e.c.get(f"/v1/isolated/session/{sid}/runs/{rid}/logs", params={"cursor": 100})
    past = iso.e.c.get(f"/v1/isolated/session/{sid}/runs/{rid}/logs", params={"cursor": 10**9})
    neg = iso.e.c.get(f"/v1/isolated/session/{sid}/runs/{rid}/logs", params={"cursor": -5})
    ok = (st.get("exit_code") == 7 and full.text == want and cur == len(want) and tail.text == want[100:]
          and past.status_code < 500 and neg.status_code < 500)
    report("background_run_logs", ok, f"status={st} len={len(full.text)} cursor={cur} tail_ok={tail.text == want[100:]} "
                                      f"past={past.status_code}:{past.text[:60]!r} neg={neg.status_code}:{neg.text[:80]!r}")
    iso.delete(sid)


def t_timeout_kills(iso: Iso):
    sid = iso.create()
    t0 = time.time()
    ev = iso.run(sid, "sleep 300 & sleep 301; echo never", timeout_seconds=2)
    dt = time.time() - t0
    time.sleep(1)
    ps = iso.outside("ps -eo args | grep -c '[s]leep 30[01]'")
    report("timeout_kills_process_tree", dt < 10 and ps.strip() == "0",
           f"dt={dt:.1f}s leftover_sleep={ps.strip()} tail={[e.get('type') for e in ev][-3:]}")
    iso.delete(sid)


def t_delete_while_running(iso: Iso):
    sid = iso.create()
    with cf.ThreadPoolExecutor(1) as ex:
        fut = ex.submit(iso.run, sid, "sleep 600; echo never")
        time.sleep(1.5)
        d = iso.delete(sid)
        try:
            ev = fut.result(timeout=20)
            ended = True
        except cf.TimeoutError:
            ev, ended = [], False
    time.sleep(1)
    ps = iso.outside("ps -eo args | grep -c '[s]leep 600'")
    g = iso.e.c.get(f"/v1/isolated/session/{sid}")
    report("delete_while_running", d == 200 and ended and ps.strip() == "0" and g.status_code == 404,
           f"delete={d} stream_ended={ended} leftover={ps.strip()} get_after={g.status_code} events={[e.get('type') for e in ev][-3:]}")


def t_idle_gc(iso: Iso):
    sid = iso.create(idle_timeout_seconds=2)
    iso.out(sid, "echo hi")
    states = []
    for _ in range(150):  # the GC ticker runs every 60 s
        g = iso.e.c.get(f"/v1/isolated/session/{sid}")
        states.append((g.status_code, (g.json() if g.status_code == 200 else {}).get("status")))
        if g.status_code == 404:
            break
        time.sleep(0.5)
    r = iso.e.c.post(f"/v1/isolated/session/{sid}/run", json={"code": "echo late"})
    report("idle_gc", states[-1][0] == 404 and r.status_code == 404, f"states={states[:2]}..{states[-1]} run_after={r.status_code}")


def t_bad_ids(iso: Iso):
    codes = {}
    for sid in ("not-a-uuid", str(uuid.uuid4()), "../../etc", "%00"):
        codes[sid] = (iso.e.c.get(f"/v1/isolated/session/{sid}").status_code,
                      iso.e.c.post(f"/v1/isolated/session/{sid}/run", json={"code": "id"}).status_code,
                      iso.e.c.delete(f"/v1/isolated/session/{sid}").status_code)
    bad = {k: v for k, v in codes.items() if any(c >= 500 for c in v)}
    report("unknown_session_ids", not bad, f"{codes}")


def t_files_escape(iso: Iso):
    sid = iso.create()
    iso.out(sid, "mkdir -p /workspace && ln -sf /etc/hostname /workspace/link && echo ok")
    res = {}
    for p in ("/workspace/../etc/hostname", "/etc/hostname", "workspace/x", "/workspace/link"):
        r = iso.e.c.get(f"/v1/isolated/session/{sid}/files/download", params={"path": p})
        res[p] = (r.status_code, r.text[:40])
    report("files_api_paths", all(c < 500 for c, _ in res.values()), f"{res}")
    iso.delete(sid)


def t_many_sessions(iso: Iso):
    def one(i):
        sid = iso.create()
        o = iso.out(sid, f"echo s{i}")
        return sid, o
    with cf.ThreadPoolExecutor(16) as ex:
        res = list(ex.map(one, range(32)))
    bad = [o for _, o in res if not o.startswith("s")]
    lst = iso.e.c.get("/v1/isolated/sessions").json()
    n_listed = len(lst.get("sessions", lst) if isinstance(lst, dict) else lst)
    with cf.ThreadPoolExecutor(16) as ex:
        dels = list(ex.map(lambda r: iso.delete(r[0]), res))
    time.sleep(1)
    left = iso.outside("ps -eo args | grep -c '[b]wrap'; ls /var/lib/execd/isolation 2>/dev/null | wc -l; grep -c /var/lib/execd/isolation /proc/mounts")
    report("many_sessions_cleanup", not bad and all(d == 200 for d in dels),
           f"listed={n_listed} bad={bad[:3]} deletes={set(dels)} bwrap/dirs/mounts after={left.split()}")


CHECKS = [t_overlay_isolation, t_output_fidelity, t_env_passthrough, t_concurrent_runs, t_background_and_logs, t_timeout_kills,
          t_delete_while_running, t_idle_gc, t_bad_ids, t_files_escape, t_many_sessions]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args()
    with server():
        with live_sandbox(image={"uri": "osb-hunt/jupyter:dev"}, entrypoint=["sleep", "3600"],
                          env={"HUNT_SECRET_TOKEN": "s3cret", "HUNT_API_KEY": "k", "HUNT_PLAIN": "plain"},
                          extensions={"bootstrap.execd.isolation": "enable"}) as s:
            iso = Iso(Execd(s.execd, s.headers))
            caps = iso.e.c.get("/v1/isolated/capabilities").json()
            report("capabilities", caps.get("available") is True, str(caps)[:300])
            for chk in CHECKS:
                if args.only and chk.__name__[2:] not in args.only:
                    continue
                try:
                    chk(iso)
                except Exception as ex:  # a crashing check is itself a finding candidate
                    report(chk.__name__[2:], False, f"exception {type(ex).__name__}: {ex}")
    print(f"\n{sum(ok for _, ok, _ in RESULTS)}/{len(RESULTS)} passed")


if __name__ == "__main__":
    main()
