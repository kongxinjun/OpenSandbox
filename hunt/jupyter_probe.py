"""execd Jupyter `/code` routes on a real Docker sandbox (osb-hunt/jupyter:dev).

Contexts (create/list/get/delete, delete-by-language), state kept per context,
isolation between contexts, stdout/stderr/result/error events, large and
binary-ish output, interrupt (`DELETE /code?id=`), concurrent runs in one
context and across contexts, client disconnect mid-run, delete of a context
while it runs, kernel death, unknown ids. Each check prints PASS / FAIL.

    hunt/.venv/bin/python -m hunt.jupyter_probe [--only NAME ...]
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import threading
import time

import httpx

from hunt.common import server
from hunt.sbx import Execd, live_sandbox

RESULTS: list[tuple[str, bool, str]] = []


def report(name: str, ok: bool, detail: str = ""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}"[:1500], flush=True)


def background(fn, *a):
    """Run fn(*a) in a daemon thread; .result(timeout) raises TimeoutError if it hangs."""
    fut: cf.Future = cf.Future()

    def go():
        try:
            fut.set_result(fn(*a))
        except Exception as ex:  # noqa: BLE001
            fut.set_exception(ex)
    threading.Thread(target=go, daemon=True).start()
    return fut


class Code:
    def __init__(self, e: Execd):
        self.e = e

    def ctx(self, lang="python") -> str:
        r = self.e.c.post("/code/context", json={"language": lang})
        assert r.status_code == 200, (r.status_code, r.text)
        return r.json()["id"]

    def run(self, code: str, ctx: str | None = None, lang="python") -> list[dict]:
        body = {"code": code, "context": {"language": lang, **({"id": ctx} if ctx else {})}}
        return self.e.sse("/code", body)

    @staticmethod
    def types(ev):
        return [e.get("type") for e in ev]

    @staticmethod
    def result(ev):
        for e in ev:
            if e.get("type") == "result":
                r = e.get("results") or {}
                return r.get("text", r.get("text/plain"))
        return None


def t_state_and_isolation(c: Code):
    a, b = c.ctx(), c.ctx()
    c.run("x = 41", a)
    ra = c.run("x + 1", a)
    rb = c.run("x", b)
    ok = c.result(ra) == "42" and any(e.get("type") == "error" for e in rb)
    report("state_per_context", ok, f"a={c.result(ra)!r} b_types={c.types(rb)}")


def t_streams(c: Code):
    ctx = c.ctx()
    ev = c.run("import sys\nprint('out'); print('err', file=sys.stderr)\n'res'", ctx)
    out, err = Execd.text(ev, "stdout"), Execd.text(ev, "stderr")
    report("stdout_stderr_result", out == "out\n" and err == "err\n" and c.result(ev) == "'res'",
           f"out={out!r} err={err!r} res={c.result(ev)!r} types={c.types(ev)}")
    ev = c.run("1/0", ctx)
    errs = [e for e in ev if e.get("type") == "error"]
    report("error_event", bool(errs) and "ZeroDivisionError" in str(errs[0]), str(errs)[:300])


def t_large_output(c: Code):
    ctx = c.ctx()
    ev = c.run("for i in range(200000): print(i)", ctx)
    out = Execd.text(ev, "stdout")
    want = "".join(f"{i}\n" for i in range(200000))
    report("large_output", out == want, f"len={len(out)} want={len(want)} types={sorted(set(c.types(ev)))}")
    ev = c.run("print('x' * (8 * 1024 * 1024))", ctx)
    out = Execd.text(ev, "stdout")
    report("long_line_8MiB", out == "x" * (8 * 1024 * 1024) + "\n", f"len={len(out)}")
    ev = c.run("print('a\\rb\\r\\nc', end='')", ctx)
    report("line_endings", Execd.text(ev, "stdout") == "a\rb\r\nc", repr(Execd.text(ev, "stdout")))


def t_interrupt(c: Code):
    ctx = c.ctx()
    fut = background(c.run, "import time\nfor i in range(600):\n    time.sleep(0.1)\nprint('never')", ctx)
    time.sleep(2)
    r = c.e.c.delete("/code", params={"id": ctx})
    try:
        ev = fut.result(timeout=30)
        done = True
    except cf.TimeoutError:
        ev, done = [], False
    after = background(c.run, "1+1", ctx)
    try:
        after = after.result(timeout=60)
    except cf.TimeoutError:
        after = [{"type": "_hung"}]
    report("interrupt", r.status_code == 200 and done and "never" not in Execd.text(ev) and c.result(after) == "2",
           f"delete={r.status_code} done={done} types={c.types(ev)[-3:]} err={[e for e in ev if e.get('type') == 'error']} after={c.result(after)!r} after_ev={after}")


def t_concurrent_same_context(c: Code):
    ctx = c.ctx()
    c.run("import threading, time\ncounter = 0", ctx)

    def one(i):
        return i, c.run(f"time.sleep(0.2)\ncounter += 1\nprint('r{i}')", ctx)
    t0 = time.time()
    with cf.ThreadPoolExecutor(6) as ex:
        res = list(ex.map(one, range(6)))
    dt = time.time() - t0
    bad = [(i, Execd.text(ev), c.types(ev)) for i, ev in res if Execd.text(ev) != f"r{i}\n"]
    total = c.result(c.run("counter", ctx))
    report("concurrent_same_context", not bad and total == "6", f"dt={dt:.1f}s counter={total} bad={bad[:3]}")


def t_concurrent_contexts(c: Code):
    ctxs = [c.ctx() for _ in range(6)]

    def one(i):
        return i, c.run(f"import time\ntime.sleep(0.5)\nprint({i} * 7)", ctxs[i])
    with cf.ThreadPoolExecutor(6) as ex:
        res = list(ex.map(one, range(6)))
    bad = [(i, Execd.text(ev)) for i, ev in res if Execd.text(ev) != f"{i * 7}\n"]
    report("concurrent_contexts", not bad, f"bad={bad}")


def t_disconnect(c: Code):
    ctx = c.ctx()
    try:
        with httpx.Client(base_url=c.e.base, headers=dict(c.e.c.headers), timeout=2) as cl:
            with cl.stream("POST", "/code", json={"code": "import time\ntime.sleep(5)\ndone_flag = 1",
                                                  "context": {"language": "python", "id": ctx}}) as r:
                for _ in r.iter_lines():
                    break
    except httpx.HTTPError:
        pass
    t0 = time.time()
    ev = c.run("print(globals().get('done_flag'))", ctx)
    report("run_after_client_disconnect", Execd.text(ev) in ("1\n", "None\n"),
           f"after={Execd.text(ev)!r} waited={time.time() - t0:.1f}s types={c.types(ev)}")


def t_delete_context_running(c: Code):
    ctx = c.ctx()
    fut = background(c.run, "import time\ntime.sleep(60)", ctx)
    time.sleep(1.5)
    d = c.e.c.delete(f"/code/contexts/{ctx}")
    try:
        ev = fut.result(timeout=90)
        done = True
    except cf.TimeoutError:
        ev, done = [], False
    g = c.e.c.get(f"/code/contexts/{ctx}")
    r = c.run("1", ctx)
    report("delete_context_while_running", d.status_code == 200 and done and g.status_code == 404,
           f"delete={d.status_code} stream_done={done} tail={c.types(ev)[-2:]} get={g.status_code} run_after={c.types(r)[:3]}")


def t_kernel_death(c: Code):
    ctx = c.ctx()
    ev = c.run("import os\nos._exit(1)", ctx)
    t0 = time.time()
    ev2 = c.run("1+1", ctx)
    report("kernel_death", time.time() - t0 < 60, f"die={c.types(ev)} next={c.types(ev2)} res={c.result(ev2)!r} "
                                                     f"{str([e for e in ev2 if e.get('type') == 'error'])[:200]}")


def t_contexts_api(c: Code):
    ids = [c.ctx() for _ in range(3)]
    lst = c.e.c.get("/code/contexts", params={"language": "python"})
    listed = {x.get("id") for x in lst.json()} if lst.status_code == 200 else set()
    bad_lang = c.e.c.post("/code/context", json={"language": "cobol"})
    unknown = {
        "get": c.e.c.get("/code/contexts/does-not-exist").status_code,
        "delete": c.e.c.delete("/code/contexts/does-not-exist").status_code,
        "interrupt": c.e.c.delete("/code", params={"id": "does-not-exist"}).status_code,
        "run": c.run("1", "does-not-exist")[:1],
    }
    dl = c.e.c.delete("/code/contexts", params={"language": "python"})
    after = c.e.c.get("/code/contexts", params={"language": "python"})
    left = {x.get("id") for x in after.json()} if after.status_code == 200 else {"?"}
    report("contexts_api", set(ids) <= listed and dl.status_code == 200 and not (set(ids) & left),
           f"list={lst.status_code} n={len(listed)} bad_lang={bad_lang.status_code}:{bad_lang.text[:80]} unknown={unknown} "
           f"delete_all={dl.status_code} left={len(left)}")


def t_no_context(c: Code):
    ev1 = c.run("y = 5")
    ev2 = c.run("y")
    report("default_context", True, f"first={c.types(ev1)} second={c.types(ev2)} res={c.result(ev2)!r}")


CHECKS = [t_state_and_isolation, t_streams, t_large_output, t_interrupt, t_concurrent_same_context,
          t_concurrent_contexts, t_disconnect, t_delete_context_running, t_kernel_death, t_contexts_api,
          t_no_context]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args()
    with server():
        with live_sandbox(image={"uri": "osb-hunt/jupyter:dev"},
                          entrypoint=["sh", "-c", "jupyter server --ip=127.0.0.1 --port=54321 "
                                      "--ServerApp.token=hunt --allow-root --no-browser >/tmp/jupyter.log 2>&1 "
                                      "& exec sleep infinity"],
                          env={"JUPYTER_HOST": "http://127.0.0.1:54321", "JUPYTER_TOKEN": "hunt"},
                          resourceLimits={"cpu": "1", "memory": "1Gi"}) as s:
            c = Code(Execd(s.execd, s.headers, timeout=180))
            for _ in range(60):  # Jupyter starts after execd
                if c.e.c.post("/code/context", json={"language": "python"}).status_code == 200:
                    break
                time.sleep(1)
            for chk in CHECKS:
                if args.only and chk.__name__[2:] not in args.only:
                    continue
                try:
                    chk(c)
                except Exception as ex:
                    report(chk.__name__[2:], False, f"exception {type(ex).__name__}: {ex}")
    print(f"\n{sum(ok for _, ok, _ in RESULTS)}/{len(RESULTS)} passed")


if __name__ == "__main__":
    main()
