"""execd /code: deleting a context while one of its executions runs answers
200, but the running execution's SSE stream never ends (no error, no
execution_complete, only pings), even long after the cell would have finished.

    hunt/.venv/bin/python -m hunt.probes.p13_code_stream_hangs_after_context_delete
"""
import json
import threading
import time

import httpx

from hunt.common import log, server
from hunt.sbx import live_sandbox

JUP = ["sh", "-c", "jupyter server --ip=127.0.0.1 --port=54321 --ServerApp.token=hunt --allow-root "
       "--no-browser >/tmp/jupyter.log 2>&1 & exec sleep infinity"]
WATCH = 150  # seconds; the cell itself would finish after 20 s

with server():
    with live_sandbox(image={"uri": "osb-hunt/jupyter:dev"}, entrypoint=JUP,
                      env={"JUPYTER_HOST": "http://127.0.0.1:54321", "JUPYTER_TOKEN": "hunt"}) as s:
        c = httpx.Client(base_url=s.execd, headers=s.headers, timeout=None)
        for _ in range(60):
            r = c.post("/code/context", json={"language": "python"})
            if r.status_code == 200:
                break
            time.sleep(1)
        ctx = r.json()["id"]
        events, done = [], threading.Event()

        def stream():
            with c.stream("POST", "/code", json={"code": "import time\ntime.sleep(20)\nprint('finished')",
                                                 "context": {"id": ctx, "language": "python"}}) as resp:
                for line in resp.iter_lines():
                    if line.strip():
                        events.append((round(time.time() - t0, 1), json.loads(line.removeprefix("data:").strip())["type"]))
            done.set()
        t0 = time.time()
        threading.Thread(target=stream, daemon=True).start()
        time.sleep(2)
        d = c.delete(f"/code/contexts/{ctx}")
        log(f"t=2.0 DELETE /code/contexts/{ctx} -> {d.status_code} {d.text!r}")
        done.wait(WATCH)
        kinds = sorted({k for _, k in events})
        log(f"after {WATCH}s: stream ended={done.is_set()} event types={kinds} last={events[-3:]}")
        log(f"GET context -> {c.get(f'/code/contexts/{ctx}').status_code}")
        t1 = time.time()
        other = c.post("/code/context", json={"language": "python"}).json()["id"]
        r = c.post("/code", json={"code": "1+1", "context": {"id": other, "language": "python"}})
        log(f"another context still works: {r.status_code} in {time.time() - t1:.1f}s")
