"""Python side of the SDK differential (see hunt/sdk_diff.py)."""
import asyncio
import hashlib
import json
import os
from datetime import timedelta

from opensandbox import Sandbox
from opensandbox.config import ConnectionConfig
from opensandbox.exceptions import SandboxApiException
from opensandbox.models.execd import RunCommandOpts
from opensandbox.models.filesystem import WriteEntry


def emit(s, o):
    print(json.dumps({**o, "s": s}), flush=True)


def err_info(e):
    if e is None:
        return None
    if isinstance(e, SandboxApiException):
        return {"status": e.status_code, "code": getattr(e.error, "code", None), "message": bool(getattr(e.error, "message", None))}
    return {"status": None, "code": getattr(getattr(e, "error", None), "code", None) or type(e).__name__, "message": bool(str(e))}


def exec_out(ex, e):
    o = {"err": err_info(e)}
    if ex is None:
        return o
    o["stdout"] = "".join(m.text for m in ex.logs.stdout)
    o["stderr"] = "".join(m.text for m in ex.logs.stderr)
    if ex.exit_code is not None:
        o["exit"] = ex.exit_code
    if ex.error is not None:
        o["error_name"] = ex.error.name
    return o


async def attempt(coro):
    try:
        return await coro, None
    except Exception as e:  # noqa: BLE001
        return None, e


async def main():
    cfg = ConnectionConfig(domain=os.environ["OSB_DOMAIN"], api_key=os.environ["OSB_API_KEY"], protocol="http")
    image = os.environ["OSB_IMAGE"]
    _, e = await attempt(Sandbox.create(image, timeout=timedelta(seconds=1), connection_config=cfg, skip_health_check=True))
    emit("create_invalid_timeout", {"err": err_info(e)})
    sb, e = await attempt(Sandbox.create(image, entrypoint=["sh", "-c", "sleep 3600"], timeout=timedelta(seconds=600),
                                         metadata={"hunt": "sdkdiff", "lang": "py"}, env={"HUNT_ENV": "a b=c"},
                                         connection_config=cfg))
    emit("create", {"err": err_info(e)})
    if sb is None:
        return
    try:
        info, e = await attempt(sb.get_info())
        emit("get_info", {"err": err_info(e), "state": getattr(getattr(info, "status", None), "state", None),
                          "meta_hunt": (info.metadata or {}).get("hunt") if info else None})
        emit("run_exit3", exec_out(*await attempt(sb.commands.run("printf 'a\\nb\\r\\nc'; printf 'e1\\n' >&2; exit 3"))))
        emit("run_env_and_count", exec_out(*await attempt(sb.commands.run('echo "$HUNT_ENV"; printf \'x%.0s\' $(seq 1 70000) | wc -c'))))
        emit("run_timeout", exec_out(*await attempt(sb.commands.run("sleep 5; echo late", opts=RunCommandOpts(timeout=timedelta(seconds=1))))))
        emit("run_bad_cwd", exec_out(*await attempt(sb.commands.run("pwd", opts=RunCommandOpts(working_directory="/does/not/exist")))))
        emit("run_envs", exec_out(*await attempt(sb.commands.run('echo "$A|$B"', opts=RunCommandOpts(envs={"A": "1 2", "B": "$HOME"})))))
        payload = bytes(range(256)) + "ünï\r\n".encode()
        path = "/tmp/sdkdiff dir/ä x.bin"
        o = {}
        _, e = await attempt(sb.files.write_files([WriteEntry(path=path, data=payload, mode=600)]))
        o["upload_err"] = err_info(e)
        got, de = await attempt(sb.files.read_bytes(path))
        if got is not None:
            o["roundtrip"] = hashlib.sha256(got).hexdigest() == hashlib.sha256(payload).hexdigest()
            o["len"] = len(got)
        else:
            o["download_err"] = err_info(de)
        st, _ = await attempt(sb.commands.run(f"stat -c %a '{path}'"))
        o["mode"] = "".join(m.text for m in st.logs.stdout).strip() if st else None
        emit("file_roundtrip", o)
        _, e = await attempt(sb.files.read_bytes("/tmp/definitely-missing"))
        emit("download_missing", {"err": err_info(e)})
        _, e = await attempt(sb.renew(timedelta(seconds=1200)))
        emit("renew", {"err": err_info(e)})
        _, e = await attempt(Sandbox.connect("00000000-0000-0000-0000-000000000000", connection_config=cfg, skip_health_check=True))
        emit("connect_missing", {"err": err_info(e)})
        _, e = await attempt(sb.kill())
        emit("kill", {"err": err_info(e)})
        _, e = await attempt(sb.get_info())
        emit("get_after_kill", {"err": err_info(e)})
    finally:
        await attempt(sb.kill())


asyncio.run(main())
