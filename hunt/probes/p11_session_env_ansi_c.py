"""execd bash sessions: a value exported in one run reaches the next run through
`export -p` + parseExportLine. bash prints values with a newline, tab, CR or
other control byte in ANSI-C form ($'...'), which the parser reads as the
literal text `$` + the escaped body: a PEM key or JSON with newlines comes
back as `$line1\\nline2` in every later run of the session.

    hunt/.venv/bin/python -m hunt.probes.p11_session_env_ansi_c
"""
from hunt.common import log, server
from hunt.sbx import Execd, live_sandbox

CASES = {"PEM": "line1\nline2", "TAB": "x\ty", "CR": "a\rb", "TRAIL": "end\n", "CTL": "\x01z",
         "PLAIN": "plain", "QUOTE": "it's \"q\"", "DOLLAR": "$HOME"}

with server():
    with live_sandbox(image={"uri": "osb-hunt/jupyter:dev"}, entrypoint=["sleep", "3600"]) as s:
        e = Execd(s.execd, s.headers)
        sid = e.c.post("/session", json={}).json()["session_id"]
        ver = Execd.text(e.sse(f"/session/{sid}/run", {"command": "bash --version | head -1"})).strip()
        log("shell:", ver)
        for k, v in CASES.items():
            # Set via printf %b so the value is exact; check it inside the same run too.
            enc = v.encode("unicode_escape").decode().replace("'", "'\\''")
            first = Execd.text(e.sse(f"/session/{sid}/run", {"command":
                f"export {k}=\"$(printf '%b_' '{enc}')\"; {k}=\"${{{k}%_}}\"; printf '%s@@' \"${k}\"; "
                f"export -p | grep '^declare -x {k}='"}))
            same, _, dump = first.partition("@@")
            dump = dump.strip()
            nxt = Execd.text(e.sse(f"/session/{sid}/run", {"command": f"printf '%s' \"${k}\""}))
            log(f"{k:6s} {'OK  ' if nxt == v else 'BAD '} set={same!r} next_run={nxt!r} export_p={dump!r}")
