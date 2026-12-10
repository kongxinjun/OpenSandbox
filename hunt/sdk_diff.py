"""Dynamic differential of the Python, Go and TS SDKs against one real server.

Each runner (hunt/sdk_diff/{py,go,ts}) drives the same scenarios through its
SDK's public API and prints one normalized JSON object per scenario; this
script runs them one after another against the same server and prints every
field where the SDKs disagree.

    hunt/.venv/bin/python -m hunt.sdk_diff
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from hunt.common import API_KEY, IMAGE, PORT, ROOT, purge, server

HERE = Path(__file__).resolve().parent / "sdk_diff"
RUNNERS = {
    "py": [str(ROOT / "hunt/.venv/bin/python"), str(HERE / "py/run.py")],
    "go": ["go", "run", "."],
    "ts": ["node", str(HERE / "ts/run.mjs")],
    # build: (cd sdks/sandbox/kotlin && ./gradlew :sandbox:publishToMavenLocal);
    #        (cd hunt/sdk_diff/kotlin && ../../../sdks/sandbox/kotlin/gradlew installDist)
    "kotlin": [str(HERE / "kotlin/build/install/sdkdiff-kotlin/bin/sdkdiff-kotlin")],
    # C#: dotnet SDK in a container on the host network of the Docker VM (see csharp/run.sh)
    "csharp": ["sh", str(HERE / "csharp/run.sh")],
}
_only = os.environ.get("HUNT_SDKS")
if _only:
    RUNNERS = {k: v for k, v in RUNNERS.items() if k in _only.split(",")}
CWD = {"go": HERE / "go"}


def run_all() -> dict[str, dict[str, dict]]:
    env = {**os.environ, "OSB_DOMAIN": f"127.0.0.1:{PORT}", "OSB_API_KEY": API_KEY, "OSB_IMAGE": IMAGE}
    results = {}
    for lang, cmd in RUNNERS.items():
        p = subprocess.run(cmd, cwd=CWD.get(lang, ROOT), env=env, capture_output=True, text=True, timeout=900)
        rows = {}
        for line in p.stdout.splitlines():
            if line.startswith("{"):
                row = json.loads(line)
                rows[row.pop("s")] = row
        if p.returncode != 0 or not rows:
            print(f"[{lang}] rc={p.returncode} stderr tail:\n{p.stderr[-1500:]}")
        results[lang] = rows
    return results


def diff(results):
    scen = sorted({s for rows in results.values() for s in rows})
    n_diff = 0
    for s in scen:
        vals = {lang: results[lang].get(s, "<missing>") for lang in results}
        keys = sorted({k for v in vals.values() if isinstance(v, dict) for k in v})
        lines = []
        for k in keys:
            per = {lang: (v.get(k, "<absent>") if isinstance(v, dict) else v) for lang, v in vals.items()}
            if len({json.dumps(x, sort_keys=True) for x in per.values()}) > 1:
                lines.append(f"    {k}: " + "  ".join(f"{lang}={json.dumps(x, ensure_ascii=False)[:160]}" for lang, x in per.items()))
        print(f"{'DIFF' if lines else 'same'} {s}" + ("" if lines else f"  {json.dumps(vals['py'], ensure_ascii=False)[:200]}"))
        for ln in lines:
            print(ln)
        n_diff += bool(lines)
    print(f"\n{n_diff}/{len(scen)} scenarios differ")


def main():
    with server():
        try:
            diff(run_all())
        finally:
            purge()


if __name__ == "__main__":
    main()
