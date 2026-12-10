"""Docker vs. Kubernetes differential over two matrix runs.

    hunt/.venv/bin/python -m hunt.diff_runtimes /tmp/osb-hunt/matrix-docker.jsonl /tmp/osb-hunt/matrix-k8s.jsonl

Each (state, op) cell is normalized to: status code, error code, whether the
call blocked, the settled API state, the 2xx effect (pause/resume end state,
metadata visible), and whether the sandbox left anything behind. Cells whose
normalized results differ are printed; each one is a candidate to check against
the spec (which runtime is wrong, or is the spec silent).
"""
from __future__ import annotations

import json
import sys

# Docker reports some K8s-only states under other names; only map what is equivalent.
STATE_EQ = {"Stopping": "Stopping", "Terminated": "Terminated"}


def norm(r: dict) -> dict:
    s = r.get("settled") or {}
    return {
        "code": r.get("code"),
        "err": (r.get("err") or "").split("::")[-1] or None,
        "settled": STATE_EQ.get(s.get("get"), s.get("get")),
        "effect": r.get("pause_end") or r.get("resume_end") or (s.get("meta") if r.get("op") == "metadata" else None),
        "leak": any("leftover" in v for v in r.get("violations", [])),
        "violations": len(r.get("violations", [])),
    }


def load(path):
    rows = {}
    for line in open(path):
        r = json.loads(line)
        rows[(r["state"], r["op"])] = r  # last run of a cell wins
    return rows


def main():
    a, b = load(sys.argv[1]), load(sys.argv[2])
    keys = sorted(set(a) & set(b))
    diffs = 0
    print(f"| state | op | field | docker | k8s |\n|---|---|---|---|---|")
    for k in keys:
        na, nb = norm(a[k]), norm(b[k])
        for f in ("code", "err", "settled", "effect", "leak"):
            if na[f] != nb[f]:
                diffs += 1
                print(f"| {k[0]} | {k[1]} | {f} | {na[f]} | {nb[f]} |")
    print(f"\n{len(keys)} common cells, {diffs} differing fields; only in docker: "
          f"{len(set(a) - set(b))}, only in k8s: {len(set(b) - set(a))}")


if __name__ == "__main__":
    main()
