"""Route-level diff of specs/execd-api.yaml against execd's gin router and of
specs/egress-api.yaml against the sidecar's mux + method switches.

    hunt/.venv/bin/python -m hunt.contract_diff_components

Prints operations the spec documents but the code does not register, and
routes the code serves that the spec does not document. Body/status-level
checks are dynamic: run_st_execd.py / run_st_egress.py (schemathesis).
"""
import re

import yaml

from hunt.common import ROOT

METHODS = {"get", "post", "put", "patch", "delete"}


def spec_ops(path):
    s = yaml.safe_load(open(path))
    out = set()
    for p, ops in s["paths"].items():
        norm = re.sub(r"\{[^}]+\}", "{}", p)
        for m in ops:
            if m in METHODS:
                out.add((m.upper(), norm))
    return out


def execd_routes():
    src = (ROOT / "components/execd/pkg/web/router.go").read_text()
    groups = dict(re.findall(r'(\w+)\s*:=\s*r\.Group\("([^"]*)"', src))
    out = set()
    for m in re.finditer(r'\b(r|\w+)\.(GET|POST|PUT|PATCH|DELETE)\("([^"]*)"', src):
        var, meth, sub = m.groups()
        prefix = "" if var == "r" else groups.get(var, f"<{var}>")
        path = (prefix + sub) or "/"
        out.add((meth, re.sub(r":\w+", "{}", path)))
    # registerFilesystemRoutes(r.Group(X)) mounts /files and /directories under each X.
    mounts = re.findall(r'registerFilesystemRoutes\(r\.Group\("([^"]*)"', src)
    fs = {op for op in out if op[1].startswith(("/files", "/directories"))}
    out -= fs
    for x in mounts:
        out |= {(m, re.sub(r":\w+", "{}", x) + p) for m, p in fs}
    return out


def egress_routes():
    out = set()
    for f in (ROOT / "components/egress").glob("*.go"):
        if f.name.endswith("_test.go"):
            continue
        src = f.read_text()
        for pat, handler in re.findall(r'mux\.HandleFunc\("([^"]+)",\s*\w+\.(\w+)\)', src):
            body = re.search(r"func \([^)]*\) " + handler + r"\(.*?\n}\n", src, re.S)
            meths = set(re.findall(r"http\.Method(Get|Post|Put|Patch|Delete)", body.group(0) if body else ""))
            for meth in meths or {"Get"}:
                out.add((meth.upper(), pat.rstrip("/") + ("/{}" if pat.endswith("/") else "")))
    return out


def report(name, spec, code):
    print(f"## {name}")
    for op in sorted(spec - code):
        print("  spec only:", *op)
    for op in sorted(code - spec):
        print("  code only:", *op)


if __name__ == "__main__":
    report("execd", spec_ops(ROOT / "specs/execd-api.yaml"), execd_routes())
    report("egress (sidecar)", spec_ops(ROOT / "specs/egress-api.yaml"), egress_routes())
