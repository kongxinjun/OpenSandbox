"""Spec-driven fuzzing of the egress sidecar API (specs/egress-api.yaml).

python -m hunt.run_st_egress [extra st args...]
Server with config/docker-egress.toml; one sandbox with a deny-default policy
and credentialProxy enabled; schemathesis talks to the sidecar's published
18080 port with the OPENSANDBOX-EGRESS-AUTH header from GET /endpoints/18080.
After the run the sidecar must still enforce the policy and answer /healthz.
"""
import subprocess
import sys
import time
from pathlib import Path

import httpx

from hunt.common import ROOT, client, create_body, log, purge, server
from hunt.sbx import endpoint_of

HERE = Path(__file__).resolve().parent

with server("docker-egress.toml", log="/tmp/osb-hunt/server-st-egress.log"):
    c = client()
    r = c.post("/sandboxes", json=create_body(
        timeout=1800, networkPolicy={"defaultAction": "deny", "egress": [{"action": "allow", "target": "example.com"}]},
        credentialProxy={"enabled": True}))
    sid = r.json()["id"]
    base, hdr = endpoint_of(c, sid, 18080)
    log("egress API at", base, "headers", list(hdr), "sandbox", sid)
    for _ in range(60):  # the sidecar API comes up after the create returns
        try:
            if httpx.get(base + "/healthz", headers=hdr, timeout=3).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(1)
    cmd = [str(HERE / ".venv/bin/st"), "run", str(ROOT / "specs/egress-api.yaml"), "--url", base,
           "--checks", "all", "--report", "ndjson", "--report-dir", "/tmp/osb-hunt/st-egress", *sys.argv[1:]]
    for k, v in hdr.items():
        cmd += ["-H", f"{k}: {v}"]
    rc = subprocess.call(cmd)
    alive = httpx.get(base + "/healthz", headers=hdr, timeout=5).status_code
    pol = c.get(f"/sandboxes/{sid}/networkpolicy")
    log("sidecar /healthz:", alive, "policy after fuzzing:", pol.status_code, pol.text[:300])
purge()
