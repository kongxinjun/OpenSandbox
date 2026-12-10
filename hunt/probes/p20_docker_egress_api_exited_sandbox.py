"""Docker: an egress sandbox whose container exited (Failed / Terminated) answers
/networkpolicy and /credential-vault with 502 BACKEND_RESPONSE_FAILED, while /proxy
answers 409 (#3320). The egress API is reached through execd's /proxy route in the
sandbox container, but #3320 judges port 18080 by the (still running) sidecar.

    HUNT_PORT=18083 hunt/.venv/bin/python -m hunt.probes.p20_docker_egress_api_exited_sandbox
"""
import time
from hunt.common import client, create_body, server, log
pol = {"defaultAction": "deny", "egress": [{"action": "allow", "target": "example.com"}]}
with server(config="docker-alt-egress.toml", log="/tmp/osb-hunt/server-ce.log"):
    c = client(300)
    for code in (3, 0):
        sid = c.post("/sandboxes", json=create_body(networkPolicy=pol, entrypoint=["sh", "-c", f"sleep 3; exit {code}"])).json()["id"]
        for _ in range(60):
            st = c.get(f"/sandboxes/{sid}").json()["status"]["state"]
            if st in ("Failed", "Terminated"): break
            time.sleep(0.5)
        np = c.get(f"/sandboxes/{sid}/networkpolicy"); v = c.get(f"/sandboxes/{sid}/credential-vault"); p = c.get(f"/sandboxes/{sid}/proxy/44772/ping")
        log(f"{st}: networkpolicy {np.status_code} {np.text[:90]} | vault {v.status_code} {v.text[:60]} | proxy {p.status_code}")
        c.delete(f"/sandboxes/{sid}")
