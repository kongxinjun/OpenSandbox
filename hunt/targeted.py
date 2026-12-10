"""Targeted tests for upstream changes merged since 2026-12-01 (round 3, step 1A).

    hunt/.venv/bin/python -m hunt.targeted docker [names...]
    HUNT_PORT=18081 hunt/.venv/bin/python -m hunt.targeted k8s [names...]

Each test exercises one merged PR's new state / branch / config across the
operations it should have been wired into, and prints PASS / FAIL lines.

docker:
  renew_during_create   renew accepted while the container exists but create has not returned
                        must survive create's own expiry scheduling (GET, timer, restart)
  transition_monotonic  lastTransitionAt never goes backwards across pause/resume/restart
  sidecar_port_retry    #3424: host ports of the range taken by another container; egress creates
                        retry, nothing leaks, every port is reusable afterwards
  oom_status            #3267: a main process killed by the OOM killer -> Failed "(OOMKilled)",
                        consistent in GET/list, proxy 409 (5651ab331), delete clean
  stopped_ops           5651ab331: Failed/Terminated sandboxes across endpoint/proxy/pause/resume/renew/snapshot
k8s:
  transition_monotonic  #3319: lastTransitionAt per phase from BatchSandbox conditions
  pod_name_prefix       #3184/#3337: prefixed Pods through metadata patch (label overlay), pause/resume,
                        endpoint, delete; prefix validation errors are ErrorResponse 400
  unschedulable         #2359: platform that no node offers -> Failed quickly, create returns, delete clean
  resource_requests     #3352: resourceRequests survive into the Pod and across pause/resume
"""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from hunt import matrix as M
from hunt.common import create_body, log

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    log(("PASS" if cond else "FAIL"), name, detail)


def iso(dt):
    return dt.isoformat().replace("+00:00", "Z")


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


# ------------------------------------------------------------------ docker
def d_renew_during_create(rt: M.DockerRT):
    g, c = rt.gate, rt.c
    tag = "rdc"
    rule = g.add(r"^/v[\d.]+/containers/[0-9a-f]+/start$", method="POST", count=1)
    body = create_body(metadata={"hunt-tag": tag}, timeout=120)
    bg = M.POOL.submit(lambda: httpx.Client(base_url=str(c.base_url), headers=dict(c.headers), timeout=300)
                       .post("/sandboxes", json=body))
    assert rule.hit.wait(60)
    sid = M.find_by_tag(c, tag)
    want = datetime.now(timezone.utc) + timedelta(minutes=30)
    r = c.post(f"/sandboxes/{sid}/renew-expiration", json={"expiresAt": iso(want)})
    log("renew while create holds start:", r.status_code, r.text[:200])
    g.release(rule)
    cr = bg.result(120)
    log("create:", cr.status_code, cr.json().get("expiresAt"))
    got = c.get(f"/sandboxes/{sid}").json().get("expiresAt")
    check("renew_during_create: GET keeps the renewed expiry", r.status_code != 200 or abs((ts(got) - want).total_seconds()) < 2,
          f"renew={r.status_code} want={iso(want)} GET={got}")
    # the timer: original expiry was +120 s; does the sandbox die then?
    deadline = time.time() + 200
    while time.time() < deadline and c.get(f"/sandboxes/{sid}").status_code == 200:
        time.sleep(3)
    alive = c.get(f"/sandboxes/{sid}").status_code == 200
    check("renew_during_create: sandbox outlives its original 120 s expiry", r.status_code != 200 or alive,
          f"alive after original expiry: {alive}")
    c.delete(f"/sandboxes/{sid}")


def d_transition_monotonic(rt: M.DockerRT):
    c = rt.c
    sid = rt.create("tm")
    M.wait_execd(rt, sid)
    seen = []

    def snap(label):
        st = c.get(f"/sandboxes/{sid}").json()["status"]
        seen.append((label, st["state"], st.get("lastTransitionAt")))

    snap("created")
    for i in range(2):
        t0 = datetime.now(timezone.utc)
        c.post(f"/sandboxes/{sid}/pause"); M.wait_state(c, sid, {"Paused"}); snap(f"paused{i}")
        check(f"docker transition: Paused lastTransitionAt >= pause request ({i})",
              ts(seen[-1][2]) >= t0 - timedelta(seconds=1), str(seen[-1]))
        t0 = datetime.now(timezone.utc)
        c.post(f"/sandboxes/{sid}/resume"); M.wait_state(c, sid, {"Running"}); snap(f"running{i}")
        check(f"docker transition: Running-after-resume lastTransitionAt >= resume request ({i})",
              ts(seen[-1][2]) >= t0 - timedelta(seconds=1), str(seen[-1]))
    log(seen)
    c.delete(f"/sandboxes/{sid}")


def d_sidecar_port_retry(rt: M.DockerRT):
    """Block 70 of the 100 hunt ports with a host-network listener, create egress sandboxes."""
    dc, c = rt.dc, rt.c
    blocker = dc.containers.run(
        "osb-hunt/jupyter:dev", name="osb-hunt-portblock", detach=True, network_mode="host", labels={"osb-hunt": "1"},
        command=["python", "-c", "import socket,time\nss=[]\nfor p in range(41000,41070):\n s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',p));s.listen();ss.append(s)\ntime.sleep(3600)"])
    time.sleep(2)
    try:
        codes = []
        ids = []
        for i in range(10):
            r = c.post("/sandboxes", json=create_body(metadata={"hunt-tag": f"pr{i}"}, timeout=600,
                                                       networkPolicy=M.POLICY))
            codes.append(r.status_code)
            if r.status_code == 202:
                ids.append(r.json()["id"])
            else:
                log("create failed:", r.status_code, r.text[:300])
        log("codes:", codes)
        check("sidecar_port_retry: no 5xx while 70% of ports are taken", all(x < 500 for x in codes), str(codes))
        for s in ids:
            c.delete(f"/sandboxes/{s}")
        time.sleep(3)
        left = [x.name for x in dc.containers.list(all=True) if "opensandbox.io/id" in (x.labels or {})]
        check("sidecar_port_retry: nothing left after deleting", not left, str(left))
    finally:
        blocker.remove(force=True)
    # every port free again: 15 egress sandboxes x 2+ ports fit in the 100-port range only if nothing leaked
    ids = []
    codes = []
    for i in range(15):
        r = c.post("/sandboxes", json=create_body(metadata={"hunt-tag": f"pf{i}"}, timeout=600, networkPolicy=M.POLICY))
        codes.append(r.status_code)
        if r.status_code == 202:
            ids.append(r.json()["id"])
    check("sidecar_port_retry: 15 egress creates fit after the blocker is gone", all(x == 202 for x in codes), str(codes))
    for s in ids:
        c.delete(f"/sandboxes/{s}")


def d_oom_status(rt: M.DockerRT):
    c = rt.c
    # main process allocates until killed (busybox: a growing shell variable)
    body = create_body(metadata={"hunt-tag": "oom"}, timeout=600,
                       resourceLimits={"cpu": "500m", "memory": "64Mi"},
                       entrypoint=["sh", "-c", "sleep 2; x=a; while true; do x=$x$x$x$x; done"])
    r = c.post("/sandboxes", json=body)
    sid = r.json()["id"]
    st = M.wait_state(c, sid, {"Failed", "Terminated"}, timeout=120)
    g = c.get(f"/sandboxes/{sid}").json()["status"]
    lst = c.get("/sandboxes", params={"metadata": "hunt-tag=oom"}).json()["items"][0]["status"]
    cont = [x for x in rt.containers(sid) if "egress" not in x.name][0]
    log("GET", g, "list", lst, "docker State", {k: cont.attrs["State"].get(k) for k in ("ExitCode", "OOMKilled", "Status")})
    check("oom_status: GET says OOMKilled when Docker does",
          not cont.attrs["State"].get("OOMKilled") or "OOM" in (g.get("message") or ""), str(g))
    check("oom_status: GET == list", g["state"] == lst["state"] and g.get("message") == lst.get("message"), f"{g} vs {lst}")
    p = c.get(f"/sandboxes/{sid}/proxy/44772/ping")
    check("oom_status: proxy to the dead sandbox is a 409 ErrorResponse", p.status_code == 409, f"{p.status_code} {p.text[:150]}")
    c.delete(f"/sandboxes/{sid}")
    check("oom_status: deleted", c.get(f"/sandboxes/{sid}").status_code == 404 and not rt.leftovers(sid), str(rt.leftovers(sid)))


def d_stopped_ops(rt: M.DockerRT):
    c = rt.c
    for code in (0, 3):
        sid = rt.create(f"st{code}", entrypoint=["sh", "-c", f"sleep 1; exit {code}"])
        st = M.wait_state(c, sid, {"Failed", "Terminated"}, timeout=60)
        res = {}
        for name, call in {
            "endpoint": lambda: c.get(f"/sandboxes/{sid}/endpoints/44772"),
            "proxy": lambda: c.get(f"/sandboxes/{sid}/proxy/44772/ping"),
            "pause": lambda: c.post(f"/sandboxes/{sid}/pause"),
            "resume": lambda: c.post(f"/sandboxes/{sid}/resume"),
            "renew": lambda: c.post(f"/sandboxes/{sid}/renew-expiration", json={"expiresAt": iso(datetime.now(timezone.utc) + timedelta(minutes=30))}),
            "snapshot": lambda: c.post(f"/sandboxes/{sid}/snapshots", json={"name": "x"}),
            "networkpolicy": lambda: c.get(f"/sandboxes/{sid}/networkpolicy"),
        }.items():
            r = call()
            res[name] = (r.status_code, (r.json().get("code") if r.headers.get("content-type", "").startswith("application/json") else r.text[:40]))
        log(st, res)
        snap = res["snapshot"]
        check(f"stopped_ops[{st}]: no 5xx", all(isinstance(v[0], int) and v[0] < 500 for v in res.values()), str(res))
        if snap[0] == 202:
            sn = c.post  # noqa
        c.delete(f"/sandboxes/{sid}")


# ------------------------------------------------------------------ k8s
def k_transition_monotonic(rt: M.K8sRT):
    c = rt.c
    sid = rt.create("ktm")
    M.wait_execd(rt, sid, 120)
    seen = [("created", *(lambda s: (s["state"], s.get("lastTransitionAt")))(c.get(f"/sandboxes/{sid}").json()["status"]))]
    for i in range(2):
        t0 = datetime.now(timezone.utc)
        c.post(f"/sandboxes/{sid}/pause")
        M.wait_state(c, sid, {"Paused"}, 240)
        s = c.get(f"/sandboxes/{sid}").json()["status"]
        seen.append((f"paused{i}", s["state"], s.get("lastTransitionAt")))
        check(f"k8s transition: Paused lastTransitionAt >= pause request ({i})",
              s.get("lastTransitionAt") and ts(s["lastTransitionAt"]) >= t0 - timedelta(seconds=2), str(seen[-1]))
        t0 = datetime.now(timezone.utc)
        c.post(f"/sandboxes/{sid}/resume")
        M.wait_state(c, sid, {"Running"}, 240)
        s = c.get(f"/sandboxes/{sid}").json()["status"]
        seen.append((f"running{i}", s["state"], s.get("lastTransitionAt")))
        check(f"k8s transition: Running-after-resume lastTransitionAt >= resume request ({i})",
              s.get("lastTransitionAt") and ts(s["lastTransitionAt"]) >= t0 - timedelta(seconds=2), str(seen[-1]))
    log(seen)
    c.delete(f"/sandboxes/{sid}")


def k_pod_name_prefix(rt: M.K8sRT):
    c = rt.c
    for bad in ("UPPER", "-lead", "a" * 127, "x..y"):
        r = c.post("/sandboxes", json=create_body(extensions={"kubernetes.podNamePrefix": bad}))
        ok = r.status_code == 400 and "code" in r.json()
        check(f"pod_name_prefix: invalid {bad[:12]!r} -> 400 ErrorResponse", ok, f"{r.status_code} {r.text[:150]}")
        if r.status_code == 202:
            c.delete(f"/sandboxes/{r.json()['id']}")
    r = c.post("/sandboxes", json=create_body(metadata={"hunt-tag": "pfx"}, timeout=900,
                                              extensions={"kubernetes.podNamePrefix": "hunt-pfx"}))
    check("pod_name_prefix: create 202", r.status_code == 202, r.text[:200])
    sid = r.json()["id"]
    M.wait_execd(rt, sid, 120)
    pods = rt.objs("pods", sid)
    log("pods:", [p["metadata"]["name"] for p in pods])
    check("pod_name_prefix: pod name has the prefix", pods and pods[0]["metadata"]["name"].startswith("hunt-pfx-"), "")
    m = c.patch(f"/sandboxes/{sid}/metadata", json={"team": "blue"})
    check("pod_name_prefix: metadata patch 200", m.status_code == 200, m.text[:200])
    time.sleep(3)
    labels = rt.objs("pods", sid)[0]["metadata"].get("labels", {})
    log("pod labels:", labels)
    for i in range(2):
        c.post(f"/sandboxes/{sid}/pause")
        st = M.wait_state(c, sid, {"Paused", "Failed"}, 240)
        check(f"pod_name_prefix: pause {i} -> Paused", st == "Paused", st)
        c.post(f"/sandboxes/{sid}/resume")
        st = M.wait_state(c, sid, {"Running", "Failed"}, 240)
        check(f"pod_name_prefix: resume {i} -> Running", st == "Running", st)
        pods = rt.objs("pods", sid)
        log("pods after resume:", [(p["metadata"]["name"], p["metadata"].get("labels", {})) for p in pods])
        check(f"pod_name_prefix: resumed pod keeps prefix ({i})",
              pods and all(p["metadata"]["name"].startswith("hunt-pfx-") for p in pods), "")
    g = c.get(f"/sandboxes/{sid}").json()
    check("pod_name_prefix: metadata survives pause/resume", (g.get("metadata") or {}).get("team") == "blue", str(g.get("metadata")))
    ep = rt.execd(sid)
    with contextlib.suppress(Exception):
        check("pod_name_prefix: execd via proxy after resume", httpx.get(ep[0] + "/ping", headers=ep[1], timeout=10).status_code == 200)
    c.delete(f"/sandboxes/{sid}")
    deadline = time.time() + 120
    while rt.leftovers(sid) and time.time() < deadline:
        time.sleep(2)
    check("pod_name_prefix: nothing left", not rt.leftovers(sid), str(rt.leftovers(sid)))


def k_unschedulable(rt: M.K8sRT):
    c = rt.c
    arch = subprocess.run(["kubectl", "--kubeconfig", rt.kube, "get", "nodes", "-o", "jsonpath={.items[0].status.nodeInfo.architecture}"],
                          capture_output=True, text=True).stdout.strip()
    other = "amd64" if arch == "arm64" else "arm64"
    t0 = time.time()
    r = c.post("/sandboxes", json=create_body(metadata={"hunt-tag": "unsch"}, timeout=900,
                                              platform={"os": "linux", "arch": other}))
    dt = time.time() - t0
    log("create:", r.status_code, r.text[:300], f"{dt:.1f}s")
    sid = r.json().get("id") if r.status_code == 202 else M.find_by_tag(c, "unsch")
    check("unschedulable: create answers before the ready timeout", dt < 50, f"{dt:.1f}s code={r.status_code}")
    if sid:
        g = c.get(f"/sandboxes/{sid}").json().get("status")
        lst = c.get("/sandboxes", params={"metadata": "hunt-tag=unsch"}).json()["items"]
        log("GET", g, "list", [i["status"] for i in lst])
        check("unschedulable: GET Failed POD_PLATFORM_UNSCHEDULABLE", g and g["state"] == "Failed", str(g))
        check("unschedulable: list agrees with GET", lst and lst[0]["status"]["state"] == g["state"], str(lst and lst[0]["status"]))
        for op, call in {"pause": lambda: c.post(f"/sandboxes/{sid}/pause"),
                         "snapshot": lambda: c.post(f"/sandboxes/{sid}/snapshots", json={"name": "u"}),
                         "renew": lambda: c.post(f"/sandboxes/{sid}/renew-expiration", json={"expiresAt": iso(datetime.now(timezone.utc) + timedelta(minutes=30))}),
                         "endpoint": lambda: c.get(f"/sandboxes/{sid}/endpoints/44772")}.items():
            x = call()
            log(op, x.status_code, x.text[:160])
            check(f"unschedulable: {op} not 5xx", x.status_code < 500, f"{x.status_code}")
        c.delete(f"/sandboxes/{sid}")
        deadline = time.time() + 120
        while rt.leftovers(sid) and time.time() < deadline:
            time.sleep(2)
        check("unschedulable: nothing left", not rt.leftovers(sid), str(rt.leftovers(sid)))


def k_resource_requests(rt: M.K8sRT):
    c = rt.c
    r = c.post("/sandboxes", json=create_body(metadata={"hunt-tag": "rr"}, timeout=900,
                                              resourceLimits={"cpu": "500m", "memory": "256Mi"},
                                              resourceRequests={"cpu": "100m", "memory": "64Mi"}))
    check("resource_requests: create 202", r.status_code == 202, r.text[:200])
    sid = r.json()["id"]
    M.wait_execd(rt, sid, 120)

    def res():
        p = rt.objs("pods", sid)
        if not p:
            return None
        cs = [x for x in p[0]["spec"]["containers"] if x["name"] == "sandbox"] or p[0]["spec"]["containers"]
        return cs[0].get("resources")
    before = res()
    log("pod resources:", before)
    check("resource_requests: requests applied", before and before.get("requests", {}).get("cpu") == "100m", str(before))
    c.post(f"/sandboxes/{sid}/pause"); M.wait_state(c, sid, {"Paused"}, 240)
    c.post(f"/sandboxes/{sid}/resume"); M.wait_state(c, sid, {"Running"}, 240)
    after = res()
    check("resource_requests: same after pause/resume", after == before, f"{before} -> {after}")
    c.delete(f"/sandboxes/{sid}")


def main():
    which = sys.argv[1]
    names = sys.argv[2:]
    tests = {k[2:]: v for k, v in globals().items() if k.startswith(("d_" if which == "docker" else "k_"))}
    with M.runtime(which) as rt:
        for n, f in tests.items():
            if names and n not in names:
                continue
            log(f"=== {n}")
            try:
                f(rt)
            except Exception as e:  # noqa: BLE001
                check(f"{n}: raised", False, repr(e)[:300])
    log("\n".join(f"{'PASS' if ok else 'FAIL'} {n} {d[:200]}" for n, ok, d in RESULTS if not ok) or "all passed")


if __name__ == "__main__":
    main()
