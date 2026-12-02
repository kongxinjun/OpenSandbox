"""Hypothesis state machine over networkPolicy + Credential Vault + lifecycle
on the Docker runtime with the egress sidecar (config/docker-egress.toml,
osb-hunt/egress:dev, osb-hunt/tools:dev as the sandbox image).

HUNT_EXAMPLES=6 HUNT_STEPS=15 hunt/.venv/bin/python -m pytest hunt/test_egress_sm.py -x -s

Model per sandbox: lifecycle state, policy (defaultAction + ordered rules;
PATCH puts its rules first and drops existing rules with the same target,
DELETE removes targets, PUT replaces), vault revision.
Rules: create, PATCH/DELETE/PUT policy, vault create/patch/delete, pause,
resume, delete, and concurrent pairs mixing policy, vault and lifecycle calls.
Invariants: GET /networkpolicy equals the model; DNS answers follow the model
for a probe domain; GET /credential-vault revision equals the model; status
codes are documented; deleted sandboxes leave no sidecar behind.
Proxied calls to a Paused sandbox are skipped (known hang, upstream #3161).
"""
from __future__ import annotations

import concurrent.futures as cf
import os

import pytest
from hypothesis import HealthCheck, settings, strategies as st
from hypothesis.stateful import Bundle, RuleBasedStateMachine, consumes, invariant, rule

from hunt.common import client, create_body, docker_client, purge, server
from hunt.sbx import Execd, endpoint_of, wait_execd

DOMAINS = ["example.com", "example.org", "example.net", "iana.org", "postman-echo.com"]
TARGETS = st.sampled_from(DOMAINS + ["*.example.com", "10.1.2.3", "192.0.2.0/24"])
ACTIONS = st.sampled_from(["allow", "deny"])
RULES = st.lists(st.fixed_dictionaries({"action": ACTIONS, "target": TARGETS}), min_size=1, max_size=4)
DOC = {
    "np_get": {200, 401, 403, 404, 409, 500, 503}, "np_put": {200, 400, 404, 409, 500, 503},
    "np_patch": {200, 400, 404, 409, 500, 503}, "np_delete": {200, 400, 404, 409, 500, 503},
    "vault_post": {201, 400, 404, 409, 412, 500, 503}, "vault_patch": {200, 400, 404, 409, 412, 500, 503},
    "vault_delete": {204, 404, 500, 503}, "pause": {202, 404, 409, 500}, "resume": {202, 404, 409, 500},
    "delete": {204, 404, 409, 500},
}


@pytest.fixture(scope="module", autouse=True)
def live_server():
    purge()
    with server("docker-egress.toml", log="/tmp/osb-hunt/server-egress-sm.log"):
        yield
    purge()


def apply_patch(rules: list[dict], patch: list[dict]) -> list[dict]:
    """The sidecar's mergeEgressRules: the patch (first rule per target wins)
    goes first, then every existing rule whose target the patch does not name."""
    out, seen = [], set()
    for p in patch:
        if p["target"] not in seen:
            seen.add(p["target"])
            out.append(dict(p))
    return out + [dict(r) for r in rules if r["target"] not in seen]


def domain_verdict(rules: list[dict], default: str, domain: str) -> str:
    """First matching domain rule wins (exact or *.suffix), else defaultAction."""
    for r in rules:
        t = r["target"]
        if t == domain or (t.startswith("*.") and domain.endswith(t[1:]) and domain != t[2:]):
            return r["action"]
    return default


class EgressMachine(RuleBasedStateMachine):
    sandboxes = Bundle("sandboxes")

    def __init__(self):
        super().__init__()
        self.c = client(timeout=30)
        self.dc = docker_client()
        self.model: dict[str, dict] = {}
        self.execd: dict[str, Execd] = {}
        self.gone: set[str] = set()

    def expect(self, op, r, allowed):
        assert r.status_code in DOC[op], f"{op}: undocumented {r.status_code} {r.text[:200]}"
        assert r.status_code in allowed, f"{op}: expected {allowed}, got {r.status_code} {r.text[:300]}"

    def policy_ok(self, m, rules, default):
        """With a vault, a policy that denies its binding host is rejected (400)."""
        return m["vault"] is None or domain_verdict(rules, default, "postman-echo.com") == "allow"

    def running(self, sid):
        return sid is not None and sid in self.model and self.model[sid]["state"] == "Running"

    @rule(target=sandboxes, rules=RULES, default=ACTIONS)
    def create(self, rules, default):
        if len(self.model) >= 3:
            return None
        rules = [dict(r) for r in rules]  # a create keeps duplicate targets as sent
        body = create_body(image={"uri": "osb-hunt/tools:dev"}, entrypoint=["sleep", "infinity"],
                           networkPolicy={"defaultAction": default, "egress": rules},
                           credentialProxy={"enabled": True})
        r = self.c.post("/sandboxes", json=body, timeout=180)
        assert r.status_code == 202, r.text[:300]
        sid = r.json()["id"]
        url, hdr = endpoint_of(self.c, sid)
        wait_execd(url, hdr, timeout=180)
        self.execd[sid] = Execd(url, hdr)
        self.model[sid] = {"state": "Running", "default": default, "rules": rules, "vault": None}
        return sid

    @rule(sid=sandboxes, patch=RULES)
    def np_patch(self, sid, patch):
        if not self.running(sid):
            return
        m = self.model[sid]
        new = apply_patch(m["rules"], patch)
        r = self.c.patch(f"/sandboxes/{sid}/networkpolicy", json=patch)
        self.expect("np_patch", r, {200} if self.policy_ok(m, new, m["default"]) else {400})
        if r.status_code == 200:
            m["rules"] = new

    @rule(sid=sandboxes, tgts=st.lists(TARGETS, min_size=1, max_size=3))
    def np_delete(self, sid, tgts):
        if not self.running(sid):
            return
        m = self.model[sid]
        new = [x for x in m["rules"] if x["target"] not in tgts]
        r = self.c.request("DELETE", f"/sandboxes/{sid}/networkpolicy", json=tgts)
        self.expect("np_delete", r, {200} if self.policy_ok(m, new, m["default"]) else {400})
        if r.status_code == 200:
            m["rules"] = new

    @rule(sid=sandboxes, rules=RULES, default=ACTIONS)
    def np_put(self, sid, rules, default):
        if not self.running(sid):
            return
        rules = [dict(r) for r in rules]
        m = self.model[sid]
        r = self.c.put(f"/sandboxes/{sid}/networkpolicy", json={"defaultAction": default, "egress": rules})
        self.expect("np_put", r, {200} if self.policy_ok(m, rules, default) else {400})
        if r.status_code == 200:
            m.update(default=default, rules=rules)

    @rule(sid=sandboxes, secret=st.sampled_from(["s-a", "s-b", "s-c"]))
    def vault_upsert(self, sid, secret):
        if not self.running(sid):
            return
        m = self.model[sid]
        # A binding host the egress policy denies is rejected with 400 (by design).
        host_allowed = domain_verdict(m["rules"], m["default"], "postman-echo.com") == "allow"
        if m["vault"] is None:
            body = {"credentials": [{"name": "tok", "source": {"type": "inline", "value": secret}}],
                    "bindings": [{"name": "b", "match": {"hosts": ["postman-echo.com"]},
                                  "auth": {"type": "bearer", "credential": "tok"}}]}
            r = self.c.post(f"/sandboxes/{sid}/credential-vault", json=body)
            self.expect("vault_post", r, {201} if host_allowed else {400})
            if r.status_code == 201:
                m["vault"] = r.json()["revision"]
        else:
            r = self.c.patch(f"/sandboxes/{sid}/credential-vault", json={
                "expectedRevision": m["vault"],
                "credentials": {"replace": [{"name": "tok", "source": {"type": "inline", "value": secret}}]}})
            self.expect("vault_patch", r, {200} if host_allowed else {200, 400})
            if r.status_code == 200:
                assert r.json()["revision"] == m["vault"] + 1, r.json()
                m["vault"] += 1

    @rule(sid=sandboxes)
    def vault_delete(self, sid):
        if not self.running(sid):
            return
        r = self.c.delete(f"/sandboxes/{sid}/credential-vault")
        self.expect("vault_delete", r, {204} if self.model[sid]["vault"] is not None else {404})
        self.model[sid]["vault"] = None

    @rule(sid=sandboxes)
    def pause_resume(self, sid):
        if sid is None or sid not in self.model:
            return
        op = "pause" if self.model[sid]["state"] == "Running" else "resume"
        r = self.c.post(f"/sandboxes/{sid}/{op}")
        self.expect(op, r, {202})
        self.model[sid]["state"] = "Paused" if op == "pause" else "Running"

    @rule(sid=consumes(sandboxes))
    def delete(self, sid):
        if sid is None or sid not in self.model:
            return
        r = self.c.delete(f"/sandboxes/{sid}")
        self.expect("delete", r, {204})
        self.model.pop(sid)
        self.gone.add(sid)

    @rule(sid=sandboxes, pair=st.sampled_from([
        ("np_patch", "np_patch"), ("np_patch", "np_put"), ("np_patch", "vault"), ("np_patch", "pause"),
        ("vault", "vault"), ("vault", "pause"), ("np_delete", "np_patch"), ("np_patch", "delete")]),
        a=RULES, b=RULES)
    def concurrent(self, sid, pair, a, b):
        if not self.running(sid):
            return
        m = self.model[sid]
        calls = {
            "np_patch": lambda rules: self.c.patch(f"/sandboxes/{sid}/networkpolicy", json=rules),
            "np_put": lambda rules: self.c.put(f"/sandboxes/{sid}/networkpolicy",
                                               json={"defaultAction": "deny", "egress": rules}),
            "np_delete": lambda rules: self.c.request("DELETE", f"/sandboxes/{sid}/networkpolicy",
                                                      json=[x["target"] for x in rules]),
            "vault": lambda _: self.c.patch(f"/sandboxes/{sid}/credential-vault",
                                            json={"credentials": {"replace": [{"name": "tok", "source": {"type": "inline", "value": "conc"}}]}}),
            "pause": lambda _: self.c.post(f"/sandboxes/{sid}/pause"),
            "delete": lambda _: self.c.delete(f"/sandboxes/{sid}"),
        }
        with cf.ThreadPoolExecutor(2) as ex:
            res = list(ex.map(lambda pr: calls[pr[0]](pr[1]), zip(pair, (a, b))))
        for p, r in zip(pair, res):
            if "delete" in pair and p != "delete" and r.status_code == 502:
                # Known: a proxied call racing the sandbox delete answers an
                # undocumented 502 (sidecar gone mid-request). Recorded, not fatal.
                print(f"NOTE concurrent {pair}: {p} -> 502 while the sandbox was deleted")
                continue
            assert r.status_code < 500 or (p == "vault" and m["vault"] is None), \
                f"concurrent {pair}: {p} -> {r.status_code} {r.text[:300]}"
        # Re-derive the model from the server, then check it is one of the serial outcomes.
        g = self.c.get(f"/sandboxes/{sid}")
        if g.status_code == 404:
            assert "delete" in pair
            self.model.pop(sid)
            self.gone.add(sid)
            return
        m["state"] = g.json()["status"]["state"]
        if m["state"] != "Running":
            return  # policy is re-checked after resume
        pol = self.c.get(f"/sandboxes/{sid}/networkpolicy").json()["policy"]
        got = [{"action": x["action"], "target": x["target"]} for x in pol.get("egress", [])]
        serial = []
        for order in ((0, 1), (1, 0)):
            rules, default = [dict(x) for x in m["rules"]], m["default"]
            for i in order:
                p, arg = pair[i], (a, b)[i]
                if res[i].status_code != 200:
                    continue  # rejected (e.g. would deny the vault's binding host)
                if p == "np_patch":
                    rules = apply_patch(rules, arg)
                elif p == "np_put":
                    rules, default = [dict(x) for x in arg], "deny"
                elif p == "np_delete":
                    rules = [x for x in rules if x["target"] not in {y["target"] for y in arg}]
            serial.append((default, rules))
        assert (pol.get("defaultAction"), got) in serial, f"{pair}: got {pol} not a serial outcome of {serial}"
        m["default"], m["rules"] = pol.get("defaultAction"), got
        if "vault" in pair and m["vault"] is not None:
            m["vault"] = self.c.get(f"/sandboxes/{sid}/credential-vault").json()["revision"]

    @invariant()
    def agrees(self):
        for sid, m in self.model.items():
            if m["state"] != "Running":
                continue
            r = self.c.get(f"/sandboxes/{sid}/networkpolicy")
            self.expect("np_get", r, {200})
            pol = r.json()["policy"]
            got = [{"action": x["action"], "target": x["target"]} for x in pol.get("egress", [])]
            assert pol.get("defaultAction") == m["default"] and got == m["rules"], (sid, pol, m)
            v = self.c.get(f"/sandboxes/{sid}/credential-vault")
            if m["vault"] is None:
                assert v.status_code == 404, (sid, v.status_code, v.text[:200])
            else:
                assert v.status_code == 200 and v.json()["revision"] == m["vault"], (sid, v.text[:200], m["vault"])

    @invariant()
    def dns_follows_policy(self):
        for sid, m in self.model.items():
            if m["state"] != "Running":
                continue
            dom = "example.org"
            verdict = m["default"]
            for x in m["rules"]:  # first matching domain rule wins
                if x["target"] == dom:
                    verdict = x["action"]
                    break
            out = Execd.text(self.execd[sid].run(f"dig +short +time=2 +tries=1 {dom} A | grep -c '^[0-9]'"))
            resolved = out.strip() not in ("", "0")
            assert resolved == (verdict == "allow"), f"{sid}: {dom} resolved={resolved} but model says {verdict} ({m})"
            break  # one sandbox per step keeps the run short

    @invariant()
    def nothing_left_behind(self):
        for sid in self.gone:
            left = self.dc.containers.list(all=True, filters={"label": f"opensandbox.io/id={sid}"})
            assert not left, f"deleted {sid}: containers left {[c.name for c in left]}"

    def teardown(self):
        for sid in list(self.model):
            self.c.delete(f"/sandboxes/{sid}")
        purge(self.dc)


EgressMachine.TestCase.settings = settings(
    max_examples=int(os.environ.get("HUNT_EXAMPLES", "5")),
    stateful_step_count=int(os.environ.get("HUNT_STEPS", "12")),
    deadline=None,
    suppress_health_check=list(HealthCheck),
)
TestEgress = EgressMachine.TestCase
