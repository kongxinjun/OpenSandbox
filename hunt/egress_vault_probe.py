"""networkPolicy CRUD + enforcement and Credential Vault (transparent MITM) on
the Docker runtime with the round-3 egress image (mitmproxy included).

Uses a real public echo service (postman-echo.com) as the upstream so that
injected headers can be observed from inside the sandbox; example.com is the
second allowed host and 1.1.1.1 / neverssl.com stay denied.

    hunt/.venv/bin/python -m hunt.egress_vault_probe [--only NAME ...]
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import time

from hunt.common import client, server
from hunt.sbx import Execd, live_sandbox

RESULTS: list[tuple[str, bool, str]] = []
ECHO = "postman-echo.com"
POLICY = {"defaultAction": "deny", "egress": [{"action": "allow", "target": ECHO},
                                              {"action": "allow", "target": "example.com"}]}


def report(name: str, ok: bool, detail: str = ""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}"[:1500], flush=True)


class Box:
    def __init__(self, sid: str, e: Execd):
        self.sid, self.e = sid, e
        self.c = client()

    def sh(self, cmd: str, timeout: int = 30) -> str:
        ev = self.e.run(cmd, timeout=timeout * 1000)
        return Execd.text(ev) + Execd.text(ev, "stderr")

    def curl(self, url: str, *args: str) -> tuple[str, str]:
        out = self.sh(f"curl -sS -m 8 -o /tmp/body -w '%{{http_code}}' {' '.join(args)} '{url}'; echo; cat /tmp/body")
        code, _, body = out.partition("\n")
        return code.strip(), body

    def echo_auth(self, path: str = "/headers") -> str | None:
        code, body = self.curl(f"https://{ECHO}{path}")
        try:
            return json.loads(body).get("headers", {}).get("authorization")
        except json.JSONDecodeError:
            return f"<{code} {body[:120]!r}>"

    def np(self, method: str, body=None):
        """(status, policy) - GET/PATCH/DELETE wrap the policy in {"policy": ...}."""
        r = self.c.request(method, f"/sandboxes/{self.sid}/networkpolicy", json=body)
        if not r.headers.get("content-type", "").startswith("application/json"):
            return r.status_code, r.text
        j = r.json()
        return r.status_code, (j.get("policy", j) if isinstance(j, dict) else j)

    def vault(self, method: str, path: str = "", body=None):
        r = self.c.request(method, f"/sandboxes/{self.sid}/credential-vault{path}", json=body)
        try:
            return r.status_code, r.json()
        except json.JSONDecodeError:
            return r.status_code, r.text


def reachable(b: Box, host: str) -> bool:
    code, _ = b.curl(f"https://{host}/")
    return code not in ("000", "")


def t_policy_crud(b: Box):
    st, pol = b.np("GET")
    report("np_get_matches_create", st == 200 and {r["target"] for r in pol.get("egress", [])} >= {ECHO, "example.com"},
           f"{st} {pol}")
    report("np_enforced_initial", reachable(b, "example.com") and not reachable(b, "www.wikipedia.org"),
           "example.com allowed, wikipedia denied")
    st, _ = b.np("PATCH", [{"action": "allow", "target": "www.wikipedia.org"}])
    ok_add = reachable(b, "www.wikipedia.org")
    st2, _ = b.np("DELETE", ["www.wikipedia.org"])
    ok_del = not reachable(b, "www.wikipedia.org")
    report("np_patch_then_delete_enforced", st == 200 and st2 == 200 and ok_add and ok_del,
           f"patch={st} reachable_after_patch={ok_add} delete={st2} blocked_after_delete={ok_del}")
    st, _ = b.np("PUT", {"defaultAction": "deny", "egress": [{"action": "allow", "target": ECHO}]})
    report("np_put_replaces", st == 200 and not reachable(b, "example.com") and reachable(b, ECHO),
           f"put={st}")
    b.np("PUT", POLICY)


def t_policy_concurrent_patch(b: Box):
    targets = [f"t{i}.example.org" for i in range(12)]
    with cf.ThreadPoolExecutor(12) as ex:
        codes = list(ex.map(lambda t: b.np("PATCH", [{"action": "allow", "target": t}])[0], targets))
    st, pol = b.np("GET")
    got = {r["target"] for r in pol.get("egress", [])}
    missing = sorted(set(targets) - got)
    report("np_concurrent_patch_no_lost_update", not missing and set(codes) == {200},
           f"codes={sorted(set(codes))} missing={missing}")
    with cf.ThreadPoolExecutor(12) as ex:
        codes = list(ex.map(lambda t: b.np("DELETE", [t])[0], targets))
    st, pol = b.np("GET")
    left = sorted({r["target"] for r in pol.get("egress", [])} & set(targets))
    report("np_concurrent_delete", not left and set(codes) == {200}, f"codes={sorted(set(codes))} left={left}")
    b.np("PUT", POLICY)


def vault_body(secret: str, paths=None):
    match = {"hosts": [ECHO]}
    if paths:
        match["paths"] = paths
    return {"credentials": [{"name": "tok", "source": {"type": "inline", "value": secret}}],
            "bindings": [{"name": "echo", "match": match, "auth": {"type": "bearer", "credential": "tok"}}]}


def t_vault_inject(b: Box):
    b.vault("DELETE")
    st, state = b.vault("POST", body=vault_body("s3cret-A", paths=["/headers"]))
    leaked = "s3cret-A" in json.dumps(state)
    got = b.echo_auth("/headers")
    other = b.echo_auth("/get")
    report("vault_create_and_inject", st == 201 and got == "Bearer s3cret-A" and other is None and not leaked,
           f"create={st} rev={state.get('revision') if isinstance(state, dict) else state} /headers={got!r} /get={other!r} value_in_response={leaked}")
    reads = [b.vault("GET"), b.vault("GET", "/credentials"), b.vault("GET", "/credentials/tok"),
             b.vault("GET", "/bindings"), b.vault("GET", "/bindings/echo")]
    report("vault_reads_hide_values", all(s == 200 for s, _ in reads) and "s3cret" not in json.dumps([r for _, r in reads]),
           f"codes={[s for s, _ in reads]}")
    unknown = [b.vault("GET", "/credentials/nope")[0], b.vault("GET", "/bindings/nope")[0]]
    report("vault_unknown_names_404", unknown == [404, 404], f"{unknown}")


def t_vault_patch_semantics(b: Box):
    st, state = b.vault("GET")
    rev = state.get("revision")
    s1, r1 = b.vault("PATCH", body={"expectedRevision": rev, "credentials": {"replace": [{"name": "tok", "source": {"type": "inline", "value": "s3cret-B"}}]}})
    after = b.echo_auth("/headers")
    s2, _ = b.vault("PATCH", body={"expectedRevision": rev, "credentials": {"replace": [{"name": "tok", "source": {"type": "inline", "value": "s3cret-C"}}]}})
    s3, _ = b.vault("PATCH", body={"credentials": {"add": [{"name": "tok", "source": {"type": "inline", "value": "x"}}]}})
    s4, _ = b.vault("PATCH", body={"credentials": {"delete": ["nope"]}})
    s5, _ = b.vault("PATCH", body={"credentials": {"delete": ["tok"]}})  # binding still references it
    final = b.echo_auth("/headers")
    # The lifecycle spec says a stale expectedRevision fails with 412.
    report("vault_patch_semantics", s1 == 200 and after == "Bearer s3cret-B" and s2 == 412 and s3 in (400, 409)
           and s4 in (400, 404, 409) and s5 == 400 and final == "Bearer s3cret-B",
           f"replace={s1} inject_after={after!r} stale_rev={s2} add_existing={s3} delete_missing={s4} "
           f"delete_referenced={s5} final={final!r}")


def t_vault_concurrent_patch(b: Box):
    rev = b.vault("GET")[1]["revision"]

    def one(i):
        return b.vault("PATCH", body={"expectedRevision": rev, "credentials": {"replace": [
            {"name": "tok", "source": {"type": "inline", "value": f"race-{i}"}}]}})[0]
    with cf.ThreadPoolExecutor(10) as ex:
        codes = list(ex.map(one, range(10)))
    rev2 = b.vault("GET")[1]["revision"]
    got = b.echo_auth("/headers")
    report("vault_concurrent_expected_revision", codes.count(200) == 1 and set(codes) <= {200, 412} and rev2 == rev + 1,
           f"codes={codes} rev {rev}->{rev2} injected={got!r}")


def t_vault_pause_resume(b: Box):
    before = b.echo_auth("/headers")
    b.c.post(f"/sandboxes/{b.sid}/pause")
    for _ in range(60):
        if b.c.get(f"/sandboxes/{b.sid}").json()["status"]["state"] == "Paused":
            break
        time.sleep(0.5)
    b.c.post(f"/sandboxes/{b.sid}/resume")
    for _ in range(60):
        if b.c.get(f"/sandboxes/{b.sid}").json()["status"]["state"] == "Running":
            break
        time.sleep(0.5)
    time.sleep(2)
    after = b.echo_auth("/headers")
    st, pol = b.np("GET")
    report("vault_and_policy_survive_pause", before == after and before is not None and st == 200,
           f"before={before!r} after={after!r} policy={st}")


def t_vault_delete(b: Box):
    st = b.vault("DELETE")[0]
    got = b.echo_auth("/headers")
    again = b.vault("DELETE")[0]
    g = b.vault("GET")[0]
    report("vault_delete_stops_injection", st == 204 and got is None, f"delete={st} injected_after={got!r} delete_again={again} get={g}")


def t_vault_host_variants(b: Box):
    b.vault("POST", body=vault_body("s3cret-H"))
    res = {}
    for url in (f"https://{ECHO.upper()}/headers", f"https://{ECHO}./headers", f"https://{ECHO}:443/headers",
                f"http://{ECHO}/headers"):
        code, body = b.curl(url)
        try:
            res[url] = json.loads(body).get("headers", {}).get("authorization")
        except json.JSONDecodeError:
            res[url] = f"<{code}>"
    # Binding defaults to https only: the http:// request must not carry the secret.
    report("vault_host_variants", res[f"http://{ECHO}/headers"] is None,
           json.dumps(res))
    b.vault("DELETE")


CHECKS = [t_policy_crud, t_policy_concurrent_patch, t_vault_inject, t_vault_patch_semantics,
          t_vault_concurrent_patch, t_vault_pause_resume, t_vault_delete, t_vault_host_variants]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args()
    with server("docker-egress.toml"):
        with live_sandbox(image={"uri": "osb-hunt/tools:dev"}, entrypoint=["sleep", "infinity"],
                          networkPolicy=POLICY, credentialProxy={"enabled": True}) as s:
            b = Box(s.id, Execd(s.execd, s.headers))
            for _ in range(30):  # wait for the MITM CA to be trusted
                if "ok" in b.sh("ls /usr/local/share/ca-certificates/opensandbox-mitmproxy-ca.crt >/dev/null && echo ok"):
                    break
                time.sleep(1)
            for chk in CHECKS:
                if args.only and chk.__name__[2:] not in args.only:
                    continue
                try:
                    chk(b)
                except Exception as ex:
                    report(chk.__name__[2:], False, f"exception {type(ex).__name__}: {ex}")
    print(f"\n{sum(ok for _, ok, _ in RESULTS)}/{len(RESULTS)} passed")


if __name__ == "__main__":
    main()
