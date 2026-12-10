# hunt/ — bug-hunting harness for OpenSandbox

Not for upstream. Lives on the fork's `hunt/harness` (2026-11-25/26), `hunt/round2`
(2026-12-01, upstream main `011d66936`) and `hunt/round3` (2026-12-10, upstream main
`ac2b0c969`) branches only.

Everything runs against the **real** lifecycle server (Docker runtime) and a
locally built execd, on one Docker daemon. One hunt run at a time: the server
port is fixed and `purge()` removes every container labelled `opensandbox.io/id`.

## Setup

```bash
cd server && uv sync --all-groups && cd ..
uv venv --python 3.12 hunt/.venv
uv pip install --python hunt/.venv/bin/python schemathesis hypothesis httpx docker pyyaml pytest
uv pip install --python hunt/.venv/bin/python -e sdks/sandbox/python     # only for p05
hunt/execd-image/build.sh           # -> osb-hunt/execd:dev from this checkout
docker pull busybox:latest          # sandbox image used everywhere
```

`hunt/common.py` defaults `DOCKER_HOST` to Colima's socket; override it for
Docker Desktop. `HUNT_SERVER_DIR=<worktree>/server` runs a different server
checkout (used to verify fix branches with the same probes).

## Tools

| Command | What it does |
|---|---|
| `server/.venv/bin/python ../hunt/contract_diff.py` (from `server/`) | Static diff of `specs/sandbox-lifecycle.yml` against the server's own `app.openapi()`: operations, parameters, request/response schemas (required, defaults, enums, bounds), status codes. Mostly noise from schema style; useful as a checklist. |
| `hunt/.venv/bin/python -m hunt.run_st [st args]` | Starts the server, creates a live sandbox, runs schemathesis (`--checks all`, examples + coverage + fuzzing + stateful phases) over the lifecycle spec. Hooks (`hunt/st/hooks.py`) point 70% of `sandboxId` path params at the live sandbox and force `busybox` / no volumes on creates. |
| `hunt/.venv/bin/python -m hunt.run_st_execd [st args]` | Same, over `specs/execd-api.yaml`, against execd inside a real sandbox (direct host port). Jupyter and isolated-session routes are excluded. |
| `hunt/.venv/bin/python -m pytest hunt/test_lifecycle_sm.py` | Hypothesis state machine: create / delete / pause / resume / renew (incl. shortening to force expiry) / metadata merge-patch / snapshot / concurrent pairs on one sandbox. Invariants after every step: GET == model == container state on the daemon, list totals and `state` / `metadata` filters, deleted ⇒ 404 and no container, documented status codes, error bodies are `ErrorResponse`. `HUNT_EXAMPLES`, `HUNT_STEPS`. |
| `server/.venv/bin/python -m hunt.fault_sweep --op OP` | In-process `DockerSandboxService` on the real daemon; the k-th Docker Engine API request of OP is answered with a synthetic 500 (docker-py raises the real `APIError`), for every k. Then: no leaked containers / sidecars / auto-created volumes / reserved host ports, GET agrees with the daemon, the operation can be retried, final delete is clean. OPs: `create`, `create_pvc`, `delete`, `pause`, `resume`, `renew`. `--status 404` injects NotFound instead. |
| `hunt/.venv/bin/python -m hunt.probes.<name>` | Minimal reproductions, one per finding. |
| `hunt/.venv/bin/python -m hunt.smoke` | Create → endpoint → execd ping → pause → resume → delete. |
| `EXECD_BASE=... hunt/.venv/bin/python -m hunt.execd_probe` | execd directly (pair with `go build -race` on the host, see below): foreground SSE integrity (300k lines, stdout/stderr interleave, `\r` / `\r\n` / unterminated fragments, a 17 MiB line), exit codes, timeouts, 96 concurrent commands, client disconnect, background logs with cursor (complete, incremental, past-end, negative), interrupts, 64 MiB upload/download sha256, byte ranges and 416, line reads, raw-socket upload cut mid-body (target file must survive), download disconnects (fd leaks via `lsof`), concurrent uploads to one path, bash sessions (state, concurrent runs, timeout, delete while running, 64 concurrent sessions). |
| `hunt/.venv/bin/python -m hunt.execd_file_stress --seconds 60` | Random concurrent upload / download / mv / delete / info / list / search / replace / chmod / mkdir / rmdir on a few paths; flags non-ENOENT 5xx and downloads that match no uploaded blob (torn writes). |
| `hunt/egress-image/build.sh` | `osb-hunt/egress:dev` from this checkout (host cross-compile + debian slim with iptables/nftables; no mitmproxy, so credential-vault MITM is not covered). |
| `hunt/.venv/bin/python -m hunt.egress_probe [--only basic pause restart snapshot]` | Server with `config/docker-egress.toml` (`dns+nft`): deny-default enforcement, PATCH semantics (first rule per target wins, replace in place), PUT replace, a validation matrix of odd targets/ports (no 5xx), pause/resume keeps runtime policy, sidecar restart, restore from a snapshot with a new policy. `HUNT_EGRESS_CONFIG` picks another config. |
| `hunt/.venv/bin/python -m hunt.expiry_race [--egress] [--ops renew snapshot delete pause concurrent]` | Fires renew / snapshot / delete / pause at expiry + offset (offsets sweep the boundary); checks renew-200 ⇒ alive, snapshot ends Ready-with-image or Failed-without, no containers of a 404 sandbox, no orphan snapshot images; plus 4 concurrent snapshots and restore racing a snapshot delete. |
| `hunt/.venv/bin/python -m hunt.sdk_contract` | Wire names declared by the hand-written Go / C# / Kotlin SDKs (`json:` tags, `JsonPropertyName`, `@SerialName`) that no spec defines, and required spec properties an SDK never names. Python/TS are generated: regenerate (`scripts/generate_api.py`, `pnpm gen:api`) and diff instead. |

Kubernetes: `hunt/config/k8s.toml` runs the server against a kind cluster with
the controller started on the host (`go run ./kubernetes/cmd/controller`).

## Probes

| Probe | Finding |
|---|---|
| `p03_snapshot_reports_paused` | Docker snapshot (`docker commit`, pause=True) runs outside the lifecycle lock: GET says Paused, pause → 409, resume accepted mid-commit. Fixed on `fix/docker-snapshot-lifecycle-lock`. |
| `p04_restart_persistence` | Renewed expiry, metadata patch, pause and an expiry that passes while the server is down all survive a restart (no bug; kept as a regression check). |
| `p06_k8s_delete_during_create` | Kubernetes: deleting a sandbox while its create waits keeps the create open until POD_READY_TIMEOUT, then 504. Fixed on `fix/k8s-create-wait-stops-on-delete`. |
| `p05_sdk_error_mapping` | Python SDK on 422 `{"detail": [...]}`: `SandboxApiException` with `code=UNEXPECTED_RESPONSE`, `message=None`. |
| `p08_paused_proxy_hangs` | Docker: proxied calls to a Paused sandbox wait for the shared client's 180 s timeout (504) and hold its pool; 100 of them delay another sandbox's `/networkpolicy` from 0.01 s to 177 s. Fixed on `fix/docker-proxy-rejects-paused`. |
| `p09_expiry_leaks_sidecar` | Docker: pause/snapshot racing expiry; sidecar cleanup lags the 404 by a few seconds but nothing leaks (no bug; regression check). |
| `p10_snapshot_delete_conflict_strands` | Docker: deleting a snapshot whose image a restored sandbox uses answers 409 but leaves it `Deleting` (no longer restorable), and the next server start deletes it. Fixed on `fix/snapshot-delete-conflict-keeps-ready`. |

Security-relevant probes are kept out of this branch until disclosed privately.

## Results so far (2026-11-25, main `178cfe32f`)

* fault_sweep: pause / resume / renew / create (22 calls) clean; `create_pvc` leaks the auto-created volume when the inspect right after `create_volume` fails (k=3).
* schemathesis lifecycle: 404/405/400 framework errors return `{"detail": ...}` (fixed on `fix/error-response-framework-errors`); request validation answers 422 `{"detail": [...]}` where the spec says 400 `ErrorResponse`; `X-Request-ID` is a 32-hex string, spec says `format: uuid`.
* schemathesis execd: no crash in 1386 cases; client errors (empty path, unknown user, missing session) answered as 500 `RUNTIME_ERROR`.
* state machine (40 examples x 20 steps): only the snapshot/pause interaction above.
* kind round (`hunt/k8s_round.py`): create/get/list/patch/renew-shorten-expiry/concurrent delete clean; delete during create waits for the full ready timeout (p06).

## Round 2 (2026-11-26, upstream main `06ff79763`, fixes from `faa30a96f`)

Host-run execd with the race detector (macOS; isolated sessions and uid/gid
paths need Linux):

```bash
(cd components/execd && go build -race -o /tmp/osb-hunt/bin/execd-race .)
mkdir -p /tmp/osb-hunt/execd-host/work && cd /tmp/osb-hunt/execd-host/work
/tmp/osb-hunt/bin/execd-race --port 45772 > ../execd.log 2>&1 &
EXECD_PID=$! hunt/.venv/bin/python -m hunt.execd_probe; grep -c "DATA RACE" /tmp/osb-hunt/execd-host/execd.log
```

* execd: 26/31 probe checks pass and no data race under `-race` (probes plus 60 s of file stress). The rest are known: foreground commands survive a client disconnect by design (maintainers declined #2083 / #2762 for SSE resume), 416 is plain text (#3005), client errors answered 500 (round 1 H), `/files/replace` writes in place so concurrent readers see a truncated file (#2889 / #2890).
* egress (`dns+nft`): enforcement, PATCH/PUT semantics and the validation matrix are clean; errors relayed from the sidecar are plain text, not `ErrorResponse`.
* snapshots / expiry: renew and delete are exact at the expiry boundary; findings p08 and p10 above.
* SDKs: Go wire names all in the specs; C# serializes `NetworkRuleAction` as `"Allow"` / `"Deny"` (the `[JsonPropertyName]` on enum members is ignored by `JsonStringEnumConverter`), accepted only because server and sidecar lowercase it; TS regenerates clean; Python egress client still lags `dropEstablished` (round 1 I).
* kind: create/patch/renew/expiry/concurrent delete clean, delete during create now 409 at once (upstream fix of round 1 D), `IMAGE_PULL_FAILING` reported while a pull fails.

## Round 2, part 2 (2026-12-01, upstream main `011d66936`, branch `hunt/round2`)

### Images (all host cross-compiled; no BuildKit needed)

| Script | Image | What it adds |
|---|---|---|
| `execd-image/build.sh` | `osb-hunt/execd:dev` | now also static bwrap 0.11.2, `opensandbox-session-gate`, `opensandbox-launcher` (alpine build stage), so isolated sessions and the hardening launcher work |
| `egress-image/build.sh` | `osb-hunt/egress:dev` | now with the pinned mitmproxy 11.0.2 (CPython 3.11) and mitmscripts, laid out like the official image: transparent MITM and Credential Vault run |
| `jupyter-image/build.sh` | `osb-hunt/jupyter:dev` | python 3.11 + jupyter_server + ipykernel registered as `python` (execd skips the `python3` spec); also has bash/setpriv for isolated sessions |
| `tools-image/build.sh` | `osb-hunt/tools:dev` | debian + curl, ca-certificates, dig, nc: sandbox image for network probes (bootstrap installs the MITM CA) |
| `k8s/setup.sh` | `osb-hunt/image-committer:dev`, `osb-hunt/k8s-server:dev` | image-committer (host-built + nerdctl) for K8s pause/resume, and a uv image that runs the server from the mounted checkout inside the kind network |

### New tools

| Command | What it does |
|---|---|
| `hunt/.venv/bin/python -m hunt.isolated_probe` | Isolated sessions (bwrap) on a real sandbox: capabilities, overlay vs. outside view, output fidelity vs. `/session`, strict env passthrough, 8 concurrent runs in one session, background run + log cursor, timeout kills the tree, delete while running, idle GC, unknown ids, files API paths, 32 concurrent sessions + cleanup (no bwrap / dirs / mounts left) |
| `hunt/.venv/bin/python -m hunt.jupyter_probe` | execd `/code`: per-context state and isolation, stdout/stderr/result/error events, 200k lines, an 8 MiB line, CR/CRLF, interrupt, concurrent runs in one and in many contexts, client disconnect, delete a context while it runs, kernel death, contexts API, default context |
| `hunt/.venv/bin/python -m hunt.egress_vault_probe` | `config/docker-egress.toml` + MITM: networkPolicy GET/PATCH/DELETE/PUT and their enforcement from inside the sandbox, 12 concurrent PATCH/DELETE (lost updates), Credential Vault create/inject (real HTTPS echo upstream), path scoping, value redaction on every read, PATCH semantics incl. `expectedRevision`, 10 racing PATCHes, pause/resume keeps vault and policy, delete stops injection, host variants (case, trailing dot, :443, http) |
| `HUNT_EXAMPLES=4 HUNT_STEPS=12 hunt/.venv/bin/python -m pytest hunt/test_egress_sm.py` | Hypothesis state machine over networkPolicy + vault + pause/resume/delete with concurrent pairs (policy x policy, policy x vault, policy x pause, policy x delete, vault x pause); invariants: GET policy == model, every concurrent result is one of the two serial outcomes of the calls that succeeded, DNS answers follow the model, vault revision, no sidecar left after delete. The model follows the sidecar's `mergeEgressRules` (patch rules first, same-target rules dropped; creates and PUTs keep duplicate targets) and the vault constraint (a policy that denies a binding host is rejected with 400) |
| `hunt/.venv/bin/python -m hunt.sdk_diff` | Same scenarios through the Python, Go (`sdk_diff/go`) and TS (`sdk_diff/ts`, built SDK in `dist/`) SDKs against one server; prints every normalized field that differs (errors: status / code / message present, exec output, exit codes, binary + unicode-path file round trip, mode) |
| `server/.venv/bin/python -m hunt.fault_sweep --op create_egress\|snapshot\|restore\|snapshot_delete` | New fault-sweep operations: create with an egress sidecar; snapshot (record must end Ready-with-image or Failed-without, source Running and unpaused); restore from a snapshot (no leak, retry works); snapshot delete (retry removes record and image) |
| `hunt/.venv/bin/python -m hunt.chaos --mode kill\|cut` | Server SIGKILL at a random point of create / create_egress / pause / resume / snapshot / delete / renew, then restart; or Docker API cut (a hunt-owned unix-socket proxy closes every connection for 1-5 s). Checks orphans, sidecars, API vs. container state, stuck snapshots, orphan snapshot images, deletability |
| `hunt/.venv/bin/python -m hunt.run_st_egress` | schemathesis over `specs/egress-api.yaml` against a live sidecar (auth header from `GET /endpoints/18080`), then checks the sidecar still enforces |
| `hunt/.venv/bin/python -m hunt.contract_diff_components` | Route-level diff of `execd-api.yaml` vs. execd's gin router and `egress-api.yaml` vs. the sidecar mux / method switches |
| `hunt/go/fuzz.sh [regex]` | Go fuzz targets copied into their packages for the run and removed afterwards: egress compiled domain index vs. first-match linear scan (+ JSON round trip), `EvaluateIP` explicit deny, execd `ParseRange` vs. `net/http`, ingress host/URI route parsers. `FUZZTIME=60s`; crashers land in `hunt/go/crashers/` |
| `FUZZTIME=60s hunt/go/in_linux.sh 'hunt/go/fuzz.sh ExportLine'` | Linux-only fuzz: values exported in a real bash 5 must survive `parseExportLine` (how bash sessions carry env between runs) |
| `hunt/go/in_linux.sh 'cd components/execd && go test -race ./...'` | `-race` (and Linux-only tests: nft, netns, cgroups, bwrap) in a privileged golang container; same for `components/egress` and `kubernetes` (envtest via setup-envtest, see the report) |

### Kubernetes (kind), 2026-12-01

```bash
hunt/k8s/setup.sh                      # kind + registry:2 on the kind network + images + CRDs
hunt/k8s/run_controller.sh &           # host controller with --snapshot-registry=<reg>:5000/sandboxes --snapshot-registry-insecure
hunt/k8s/run_server.sh                 # server container on the kind network, route to the Pod CIDR
HUNT_PORT=18081 hunt/.venv/bin/python -m hunt.k8s_round3
hunt/k8s/teardown.sh                   # PRUNE=1 also removes the images
```

`k8s_round3.py`: execd through the server proxy (`use_server_proxy=true`: 50k-line SSE, 16 MiB upload/download, bash session), the Pod IP endpoint from inside the kind network (`docker exec` into the server container), pause/resume round trip through the commit Job and the registry (file survives), and pause edge cases (pause twice, resume while Pausing, renew / metadata while Paused, proxy while Paused, delete while Paused / Pausing leaves no BatchSandbox, Pod, SandboxSnapshot or Job).

### New probes

| Probe | Finding |
|---|---|
| `p11_session_env_ansi_c` | bash session: a variable whose value has a newline / tab / control byte comes back as `$'...'` text in the next run |
| `p13_code_stream_hangs_after_context_delete` | `/code`: deleting a context while one of its cells runs answers 200, but that run's SSE stream never ends (pings only); also before #3228. Fixed locally on `fix/execd-code-run-ends-on-context-delete` |
| `p15_execd_cache_container_leak` | Docker: the server's temporary `sandbox-execd-<uuid>` container (reads execd artifacts, runs `tail -f /dev/null`, no labels) survives a server crash or a failed remove forever; startup reconciliation never sees it |
| `p14_snapshot_timeout_leaves_image` | Docker snapshot vs. a 5 s Docker API timeout (`config/docker-short-timeout.toml`): no leak, the daemon cancels the commit (regression check) |

`HUNT_EXECD_IMAGE=<tag>` runs any probe against another execd image (e.g. a fix-branch build).

### Results (2026-12-01, main `011d66936`)

* bash sessions: values with control characters are corrupted from the second run on (p11), including multi-line env passed at sandbox creation. Fixed locally on `fix/execd-session-env-ansi-c`; the Linux bash differential fuzz finds it in < 1 s on main and is clean for 360k execs on the fix.
* `/code`: p13 above. Interrupt, kernel death, concurrent contexts, 200k lines, CR/CRLF fine; a second run in a busy context is refused ("session is busy") by design.
* isolated sessions: foreground stdout events drop line endings and blank lines (`a\n\nb\r\nc` -> `a`, `b`, `c`), unlike `/command`, `/session` (#2318) and the same session's background logs; files API answers 500 for paths outside the workspace; idle GC runs every 60 s.
* egress state machine: no inconsistency left after modelling the merge order and the vault/policy constraint; the lifecycle spec's "replace them in place" for PATCH does not match the implementation (patch rules move to the front, as the egress spec's "higher priority" says).
* egress / vault: policy CRUD and enforcement, concurrent PATCH/DELETE, MITM injection, redaction, pause/resume all clean. A stale `expectedRevision` answers 409 (sidecar) where the lifecycle spec says 412. A proxied policy call racing the sandbox delete answers an undocumented 502 (state machine). Egress API is lenient: empty-body `PUT /policy` resets to deny-all, `PATCH /credential-vault` with `null` bumps the revision.
* SDK differential: Python / Go / TS agree on 13 of 14 scenarios; the 14th is the 422 validation error (each SDK reports it differently, none with a message).
* fault_sweep: `create_pvc` still leaks the auto-created volume at k=3 (inspect after create); `snapshot` k=10 (inspect after a successful commit) leaves the image of a Failed snapshot until the record is deleted; `create_egress`, `restore`, `snapshot_delete` clean.
* chaos: the execd cache container leaks when the server dies while it exists (p15; found by listing all containers after the chaos run, the chaos check itself only looked at labelled ones). Otherwise, server SIGKILL at any point of create/egress create/pause/resume/snapshot/delete/renew and a Docker API cut leave nothing orphaned after restart; during the cut, create/delete answer a plain-text `500 Internal Server Error` (unhandled `requests.ConnectionError`, no generic exception handler).
* Go: `-race` clean for execd, egress and the controller (envtest); fuzz targets clean except the bash differential above.
* kind: pause/resume through the commit Job and registry keeps the rootfs; proxy and Pod-IP paths fine; deletes while Paused/Pausing clean up everything.

## Round 3 (2026-12-10, upstream main `ac2b0c969`, branch `hunt/round3`)

Direction: server, controller, Kubernetes runtime and the lifecycle. execd only as
regression and where it crosses the lifecycle. Everything from the earlier rounds
still runs on this main (`hunt/regress.sh` runs them one after another).

### New infrastructure

| Piece | What it does |
|---|---|
| `gate.py` | HTTP-aware Docker Engine API proxy (unix socket). Requests are parsed and matched by method + path regex; a rule can **hold** a call until released, delay it, fail it with a status, or drop the connection. Holding `POST /containers/<id>/pause`, `/unpause`, `/kill`, `/commit`, `/containers/<id>/start` or `/containers/create` keeps a Docker sandbox inside Pausing / Resuming / Deleting / snapshot-in-progress / Pending / creating for as long as the test needs. Upgraded (hijacked) connections are piped raw. |
| `k8s/kgate/` + `k8s/kgate.sh` | Kubernetes API fault proxy (Go, stdlib only): plain HTTP in, mTLS to the kind API server out, so the server (`config/k8s-kgate.toml`) and the host controller (`KUBE=kgate run_controller.sh`) both talk through it. Rules by method / path regex / user agent (server = `openapi`, controller = `controller`) / watch or not / probability / count; actions `error` (any status), `delay`, `close`, `hold`; `POST /__hunt/cut` closes every in-flight request including watches. |
| `run_controller.sh` | `RACE=1` builds the controller with `-race`; metrics on `:18092` (plain HTTP) for goroutines and RSS; `KUBE=kgate` goes through the fault proxy. |

### New tools

| Command | What it does |
|---|---|
| `python -m hunt.matrix --runtime docker\|k8s` | **Lifecycle matrix**: every operation (GET, list filter, delete, pause, resume, renew, metadata, snapshot, endpoints, proxy, networkPolicy, credential-vault, execd command, execd file) x every state (running, paused, pending, creating, pausing, resuming, deleting, snapshotting, restoring, expiring, failed, terminated) = 168 cells per runtime, none hand-picked. Per cell: status documented in the spec, error body is ErrorResponse, blocked-while-held, GET / list / runtime truth agree after the call and after release, a 2xx has its effect (pause -> Paused, renew -> expiresAt, metadata visible, delete -> 404), final delete leaves nothing. `HUNT_MATRIX_EGRESS=1` gives every sandbox an egress sidecar. K8s cells run 4 at a time (`--jobs`). `--summary file.jsonl` prints the table. |
| `python -m hunt.pairs --runtime docker\|k8s` | **Pairwise concurrency**: every unordered pair of {pause, resume, renew, metadata a, metadata b, snapshot, delete} (28 incl. self-pairs) from Running and from Paused, barrier-released on one sandbox. Oracle without a model: the same pair run serially both ways and each op alone; the concurrent settled observation must equal one of them, every refused call is a clean 4xx ErrorResponse. Settles only when GET (cache) and list (live) agree twice. |
| `python -m hunt.diff_runtimes a.jsonl b.jsonl` | **Docker vs. Kubernetes differential** over two matrix runs: code, error code, settled state, 2xx effect and leftovers per cell. |
| `python -m hunt.k8s_chaos` | **Kubernetes fault injection** (owns the controller process): controller SIGKILL mid create/pause/resume/delete/snapshot; K8s API 5xx / dropped connections / 8 s delays for the server or the controller only (kgate); cut of all in-flight requests; Pod deleted / evicted (Running, Paused); BatchSandbox edited behind the server (replicas, pause, expireTime past/dropped, image, labels); server container killed mid-op. After each: orphan Pods / BatchSandboxes, stuck transitional states, API vs. Pod, deletability, and a 60 s-timeout canary that must expire. |
| `python -m hunt.soak --runtime docker\|k8s --minutes 30` | **Churn soak** (create, egress create, delete, pause, resume, renew, metadata, snapshot, restore, snapshot delete, ping, expiry) with bounded live sandboxes; samples containers / sidecars / execd cache containers / volumes / networks / snapshot images and records, server fds / RSS / threads (Docker); Pods / BatchSandboxes / SandboxSnapshots / Jobs, controller goroutines / RSS, server fds (K8s). Docker runs `config/docker-soak*.toml`: a 100-port host range, so leaked port reservations show up as failed creates. Reports idle floor vs. start and the slope of process metrics. |
| `python -m hunt.targeted docker\|k8s [names]` | **Tests aimed at PRs merged since 12-01**: renew during create (Docker), lastTransitionAt monotonic (both, #3319), sidecar host-port retry (#3424), OOM status (#3267), stopped-sandbox ops (#3320), pod name prefix through metadata / pause / resume / delete (#3184, #3337), unschedulable platform fail-fast (#2359), resourceRequests across pause/resume (#3352). |
| `python -m hunt.sdk_diff` (`HUNT_SDKS=py,go,ts,kotlin,csharp`) | SDK differential now also drives the **Kotlin** SDK (`sdk_diff/kotlin`, built against this checkout via mavenLocal) and the **C#** SDK (`sdk_diff/csharp`, `dotnet run` in `mcr.microsoft.com/dotnet/sdk:9.0` on the Docker VM, execd through the server proxy). |
| `regress.sh` | Runs smoke, every fault_sweep op, the regression probes, the lifecycle state machine, expiry_race and contract_diff; one summary line each. |

### New probes

| Probe | Finding |
|---|---|
| `p16_k8s_paused_proxy_hangs` | Kubernetes: right after Paused (and while Resuming) the server still resolves the old Pod IP from the informer cache; proxied `/proxy`, `/networkpolicy`, `/credential-vault` calls hang for the 180 s client timeout (504) while holding a pooled connection; afterwards a Paused sandbox answers 404 `POD_IP_NOT_AVAILABLE` "may still be starting". Docker answers 409 since #3162 / #3320. |
| `p17_k8s_pause_while_stopping` | Kubernetes: `POST /pause` on a sandbox that is being deleted (Stopping) answers 202 (resume and snapshot answer 409). |
| `p18_k8s_concurrent_pause_lost` | Kubernetes: two concurrent pauses (regression check; the "lost pause" seen once in `pairs` was a stale cached GET, not a lost pause). |
| `p19_docker_delete_during_create` | Docker: a sandbox is listed as soon as its container exists; a delete in that window answers 204 and create then fails with 500; a renew answers 200 and is overwritten by create's own expiry (the sandbox dies at its original time). Fixed locally by holding the lifecycle lock in create. |
| `p20_docker_egress_api_exited_sandbox` | Docker: an egress sandbox whose container exited answers /networkpolicy and /credential-vault with 502 (the egress API goes through execd's /proxy route; #3320 judges it by the sidecar). |

### Not covered (why)

* fast-sandbox (fsb): needs Firecracker, i.e. `/dev/kvm` on the node; the Colima VM has no KVM (`nestedVirtualization: false`), enabling it means restarting the shared VM.
* Pools / poolRef, agent-sandbox provider, ingress gateway mode, ConfigMap tenants under kgate faults: not exercised dynamically this round.

### Results (2026-12-10, main `ac2b0c969`)

* Matrix: Docker 168 + K8s 168 + Docker-with-egress 96 cells. Violations: Docker renew in Pending/Restoring is lost (p19); K8s proxied calls to Paused/Resuming hang 180 s (p16), Failed/Terminated answer 502; K8s pause on a Stopping sandbox answers 202 (p17); egress API of an exited Docker sandbox answers 502 (p20); the rest are the known no-sidecar networkpolicy/vault forwarding (private advisory) and the known snapshot-commit lock (#3127).
* targeted: #2359's platform fail-fast never fires on a real cluster (scheduler messages always carry a "preemption: 0/N ... Preemption is not helpful" summary, which the checker treats as transient); #3319, #3184/#3337, #3352, #3267, #3320 behave.
* pairs: K8s 56 / Docker 56 pairs; mismatches traced to the stale cached K8s GET (harness fixed) and the known commit lock.
* K8s chaos (49 scenario runs): controller kill, API 5xx/close/slow for server and controller, cut, Pod delete/evict, BatchSandbox edits, server restart all converge; no orphans, canaries expire. Commit Job Pods can outlive a snapshot delete by > 3 min after a controller kill (GC delay). Controller `-race`: no race, no panic.
* soak (3 x 32 min): no leaked containers, sidecars, volumes, ports, snapshot images/records, Pods, BatchSandboxes or Jobs; Docker 5xx are almost all the delete-during-create race; controller RSS grows under `-race` (not confirmed without it).
* SDK diff (Python, Go, Kotlin, C#): 13/14 identical, the 14th is a normalization artifact.
