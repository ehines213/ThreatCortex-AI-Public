# Phase 11A.1 · Security remediation register

**Baseline** [Phase 11A audit](security-audit.md), revision `9d601e49b3ca52566380a50a046d6c92393d57d9`. The verification below covers the working tree on 22 December 2026. The original audit counts describe the earlier revision.

**Deployment decision** Single trusted user on localhost only. Do not expose the API or dashboard through port forwarding, a tunnel or a shared proxy. Keep optional AI off until the approved local inference service and its separate key are available. The controls below do not authorize remote deployment.

## Resolved within scope

| ID | Decision and evidence | Residual risk and verification |
| --- | --- | --- |
| A1 | **Operator action, Phase 09.** The operator confirmed bearer rotation and successful authentication with the replacement. No values are recorded. | **Old-token rejection was not tested.** The historical result is operator-provided. Synthetic invalid-token tests do not establish retirement of the earlier credential. Keep secrets out of editor context. |
| A4 | **Supported API launch path.** README uses `python -m threatcortex.api` throughout. `src/threatcortex/api/__main__.py` disables access logs, proxy headers and WebSockets. Its formatter emits fixed warning/error labels without original messages, arguments or traceback text. | The disposable loopback test `test_supported_api_logs` checked stdout and stderr across 200, 401, 422 and 413 with synthetic markers. `test_sanitized_server_format` checks exception and stack suppression. Direct ASGI commands, external proxies, OS tracing and debug tooling are outside the supported boundary. |
| A8 | **Unattended inference.** `analysis/config.py`, `worker/__main__.py`, `worker/jobs.py` and `analysis/service.py` require a validated inference credential for startup and scheduled processing, including one-shot mode. A key matching the configured REST bearer is rejected. A missing configured file cannot silently downgrade authentication. | Worker tests exercise absent, insecure, removed, reused and valid credentials and failure before database access. Local credential validation does not prove endpoint identity or server acceptance. A manually invoked analysis CLI retains its separate optional-key policy. |

## Mitigated, with remaining controls

### A5 · Application resource budgets

- The supported launcher uses one worker, a concurrency limit of 32, backlog of 64, three-second keep-alive and a 16 KiB incomplete h11 event limit. These are application settings, not system-wide quotas.
- `api/main.py` rejects declared bodies or transfer encoding on data routes. The shared authenticated token bucket holds 60 requests and refills five per second. An exhausted budget returns 429. Database admission uses eight nonblocking slots with a 503 response on saturation. Both supply retry guidance. Existing query, pagination, database and serialized response bounds remain. Health bypasses the application read budget but still shares the HTTP listener.
- `ingestion/parse.py` enforces structural limits while constructing the defused XML tree, retaining DTD, entity and external reference prohibitions. The original 2 MiB ceiling also applies to projected XML. Limits are detailed in the [threat model](threat-model.md).
- **Evidence** includes offline budget refill, slot release on error, unsupported bodies, XML depth, count, name length, attributes and projection tests. The isolated API still serves authorized reads.
- **Residual risk** includes shared-budget contention, slow clients, memory before serialization checks, and work outside the worker. Phase 11B owns container CPU, PID and memory limits, egress controls and isolated capacity tests.

### A9 · Lock loss and recovery

- `worker/runner.py` and `worker/__main__.py` inspect exclusive advisory lock ownership in the current database via `pg_locks`. Guard connections use a two-second PostgreSQL statement timeout. A probe does not reacquire the lock. The child checks the original leader PID and its own lock before and after work and periodically during it. A stale child exits even if another leader now holds the same key.
- Leadership uncertainty cancels work without normal shutdown grace. Child guard loss or contention stops further scheduling. Diagnostic output is limited to approved event names, known source identifiers, timestamps, elapsed time and bounded integer counters. Raw exceptions and request contents stay out of these events.
- `analysis/service.py` permits one further scheduled attempt after at least 30 minutes only for a sole persisted model timeout, unavailable or busy result. Two attempts end automatic retries for that identity. Rejections, quarantine, HTTP errors and success suppress resubmission. The scan cursor and configured per-run cap still apply. A retry becomes eligible after the cooldown and may run later.
- **Evidence** includes supervisor cancellation tests, guard failure tests, actual PostgreSQL unlock with a live session, stale supervisor PID rejection in a spawned child, duplicate exclusion, SIGTERM cleanup and synthetic retry timing/ceiling tests.
- **Residual risk** includes polling gaps, transport stalls beyond SQL statement limits, PID reuse, manual concurrency, interrupted attempt history and effects committed before cancellation. There is no exactly-once guarantee. After a lock alert, stop automatic restarts, confirm the surviving owner, inspect sanitized run outcomes and database availability, then restart one supervisor. Do not manually delete suppression history or bypass an active lock.

### A10 · Evidence, backups and analyst review

The [evidence policy](evidence-policy.md) defines custody, minimization, proposed retention windows, backup encryption and restore checks, human review and AI provenance. Documentation is complete. The policy is operational. Automated deletion, backup execution, immutable review history and independent verification of factual accuracy remain outside this change. Existing tests check rejection, current evidence and required review flags. No live restore or disposal was performed.

## Accepted for the single-user MVP only

**A3** · `.streamlit/config.toml` retains loopback binding, CORS, XSRF protection and disabled static serving. The dashboard delegates reads to its server credential. Any local user able to access that port can see the same data. This is acceptable only on a trusted single-user host. No shared-user authentication system was introduced.

## Deferred and open

| ID | Evidence and remaining risk | Next action |
| --- | --- | --- |
| A2 | The same local account can still access stronger configuration. Database bootstrap material remains in Compose environment configuration. Read-only PostgreSQL tests still pass. | Phase 11B will separate accounts, mounts and bootstrap credentials. Verify isolation of each service and child process. |
| A6 | Package constraints and the PostgreSQL major tag do not reproduce exact artifacts. Image and model provenance remain unverified. | Phase 11B will address release locks, image digests, SBOMs, artifact verification and container resource isolation. |
| A7 | **Open advisory, no suppression.** Installed Pillow 13.0.0 is affected by [CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9). The reviewed record lists no fixed release as of this check. Streamlit 1.69.0 depends on Pillow. | Track the upstream fix. Recheck before release or any image feature. Upgrade to a verified compatible fixed version when available, rerun dependency scanning and repeat dashboard tests. |

**A7 reachability** The affected operation is integer division or modulo in Pillow ImageMath. Static review found no direct Pillow or ImageMath call in application source and no ImageMath reference in the installed Streamlit Python source. The dashboard displays untrusted content as text without upload, camera or publisher image processing. `test_dashboard_text_only_boundary` guards direct imports and relevant widget calls. `test_safe_report` verifies literal media references. This supports low observed application reachability. It does not prove a transitive or future path impossible. No dependency exclusion or advisory ignore rule was added.

## Verification

| Check | Result |
| --- | --- |
| Offline suite | 699 passed |
| Isolated PostgreSQL 17 suite | 28 passed, one existing Starlette TestClient deprecation warning |
| Temporary database migration round trip and schema check | Passed, disposable project and volume removed |
| Installed dependency consistency | `pip check` passed. This is separate from vulnerability status. |
| Diff whitespace review | `git diff --check` passed |

```sh
.venv/bin/python -m pytest -q
.venv/bin/python scripts/test_postgres.py
.venv/bin/python -m pip check
git diff --check
```

The integration harness creates a new Compose project, random synthetic database credentials, a dynamic loopback port and a disposable volume. The API logging check runs an isolated child using the supported launcher on an inherited temporary socket. The audit did not test a live model, live feeds, the development database, production logs, browser network behavior or existing containers.

## Phase 11B follow-up for the full deployment only

The earlier findings remain applicable to host development. See the [deployment evidence](full-deployment.md) and [complete Scout advisory list](full-image-advisories.csv).

- **A2 addressed for CPU services.** Bootstrap uses peer authentication. Separate file mounts scope raw role passwords to migration, worker and API respectively. Only the dashboard and API share the REST token. The isolated harness checks mount destinations, effective privileges, worker inserts, API read-only grants and authenticated reads. GPU key separation was checked in rendered configuration only. The Docker operator remains privileged.
- **A5 mitigated.** The CPU harness checks enforced container limits and network membership. Disk growth, saturation under load and GPU capacity need operational controls.
- **A6 mitigated.** The full deployment pins four image references and 60 hashed wheels. Build installation uses no network. Scout produced an application SPDX inventory and scanned all four runtime images. Outstanding critical advisories and untested GPU runtime prevent release clearance. Operators must verify model provenance independently.
- **A7 open.** The locked Pillow version still produces CVE-2026-137940 in pip-audit. No advisory was excluded.

## Phase 11B.1 · [Supply chain review](image-review.md)

**A6 remains mitigated, release held.** Compared 88 critical/high image matches against branch-specific records and inventories. Release candidate totals fell from 9 critical, 79 high and 688 overall to 4 critical, 14 high and 515 overall. The database Perl modules remain installed. Hold GPU deployment separately for the six outstanding Noble updates and hardware acceptance. Preserve the [baseline](full-image-advisories.csv), [decisions](image-triage.csv), [candidate results](rc-image-advisories.csv) and [inventory](rc-packages.csv). A7 remains open. The Python lock, service credentials and network boundaries were unchanged.

## Phase 11B.2 · [Container candidate and acceptance gates](container-candidate.md)

The two 11B.1 package blockers are addressed in the isolated candidate. PostgreSQL uses native Alpine tools without the vulnerable Debian Perl modules. The CUDA derivative installs vendor fixes for all six Ubuntu highs. The final affected-image scans report no critical or high matches. The runtime inventories agree with SPDX. The unmodified app and gateway retain their 11B.1 findings, including A7. A6 remains mitigated. Hold GPU activation until the operator verifies model provenance, authentication, schema behavior, offload and rollback on dedicated hardware. Require explicit review of the residual libxslt uncertainty and scanner coverage before release.

## GPU acceptance follow-up · 22 December 2026

The [single-request synthetic acceptance](container-candidate.md#final-synthetic-gpu-acceptance--22-december-2026) passed on the existing isolated project. Production validation and independent request-schema checks passed. The measured HTTP latency was 1,882 ms and device utilization peaked at 97%. Five offline probe tests passed. This evidence covers the synthetic check only. Existing supply chain risks, model provenance, rollback readiness and the operator decision on unattended processing remain separate.

## Phase 11C · Release held · 22 December 2026

- **A6 remains mitigated.** [Local results](ci-findings.txt) include 218 Trivy application matches across package instances, including 53 high rows covering 16 IDs, and zero database matches. Reconcile each with vendor evidence and the earlier image decisions. These counts use a different scanner and scope. The gateway and inference images were outside this run. Preserve libxslt uncertainty and the previous GPU conditions.
- **A7 remains open.** Both pip-audit and Trivy identify Pillow 13.0.0 CVE-2026-137940. Retain the reachability analysis and upgrade plan above.
- **CI review pending.** Triage all 54 Bandit results and privately verify five potential secrets. Scanner matches alone do not confirm exposure. Rotate any confirmed credentials. A3 remains limited to the trusted single-user deployment. No historical disposition grants a CI exception.
- **Verified locally.** 718 offline and 28 integration tests passed, as did Compose validation, disposable CPU smoke and restore, locked installation, pip check and actionlint. Security findings block the [release gate](ci.md). Hosted execution and repository protections remain unverified.

## Phase 11C.1 · 22 December 2026 · Hold

See the [gate review](gate-triage.md), [54 Bandit decisions](bandit-review.csv), [Scout and Trivy reconciliation](image-reconciliation.csv) and [pending proposals](proposed-exceptions.csv). No approval has been granted. Earlier records remain historical evidence.

- Two B607 findings in the host acceptance script and one B108 worker heartbeat finding were addressed. Revalidate the host probe on dedicated hardware before the next GPU decision.
- A6 remains mitigated. Six installed pip matches cleared. All 53 high application matches remain. The current Alpine database contains libxslt. Do not attribute its unresolved coverage to the current slim gateway.
- A7 remains open. No real credential was identified in the five reviewed snapshot matches. A3 and all existing deployment limits remain in force.

## OpenSSL CVE-2026-120664

**Open · applicability unresolved · no exception.** The [hosted scan at eb0c7c9](security-lifecycle.md#candidate-hosted-verification) added one advisory across three Debian binary packages from the same OpenSSL source. All three were installed at `3.5.10-1~deb13u1`.

| Package | Trivy severity |
| --- | --- |
| `libssl3t64` | UNKNOWN |
| `openssl` | UNKNOWN |
| `openssl-provider-legacy` | UNKNOWN |

[Debian’s tracker](https://security-tracker.debian.org/tracker/CVE-2026-120664) lists the Trixie security version as vulnerable. Debian considers the issue minor and postponed the fix until the next OpenSSL Debian Security Advisory. No fixed Trixie version was listed at review.

The scan establishes package presence. Whether the application reaches the affected certificate verification path remains unresolved. Localhost deployment still permits outbound TLS connections to external sources, so exposure to untrusted certificate chains remains a residual risk. Keep certificate verification enabled and retain all three matches. Review runtime TLS library use, monitor Debian updates and verify a fixed version in a future rebuild and rescan before closing the finding. All 212 earlier matches retain their recorded dispositions.
