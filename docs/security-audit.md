# ThreatCortex AI · Phase 11A pre-release security audit

**22 December 2026 · Revision 9d601e49b3ca52566380a50a046d6c92393d57d9 · Audit only**

This sanitized record preserves the Phase 11A baseline. Locations, scanner versions and test counts refer to that revision. The A1 correction below records subsequent operator clarification about Phase 09. For the current decision, changes and verification see the [Phase 11A.1 remediation register](remediation-register.md).

## Baseline decision

Hold shared or remote deployment. Use the dedicated API launcher for single-user loopback evaluation. Keep automated inference off until the intended endpoint, credentials and process isolation have been reviewed. No evidence established remote compromise, unauthorized database writes, a working injection path or disclosure of rejected AI output. This review cannot establish their absence.

Severity reflects the likely impact under the stated prerequisites. Confidence refers to the evidence for the condition. A deployment limitation described in the threat model is treated as accepted for the local MVP only. No formal acceptance for public deployment is implied.

## Prioritized findings

### A1 · Prior bearer exposure · High potential impact · Resolved by operator action

**Evidence correction.** The operator confirmed that the REST API bearer token was rotated in Phase 09 and authentication with the replacement succeeded. This is historical operator evidence. No old-token rejection test was performed. No credential value was retrieved, compared, replayed or recorded during this review.

An earlier editor selection included the bearer outside its intended boundary. At the baseline, `src/threatcortex/api/main.py` lines 30–45 authorized access to all protected reads through a shared credential. The history scan found no confirmed committed credential.

**Impact and residual risk.** An active bearer and access to the API permit intelligence reads. The API role has no application write grant. Successful replacement authentication alone does not verify retirement across every service instance or establish whether earlier misuse occurred.

**Follow-up.** Keep secrets out of editor context and command lines. Future rotations should include a separate retirement check in an isolated synthetic environment. This recommendation is not a completed test.

### A2 · Shared credentials weaken role separation · High impact, high confidence, documented local limitation

**Evidence.** compose.yaml:4–11 passes bootstrap, migration, writer and reader passwords to the database container. scripts/init_env.py:6–10 generates shared configuration. src/threatcortex/db/connection.py:10–24 and api/__main__.py:8–16 under src/threatcortex read that file. Worker children inherit environment and account access. Both local secret files inspected by metadata were mode 0600, which protects against other ordinary users but does not separate processes running as the owner. The API reader role itself passed its denial tests.

**Prerequisites and impact.** Compromise of an account with access to shared configuration or the database container environment can expose stronger credentials and undermine the reader/writer boundary. No escape from the database grants was demonstrated.

**Action.** Provision roles separately, remove bootstrap and migration material from steady-state services, and use isolated service accounts with individually mounted credentials. See [Docker Compose secrets guidance](https://docs.docker.com/compose/how-tos/use-secrets/).

**Regression.** Give every role a unique synthetic marker. Verify that each process and its children can read only intended markers, including through mounts and inherited environment. Repeat the database grant tests.

### A3 · Dashboard delegates all reads to its server identity · High on shared hosts, high confidence, documented local limitation

**Evidence.** .streamlit/config.toml:1–15 binds to loopback with CORS and XSRF protections enabled. src/threatcortex/dashboard/app.py and dashboard/client.py:33–106 have no analyst sign-in. The server supplies its bearer. The API has a single scope. HTTP loopback does not authenticate the listening process.

**Prerequisites and impact.** Anyone able to use the dashboard port, including through a forwarded port, can view the same records as the operator. An untrusted process controlling the API listener could receive the dashboard credential. No browser bypass or interception was attempted.

**Action.** Keep the MVP on a trusted single-user host. Before shared use require authenticated sessions, explicit authorization, protected transport, verified backend identity and safe audit events. Prevent direct access around the identity layer.

**Regression.** Verify unauthenticated and expired sessions cannot initiate data reads in shared mode. Test separate users, disallowed origins and refusal to send the credential to an unverified backend.

### A4 · Search terms can enter access logs · Medium, high confidence, confirmed configuration inconsistency

**Evidence.** README.md:13 invokes Uvicorn directly. The installed Uvicorn 0.58.0 defaults to access logging and its h11 implementation calls get_path_with_query_string at lines 493–498. A synthetic check confirmed query retention. The dedicated launcher at src/threatcortex/api/__main__.py:15–16 disables access logging. The README example serves liveness without credentials by default. No actual sensitive log was inspected.

**Prerequisites and impact.** Running that entry point with configured credentials, or logging unauthenticated requests with query parameters, can retain analyst searches and CVE interests. This finding does not imply that Authorization headers are logged.

**Action.** Standardize on the dedicated launcher. Remove query strings from proxy and service logs. Use fixed route names, status, latency and non-sensitive accountability events.

**Regression.** Capture both output streams for supported launch paths and success, authentication and validation failures. Assert absence of synthetic query, header and exception markers.

### A5 · Resource limits do not cover the full pipeline · Medium, high confidence in gap, documented local limitation

**Evidence.** src/threatcortex/ingestion/fetch.py:52–75,113–136 caps bytes and time. ingestion/parse.py:18–62 builds the XML tree before limiting entries. worker/runner.py:58–72 enforces elapsed time. api/main.py:52–65,70–89 checks final size after serialization and sets database timeouts. compose.yaml:24–120 limits temporary storage and inference concurrency but lacks general CPU, memory and PID ceilings. No API request-rate policy or collector egress firewall is demonstrated.

**Prerequisites and impact.** Complex input from an approved publisher, an expensive backlog or repeated authorized requests could exhaust resources or delay collection. No live stress test or service outage was induced.

**Action.** Set process and container limits, bound parsing complexity, enforce per-client concurrency and rate budgets, and restrict egress to intended services. Preserve existing DNS validation and network deadlines.

**Regression.** In a quota-limited disposable environment, parse synthetic near-limit feeds, measure peak memory, exercise bounded request concurrency and verify health responsiveness and cleanup. Verify disallowed outbound destinations are denied without contacting external hosts.

### A6 · Release inputs are not fully reproducible · Medium, high confidence, confirmed build-control gap

**Evidence.** pyproject.toml:1–29 specifies ranges. No tracked fully resolved hash lock was found. compose.yaml:3 selects PostgreSQL by major tag. The two AI images are digest pinned at lines 28 and 95. No container vulnerability inventory, signed model provenance or binary attestation was verified.

**Prerequisites and impact.** New dependency resolutions or image pulls can differ from tested artifacts. No malicious dependency was found.

**Action.** Publish a reviewed dependency lock with hashes and an SBOM. Pin the tested database image digest, verify model provenance and scan the exact release artifacts. Schedule reviewed updates. See [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/).

**Regression.** Rebuild in two clean environments, compare installed versions and image digests, and require an integrity failure for a deliberately mismatched synthetic artifact.

### A7 · Pillow advisory · Low application risk observed, high confidence in package match, reachability unverified

**Evidence.** pip-audit identified Pillow 13.0.0 through Streamlit, CVE-2026-137940 / [GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9). The reviewed advisory rates it moderate and listed no patched version at audit time. Source review found no direct application Pillow import, image upload widget or ImageMath processing path.

**Prerequisites and impact.** The affected integer ImageMath operation must process attacker-influenced image data. A process crash is possible in affected applications. The package match is genuine. Application exploitability was not established.

**Action.** Track upstream, keep image processing outside this boundary and use a verified patched release when available. Record any exception with an owner and expiry.

**Regression.** Recheck the resolved artifact set against advisories and verify hostile-looking media references stay literal text without loading or processing images.

### A8 · Scheduled AI accepts keyless settings · Medium when enabled, high confidence, confirmed configuration behavior

**Evidence.** src/threatcortex/analysis/config.py:34–58 allows both key sources to be absent. analysis/client.py:114–128 then omits authorization. worker/__main__.py:75–79 validates that same configuration. A temporary synthetic environment reproduced acceptance without any network request. deploy/ai/nginx.conf:57–67 requires a key for protected routes. No gateway authentication bypass was demonstrated.

**Prerequisites and impact.** Both AI switches must be enabled. Missing credential configuration can send evidence to a configured keyless loopback service or produce failed requests at the intended gateway. An untrusted local listener remains a separate host risk.

**Action.** Require explicit protected inference configuration for unattended use, independent credentials and a verified service identity. Keep optional manual exceptions explicit.

**Regression.** Exercise missing, insecure and incorrect credentials with a stub. Verify an unattended run refuses to transmit evidence before configuration succeeds and never logs a credential.

### A9 · Recovery and monitoring gaps in scheduled work · Medium, high confidence in retry behavior, lock-loss impact unverified

**Evidence.** src/threatcortex/analysis/service.py:25–29,39–56 suppresses every previous scheduled attempt for the same evidence, model and prompt, including transient failures. worker/__main__.py:35–46 checks the supervisor session. worker/runner.py:36–48 holds a separate child session during work. No independent child-session health check or durable completion ledger was observed. nvd/client.py:27–47 maintains a local rate file. Duplicate-worker and graceful shutdown tests passed.

**Prerequisites and impact.** An inference outage can leave unchanged items skipped until manual intervention. Abrupt termination or loss of lock sessions could leave incomplete history or overlapping work. The latter was not reproduced.

**Action.** Keep quarantine and rejected-output suppression. Give only classified transient failures a finite retry budget and cooldown. Expose sanitized counters for skips, incomplete attempts and lost leadership. Consider durable fencing before multi-host deployment.

**Regression.** Simulate temporary unavailability followed by recovery, verify retry ceilings, ensure rejected results never resubmit, and test leadership loss during a synthetic stage with no outbound network.

### A10 · Stored source metadata and model trust · Medium, high confidence in behavior, documented residual risk

**Evidence.** src/threatcortex/ingestion/normalize.py:46–74 preserves nontracking query parameters. db/service.py:17–49 persists source metadata. analysis/evidence.py and analysis/guards.py:46–71,121–204 restrict and validate model inputs and outputs. api/queries.py:88–107 checks current evidence and review indicators. dashboard/views.py:230–257 revalidates narrative and citations. The database writer supplies evidence and stored drafts. Schema checks do not establish factual support.

**Prerequisites and impact.** Publisher-provided sensitive identifiers can remain in storage or backups. Incorrect but plausible claims can mislead analysts. No successful prompt injection, rejected-output disclosure or autonomous action was observed.

**Action.** Establish a collection and retention policy for URL parameters and identifiers. Protect backups and retain human review. Treat drafts as unverified evidence summaries. Require independent provenance before promotion.

**Regression.** Use synthetic metadata markers across storage, API, UI, logs and inference boundaries. Confirm only approved fields reach each destination. Verify stale or invalid summaries stay suppressed and analyst review remains mandatory.

## Controls and scanner triage

- **Outbound requests and XML.** The collector uses a registry, strict HTTPS authority checks, validated numeric DNS results, rejection of mixed public/private answers, verified TLS, disabled redirects, disabled environment proxies, bounded identity-encoded bodies and defusedxml preflight. Article URLs are not fetched. Synthetic tests exercised DNS, redirects, unsafe destinations, malformed documents and body limits. Live network isolation was not verified.
- **Database and API.** db/bootstrap.sql, db/api-role.inc and migrations/versions/0006_api.py restrict the reader. The isolated suite verified write denials even after requesting a read-write transaction. The reader cannot select raw AI history or canonical URLs. Tests covered bearer failures, unsupported input, parameterized lookup and stable pagination. No development role state was inspected.
- **Rendering and AI.** AppTest verified literal text, credential suppression, unavailable states and draft rejection. The inference client strips separate reasoning, screens narrative and checks citations. Compose declares a private inference network, restricted gateway routes, non-root AI services, read-only roots, dropped capabilities, no-new-privileges and bounded tmpfs. These are configuration observations, not live browser, GPU or firewall verification.
- **Logging.** The worker emits fixed statuses and counts. API exceptions become fixed messages. Blanket error suppression reduces diagnostic visibility. Retain structured error classes and counters without payloads or traces.
- **Bandit 1.9.4.** 3,542 source lines in src, scripts and migrations, zero scanner errors. Five B608 warnings concern fixed SQL fragments or allowlisted identifiers in api/queries.py and 0006_api.py. Three B404/B603 warnings concern fixed argument arrays in scripts/test_postgres.py under a trusted PATH. One B405 concerns ElementTree construction/serialization after defusedxml parsing. These nine warnings did not establish exploitable injection or unsafe parsing. One B110 at api/main.py:62 is deliberate error masking with an observability tradeoff. No high-severity Bandit alert.
- **detect-secrets 1.5.0.** Scanned offline with external credential verification disabled. Scanned 163 unique file blobs across 10 commits reachable from local refs plus commit messages. Four redacted candidates, all test fixtures at tests/test_nvd.py:86, test_ai_deployment.py:34, test_fetch.py:176 and test_database.py:16. No confirmed committed credential. Local secrets are ignored. The scan cannot cover deleted remote refs, unreachable objects, logs, editor history, ignored file contents or encoded secrets comprehensively.
- **pip-audit 2.10.1.** Queried PyPI for 67 installed public distribution/version pairs excluding the local editable project. One advisory, no skipped entries. pip check reported no broken requirements. This installed environment snapshot excludes container contents and future dependency resolutions.

## Verification record

- Full offline suite, 684 passed. Security-focused rerun, 569 passed, a subset of the 684.
- Disposable PostgreSQL suite, 20 passed. Migration 0006 upgrade, downgrade and re-upgrade completed without schema drift. The randomized project, container, network and volume were removed. One existing Starlette TestClient deprecation warning.
- Additional synthetic checks confirmed Uvicorn query retention, dedicated launcher log suppression and keyless inference configuration acceptance. These checks did not send requests.
- No application edits, remediation, development database access, existing container changes, external target testing, live inference, InfraCortex changes or Git commit. The audit used temporary scanner tooling. Package installation and public advisory metadata retrieval were separate from offline testing.

Recheck commands from the project root:

```sh
.venv/bin/python -m pytest -q --tb=no
.venv/bin/python -m pytest -q --tb=no tests/test_{fetch,ingestion,analysis,analysis_numbers,ai_deployment,api,dashboard,worker,database}.py
.venv/bin/python scripts/test_postgres.py
.venv/bin/python -m pip check
git status --porcelain
```

A release decision should additionally require a review of the deployed image digests, model hash, host access policy, egress policy, backup protection and browser behavior in an isolated staging environment.

## Phase 11C follow-up

The [CI policy](ci.md) and [remediation register](remediation-register.md) track later checks. The [local scan report](ci-findings.txt) records scanner observations separately from the original audit and vendor dispositions.
