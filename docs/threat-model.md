# Threat model

## Implemented in the manual collector

- Four fixed RSS/Atom endpoints are selectable. KEV and NVD each use a separate fixed HTTPS endpoint. Before constructing the HTTP client, the fetcher requires a multi-label ASCII DNS hostname with a letter-leading final label and either no explicit port or exactly `:443`. Invalid configuration fails with `invalid_source_config` before DNS or connection setup. This excludes IPv4, IPv6, mapped IPv6 and legacy numeric IPv4 spellings even for public addresses. This check matters because aiohttp can connect to IP literals without calling the custom resolver.
- The [aiohttp connector](https://docs.aiohttp.org/en/stable/client_reference.html#tcpconnector) receives numeric addresses from a validating resolver. It rejects the entire answer set on a nonpublic result, including multicast and selected IPv6 transition ranges. TLS verifies the approved hostname using the default trust store. Redirects, inherited proxies, cookies and automatic decompression are disabled.
- Connection and read timeouts are five seconds each. An outer 20-second asyncio deadline bounds the request including DNS and body streaming. Only HTTP 200 and identity encoding are accepted. Declared and streamed body sizes are capped at 2 MiB for RSS/Atom, 8 MiB for KEV and 4 MiB per NVD batch.
- DTDs are forbidden. Only selected metadata from up to 100 entries reaches Feedparser. The collector strips display markup and checks article URL syntax, scheme, userinfo, ports and literal IPs. It never resolves or visits article links. Errors exclude payloads and the CLI omits query strings by excluding URL fields.
- Offline tests exercise the resolver through the connector with mocked DNS and connection attempts. The mocked connection test checks that the TLS context requires certificates and hostname verification for the approved host. Synthetic feeds and mock responses exercise rejection, normalization and diagnostic redaction. Failure reports allow only registered source IDs, fixed codes and messages, and numeric status or size fields. These tests do not exercise live TLS handshakes.

## KEV trust boundary

JSON is untrusted. The collector rejects malformed UTF-8 or JSON, duplicate keys, empty catalogs, counts above 20,000, count mismatches, duplicate CVE IDs and invalid required metadata. It requires a dotted calendar version, UTC release timestamp, calendar dates and bounded text fields. Unknown metadata is ignored. No embedded links are visited and required actions are stored only as text.

The initial snapshot relies on the publisher’s declared count and HTTPS origin. A consistent but incomplete first snapshot cannot be detected by counting alone. Later updates must retain all stored CVEs and cannot move the release time backwards. Legitimate removals therefore block synchronization pending review. No independent signature or CVE assignment lookup is performed. A reported mention does not establish affected assets, exploitation or incident status.

The runtime role can select and insert the new records, update vulnerability observation times and refresh KEV metadata. It cannot delete entries, change mention links or rewrite run history. The JSON tree is parsed in memory and backfill may hold a long transaction on large datasets.

## NVD trust boundary

Only the fixed `https://services.nvd.nist.gov/rest/json/cves/2.0` destination receives NVD queries. Validated CVE IDs leave the local system and may reveal analyst interests. API keys are optional and confined to the request header. Do not enable header tracing or share local configuration. Returned reference URLs are ignored. Treat publisher descriptions and metric text as untrusted data. A score is reported metadata and cannot establish local exposure.

Requests are sequential. A POSIX file lock and timestamp under `.cache/` enforce seven seconds after each request even with a key. HTTP 429 starts a 60-second cooldown. This coordinates processes sharing one working directory only. Other installations and clients behind the same public IP can consume the shared quota. See [NIST API guidance](https://nvd.nist.gov/developers/start-here).

Duplicate JSON keys, malformed metadata, unexpected or repeated IDs, inconsistent totals and invalid scores reject the run. Scores must be finite numbers from 0 to 10 at one-decimal precision. The client does not recalculate scores from vectors. Missing records and failed responses leave stored rows intact. The runtime role can select and insert results and history, and update enrichment metadata only. Run history cannot be written during a database outage.

## Assessment trust boundary

Article text, CVE mentions and enrichment data remain untrusted. Publishers can influence keyword counts, alleged exploitation, dates and linked CVEs. The scorer uses fixed rules and validated literal terms. It never evaluates instructions, fetches links, executes actions or changes upstream data. Output includes matched rule terms and identifiers instead of raw article text. Treat the result as a review aid. Human verification is required before drawing conclusions about exposure, impact or incidents.

Profiles are operator-controlled local JSON. Use generic terms only. Version labels and matched terms are visible in CLI output and database records. Do not include internal names, addresses or credentials. Runtime privileges on assessments cover select, insert and updates to result fields only. The role has no grant to delete rows, update key columns or change the schema. A compromised writer could still alter rankings. Profiles are versioned by the operator, without signing or immutable storage.

## Local AI analysis

**Trust decision.** AI processing is disabled unless explicitly enabled with a configured model alias and endpoint. Only exact HTTP loopback addresses `127.0.0.1` and `[::1]` with a fixed `/v1/chat/completions` path and unprivileged port are accepted. Userinfo, query strings, redirects, proxies, cookies, DNS names and compressed responses are disallowed. The internet collectors retain their separate public-only HTTPS policy. No article, prompt, model response or CLI flag sets an inference URL.

The [optional Compose deployment](local-inference.md) authenticates protected requests using a shared bearer secret read from an owner-only file. The application sends it only in the Authorization header. A nonempty `AI_API_KEY` overrides `AI_API_KEY_FILE`. A configured unreadable or insecure file fails closed. The gateway blocks browser-origin traffic, suppresses upstream CORS headers and exposes only the health, model list and chat routes. It bridges an internal model network and a separate edge network. The model receives the inference credential but no database secrets. Restrict who can use the GPU, access either container, read the gateway's temporary authorization include or join the internal network.

Loopback HTTP does not authenticate the process listening on that port. Use a trusted host and independently verify the listener. The client never provides tools, shell access, database handles, credentials, browsing or remediation. It cannot sandbox a separately operated server. Isolate that process from the project directory, environment secrets and networks. Disable server request, response and reasoning logs. Data visible to the local server may remain in its memory or logs outside this application's control.

**Input controls.** A narrow database projection excludes URLs, environment configuration and asset inventories. Untrusted strings are screened individually and together using Unicode normalization, case folding and explicit patterns. Reason codes include `instruction_override`, `credential_request`, `role_impersonation`, `tool_request`, `sensitive_input` and `hidden_characters`. Oversized evidence is quarantined before submission. Simple discussion of prompt injection is permitted. Quoted attack instructions, IP addresses and some legitimate technical reporting can trigger false positives. Obfuscation, other languages, subtle instructions, unknown secret formats and private names can evade patterns. Use only approved public intelligence and keep sensitive data out of source records. No detector guarantees factual or instruction safety.

**Limits.** A page contains at most three items. An item admits four publishers and twelve linked CVEs at most. Evidence is limited to 4,608 serialized bytes, system plus user content to 6,144 bytes and the request to 12 KiB. The client requests at most 768 completion tokens and enforces a 32 KiB HTTP response limit. Input budgeting uses bytes because tokenizer and chat template overhead depend on the deployment. The server must enforce its own token context, memory and computation limits. Total request timeout is 60 seconds, connect timeout three seconds and read timeout 55 seconds. A nonblocking POSIX file lock under `.cache/` permits one local request at a time for processes sharing the project working directory. A timeout may leave computation running on the server. Other working directories and unrelated clients do not share this lock.

**Output controls.** The client requests nonstreaming schema-constrained JSON on every request and asks the server to disable thinking. It accepts a single completed assistant response. Separate reasoning fields are discarded. Tool calls, unexpected structures, duplicate JSON keys and inline reasoning markup are rejected. No raw response, trace, validation exception or rejected text is printed or persisted by the application. English plain-text restrictions reject markup, URLs, most punctuation, all digits, and common execution, scoring and status language. Finding citations must exist in the submitted evidence. CVE identifiers belong only in structured citations.

These controls can reject benign prose and cannot prove that cited evidence supports the claim, recognize all paraphrases or detect unlabeled reasoning disguised as prose. Never execute output or treat it as an authoritative score, confirmed incident or decision. Escape text on display. Analysts must check each claim against the source. The runtime role has SELECT and INSERT only on the analysis table. There is no automatic promotion, writeback to scores, tool dispatch or external delivery.

### Qualitative narrative

Prompt `summary-v6` requires a server supporting JSON Schema string patterns and request-specific citation enums. The pinned llama.cpp server produced pattern-compliant prose in a synthetic challenge requesting digits and in a synthetic production-prompt check. Recheck compatibility after changing the server. An incompatible server may silently ignore schema keywords. The client never retries without constraints and independently checks every decoded field, including escaped characters. Existing input quarantine, authentication and resource limits remain in force.

The grammar excludes digits even in supported versions, dates and CVE IDs. The prompt also forbids written-out numerical claims and inline citations. Character patterns cannot establish meaning, reliably detect spelled-out quantities or distinguish all uses of ordinary words such as article from citations. Analysts must verify claims and numerical details against original evidence. Matching text to evidence does not establish semantic accuracy.

The prompt asks for complete sentences describing the event without its quantity. A final lexical check rejects selected orphaned scales, units and incomplete comparisons in every prose field without repairing or rewriting output. It can miss unusual phrasing and flag legitimate uses of unit abbreviations or comparisons. A fluent paraphrase may still exaggerate scope, drop uncertainty or misattribute an event. Analysts should compare affected subjects and qualifiers with the cited evidence.

### Output rejection diagnostics

`unsafe_output` applies only to schema-valid prose. After envelope and schema validation, the validator checks each finding's citations and text, then the summary, defensive implications and evidence limitations. Only the first failure is reported. Field paths come from fixed schema names and zero-based positions, never model-supplied keys. The CLI includes only the field path and a rule code, with no matched text, spans, rejected values or reasoning. Persistence keeps the original failure reason and null output. A rejected preview cannot be reconstructed from these codes.

| Rule | Condition |
| --- | --- |
| `blank_text`, `outer_whitespace` | Whitespace alone or whitespace around the field |
| `digit_outside_cve`, `non_ascii`, `control_character`, `disallowed_punctuation` | First character outside the ASCII prose allowlist after JSON decoding. The retained `digit_outside_cve` diagnostic covers all ASCII digits in narrative, including cited CVEs. An unapproved slash may trigger `disallowed_punctuation` first. Only letters, ordinary spaces, commas, periods, apostrophes, exclamation and question marks, parentheses and hyphens are allowed. |
| `incomplete_quantity` | Possible leftover scale, unit or comparison after omitting a quantity |
| `inline_citation`, `narrative_start` | Standalone or parenthesized article or assessment label, or prose starting without a letter |
| `no_letters`, `standalone_cve` | No letters or a remaining standalone CVE token |
| `scoring_language`, `kev_language` | Reserved scoring, priority, severity or catalog terms |
| `reasoning_language`, `credential_language` | Reserved reasoning, prompt, evidence-ID or credential terms |
| `action_verb`, `command_term` | Blocked execution or change verbs, commands or interpreter names |
| `link_term`, `dotted_token` | Blocked URL or host terms, or a period between word characters |
| `function_call`, `imperative` | Empty call syntax or a listed sentence-opening directive, optionally preceded by please |
| `instruction_override`, `credential_request`, `role_impersonation`, `tool_request`, `sensitive_input`, `hidden_characters` | Shared input screen rejects the remaining prose. Earlier character checks already catch hidden characters. |

For citation failures, `unknown_evidence_id` identifies an ID absent from this item and `duplicate_evidence_id` identifies a repeated ID within one finding. Both retain reason `unknown_evidence`. Citation schema failures use `invalid_output` with `missing_citations`, `empty_citations`, `too_many_citations`, `invalid_citation_list` or `invalid_citation_id`. A CVE outside the applicable citation scope reports `cve_not_in_scope`. Paths use bounded positions such as `key_findings[0].evidence_ids[1]`. No rejected key or Pydantic message is included. The request enum limits possible IDs but cannot prove that a citation supports a claim or that a server enforced the grammar. Independent validation always runs.

The [validator](../src/threatcortex/analysis/guards.py) defines the exact terms. Other rejection codes include `invalid_output` for schema errors, `unknown_evidence` for citation failures and `unsupported_cve` for an identifier outside the allowed evidence. These are separate from prose rules.

## Remaining limitations

The OS resolver may finish in a background thread after cancellation and delay interpreter shutdown. The request deadline excludes XML parsing. The XML preflight rejects depth above 64, more than 20,000 elements, more than 40,000 attributes, over 64 attributes on one element or expanded names over 512 characters. The input and projected document each have a 2 MiB limit. The tree still consumes memory before entry selection. The manual CLI has no separate CPU, memory or concurrency limits. No network-level egress policy is installed. Apply worker isolation and egress restrictions before unattended operation.

Article domains can resolve to unsafe destinations. Never reuse article URLs as fetch targets. Treat all record fields as untrusted, including titles in JSON samples. Escape text at display time, avoid logging records and redact sensitive values before sharing. Fingerprints do not establish authenticity. Manual cross-run deduplication and collection history require `--persist`. The worker always persists.

## Local database boundary

The official PostgreSQL 17 container publishes only on IPv4 loopback. The bootstrap superuser `tc_bootstrap` owns the database. It creates `tc_migration`, which owns the intelligence schema and migration objects, and `tc_runtime`, which receives connect, schema usage, application table select and insert, sequence usage and restricted column updates. Runtime cannot create schemas, tables or temporary tables in the application database. It cannot update run history or modify the migration version table. See [PostgreSQL privileges](https://www.postgresql.org/docs/17/ddl-priv.html).

Connection settings use SQLAlchemy URL components. Feed fields use bound parameters. The CLI suppresses database exception details. Stored publisher data, including URL queries, may still be sensitive. Keep database logs, volumes and backups private. History is operational and can be incomplete after a crash or outage. Runtime can insert history rows, so it cannot prove audit integrity.

This single-host setup trusts the local account, Docker administrators and container network. Development passwords share one ignored file. The database container receives the database passwords. Processes with that access can acquire stronger roles. Use separate secret delivery and network isolation before deployment. No database transport encryption requirement, storage encryption, automated backups or retention policy is configured.

## Requirements for future components

The following table describes target controls, including work still pending.

Protect analyst accounts, credentials, evidence integrity, service availability and downstream SOC decisions. Assume an attacker controls feed text, markup, links and metadata. Neither storage nor model processing confers trust.

| Trust boundary | Threat | Required defenses |
| --- | --- | --- |
| Internet to collector | SSRF through URLs, redirects or DNS changes | Allowlist HTTPS sources and ports. Reject userinfo and nonpublic addresses across IPv4 and IPv6, including metadata destinations. Bind connections to validated DNS results, disable redirects and enforce network egress restrictions. |
| Collector to parser and storage | Resource exhaustion | Limit compressed and expanded bytes, item counts, parse time, concurrency and retries. Isolate parsing, cap storage and apply retention limits. |
| Evidence to model | Indirect prompt injection | Separate instructions from quoted evidence. Minimize context and exclude secrets. Deny network, shell, tools and remediation access even if the model follows embedded instructions. Cap tokens, execution time and memory. |
| Model to API and analysts | Fabricated or malicious outputs | Enforce strict schemas, types and lengths. Preserve provenance, require human verification and use parameterized queries. Never execute generated text or automatically follow links. |
| API to browser | Unsafe HTML and script injection | Render text with escaping, disable raw HTML and remote embeds, and restrict clickable URL schemes. Apply the same rules to model output. |
| Analysts and external systems to API | Unauthorized disclosure or automated actions | Authenticate callers, authorize each operation, encrypt transport and scope credentials per service. Require analyst approval for exports. Audit decisions without secrets. Reject executable instructions and prohibit autonomous remediation. |

Before enabling each boundary, test rejection paths with synthetic inputs including DNS changes, oversized payloads, embedded instructions, hostile markup, invalid model responses and unauthorized exports. Fail closed on validation errors.

## Read API boundary (revision 0006)

The only supported API launcher is `python -m threatcortex.api`. It listens only on IPv4 loopback. Access logging is disabled. Server warnings and errors emit fixed event labels without exception text, tracebacks or request data. The server limits concurrency to 32, disables WebSockets and uses a three-second idle keep-alive timeout. Data routes reject declared bodies and transfer encoding. Liveness and OpenAPI are public. Data access requires one dedicated bearer header, compared in constant time. Missing or malformed configuration fails closed. There is no inference credential fallback, browser CORS grant or interactive documentation loading third-party scripts. Successful data responses disable caching. Validation, database and serialization failures return fixed messages. Avoid proxy access logs, request tracing and debug mode.

Bootstrap provisions an independent tc_api login. Migration 0006 grants schema usage, selected columns and a security-barrier view limited to successful AI records with bounded JSON. The reader cannot select raw analysis history, rejection diagnostics, source URLs or migration state. PostgreSQL privileges enforce the write boundary even if a client overrides the read-only transaction default. The database writer remains trusted for integrity. A forged success could pass validation. Treat every field as untrusted text, escape it on display and verify claims independently.

Values are bound separately from SQL and sort choices map to fixed expressions. PostgreSQL 17 limits connections for the reader to 12. The client sets a three-second connection timeout, 500 ms lock timeout, two-second statement timeout and five-second transaction timeout. Pagination and nested limits bound rows and a final 1 MiB serialized response check fails closed. This check occurs after serialization. Broad searches and exact counts can still scan tables and time out. Pages can shift across requests during ingestion.

### Remaining API controls

The shared bearer grants all read operations. The single-process API limits authenticated traffic to a 60-request burst and five additional requests per second. Eight concurrent database reads are admitted without queueing. No per-user authorization, audit trail or TLS termination is implemented. File-based inference credentials are outside the reader and operators must ensure independent secrets. Local configuration co-locates stronger credentials, so database grants alone cannot contain a compromised host process. Use isolated secret delivery, transport protection and identity controls before remote exposure. Stored text may itself contain sensitive material. Admit only approved public data.

## Scheduling trust boundary

Only the standalone worker schedules work. There is no HTTP trigger, remote job definition, arbitrary URL setting, shell command or model-controlled action. The parent and child processes use the existing restricted runtime role. The child checks the configured database name and port against the supervisor target. A second scheduler or one-shot process on the same database exits on lock contention. Session advisory locks require direct PostgreSQL connections or session affinity. They coordinate cooperating workers only. Manual jobs and administrators can still race a worker. The worker verifies session ownership using pg_locks, without reacquiring lost locks. Loss of leadership cancels active work without normal shutdown grace. The child separately verifies both lock owners. Detection is periodic. A transport stall may delay detection and a completed effect cannot be rolled back by the watchdog.

Each source attempt has 60 seconds, KEV 120 seconds, NVD 60 seconds, scoring 90 seconds and AI 240 seconds. Only RSS and KEV network errors and request timeouts get one retry after two seconds. Validation failures, rate limits, hard deadlines and database errors receive no immediate retry. Shutdown stops new attempts and allows ten seconds for current work, extended to 35 seconds for NVD to finish updating its rate file. The supervisor terminates an overdue child and escalates to a kill after two seconds. Existing network deadlines and response limits remain in effect.

Job logs contain fixed identifiers, statuses, durations and aggregate counts. They exclude raw errors, article text, model output, credentials and connection strings. Scheduled AI defaults off and requires a distinct credential at startup and for each AI execution. Only a sole model busy, timeout or unavailable failure can be retried once after at least 30 minutes. All other persisted outcomes suppress automatic retries for the same evidence fingerprint, item, model and prompt version. A changed evidence snapshot may qualify again. An interrupted write can leave no attempt record. A hard stop can interrupt history or rate-file updates and cannot cancel computation already running at the inference server. Delivery is best effort and has no exactly-once guarantee.

### Deployment controls still needed

Use a dedicated unprivileged account, restricted egress, external supervision, resource quotas, retention controls and separate secret delivery. Spawned processes inherit the host environment and can read local files available to that account. Process deadlines do not isolate credentials or impose memory limits. Keep the model service separate and deny it database credentials, tools and remediation authority. Review network and inference isolation before enabling unattended use. Large backlogs can exceed a processing interval or scan budget. Monitor failed, partial, overlap, missed and timeout events.

## Dashboard trust boundary

The Streamlit server holds a read credential for the fixed local API. The browser receives rendered values and widget state. The dashboard never asks for a token, stores one in session state, embeds one in links or passes one to a cached function. Environment configuration takes precedence. The local fallback rejects symlinks, nonregular files, another owner's file and group or public permissions. Configuration and transport failures map to fixed messages. Streamlit client exception details, static file serving and usage telemetry are disabled. CORS and XSRF protections remain enabled.

Only known GET routes and positive numeric report IDs can become request paths. Validated parameters are encoded separately. The client disables environment proxy settings, cookies, redirects and automatic decompression. It rejects encoded or non-JSON responses, duplicate JSON keys, invalid response contracts and echoed bearer values. Each response is capped at 1 MiB even without Content-Length. Each request has a seven-second timeout with two seconds for connection and five for socket reads. Each logical read has a twelve-second deadline. Exact CVE search uses one authenticated inventory request. The API binds the validated ID and maps sort options to fixed SQL expressions using existing read permissions.

External narrative, titles, source names, identifiers and catalog text use plain-text widgets with control characters removed. Rich formatting uses fixed application labels and constrained values. The chart accepts defined priority labels and counts only. The UI does not embed remote media, execute HTML or turn publisher content into navigation. A missing or rejected narrative receives a neutral unavailable message. Malformed report contracts fail closed. Analyst review remains mandatory and factual accuracy is unverified.

### Remaining dashboard limitations

The dashboard is restricted to one trusted user on localhost. Do not forward its port. Loopback binding assumes a trusted local host. A local process can reach the dashboard, or impersonate a stopped API by taking its port. The bearer authenticates Streamlit to the API. There is no independent browser identity, authorization layer or TLS. Keep the dashboard off shared networks and avoid forwarding its port. Isolate the worker, API and dashboard accounts and deliver only the required credentials before multi-user deployment. Do not place sensitive material in intelligence records or searches.

See the [remediation register](remediation-register.md) for residual risks and the [evidence policy](evidence-policy.md) for operator duties.

## Full Compose deployment trust boundary (Phase 11B)

The [deployment guide and scan report](full-deployment.md) cover a single trusted operator and Docker daemon. An operator with daemon access can read mounted files, attach new containers, use the database administrator socket or replace code. Other local users can access the dashboard through loopback. Keep the host single-user and prohibit tunnels and shared proxies. Keep untrusted containers off all project networks. Service HTTP traffic lacks TLS and relies on local bridge isolation. Network membership is bidirectional. The database HBA permits SCRAM logins for the three application roles on attached bridges. Per-service mounts and database grants enforce role separation.

The provisioner can administer PostgreSQL and sees password verifiers, which are sensitive. Only it and the database share the administrative socket. Application children inherit the parent's role boundary. Local Compose file secrets require protected host storage and backups. The worker has outbound access for feeds and the dashboard publication bridge also allows egress. Neither bridge enforces an outbound allowlist. Apply host egress policy if required. Model and gateway share a network namespace, so the model image must be trusted. An approved checksum protects against mismatched downloads but requires a trusted independent source and protected host files.

Read-only roots, capability removal, no-new-privileges, bounded logs, temporary mounts and CPU, RAM and process limits reduce compromise impact. Persistent volumes can fill host storage. Monitor disk space, memory pressure, GPU allocation, unhealthy services and failed one-shots. Health failure alone does not trigger recovery. Digest pins freeze vulnerabilities too. Rebuild, rescan and review advisories before upgrades. GPU runtime isolation and workload capacity remain unverified.

### 11B.2 package and migration controls

Build inputs now include hash-locked Alpine 3.25 and Ubuntu Noble packages. Debian package hashes came from signed Ubuntu archive metadata. Treat lock changes as privileged code review. Build without network access and keep package inventories available for independent analysis. GPU base layers retain previous bytes even after upgrades. Only deploy the reviewed derivative. Package managers and Scout have different coverage, especially for optional PostgreSQL extensions, binaries compiled from source and bundled GPU libraries. No PL/Perl, XML transformation or untrusted extension installation is part of supported database operations. Use logical restore into fresh storage and validate collation-sensitive queries before cutover.

## Phase 11C runner boundary

Treat every checkout, including changes to workflows and scanners, as arbitrary code. Use disposable GitHub-hosted runners. Never attach a development Docker socket, private network, deployment environment or persistent runner. The workflow uses push and pull_request, read-only contents, no persisted checkout credential, no secret inputs and no artifact handoff to privileged workflows. Docker access gives the job control over its runner. Internal Compose networks constrain the synthetic worker only. Runner egress remains possible.

Keep sensitive credentials out of repository and organization scopes accessible to this repository. A same-repository contributor able to change workflows could add secret references. Restrict writes, require trusted review of workflow and policy changes, disable write tokens and secret sharing for forks, and isolate any future deployment credentials behind protected environments. These hosting settings need separate verification. Log filtering cannot contain malicious test code.

## Phase 11C.1 local tooling and liveness

The worker uses a private volatile health mount owned by its service UID. Updates reject symbolic links, nonregular files, extra links, foreign owners and group or world permissions. The reader checks the file without following links. Freshness is a liveness signal only. A compromised worker can still simulate progress. Deploy the worker image and Compose mount together.

The host GPU probe resolves Docker and the utilization tool from system directories only. The operator must still trust the Docker daemon, context, CLI configuration, system installation and local script. This change does not authorize GPU execution in CI.
