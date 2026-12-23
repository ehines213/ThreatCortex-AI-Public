# Architecture

## Current scope

The FastAPI app in `src/threatcortex/api/main.py` serves public liveness, an OpenAPI schema and authenticated read-only intelligence routes. It does not initiate collection. The manual collector runs separately with optional PostgreSQL storage. The standalone scheduling worker requires PostgreSQL.

## Manual ingestion

1. The CLI resolves a source ID through the immutable registry in `sources.py`. Only `fetch.py` makes network requests. It returns bounded bytes after destination and response checks.
2. `parse.py` enforces depth, element and attribute budgets during defusedxml parsing, selects metadata from the first 100 RSS 2.0 items or Atom 1.0 entries, and supplies an in-memory stream to Feedparser. No discovered links are fetched.
3. `normalize.py` produces immutable Pydantic records with source ID and name, optional entry ID, title (240 characters), description (500 characters), original and canonical article URLs, UTC retrieval time and nullable UTC publication time. An Atom update alone does not establish publication.
4. Canonicalization normalizes scheme, host, default port and empty path. It drops fragments, `utm_*`, `fbclid`, `gclid`, `msclkid`, `mc_cid` and `mc_eid`. Other query pairs retain order, repetition and escaping. `dedup.py` keeps the first record per SHA-256 fingerprint of the UTF-8 canonical URL. This identifies a URL within a batch, not revisions or equivalent stories on other URLs.

## PostgreSQL persistence

With `--persist`, the CLI records the UTC start time before fetching. SQLAlchemy Core uses the mapped tables in `src/threatcortex/db/models.py` and Psycopg 3. Alembic manages the `intelligence` schema contents. Neither API startup nor collection creates tables.

| Table | Identity and behavior |
| --- | --- |
| `intelligence_items` | Big integer key and unique 64-character SHA-256 fingerprint. Keeps the first inserted canonical URL, normalized title, description and nullable publication time. First and last seen track the minimum and maximum retrieval times. |
| `source_observations` | Composite primary key on item foreign key and source ID. Keeps the latest source name, original URL, normalized publisher title and description, entry ID, nullable publication time and retrieval time. No raw HTML or full revision history. |
| `collection_runs` | UUID key, source ID, start and completion times, status, accepted, inserted and duplicate counts and nullable error code. Indexed by source and start time. |

All timestamps use PostgreSQL time zone support. Item publication and last-seen times and per-source retrieval times are indexed. Writers process fingerprints in sorted order. A unique constraint resolves concurrent inserts. On conflict a subsequent statement under READ COMMITTED updates the time range and returns the existing key. A conditional observation upsert prevents stale replays from replacing newer metadata.

A batch and its success history commit together. On error the writer rolls back and attempts a separate failure insert with zero committed inserts and duplicates. Accepted counts reflect normalized records available before the failure. No database transaction spans the HTTP request.

## Vulnerability intelligence (revision 0002)

The KEV CLI uses the same secure HTTP client with a separate fixed JSON endpoint. Validation follows the [CISA catalog schema](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json) with additional limits and required ransomware status. No KEV record triggers a secondary request.

- `vulnerabilities` identifies each CVE by uppercase ID, with minimum and maximum UTC observation times from collection and article data.
- `item_mentions` links items and CVEs by composite primary key. Matching uses case-insensitive CVE tokens with four ASCII year digits and 4–19 sequence digits, bounded by non-word characters. This is a syntax match only. Links accumulate as publishers change their text.
- `kev_entries` contains the latest accepted CISA metadata per CVE, including vendor, product, vulnerability name, description, action, dates, ransomware status, catalog version, release and retrieval times.
- `kev_sync_runs` records fixed source URL, start and end times, outcome, committed count, available catalog provenance and safe failure code. It stores run metadata only, without previous catalog bodies.

Validation precedes writes. A transaction-scoped advisory lock serializes KEV writers. Older release timestamps or missing previously accepted CVEs abort the update. Upserts and success history commit together. A separate best-effort failure insert follows rollback. Article correlation runs in the article transaction. Backfill streams stored item and publisher observation text in one transaction and uses the original available observation times.

## NVD enrichment (revision 0003)

The standalone lookup reads one identifier from the NVD CVE API 2.0 without touching PostgreSQL. Persistent enrichment selects existing vulnerability IDs only. A correlated existence check prioritizes article mentions, then descending KEV addition date (nulls last) and ascending ID. The 24-hour refresh uses local retrieval time. Recently missing IDs are skipped for an hour to avoid repeatedly selecting unavailable records.

Only validated IDs enter the comma-separated `cveIds` parameter. Up to 100 candidates are split into sequential groups of at most 20. No database transaction is held across HTTP requests. All batches must validate before writing. The service upserts `nvd_enrichments` by CVE foreign key and inserts one `nvd_runs` row in the same transaction. Stale modification or retrieval timestamps abort the update. The run records attempted IDs, missing IDs, timestamps, enriched count and outcome. Failures use a separate best-effort insert with a fixed diagnostic and optional HTTP status. KEV and article records are read-only in this workflow.

### CVSS selection

Validate every candidate in the four supported metric arrays. Prefer 4.0, then 3.1, 3.0 and 2.0. Within a version prefer Primary over Secondary, then the NVD source (`nvd@nist.gov`). Break remaining ties by ascending source, vector, score and severity. Select all metric fields from that one candidate. The policy never sorts by highest score. Version 2 severity comes from the outer metric. Later versions use the CVSS data object. Absent metrics and unavailable severity stay null. Zero is retained only when explicitly supplied. Store the first English description, or null, and normalize NVD timestamps to UTC. Timestamps without an offset are interpreted as UTC.

## Deterministic assessments (revision 0004)

The assessment CLI pages through intelligence items in descending ID order. One statement selects the page before joining all its reported CVE mentions to KEV and NVD. It checks whether any KEV entry exists. Unlinked articles remain eligible. Text rules use the canonical item's stored normalized title and description. Reported CVEs may also originate in publisher observations. Run CVE backfill to populate missing links before scoring older data.

The pure [v1 engine](assessment.md) uses one UTC assessment time per page. Preview executes in a read-only transaction and does not require the assessments table. Persistence atomically upserts a page into `intelligence_assessments`, keyed by item, model version and profile version. JSONB holds the explanations and point breakdown. Arrays identify categories, evidence CVEs and gaps. The score index supports ranking within a model and profile.

Unchanged output does not advance the stored timestamp. A changed assessment replaces the previous result for that version pair unless the incoming assessment predates the stored row. New versions coexist with old ones. This is a current snapshot per version, without an audit log of individual rescoring attempts. Input tables remain unchanged.

## Local AI analysis (revision 0005)

The standalone `threatcortex.analysis` command uses an existing [llama.cpp chat-completions service](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md). No API handler starts inference. A repeatable-read, read-only transaction loads one evidence snapshot and ends before inference. The CLI handles at most three items sequentially.

| Evidence ID | Selected data |
| --- | --- |
| `article` | Normalized title, short description, publisher names and nullable publication time |
| `assessment` | Optional v1 enterprise-v1 categories, deterministic relevance, triage points, priority and assessment time |
| Each linked CVE ID | An empty object for a mention alone, plus available KEV vendor, product, name, dates and ransomware field, and selected NVD base score, severity, version and metric type |

URLs, article bodies, source entry identifiers, KEV actions, NVD prose, technology profile terms and other items are excluded. Keys stay stable as evidence changes. The worker hashes the canonical sorted JSON with SHA-256. It sends trusted system instructions separately from a single untrusted user message. Prompt `summary-v6` requests qualitative prose without digits, numerical claims, numbered lists or inline identifiers and lists the valid citation IDs for the current item. The version change prevents reuse of drafts generated under earlier prompts. Existing records are retained.

The [client](../src/threatcortex/analysis/client.py) supplies an anchored JSON Schema string pattern for summary, finding text, implications and limitations. Each starts with an ASCII letter and permits only English letters, spaces and selected punctuation. Generated narrative has no numeric exceptions. The input projection retains original numerical facts, dates, product versions, deterministic CVE keys, NVD metrics and KEV metadata. Analysts can follow structured citations to the original evidence. The model never supplies authoritative values.

The trusted list contains only `article`, `assessment` when present and up to twelve validated uppercase CVE keys. Neither nested field names nor free text can become trusted IDs. With `AI_JSON_SCHEMA=true`, each outgoing request carries a fresh strict JSON schema. Its citation item enum matches the prompt list and the top-level evidence keys. Each finding requires one to four distinct citations, capped by the number of available IDs. The client independently checks uniqueness, exact membership and decoded prose. Server errors stop processing without an unconstrained retry. Setting `AI_JSON_SCHEMA=false` fails configuration validation before inference.

The [response schema](../src/threatcortex/analysis/guards.py) requires a summary up to 600 characters, 1–5 key findings with 1–4 distinct evidence IDs each, 1–4 defensive implications and 1–4 evidence limitations. Other prose is limited to 300 characters per field. All fields are mandatory. Extra fields are rejected. Only the application adds `ai_generated=true` and `requires_analyst_review=true`.

In persistence mode each item commits independently. A partial unique index allows one successful result per item, evidence digest, model alias and prompt version. A cache hit skips the model. A concurrent insert cannot duplicate a success. New evidence or a changed model alias or prompt version permits a new result. Each failed or quarantined attempt can be retried and has only a fixed reason code and metadata, with null output. Database outages may prevent attempt recording. Raw evidence snapshots and model envelopes are never stored in this table. Historical evidence may change, so the digest alone cannot reconstruct an earlier snapshot.

## Read API (revision 0006)

The [v1 contract](operator-guide.md#read-only-api) projects stored data through typed FastAPI responses. A route dependency authenticates before database access. Synchronous handlers use a fresh Psycopg connection through SQLAlchemy with a repeatable-read, read-only transaction per request. The supported loopback launcher disables access logging and restricts server warnings and errors to fixed labels. A shared token bucket and eight concurrent database slots bound reads. Health and schema generation have no database dependency. The API performs no collection, scoring, inference or remediation.

Article queries use existence checks for source and CVE membership to avoid multiplying rows. The assessment join selects model v1 and profile enterprise-v1 to match the evidence builder. Scores reflect the recorded assessment time. CVE metadata and KEV membership reflect the current local snapshot. Search covers title and description. Lists fetch one extra row to detect more results. Statistics count stored rows, distinct observed publishers by ID, unassessed items and populated priority groups. Counts of zero describe local storage only.

Detail includes up to 16 observations and 50 CVEs with explicit truncation indicators. Publisher names are limited to 160 characters. URLs and entry identifiers are excluded because they can carry credentials. For a stored success, the service rebuilds evidence, matches its fingerprint and selects the newest matching draft with UUID as tie breaker. It screens evidence, checks both review flags and revalidates the full summary and citations. A missing, stale or invalid draft yields null. No model is contacted.

## Scheduled collection and processing

The [worker CLI](operator-guide.md#scheduled-intelligence-worker) owns an in-memory APScheduler 3.x UTC interval scheduler. Jobs use a single executor thread, one instance per job, coalescing and a 300-second misfire window. Overlap and missed events produce fixed status logs. A restart resets interval anchors and the AI scan cursor. One-shot mode calls the same runner without registering interval jobs.

The supervisor holds a session advisory lock on a dedicated runtime connection, commits between health checks and requests shutdown on connection loss. Each spawned child obtains a separate active-work advisory lock. It checks the original leader backend PID and its own exclusive lock in PostgreSQL before and after service execution and once per second during work. Missing ownership stops the child and worker. A new leader cannot authorize an old child. This polling does not fence already committed database work or in-flight requests. Each attempt has a wall-clock limit. RSS sources execute independently in registry order. Their fetch, parse and storage functions are the same ones used by the CLI. KEV and NVD retain their own snapshot, cache, history and rate controls. The scheduler stores no job payloads in PostgreSQL.

After RSS, KEV or NVD, the worker selects up to 500 missing or stale enterprise assessments. It checks publication and age boundaries, catalog availability, KEV membership, missing enrichment and the maximum CVSS score and its contributing CVEs. A bounded ID list goes to the existing assessment service. Unchanged refresh timestamps do not trigger writes. This selection relies on immutable article text, additive mentions and versioned scoring rules. Selection and generation use separate transactions. A later pass reconciles concurrent arrivals.

Optional AI rotates through up to 30 evidence checks per tick. When scanning older IDs it can reserve up to two slots for recent unattempted items while retaining one slot for the backlog. Each evidence snapshot and previous-attempt lookup share a repeatable-read transaction. The worker requires a separate validated inference key at startup and in each AI child. It skips matching history except for one delayed retry when the sole record is a model busy, unavailable or timeout failure at least 30 minutes old. This budget survives worker restarts and includes prior manual attempts. At most three new items enter the existing validation and inference path and each outcome persists independently. The manual CLI retains its success-only cache policy.

## Streamlit analyst dashboard

The [dashboard](operator-guide.md#analyst-dashboard) runs as a separate local process. The browser connects to Streamlit on IPv4 loopback port 8501. Only the Python client calls the v1 API on loopback port 8000. It reuses the typed JSON contracts and the static approved feed registry. All observations, totals, articles, drafts and vulnerability data come from authenticated API reads. No dashboard code opens a database connection, initiates collection or contacts a model.

The four views share a manual refresh control. The session retains navigation, report ID, filter values and pagination offsets. The overview combines statistics, source retrieval metadata and the latest five articles from separate requests. These do not share a database snapshot. Source count means observed sources. Configured source labels reflect the local package and may differ from a separately installed backend. Retrieval age and last successful KEV sync are independent timestamps. No overall collection health is inferred.

Article search delegates filters and sorting to v1. Lists show ten records per page. Source observations use pages of 50. Article cards use a bounded projection of up to four observed publisher names per item without requesting individual reports. The vulnerability endpoint binds an exact CVE ID before pagination and maps each supported sort key to a fixed SQL expression. Observation time uses the stored last-seen timestamp. NVD order uses retrieval time even when CVSS is missing. KEV order uses the catalog addition date. CVSS order uses the previously selected base score without changing metric selection. Missing values sort last with CVE ID as the tie breaker. Concurrent writes can shift offsets.

The overview and CVE inventory show the ratio of enriched CVEs to all stored CVEs from the statistics response. Zero inventory has no defined percentage. No external enrichment requests are made by the dashboard. Sorting, searching and clearing filters reset the relevant page offset. KEV records include catalog due dates and reported ransomware use. The reporting API has no local asset exposure or remediation fields.

The report view preserves observation and CVE truncation notices, nullable metadata, separate triage and CVSS scales, and both mandatory draft indicators. The API verifies evidence fingerprints. The dashboard checks the returned draft structure and reuses the narrative and citation validators against the IDs available in the report. It does not reconstruct missing assessment factors or infer source URLs.

## Planned data flow

A separate adapter may export approved, versioned findings to an Agentic AI SOC and exchange authorized context with InfraCortex AI. Treat each platform as a separate trust domain. Agree on schemas, access scopes and audit requirements before enabling exchange. No action requests or remediation permissions belong in this interface.

Docker Compose runs PostgreSQL 17 by default. The [optional AI profile](local-inference.md) publishes NGINX on IPv4 loopback and keeps the GPU inference service on an internal network. Neither AI service attaches to PostgreSQL. Separate service identities and networks should restrict outbound access to the collector and authorized adapters. Keep PostgreSQL and inference services internal. See the [threat model](threat-model.md) for required safeguards.

## Phase 11B isolated deployment

The [full stack](full-deployment.md) has its own project, persistent PostgreSQL cluster and rate-state volume. The database initializes as UID 70. A networkless provisioning job uses PostgreSQL peer authentication through a shared socket and installs SCRAM verifiers. A separate migration job upgrades and checks Alembic over the DDL network. A failed dependency blocks application startup. The scheduler remains a standalone process.

| Boundary | Members | Purpose |
| --- | --- | --- |
| ddl | migrate, db | schema owner |
| reads | api, db | read-only queries |
| writes | worker, db | ingestion, enrichment, assessment and optional analysis |
| front | dashboard, api | authenticated HTTP |
| dashboard_edge | dashboard | loopback publication |
| collection | worker | external HTTPS collection, internal only in tests |
| inference_private | worker, gateway | optional authenticated HTTP |

The optional model shares the gateway network namespace and listens only on its loopback. It has no credential mount. nginx drops incoming headers before forwarding approved requests. Service selection fixes internal destinations in application code. Host development clients retain loopback defaults. The API health probe performs an authenticated bounded read. Worker health indicates a recent supervisor heartbeat alongside leadership checks. Dashboard liveness checks Streamlit. These probes cannot establish feed freshness or intelligence quality.

### Phase 11B.1 build changes

The full project builds db and migrate together. Provision shares the db image. A multistage build exports the PostgreSQL 17 filesystem without the unused root transition helper. Keep Debian package metadata for scanning. Both services override entrypoints and run as postgres. The Python 3.12 image now uses slim Trixie. The optional gateway uses an offline, signature-checked Alpine slim derivative. See [image review](image-review.md) before enabling any profile.

### Phase 11B.2 candidates

The PostgreSQL 17 image uses the official Alpine runtime and native administration tools. Its volume names separate both data and socket state from Debian. UTF-8 clusters use PostgreSQL's builtin C.UTF-8 locale provider. Never mount an old cluster directly. The CUDA server now inherits a digest-pinned upstream entrypoint and environment with offline Ubuntu package upgrades. The gateway, namespace, credential scopes and disabled worker AI default are unchanged. Follow the [candidate runbook](container-candidate.md).

## Phase 11C continuous integration

The [workflow](../.github/workflows/ci.yml) fans out to six disposable Ubuntu runners. Each installs the Linux amd64 runtime and CI wheel locks. Tests import the checkout through PYTHONPATH. Offline fixtures, PostgreSQL migrations and integration tests, and the CPU deployment each have a separate job. The deployment harness scans its random local app and database tags before exercising the stack and removing the project. A finding leaves the smoke checks enabled. The other jobs run Bandit, detect-secrets and pip-audit independently. The final job requires success across the entire matrix. See the [release policy](ci.md).
