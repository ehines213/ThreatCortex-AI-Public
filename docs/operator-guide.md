# Operator guide

Run commands from the repository root. The [release gate](gate-triage.md) remains blocked. Use a fresh single-user environment. Live collection and persistence are optional. See the [separate full-stack deployment](full-deployment.md) for the containerized candidate.

## Local development

Use Python 3.12 with virtual environment support. From the repository root on Linux or macOS, run

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m pytest
.venv/bin/python -m threatcortex.api
```

Open [GET /health](http://localhost:8000/health) locally. Expect HTTP 200 and `{"status":"ok"}`. This checks only that the API responds. No credentials, database or model are required.

## Manual intelligence collection

Install the updated dependencies with the editable install command above. Each command makes a live HTTPS request to one approved feed. The API does not need to be running.

```sh
.venv/bin/python -m threatcortex.ingestion cisa
.venv/bin/python -m threatcortex.ingestion sans
.venv/bin/python -m threatcortex.ingestion securityweek
.venv/bin/python -m threatcortex.ingestion krebs
```

| Source ID | Publisher or feed | Approved feed URL |
| --- | --- | --- |
| `cisa` | CISA Alerts | https://www.cisa.gov/cybersecurity-advisories/alerts.xml |
| `sans` | SANS Internet Storm Center | https://isc.sans.edu/rssfeed.xml |
| `securityweek` | SecurityWeek | https://www.securityweek.com/feed/ |
| `krebs` | KrebsOnSecurity | https://krebsonsecurity.com/feed/ |

The broader CISA feed exceeded the 2 MiB limit during live testing, so `cisa` now selects CISA Alerts. BleepingComputer was removed from active ingestion after its feed endpoint returned HTTP 403 during testing.

Select a registered source ID. Add `--persist` only after database setup. Success prints a JSON count of unique accepted records and up to three samples. Samples omit URLs, entry IDs and descriptions. Treat titles as untrusted public text. A collection failure prints a sanitized error on stderr and exits with status 1. A successful zero count can mean all entries were invalid.

Failure JSON includes `source_id`, `error_code`, a fixed `error` message and `count` set to zero. An unapproved input produces a null source ID so the CLI never echoes an arbitrary URL.

- `unexpected_http_status` includes the numeric `http_status`. No response body, reason phrase or redirect location is printed.
- `response_too_large` includes `limit_bytes` (2,097,152) and `declared_bytes` when Content-Length is known. If streaming crosses the limit, `observed_bytes` counts bytes through the first oversized chunk. This is a lower bound on the full size. Collection stops immediately.

The collector considers the first 100 entries in a feed of at most 2 MiB. It skips entries without a usable title or absolute HTTP(S) article link. It retains the first record for each canonical URL in memory. No article is downloaded. By default no results are saved. A source requiring a redirect, compression or a proxy may fail.

Run `.venv/bin/python -m pytest -q` offline. Synthetic RSS and Atom tests cover parsing, timestamps, markup, unsafe links, deduplication, limits and CLI output. Transport tests simulate DNS changes, mixed addresses, redirects, compression, oversized bodies, timeouts and network failures. They do not verify live source availability.

## Local PostgreSQL 17

For an existing revision 0005 volume, follow the [upgrade instructions](#upgrade-from-0005) before running Alembic. For a new installation use Docker Engine 28+ and Compose v2 or newer. Run from the repository root after the editable install above. The environment generator creates four independent random passwords and a separate bearer token in a Git-ignored, owner-only file. It refuses to overwrite an existing file.

```sh
test -f .env || .venv/bin/python scripts/init_env.py
docker compose config -q
docker compose up -d --wait db
docker compose ps db
.venv/bin/alembic upgrade head
.venv/bin/alembic current
.venv/bin/alembic check
```

Expect a healthy service at `127.0.0.1:55432`, revision `0006 (head)` and no pending model changes. The named `pgdata` volume survives `docker compose stop db`. Avoid removing the volume. Bootstrap runs only on an empty data directory.

`.env.example` lists the keys. `POSTGRES_DB` selects the application database and `DB_PORT` sets the host port. The host is fixed to IPv4 loopback. `POSTGRES_PASSWORD` belongs to bootstrap, `MIGRATION_PASSWORD` to Alembic and `RUNTIME_PASSWORD` to ingestion. Exported values override the local file. Keep credentials distinct. Editing the file alone cannot rotate credentials on an initialized volume. Avoid printing resolved Compose configuration or container environments.

### Upgrade from 0005

These steps change the target database. For testing alone use `.venv/bin/python scripts/test_postgres.py`. An existing volume skips bootstrap. On an intended deployment, create the login once as the database administrator before upgrading. The migration account has no role creation authority. Open an interactive session on the existing service.

```sh
docker compose exec db sh -c 'psql -U tc_bootstrap -d "$POSTGRES_DB"'
```

```sql
CREATE ROLE tc_api LOGIN CONNECTION LIMIT 12;
ALTER ROLE tc_api SET default_transaction_read_only = on;
ALTER ROLE tc_api SET search_path = intelligence;
GRANT CONNECT ON DATABASE :"DBNAME" TO tc_api;
\password tc_api
\q
```

Use an independent password from a password manager at the prompt. Store it as `API_DB_PASSWORD` in the ignored owner-only `.env` and add a separate random `API_BEARER_TOKEN` (32–256 URL-safe characters using letters, digits, dot, underscore, tilde or hyphen). Never reuse the inference key. Then run `.venv/bin/alembic upgrade head` and `.venv/bin/alembic check`. Downgrading to 0005 revokes API object access and drops the summary view. The administrator manages the login separately.

## Read-only API

Run `.venv/bin/python -m threatcortex.api` from the repository root. The launcher binds to `127.0.0.1:8000`, disables access logging and loads the two API settings plus `POSTGRES_DB` and `DB_PORT` from local configuration. Environment variables take precedence. This is the only supported API launcher. Direct ASGI commands and external access logs can expose search terms. Keep debug and request tracing disabled. Use a client with a protected secret store to send `Authorization: Bearer <token>`. Never put credentials in URLs.

Public GET routes provide liveness at `/health` and the typed OpenAPI contract at `/openapi.json`. All data routes require authentication. Missing or invalid credentials return 401, invalid parameters return 422, missing reports return 404 and unavailable configuration or database operations return 503. Query strings above 2048 bytes return 414. Data routes reject request bodies with 413. A shared authenticated read budget permits a burst of 60 requests and replenishes five per second. On 429 or temporary overload, respect the retry hint and wait before refreshing.

| GET route | Result |
| --- | --- |
| `/api/v1/intelligence` | Search and filter articles with assessment scores |
| `/api/v1/intelligence/{id}` | Article, publisher observations, CVEs and optional AI draft |
| `/api/v1/vulnerabilities` | CVEs with nullable NVD and KEV data |
| `/api/v1/kev` | Catalog metadata ordered by addition date and CVE |
| `/api/v1/sources` | Observed sources and attribution counts |
| `/api/v1/statistics` | Inventory, enrichment, catalog sync and priority counts |

Lists return `items`, `limit` (1–50, default 25), `offset` (0–10000) and `has_more`. Unsupported and repeated parameters are rejected. Try `/api/v1/intelligence?q=patch&source=sans&kev=true&limit=10`. Intelligence accepts literal case-insensitive `q` (up to 120 characters), source ID, exact `category` and `priority` labels, inclusive UTC `published_from` and `published_to` dates (YYYY-MM-DD), uppercase `cve` and article-wide `kev` (true, false or unknown). Use `sort=published_at|last_seen|id|triage_score` and `order=asc|desc`. Defaults are newest publication first, missing values last and ascending ID for ties.

A KEV match means at least one linked CVE appears in local data. False means linked CVEs had no match after a successful sync. Null means no linked CVE or insufficient catalog evidence. Check `kev_last_sync` for freshness. Missing publication, assessment and NVD fields remain null. No match establishes nothing about exploitation outside the catalog. AI drafts always require analyst review.

Article responses include up to four observed publisher names in source ID order. Open the report for provenance and retrieval times.

Use `/api/v1/vulnerabilities?cve=CVE-2025-12345` for an exact uppercase ID match across all stored CVEs. An absent ID returns an empty page. The optional `sort` accepts `cve_id` (API default, ascending), `last_seen`, `nvd` (latest NVD retrieval), `cvss` (highest available base score) or `kev_added` (newest catalog addition). These four rankings use descending order, unavailable values last and ascending CVE ID for ties. Filtering and sorting precede pagination. KEV addition dates are nullable.

## Analyst dashboard

Use Python 3.12 from the repository root. The dashboard needs a configured [read-only API](#read-only-api) and its existing database. It does not initialize storage or start the scheduling worker. Install the updated dependencies once.

```sh
.venv/bin/python -m pip install -e '.[dev]'
```

Start the API in one terminal if it is not already running.

```sh
.venv/bin/python -m threatcortex.api
```

In a second terminal, start Streamlit from the same project root so it picks up `.streamlit/config.toml`.

```sh
.venv/bin/python -m streamlit run src/threatcortex/dashboard/app.py
```

Open [ThreatCortex AI](http://127.0.0.1:8501). Keep both services on loopback. The server uses `API_BEARER_TOKEN` from its environment or a single-line entry in an owner-only regular `.env` file (mode 600, at most 64 KiB). An explicit empty environment value blocks all dashboard API requests. Never paste tokens into the UI or put them in URLs. For a separate dashboard account provide only the API token. The dashboard has no separate user login. Anyone who can access its port can read intelligence through its server credential.

- **Overview** shows stored totals, NVD coverage, priority counts, the last successful KEV sync, latest observed retrieval and five recent publications. Select **Report** to inspect an item.
- **Threat Intelligence** searches titles and descriptions. Apply the source, category, priority, inclusive UTC publication dates, CVE and KEV filters together. Cards show publisher attribution when available. **Apply filters** returns to page one and **Clear** restores newest publication first. Reports distinguish assessment-time scores from current vulnerability metadata. Expand the scoring guide for the [model rules](assessment.md). Individual factor contributions are absent from v1.
- **Vulnerability Intelligence** browses CVEs and CISA KEV entries. The inventory defaults to recently observed CVEs. Select NVD-enriched first, highest available CVSS, most recent KEV additions or CVE ID to reorder all records. Exact CVE search checks the full local inventory in one API request. Changing sort or submitting a search returns to page one. **Clear** restores recent observations and removes the filter. CISA due dates describe catalog guidance. Local remediation state and required-action text are unavailable.
- **Intelligence Sources** compares the shipped feed registry with API observations. A missing observation or old timestamp cannot establish a collection failure.

NVD coverage divides stored NVD enrichment rows by stored CVEs. A row counts even when its CVSS score is unavailable. Coverage is unavailable for an empty inventory. Triage priority ranks reports for review. CVSS describes vulnerability severity. Neither establishes organizational exposure, which requires evidence of affected assets, versions and configurations.

**Refresh** repeats the current reads. Navigation and form submissions also rerun the view. There is no polling or shared result cache. If the API is unavailable, check the API process, local token configuration and database availability. A successful liveness check alone does not confirm authenticated reads.

Run `.venv/bin/python -m pytest tests/test_dashboard.py -q` for synthetic client and UI tests. See the [dashboard trust boundary](threat-model.md#dashboard-trust-boundary) before deployment.

## Persist and verify a live collection

```sh
.venv/bin/python -m threatcortex.ingestion sans --persist
.venv/bin/python -m threatcortex.ingestion sans --persist
docker compose exec -T db sh -c 'psql -U tc_runtime -d "$POSTGRES_DB"' <<'SQL'
SELECT source_id, status, accepted, inserted, duplicates, error_code
FROM collection_runs ORDER BY started_at DESC LIMIT 5;
SELECT count(*) AS items, count(DISTINCT fingerprint) AS fingerprints FROM intelligence_items;
SELECT source_id, count(*) FROM source_observations GROUP BY source_id;
SQL
```

The CLI adds `run_id`, `inserted` and `duplicates` to success output. An unchanged second batch should have zero inserts. Counts apply after in-feed deduplication. A new publisher observation can reference an existing item. Failure history is best effort. If a history write fails the error includes `history_saved: false`. Invalid configuration can prevent a run from starting.

## CISA Known Exploited Vulnerabilities

Validate the [official JSON catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) without opening a database connection. The command prints the validated count, version and release time.

```sh
.venv/bin/python -m threatcortex.kev validate
```

The following commands **write to the configured database**. Use only on a database you intend to upgrade. Revision 0002 is required for KEV and automatic CVE correlation in persistent RSS ingestion. To verify without changing development data, use the disposable tests below instead.

```sh
.venv/bin/alembic upgrade head
.venv/bin/python -m threatcortex.kev sync
.venv/bin/python -m threatcortex.kev backfill
```

`sync` fetches and validates a fresh catalog and records a run. Repeated successful syncs refresh timestamps and preserve one KEV row per CVE. `backfill` uses stored titles and descriptions only. It prints the number of new links, which should be zero on an unchanged second pass. Future `ingestion SOURCE_ID --persist` commands automatically record mentions, including CVEs outside KEV.

Inspect reported mentions that also occur in KEV without displaying article text or URLs.

```sh
docker compose exec -T db sh -c 'psql -U tc_runtime -d "$POSTGRES_DB"' <<'SQL'
SELECT status, catalog_version, entry_count, error_code
FROM kev_sync_runs ORDER BY started_at DESC LIMIT 5;
SELECT m.cve_id, count(*) AS mentioning_items
FROM item_mentions m JOIN kev_entries k USING (cve_id)
GROUP BY m.cve_id ORDER BY mentioning_items DESC, m.cve_id LIMIT 20;
SQL
```

A mention alone establishes neither local exposure nor an incident. Catalog text and embedded links remain untrusted. An update that omits any stored KEV identifier requires manual review, even if the publisher intentionally removed it.

## NIST NVD enrichment

This product uses data from the NVD API but is not endorsed or certified by the NVD.

Look up one public CVE directly using the [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities). This read-only command requires no database or API key. It always makes a live request and returns JSON. A missing CVE has status `missing`. Missing scores remain null.

```sh
.venv/bin/python -m threatcortex.nvd lookup CVE-2021-44228
```

Optionally set `NVD_API_KEY` in your ignored local `.env` or process environment. Leave it blank for keyless use. Avoid entering secrets in command arguments. The client uses the `apiKey` header only. Run from the repository root on Linux or macOS so invocations share the same local request timer.

The next commands **write to the configured database**. Apply revision 0003 on a database intended for enrichment. Populate CVEs through KEV synchronization or persistent article ingestion first. Choose one enrichment command per run.

```sh
.venv/bin/alembic upgrade head
.venv/bin/python -m threatcortex.nvd enrich
.venv/bin/python -m threatcortex.nvd enrich --limit 5
```

The default is 20 eligible CVEs. The explicit limit accepts 1–100. Article mentions rank first, followed within each group by newest KEV addition and then CVE ID. Fresh records are skipped for 24 hours. Missing IDs are reported and deferred for one hour. A second invocation can therefore select the next eligible records. A rate limit stops the run without automatic retries. Allow at least a minute before retrying after HTTP 429.

Inspect run history and metric provenance without returning descriptions or references.

```sh
docker compose exec -T db sh -c 'psql -U tc_runtime -d "$POSTGRES_DB"' <<'SQL'
SELECT status, cardinality(requested_ids), enriched, missing_ids, error_code, http_status
FROM nvd_runs ORDER BY completed_at DESC LIMIT 5;
SELECT cve_id, status, base_score, severity, cvss_version, metric_source, metric_type
FROM nvd_enrichments ORDER BY retrieved_at DESC LIMIT 10;
SQL
```

## Analyst triage

Preview the 10 highest item IDs using a read-only PostgreSQL transaction. Preview needs the evidence tables from revision 0003 and works before installing revision 0004. It makes no network requests to publishers or enrichment services.

```sh
.venv/bin/python -m threatcortex.assessment --limit 10
```

The JSON shows category reasons, matched profile terms, KEV and maximum CVSS evidence, reporting cues, missing metadata and the five point contributions. Priority orders analyst review. Technology matches do not establish asset exposure or organizational risk.

The following commands **write to the configured database**. Use them only on an intended deployment. For verification without changing development data, use the isolated tests below.

```sh
.venv/bin/alembic upgrade head
.venv/bin/python -m threatcortex.assessment --persist --limit 100
```

Both modes default to 20 items and allow 1–500. If `next_before_id` is numeric, pass that value as `--before-id` on the next invocation. Continue until it is null. Repeat from the first page after KEV sync, CVE backfill or NVD enrichment, or as items age. `written` counts new or changed rows. Scoring runs only on request.

Review the highest priorities for the built-in profile after persisting.

```sh
docker compose exec -T db sh -c 'psql -U tc_runtime -d "$POSTGRES_DB"' <<'SQL'
SELECT item_id, priority, triage_score, max_cvss, factors, missing_evidence
FROM intelligence_assessments
WHERE model_version = 'v1' AND profile_version = 'enterprise-v1'
ORDER BY triage_score DESC, item_id DESC LIMIT 10;
SQL
```

To customize the generic [enterprise profile](../src/threatcortex/assessment/enterprise.json), copy it to a new file under the ignored `profiles.local/` directory. Give it a distinct version and edit the terms and weights. Preview with `.venv/bin/python -m threatcortex.assessment --profile profiles.local/example.json`. See the [scoring rules and worked example](assessment.md).

## Local AI analysis

AI is off by default. See the [GPU Compose transition, verification and rollback instructions](local-inference.md) for the optional `ai` profile. The CLI has no endpoint argument. Use only an existing, trusted llama.cpp service isolated from credentials, databases, tools and outbound networks. Review the [AI security boundary](threat-model.md#local-ai-analysis) before opting in. No model installation or external API key is required for the tests.

In your ignored local `.env`, set the following values for a trusted running server. Replace the example model alias and port with the configured local values. Enable processing only after verifying the server identity and logging policy.

```dotenv
AI_ENABLED=false
AI_ENDPOINT=http://127.0.0.1:8080/v1/chat/completions
AI_MODEL=Qwen3-4B-Q4_K_M
AI_JSON_SCHEMA=true
AI_API_KEY_FILE=secrets/ai_api_key
```

Run from the repository root. The model alias must be 1–128 ASCII letters, digits, dots, underscores or hyphens and start with a letter or digit. Change the alias when changing model weights. The endpoint accepts literal IPv4 loopback or `[::1]` with an explicit port from 1024 through 65535. Prompt `summary-v6` requires JSON Schema string patterns and citation enums. Disabling schema generation fails configuration validation. Drafts use qualitative prose. Consult the original evidence for dates, versions, quantities, CVSS and KEV details.

After verifying gateway authentication and GPU use, explicitly set `AI_ENABLED=true` for preview. Preview reads an existing revision 0004 or newer database and sends selected evidence to the local server. It saves nothing in PostgreSQL. The default selects the newest item ID. Replace 42 with an existing ID to select one item.

```sh
.venv/bin/python -m threatcortex.analysis
.venv/bin/python -m threatcortex.analysis --item-id 42
```

The following commands **write to the configured database**. Run only on a database intended for migration. Use the disposable tests below to verify without changing development data.

```sh
.venv/bin/alembic upgrade head
.venv/bin/python -m threatcortex.analysis --item-id 42 --persist
.venv/bin/python -m threatcortex.analysis --limit 3 --persist
```

To investigate an output rejection without printing any draft or writing analysis history, use the verified local server and run the following from the repository root. This makes a new inference request. A rejected draft exits with status 1.

```sh
AI_ENABLED=true .venv/bin/python -m threatcortex.analysis --item-id 80 --diagnostics-only
```

An `unsafe_output`, `unknown_evidence`, `unsupported_cve` or `invalid_output` failure includes a `diagnostic` object with the first rejected field and a fixed rule code. See the [output rejection rules](threat-model.md#output-rejection-diagnostics). Diagnostics are also included in normal failures. The diagnostics-only option suppresses successful draft text and cannot be combined with `--persist`.

Choose either one ID or the newest 1–3 items. The CLI reports success, cached, quarantined or failure. A quarantined or failed item produces a nonzero exit code. Persistence records validated drafts and safe attempt metadata. Preview always requests a fresh draft for eligible inputs. To disable processing, set `AI_ENABLED=false` and clear any overriding shell setting.

Inspect attempt metadata without printing model text.

```sh
docker compose exec -T db sh -c 'psql -U tc_runtime -d "$POSTGRES_DB"' <<'SQL'
SELECT item_id, model_id, prompt_version, status, reason, analyzed_at
FROM ai_analyses ORDER BY analyzed_at DESC LIMIT 10;
SQL
```

## Scheduled intelligence worker

Install the updated project with `.venv/bin/python -m pip install -e '.[dev]'`. Run from the repository root on a POSIX host. The worker needs an existing PostgreSQL database at revision 0006 and uses `POSTGRES_DB`, `DB_PORT` and `RUNTIME_PASSWORD` for `tc_runtime`. No additional migration or grants are needed. Use a worker-specific environment with only the required credentials. Keep the working directory consistent for NVD and model locks.

**Both commands below make live requests and persist results.** Use only on an intended target. For offline verification use the tests below.

```sh
# Run the pipeline once and exit
.venv/bin/python -m threatcortex.worker --once

# Run continuously in a separate foreground process
.venv/bin/python -m threatcortex.worker
```

The one-shot mode runs approved RSS sources, KEV, NVD and optional AI in that order. Classification and scoring follow each collection stage, including partial runs. A failed stage does not prevent later stages. A completed one-shot returns 0 on success and 1 on failure, partial AI results or lock contention. FastAPI does not start or control this process.

| Setting | Default | Allowed values |
| --- | ---: | --- |
| `WORKER_RSS_MINUTES` | 15 | 1–10080 |
| `WORKER_KEV_MINUTES` | 360 | 1–10080 |
| `WORKER_NVD_MINUTES` | 60 | 1–10080 |
| `WORKER_NVD_LIMIT` | 5 | 1–5 CVEs |
| `WORKER_AI_ENABLED` | false | true or false |
| `WORKER_AI_MINUTES` | 30 | 1–10080 |
| `WORKER_AI_LIMIT` | 3 | 1–3 attempts |

Exported settings override `.env`. Restart after changes. Continuous mode waits one interval before the first run of each job. Intervals use UTC. Missed runs coalesce, jobs more than five minutes late expire and downtime is never replayed. Stop with Ctrl+C or SIGTERM. Allow at least 40 seconds for shutdown. The worker emits one JSON line per stage or scheduler event with UTC time, job, status, duration in milliseconds and applicable counts. A timed-out stage can have committed work even when counts are unavailable.

Scheduled AI requires **both** `WORKER_AI_ENABLED=true` and `AI_ENABLED=true`, a valid local model configuration and a distinct `AI_API_KEY` or owner-only `AI_API_KEY_FILE`. Missing or invalid credentials prevent startup. Each AI child checks credentials again before processing. Review the [inference isolation requirements](threat-model.md#local-ai-analysis) first. Rejections, quarantines and successes prevent scheduled resubmission. Only model busy, timeout or unavailable failures qualify for one later attempt after at least 30 minutes for the same item, evidence, model and prompt. After investigating an outage, an analyst can retry with the existing manual analysis CLI. Drafts always require analyst review.

A worker reporting `leadership_unverified`, `active_lock_lost` or `busy` stops scheduling. Check database connectivity, competing workers and the last committed run before restarting. Do not force-release another process’s locks. See [recovery and limitations](remediation-register.md).

## Test without fetching live feeds

```sh
.venv/bin/python -m pytest -q
.venv/bin/python scripts/test_postgres.py
```

The first command runs offline. Both suites mock model inference, including database persistence and repeated processing. Neither needs a model or a running inference endpoint. The second needs Docker and the official `postgres:17` image. It uses a random Compose project, fresh credentials, a unique database, a dynamic loopback port and a separate volume. It exercises the 0006 upgrade, downgrade and re-upgrade, checks schema drift, tests API permissions, worker exclusion, SIGTERM shutdown, incremental processing and synthetic collections and removes only that test project and volume on exit.

See the [architecture](architecture.md) and [threat model](threat-model.md) before extending the service.

See the [MIT License](../LICENSE) and [third-party notices](../THIRD_PARTY_NOTICES.md).
