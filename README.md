# ThreatCortex AI

**Experimental release candidate · Security gate blocked · Single-user localhost evaluation only**

ThreatCortex AI helps an analyst answer three questions about public threat reports. What changed? Which reports mention vulnerabilities in CISA’s Known Exploited Vulnerabilities catalog? Which items deserve review first?

It preserves publisher attribution, connects articles to CVEs and ranks evidence for human review. An optional local model can draft an assessment. The analyst remains responsible for confirming relevance, exposure and any response.

[Dashboard showcase](#dashboard-showcase) · [Quick start](#quick-start) · [Operator guide](docs/operator-guide.md) · [REST API](#read-only-api) · [Security review](docs/gate-triage.md) · [Roadmap](ROADMAP.md)

> **Release hold.** The experimental source candidate passed hosted functional checks at `eb0c7c9`. Outstanding security findings still block release. No pending exception is active. Keep this candidate off shared hosts, public interfaces, tunnels and reverse proxies.

**Synthetic dashboard demonstration.** Explore ten fictional reports and seven simulated vulnerability records. No live feed, database or model was used for these captures. [Run the isolated demo](docs/screenshots/README.md#run-the-demo).

![Synthetic overview with ten reports, four fictional sources, priority counts and six enriched vulnerability fixtures](docs/screenshots/overview.png)

## Capabilities and stack

| Analyst task | Implementation |
| --- | --- |
| Collect public reports | Python 3.12, aiohttp, defusedxml and feedparser with four registered RSS/Atom sources |
| Preserve evidence | PostgreSQL 17, SQLAlchemy, Psycopg and Alembic store normalized articles, observations and run history |
| Investigate vulnerabilities | Extract CVE references, sync CISA KEV and enrich selected records from NVD |
| Prioritize review | Deterministic classification, scoring and a local relevance profile with [documented rules](docs/assessment.md) |
| Browse and search | FastAPI and Pydantic expose a read-only contract to a Streamlit dashboard |
| Schedule work | APScheduler runs in a separate worker with PostgreSQL advisory locks |
| Draft local analysis | Optional llama.cpp inference through an authenticated gateway in the full GPU deployment |

## Dashboard showcase

### Threat intelligence

Narrow the review queue by priority, source, date or CVE. Open a report to see the evidence behind its ranking.

![Synthetic reports in publication order, with search filters, two urgent items and simulated KEV badges](docs/screenshots/threat-intelligence.png)

### Vulnerability intelligence

Compare CVSS severity with CISA KEV status and check when NVD data was retrieved.

![Fictional zero-year CVE identifiers ordered by recent observation, with simulated scores and catalog matches](docs/screenshots/vulnerability-intelligence.png)

### AI-assisted analysis

Report 101 shows a hand-written analysis fixture in the dashboard’s AI review panel. The standard AI-generated badge demonstrates the review workflow. No inference took place.

![Synthetic relay report with an example draft marked for analyst review, findings and evidence limitations](docs/screenshots/ai-analysis.png)

### Intelligence sources

Check how many reports each feed contributed and when the collector last observed an item.

![Four fictional feeds with observation counts and simulated retrieval times](docs/screenshots/intelligence-sources.png)

## Architecture

The diagram shows the full Compose deployment. Arrows show requests or data flow. Only the dashboard publishes a host port.

```mermaid
flowchart LR
  subgraph External["Untrusted public sources"]
    RSS["RSS and Atom"]
    KEV["CISA KEV"]
    NVD["NIST NVD"]
  end
  subgraph Local["Single-user host"]
    Worker["Collector and scoring worker"]
    DB[("PostgreSQL 17")]
    API["Read-only API"]
    UI["Streamlit dashboard"]
    Browser["Analyst browser"]
    Worker -->|bounded HTTPS| RSS
    Worker -->|catalog sync| KEV
    Worker -->|CVE queries| NVD
    Worker -->|runtime role| DB
    Browser -->|loopback| UI
    UI -->|bearer| API
    API -->|read role| DB
    subgraph Optional["Optional isolated inference"]
      Gateway["Authenticated gateway"]
      Model["llama.cpp"]
      Gateway --> Model
    end
    Worker -->|selected evidence| Gateway
    Gateway -->|untrusted draft| Worker
  end
```

### Security boundaries

- **External data** passes through destination checks, size limits and constrained parsers. The collector does not follow article links. NVD requests reveal the requested CVE identifiers to the provider.
- **Storage** separates migration, runtime and API accounts. The full deployment scopes file credentials and networks by service. The development setup keeps stronger credentials in a local environment file accessible to the same user.
- **Analyst access** uses a server-side bearer credential. Anyone who can reach the dashboard can read what it displays. Loopback depends on a trusted host and user account.
- **Model output** is untrusted. The worker limits evidence, validates output and requires analyst review. The model receives no shell, database credentials or remediation authority.

See the [architecture](docs/architecture.md), [threat model](docs/threat-model.md) and [evidence policy](docs/evidence-policy.md).

## Quick start

Use a fresh checkout. Python 3.12 and virtual environment support are sufficient for the offline tests and API health check after dependency installation. Run from the repository root on Linux or macOS.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m pytest -q
.venv/bin/python -m threatcortex.api
```

In a second terminal, run `curl --fail http://127.0.0.1:8000/health`. Expect `{"status":"ok"}`. This checks API liveness only. Stop the launcher with Ctrl+C before setting up the database.

### Local development and dashboard

For a **new** development database, install Docker Engine 28+ and Compose v2 or newer. Existing installations should first read the [migration instructions](docs/operator-guide.md#upgrade-from-0005).

```sh
.venv/bin/python scripts/init_env.py
docker compose config -q
docker compose up -d --wait db
.venv/bin/alembic upgrade head
.venv/bin/alembic check
.venv/bin/python -m threatcortex.api
```

In a separate terminal run `.venv/bin/python -m streamlit run src/threatcortex/dashboard/app.py` and open [the dashboard](http://127.0.0.1:8501). A new database is empty. See [manual collection](docs/operator-guide.md#manual-intelligence-collection), [persistence](docs/operator-guide.md#persist-and-verify-a-live-collection) and [scheduled collection](docs/operator-guide.md#scheduled-intelligence-worker) before enabling live requests.

### CPU and optional GPU deployment

The full CPU candidate targets Linux amd64, a non-root Docker operator, native UID mapping, BuildKit and modern Compose. No GPU, model or private feed credentials are required. A minimum RAM or CPU benchmark has not been established.

For an isolated CPU smoke test, start with the Python environment above and an empty wheel directory. Downloads require public package and registry access. The smoke worker has no external collection route.

```sh
.venv/bin/python -m pip download --only-binary=:all: --require-hashes -r deploy/full/requirements.lock -d deploy/full/wheels
deploy/full/fetch-postgres
deploy/full/stack config -q
.venv/bin/python scripts/test_deployment.py
```

For persistent evaluation follow the [clean CPU installation and rollback guide](docs/full-deployment.md#clean-cpu-installation). It creates separate credentials and volumes, enables scheduled collection and serves the dashboard on loopback port 8502 by default. Never reuse development volumes. Deploy the worker image and its private health mount together.

Optional inference requires a dedicated compatible NVIDIA GPU, driver, NVIDIA Container Toolkit, sufficient VRAM for the model and context, and an independently verified local GGUF file. No universal VRAM minimum has been verified. Follow the [GPU prerequisites](docs/full-deployment.md#optional-gpu-mode) and [acceptance record](docs/container-candidate.md) before enabling scheduled AI. No model is distributed here.

## Read-only API

In development the supported launcher listens at `http://127.0.0.1:8000`. In the full stack the API is internal. Use a client with protected credential storage for authenticated requests. Send the bearer in the Authorization header only.

| GET route | Access and result |
| --- | --- |
| `/health` | Public liveness |
| `/openapi.json` | Public machine-readable contract |
| `/api/v1/intelligence` | Authenticated article search and triage |
| `/api/v1/intelligence/{id}` | Authenticated report, sources, CVEs and optional draft |
| `/api/v1/vulnerabilities` | Authenticated CVE, NVD and KEV inventory |
| `/api/v1/kev` | Authenticated catalog records |
| `/api/v1/sources` | Authenticated publisher observations |
| `/api/v1/statistics` | Authenticated coverage and priority counts |

Try `GET /api/v1/intelligence?kev=true&limit=10` in an authenticated client. Lists use `limit` (1–50), `offset` (0–10000) and `has_more`. Expect 401 for missing or invalid credentials, 422 for invalid filters, 429 for rate limiting and 503 for unavailable dependencies. See [filters, sorting, null values and request limits](docs/operator-guide.md#read-only-api).

## Verification and limitations

### Phase 12B source snapshot

The local offline suite passed 727 tests, including two new demonstration checks. The [candidate review](docs/public-release-readiness.md) distinguishes these results from earlier development builds. This repository starts with an independent root commit and carries no development history.

### Hosted verification of the experimental candidate

At `eb0c7c9`, **all 755 tests passed** (727 offline and 28 PostgreSQL integration tests). CPU deployment checks passed. The [hosted log review](docs/security-lifecycle.md#candidate-hosted-verification) found no confidential disclosures in the downloaded archive.

The application image had **215 findings, including 53 high-severity matches**. The database image had zero findings. One [OpenSSL advisory](docs/remediation-register.md#openssl-cve-2026-120664) accounts for three additional package matches. The aggregate security gate remains blocked. Experimental source publication requires separate operator approval.

### First GitHub-hosted CI run in the development repository

**Functional checks passed for commit `c45227e`.** The first GitHub Actions run passed the offline regression suite, PostgreSQL integration tests and CPU deployment checks.

The application image scanner reported **212 findings, including 53 high-severity matches**. The database image scanner reported zero findings. The aggregate release gate remained **blocked as intended**. Release approval is still pending.

### Local verification

**Local results on 22 December 2026.** Phase 11D repeated the offline suite in a temporary copy of the publication candidate. The PostgreSQL, deployment and security results below come from Phase 11C.1.

| Local check | Result |
| --- | --- |
| Offline suite | 725 passed |
| Disposable PostgreSQL suite | 28 passed, one warning |
| CPU smoke, backup, restore and restart | Passed |
| Compose validation, pip check and actionlint | Passed |
| Security gate | Blocked by design on outstanding findings |

The [local scan](docs/ci-after.txt) records 51 Bandit findings, five reviewed secret detector matches, one dependency advisory and 212 application image matches including 53 high rows. The database scan returned zero matches with residual coverage uncertainty. No credential was confirmed. Counts overlap across tools. See the [security engineering lifecycle](docs/security-lifecycle.md) and [pending proposals](docs/proposed-exceptions.csv).

Coverage depends on source availability, publication quality and sync freshness. CVE mentions do not establish local exposure. Scores and model drafts can be wrong. The worker does not guarantee exactly-once execution. Multi-user access control, automated incident response and production deployment are outside the supported scope.

## Project resources

- [Responsible disclosure](SECURITY.md) and [contribution guide](CONTRIBUTING.md)
- [Roadmap](ROADMAP.md) for proposed Agentic AI SOC and InfraCortex integrations. Neither integration is implemented.
- [Screenshot index and review guidelines](docs/screenshots/README.md) and [publication checklist](docs/publication.md)

## License and publication status

Copyright (c) 2026 Elijah Hines. Original ThreatCortex AI software and documentation are licensed under the [MIT License](LICENSE). Third-party software, model weights, intelligence content and third-party material in screenshots retain their own terms. See [third-party notices](THIRD_PARTY_NOTICES.md).

This product uses data from the NVD API but is not endorsed or certified by the NVD. Feed sources include [SANS Technology Institute, Internet Storm Center](https://isc.sans.edu/).

**Public source publication is pending operator review. Production release remains blocked.** See the [Phase 12B readiness assessment](docs/public-release-readiness.md) for separate decisions and remaining work.
