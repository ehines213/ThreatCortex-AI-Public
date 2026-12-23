# Phase 11C CI and release policy

Require the **release-gate** check for the exact candidate revision in GitHub protection rules before merging or releasing. Require trusted review of changes to workflows, scripts, locks, tests and dispositions. These are operator settings. This repository does not configure GitHub protection or publish artifacts. Never release on missing, cancelled, stale or failed checks.

All findings block automatically, including low, unknown, unfixed and previously accepted matches. Review every row against the [register](remediation-register.md), [image decisions](image-triage.csv), [candidate results](rc-image-advisories.csv) and [11B.2 review](container-candidate.md). Preserve A3, A7, Alpine database libxslt uncertainty, model provenance and GPU acceptance limits during manual review even when scanners are silent. Differences in scanner databases, package attribution or scope require reconciliation. A clean run alone cannot clear prior risks.

There are no CI exceptions. A future exception requires a reviewed policy change with exact scanner, advisory or rule, component, version and image digest or precise code location, evidence, justification, compensating controls, owner, approver and expiry date. Keep matches visible. Require tests that expiry, changed scope and new matches block automatically. Register entries alone cannot bypass the gate. Fix actionable findings, rotate any exposed credentials and rerun all checks before release.

## Reproduction

Use a clean Linux amd64 checkout with Python 3.12, Docker and Compose. Run from the root in a fresh virtual environment. The workflow pins actions by upstream tag commit and verifies the Trivy archive digest. Review upstream diffs and release provenance before changing pins. Regenerate the tool lock from binary wheels for pytest, httpx, Bandit, detect-secrets and pip-audit constrained by runtime versions. Record exact versions and SHA-256 for every additional wheel. Review transitive changes and verify a clean install. Python patch versions, runner software, the integration postgres:17 tag, advisory databases and mirror availability can change.

```sh
python -m pip install --only-binary=:all: --require-hashes -r deploy/full/requirements.lock -r ci/tools.lock
python -m pip check
PYTHONPATH="$PWD/src" python -m pytest -q
PYTHONPATH="$PWD/src" python scripts/test_postgres.py
python ci/security.py bandit
python ci/security.py secrets
python ci/security.py audit
deploy/full/stack config -q
python -m pip download --only-binary=:all: --require-hashes -r deploy/full/requirements.lock -d deploy/full/wheels
deploy/full/fetch-postgres
python scripts/test_deployment.py --scan
```

Run each check independently. The last command needs Trivy on PATH as installed in the workflow. Public package and registry downloads, PyPI advisory queries and the Trivy database require network access. No model, GPU, private credentials or intelligence feeds are required.

## Reports and limits

Job summaries record status. Logs contain test counts and sanitized scanner rows. Scanner exit codes are 0 for clean, 1 for findings and 2 for incomplete scans. Raw scanner output stays in temporary storage and diagnostics are discarded. Never upload raw reports, test captures, credentials or container logs. Secret scanning checks the tracked snapshot with network verification and inline allowlisting disabled. It reports file and line only. Inspect privately. History, ignored files and unrecognized formats remain outside coverage. Bandit scans source, migrations, CI and Python scripts with nosec disabled. pip-audit checks both locks. Trivy checks OS and language vulnerabilities in both CPU images with no severity cutoff or ignore list. Optional GPU images require separate review. Interrupted local runs may need cleanup of their exact disposable project.

[Phase 11C.1 review](gate-triage.md) reconciles the original snapshot and the rebuilt CPU images. The [proposal register](proposed-exceptions.csv) is documentation only. Neither scanner adapters nor the release job read it.
