# Contributing to ThreatCortex AI

The candidate is under controlled evaluation. Coordinate changes with the maintainer before contributing. The [MIT License](LICENSE) applies to original project code. Confirm that you have authority to contribute under those terms and identify any [third-party material](THIRD_PARTY_NOTICES.md). Do not distribute code, datasets, model weights or third-party assets without permission. Use [private disclosure](SECURITY.md) for security issues.

## Development

Use a fresh checkout and Python 3.12. Run from the repository root.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m pytest -q
.venv/bin/python -m pip check
```

The offline suite uses synthetic data. For database changes, run `.venv/bin/python scripts/test_postgres.py` with Docker and Compose on an isolated test host. It creates and removes its own random project and volume. Never point tests at a development database. For deployment changes use the [CPU harness](README.md#cpu-and-optional-gpu-deployment). Live collection, models and GPU hardware are unnecessary for CI.

## Review checklist

- Keep application code in `src/threatcortex`, offline tests in `tests` and PostgreSQL coverage in `integration`. Keep handlers small and avoid work at import time.
- Preserve provenance, read-only API access and data budgets. Treat feeds, model output and pull request code as untrusted. Update the [threat model](docs/threat-model.md) when boundaries change.
- Use synthetic fixtures and regression tests. Record exact local commands and outcomes separately from hosted results. Describe migrations, rollback and remaining risks.
- Review dependency changes, hashes and upstream revisions. Follow the [CI reproduction guide](docs/ci.md). Keep all findings visible. Never use blanket ignores or bypass a failed check.
- Review `git status --short`, `git diff --check`, `git diff --cached --stat` and the actual patch privately. Stage individual paths. Exclude credentials, local configuration, dumps, logs, wheelhouses, model files and raw scanner output.
- Submit a focused review with the problem, design, tests and limitations. Use [sanitized screenshots](docs/screenshots/README.md) only when they help explain UI changes.

Changes to workflows, exception policy or security boundaries require trusted review. A successful test suite alone does not clear the [release hold](docs/gate-triage.md).
