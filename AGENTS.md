# Contributor guidance

- Keep Python 3.12 application code under `src/threatcortex` and tests under `tests`. Keep API handlers small and avoid work at import time.
- Install with `.venv/bin/python -m pip install -e '.[dev]'` and run `.venv/bin/python -m pytest` from the repository root. Use synthetic fixtures and keep tests offline.
- Treat external intelligence and model output as untrusted data. Never grant AI processing shell access or autonomous remediation authority.
- Never hardcode secrets or private infrastructure addresses. Keep local configuration, data and model files out of Git. Review new files before staging.
- Review docs/threat-model.md when changing trust boundaries. Document planned controls separately from verified behavior.
