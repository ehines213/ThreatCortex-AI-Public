FROM python:3.12-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

# Mount the locked wheels only during installation. No runtime package management.
RUN --network=none --mount=type=bind,source=deploy/full,target=/build,readonly \
    python -m pip install --no-cache-dir --no-index --find-links=/build/wheels \
      --require-hashes --only-binary=:all: --no-compile -r /build/requirements.lock && \
    python -m pip check && python -m pip uninstall --yes pip && \
    python -c "import importlib.util, sys; sys.exit(importlib.util.find_spec('pip') is not None)"

COPY src/threatcortex /app/threatcortex
COPY .streamlit/config.toml /app/.streamlit/config.toml
COPY migrations /app/migrations
COPY alembic.ini /app/
RUN mkdir /app/.cache && chmod 1777 /app/.cache
ENV HOME=/tmp PYTHONPATH=/app
USER 1000:1000
CMD ["python", "-m", "threatcortex.api"]
