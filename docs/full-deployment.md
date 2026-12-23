# Full local deployment · Phase 11B

**Candidate only.** Read the [11B.2 transition and acceptance plan](container-candidate.md) before upgrading. The database uses new Alpine volumes. An existing full deployment needs a logical data transfer. A synthetic GPU check passed in Phase 11B.2. Operational approval remains separate. This deployment targets a single trusted user on Linux amd64 with local Docker Engine, BuildKit, modern Compose v2 or newer, native UID mapping and Python 3.12. Tested with Engine 29.10.2 and Compose 5.8.1. Use a non-root operator with Docker access. Rootless or remapped UIDs, network filesystems and remote daemons have not been verified.

## Clean CPU installation

Start at the repository root with the README development virtual environment installed. Use a clean checkout and an empty wheel directory. The build allowlist includes source, migration files, Streamlit configuration, the lock and wheels. Keep all other artifacts outside those paths. Fetch only approved upstream images. BuildKit resolves the pinned Python and PostgreSQL bases at build time. Rebuild both local images before starting. Builds install packages offline. Registry access may be needed for base manifests and layers.

```sh
.venv/bin/python scripts/init_stack.py secrets/full
.venv/bin/python -m pip download --only-binary=:all: --require-hashes \
  -r deploy/full/requirements.lock -d deploy/full/wheels
deploy/full/stack config -q
deploy/full/fetch-postgres
deploy/full/stack build db migrate
deploy/full/stack up -d --no-build --pull never --wait --wait-timeout 120
deploy/full/stack ps -a
```

The last startup command enables scheduled external collection. For synthetic verification use the test harness below instead. Open http://127.0.0.1:8502 on the same host. Only Streamlit is published. Provision and migrate should exit with status zero. All long-running services should become healthy. AI stays off by default. The worker uses anonymous NVD access and existing rate controls.

Always use the wrapper, which selects project `threatcortex-full` and ignores the host .env. Choose a separate project with `export TC_PROJECT=tc_full_trial`, an absolute `TC_SECRET_DIR` and a free `TC_PORT` before building. Keep settings consistent for every command. Worker interval overrides are TC_RSS_MINUTES, TC_KEV_MINUTES and TC_NVD_MINUTES, each between 1 and 10080. Defaults are 15, 360 and 60 minutes respectively.

**Transition** — leave development services, secrets and volumes in place. Start with fresh credentials and empty dedicated storage. Never point the full deployment at development data. Validate in test mode first. Coordinate a cutover so two workers never collect against the same upstream budget. Separate databases cannot share scheduler locks. Any later data transfer requires independent approval, review and a tested restore.

## Operation and recovery

- For shutdown use `deploy/full/stack down` without volume removal. PostgreSQL data and worker cooldown state persist. Use the same mode when shutting down a GPU project.
- For an upgrade, stop worker, dashboard and API, take a backup, then bring down this project. Review migration scripts, pins and scans, rebuild and run the clean startup command. Provision reapplies verifiers and migrate runs Alembic upgrade and schema check before application startup. If either fails, leave clients stopped and investigate offline. Roll back using a compatible backup and previous reviewed build.
- For rotation generate a new directory with `.venv/bin/python scripts/init_stack.py secrets/full-next`. Bring down this project, export `TC_SECRET_DIR="$PWD/secrets/full-next"` and start again with the same project and volumes. Verify all checks and authenticated reads before retiring the previous directory. Regenerate the full set together. Never swap individual password files without their verifiers.
- Store secrets on encrypted local storage. The generator refuses overwrite. The private 0700 directory encloses owner-only passwords and 0444 SCRAM verifiers readable by the provisioner UID. Protect all copies. Docker daemon access is administrative access.

For backups use an owner-only encrypted destination outside the checkout. Set BACKUP to a new absolute file path. Preserve database ownership and grants. Retain the corresponding reviewed code and secret material separately under the [evidence policy](evidence-policy.md).

```sh
umask 077
deploy/full/stack stop worker dashboard api
deploy/full/stack exec -T db pg_dump -Fc -U postgres threatcortex > "${BACKUP:?}"
```

Check exit status and integrity before retention. For recovery use only a trusted archive. In a new shell choose a unique unused project and fresh secrets. Keep collection isolated until the restore has been reviewed. The clean option below replaces objects in the **new recovery database**.

```sh
export TC_PROJECT=tc_full_recovery TC_MODE=test TC_PORT=8503
export TC_SECRET_DIR="$PWD/secrets/recovery"
.venv/bin/python scripts/init_stack.py "$TC_SECRET_DIR"
deploy/full/fetch-postgres
deploy/full/stack build db migrate
deploy/full/stack up -d --no-build --pull never --wait db
deploy/full/stack run --rm --no-deps provision
deploy/full/stack exec -T db pg_restore -U postgres -d threatcortex \
  --clean --if-exists --exit-on-error --single-transaction < "${BACKUP:?}"
deploy/full/stack up -d --no-build --pull never --wait --wait-timeout 120
```

Check counts, role grants and provenance before cutover. A logical dump excludes cluster passwords and the worker cooldown volume. Observe upstream cooldowns before resuming collection.

## Optional GPU mode

Validate with `TC_MODE=gpu deploy/full/stack config -q`. Only use a dedicated available NVIDIA GPU with compatible Container Toolkit, pinned images already present and no conflicting inference service. Place the approved model at `models/Qwen3-4B-Q4_K_M.gguf`. Export TC_MODEL_SHA256 from an independently trusted lowercase SHA-256 manifest. Protect the file against replacement. The wrapper checks the digest for GPU startup. With this full project down, export `TC_MODE=gpu` and use the same startup command with a 300-second wait. Only set `TC_SCHEDULE_AI=true` after separate model and gateway acceptance. The worker and gateway alone mount the inference credential. The GPU overlay uses the authenticated gateway and gives the model no direct worker-facing listener. To return to CPU, bring down the GPU project first and unset TC_MODE and TC_SCHEDULE_AI.

Before GPU startup, stage the locked Ubuntu and Alpine packages and build both images locally. The build verifies file hashes and Alpine signatures without network access. If the mirror has rotated packages, use a trusted archive matching the lock or review and rescan a new lock. Never bypass signature or digest checks.

```sh
deploy/full/fetch-gateway
deploy/full/fetch-inference
TC_MODE=gpu deploy/full/stack build gateway inference
```

## Verification and known advisories

The following results are the historical Phase 11B baseline. See [11B.1](image-review.md) for the intermediate review and [11B.2](container-candidate.md) for current verification and decisions.

Run from the repository root with the prerequisites and wheels above. The deployment harness builds a randomly named CPU image, creates synthetic secrets, disables the worker's external network route, schedules no immediate collection and uses a disposable database. It removes its own project, volumes and image tag. Never use test teardown commands on persistent installations.

```sh
.venv/bin/python -m pytest -q
.venv/bin/python scripts/test_postgres.py
.venv/bin/python scripts/test_deployment.py
TC_MODE=test deploy/full/stack config -q
TC_MODE=gpu deploy/full/stack config -q
git diff --check
```

On 22 December 2026, 704 offline tests and 28 isolated PostgreSQL tests passed. CPU deployment passed clean startup, schema checks, actual mounts and limits, effective application UID/capabilities/no-new-privileges, bridge membership and internal flags, loopback health, role checks, worker writes, anonymous rejection, authenticated dashboard reads, database dump/restore and recreation. The network checks inspected Docker topology. They did not test firewall bypass or packet capture. The optional overlay rendered and nginx syntax passed in a networkless container with an empty test include. GPU execution, real-model authentication, browser interactions, live feeds, saturation and disaster recovery on a second host were outside these checks.

Docker Scout reported the following advisory rules per local image. The database image is also used for provisioning. The application image is shared by four services. Counts can overlap across artifacts. See [all IDs, package versions and scanner fix information](full-image-advisories.csv). Severity is scanner metadata. Exploitability in these services remains unverified.

| Artifact | Critical | High | Medium | Low | Unspecified | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Application | 2 | 23 | 52 | 54 | 2 | 133 |
| PostgreSQL | 6 | 37 | 42 | 58 | 0 | 143 |
| nginx | 1 | 13 | 4 | 1 | 4 | 23 |
| llama.cpp | 0 | 6 | 334 | 49 | 0 | 389 |

Critical matches include Perl CVE-2026-151128 and CVE-2026-151129, Go standard library CVE-2025-68121, CVE-2026-39821, CVE-2026-56857 and CVE-2026-78663, and zlib CVE-2026-4738. Before release, evaluate refreshed upstream digests and repeat scans and isolated acceptance. Track remaining findings individually. pip-audit reported one locked dependency advisory, [Pillow 13.0.0 CVE-2026-137940](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9), with no fix listed. See [A7 reachability](remediation-register.md). No advisory filters were applied.

Use a separate audit environment with pip-audit and Docker Scout. These checks require advisory access. Repeat the Scout commands for each local image in the rendered configuration. Store inventories with protected release records. An application SPDX inventory was generated during verification.

```sh
pip-audit --no-deps --disable-pip -r deploy/full/requirements.lock
docker scout sbom local://threatcortex-full-app:locked --format spdx > app.spdx.json
docker scout cves local://threatcortex-full-app:locked
```

For a deliberate lock refresh, use a clean Python 3.12 Linux amd64 environment. Review all upstream registry references with `docker buildx imagetools inspect`, compare digests to the approved repositories and review package changes before replacing pins. Digest checks establish content identity. Publisher signatures and model authenticity were not independently verified. The lock reproduces wheel resolution for this platform. Build timestamps and attestations can change the resulting image ID.

```sh
mkdir -p .tmp
.venv/bin/python -c 'import tomllib; print(*tomllib.load(open("pyproject.toml","rb"))["project"]["dependencies"], sep="\n")' > .tmp/runtime.in
.venv/bin/python -m pip install --dry-run --ignore-installed --only-binary=:all: \
  --report .tmp/runtime.json -r .tmp/runtime.in
.venv/bin/python scripts/lock_deployment.py .tmp/runtime.json > .tmp/candidate.lock
diff -u deploy/full/requirements.lock .tmp/candidate.lock
```
