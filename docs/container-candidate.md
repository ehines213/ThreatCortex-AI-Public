# Phase 11B.2 · Container release candidate

22 December 2026 · Linux amd64 · [11B.1 baseline](image-review.md) · [Runtime versions](b2-runtime.csv) · [All affected-image scan records](b2-advisories.csv)

**Decision.** Both targeted package blockers are addressed in the candidate. The isolated CPU deployment passed. The [final synthetic GPU check](#final-synthetic-gpu-acceptance--22-december-2026) passed after the initial build review. Scheduled AI remains opt-in. Review remaining package uncertainty before release. The initial build review did not access development volumes, collect live data, load a model, invoke the GPU or replace existing services.

## Scan evidence

Docker Scout 1.28.0, all severities, no ignore rules or exclusions. Each count is an image/advisory pair. The CSV uses alpine and upstream for the unmodified PostgreSQL and CUDA inputs, db and gpu for final derivatives. There are no rows for a zero-result scan.

| Image | Critical | High | Medium | Low | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| 11B.1 database | 2 | 4 | 16 | 55 | 77 |
| Official 17-alpine | 4 | 33 | 26 | 3 | 66 |
| Final database | 0 | 0 | 0 | 0 | 0 |
| 11B.1 CUDA | 0 | 6 | 334 | 49 | 389 |
| New official server-cuda | 0 | 6 | 328 | 49 | 383 |
| Final CUDA | 0 | 0 | 187 | 12 | 199 |

Across the two affected images the count dropped from 466 to 199. Carrying forward the unchanged app and gateway scans gives **2 critical, 4 high and 248 total** across four images, previously 4, 14 and 515. The app and gateway were not rescanned in this phase. See [their previous dispositions](image-triage.csv) including absent Perl modules and Alpine backport conflicts. Pillow remains open.

| Artifact | SHA-256 index digest |
| --- | --- |
| docker.io/library/postgres:17-alpine | `84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325` |
| Scanned PostgreSQL candidate | `1adafce8853fd2bfa448c216ba576407144bfecfe0dc0fdb8a02d152b1024dab` |
| ghcr.io/ggml-org/llama.cpp:server-cuda | `6d5152a83933fc808dc5e89f34839ad3fb3da41372d764382dafd2cb2e23565f` |
| Scanned CUDA candidate | `881b8fc8aad913cc11d10a74150f9f467a4c034f9a600493d9649d732341fcda` |

The output digests identify local build indexes checked against SPDX document roots. Builds can differ due to attestations. The Dockerfiles pin the external inputs. Local project tags are mutable by the trusted Docker operator. Verify output digests, rescan and retain inventories for the actual release artifacts.

## Database decision

- PostgreSQL lists [17.12 as supported](https://www.postgresql.org/support/versioning/). The Debian 17-trixie candidate already used this minor release. Its postgresql-common and postgresql-client-common depend on Perl. psql, pg_dump and pg_restore resolve to pg_wrapper. PostgreSQL and initdb are native binaries, but removing perl-modules-5.40 through APT would also remove supported server and client packages. No Trixie fix was identified in the [baseline vendor review](image-review.md).
- The [official Alpine variant](https://hub.docker.com/_/postgres) provides native tools without those Debian dependencies. It includes PL/Perl extension artifacts but no installed Perl interpreter, Module/Load.pm or CPAN/Meta/YAML.pm. PL/Perl is outside this deployment's supported features. No PostgreSQL libraries, extension files or package metadata were manually removed. All five required tools passed dynamic linkage checks.
- The raw Alpine scan mapped 66 findings to the standalone gosu helper. Both entrypoints already run directly as UID 70. The multistage image omits that unused helper from the shipped filesystem and layers. APK upgrades preserve the package database. The [Alpine 3.25 security feed](https://secdb.alpinelinux.org/v3.25/main.json) records BusyBox fixes for CVE-2026-38753, CVE-2025-60876, CVE-2026-124747 and CVE-2026-38755 after r9 despite a clean intermediate scan. The final build installs BusyBox, busybox-binsh and ssl_client 1.38.0-r13 plus krb5-libs 1.22.5-r0 with hashes and APK signature verification.
- **Residual uncertainty.** libxslt 1.1.43-r4 is still the available Alpine 3.25 package. The earlier gateway scanner flagged this version for [CVE-2025-7424](https://security-tracker.debian.org/tracker/CVE-2025-7424) with a 1.1.45-r0 threshold. The [Alpine recipe](https://github.com/alpinelinux/aports/blob/3.25-stable/main/libxslt/APKBUILD) does not identify that fix explicitly. No XML transformation path was established. Keep the library supplied by upstream, review Alpine updates weekly and obtain vendor clarification or a fixed build before closing this concern. Do not interpret zero Scout records as proof of safety.

## CUDA decision

The updated server alone still had six high matches. The Ubuntu 24.04 amd64 dependency simulation selected 61 upgrades, with no additions or removals. The package SHA-256 values were taken from Noble updates main and universe indexes checked against Ubuntu's signed InRelease with archive key fingerprint `F6ECB3762474EDA9D21B7022871920D1991BC93C`. Review the [lock](../deploy/full/noble.sha256) and its source whenever refreshing. APT installed the locked local packages offline with removals prohibited. apt-get check and dpkg audit passed. All 421 installed names were preserved. The 61 version changes exactly matched the lock. cuBLAS and NCCL versions stayed unchanged.

| Ubuntu package | Installed in candidate | Vendor minimum |
| --- | --- | --- |
| gnupg2 | 2.4.4-2ubuntu17.7 | [2.4.4-2ubuntu17.4](https://ubuntu.com/security/CVE-2025-68973) |
| apt | 2.8.4ubuntu0.1 | [2.8.4ubuntu0.1](https://ubuntu.com/security/CVE-2026-109518) |
| libc6 | 2.39-0ubuntu8.13 | [2.39-0ubuntu8.13](https://ubuntu.com/security/CVE-2026-136270) |
| login and passwd | 1:4.13+dfsg1-4ubuntu3.4 | [1:4.13+dfsg1-4ubuntu3.4](https://ubuntu.com/security/CVE-2026-150246) |
| openssl and libssl3t64 | 3.0.13-0ubuntu3.18 | [3.0.13-0ubuntu3.11](https://ubuntu.com/security/CVE-2026-45447) and [3.0.13-0ubuntu3.16](https://ubuntu.com/security/CVE-2026-84782) |

All 421 dpkg versions, 45 APK entries and PostgreSQL 17.12 matched candidate SPDX name/version pairs. No superseded package pair from these upgrades appeared in the candidate SPDX sets. The CUDA update overlays the vendor image. Earlier package bytes remain recoverable in lower layers. Never launch the base alone. The database exports a merged tree without the intermediate layers. Inventory comparisons do not establish whether code is invoked.

Scout listed no fixed version for each of the 199 remaining GPU matches, including FFmpeg, Mbed TLS and cJSON. Vendor coverage can differ. Keep inference isolated, use only the authenticated text workflow and trusted local model, and reject unreviewed media or tool integrations. Recheck Ubuntu and upstream releases weekly and rescan before acceptance. Application reachability remains unverified.

The inherited /app/llama-server entrypoint reports build 13597, commit cbaade73f. Networkless, non-root help and version checks passed without devices or a model. The CLI advertises all configured flags, curl is installed and the server links against OpenSSL 3. The local GGUF v3 header identifies Qwen3 4B, 398 tensors, file type 15 and context 40960. The configured 4096 context fits that metadata. This check establishes neither authenticity nor successful CUDA loading.

## Controlled transitions

### Database

Use a new `tc_full_*` project and separate credentials following the [installation and recovery instructions](full-deployment.md). The data and socket volumes are now database_alpine17 and socket_alpine17. Do not attach a Debian data directory or change its ownership. The new cluster uses PostgreSQL's [builtin locale provider](https://www.postgresql.org/docs/17/locale.html) with C.UTF-8, checksums and UID 70. Keep the original deployment and backups intact. For an approved full-stack upgrade, quiesce writers during a maintenance window, take a protected logical dump, restore into the fresh project with collection isolated and verify row counts, roles, Unicode sorting, search, indexes and schema. Reconcile any changes before activating one writer. Roll back by retaining the new project offline and returning to the preserved old project only after reconciling writes. Do not transfer development data. A Debian-to-Alpine production restore was not exercised.

### GPU operator acceptance

1. Reserve a maintenance window and an idle compatible NVIDIA GPU. Check driver compatibility with CUDA 12.8, Container Toolkit, free VRAM, trusted model digest and the approved configuration. Preserve the last accepted image digests, configuration, secrets and model independently. Do not overlap inference servers. If the GPU is occupied, stop here.
2. Use a separate project with freshly generated secrets. Follow the clean installation prerequisites, stage all locked inputs and build without starting a service. If archives rotate, use a trusted mirror matching the exact hashes or review new signed indexes and retest. Never relax verification.
3. Only after operator authorization and confirmation that no other inference service is running, start the gateway and model alone. The one-off probe uses the worker's secret scope and fixed gateway hostname. It does not run the scheduler or touch a database. Keep the model digest from an independent trusted manifest in TC_MODEL_SHA256.

```sh
export TC_PROJECT=tc_full_gpu_accept TC_MODE=gpu TC_SCHEDULE_AI=false
export TC_SECRET_DIR="$PWD/secrets/gpu-accept"
.venv/bin/python scripts/init_stack.py "$TC_SECRET_DIR"
deploy/full/fetch-gateway
deploy/full/fetch-inference
deploy/full/stack config -q
deploy/full/stack build migrate gateway inference
# Operator acceptance window only
deploy/full/stack up -d --no-build --pull never --wait --wait-timeout 300 gateway inference
deploy/full/stack run --rm -T --no-deps worker python - < scripts/verify_ai_gateway.py
```

4. Require healthy services, no published model or gateway port, 401 without credentials, blocked browser requests, the correct model alias, authenticated synthetic completion and confirmed GPU offload. Check strict schema output and reasoning suppression using approved synthetic fixtures before enabling unattended AI. The probe withholds completion text and does not itself verify schema compliance or offload.
5. On failure or completion run `deploy/full/stack down` in **that acceptance project only** without volume removal. Confirm its GPU process has exited. Leave production CPU-only with AI disabled. Restore a previously approved compatible image set and its matching configuration only if still authorized, then repeat the checks. Never automatically revert to the vulnerable baseline. For promotion use the reviewed image set under the target project, verify its digests and repeat acceptance with scheduling disabled before separately authorizing it.

## Repeatable verification

Run the [clean build steps](full-deployment.md) first. For each candidate image, replace IMAGE with its exact local reference and NAME with a separate output name.

```sh
.venv/bin/python -m pytest -q
.venv/bin/python scripts/test_postgres.py
.venv/bin/python scripts/test_deployment.py
TC_MODE=gpu deploy/full/stack config -q
docker scout cves "local://$IMAGE" --format sarif --output "$NAME.sarif"
docker scout sbom "local://$IMAGE" --format spdx > "$NAME.spdx.json"
```

The offline suite passed 708 tests and all three Compose modes validated. The original isolated PostgreSQL harness passed 28 tests including migration downgrade and upgrade. The separate Alpine deployment harness verified fresh initialization, native tools, migrations and schema check, role separation, checksums, builtin locale, synthetic ingestion, authenticated reads, dump, removal of synthetic records, restore, recreation and persistent reads. It disabled collection egress and cleaned up its own resources. Existing containers were untouched.

## Final synthetic GPU acceptance · 22 December 2026

**Passed for the running tc_full_gpu_accept deployment.** The operator had already completed gateway authentication and stopped the earlier inference services. The existing gateway and inference containers were healthy at preflight. One authenticated production inference completed in **1,882 ms** measured around the HTTP exchange. No live retry occurred.

| Check | Result |
| --- | --- |
| Configured request and returned model alias | Passed |
| Strict JSON Schema and independent Draft 2020-12 validation of the response | Passed |
| Digit-free narrative across all prose fields with a numeric input fixture | Passed |
| Nonempty, unique citations limited to the supplied article | Passed |
| Thinking disabled, no nonempty reasoning fields, production narrative guards and review flags | Passed |
| Synthetic positive and rejection fixtures | Passed |
| Device utilization during inference | 97% peak across 10 in-request samples, 8% peak across three baseline samples |

The probe ran the existing worker image as a disposable non-root process with only the worker inference credential mounted read-only and only the private inference network. The production settings loader and authenticated transport handled the key. No scheduler, database, external collector or additional model service was involved. The probe exercised the production lock, request builder, HTTP transport and parser. It also checked the raw message in memory for separate reasoning fields before discarding the response. No response text or credential was logged.

Five offline probe tests passed. Fixtures cover invalid citations, duplicate IDs, unsupported fields, digits, reasoning language, separate traces, alias mismatch, independent schema rejection and failure without retry. Run these offline with `.venv/bin/python -m pytest -q tests/test_inference_acceptance.py`.

For a future authorized acceptance window only, `.venv/bin/python scripts/accept_gpu.py` makes **one live request** against the already-running acceptance project. It expects the project name, secret directory, worker image and network from the procedure above, a single GPU and host nvidia-smi. A failed live check requires investigation. Do not automatically retry.

This verifies one synthetic article and one observed completion. Device-wide sampling cannot establish process-exclusive utilization or exact layer offload. The check does not prove semantic accuracy, model provenance, absence of internal reasoning, behavior on all evidence sets or sustained capacity. No deployment settings changed. Scheduled AI remains a separate operator decision.
