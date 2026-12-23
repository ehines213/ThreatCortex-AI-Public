# Security engineering lifecycle

**Release remains on hold.** The [candidate run](#candidate-hosted-verification) passed functional checks and added three application image matches to the historical baseline. Repository protection settings remain unverified.

## Audit and controls

The [Phase 11A audit](security-audit.md) recorded ten findings. The [remediation register](remediation-register.md) retains their scope and evidence. Follow-up work hardened the supported API launcher and error handling, required credentials for scheduled inference, bounded requests and parsing, checked worker lock ownership and documented evidence handling. Operator-reported token rotation does not prove rejection of an old credential.

The [full deployment](full-deployment.md) separated roles, file credentials and networks, introduced read-only containers and resource limits, and pinned inputs. The dashboard still delegates access through a server credential. Local account trust, delivery provenance, recovery practice and analyst oversight remain essential.

## Local container measurements

Docker Scout counted image and advisory pairs across four images. Each stage used the evidence cited below. The final stage carried forward the app and gateway counts from 11B.1.

| Stage | Critical | High | All severities |
| --- | ---: | ---: | ---: |
| [11B baseline](full-image-advisories.csv) | 9 | 79 | 688 |
| [11B.1 candidate](image-review.md) | 4 | 14 | 515 |
| [11B.2 candidate](container-candidate.md) | 2 | 4 | 248 |

The recorded total fell by 440 pairs (64.0%). Critical and high pairs fell from 88 to 6. Changes included a newer application base, a smaller gateway, a PostgreSQL Alpine derivative and verified Ubuntu package updates for the optional inference image. [Individual vendor decisions](image-triage.csv) preserve disagreements, affected-module checks and remaining uncertainty.

Phase 11C switched to Trivy for the CPU application and database. Trivy counts installed package and advisory pairs. Comparing its totals directly to the four-image Scout series would misstate the change.

| Trivy CPU check | 11C | 11C.1 |
| --- | ---: | ---: |
| Application, all severities | 218 | 212 |
| Application, critical | 0 | 0 |
| Application, high | 53 | 53 |
| Database, all severities | 0 | 0 |

The final image removes the runtime installer after offline dependency validation. Six installed pip findings cleared. An intermediate upgrade introduced three setuptools inventory matches, including one high. The [triage record](gate-triage.md) retains this result. The final 53 high rows cover 16 IDs. The zero database count leaves Alpine libxslt coverage unresolved. [Compare the scanner inventories](image-reconciliation.csv).

## Verification and release decision

The [CI workflow](../.github/workflows/ci.yml) separates functional tests from security checks. Phase 11C.1 [classified 54 Bandit findings](bandit-review.csv) and addressed three through system tool resolution and worker heartbeat isolation. Five potential secret matches were reviewed without confirming credentials. Pillow remains open. Previous Scout criticals remain in the record even where severity or package attribution differs.

Compare the [before](ci-findings.txt) and [after](ci-after.txt) reports. All 54 [exception proposals](proposed-exceptions.csv) remain inactive. The [release policy](ci.md) requires review of every finding, scanner coverage and the exact revision. New vendor data, dependency changes and deployment changes require renewed review.

## First GitHub-hosted CI run

The first hosted run in the original development repository evaluated commit `c45227e`.

| Check | Hosted result |
| --- | --- |
| Offline regression tests | Passed |
| PostgreSQL integration tests | Passed |
| CPU deployment checks | Passed |
| Application image scan | 212 findings, including 53 high-severity matches |
| Database image scan | 0 findings |
| Aggregate release gate | **Blocked as intended** |

The functional checks passed without granting security release approval. The container totals match the local Phase 11C.1 results. Matching counts alone cannot establish that every advisory was identical. The database scan leaves the documented Alpine libxslt uncertainty open. The release hold remains in effect.

## Candidate hosted verification

GitHub Actions evaluated `ThreatCortex-AI-Public` at `eb0c7c9c545fa404b000750b9333c9a3bd077f88`. All **755 tests passed**.

| Check | Hosted result |
| --- | --- |
| Offline regression | 727 passed |
| Isolated PostgreSQL integration | 28 passed with one warning |
| CPU deployment | Smoke checks passed. Image findings failed the combined job |
| Bandit | 51 unchanged findings (36 test harness, nine false positives, six limitations) |
| Secret detection | Five unchanged matches (one public digest and four fixtures) |
| Dependency audit | One unchanged Pillow advisory, CVE-2026-137940 |
| Application image | 215 matches (0 critical, 53 high, 72 medium, 68 low, 22 unknown) |
| Database image | Zero matches. Alpine libxslt coverage remains uncertain |
| Aggregate release gate | **Blocked as intended** |

All 212 [previous application matches](image-reconciliation.csv) remained, including 53 high matches across 16 advisory IDs. [CVE-2026-120664](remediation-register.md#openssl-cve-2026-120664) raised the unknown count from 19 to 22. No pending exception was activated.

**Log confidentiality review passed.** Review of all 69 files in the downloaded archive, including combined job and individual step logs, found no exposed credentials or confidential information. Authentication fields were masked. Other runs, retained artifacts and repository settings require separate review before public visibility. This evidence applies only to the tested revision.
