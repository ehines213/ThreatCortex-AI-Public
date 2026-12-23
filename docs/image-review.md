# Phase 11B.1 image review · 22 December 2026

**Decision — hold release.** The baseline is the Phase 11B working tree on ef293b0, including its uncommitted deployment files. The development project uses different images. This review covers the full Linux amd64 project only.

## Evidence and comparison

[Baseline](full-image-advisories.csv) · [All 88 critical and high decisions](image-triage.csv) · [Candidate scanner records](rc-image-advisories.csv) · [Candidate inventory](rc-packages.csv)

Docker Scout 1.28.0, default unfiltered CVE scan, one SARIF rule per image and advisory. Shared images are counted once. Cross-image CVEs repeat. The candidate retains 515 of the baseline 688 image/advisory pairs. No new pair appeared. A disappearing rule alone does not establish remediation.

| Image | Critical before → after | High before → after | All before → after |
| --- | ---: | ---: | ---: |
| app | 2 → 2 | 23 → 1 | 133 → 42 |
| db | 6 → 2 | 37 → 4 | 143 → 77 |
| gateway | 1 → 0 | 13 → 3 | 23 → 7 |
| gpu | 0 → 0 | 6 → 6 | 389 → 389 |
| Total | 9 → 4 | 79 → 14 | 688 → 515 |

The inventory deduplicates name/version pairs within each Scout SPDX export. It includes source and binary packages and image labels. A source package match may cover files absent from the installed binary subset. The triage table joins by image key to the digests below. It records decoded package versions, the original scanner fix, vendor disposition, candidate status and an advisory reference. All application reachability assessments remain unverified. Fixes are branch-specific. Do not install another distribution's package or treat a historical Go branch minimum as a supported upgrade target.

## Image identity

These are SHA-256 index digests. The original app SPDX document root identifies the scanned baseline as `sha256:f6abfc6faf128f410ad2d2ad7242baa5b6f7d7c4e3c72ac4bcfb6d6913bb2747`. The candidate digests below were checked against the four SPDX document roots. Candidate local build indexes include attestations and can change on rebuild. Recreate inventories for the actual distributed artifacts. Tags ending in locked are local build names with pulling disabled. They are mutable by the trusted Docker operator. External inputs remain pinned.

| Image | Phase 11B upstream | Candidate upstream | Scanned candidate |
| --- | --- | --- | --- |
| app | `632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2` | `d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14` | `c9ccce9b2ca2805c8eae360ad62e97ca92be9b1d785faadbc50a7f97cefc5053` |
| db | `1b1eb5b6a5814539681da4115da7c68dba070af277f94e0a771b05d3b2ff4b3a` | `00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57` | `3aea4d656309f0dee0714d31f074aee53910e6130bb36630f162871738867fcc` |
| gateway | `83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce` | `2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682` | `7a21ba01c882b7dbeffbca44800ae793f843e1f20d871a1d2fde9646c259d139` |
| gpu | `8ea427ae20c168110d9c6cbbcb0bc9f0d4578ca9223d402906aa1910103e69e5` | unchanged | unchanged |

## Release blockers

1. **Database Perl modules.** Debian Trixie tracks [CVE-2026-151128](https://security-tracker.debian.org/tracker/CVE-2026-151128), [CVE-2026-151129](https://security-tracker.debian.org/tracker/CVE-2026-151129) and [CVE-2026-148636](https://security-tracker.debian.org/tracker/CVE-2026-148636) as open. The first two affect Module::Load before 0.40. The third affects CPAN::Meta::YAML before 0.021. Database inventory and file checks locate both modules in perl-modules-5.40. Simulated removal would uninstall PostgreSQL server and client packages. No supported workflow intentionally passes intelligence to those modules. Package presence and the consequences of untrusted module loading warrant a hold pending a vendor update or reviewed call-path evidence and explicit risk acceptance. Keep peer administration confined to db and provision, read-only root and no host database port. Check Debian security updates weekly and before each candidate. Rebuild and rerun schema, backup and permission tests when fixed.
2. **Optional GPU profile.** All six highs have released [Ubuntu Noble fixes](https://ubuntu.com/security/cves) listed individually in the triage file. Keep inference disabled. The newer official server-cuda index `6d5152a83933fc808dc5e89f34839ad3fb3da41372d764382dafd2cb2e23565f` has the same first nine amd64 layers as the pin and different later layers. That comparison cannot establish fixed runtime packages or CLI compatibility. No replacement was promoted. The worker cannot reach the model listener directly. Installation and account tools are outside normal operation, but libc and OpenSSL are runtime concerns. Require a patched, scanned CUDA-compatible image, model integrity check, flag validation and authenticated synthetic inference on dedicated hardware before enabling. Review each upstream release. This gate is independent of CPU deployment.

## Changes and residual risks

- **Application.** The official 3.12-slim-bookworm digest was unchanged. Selected 3.12-slim-trixie with Python 3.12.16 and the same 60 wheel hashes. Retaining glibc preserves the wheel platform. OpenSSL 3.5.10-1~deb13u1 and glibc 2.41-12+deb13u6 meet four [Debian](https://security-tracker.debian.org/tracker/data/json) fix records. Ten Debian Kerberos matches lost their installed libraries. Bundled libraries within wheels require independent monitoring. The two critical and one high Perl rules match perl-base by source. Neither Module/Load.pm nor CPAN/Meta/YAML.pm appeared in candidate app file checks or SPDX. Treat as overbroad package matches pending recheck on every rebuild. Retain all three in scanner counts.
- **Seven disappeared rules remain open.** The two remaining baseline glibc issues and five SQLite issues are marked minor by Debian for Trixie. Both app and db retain libc6 and libsqlite3-0. SQLite CLI was absent from app. PostgreSQL is the application datastore. Locale operations and transitive SQLite features still need review. Monitor Debian weekly and repeat vendor checks even if Scout stays silent. [CVE-2026-76844](https://security-tracker.debian.org/tracker/CVE-2026-76844) identifies webpack-dev-middleware, making the baseline Debian zlib mapping incorrect.
- **Database.** The current official 17-trixie image provides 17.12 but retained gosu 1.20 built with Go 1.24.6. All 37 high/critical Go matches mapped to that embedded runtime. The [Go index](https://vuln.go.dev/index/vulns.json) maps each CVE to the advisory linked in the table. The initial deletion left lower-layer matches. Exporting the merged tree eliminates the actual helper from shipped layers and retains package metadata. The CPU test verifies its absence. Maintain an explicit non-root startup path. The official 17-alpine digest `84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325` was considered but switching libc, locale handling and volume ownership needs separate compatibility testing. Three krb5 highs remain open. The inventory shows libraries without a KDC. SCRAM and peer authentication reduce expected exposure. Reassess if authentication changes or Debian backports fixes.
- **Gateway.** The stable-alpine tag was unchanged. Official stable-alpine-slim removes curl and libxslt, eliminating ten high matches. nginx 1.30.9 still uses BusyBox wget for health. The signed, hash-locked offline upgrade moves zlib to 1.4-r0 and the BusyBox family to 1.37.0-r35. [Alpine 3.24 main](https://secdb.alpinelinux.org/v3.24/main.json) records fixes for CVE-2026-124747 at r35, CVE-2026-140044 at r32 and CVE-2026-107891 at musl 1.2.6-r3. Scout's higher thresholds match [3.25](https://secdb.alpinelinux.org/v3.25/main.json). These are branch conflicts, not three accepted unpatched vulnerabilities. Preserve the scanner records and recheck both feeds with every rebuild. No formal vendor dispute is inferred.
- **Other severities.** All medium, low and unspecified matches remain in the candidate CSV. Pillow CVE-2026-137940 remains open under [A7](remediation-register.md). Review lower severities monthly and immediately on exposure changes or severity escalation. Review all blocker decisions before deployment. No ignore file or exclusion was used.

## Verification

Follow [clean build instructions](full-deployment.md). For each local image and the pinned GPU reference, set IMAGE to the exact local reference and NAME to a distinct artifact name. Keep raw inventories and reports protected. Record the local index digest before cleanup.

```sh
docker image inspect "$IMAGE" --format '{{.Id}}'
docker scout sbom "local://$IMAGE" --format spdx > "$NAME.spdx.json"
docker scout cves "local://$IMAGE" --format sarif --output "$NAME.sarif"
.venv/bin/python -m pytest -q
.venv/bin/python scripts/test_postgres.py
.venv/bin/python scripts/test_deployment.py
```

The offline suite passed 706 tests. All three Compose configurations validated. The isolated PostgreSQL suite passed 28 tests. The separate CPU verification built both candidate recipes, ran PostgreSQL 17 with synthetic credentials and internal collection networking, verified the helper was absent, checked permissions and authenticated reads, and passed dump/restore and recreation. The gateway ran with no network, a synthetic key and no upstream. An anonymous models request returned 401. No live collection, model startup, GPU runtime test, exploit validation or development database access occurred.
