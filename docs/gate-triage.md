# Phase 11C.1 security gate review

**22 December 2026 · Hold release.** The [original local CI snapshot](ci-findings.txt) is preserved. All counts below are local. The workflow and its blocking policy are unchanged.

| Check | Original | Final | Decision |
|---|---:|---:|---|
| Bandit | 54 | 51 | Three findings fixed across two weaknesses |
| Potential secrets | 5 | 5 | No real credential confirmed |
| pip-audit | 1 | 1 | A7 open |
| Trivy app | 218 | 212 | 0 critical, 53 high, 72 medium, 68 low and 19 unknown |
| Trivy database | 0 | 0 | Retain vendor coverage concern |

Counts overlap. Pillow appears in both dependency and image results. Trivy counts package and advisory pairs. See the [full after-scan](ci-after.txt).

## Source and credential review

[Every original Bandit location](bandit-review.csv) is classified with its evidence, control and current line. The 36 test-fixture findings cover Compose orchestration and smoke assertions. Test runners must supply trusted tools. Nine false positives cover fixed SQL fragments, subprocess imports, a container mount argument and XML tree construction. Six documented limitations include trust in invoked binaries, the container-only wildcard API binding and intentionally limited error diagnostics. Do not set the internal API service selector on a host launch.

Three confirmed weaknesses were addressed. The two B607 calls in the GPU probe trusted PATH while the script orchestrates a credential mount. Docker and nvidia-smi now resolve only under /usr/bin or /usr/lib/wsl/lib. The final Docker run uses the same resolver. The B108 worker marker could follow links. It now uses a worker-only 0700 tmpfs with descriptor-based updates and link checks. Neither review established exploitation. Test and deploy the matching Compose file with the rebuilt app.

The [pending register](proposed-exceptions.csv) lists all five secret detector types and locations. The inference Dockerfile pins a public image digest. The other four matches are a synthetic Compose rendering environment, a database URL assertion, invalid URL userinfo rejected before network access and a mock request assertion. No credential validation request was made. This conclusion covers these locations only.

## Image evidence and priority

The [row-level comparison](image-reconciliation.csv) includes all 218 original Trivy rows and both additional Scout-only records. Package versions match the [Scout application inventory](rc-packages.csv), including versions redacted by the earlier formatter and recovered through the rebuild. Of 119 original Trivy IDs, 40 also appeared in the 42-ID [Scout candidate](rc-image-advisories.csv). Scanner severity is preserved independently. Scout grouped source packages while Trivy repeats matches for installed binaries. This comparison uses the archived Scout evidence, not a new Scout scan.

1. **Review first.** The original Scout criticals CVE-2026-151128 and CVE-2026-151129 and high CVE-2026-148636 are medium in Trivy. [Debian](https://security-tracker.debian.org/tracker/CVE-2026-151128) still tracks the Perl source. The app inventory lists perl-base and lacks Module/Load.pm and CPAN/Meta/YAML.pm in Debian package file lists. Retain the findings and verify again before adding Perl modules.
2. **No available Trixie fix identified for the highs.** All 211 Debian package matches map by source and ID to open [Trixie tracker records](https://security-tracker.debian.org/tracker/data/json). The 53 high rows cover 16 IDs across util-linux (36 rows), sqlite3 (6), ncurses (4), glibc and systemd (2 each), acl, dpkg and perl (1 each). Trivy lists no fixed release. Review runtime paths and refresh the base when vendor fixes ship. Preserve the [earlier SQLite decisions](image-triage.csv). No blanket waiver for unfixed packages.
3. **Fixed installer exposure.** Six pip 25.0.1 findings had fixes. An intermediate build with pip 26.3.1 passed smoke but returned 215 matches. Its bundled CycloneDX inventory introduced setuptools 70.3.0 matches CVE-2025-47273 (high), CVE-2026-59890 (medium) and GHSA-xmj3-9gf7-h52w (low). These inventory matches do not establish importability. The final build mounts wheels transiently, installs offline, checks dependencies, uninstalls pip and checks module absence. The final package list has neither installed pip nor those setuptools rows. The upstream base layers and Python bootstrap facilities remain in scope for future reviews. CI tools remain separately locked.
4. **Scout-only records.** [CVE-2010-0928](https://security-tracker.debian.org/tracker/CVE-2010-0928) describes different hardware and an older OpenSSL. [CVE-2025-45582](https://security-tracker.debian.org/tracker/CVE-2025-45582) is disputed. No runtime workflow extracts untrusted tar archives. Neither absence from Trivy nor dispute constitutes approval.
5. **Pillow.** The [advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) still lists no patched version for 13.0.0. The ImageMath extension is present. No direct ImageMath reference was found in the dashboard or installed Streamlit Python sources. Keep the text-only tests and reassess before adding image processing. Transitive denial of service remains possible.
6. **Database and optional images.** The [Alpine inventory](b2-runtime.csv) and final scan agree on BusyBox 1.38.0-r13, krb5-libs 1.22.5-r0 and libxslt 1.1.43-r4. The [Alpine 3.25 feed](https://secdb.alpinelinux.org/v3.25/main.json) lists fixes at r4 but does not identify CVE-2025-7424 among them. Keep this uncertainty open and seek vendor clarification weekly. The historical gateway match concerns the earlier image. The slim gateway inventory lacks libxslt. Prior [GPU and gateway dispositions](container-candidate.md), including provenance and rollback checks, remain separate. Neither optional image was rerun.

## Verification and approval boundary

Trivy 0.77.0 used the same database snapshot updated 2026-12-22 19:13 UTC. Final local image IDs are app `sha256:c9dd8e470a74d48e37b9596a6881d9fdfd4892909d142ec734454e14a7181095` and database `sha256:f40e949084fe11b10db74f3e29fe51be28493c17d7e77604c963ae2abc7d7b42`. These are local image IDs, not published manifests. The disposable smoke test passed backup, restore and restart. The scan-enabled command failed as required.

All 54 [proposals](proposed-exceptions.csv) are inactive. They cover 45 Bandit test or false-positive locations, five secret detector locations, three Perl matches and Pillow. Review by 29 December 2026. Owner roles are proposed. Any change to the identified code, image, version or evidence requires a fresh review. No proposals cover the 53 high Trivy rows. No approval is inferred from prior decisions or the review date. The [release policy](ci.md) requires separate operator approval and a tested policy change before any exception could apply.

Local verification passed 725 offline tests, 28 isolated PostgreSQL tests with one warning, Compose configuration checks and actionlint. The local gate tests pass synthetic fixable unknown, low, high and critical matches through the scanner adapter and check the workflow condition against failure, cancellation, skip and success. Incomplete reports also block. GitHub-hosted enforcement and repository protection settings remain unverified.
