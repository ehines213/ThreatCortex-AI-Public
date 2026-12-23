# Phase 12B · Experimental source readiness

**Experimental source candidate · hosted review at `eb0c7c9`.** No public transfer or production release has been approved.

| Scope | Recommendation |
| --- | --- |
| Local source inspection and synthetic demo | Ready for evaluation on a trusted single-user host |
| Public experimental source | Hold for operator approval, third-party review and private hosted verification of the exact export |
| Production or shared deployment | No-go. The security gate remains blocked |
| Wheels, images, models or intelligence datasets | No distribution authorized |

## Hosted evidence

[Hosted verification](security-lifecycle.md#candidate-hosted-verification) passed all 755 tests, CPU deployment checks and the downloaded log confidentiality review. The application image returned 215 matches including 53 high, and the database image returned zero. The [new OpenSSL advisory](remediation-register.md#openssl-cve-2026-120664) remains unresolved. The gate blocked production release. Operator review of experimental source visibility remains separate.

## Origin and scope

This independent snapshot derives from development revision `f36f25e77a55c4956c14f6567b4623ba2fd37d4a` **plus the uncommitted Phase 12A working changes**. It includes the MIT license, packaging metadata, notices and licensing inventories. Earlier revision identifiers in the documentation refer to the development project. The new main branch begins with an independent root commit. No development history, remotes, hosted run logs or original captures were imported.

The application, prior regression tests, migrations, deployment inputs, CI workflow, scanner adapters and exception register were compared byte for byte with the reviewed working files. The export excludes editor settings and replaces five publisher-content captures with [new synthetic screenshots](screenshots/README.md). It adds a standalone fixture harness, two demo checks, updated documentation and a [file inventory](../SNAPSHOT.sha256). The development repository remains separate.

## Operator confirmations

The operator confirmed independent development of ThreatCortex AI and authorization to license the original contributions under the [MIT License](../LICENSE), copyright 2026 Elijah Hines. Third-party material retains its own terms.

Elijah Hines is the sole maintainer. The operator confirmed ownership and previous use of the [security reporting mailbox](../SECURITY.md) and enabled multifactor authentication. No fresh delivery test was performed. These confirmations do not grant public visibility or production approval.

## Source publication blockers and operator decisions

1. Review the upstream attributions and sanitized advisory evidence for public distribution. The [notices](../THIRD_PARTY_NOTICES.md) preserve third-party terms. No feed articles, third-party binaries or model weights are supplied.
2. Confirm the visible synthetic banner, original fixture content and intended public metadata. The old screenshots and private history remain excluded. Never publish the development repository or merge its history into this tree.
3. Keep the designated email available for confidential reports. Enable and test GitHub private vulnerability reporting when available. Once enabled, it will be primary, with email as the fallback.
4. Follow the [operator checklist](publication.md). Review the destination, verify the final publication revision in private hosted CI and check access, retained logs and protections. The historical run on `c45227e` is evidence about a different revision.
5. Obtain explicit operator authorization for source visibility. Preserve [release policy](ci.md), security disclosures and the blocked aggregate check. No exception is activated or implied.

## Local snapshot verification

The export contains 172 files including the manifest. Each listed file was checked against an explicit source or addition list. The reviewed files contain no symlinks, private environment file, credential store, executable binary, cache, database, wheel, package archive, backup, model or raw CI log. The example configuration has empty credential fields. SQL files are provisioning or schema inputs. The two CI text reports are sanitized finding inventories retained for audit and regression tests.

The five new PNGs were captured in Chromium from the actual Streamlit dashboard using session-local fixture records. A separate process supplies the demo registry and client. The UI retains its normal AI badge, with explicit fixture labeling above the report and in its summary. The captures show simulated timestamps and identifiers. No publisher excerpts, private endpoints, personal contacts or credentials were observed. PNG structure and metadata were checked separately.

Local checks included the 727-test offline suite in a clean copy, dependency consistency, documentation links, all screenshot references, Compose configuration rendering, actionlint and secret and static analysis. The 51 existing Bandit findings and five reviewed detector matches remain visible. The separate demo harness produced no Bandit findings. Full-file secret scanning was performed before initializing the independent repository. Pattern checks do not prove absence of all sensitive content.

At initial export, no new hosted CI, database integration, image build, deployment, live feed, model inference or GPU run was performed. The remaining sections preserve prior Phase 12A evidence, including its coverage limitations.

## Security reassessment from Phase 12A

The [original register](remediation-register.md), [gate triage](gate-triage.md), [image reconciliation](image-reconciliation.csv) and [54 proposals](proposed-exceptions.csv) remain intact. No scanner exclusions, changed severity thresholds or new approvals were applied.

### Source and dependency findings

- **Confirmed weaknesses previously addressed.** Two executable lookup findings and one unsafe worker heartbeat finding were fixed in Phase 11C.1. The rescan matches the remaining 51 Bandit rows. These comprise 36 test-harness findings, nine false positives and six documented limitations. The latter include binary trust, internal binding and redacted diagnostics. Preserve trusted runner paths, private service networking and the assertion guard.
- **Secret detector.** No credential confirmed. Keep the five locations visible and review them again if content changes. This conclusion does not prove retirement of past credentials.
- **Pillow.** pip-audit still identifies Pillow 13.0.0, [CVE-2026-137940](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9). The affected version is confirmed. The advisory lists no patched release. Local ImageMath reachability remains unconfirmed. Maintain text-only handling, review upstream changes and repeat the dashboard tests before upgrading or adding image processing.
- **Individual decisions.** The [row-by-row review](exception-review.csv) follows the original proposal order. Rows 1–45 cover 36 fixture findings and nine false positives. Rows 46–50 cover the image digest and four synthetic test inputs. Rows 51–53 cover Perl package attribution and row 54 covers Pillow. Review the listed owners and 29 December 2026 review date. All 54 remain pending. None covers a high Trivy row. The six other Bandit limitations have no proposal.

### Images and vendor fixes

Trivy 0.77.0 re-evaluated saved CPU package inventories converted to CycloneDX using the vulnerability database dated 22 December 2026, 19:13 UTC. The database update check retained that snapshot. No application or database image was rebuilt or started. This checks the prior inventory against advisory records. It cannot establish the contents of any new image.

| CPU scope | Result | Disposition |
| --- | --- | --- |
| Application | 212 matches, 0 critical, **53 high**, 72 medium, 68 low, 19 unknown | Exact advisory, binary, version and severity multiset reproduced. All 53 high rows across 16 IDs remain open |
| Database | 0 matches | Alpine libxslt coverage remains uncertain |

- **Debian Trixie.** All 211 OS matches still mapped to open [Debian tracker](https://security-tracker.debian.org/tracker/data/json) source records without a fixed version. Trivy listed no fix for any of the 212 app rows. Prioritize the 36 util-linux, six SQLite, four ncurses, two glibc, two systemd and one each for acl, dpkg and Perl high rows on each refresh. Rebuild and rescan against vendor fixes before closure.
- **Conflicting inventories.** Earlier Scout critical Perl matches remain material even though Trivy calls them medium. The stored Debian file lists still lack the relevant Module/Load.pm and CPAN/Meta/YAML.pm files. This limits observed exposure without resolving the source advisories. Preserve the two Scout-only records and the six pip removals in the reconciliation. Pillow overlaps the dependency scan.
- **Alpine.** The [3.25 feed](https://secdb.alpinelinux.org/v3.25/main.json) does not identify CVE-2025-7424 among the fixes for the database's libxslt 1.1.43-r4. Seek vendor confirmation. The slim gateway inventory lacks that library. For the seven [gateway records](rc-image-advisories.csv), the [3.24 branch feed](https://secdb.alpinelinux.org/v3.24/main.json) lists fixes at or before the recorded BusyBox 1.37.0-r35 and musl 1.2.6-r3 versions. Retain prior backport evidence and scanner disagreement.
- **Ubuntu Noble GPU derivative.** The [supplemental comparison](noble-review.csv) maps 199 previously reported low or medium advisory IDs to 200 source/version pairs. The [Canonical OVAL feed](https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2) dated 22 December 2026 indicated higher Ubuntu Pro ESM versions for 106 pairs, including [FFmpeg](https://ubuntu.com/security/CVE-2023-49501). Check entitlement, package applicability, redistribution and refreshed upstream images before selecting updates. Another 91 pairs had uncertain affected status. The installed dpkg version meets the recorded CVE-2026-2219 threshold. CVE-2023-6601 and CVE-2023-6604 lacked exact source matches. These comparisons use source names and Debian version ordering, not a full OVAL evaluation. No scanner row was removed.
- **Coverage limits.** Trivy did not recognize the OS in the saved optional gateway and GPU Scout SPDX documents. No clean result is claimed. Rescan actual optional images and independently verify runtime packages before approval. Earlier Scout results, GPU acceptance limitations and rollback requirements still apply.

### Production hold

Retain the trusted single-user boundary, separate service credentials and human review of drafts. A SHA-256 match to the [official Qwen revision](https://huggingface.co/Qwen/Qwen3-4B-GGUF/tree/bc640142c66e1fdd12af0bd68f40445458f3869b) strengthens file identification only. Recheck deployment provenance, model authorization, restore and rollback, credential rotation, worker lock recovery and hardware acceptance on the intended target. A3 local dashboard access and the operational limitations in A1, A2, A5, A6, A9 and A10 remain relevant. No grant for unattended AI or shared access follows from source licensing.

## Phase 12A local verification

| Check | Result |
| --- | --- |
| Python 3.12 offline suite in a temporary candidate copy | 725 passed |
| Dependency consistency | pip check passed in project and CI environments. All 90 locked wheel hashes and versions matched |
| Package metadata | Isolated setuptools 77.0.3 metadata preparation reported MIT and LICENSE. No wheel or source distribution built |
| Bandit, detect-secrets, pip-audit | 51, 5 and 1 findings respectively. Security checks remain blocking |
| Container evidence | Saved inventory scans and vendor comparison only, as detailed above |
| Workflow lint, Git integrity and whitespace | Passed locally |

No new hosted CI run, branch protection test, PostgreSQL integration run, deployment smoke run, GPU operation, live feed collection or model inference was performed in this phase. The [earlier hosted results](security-lifecycle.md#first-github-hosted-ci-run) and functional verification do not clear the security gate.
