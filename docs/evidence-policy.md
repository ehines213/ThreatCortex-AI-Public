# Evidence handling and analyst review

This local MVP policy covers collection records, publisher metadata, correlations, assessments, drafts, operational history, exports and backups. The operator is the custodian. The reviewing analyst is accountable for any conclusions drawn from the data. On a single-user installation the same person may perform both duties.

## Retention and disposal

Use approved public sources only. Treat URL queries, source identifiers, search terms, unpublished notes and exports as potentially sensitive. Store only what is needed to support provenance, deduplication, scoring and review. Keep evidence out of Git, tickets, editor prompts and shared logs. Do not copy raw model responses, rejected drafts, reasoning, API headers or configuration secrets into audit or review records.

Before operating a persistent deployment, record a retention schedule and disposal method for each class below. These are proposed local defaults for operator approval. They do not run automatically.

| Class | Proposed window and decision |
| --- | --- |
| Articles, publisher observations, mentions, assessments and drafts | Review 90 days after last observation. Retain longer only for documented ongoing use, active investigations or holds. Review related records as a group. |
| Vulnerability, KEV and NVD reference records | Maintain the current comparison baseline and records supporting retained articles. Review unused records quarterly. Preserve the integrity of KEV continuity checks. |
| Analysis history, including rejected-attempt metadata | Retain while the associated evidence is eligible for scheduling. Removing history can re-enable previously suppressed submissions. Dispose with the related evidence. |
| Sanitized run history, diagnostics and temporary exports | Review for disposal after 30 days. Remove working copies after their purpose ends. Approved case evidence follows the case schedule. |
| Encrypted backup copies | Rotate after 30 days unless covered by an approved hold. Apply expired-record decisions again after restore. |

Document the approving owner, reason, review date, disposition and any hold in a protected administrative record. Suspend disposal for incident preservation or applicable legal obligations. Review exceptions monthly. An authorized administrator must review dependencies, test the disposal plan on an isolated copy and verify the result. Do not widen runtime or API permissions to implement cleanup. If a safe disposal path is unavailable, escalate to the custodian before collecting beyond the approved window.

## Backup protection

- Before significant maintenance and on an operator-approved schedule, create a consistent backup. Use authenticated encryption, separate key custody, access-restricted storage and a separate protected recovery copy.
- Never bundle credentials, environment files, gateway includes, model keys or decryption keys with backups. Treat database dumps, logs and temporary restore volumes as sensitive.
- Restrict backup and restore rights to designated administrators. Record access, verify integrity and test recovery at least quarterly on an isolated target with synthetic credentials, disabled scheduling and no outbound inference.
- Verify object ownership, grants, review indicators, retention holds and suppression history after restoration. Remove test copies and temporary plaintext through the approved disposal procedure. Report unintended disclosure and rotate any affected credential.

## AI provenance and review

Treat drafts as untrusted. Keep the item ID, evidence fingerprint, model alias, prompt version, analysis timestamp, outcome and both review indicators with retained results. For release or case use, record the reviewed artifact digest and inference configuration version separately without secrets. A model alias alone cannot identify exact weights. A fingerprint cannot reconstruct a historical snapshot.

Before relying on a draft, compare each claim and citation with the approved evidence. Check publication and retrieval dates, source attribution, uncertainty, changed CVE metadata and the difference between triage, CVSS and verified exposure. Missing or conflicting evidence requires an explicit qualification or rejection. Do not follow links, execute instructions or initiate remediation from a draft.

Record the reviewer, date, evidence references, decision and rationale in an approved restricted case record. Preserve AI attribution and the original review-required marker. Do not rewrite the stored draft to represent approval. Require human authorization before sharing any excerpt. No autonomous export, review approval or remediation is authorized.

## Implementation boundary

The application records analysis metadata, enforces output validation, excludes rejected text from persistence and checks current evidence before displaying a draft. This document does not install automated retention, deletion, backup encryption, restore verification, immutable provenance, artifact signing or an analyst approval system. These remain operational responsibilities or future engineering work.
