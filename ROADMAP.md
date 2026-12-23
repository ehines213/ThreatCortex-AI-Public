# Roadmap

The current milestone is a private evaluation candidate. The items below are planned work. No delivery dates or external integration contracts have been agreed.

## 1. Complete private verification

- Review the [publication checklist](docs/publication.md) and check the current [confidential reporting instructions](SECURITY.md) before publication. Enable and test GitHub private vulnerability reporting when available.
- Build on the [first hosted run](docs/security-lifecycle.md#first-github-hosted-ci-run) by verifying both push and pull request behavior for the final candidate on disposable GitHub-hosted runners. Verify that failures block merging under the chosen repository protections.
- Record the exact revision, hosted run links, permissions and scanner coverage. Keep the synthetic dashboard captures current and review each replacement for privacy.

## 2. Resolve security and operational blockers

- Reconcile vendor updates, rebuild affected images and reassess Pillow, Perl and Alpine libxslt. Review proposed exceptions individually and preserve all findings.
- Exercise restore, rollback, credential rotation and operational recovery. Establish measured CPU, memory, storage and optional GPU sizing.
- Resolve [source publication blockers](docs/public-release-readiness.md) and review third-party redistribution terms with the operator before wider distribution. Keep public release blocked until the security policy is satisfied.

## 3. Agentic AI SOC exploration

Prototype an analyst-directed case workflow using selected public evidence. Require citations, provenance, bounded inputs and an explicit review queue. Test hallucination, prompt injection, unsupported claims and data leakage with synthetic cases. No model-controlled shell, credential access, containment or automated remediation is planned.

## 4. InfraCortex integration exploration

Design a versioned read-only interface for correlating vulnerability evidence with operator-approved inventory summaries. Start with synthetic identifiers and a local adapter. Define authentication, minimization, retention, audit trails and failure behavior before connecting real assets. Keep private inventory out of public feed requests and model prompts. Any new trust boundary requires a separate threat review.
