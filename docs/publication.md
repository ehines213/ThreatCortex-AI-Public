# Operator checklist for the experimental source candidate

**Hold publication pending review.** This candidate has its own root commit on main and no inherited history. Keep the development repository private and separate. The [candidate run](security-lifecycle.md#candidate-hosted-verification) at `eb0c7c9` passed functional checks and log confidentiality review. Its security gate remained blocked. The [hosted CI result](security-lifecycle.md#first-github-hosted-ci-run) for development commit `c45227e` is historical. Review [Phase 12B readiness](public-release-readiness.md) and the [release policy](ci.md).

## Verify the snapshot before making changes

Run these checks at the repository root on Linux. Compare the manifest digest with the separately recorded handoff digest. The manifest covers the 171 reviewed files other than itself. Git metadata is outside its scope.

```bash
set -euo pipefail
test "$(git branch --show-current)" = main
test -z "$(git status --porcelain --untracked-files=all)"
sha256sum SNAPSHOT.sha256
sha256sum --strict --quiet --check SNAPSHOT.sha256
diff -u <(cut -c67- SNAPSHOT.sha256) <(git ls-files | grep -vxF SNAPSHOT.sha256 | LC_ALL=C sort)
git fsck --full
```

Check that the deployment wrappers remain executable. Run [offline checks](../CONTRIBUTING.md) and the [fixture demonstration](screenshots/README.md) in a separate evaluation copy. Keep environments and generated files out of the publication tree.

## Future operator steps after separate authorization

1. Review the [operator confirmations](public-release-readiness.md#operator-confirmations) and remaining third-party obligations. Mailbox ownership, prior use and MFA were confirmed. No fresh delivery test was performed.
2. Verify the root commit, public author identity and absence of inherited remotes. Do not reinitialize the repository or import development history. Refresh the manifest and review any later edits before transfer.
3. Confirm the existing private destination and approved owner. Review only the intended candidate history for publication. Keep the development repository private and separate.
4. Verify push and pull request behavior on the exact revision, including that the aggregate gate rejects outstanding findings. Record run links privately. Apply the checks below before any separately authorized source visibility decision. Do not bypass failed checks.

## Operator review on GitHub

[GitHub visibility changes](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility) can make prior Actions history and logs public. Review **all runs and attempts**, including cancelled jobs, earlier workflows, the initial run and pull requests. Inspect these through authorized private access.

- Review summaries, annotations, raw logs, checkout paths, Docker output, debugging, test traces and scanner messages for identities, internal endpoints, secrets and confidential content. Masking is not comprehensive. Check retained [artifacts](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts), build records, caches and retention settings even though the current workflow has no upload step. Investigate evidence gaps from expired records.
- Inspect branches, tags, remote-only refs, pull request diffs, review threads, issues, attachments, wikis, discussions, releases, packages, Pages, deployments, forks, repository descriptions and links. Resolve private material before exposure. Preserve evidence under the retention policy.
- Check collaborator and team access, deploy keys, GitHub Apps, webhooks, runner groups and environments. Review the names and access scopes of organization, repository and environment secrets and variables without retrieving values. Remove unnecessary exposure through a separately authorized change.
- Verify read-only workflow defaults, pinned actions, restricted action sources, approval of outside contributors, no write tokens or secrets sent to forks, and no access to private runners. Review cache and artifact trust boundaries. Confirm branch rules require trusted review of workflows and the aggregate release gate. Check administrator bypasses and verify enforcement on a blocked pull request.
- Use the designated email for confidential reports until [GitHub private vulnerability reporting](../SECURITY.md) is enabled. Enable and test the form when available, then use it as the primary channel and retain email as the fallback. Review availability of secret scanning, push protection and dependency alerts. None of these settings are attested by the local workflow.

## Record separate decisions

Record the reviewed SHA, date, reviewer, authorized scope, hosted run links and remaining risks privately. Repeat [CI](ci.md) on the exact candidate. Escalate failed, missing or unexpectedly green checks. Do not change visibility while publication blockers remain. A future operator decision about source access does not authorize a production tag, package, container, model, data export or deployment. No release gate override or exception is granted here.
