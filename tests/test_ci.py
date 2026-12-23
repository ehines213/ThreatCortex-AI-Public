import secrets
import json
import sys
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement

from ci.security import findings, scan


def test_ci_locks_cover_project():
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    installed = {}
    for lock, requirements in [
        ("deploy/full/requirements.lock", project["dependencies"]),
        ("ci/tools.lock", project["optional-dependencies"]["dev"]),
    ]:
        for line in Path(lock).read_text().splitlines():
            if line and not line.startswith("#"):
                name, version = line.split()[0].split("==")
                installed[name.lower()] = version
        for item in requirements:
            req = Requirement(item)
            assert installed[req.name.lower()] in req.specifier


def test_secret_report_excludes_values_and_diagnostics(capsys):
    data = {"results": {"example.py": [{"line_number": 12, "secret": secrets.token_hex(16),
                                       "hashed_secret": secrets.token_hex(32)}]}}
    code = f"import sys; print({json.dumps(data)!r}); print('private', file=sys.stderr)"
    assert scan("secrets", [sys.executable, "-c", code]) == 1
    output = capsys.readouterr()
    assert output.out == "secrets potential secret example.py line 12\nsecrets 1 findings\n"
    assert not output.err


def test_scan_errors_block_and_clean_report_passes(capsys):
    command = [sys.executable, "-c"]
    assert scan("secrets", command + ["print('private')"]) == 2
    clean = 'print(\'{"results": {}}\')'
    assert scan("secrets", command + [clean + "; exit(1)"]) == 2
    assert scan("secrets", command + [clean]) == 0
    assert "private" not in capsys.readouterr().out


def test_incomplete_coverage_blocks():
    for kind, data in [("audit", {"dependencies": []}), ("app", {"Results": [{"Class": "os-pkgs"}]}),
                       ("bandit", {"errors": ["failed"], "results": []})]:
        with pytest.raises(ValueError):
            list(findings(kind, data))


def test_unfixed_unknown_is_reported():
    item = {"VulnerabilityID": "CVE-2000-1234", "Severity": "UNKNOWN",
            "PkgName": "example", "InstalledVersion": "1:2"}
    data = {"Results": [{"Class": "os-pkgs", "Vulnerabilities": [item]}]}
    assert list(findings("db", data)) == ["CVE-2000-1234 UNKNOWN example 1:2"]


@pytest.mark.parametrize("severity", ["UNKNOWN", "LOW", "HIGH", "CRITICAL"])
def test_gate_holds_unapproved_findings(severity, capsys):
    import shlex
    import subprocess

    # Exercise the real scanner adapter and the final workflow condition.
    item = {"VulnerabilityID": "CVE-2000-1234", "Severity": severity,
            "PkgName": "synthetic", "InstalledVersion": "1", "FixedVersion": "2"}
    data = {"Results": [{"Class": "os-pkgs", "Vulnerabilities": [item]}]}
    command = [sys.executable, "-c", f"print({json.dumps(data)!r})"]
    status = scan("db", command)
    assert status == 1
    assert item["VulnerabilityID"] in capsys.readouterr().out
    workflow = Path(".github/workflows/ci.yml").read_text()
    assert "continue-on-error" not in workflow
    assert "needs: check" in workflow and "fail-fast: false" in workflow
    condition = workflow.split("  release-gate:", 1)[1].split("- run: ")[1].strip()
    assert condition == 'test "${{ needs.check.result }}" = success'
    for result in ("failure" if status else "success", "cancelled", "skipped", "success"):
        check = subprocess.run(shlex.split(condition.replace("${{ needs.check.result }}", result)))
        assert (check.returncode == 0) == (result == "success")


def test_triage_accounts_for_original_snapshot():
    import csv
    from collections import Counter

    def rows(name):
        with (Path("docs") / name).open() as source:
            return list(csv.DictReader(source))

    snapshot = [line.split() for line in Path("docs/ci-findings.txt").read_text().splitlines()]
    review = rows("bandit-review.csv")
    assert Counter((r["rule"], r["file"], r["original_line"]) for r in review) == Counter(
        (x[1], x[3], x[4]) for x in snapshot if x[:1] == ["bandit"] and len(x) == 5)
    images = rows("image-reconciliation.csv")
    assert Counter((r["advisory"], r["package"], r["trivy_before"]) for r in images
                   if r["trivy_before"] != "absent") == Counter(
        (x[1], x[3], x[2]) for x in snapshot if x[:1] == ["app"] and len(x) == 5)
    assert {r["advisory"] for r in images if r["scout_rc"] != "absent"} == {
        r["advisory"] for r in rows("rc-image-advisories.csv") if r["image"] == "app"}
    proposals = rows("proposed-exceptions.csv")
    assert {r["affected"] for r in proposals if r["rule_or_advisory"].startswith("detect-secrets")} == {
        x[3] + "#L" + x[5] for x in snapshot if x[:2] == ["secrets", "potential"]}
    assert all(all(row.values()) and row["status"] == "PROPOSED" and row["approval"] == "pending"
               for row in proposals)
