"""Emit only finding coordinates and package identifiers. Any finding holds release."""
import json
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def field(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_:./+@~%-]{1,240}", value):
        return "[redacted]"
    return value


def findings(kind, data):
    if kind == "secrets":
        for path, matches in data["results"].items():
            for match in matches:
                yield f"potential secret {field(path)} line {int(match['line_number'])}"
    elif kind == "bandit":
        for item in data["results"]:
            yield " ".join([field(item["test_id"]), field(item["issue_severity"]),
                            field(item["filename"]), str(int(item["line_number"]))])
        if data["errors"] or not data["metrics"]["_totals"]["loc"]:
            raise ValueError
    elif kind == "audit":
        packages = data["dependencies"]
        for package in packages:
            for vuln in package.get("vulns", []):
                yield " ".join(map(field, [package["name"], package["version"],
                                           vuln["id"], *vuln.get("aliases", [])]))
        expected = {line.split()[0].lower().replace("_", "-")
                    for lock in ("deploy/full/requirements.lock", "ci/tools.lock")
                    for line in Path(lock).read_text().splitlines() if line and not line.startswith("#")}
        actual = {p["name"].lower().replace("_", "-") + "==" + p["version"]
                  for p in packages if "vulns" in p and "skip_reason" not in p}
        if expected != actual:
            raise ValueError
    else:
        classes = set()
        for result in data["Results"]:
            classes.add(result["Class"])
            for item in result.get("Vulnerabilities") or []:
                yield " ".join(map(field, [item["VulnerabilityID"], item["Severity"],
                                           item["PkgName"], item["InstalledVersion"]]))
        if "os-pkgs" not in classes or (kind == "app" and "lang-pkgs" not in classes):
            raise ValueError


def scan(kind, command):
    count = 0
    try:
        with TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            with report.open("wb") as output:
                status = subprocess.run(command, stdout=output, stderr=subprocess.DEVNULL,
                                        timeout=600).returncode
            for row in findings(kind, json.loads(report.read_bytes())):
                print(kind, row)
                count += 1
            if status != 0 and not (status == 1 and count and kind in ("audit", "bandit")):
                raise ValueError
    except Exception:
        print(kind, "scan incomplete")
        return 2
    print(kind, count, "findings")
    return int(bool(count))


def main(args):
    if args[0] == "images":
        return max(scan(service, ["trivy", "image", "--image-src", "docker", "--scanners", "vuln",
                                  "--ignorefile", "/dev/null", "--format", "json",
                                  f"{args[1]}-{service}:locked"]) for service in ("app", "db"))
    commands = {
        "bandit": ["bandit", "-q", "-r", "src", "scripts", "migrations", "ci",
                   "--ignore-nosec", "-f", "json"],
        "secrets": ["detect-secrets", "scan", "--no-verify", "--disable-filter",
                    "detect_secrets.filters.allowlist.is_line_allowlisted"],
        "audit": ["pip-audit", "--strict", "--disable-pip", "--require-hashes",
                  "-r", "deploy/full/requirements.lock", "-r", "ci/tools.lock", "-f", "json"],
    }
    return scan(args[0], commands[args[0]])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
