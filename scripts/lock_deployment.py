"""Render a reviewed pip dry-run report for CPython 3.12 on Linux amd64."""
import json
import re
import sys
from pathlib import Path


def main():
    report = json.loads(Path(sys.argv[1]).read_text())
    env = report["environment"]
    if (env["python_version"], env["sys_platform"], env["platform_machine"]) != ("3.12", "linux", "x86_64"):
        raise SystemExit("Expected Python 3.12 on Linux x86_64")
    rows = []
    for package in report["install"]:
        info = package["download_info"]
        digest = info["archive_info"]["hashes"]["sha256"]
        metadata = package["metadata"]
        if (not re.fullmatch(r"https://files\.pythonhosted\.org/packages/[^?#]+\.whl", info["url"])
                or not re.fullmatch("[a-f0-9]{64}", digest) or package["is_yanked"]):
            raise SystemExit("Expected non-yanked PyPI wheels with SHA-256")
        rows.append(f'{metadata["name"]}=={metadata["version"]} --hash=sha256:{digest}')
    print("# CPython 3.12 / Linux amd64. Regenerate using scripts/lock_deployment.py.")
    print(*sorted(rows, key=str.lower), sep="\n")


if __name__ == "__main__":
    main()
