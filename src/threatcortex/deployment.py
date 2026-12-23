"""Fixed destinations and file credentials for the isolated local Compose deployment."""
import os
import re
import stat
import time
from pathlib import Path

HEARTBEAT = Path("/run/worker-health/alive")
SECRETS = {
    "api": {"api_db", "bearer"},
    "dashboard": {"bearer"},
    "worker": {"runtime_db", "inference_key"},
    "migrate": {"migration_db"},
}


def service():
    name = os.environ.get("TC_SERVICE")
    if name is not None and name not in SECRETS:
        raise ValueError("Invalid service")
    return name


def credential(name):
    if name not in SECRETS.get(service(), set()):
        raise ValueError("Invalid service credential")
    path = Path("/run/secrets") / name
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077):
            raise ValueError("Insecure credential")
        raw = file.read(66)
    if not re.fullmatch(rb"[0-9a-f]{64}\n?", raw):
        raise ValueError("Invalid credential")
    return raw.strip().decode("ascii")


def update_heartbeat():
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(HEARTBEAT, flags, 0o600)
    try:
        if not valid_heartbeat(os.fstat(fd)):
            raise ValueError("Invalid heartbeat")
        os.utime(fd)
    finally:
        os.close(fd)


def valid_heartbeat(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_nlink == 1 and not info.st_mode & 0o077)


def health():
    from http.client import HTTPConnection

    name = service()
    if name == "worker":
        info = HEARTBEAT.lstat()
        return valid_heartbeat(info) and 0 <= time.time() - info.st_mtime < 20
    if name == "dashboard":
        conn = HTTPConnection("127.0.0.1", 8501, timeout=3)
        path, headers = "/_stcore/health", {}
    elif name == "api":
        conn = HTTPConnection("127.0.0.1", 8000, timeout=4)
        path = "/api/v1/intelligence?limit=1&sort=id"
        headers = {"Authorization": "Bearer " + credential("bearer")}
    else:
        return False
    try:
        conn.request("GET", path, headers=headers)
        return conn.getresponse().status == 200
    finally:
        conn.close()


def main():
    if service() == "migrate":
        from alembic import command
        from alembic.config import Config

        config = Config("alembic.ini")
        command.upgrade(config, "head")
        command.check(config)
        return 0
    return 0 if health() else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        raise SystemExit("Deployment check failed") from None
