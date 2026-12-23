"""Run integration tests in a new Compose project, never the development database."""
import os
import secrets
import subprocess
import sys


def main():
    project = "tc_test_" + secrets.token_hex(10)
    env = dict(os.environ, POSTGRES_DB=project, DB_PORT="0")
    for key in ("POSTGRES_PASSWORD", "MIGRATION_PASSWORD", "RUNTIME_PASSWORD", "API_DB_PASSWORD", "API_BEARER_TOKEN"):
        env[key] = secrets.token_urlsafe(32)
    compose = ["docker", "compose", "--env-file", "/dev/null", "-f", "compose.yaml", "-p", project]

    def run(*args):
        subprocess.run(args, env=env, check=True)

    try:
        run(*compose, "config", "-q")
        run(*compose, "up", "-d", "--wait", "db")
        address = subprocess.check_output([*compose, "port", "db", "5432"], env=env, text=True)
        host, port = address.strip().rsplit(":", 1)
        if host != "127.0.0.1" or not port.isdecimal():
            raise RuntimeError("Unexpected test database binding")
        env["DB_PORT"] = port
        run(sys.executable, "-m", "alembic", "upgrade", "head")
        run(sys.executable, "-m", "alembic", "downgrade", "0005")
        run(sys.executable, "-m", "alembic", "upgrade", "head")
        run(sys.executable, "-m", "alembic", "check")
        run(sys.executable, "-m", "pytest", "-q", "integration")
    finally:
        run(*compose, "down", "--volumes")


if __name__ == "__main__":
    main()
