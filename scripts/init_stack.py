"""Generate independent credentials once. Never print a password or contact a database."""
import os
import secrets
import sys
from pathlib import Path

from psycopg import pq


def generate(directory: Path):
    os.umask(0o077)
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    # libpq can generate SCRAM verifiers entirely offline with an explicit algorithm.
    # /dev/null is not a directory and can never host a PostgreSQL Unix socket.
    handle = pq.PGconn.connect(b"host=/dev/null passfile=/dev/null/no-file")
    try:
        for name in ("migration", "runtime", "api", "bearer", "inference_key"):
            password = secrets.token_hex(32)
            if name in ("migration", "runtime", "api"):
                verifier = handle.encrypt_password(password.encode(), f"tc_{name}".encode(),
                                                   b"scram-sha-256")
                if not verifier.startswith(b"SCRAM-SHA-256$"):
                    raise RuntimeError("SCRAM unavailable")
                # Only the provisioner mounts these. Its postgres UID differs from
                # the host operator. The enclosing host directory is owner-only.
                target = directory / f"{name}_verifier"
                target.write_bytes(verifier + b"\n")
                target.chmod(0o444)
                name += "_db"
            target = directory / name
            target.write_text(password + "\n")
            target.chmod(0o400)
    finally:
        handle.finish()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Supply a new private directory")
    try:
        generate(Path(sys.argv[1]))
    except Exception:
        raise SystemExit("Credential initialization failed. Use a fresh private directory.") from None
