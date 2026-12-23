"""Create a single local llama.cpp bearer secret without echoing or rotating it."""
import os
import secrets
from pathlib import Path


def main():
    directory = Path("secrets")
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_uid != os.getuid():
        raise SystemExit("Expected an owner-controlled secrets directory")
    path = directory / "ai_api_key"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise SystemExit("AI key already exists. No changes made.") from None
    with os.fdopen(fd, "w") as file:
        file.write(secrets.token_hex(32) + "\n")


if __name__ == "__main__":
    main()
