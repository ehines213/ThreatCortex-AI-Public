"""Create local credentials once, without echoing or replacing secrets."""
import os
import secrets
from pathlib import Path

template = Path(".env.example").read_text()
for key in ("POSTGRES_PASSWORD", "MIGRATION_PASSWORD", "RUNTIME_PASSWORD", "API_DB_PASSWORD", "API_BEARER_TOKEN"):
    template = template.replace(f"{key}=\n", f"{key}={secrets.token_urlsafe(32)}\n")
with os.fdopen(os.open(".env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
    f.write(template)
