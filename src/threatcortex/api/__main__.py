"""Supported single-process, loopback-only API entry point."""
import logging
import os

from threatcortex import deployment

import uvicorn
from dotenv import dotenv_values


class SafeFormatter(logging.Formatter):
    """Never interpolate server messages, arguments, exception or stack text."""

    def format(self, record):
        return "api.error" if record.levelno >= logging.ERROR else "api.warning"


LOGGING = {
    "version": 1,
    "disable_existing_loggers": True,
    "formatters": {"fixed": {"()": SafeFormatter}},
    "handlers": {"stderr": {"class": "logging.StreamHandler", "formatter": "fixed",
                            "level": "WARNING"}},
    "root": {"level": "WARNING", "handlers": ["stderr"]},
    "loggers": {
        "uvicorn": {"level": "WARNING", "handlers": ["stderr"], "propagate": False},
        "uvicorn.access": {"handlers": [], "propagate": False},
    },
}


def main():
    internal = deployment.service() == "api"
    config = {} if internal else dotenv_values(".env", interpolate=False)
    for key in ("API_BEARER_TOKEN", "API_DB_PASSWORD", "POSTGRES_DB", "DB_PORT"):
        if config.get(key):
            os.environ.setdefault(key, config[key])
    if os.getenv("API_BEARER_TOKEN") == config.get("AI_API_KEY"):
        os.environ.pop("API_BEARER_TOKEN", None)
    uvicorn.run("threatcortex.api.main:app", host="0.0.0.0" if internal else "127.0.0.1", port=8000, workers=1,
                log_config=LOGGING, access_log=False, proxy_headers=False, ws="none",
                http="h11", h11_max_incomplete_event_size=16384, limit_concurrency=32,
                backlog=64, timeout_keep_alive=3)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("api.startup_failed") from None
