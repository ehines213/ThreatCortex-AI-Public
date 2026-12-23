import asyncio
import fcntl
import os
import time
from datetime import UTC, datetime
from pathlib import Path

from dotenv import dotenv_values

from threatcortex.ingestion import IngestionError
from threatcortex.ingestion.fetch import _request

from .parse import MAX_BYTES, parse_response, validate_ids

ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SPACING = 7
RATE_FILE = Path(".cache/nvd-next-request")


def _fetch(ids: list[str]) -> bytes:
    api_key = os.environ.get("NVD_API_KEY")
    if api_key is None:
        api_key = dotenv_values(".env", interpolate=False).get("NVD_API_KEY")
    url = ENDPOINT + "?cveIds=" + ",".join(ids)
    # Serialize local CLI invocations as well as batches. No secrets in the file.
    RATE_FILE.parent.mkdir(exist_ok=True)
    with RATE_FILE.open("a+") as clock:
        fcntl.flock(clock, fcntl.LOCK_EX)
        clock.seek(0)
        wait = float(clock.read() or 0) - time.time()
        if wait > SPACING:
            raise IngestionError("nvd_rate_limited", "NVD cooldown active")
        if wait > 0:
            time.sleep(wait)
        delay = SPACING
        try:
            return asyncio.run(_request(url, MAX_BYTES, api_key=api_key))
        except IngestionError as error:
            status = error.details.get("http_status")
            if status == 429:
                delay = 60
                raise IngestionError("nvd_rate_limited", "NVD rate limit reached", http_status=429) from None
            raise
        finally:
            clock.seek(0)
            clock.truncate()
            clock.write(str(time.time() + delay))


def lookup(ids: list[str]) -> dict[str, dict]:
    validate_ids(ids)
    try:
        data = _fetch(ids)
    except (OSError, ValueError):
        raise IngestionError("nvd_config", "NVD client configuration failed") from None
    except IngestionError as error:
        if error.details.get("http_status") == 404 and len(ids) == 1:
            return {}
        raise
    retrieved = datetime.now(UTC)
    rows = parse_response(data, ids)
    for row in rows.values():
        row["retrieved_at"] = retrieved
    return rows
