import math
import re
from datetime import UTC, datetime
from decimal import Decimal

from threatcortex.ingestion import IngestionError, strict_json
from threatcortex.kev.cve import CVE_PATTERN

MAX_BYTES = 4 * 1024 * 1024
BATCH_SIZE = 20
VERSIONS = ("4.0", "3.1", "3.0", "2.0")


def validate_ids(ids: list[str]) -> None:
    if (not 1 <= len(ids) <= BATCH_SIZE
            or not all(isinstance(i, str) and re.fullmatch(CVE_PATTERN, i) for i in ids)
            or len(set(ids)) != len(ids)):
        raise IngestionError("invalid_cve_ids", "Expected 1 to 20 distinct CVE identifiers")


def _text(value, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or "\x00" in value:
        raise ValueError
    value.encode("utf-8")
    return value


def _timestamp(value):
    pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})?"
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError
    dt = datetime.fromisoformat(value)
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _metric(metrics):
    if not isinstance(metrics, dict):
        raise ValueError
    candidates = []
    for rank, version in enumerate(VERSIONS):
        key = "cvssMetricV2" if version == "2.0" else "cvssMetricV" + version.replace(".", "")
        entries = metrics.get(key, [])
        if not isinstance(entries, list):
            raise ValueError
        for entry in entries:
            data = entry["cvssData"]
            source = _text(entry["source"], 256)
            kind = entry["type"]
            if data["version"] != version or kind not in ("Primary", "Secondary"):
                raise ValueError
            score = data["baseScore"]
            if (type(score) not in (int, float) or not math.isfinite(score)
                    or not 0 <= score <= 10 or round(score, 1) != score):
                raise ValueError
            severity = (entry if version == "2.0" else data).get("baseSeverity")
            if severity is not None and severity not in ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
                raise ValueError
            vector = _text(data["vectorString"], 1024)
            priority = (rank, kind != "Primary", source.lower() != "nvd@nist.gov",
                        source, vector, score, severity or "")
            candidates.append((priority, dict(
                base_score=Decimal(str(score)), severity=severity, cvss_version=version,
                vector=vector, metric_source=source, metric_type=kind,
            )))
    if candidates:
        return min(candidates, key=lambda pair: pair[0])[1]
    return dict.fromkeys(("base_score", "severity", "cvss_version", "vector", "metric_source", "metric_type"))


def parse_response(data: bytes, ids: list[str]) -> dict[str, dict]:
    validate_ids(ids)
    if len(data) > MAX_BYTES:
        raise IngestionError("response_too_large", "Response too large",
                             limit_bytes=MAX_BYTES, observed_bytes=len(data))
    try:
        body = strict_json.decode(data)
        entries = body["vulnerabilities"]
        total = body["totalResults"]
        if (not isinstance(entries, list) or type(total) is not int or total != len(entries)
                or total > len(ids) or body.get("startIndex", 0) != 0):
            raise ValueError
        rows = {}
        for entry in entries:
            cve = entry["cve"]
            cve_id = cve["id"]
            if cve_id not in ids or cve_id in rows:
                raise ValueError
            descriptions = cve["descriptions"]
            if not isinstance(descriptions, list):
                raise ValueError
            english = [_text(d["value"], 65536) for d in descriptions if d["lang"] == "en"]
            rows[cve_id] = dict(
                cve_id=cve_id, description=english[0] if english else None,
                status=_text(cve["vulnStatus"], 128), published_at=_timestamp(cve["published"]),
                last_modified=_timestamp(cve["lastModified"]), **_metric(cve.get("metrics", {})),
            )
        return rows
    except (KeyError, ValueError, TypeError, OverflowError, RecursionError):
        raise IngestionError("invalid_nvd_response", "Invalid NVD response") from None
