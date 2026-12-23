from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal

from .profile import Profile
from .rules import analyze

MODEL_VERSION = "v1"


@dataclass(frozen=True)
class Reference:
    cve_id: str
    score: Decimal | None = None
    kev: bool = False
    nvd_present: bool = False


def priority(score: int) -> str:
    if not 0 <= score <= 100:
        raise ValueError("Score out of range")
    return ("Low", "Medium", "High", "Urgent")[min(score // 25, 3)]


def recency(published: datetime | None, now: datetime) -> int:
    if published is None:
        return 0
    age = now.astimezone(UTC) - published.astimezone(UTC)
    if age < timedelta(0):
        return 0
    for days, points in ((1, 15), (7, 10), (30, 5)):
        if age <= timedelta(days=days):
            return points
    return 0


def _round(value: Decimal) -> int:
    return int(value.to_integral_value(rounding=ROUND_HALF_UP))


def assess(*, title: str, description: str, published_at: datetime | None,
           references: list[Reference], kev_loaded: bool, profile: Profile, now: datetime) -> dict:
    if now.utcoffset() is None or (published_at is not None and published_at.utcoffset() is None):
        raise ValueError("Timestamps must include a time zone")
    result = analyze(title, description, profile)
    missing = []
    valid = {}
    kev = []
    for ref in sorted(references, key=lambda ref: ref.cve_id):
        if ref.kev:
            kev.append(ref.cve_id)
        score = ref.score
        if score is None:
            if not ref.nvd_present:
                missing.append(f"no_nvd:{ref.cve_id}")
            missing.append(f"no_cvss:{ref.cve_id}")
        elif not score.is_finite() or not 0 <= score <= 10:
            missing.append(f"invalid_cvss:{ref.cve_id}")
        else:
            valid[ref.cve_id] = score

    if not references:
        missing.append("no_linked_cves")
    if not kev_loaded and not kev:
        missing.append("kev_catalog_unavailable")
    if published_at is None:
        missing.append("publication_unknown")
    elif published_at > now:
        missing.append("future_publication")
    if not result["reporting_cues"]:
        missing.append("no_reporting_cue")
    if not result["matched_indicators"]:
        missing.append("no_profile_match")

    maximum = max(valid.values(), default=None)
    factors = {
        "cvss": _round(maximum * Decimal("2.5")) if maximum is not None else 0,
        "kev": 25 if kev else 0,
        "reported_threat": max(map(int, result["reporting_cues"]), default=0),
        "recency": recency(published_at, now),
        "technology": _round(result["relevance_score"] * Decimal("0.15")),
    }
    total = sum(factors.values())
    return dict(
        **result, max_cvss=maximum, max_cvss_ids=[c for c, s in valid.items() if s == maximum],
        kev_evidence=kev, triage_score=total, priority=priority(total), factors=factors,
        missing_evidence=missing, model_version=MODEL_VERSION, profile_version=profile.version,
        assessed_at=now.astimezone(UTC),
    )
