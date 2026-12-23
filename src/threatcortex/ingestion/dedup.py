from collections.abc import Iterable

from .normalize import IntelligenceRecord


def unique(records: Iterable[IntelligenceRecord]) -> list[IntelligenceRecord]:
    first = {}
    for record in records:
        first.setdefault(record.fingerprint, record)
    return list(first.values())
