import argparse
import asyncio
import json
import sys

from . import IngestionError
from .fetch import fetch
from .parse import parse_feed
from .sources import SOURCES


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect one approved intelligence feed.")
    parser.add_argument("source_id", help="Approved IDs: " + ", ".join(SOURCES))
    parser.add_argument("--persist", action="store_true", help="Save records and run history to PostgreSQL")
    args = parser.parse_args()

    def collect():
        return parse_feed(asyncio.run(fetch(args.source_id)), args.source_id)

    stats = {}
    try:
        if args.persist:
            from threatcortex.db.connection import database_engine
            from threatcortex.db.service import collect_persisted

            records, stats = collect_persisted(database_engine(), args.source_id, collect)
        else:
            records = collect()
    except IngestionError as error:
        source = SOURCES.get(args.source_id)
        diagnostic = {
            "count": 0,
            "source_id": source.id if source else None,
            "error_code": error.code,
            "error": str(error),
            **error.details,
        }
        print(json.dumps(diagnostic), file=sys.stderr)
        return 1
    fields = {"source_id", "title", "published_at", "fingerprint"}
    sample = [item.model_dump(mode="json", include=fields) for item in records[:3]]
    print(json.dumps({"count": len(records), "sample": sample, **stats}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
