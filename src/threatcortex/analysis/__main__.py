import argparse
import json
import sys

from sqlalchemy.exc import SQLAlchemyError

from threatcortex.db.connection import database_engine
from threatcortex.ingestion import IngestionError

from . import AnalysisError
from .config import Settings
from .service import analyze


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate local AI drafts requiring analyst review.")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--item-id", type=int, help="One stored intelligence item")
    selection.add_argument("--limit", type=int, default=1, help="Newest items, 1 to 3")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--diagnostics-only", action="store_true",
                      help="Preview without printing model output, even on success")
    mode.add_argument("--persist", action="store_true", help="Record results and safe attempt metadata")
    args = parser.parse_args()
    try:
        settings = Settings()
        results = analyze(database_engine(), settings, item_id=args.item_id,
                          limit=args.limit, persist=args.persist)
    except AnalysisError as exc:
        print(json.dumps({"error_code": str(exc)}), file=sys.stderr)
        return 1
    except (SQLAlchemyError, IngestionError, OSError, ValueError):
        print(json.dumps({"error_code": "configuration_or_database_error"}), file=sys.stderr)
        return 1
    if args.diagnostics_only:
        results = [{key: row[key] for key in ("item_id", "status", "reason", "diagnostic") if key in row}
                   for row in results]
    print(json.dumps({"results": results}, indent=2))
    return int(any(r["status"] in {"failure", "quarantined"} for r in results))


if __name__ == "__main__":
    sys.exit(main())
