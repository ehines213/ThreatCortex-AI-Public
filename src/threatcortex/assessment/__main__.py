import argparse
import json
import sys
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from threatcortex.db.connection import database_engine
from threatcortex.ingestion import IngestionError

from .profile import DEFAULT, load_profile
from .service import generate


def main() -> int:
    parser = argparse.ArgumentParser(description="Prioritize intelligence for analyst review.")
    parser.add_argument("--persist", action="store_true", help="Save assessments (default is read-only)")
    parser.add_argument("--limit", type=int, default=20, help="Page size, 1–500")
    parser.add_argument("--before-id", type=int, help="Only assess items below this item ID")
    parser.add_argument("--profile", type=Path, default=DEFAULT, help="Local technology profile JSON")
    args = parser.parse_args()
    try:
        profile = load_profile(args.profile)
    except (ValueError, OSError, RecursionError):
        print(json.dumps({"error_code": "invalid_profile"}), file=sys.stderr)
        return 1
    try:
        rows, written = generate(database_engine(), profile, persist=args.persist,
                                 limit=args.limit, before_id=args.before_id)
    except ValueError:
        print(json.dumps({"error_code": "invalid_assessment_input"}), file=sys.stderr)
        return 1
    except (SQLAlchemyError, IngestionError, OSError):
        print(json.dumps({"error_code": "database_error"}), file=sys.stderr)
        return 1
    output = {
        "purpose": "Analyst review only. Exposure and organizational risk are unverified.",
        "mode": "persist" if args.persist else "preview",
        "count": len(rows), "written": written,
        "next_before_id": rows[-1]["item_id"] if len(rows) == args.limit else None,
    }
    if not args.persist:
        for row in rows:
            row["assessed_at"] = row["assessed_at"].isoformat()
            if row["max_cvss"] is not None:
                row["max_cvss"] = float(row["max_cvss"])
        output["assessments"] = rows
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
