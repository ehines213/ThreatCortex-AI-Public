import argparse
import json
import sys

from threatcortex.db.connection import database_engine
from threatcortex.ingestion import IngestionError

from .client import lookup
from .parse import BATCH_SIZE
from .service import enrich


def main() -> int:
    parser = argparse.ArgumentParser(description="NIST NVD CVE API 2.0")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("lookup", help="Read one CVE without PostgreSQL").add_argument("cve_id")
    commands.add_parser("enrich", help="Refresh stored CVEs").add_argument(
        "--limit", type=int, default=BATCH_SIZE, help="1–100 CVEs (default 20)"
    )
    args = parser.parse_args()
    try:
        if args.command == "lookup":
            cve = args.cve_id.upper()
            row = lookup([cve]).get(cve)
            result = row or {"cve_id": cve, "status": "missing"}
            if row and row["base_score"] is not None:
                result["base_score"] = float(row["base_score"])
        else:
            result = enrich(database_engine(), args.limit)
    except IngestionError as error:
        print(json.dumps({"error_code": error.code, "error": str(error), **error.details}), file=sys.stderr)
        return 1
    print(json.dumps(result, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
