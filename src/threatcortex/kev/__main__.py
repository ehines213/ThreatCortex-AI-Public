import argparse
import json
import sys

from sqlalchemy.exc import SQLAlchemyError

from threatcortex.db.connection import database_engine
from threatcortex.db.mentions import backfill
from threatcortex.ingestion import IngestionError

from .catalog import collect
from .sync import sync


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate or store CISA KEV and backfill CVE mentions.")
    parser.add_argument("command", choices=["validate", "sync", "backfill"])
    command = parser.parse_args().command
    try:
        if command == "validate":
            catalog, _ = collect()
            result = {"count": catalog.count, "version": catalog.catalogVersion,
                      "released_at": catalog.dateReleased.isoformat()}
        elif command == "sync":
            result = sync(database_engine())
        else:
            result = {"mentions_added": backfill(database_engine())}
    except IngestionError as error:
        print(json.dumps({"error_code": error.code, "error": str(error), **error.details}), file=sys.stderr)
        return 1
    except (SQLAlchemyError, ValueError, OSError):
        print(json.dumps({"error_code": "database_error"}), file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
