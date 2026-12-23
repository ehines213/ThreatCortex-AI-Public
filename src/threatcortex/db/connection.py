import os

from threatcortex import deployment

from dotenv import dotenv_values
from sqlalchemy import URL, Engine, create_engine
from sqlalchemy.pool import NullPool

from threatcortex.ingestion import IngestionError


def database_engine(*, migration: bool = False) -> Engine:
    internal = deployment.service()
    config = os.environ if internal else {**dotenv_values(".env", interpolate=False), **os.environ}
    role = "tc_migration" if migration else "tc_runtime"
    password = (deployment.credential("migration_db" if migration else "runtime_db") if internal
                else config.get("MIGRATION_PASSWORD" if migration else "RUNTIME_PASSWORD"))
    database = config.get("POSTGRES_DB")
    try:
        port = int(config.get("DB_PORT") or "")
        if not password or not database or not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        raise IngestionError("database_config", "Invalid database configuration") from None
    url = URL.create("postgresql+psycopg", username=role, password=password,
                     host="db" if internal else "127.0.0.1", port=port, database=database)
    return create_engine(url, hide_parameters=True, poolclass=NullPool,
                         connect_args={"connect_timeout": 5, "options": "-c timezone=UTC"})
