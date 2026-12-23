import json
from unittest.mock import MagicMock

import pytest
from sqlalchemy.exc import OperationalError

from threatcortex.db.connection import database_engine
from threatcortex.ingestion import IngestionError, __main__ as cli


def test_url_components(monkeypatch):
    monkeypatch.setenv("RUNTIME_PASSWORD", "synthetic:/@#%?")
    monkeypatch.setenv("DB_PORT", "5432")
    monkeypatch.setenv("POSTGRES_DB", "example")
    url = database_engine().url
    assert url.password == "synthetic:/@#%?"
    assert url.username == "tc_runtime"
    assert "synthetic" not in str(url)


def test_bad_config(monkeypatch):
    monkeypatch.setenv("DB_PORT", "invalid")
    with pytest.raises(IngestionError) as caught:
        database_engine()
    assert caught.value.code == "database_config"


def test_connection_failure(monkeypatch, capsys):
    engine = MagicMock()
    engine.begin.side_effect = OperationalError("private", {}, Exception("secret"))
    monkeypatch.setattr("threatcortex.db.connection.database_engine", lambda: engine)
    monkeypatch.setattr("sys.argv", ["ingestion", "sans", "--persist"])

    async def fixture(source_id):
        return b"<rss><channel/></rss>"

    monkeypatch.setattr(cli, "fetch", fixture)
    assert cli.main() == 1
    output = capsys.readouterr()
    assert not output.out
    assert json.loads(output.err) == {
        "count": 0, "source_id": "sans", "error_code": "database_error",
        "error": "Database operation failed", "history_saved": False,
    }
