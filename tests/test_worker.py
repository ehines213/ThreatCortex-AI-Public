import json
from datetime import UTC, datetime, timedelta
from threading import Event
from unittest.mock import Mock

import pytest

from threatcortex.worker import __main__ as cli, jobs, runner
from threatcortex.worker.config import Config


@pytest.fixture
def config(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for key in vars(Config()):
        monkeypatch.delenv("WORKER_" + key.upper(), raising=False)
    return Config.load()


def test_defaults_and_opt_in(config, monkeypatch, tmp_path):
    assert config.intervals() == {"rss": 15, "kev": 360, "nvd": 60}
    assert (config.nvd_limit, config.ai_limit) == (5, 3)
    monkeypatch.setenv("AI_ENABLED", "true")
    assert not Config.load().ai_enabled
    (tmp_path / ".env").write_text("WORKER_AI_ENABLED=true\nWORKER_AI_MINUTES=40\n")
    monkeypatch.setenv("WORKER_AI_MINUTES", "35")
    assert Config.load().intervals()["ai"] == 35
    with pytest.raises(ValueError):
        jobs.execute(None, config, "ai", None, None)


@pytest.mark.parametrize(("key", "value"), [
    ("AI_ENABLED", "yes"), ("AI_LIMIT", "4"), ("NVD_LIMIT", "6"),
    ("KEV_MINUTES", "-1"), ("RSS_MINUTES", "0"), ("NVD_MINUTES", "1.5"),
    ("RSS_MINUTES", "10081"), ("AI_MINUTES", ""),
])
def test_bad_config(config, monkeypatch, key, value):
    monkeypatch.setenv("WORKER_" + key, value)
    with pytest.raises(ValueError):
        Config.load()


def test_intervals_and_shutdown():
    worker = runner.Runner(Mock(), Config(ai_enabled=True), Event(), 1)
    scheduler = cli.schedule(worker)
    scheduler.start(paused=True)
    try:
        assert len(scheduler.get_jobs()) == 4
        for job in scheduler.get_jobs():
            assert job.coalesce and job.max_instances == 1 and job.misfire_grace_time == 300
            assert job.trigger.interval == timedelta(minutes=worker.config.intervals()[job.id])
            assert job.next_run_time.utcoffset() == timedelta(0)
            assert job.next_run_time > datetime.now(UTC)
    finally:
        scheduler.shutdown()
    assert not scheduler.running


def test_once_isolates_failures_and_retries(config, capsys, monkeypatch):
    stop = Event()
    worker = runner.Runner(Mock(), config, stop, 1)
    monkeypatch.setattr(stop, "wait", Mock(return_value=False))
    calls = []

    def attempt(job, source):
        calls.append((job, source))
        if source == "sans":
            return "transient", {}
        if source == "cisa":
            raise RuntimeError("secret trace")
        return "success", {"processed": 1}

    worker.attempt = attempt
    assert not worker.once()
    assert calls.count(("rss", "sans")) == 2
    assert calls.count(("rss", "cisa")) == 1
    assert calls[-4:] == [("kev", None), ("assess", None), ("nvd", None), ("assess", None)]
    output = capsys.readouterr().out
    assert "secret" not in output
    logs = [json.loads(line) for line in output.splitlines()]
    assert all(row["duration_ms"] >= 0 for row in logs)
    assert any(row["status"] == "failure" for row in logs)
    assert any(row.get("processed") == 1 for row in logs)


def test_deadline_and_stop(config):
    process = Mock()
    process.is_alive.return_value = True
    stop = Event()
    assert runner.supervise(process, stop, 0) == "timeout"
    process.kill.assert_called_once()
    worker = runner.Runner(Mock(), config, stop, 1)
    worker.attempt = Mock(side_effect=lambda *_: (stop.set() or "success", {}))
    assert not worker.once()
    worker.attempt.assert_called_once()
    assert runner.supervise(process, stop, 60, grace=0) == "cancelled"


def test_leadership_loss_stops_work():
    stop = Event()
    conn = Mock()
    conn.exec_driver_sql.side_effect = RuntimeError
    stop.wait = Mock(return_value=False)
    with pytest.raises(RuntimeError):
        cli.monitor(conn, stop)
    assert stop.is_set()


def test_unattended_authentication(config, monkeypatch, tmp_path):
    import secrets

    from threatcortex.analysis import AnalysisError
    from threatcortex.analysis.config import Settings

    for name, value in dict(AI_ENABLED="true", AI_MODEL="synthetic", AI_JSON_SCHEMA="true",
                            AI_ENDPOINT="http://127.0.0.1:8080/v1/chat/completions",
                            AI_API_KEY="", AI_API_KEY_FILE="").items():
        monkeypatch.setenv(name, value)
    assert Settings().api_key is None  # Explicit manual use retains its separate policy.
    analyze = Mock(return_value=([], None))
    monkeypatch.setattr(jobs, "analyze_pending", analyze)
    enabled = Config(ai_enabled=True)
    with pytest.raises(AnalysisError, match="invalid_ai_credentials"):
        jobs.execute(None, enabled, "ai", None, None)
    analyze.assert_not_called()
    key = tmp_path / "key"
    value = secrets.token_urlsafe(32)
    key.write_text(value)
    monkeypatch.setenv("AI_API_KEY_FILE", str(key))
    key.chmod(0o644)
    with pytest.raises(AnalysisError):
        jobs.execute(None, enabled, "ai", None, None)
    key.chmod(0o600)
    monkeypatch.setenv("API_BEARER_TOKEN", value)
    with pytest.raises(AnalysisError):
        jobs.execute(None, enabled, "ai", None, None)
    monkeypatch.delenv("API_BEARER_TOKEN")
    jobs.execute(None, enabled, "ai", None, None)
    assert analyze.call_args.args[1].api_key.get_secret_value() == value
    key.unlink()
    with pytest.raises(AnalysisError):
        jobs.execute(None, enabled, "ai", None, None)
    analyze.assert_called_once()


def test_worker_preflight(config, monkeypatch, capsys):
    from threatcortex.analysis import AnalysisError

    monkeypatch.setenv("WORKER_AI_ENABLED", "true")
    monkeypatch.setattr(cli.signal, "signal", Mock())
    monkeypatch.setattr(cli.logging, "disable", Mock())
    monkeypatch.setattr("sys.argv", ["worker", "--once"])
    monkeypatch.setattr(cli, "database_engine", lambda: pytest.fail("opened database"))
    settings = Mock(side_effect=AnalysisError("sensitive"))
    monkeypatch.setattr(cli, "Settings", settings)
    assert cli.main() == 1
    settings.assert_called_once_with(unattended=True)
    out = capsys.readouterr().out
    assert json.loads(out)["status"] == "invalid_ai_config" and "sensitive" not in out


def test_guard_failure_stops_pipeline(config, capsys):
    worker = runner.Runner(Mock(), config, Event(), 1)
    worker.attempt = Mock(return_value=("active_lock_lost", {"extra": "private", "processed": "private"}))
    assert not worker.once()
    assert worker.lost.is_set() and worker.stop.is_set()
    worker.attempt.assert_called_once()
    out = capsys.readouterr().out
    assert json.loads(out)["status"] == "active_lock_lost" and "private" not in out


def test_watchdog_exit_on_lost_guard(monkeypatch):
    done = Mock()
    done.wait.return_value = False
    monkeypatch.setattr(runner.multiprocessing, "parent_process", lambda: Mock())
    monkeypatch.setattr(runner, "verify_lock", Mock(side_effect=RuntimeError))
    exit_child = Mock(side_effect=SystemExit)
    monkeypatch.setattr(runner.os, "_exit", exit_child)
    with pytest.raises(SystemExit):
        runner.watch_active(Mock(), done, 1)
    exit_child.assert_called_once_with(runner.GUARD_LOST)


def test_leader_failure_aborts_without_grace(capsys):
    stop, lost = Event(), Event()
    stop.wait = Mock(return_value=False)
    conn = Mock()
    conn.execute.side_effect = RuntimeError("private")
    with pytest.raises(RuntimeError):
        cli.monitor(conn, stop, lost=lost)
    assert stop.is_set() and lost.is_set()
    process = Mock()
    assert runner.supervise(process, stop, 60, lost=lost) == "cancelled"
    process.terminate.assert_called_once()
    output = capsys.readouterr().out
    assert "private" not in output and json.loads(output)["status"] == "leadership_unverified"
