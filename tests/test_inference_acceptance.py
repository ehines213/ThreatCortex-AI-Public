"""Synthetic acceptance fixtures only. No live settings, credentials or transport."""
import json
import runpy
from types import SimpleNamespace

import pytest


@pytest.fixture
def probe():
    return SimpleNamespace(**runpy.run_path("scripts/probe_inference.py"))


def test_production_regressions(probe):
    settings = SimpleNamespace(model=probe.ALIAS)
    schema = probe.schema_for(probe.client.request_body(settings, probe.EVIDENCE))
    probe.regressions(schema)


@pytest.mark.parametrize("change,reason", [
    ("alias", "response_alias"), ("trace", "reasoning_present"),
    ("schema", "request_schema_violation"),
])
def test_acceptance_rejects_without_disclosure(probe, change, reason, capsys):
    settings = SimpleNamespace(model=probe.ALIAS)
    schema = probe.schema_for(probe.client.request_body(settings, probe.EVIDENCE))
    data = json.loads(probe.fixture(probe.SAFE))
    if change == "alias":
        data["model"] = "synthetic marker"
    elif change == "trace":
        data["choices"][0]["message"]["reasoning_content"] = "synthetic marker"
    else:
        # Simulate a mismatch between the real parser and a narrower per-call schema.
        schema = schema.evolve(schema={"not": {}})
    with pytest.raises(probe.Failure) as error:
        probe.inspect_response(json.dumps(data).encode(), schema)
    assert str(error.value) == reason
    assert capsys.readouterr() == ("", "")


def test_single_attempt(probe, monkeypatch, capsys, tmp_path):
    scope = probe.run.__globals__
    monkeypatch.setenv("TC_SERVICE", "worker")
    settings = SimpleNamespace(model=probe.ALIAS, endpoint="http://gateway:8080/v1/chat/completions")
    monkeypatch.setitem(scope, "Settings", lambda unattended: settings)
    monkeypatch.setattr(probe.client, "LOCK", tmp_path / "test.lock")
    calls = []

    async def reject(config, body):
        calls.append(config)
        return probe.fixture(dict(probe.SAFE, summary="Synthetic 27."))

    monkeypatch.setattr(probe.client, "_post", reject)
    with pytest.raises(probe.OutputRejection) as error:
        probe.run()
    assert error.value.rule == "digit_outside_cve"
    assert calls == [settings]
    assert "Synthetic" not in capsys.readouterr().out
