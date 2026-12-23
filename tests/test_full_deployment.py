import csv
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from threatcortex import deployment
from threatcortex.analysis.config import Settings
from threatcortex.db.connection import database_engine


def test_generation_and_scope(tmp_path, monkeypatch):
    directory = tmp_path / "keys"
    cmd = [sys.executable, "scripts/init_stack.py", directory]
    assert not subprocess.check_output(cmd)
    assert directory.stat().st_mode & 0o777 == 0o700
    assert len({f.read_bytes() for f in directory.iterdir()}) == 8
    assert subprocess.run(cmd, capture_output=True).returncode
    monkeypatch.setenv("TC_SERVICE", "worker")
    monkeypatch.setattr(deployment, "Path", lambda _: directory)
    for role in ("api", "migration", "runtime"):
        assert (directory / f"{role}_verifier").read_bytes().startswith(b"SCRAM-SHA-256$")
    for forbidden in ("bearer", "api_db", "migration_db", "../runtime_db"):
        with pytest.raises(ValueError):
            deployment.credential(forbidden)
    assert len(deployment.credential("runtime_db")) == 64
    monkeypatch.setenv("AI_ENABLED", "true")
    monkeypatch.setenv("AI_MODEL", "synthetic")
    monkeypatch.setenv("AI_ENDPOINT", "https://example.invalid")
    assert Settings(unattended=True).endpoint == "http://gateway:8080/v1/chat/completions"
    (directory / "inference_key").chmod(0o644)
    with pytest.raises(ValueError):
        Settings(unattended=True)
    monkeypatch.setenv("POSTGRES_DB", "threatcortex")
    monkeypatch.setenv("DB_PORT", "5432")
    assert database_engine().url.host == "db"
    with pytest.raises(ValueError):
        database_engine(migration=True)
    monkeypatch.setenv("TC_SERVICE", "unknown")
    with pytest.raises(ValueError):
        deployment.service()


@pytest.mark.parametrize("mode", ["cpu", "gpu", "test"])
def test_compose_policy(mode, tmp_path):
    if not shutil.which("docker") or subprocess.run(
            ["docker", "compose", "version"], capture_output=True).returncode:
        pytest.skip("Docker Compose unavailable")
    args = ["docker", "compose", "--env-file", "/dev/null", "-p", "tc_full_fixture",
            "-f", "deploy/full/compose.yaml"]
    if mode != "cpu":
        args.extend(["-f", f"deploy/full/{mode}.yaml"])
    if mode == "gpu":
        args.extend(["--profile", "gpu"])
    env = dict(os.environ, TC_UID="1000", TC_GID="1000", TC_SECRET_DIR=str(tmp_path),
               TC_SCHEDULE_AI="false", TC_PORT="8502")
    data = json.loads(subprocess.check_output([*args, "config", "--format", "json"], env=env))
    services = data["services"]
    mounts = dict(db=[], provision=["api_verifier", "migration_verifier", "runtime_verifier"],
                  migrate=["migration_db"], worker=["runtime_db"], dashboard=["bearer"],
                  api=["api_db", "bearer"])
    if mode == "gpu":
        mounts.update(gateway=["inference_key"], inference=[])
        mounts["worker"].append("inference_key")
        assert services["inference"]["network_mode"] == "service:gateway"
        assert data["networks"]["inference_private"]["internal"]
    assert set(services) == set(mounts)
    for name, service in services.items():
        assert sorted(s["source"] for s in service.get("secrets", [])) == sorted(mounts[name])
        assert service["read_only"] and service["cap_drop"] == ["ALL"]
        assert service["security_opt"] == ["no-new-privileges:true"]
        assert service["user"].split(":")[0] == ("70" if name in ("db", "provision") else "1000")
        assert all(service.get(k) for k in ("mem_limit", "pids_limit", "cpus"))
        assert not service.get("env_file") and "docker.sock" not in str(service)
        assert service["pull_policy"] == "never"
        assert service["image"].endswith(":locked")
        if "build" in service:
            assert service["build"]["network"] == "none"
        if name == "dashboard":
            port, = service["ports"]
            assert port["host_ip"] == "127.0.0.1"
        else:
            assert not service.get("ports")
    assert services["worker"]["environment"]["WORKER_AI_ENABLED"] == "false"
    assert bool(data["networks"]["collection"].get("internal")) == (mode == "test")


def test_artifacts():
    assert re.search(r"^FROM python:[^ ]+@sha256:[0-9a-f]{64} AS base",
                     Path("deploy/full/Dockerfile").read_text())
    lock = Path("deploy/full/requirements.lock").read_text().splitlines()[1:]
    assert lock and all(re.fullmatch(r"[\w.-]+==\S+ --hash=sha256:[a-f0-9]{64}", row)
                        for row in lock)


def test_runtime_bases_and_offline_updates():
    root = Path("deploy/full")
    for filename, image in (("Postgres.Dockerfile", "postgres:17-alpine"),
                            ("Inference.Dockerfile", "ghcr.io/ggml-org/llama.cpp"),
                            ("Gateway.Dockerfile", "nginx:stable-alpine-slim")):
        recipe = (root / filename).read_text()
        assert re.match(rf"FROM {re.escape(image)}@sha256:[a-f0-9]{{64}}\b", recipe)
        assert (root / (filename + ".dockerignore")).read_text().startswith("**\n")
    assert "COPY --from=upstream / /" in (root / "Postgres.Dockerfile").read_text()
    gateway = (root / "Gateway.Dockerfile").read_text()
    assert "sha256sum -c gateway.sha256" in gateway and "--allow-untrusted" not in gateway
    pins = (root / "gateway.sha256").read_text().splitlines()
    assert len(pins) == 4
    assert all(re.fullmatch(r"[a-f0-9]{64}  apks/[a-z0-9_.-]+\.apk", pin) for pin in pins)


def test_image_review_coverage():
    def records(filename):
        with (Path("docs") / filename).open(newline="") as source:
            rows = list(csv.DictReader(source))
        keyed = {(row["image"], row["advisory"]): row for row in rows}
        assert len(keyed) == len(rows)
        return keyed

    baseline = records("full-image-advisories.csv")
    reviewed = records("image-triage.csv")
    candidate = records("rc-image-advisories.csv")
    severe = {"CRITICAL", "HIGH"}
    assert reviewed.keys() == {key for key, row in baseline.items() if row["severity"] in severe}
    for key, decision in reviewed.items():
        assert decision["severity"] == baseline[key]["severity"]
        assert decision["reference"].startswith("https://")
        assert decision["decision"] and decision["rc_version"]
        assert decision["rc_match"] == ("yes" if key in candidate else "no")
    assert all(key in reviewed for key, row in candidate.items() if row["severity"] in severe)
    with Path("docs/rc-packages.csv").open(newline="") as source:
        packages = {(r["image"], r["package"], r["version"]) for r in csv.DictReader(source)}
    assert ("gateway", "zlib", "1.4-r0") in packages
    assert ("gateway", "busybox", "1.37.0-r35") in packages
    assert not any(image == "db" and "gosu" in pkg for image, pkg, _ in packages)


def test_release_build_inputs():
    root = Path("deploy/full")
    postgres = (root / "Postgres.Dockerfile").read_text()
    assert "apk --no-network" in postgres and "sha256sum -c postgres.sha256" in postgres
    assert "USER 70:70" in postgres
    assert "database_alpine17:/var/lib/postgresql/data" in (root / "compose.yaml").read_text()
    assert "--locale-provider=builtin" in (root / "db.sh").read_text()
    assert "--allow-untrusted" not in postgres
    gpu = (root / "Inference.Dockerfile").read_text()
    assert "sha256sum -c noble.sha256" in gpu and "apt-get check" in gpu
    assert "--no-remove" in gpu and "dpkg --audit" in gpu
    for name, count, pattern in (
        ("postgres", 4, r"apks/pg17/[a-z0-9_.-]+\.apk"),
        ("noble", 61, r"pool/(main|universe)/[a-z0-9]+/[a-z0-9+.-]+/[a-z0-9+~_.-]+\.deb"),
    ):
        pins = (root / (name + ".sha256")).read_text().splitlines()
        assert len(set(pins)) == count
        assert all(re.fullmatch(r"[0-9a-f]{64}  " + pattern, line) for line in pins)


def test_worker_acceptance_probe(monkeypatch, capsys):
    import runpy

    worker = runpy.run_path("scripts/verify_ai_gateway.py")
    monkeypatch.setenv("TC_SERVICE", "worker")
    monkeypatch.setattr(deployment, "credential", lambda key: "f" * 64)
    calls = []

    def probe(method, path, status, headers=None, body=None):
        calls.append((method, path, status))
        if status == 200 and path == "/v1/models":
            assert headers["Authorization"] == "Bearer " + "f" * 64
            return {"data": [{"id": worker["MODEL"]}]}
        if status == 200 and path == worker["CHAT"]:
            return {"choices": [{"message": {"content": "synthetic withheld output"}}]}

    monkeypatch.setitem(worker["main"].__globals__, "probe", probe)
    worker["main"]()
    assert ("POST", worker["CHAT"], 401) in calls
    assert calls[-1] == ("POST", worker["CHAT"], 200)
    output = capsys.readouterr().out
    assert "f" * 64 not in output and "synthetic withheld output" not in output


def test_heartbeat_rejects_link_substitution(tmp_path, monkeypatch):
    heartbeat = tmp_path / "alive"
    monkeypatch.setenv("TC_SERVICE", "worker")
    monkeypatch.setattr(deployment, "HEARTBEAT", heartbeat)
    deployment.update_heartbeat()
    assert deployment.health()
    target = tmp_path / "target"
    heartbeat.rename(target)
    previous = target.stat().st_mtime_ns
    heartbeat.symlink_to(target)
    with pytest.raises(OSError):
        deployment.update_heartbeat()
    assert not deployment.health()
    heartbeat.unlink()
    heartbeat.hardlink_to(target)
    with pytest.raises(ValueError):
        deployment.update_heartbeat()
    assert not deployment.health()
    assert target.stat().st_mtime_ns == previous


def test_gpu_probe_ignores_path(monkeypatch, tmp_path):
    from scripts.accept_gpu import system_tool

    fake = tmp_path / "docker"
    fake.touch(mode=0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(RuntimeError):
        system_tool("nonexistent-test-program")
    try:
        path = system_tool("docker")
    except RuntimeError:
        assert not os.access("/usr/bin/docker", os.X_OK)
    else:
        assert path in ("/usr/bin/docker", "/usr/lib/wsl/lib/docker")
