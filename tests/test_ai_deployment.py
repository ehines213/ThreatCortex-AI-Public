import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_generate_once(tmp_path):
    cmd = [sys.executable, str(ROOT / "scripts/init_ai_key.py")]
    first = subprocess.run(cmd, cwd=tmp_path, capture_output=True, check=True)
    assert not first.stdout and not first.stderr
    key = tmp_path / "secrets/ai_api_key"
    assert key.stat().st_mode & 0o777 == 0o600
    assert re.fullmatch(rb"[a-f0-9]{64}\n", key.read_bytes())
    previous = key.stat()
    assert subprocess.run(cmd, cwd=tmp_path, capture_output=True).returncode != 0
    assert key.stat().st_mtime_ns == previous.st_mtime_ns


def test_compose_security(tmp_path):
    if not shutil.which("docker") or subprocess.run(
        ["docker", "compose", "version"], capture_output=True
    ).returncode:
        pytest.skip("Compose CLI unavailable")
    # Parse a copy with synthetic variables. No daemon or real .env is needed.
    shutil.copy(ROOT / "compose.yaml", tmp_path)
    env = dict(PATH=os.environ["PATH"], HOME=os.environ["HOME"], POSTGRES_DB="test",
               DB_PORT="5432", POSTGRES_PASSWORD="example", MIGRATION_PASSWORD="example",
               RUNTIME_PASSWORD="example")

    def config(*args):
        return json.loads(subprocess.check_output(
            ["docker", "compose", *args, "config", "--format", "json"], cwd=tmp_path, env=env
        ))

    assert set(config()["services"]) == {"db"}
    full = config("--profile", "ai")
    db, server, gateway = (full["services"][name] for name in ("db", "inference", "gateway"))
    assert full["networks"]["inference_private"]["internal"]
    assert not full["networks"]["gateway_edge"].get("internal")
    assert set(server["networks"]) == {"inference_private"}
    assert set(gateway["networks"]) == {"inference_private", "gateway_edge"}
    assert not set(db["networks"]).intersection(gateway["networks"])
    assert not server.get("ports")
    port, = gateway["ports"]
    assert (port["host_ip"], str(port["published"]), port["target"]) == ("127.0.0.1", "8080", 8080)
    assert gateway["image"].startswith("nginx:stable-alpine@sha256:")
    assert server["image"] == "ghcr.io/ggml-org/llama.cpp@sha256:8ea427ae20c168110d9c6cbbcb0bc9f0d4578ca9223d402906aa1910103e69e5"
    for service in (server, gateway):
        assert service["read_only"] and service["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in service["security_opt"]
        assert service["user"] == "1000:1000"
        assert all(mount["read_only"] for mount in service["volumes"])
        assert service["secrets"][0]["source"] == "ai_api_key"
        assert "AI_API_KEY" not in service.get("environment", {})
    command = server["command"]
    for flag, expected in (("--ctx-size", "4096"), ("--parallel", "1"), ("--reasoning", "off"),
                           ("--api-key-file", "/run/secrets/ai_api_key"), ("--cors-origins", "localhost")):
        assert command[command.index(flag) + 1] == expected
    assert {"--no-agent", "--offline", "--no-webui", "--no-cors-credentials"} <= set(command)
    device, = server["deploy"]["resources"]["reservations"]["devices"]
    assert device["driver"] == "nvidia" and "gpu" in device["capabilities"]


def test_fixed_gateway_policy():
    conf = (ROOT / "deploy/ai/nginx.conf").read_text()
    assert "access_log off;" in conf and "client_max_body_size 12k;" in conf
    assert "proxy_pass_request_headers off;" in conf
    assert "proxy_set_header Authorization $http_authorization;" in conf
    assert "proxy_hide_header Access-Control-Allow-Origin;" in conf
    for header in ("origin", "sec_fetch_site", "sec_fetch_mode", "referer"):
        assert f'if ($http_{header} != "") {{ return 403; }}' in conf
    assert "location / { return 404; }" in conf and conf.count("proxy_pass ") == 3
    for path, method in (("/health", "GET"), ("/v1/models", "GET"), ("/v1/chat/completions", "POST")):
        block = conf.split(f"location = {path} {{", 1)[1].split("\n        }", 1)[0]
        assert f"if ($request_method != {method})" in block
        assert f"proxy_pass http://inference:8080{path};" in block
        assert ("include /tmp/require-key.conf;" in block) == (path != "/health")


def test_gateway_startup_uses_private_include(tmp_path):
    key = "b" * 64
    secret = tmp_path / "key"
    secret.write_text(key + "\n")
    include = tmp_path / "check.conf"
    # Use a dummy key and replace the final exec. Never launch a server.
    script = (ROOT / "deploy/ai/start-gateway.sh").read_text().split("exec nginx")[0]
    script = script.replace("/run/secrets/ai_api_key", str(secret)).replace(
        "/tmp/require-key.conf", str(include)
    )
    result = subprocess.run(["sh", "-c", script], check=True, capture_output=True)
    assert not result.stdout and not result.stderr
    assert include.stat().st_mode & 0o777 == 0o600
    assert include.read_text() == f'if ($http_authorization != "Bearer {key}") {{ return 401; }}\n'
    for bad in ("", "short", "b" * 63 + '"', key + "\nextra"):
        secret.write_text(bad)
        assert subprocess.run(["sh", "-c", script], capture_output=True).returncode != 0
