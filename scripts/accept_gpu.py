"""Host-side, single-attempt acceptance for the existing tc_full_gpu_accept project."""
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "tc_full_gpu_accept"
NETWORK = PROJECT + "_inference_private"
KEY = ROOT / "secrets/gpu-accept/inference_key"


def system_tool(name):
    # The acceptance probe mounts a credential. Never search the caller's PATH.
    path = shutil.which(name, path="/usr/bin:/usr/lib/wsl/lib")
    if not path:
        raise RuntimeError("Required system tool unavailable")
    return path


def check():
    def docker(*args):
        return subprocess.check_output([system_tool("docker"), *args], text=True, timeout=8,
                                       stderr=subprocess.DEVNULL).strip()

    if not os.getuid() or docker("network", "inspect", NETWORK, "--format", "{{.Internal}}") != "true":
        raise RuntimeError
    for service in ("gateway", "inference"):
        if docker("inspect", f"{PROJECT}-{service}-1", "--format",
                  "{{.State.Health.Status}}") != "healthy":
            raise RuntimeError
    mount = docker("inspect", PROJECT + "-gateway-1", "--format",
                   '{{range .Mounts}}{{if eq .Destination "/run/secrets/ai_api_key"}}'
                   '{{.Source}}{{end}}{{end}}')
    if mount != str(KEY):
        raise RuntimeError


def utilization():
    value = subprocess.check_output(
        [system_tool("nvidia-smi"), "--query-gpu=utilization.gpu", "--format=csv,noheader,nounits"],
        text=True, timeout=3, stderr=subprocess.DEVNULL).strip()
    if not value.isdecimal() or int(value) > 100:
        raise RuntimeError
    return int(value)


def main():
    check()
    idle = [utilization() for _ in range(3)]
    # Same worker image, UID and credential target, without DB access or scheduler.
    cmd = [system_tool("docker"), "run", "--rm", "-i", "--pull", "never", "--log-driver", "none",
           "--network", NETWORK, "--read-only", "--user", f"{os.getuid()}:{os.getgid()}",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "96",
           "--memory", "1g", "--cpus", "1", "--init",
           "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
           "--tmpfs", "/app/.cache:rw,nosuid,nodev,noexec,size=1m,mode=1777",
           "--mount", f"type=bind,src={KEY},dst=/run/secrets/inference_key,readonly",
           "-e", "TC_SERVICE=worker", "-e", "WORKER_AI_ENABLED=false", "-e", "AI_ENABLED=true",
           "-e", "AI_MODEL=Qwen3-4B-Q4_K_M", "-e", "AI_JSON_SCHEMA=true",
           PROJECT + "-app:locked", "python", "-"]
    samples = []
    stop = threading.Event()

    def monitor():
        while not stop.is_set():
            try:
                before = time.monotonic()
                value = utilization()
                samples.append((before, time.monotonic(), value))
            except (RuntimeError, OSError, subprocess.SubprocessError):
                return
            stop.wait(0.15)

    start = end = None
    status = "FAIL worker_execution"
    with (ROOT / "scripts/probe_inference.py").open() as script, subprocess.Popen(
            cmd, stdin=script, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True) as proc:
        thread = threading.Thread(target=monitor, daemon=True)
        thread.start()
        try:
            for line in proc.stdout:
                line = line.strip()
                if line == "BEGIN":
                    start = time.monotonic()
                elif re.fullmatch(r"END [0-9]{1,6}", line):
                    end = time.monotonic()
                    print("latency_ms", line.split()[1])
                elif re.fullmatch(r"PASS|FAIL [a-z_]{1,48}|REJECT [a-z_0-9.\[\]]{1,64} [a-z_]{1,48}", line):
                    status = line
        finally:
            stop.set()
            thread.join(4)
        rc = proc.wait()
    print(status)
    active = [v for a, b, v in samples if start and end and start <= a <= b <= end]
    if active:
        print("gpu_baseline_peak_pct", max(idle), "gpu_request_peak_pct", max(active),
              "samples", len(active))
    if not active or max(active) <= max(idle):
        print("GPU activity inconclusive")
        return 1
    return int(rc != 0 or status != "PASS")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit("Acceptance preflight or monitoring failed")
