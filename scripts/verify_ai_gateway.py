"""Probe the full worker gateway or a verified development loopback gateway."""
import json
import re
from http.client import HTTPConnection, HTTPException

from threatcortex import deployment
from threatcortex.analysis import AnalysisError
from threatcortex.analysis.config import _key_file

CHAT = "/v1/chat/completions"
MODEL = "Qwen3-4B-Q4_K_M"


def probe(method, path, expected, headers=None, body=None):
    host = "gateway" if deployment.service() == "worker" else "127.0.0.1"
    conn = HTTPConnection(host, 8080, timeout=60)
    try:
        conn.request(method, path, headers=headers or {}, body=body)
        response = conn.getresponse()
        if response.status != expected or any(
            name.lower().startswith("access-control-") for name, _ in response.getheaders()
        ):
            raise SystemExit(f"Unexpected status or CORS headers on {method} {path}: {response.status}")
        print(f"{method} {path} -> {response.status}")
        if expected == 200 and path != "/health":
            return json.loads(response.read(32769))
    finally:
        conn.close()


def main():
    if deployment.service() not in (None, "worker"):
        raise SystemExit("Invalid probe service")
    probe("GET", "/health", 200)
    probe("GET", "/health", 403, {"Origin": "https://example.invalid"})
    probe("GET", "/health", 403, {"Sec-Fetch-Site": "cross-site"})
    probe("GET", "/props", 404)
    probe("GET", CHAT, 405)
    probe("GET", "/v1/models", 401)
    probe("POST", CHAT, 401, {"Content-Type": "application/json"}, b"{}")
    key = (deployment.credential("inference_key") if deployment.service() == "worker"
           else _key_file("secrets/ai_api_key"))
    if not re.fullmatch("[a-f0-9]{64}", key):
        raise SystemExit("Unexpected key format")
    headers = {"Authorization": "Bearer " + key}
    models = probe("GET", "/v1/models", 200, headers)
    if not any(m["id"] == MODEL for m in models["data"]):
        raise SystemExit("Expected model alias missing")
    headers["Content-Type"] = "application/json"
    body = json.dumps({"model": MODEL, "stream": False, "max_tokens": 16,
                       "messages": [{"role": "user", "content": "Reply with just OK."}]})
    reply = probe("POST", CHAT, 200, headers, body)
    if not reply["choices"][0]["message"]["content"].strip():
        raise SystemExit("No completion returned")
    print("Authenticated completion received. Output withheld.")


if __name__ == "__main__":
    try:
        main()
    except (AnalysisError, OSError, HTTPException, KeyError, TypeError, AttributeError,
            IndexError, ValueError, RecursionError):
        raise SystemExit("Gateway verification failed. Check the service and key file.") from None
