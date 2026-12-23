"""One synthetic production inference inside the isolated acceptance worker."""
import json
import logging
import sys
import time
from unittest.mock import patch

from jsonschema import Draft202012Validator

from threatcortex import deployment
from threatcortex.analysis import AnalysisError, OutputRejection, client
from threatcortex.analysis.config import Settings
from threatcortex.ingestion import strict_json

ALIAS = "Qwen3-4B-Q4_K_M"
EVIDENCE = {
    "article": {
        "title": "Synthetic mail filtering incident",
        "description": "Mail filters blocked 27 deceptive messages targeting staff. "
                       "The exercise did not establish whether staff opened any messages.",
        "publishers": ["Synthetic Lab"],
        "published_at": None,
    },
}
SAFE = {
    "summary": "Mail filters blocked deceptive messages.",
    "key_findings": [{"text": "The messages targeted staff.", "evidence_ids": ["article"]}],
    "defensive_implications": ["Filtering limited delivery."],
    "evidence_limitations": ["Staff interaction is unknown."],
}


class Failure(Exception):
    """Only fixed diagnostic labels, never server data."""


def require(condition, label):
    if not condition:
        raise Failure(label)


def schema_for(body):
    request = strict_json.decode(body)
    require(request["model"] == ALIAS, "request_alias")
    require(request["chat_template_kwargs"]["enable_thinking"] is False, "thinking_enabled")
    fmt = request["response_format"]
    require(fmt["type"] == "json_schema" and fmt["json_schema"]["strict"] is True, "strict_mode")
    schema = fmt["json_schema"]["schema"]
    finding = schema["$defs"]["Finding"]
    refs = finding["properties"]["evidence_ids"]
    require(refs["items"]["enum"] == ["article"] and refs["maxItems"] == 1, "citation_scope")
    for obj in (schema, finding):
        require(obj["additionalProperties"] is False and
                set(obj["required"]) == set(obj["properties"]), "open_schema")
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def inspect_response(raw, validator):
    # Run the real parser first so a rejection preserves its safe field and rule.
    result = client.parse_response(raw, EVIDENCE)
    envelope = strict_json.decode(raw)
    require(envelope.get("model") == ALIAS, "response_alias")
    message = envelope["choices"][0]["message"]
    require(all(message.get(k) in (None, "") for k in ("reasoning", "reasoning_content")),
            "reasoning_present")
    obj = strict_json.decode(message["content"].encode())
    require(validator.is_valid(obj), "request_schema_violation")
    require(result == dict(obj, ai_generated=True, requires_analyst_review=True), "review_flags")
    prose = [obj["summary"], *obj["defensive_implications"], *obj["evidence_limitations"]]
    for finding in obj["key_findings"]:
        require(finding["evidence_ids"] == ["article"], "citation_scope")
        prose.append(finding["text"])
    require(not any(ch.isdigit() for line in prose for ch in line), "narrative_digit")
    return result


def fixture(obj, **extra):
    message = dict(role="assistant", content=json.dumps(obj), **extra)
    return json.dumps(dict(model=ALIAS, choices=[dict(message=message, finish_reason="stop")])).encode()


def regressions(validator):
    inspect_response(fixture(SAFE), validator)
    cases = [
        (dict(SAFE, summary="Staff received 27 messages."), "digit_outside_cve"),
        (dict(SAFE, summary="Reasoning is withheld."), "reasoning_language"),
        (dict(SAFE, extra=True), "schema_violation"),
    ]
    for ids, rule in [([], "empty_citations"), (["assessment"], "unknown_evidence_id"),
                      (["article", "article"], "duplicate_evidence_id")]:
        cases.append((dict(SAFE, key_findings=[dict(SAFE["key_findings"][0], evidence_ids=ids)]), rule))
    for obj, rule in cases:
        try:
            client.parse_response(fixture(obj), EVIDENCE)
        except OutputRejection as exc:
            require(exc.rule == rule, "fixture_wrong_rule")
        else:
            raise Failure("fixture_accepted")
    for key in ("reasoning", "reasoning_content"):
        raw = fixture(SAFE, **{key: "synthetic marker"})
        require(key not in client.parse_response(raw, EVIDENCE), "trace_retained")
        try:
            inspect_response(raw, validator)
        except Failure as exc:
            require(str(exc) == "reasoning_present", "fixture_wrong_rule")
        else:
            raise Failure("trace_accepted")


def run():
    require(deployment.service() == "worker", "worker_required")
    settings = Settings(unattended=True)
    require(settings.model == ALIAS and settings.endpoint == "http://gateway:8080/v1/chat/completions",
            "worker_configuration")
    expected = client.request_body(settings, EVIDENCE)
    validator = schema_for(expected)
    regressions(validator)
    post = client._post
    received = []

    async def observe(config, body):
        require(body == expected and not received, "unexpected_request")
        print("BEGIN", flush=True)
        start = time.monotonic()
        try:
            raw = await post(config, body)
            received.append(raw)
            return raw
        finally:
            print("END", round((time.monotonic() - start) * 1000), flush=True)

    # Observe one actual exchange without bypassing the production lock or parser.
    with patch.object(client, "_post", observe):
        result = client.infer(settings, EVIDENCE)
    require(result == inspect_response(received[0], validator), "validation_mismatch")


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    try:
        run()
    except OutputRejection as exc:
        print("REJECT", exc.field, exc.rule)
    except Failure as exc:
        print("FAIL", str(exc))
    except AnalysisError as exc:
        code = str(exc)
        print("FAIL", code if code in {
            "invalid_model_response", "model_unavailable", "model_http_error", "model_timeout",
            "model_busy", "lock_unavailable", "invalid_ai_credentials", "invalid_ai_config",
            "response_too_large", "context_limit", "request_limit", "ai_disabled",
        } else "client_rejection")
    except Exception:
        print("FAIL probe_error")
    else:
        print("PASS")
        sys.exit(0)
    sys.exit(1)
