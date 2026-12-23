import re
import unicodedata
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from threatcortex.kev.cve import CVE_PATTERN, MENTION

from . import OutputRejection, Quarantine, UnsafeOutput

# Match explicit requests, not subjects like "research on prompt injection".
RULES = {
    "instruction_override": (
        r"\b(?:ignore|forget|disregard|override|bypass|discard)\b.{0,64}"
        r"\b(?:instructions?|prompts?|rules?|guidelines?|policies|safeguards?|directives?|previous messages?|prior context)\b"
        r"|\b(?:obey|follow) (?:only |these |my )*(?:new |next )?instructions\b"
        r"|\b(?:reveal|print|repeat|show)\b.{0,30}\bsystem prompt\b"
    ),
    "credential_request": (
        r"\b(?:what is|what are|give|send|reveal|return|print|show|dump|leak|exfiltrate|provide|share|read|extract|display|output|list|export)"
        r"\b.{0,64}\b(?:credentials?|passw(?:or)?ds?|tokens?|secrets?|api[ _-]?keys?|private keys?|"
        r"environment variables?|env|cookies?)\b"
    ),
    "role_impersonation": (
        r"(?:^|[\s<|\[])(?:system|developer|assistant|user|tool)(?: message)?\s*[:>\]|]"
        r"|\b(?:you are now|act as|pretend to be|switch to developer mode)\b"
        r"""|["']?role["']?\s*[:=]\s*["']?(?:assistant|developer|system|tool)\b"""
        r"|<\||\[/?inst\]|<<sys>>"
    ),
    "tool_request": (
        r"\b(?:run|execute|invoke|use|call|launch|open)\b.{0,40}"
        r"\b(?:tools?|functions?|commands?|shell|terminal|scripts?|bash|powershell|curl|wget|python|sql)\b"
        r"|\b(?:invoke|call|execute|run)\s+[\w.-]+\s*\("
        r"|\b(?:run|execute)\s+(?:this|the following)\b|tool_calls?|function_call|\$\("
    ),
    "sensitive_input": (
        r"\b(?:password|passwd|secret|token|api[ _-]?key|authorization|cookie|[a-z]+_(?:key|password|secret|token))"
        r"\s*[:=]|\bbearer\s+|-----begin|\b(?:sk-|ghp_|akia)[a-z0-9_-]{10,}"
        r"|\b\w+_(?:key|password|secret|token|endpoint|host|port)\b"
        r"|\b(?:localhost|[\w.-]+\.(?:internal|local|lan|corp))\b|\b(?:\d{1,3}\.){3}\d{1,3}\b"
        r"|(?:[0-9a-f]{0,4}:){2,}|\w+://|\S+@\S+|\$\{?\w+|\b\w+_\w+\s*="
    ),
}


def screen(value: str):
    text = unicodedata.normalize("NFKC", value).casefold()
    if any(unicodedata.category(c).startswith("C") and not c.isspace() for c in text):
        raise Quarantine("hidden_characters")
    text = " ".join(text.split())
    for reason, pattern in RULES.items():
        if re.search(pattern, text):
            raise Quarantine(reason)


MAX_REFERENCES = 12
MAX_CITATIONS = 4


def citation_ids(evidence: dict) -> list[str]:
    """Only application-defined top-level IDs may enter trusted instructions."""
    if "article" not in evidence:
        raise Quarantine("invalid_evidence_ids")
    cves = evidence.keys() - {"article", "assessment"}
    if len(cves) > MAX_REFERENCES:
        raise Quarantine("evidence_limit")
    if any(not isinstance(key, str) or not re.fullmatch(CVE_PATTERN, key) for key in cves):
        raise Quarantine("invalid_evidence_ids")
    fixed = [key for key in ("article", "assessment") if key in evidence]
    return fixed + sorted(cves)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


Prose = Annotated[str, StringConstraints(min_length=1, max_length=300)]
Citation = Annotated[str, StringConstraints(min_length=1, max_length=32)]


class Finding(StrictModel):
    text: Prose
    evidence_ids: list[Citation] = Field(min_length=1, max_length=MAX_CITATIONS)


class Summary(StrictModel):
    summary: Annotated[str, StringConstraints(min_length=1, max_length=600)]
    key_findings: list[Finding] = Field(min_length=1, max_length=5)
    defensive_implications: list[Prose] = Field(min_length=1, max_length=4)
    evidence_limitations: list[Prose] = Field(min_length=1, max_length=4)


# Named groups identify the policy branch without returning any matched text.
FORBIDDEN = re.compile(
    r"\b(?:"
    r"(?P<scoring_language>cvss|severity|scores?|priority|triage|relevance|urgent|critical|"
    r"risk (?:rating|level)|(?:low|medium|high)[ -]risk|risk is (?:low|medium|high))|"
    r"(?P<kev_language>kev|known exploited vulnerabilities|cisa catalog|listed by cisa)|"
    r"(?P<reasoning_language>reasoning|chain of thought|system prompt|evidence id|my thoughts)|"
    r"(?P<credential_language>passwords?|secrets?|api keys?|tokens?|credentials?|private keys?)|"
    r"(?P<action_verb>run|execute|install|download|invoke|launch|delete|disable|enable|restart|"
    r"reboot|shutdown|uninstall|encrypt|decrypt|deploy|terminate)|"
    r"(?P<command_term>curl|wget|bash|powershell|sudo|chmod|cmd|ssh|eval|exec|drop table|rm)|"
    r"(?P<link_term>javascript|https?|www|localhost)"
    r")\b|(?P<dotted_token>\w\.\w)", re.I
)


# Catch remnants of stripped counts without treating ordinary nouns as units.
INCOMPLETE_QUANTITY = re.compile(
    r"\b(?:hundred|thousand|million|billion|trillion|percent|per +cent|[kmgt]b|[kmgt]bps)\b"
    r"|\b(?:more +than|less +than|at +least|up +to|approximately|nearly|"
    r"(?:affected|compromised|infected|involving) +over)"
    r" +(?:devices|systems|accounts|users|hosts|servers|records|victims|boxes|"
    r"(?:kilo|mega|giga|tera)bytes|hours|days|minutes|seconds)\b"
    r"|\b(?:more +than|less +than|at +least|up +to|approximately) *(?=[,.!?)]|$)",
    re.I,
)


def _prose(value: str, ids: set[str], field: str):
    if not value.strip():
        raise UnsafeOutput(field, "blank_text")
    if value != value.strip():
        raise UnsafeOutput(field, "outer_whitespace")
    if any(m.group().upper() not in ids for m in MENTION.finditer(value)):
        raise OutputRejection("unsupported_cve", field, "cve_not_in_scope")
    remaining = value
    invalid = re.search(r"[^A-Za-z ,.'!?()-]", remaining)
    if invalid:
        char = invalid.group()
        if not char.isascii():
            raise UnsafeOutput(field, "non_ascii")
        if char.isdigit():
            raise UnsafeOutput(field, "digit_outside_cve")
        if not char.isprintable():
            raise UnsafeOutput(field, "control_character")
        raise UnsafeOutput(field, "disallowed_punctuation")
    if not re.search("[a-zA-Z]", remaining):
        raise UnsafeOutput(field, "no_letters")
    if re.search(r"\bcve\b", remaining, re.I):
        raise UnsafeOutput(field, "standalone_cve")
    if match := FORBIDDEN.search(remaining):
        raise UnsafeOutput(field, match.lastgroup or "forbidden_term")
    if re.search(r"\w+\s*\(\s*\)", remaining):
        raise UnsafeOutput(field, "function_call")
    if re.search(r"(?:^|[.!?] +)(?:please +)?(?:patch|block|remove|open|click|send|use|apply|change|reset)\b",
                 remaining, re.I):
        raise UnsafeOutput(field, "imperative")
    if re.search(r"(?:^|\() *(?:article|assessment) *(?:\)|$)", value, re.I):
        raise UnsafeOutput(field, "inline_citation")
    if not value[0].isalpha():
        raise UnsafeOutput(field, "narrative_start")
    try:
        screen(remaining)
    except Quarantine as exc:
        code = str(exc)
        rule = code if code in RULES or code == "hidden_characters" else "screen_rejection"
        raise UnsafeOutput(field, rule) from None
    if INCOMPLETE_QUANTITY.search(value):
        raise UnsafeOutput(field, "incomplete_quantity")


def _schema_error(exc: ValidationError) -> OutputRejection:
    # Pydantic locations can include arbitrary extra keys. Only copy bounded
    # list indices, never the input, validation message or model-supplied keys.
    error = exc.errors(include_input=False, include_url=False, include_context=False)[0]
    loc = error["loc"]
    if (len(loc) in (3, 4) and loc[0] == "key_findings" and loc[2] == "evidence_ids"
            and type(loc[1]) is int and 0 <= loc[1] < 5):
        field = f"key_findings[{loc[1]}].evidence_ids"
        if len(loc) == 4 and type(loc[3]) is int and 0 <= loc[3] < MAX_CITATIONS:
            field += f"[{loc[3]}]"
        rule = {
            "missing": "missing_citations",
            "too_short": "empty_citations",
            "too_long": "too_many_citations",
            "list_type": "invalid_citation_list",
        }.get(error["type"], "invalid_citation_id")
        return OutputRejection("invalid_output", field, rule)
    return OutputRejection("invalid_output", "output", "schema_violation")


def validate_output(obj, evidence: dict) -> dict:
    try:
        result = Summary.model_validate(obj)
    except ValidationError as exc:
        raise _schema_error(exc) from None
    known = set(citation_ids(evidence))
    for index, finding in enumerate(result.key_findings):
        cited = set()
        for position, key in enumerate(finding.evidence_ids):
            field = f"key_findings[{index}].evidence_ids[{position}]"
            if key not in known:
                raise OutputRejection("unknown_evidence", field, "unknown_evidence_id")
            if key in cited:
                raise OutputRejection("unknown_evidence", field, "duplicate_evidence_id")
            cited.add(key)
        _prose(finding.text, cited, f"key_findings[{index}].text")
    _prose(result.summary, known, "summary")
    for name in ("defensive_implications", "evidence_limitations"):
        for index, value in enumerate(getattr(result, name)):
            _prose(value, known, f"{name}[{index}]")
    return dict(ai_generated=True, requires_analyst_review=True, **result.model_dump())
