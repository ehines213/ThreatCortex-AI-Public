import os
import re
import stat
from dataclasses import dataclass, field

from threatcortex import deployment

from dotenv import dotenv_values
from pydantic import SecretStr

from . import AnalysisError

ENDPOINT = re.compile(r"http://(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})/v1/chat/completions")


def _key_file(path: str) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or not 1 <= info.st_size <= 257):
                raise ValueError
            return file.read(258).decode("ascii").removesuffix("\n")
    except (OSError, ValueError):
        raise AnalysisError("invalid_ai_credentials") from None


@dataclass(frozen=True, init=False)
class Settings:
    endpoint: str
    model: str
    api_key: SecretStr | None = field(repr=False)

    def __init__(self, *, unattended: bool = False):
        internal = deployment.service() == "worker"
        local = {} if internal else dotenv_values(".env", interpolate=False)

        def setting(name, default=""):
            return os.environ.get(name, local.get(name) or default)

        if setting("AI_ENABLED").lower() != "true":
            raise AnalysisError("ai_disabled")
        endpoint = "http://gateway:8080/v1/chat/completions" if internal else setting("AI_ENDPOINT")
        model = setting("AI_MODEL")
        schema = setting("AI_JSON_SCHEMA", "true").lower()
        match = ENDPOINT.fullmatch(endpoint)
        if ((not internal and (not match or not 1024 <= int(match[1]) <= 65535))
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", model)
                or schema != "true"):
            raise AnalysisError("invalid_ai_config")
        key = deployment.credential("inference_key") if internal else setting("AI_API_KEY")
        path = setting("AI_API_KEY_FILE")
        if not key and path:
            key = _key_file(path)
        if (key or path) and not re.fullmatch(r"[A-Za-z0-9._~+/-]{16,256}", key):
            raise AnalysisError("invalid_ai_credentials")
        if unattended and (not key or key == setting("API_BEARER_TOKEN")):
            raise AnalysisError("invalid_ai_credentials")
        object.__setattr__(self, "api_key", SecretStr(key) if key else None)
        object.__setattr__(self, "endpoint", endpoint)
        object.__setattr__(self, "model", model)
