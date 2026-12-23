import os
import re
from dataclasses import dataclass

from dotenv import dotenv_values


@dataclass(frozen=True)
class Config:
    rss_minutes: int = 15
    kev_minutes: int = 360
    nvd_minutes: int = 60
    ai_minutes: int = 30
    nvd_limit: int = 5
    ai_limit: int = 3
    ai_enabled: bool = False

    @classmethod
    def load(cls):
        values = {**dotenv_values(".env", interpolate=False), **os.environ}
        options = {}
        for key, default in vars(cls()).items():
            value = values.get("WORKER_" + key.upper(), str(default))
            if not isinstance(value, str):
                raise ValueError
            if key == "ai_enabled":
                if value.lower() not in ("true", "false"):
                    raise ValueError
                options[key] = value.lower() == "true"
            else:
                maximum = default if key.endswith("_limit") else 10080
                if not re.fullmatch(r"[1-9][0-9]{0,4}", value) or int(value) > maximum:
                    raise ValueError
                options[key] = int(value)
        return cls(**options)

    def intervals(self):
        jobs = {"rss": self.rss_minutes, "kev": self.kev_minutes, "nvd": self.nvd_minutes}
        if self.ai_enabled:
            jobs["ai"] = self.ai_minutes
        return jobs
