from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StrictInt, model_validator

from threatcortex.ingestion.strict_json import decode

GROUPS = ("network", "identity", "endpoint", "cloud", "ai")
DEFAULT = Path(__file__).with_name("enterprise.json")
Term = Annotated[str, Field(max_length=80, pattern=r"^[a-z0-9]+( [a-z0-9]+)*$")]


class Group(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    weight: StrictInt = Field(ge=0, le=100)
    terms: tuple[Term, ...] = Field(min_length=1, max_length=64)


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: str = Field(max_length=64, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    network: Group
    identity: Group
    endpoint: Group
    cloud: Group
    ai: Group

    @model_validator(mode="after")
    def validate_groups(self):
        groups = [getattr(self, name) for name in GROUPS]
        terms = [term for group in groups for term in group.terms]
        if sum(group.weight for group in groups) != 100 or len(terms) != len(set(terms)):
            raise ValueError("Weights must total 100 and terms must be distinct")
        return self


def load_profile(path: Path = DEFAULT) -> Profile:
    with path.open("rb") as file:
        data = file.read(65537)
    if len(data) > 65536:
        raise ValueError("Profile too large")
    return Profile.model_validate(decode(data))
