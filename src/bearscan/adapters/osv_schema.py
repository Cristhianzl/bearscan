from pydantic import Field, JsonValue

from bearscan.adapters.base import ToolModel


class OsvRange(ToolModel):
    events: list[dict[str, JsonValue]] = Field(default_factory=list)


class OsvAffected(ToolModel):
    package: dict[str, JsonValue] = Field(default_factory=dict)
    ranges: list[OsvRange] = Field(default_factory=list)


class OsvVulnerability(ToolModel):
    id: str
    summary: str = ""
    database_specific: dict[str, JsonValue] = Field(default_factory=dict)
    affected: list[OsvAffected] = Field(default_factory=list)


class OsvGroup(ToolModel):
    ids: list[str] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)
    max_severity: str = ""


class OsvPackage(ToolModel):
    package: dict[str, JsonValue] = Field(default_factory=dict)
    groups: list[OsvGroup] = Field(default_factory=list)
    vulnerabilities: list[OsvVulnerability] = Field(default_factory=list)
