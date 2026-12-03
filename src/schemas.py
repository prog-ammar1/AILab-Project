from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class PackageMetadata(BaseModel):
    name: str
    ecosystem: Literal["pypi", "npm", "go", "crates.io"]
    exists: bool
    latest_version: str | None = None
    requested_version: str | None = None
    is_deprecated: bool = False
    publish_date: datetime | None = None
    maintainer_count: int | None = None


class VulnFinding(BaseModel):
    source: Literal["osv", "ghsa", "nvd"]
    id: str
    severity: str | None = None
    published: datetime | None = None
    summary: str


class SignalResult(BaseModel):
    risk_detected: bool = False
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    earliest_mention_date: datetime | None = None
    summary: str = ""
    source_urls: list[str] = Field(default_factory=list)


class Verdict(BaseModel):
    package: str
    ecosystem: str
    verdict: Literal["safe", "outdated", "suspicious", "blocked"]
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str
    suggested_alternative: str | None = None
    contributing_agents: list[str] = Field(default_factory=list)
