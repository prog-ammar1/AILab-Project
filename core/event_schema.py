from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EventKind(str, Enum):
    FILE = "file"
    NETWORK = "network"


class ContentMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str
    endpoint_ip: str | None = None
    matching_shingles: int = Field(ge=0)
    match_method: Literal["text_fingerprint", "sha256"] = "text_fingerprint"


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    kind: EventKind
    action: str
    user: str
    path: str | None = None
    old_path: str | None = None
    endpoint_ip: str | None = None
    size: int | None = Field(default=None, ge=0)
    dest_host: str | None = None
    content_type: str | None = None
    process_hint: str | None = None
    content_matches: list[ContentMatch] = Field(default_factory=list)
    duplicate_paths: list[str] = Field(default_factory=list)
    duplicate_method: str | None = None
    storage_type: str | None = None
    device_label: str | None = None

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_be_timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value.astimezone(timezone.utc)
