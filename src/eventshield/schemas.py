from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CONTRACT_VERSION = "1.0.0"

EventType = Literal["post", "comment", "dm", "reel_caption", "profile_update"]
SLATier = Literal["CRITICAL", "STANDARD"]
C2PAStatus = Literal["verified_human", "synthetic_flagged", "unknown"]
DLQReasonCode = Literal[
    "SCHEMA_INVALID",
    "PROMPT_INJECTION",
    "PAYLOAD_TOO_LARGE",
    "DUPLICATE_CONFLICT",
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class C2PAProvenance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: C2PAStatus = "unknown"
    manifest_id: str | None = None


class InboundEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=128)
    trace_id: str = Field(min_length=1, max_length=128)
    source_platform: str = Field(min_length=1, max_length=64)
    event_type: EventType
    author_id: str = Field(min_length=1, max_length=128)
    post_id: str = Field(min_length=1, max_length=128)
    text: str = Field(min_length=1, max_length=8192)
    c2pa_provenance: C2PAProvenance = Field(default_factory=C2PAProvenance)
    sla_tier: SLATier = "STANDARD"
    deadline_ms: int | None = Field(default=None, ge=10, le=30000)


class CleanRawEvent(BaseModel):
    """Published to `social.events.raw` (matches contracts-v1.json)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = CONTRACT_VERSION
    event_id: str
    trace_id: str
    source_platform: str
    event_type: EventType
    author_id: str
    post_id: str
    tokenized_text: str
    pii_token_ids: list[str]
    c2pa_provenance: C2PAProvenance
    sla_tier: SLATier
    deadline_ms: int
    ingested_at: str = Field(default_factory=utc_now_iso)


class DLQEvent(BaseModel):
    """Published to `social.events.dlq` (matches contracts-v1.json)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = CONTRACT_VERSION
    dlq_id: str
    trace_id: str
    event_id: str
    reason_code: DLQReasonCode
    reason_detail: str
    raw_payload_sha256: str
    redacted_preview: str
    quarantined_at: str = Field(default_factory=utc_now_iso)


class IngestResponse(BaseModel):
    status: Literal["accepted", "duplicate", "quarantined"]
    event_id: str
    trace_id: str
    topic: str | None = None
    reason_code: DLQReasonCode | None = None
    pii_tokens_created: int = 0
