from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field

from pydantic import ValidationError

from eventshield.config import Settings
from eventshield.dedup import build_dedup_store
from eventshield.injection import PromptInjectionGuard
from eventshield.pii_vault import AES256PIIVault
from eventshield.publisher import EventPublisher
from eventshield.schemas import CleanRawEvent, DLQEvent, InboundEvent, IngestResponse


@dataclass
class EventShieldMetrics:
    accepted: int = 0
    duplicates_dropped: int = 0
    dlq_schema_invalid: int = 0
    dlq_payload_too_large: int = 0
    dlq_prompt_injection: int = 0
    injection_heuristic_hits: int = 0
    injection_classifier_hits: int = 0
    pii_tokens_created: int = 0
    extra: dict[str, int] = field(default_factory=dict)

    def to_prometheus(self) -> str:
        lines = [
            f"eventshield_accepted_total {self.accepted}",
            f"eventshield_duplicates_dropped_total {self.duplicates_dropped}",
            f'eventshield_dlq_total{{reason="SCHEMA_INVALID"}} {self.dlq_schema_invalid}',
            f'eventshield_dlq_total{{reason="PAYLOAD_TOO_LARGE"}} {self.dlq_payload_too_large}',
            f'eventshield_dlq_total{{reason="PROMPT_INJECTION"}} {self.dlq_prompt_injection}',
            f'eventshield_injection_detector_total{{detector="heuristic"}} {self.injection_heuristic_hits}',
            f'eventshield_injection_detector_total{{detector="classifier"}} {self.injection_classifier_hits}',
            f"eventshield_pii_tokens_created_total {self.pii_tokens_created}",
        ]
        return "\n".join(lines) + "\n"


class EventShieldPipeline:
    """Runs Team A ingress checks: size -> schema -> dedup -> injection -> PII vault -> publish/DLQ."""

    def __init__(self, settings: Settings, publisher: EventPublisher) -> None:
        self.settings = settings
        self.publisher = publisher
        self.dedup = build_dedup_store(
            backend=settings.dedup_backend,
            redis_url=settings.redis_url,
            ttl_seconds=settings.dedup_ttl_seconds,
            max_entries=settings.dedup_max_entries,
        )
        self.injection_guard = PromptInjectionGuard(
            score_threshold=settings.injection_score_threshold
        )
        self.vault = AES256PIIVault(settings.vault_key)
        self.metrics = EventShieldMetrics()

    async def _send_dlq(
        self,
        *,
        event_id: str,
        trace_id: str,
        reason_code: str,
        reason_detail: str,
        raw_bytes: bytes,
    ) -> IngestResponse:
        dlq = DLQEvent(
            dlq_id=f"dlq-{uuid.uuid4().hex[:12]}",
            trace_id=trace_id,
            event_id=event_id,
            reason_code=reason_code,  # type: ignore[arg-type]
            reason_detail=reason_detail,
            raw_payload_sha256=hashlib.sha256(raw_bytes).hexdigest(),
            redacted_preview=f"[REDACTED:{reason_code}]",
        )
        await self.publisher.publish(
            self.settings.topic_dlq,
            key=dlq.event_id,
            value=dlq.model_dump(),
        )
        return IngestResponse(
            status="quarantined",
            event_id=dlq.event_id,
            trace_id=dlq.trace_id,
            topic=self.settings.topic_dlq,
            reason_code=dlq.reason_code,
        )

    async def process_raw_bytes(self, raw_bytes: bytes) -> IngestResponse:
        if len(raw_bytes) > self.settings.max_payload_bytes:
            self.metrics.dlq_payload_too_large += 1
            return await self._send_dlq(
                event_id=f"evt-oversize-{uuid.uuid4().hex[:8]}",
                trace_id=f"trc-{uuid.uuid4().hex[:8]}",
                reason_code="PAYLOAD_TOO_LARGE",
                reason_detail=f"bytes={len(raw_bytes)}_max={self.settings.max_payload_bytes}",
                raw_bytes=raw_bytes,
            )

        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.metrics.dlq_schema_invalid += 1
            return await self._send_dlq(
                event_id=f"evt-badjson-{uuid.uuid4().hex[:8]}",
                trace_id=f"trc-{uuid.uuid4().hex[:8]}",
                reason_code="SCHEMA_INVALID",
                reason_detail=f"json_decode_error:{type(exc).__name__}",
                raw_bytes=raw_bytes,
            )

        fallback_event_id = (
            str(payload.get("event_id")) if isinstance(payload, dict) and payload.get("event_id") else f"evt-invalid-{uuid.uuid4().hex[:8]}"
        )
        fallback_trace_id = (
            str(payload.get("trace_id")) if isinstance(payload, dict) and payload.get("trace_id") else f"trc-{uuid.uuid4().hex[:8]}"
        )

        try:
            inbound = InboundEvent.model_validate(payload)
        except ValidationError as exc:
            self.metrics.dlq_schema_invalid += 1
            first_field = ".".join(str(x) for x in exc.errors()[0]["loc"]) if exc.errors() else "unknown"
            return await self._send_dlq(
                event_id=fallback_event_id,
                trace_id=fallback_trace_id,
                reason_code="SCHEMA_INVALID",
                reason_detail=f"validation_error:{first_field}",
                raw_bytes=raw_bytes,
            )

        if self.dedup.seen_or_mark(inbound.event_id):
            self.metrics.duplicates_dropped += 1
            return IngestResponse(
                status="duplicate",
                event_id=inbound.event_id,
                trace_id=inbound.trace_id,
            )

        verdict = self.injection_guard.inspect(inbound.text)
        if verdict.flagged:
            self.metrics.dlq_prompt_injection += 1
            if verdict.detector == "heuristic":
                self.metrics.injection_heuristic_hits += 1
            else:
                self.metrics.injection_classifier_hits += 1
            return await self._send_dlq(
                event_id=inbound.event_id,
                trace_id=inbound.trace_id,
                reason_code="PROMPT_INJECTION",
                reason_detail=verdict.reason_tag or "injection_detected",
                raw_bytes=raw_bytes,
            )

        tokenized_text, token_ids = self.vault.tokenize_text(inbound.text)
        self.metrics.pii_tokens_created += len(token_ids)

        clean = CleanRawEvent(
            event_id=inbound.event_id,
            trace_id=inbound.trace_id,
            source_platform=inbound.source_platform,
            event_type=inbound.event_type,
            author_id=inbound.author_id,
            post_id=inbound.post_id,
            tokenized_text=tokenized_text,
            pii_token_ids=token_ids,
            c2pa_provenance=inbound.c2pa_provenance,
            sla_tier=inbound.sla_tier,
            deadline_ms=inbound.deadline_ms or self.settings.default_deadline_ms,
        )
        partition_key = clean.author_id or clean.post_id
        await self.publisher.publish(
            self.settings.topic_raw,
            key=partition_key,
            value=clean.model_dump(),
        )
        self.metrics.accepted += 1

        return IngestResponse(
            status="accepted",
            event_id=clean.event_id,
            trace_id=clean.trace_id,
            topic=self.settings.topic_raw,
            pii_tokens_created=len(token_ids),
        )
