from __future__ import annotations

import base64
import logging
import os
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Settings:
    vault_key: bytes
    ephemeral_key: bool
    publisher_backend: str
    kafka_bootstrap_servers: str
    max_payload_bytes: int
    dedup_backend: str
    redis_url: str
    dedup_ttl_seconds: int
    dedup_max_entries: int
    default_deadline_ms: int
    injection_score_threshold: float
    topic_raw: str = "social.events.raw"
    topic_dlq: str = "social.events.dlq"


def load_vault_key() -> tuple[bytes, bool]:
    raw_b64 = os.getenv("EVENTSHIELD_VAULT_KEY_B64", "").strip()
    if raw_b64 and raw_b64 != "REPLACE_WITH_BASE64_32_BYTE_KEY":
        key = base64.b64decode(raw_b64)
        if len(key) != 32:
            raise ValueError("EVENTSHIELD_VAULT_KEY_B64 must decode to exactly 32 bytes (AES-256).")
        return key, False
    logger.warning(
        "EVENTSHIELD_VAULT_KEY_B64 not configured; using ephemeral in-memory key for dev/testing."
    )
    return os.urandom(32), True


def load_settings() -> Settings:
    vault_key, ephemeral = load_vault_key()
    return Settings(
        vault_key=vault_key,
        ephemeral_key=ephemeral,
        publisher_backend=os.getenv("EVENTSHIELD_PUBLISHER", "memory").strip().lower(),
        kafka_bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP_SERVERS", "redpanda:9092").strip(),
        max_payload_bytes=int(os.getenv("EVENTSHIELD_MAX_PAYLOAD_BYTES", "16384")),
        dedup_backend=os.getenv("EVENTSHIELD_DEDUP_BACKEND", "memory").strip().lower(),
        redis_url=os.getenv("EVENTSHIELD_REDIS_URL", "redis://localhost:6379/0").strip(),
        dedup_ttl_seconds=int(os.getenv("EVENTSHIELD_DEDUP_TTL_SECONDS", "300")),
        dedup_max_entries=int(os.getenv("EVENTSHIELD_DEDUP_MAX_ENTRIES", "50000")),
        default_deadline_ms=int(os.getenv("EVENTSHIELD_DEFAULT_DEADLINE_MS", "250")),
        injection_score_threshold=float(os.getenv("EVENTSHIELD_INJECTION_THRESHOLD", "0.70")),
    )
