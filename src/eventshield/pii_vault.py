from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("PHONE", re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b")),
    ("ACCOUNT_ID", re.compile(r"\b(?:ACC|ACCT|ACCOUNT)[-_#]?\d{6,12}\b", re.I)),
]


@dataclass(frozen=True)
class EncryptedTokenRecord:
    token_id: str
    pii_type: str
    nonce: bytes
    ciphertext: bytes


class AES256PIIVault:
    """Isolated Team A local AES-256-GCM token vault.

    Replaces raw PII inside text with opaque placeholders (e.g., `[PII_EMAIL_1]`)
    and stores only encrypted bytes with a fresh 96-bit nonce per secret.
    """

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key.")
        self._aesgcm = AESGCM(key)
        self._records: dict[str, EncryptedTokenRecord] = {}

    def _store_secret(self, pii_type: str, raw_value: str) -> str:
        token_id = f"tok_{pii_type.lower()}_{uuid.uuid4().hex[:8]}"
        nonce = os.urandom(12)
        ciphertext = self._aesgcm.encrypt(nonce, raw_value.encode("utf-8"), None)
        self._records[token_id] = EncryptedTokenRecord(
            token_id=token_id,
            pii_type=pii_type,
            nonce=nonce,
            ciphertext=ciphertext,
        )
        return token_id

    def tokenize_text(self, text: str) -> tuple[str, list[str]]:
        """Masks PII in `text` and returns `(tokenized_text, token_ids)`."""
        result = text
        token_ids: list[str] = []
        counters: dict[str, int] = {}

        for pii_type, pattern in PII_PATTERNS:
            def _replace(match: re.Match[str], kind: str = pii_type) -> str:
                raw_val = match.group(0)
                if kind == "CARD":
                    digits_only = re.sub(r"\D", "", raw_val)
                    if not (13 <= len(digits_only) <= 19):
                        return raw_val
                token_id = self._store_secret(kind, raw_val)
                token_ids.append(token_id)
                counters[kind] = counters.get(kind, 0) + 1
                return f"[PII_{kind}_{counters[kind]}]"

            result = pattern.sub(_replace, result)

        return result, token_ids

    def detokenize(self, token_id: str) -> str:
        record = self._records[token_id]
        plaintext = self._aesgcm.decrypt(record.nonce, record.ciphertext, None)
        return plaintext.decode("utf-8")

    def __len__(self) -> int:
        return len(self._records)
