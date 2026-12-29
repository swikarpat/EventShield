# EventShield (Team A) — Ingress, Privacy & Cyber Defense

Upstream gateway for the three-repo **Social AI Trust & Safety** ecosystem (`eventshield` → `pulseserve` → `ledgerguard`).
Cleans, deduplicates, tokenizes PII with AES-256-GCM, filters prompt injections, and routes events strictly through versioned Kafka/Redpanda topics over `social-ai-net` (**no shared databases**).

## Architecture

```text
[ Social Traffic / Bots / DMs ]
              |
              v (POST /v1/events)
[ EventShield Pipeline ]
  1. Payload Size Guard (> 16 KB -> DLQ)
  2. Pydantic Schema Guard (invalid -> DLQ)
  3. Idempotency Dedup Store (Team A-private Redis or in-memory TTL fallback)
  4. Heuristic + Weighted Classifier Prompt-Injection Guard (-> DLQ)
  5. AES-256-GCM PII Token Vault (masks email, phone, SSN, card, account ID)
  6. C2PA Synthetic-Media Tag Pass-Through
              |
     +--------+------------------------+
     | (Clean, key=author_id)          | (Quarantined, key=event_id)
     v                                 v
[ social.events.raw ]         [ social.events.dlq ]
   (Team B: PulseServe)          (Security / SIEM)
```

## Topic Contracts

See [`contracts/contracts-v1.json`](contracts/contracts-v1.json) (`v1.0.0`):
- **Produces:** `social.events.raw` (partitioned by `author_id`, fallback `post_id`)
- **Produces:** `social.events.dlq` (partitioned by `event_id`, redacted preview + payload SHA-256 — never raw PII)

## Failure Modes & Mitigations

| Failure Mode | Mitigation |
| :--- | :--- |
| Prompt injection hidden in caption/comment | Blocked before any GPU call; redacted preview + SHA-256 sent to `social.events.dlq`. |
| Duplicate client retries | Bounded LRU/TTL idempotency cache drops duplicates safely by `event_id`. |
| Oversized / malformed JSON bomb | Rejected at step 1/2 and quarantined to DLQ without crashing downstream workers. |
| Raw PII leaking into logs or LLM prompts | AES-256-GCM local vault replaces PII with opaque tokens (`[PII_EMAIL_1]`); vault stores ciphertexts only in Team A's isolated memory/store. |
| Missing `EVENTSHIELD_VAULT_KEY_B64` | Dev mode falls back to ephemeral `os.urandom(32)` (no hardcoded key in git) and logs a warning. |

## Local Setup & Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest
```

### Run API & Ingress Simulator Locally (In-Memory Publisher)

```bash
cp .env.example .env
# Set EVENTSHIELD_VAULT_KEY_B64 using: python3 -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"
uvicorn eventshield.main:app --reload --port 8081

# Or run the standalone mixed-traffic ingress simulator (posts/Reels/DMs/PII/dups/malformed/injections):
PYTHONPATH=src python3 -m eventshield.simulator
```

You can also trigger the simulator over HTTP with `POST /v1/simulate`.

### Run With Docker & Shared Network

```bash
docker network create social-ai-net
docker compose --profile broker up -d --build
```
