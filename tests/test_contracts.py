import json
from pathlib import Path

from eventshield.schemas import CleanRawEvent, DLQEvent

CONTRACT_PATH = Path(__file__).resolve().parents[1] / "contracts" / "contracts-v1.json"


def test_clean_raw_event_matches_contract_v1():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    topic_spec = contract["topics"]["social.events.raw"]
    sample = contract["sample_messages"]["social.events.raw"]

    parsed = CleanRawEvent.model_validate(sample)
    dumped = parsed.model_dump()

    for field in topic_spec["required_fields"]:
        assert field in dumped, f"missing required field: {field}"
    assert parsed.schema_version == contract["contract_version"]
    assert parsed.event_type in topic_spec["enums"]["event_type"]
    assert parsed.sla_tier in topic_spec["enums"]["sla_tier"]
    assert parsed.c2pa_provenance.status in topic_spec["enums"]["c2pa_status"]


def test_dlq_event_matches_contract_v1():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    topic_spec = contract["topics"]["social.events.dlq"]
    sample = contract["sample_messages"]["social.events.dlq"]

    parsed = DLQEvent.model_validate(sample)
    dumped = parsed.model_dump()

    for field in topic_spec["required_fields"]:
        assert field in dumped, f"missing required field: {field}"
    assert parsed.schema_version == contract["contract_version"]
    assert parsed.reason_code in topic_spec["enums"]["reason_code"]
