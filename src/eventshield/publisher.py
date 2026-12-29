from __future__ import annotations

import json
from typing import Protocol


class EventPublisher(Protocol):
    async def publish(self, topic: str, key: str, value: dict) -> None: ...


class InMemoryPublisher:
    """Captures published topic records in memory for local dev and contract tests."""

    def __init__(self) -> None:
        self.messages: list[tuple[str, str, dict]] = []

    async def publish(self, topic: str, key: str, value: dict) -> None:
        self.messages.append((topic, key, value))

    def for_topic(self, topic: str) -> list[tuple[str, dict]]:
        return [(k, v) for t, k, v in self.messages if t == topic]


class KafkaPublisher:
    """Thin async Redpanda/Kafka publisher (lazy aiokafka import)."""

    def __init__(self, bootstrap_servers: str) -> None:
        self._bootstrap_servers = bootstrap_servers
        self._producer = None

    async def start(self) -> None:
        from aiokafka import AIOKafkaProducer

        self._producer = AIOKafkaProducer(
            bootstrap_servers=self._bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            key_serializer=lambda k: k.encode("utf-8"),
            acks="all",
        )
        await self._producer.start()

    async def stop(self) -> None:
        if self._producer is not None:
            await self._producer.stop()
            self._producer = None

    async def publish(self, topic: str, key: str, value: dict) -> None:
        if self._producer is None:
            raise RuntimeError("KafkaPublisher not started.")
        await self._producer.send_and_wait(topic, key=key, value=value)
