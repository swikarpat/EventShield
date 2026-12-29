from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse

from eventshield.config import load_settings
from eventshield.pipeline import EventShieldPipeline
from eventshield.publisher import InMemoryPublisher, KafkaPublisher
from eventshield.schemas import IngestResponse
from eventshield.simulator import build_synthetic_batch


def create_app(publisher=None) -> FastAPI:
    settings = load_settings()
    active_publisher = publisher or (
        KafkaPublisher(settings.kafka_bootstrap_servers)
        if settings.publisher_backend == "kafka"
        else InMemoryPublisher()
    )
    pipeline = EventShieldPipeline(settings=settings, publisher=active_publisher)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if isinstance(active_publisher, KafkaPublisher):
            await active_publisher.start()
        yield
        if isinstance(active_publisher, KafkaPublisher):
            await active_publisher.stop()

    app = FastAPI(title="EventShield", version="1.0.0", lifespan=lifespan)
    app.state.pipeline = pipeline
    app.state.publisher = active_publisher

    @app.get("/healthz")
    async def healthz() -> dict:
        return {
            "status": "ok",
            "service": "eventshield",
            "publisher": settings.publisher_backend,
            "dedup_backend": settings.dedup_backend,
            "ephemeral_vault_key": settings.ephemeral_key,
        }

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics() -> Response:
        return PlainTextResponse(pipeline.metrics.to_prometheus(), media_type="text/plain")

    @app.post("/v1/simulate")
    async def simulate_ingress() -> dict:
        results = []
        for label, raw in build_synthetic_batch():
            res = await pipeline.process_raw_bytes(raw)
            results.append({"case": label, **res.model_dump()})
        return {"count": len(results), "results": results}

    @app.post("/v1/events", response_model=IngestResponse)
    async def ingest_event(request: Request) -> JSONResponse:
        raw_bytes = await request.body()
        res = await pipeline.process_raw_bytes(raw_bytes)
        if res.status == "accepted":
            code = 202
        elif res.status == "duplicate":
            code = 200
        elif res.reason_code == "PAYLOAD_TOO_LARGE":
            code = 413
        else:
            code = 422
        return JSONResponse(status_code=code, content=res.model_dump())

    return app


app = create_app()
