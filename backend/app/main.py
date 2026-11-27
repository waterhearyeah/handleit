import logging
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app import ollama_client
from app.config import settings
from app.db import connect
from app.devices import DevicesUnavailable, device_network, device_posture, list_alerts, list_devices
from app.explain import ExplainError, answer_questions, explain
from app.reviews import delete_review, list_reviews, review_for_explanation, save_review
from app import collector
from app.guide_chat import ask_guide
from app.sources import catalog
from app.sources.overview import overview
from app.sources.registry import SOURCES, UnknownSource, active_sources, save_choice
from app.ollama_client import OllamaError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Check the configured sources, then run their collectors for as long as the API is up."""
    active_sources()  # an unknown HOST/MOBILE/NETWORK_SOURCE stops the API here, with the reason
    collector.start()
    yield
    collector.stop()


app = FastAPI(title="handleit API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/devices")
def devices() -> list[dict]:
    """All devices in the frontend's `Device` shape; 502 only if every source is down."""
    try:
        return list_devices()
    except DevicesUnavailable as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/alerts")
def alerts(device_id: str | None = None, severity: str | None = None, limit: int = 200) -> list[dict]:
    """Stored Wazuh alerts, newest first; optional device, severity and limit filters."""
    conn = connect(settings.database_path)
    try:
        return list_alerts(conn, device_id, severity, limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        conn.close()


@app.get("/api/devices/{device_id}/network")
def network(device_id: str) -> dict:
    """A device's DNS activity and recent DNS events; use the device's networkId. 404 for other ids."""
    result = device_network(device_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"{device_id} is not a DNS device id (use the device's networkId)")
    return result


@app.get("/api/devices/{device_id}/posture")
def posture(device_id: str) -> dict:
    """Current posture and recent posture events of a Headwind phone; 404 otherwise."""
    result = device_posture(device_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"No posture data for device {device_id}")
    return result


class ExplainRequest(BaseModel):
    deviceId: str
    itemId: str  # Wazuh alert id, or posture event id
    refresh: bool = False  # ask Llama again even if an explanation is cached


class AnswersRequest(BaseModel):
    deviceId: str
    answers: list[str]  # one of yes / no / not_sure per question


_llama: ollama_client.OllamaClient | None = None


def llama() -> ollama_client.OllamaClient:
    """The shared Ollama client."""
    global _llama
    if _llama is None:
        _llama = ollama_client.client_from_settings()
    return _llama


def device_for(device_id: str) -> dict:
    """The device's name, kind and OS for prompts and reviews.

    A DNS id ("dns-...") of a laptop or phone belongs to that device: its name,
    kind and OS are used, under the DNS id. Falls back to the id alone if the
    sources are down.
    """
    try:
        devices = list_devices()
    except DevicesUnavailable:
        devices = []
    found = next((d for d in devices if d["id"] == device_id), None)
    twin = next((d for d in devices if d.get("networkId") == device_id), None)
    if found is None and twin is not None:
        found = {**twin, "id": device_id}
    kind = "laptop" if device_id.startswith("agent-") else "phone" if device_id.startswith("hw-") else "unknown"
    return found or {"id": device_id, "kind": kind, "os": None}


def run_explain(work) -> dict:
    """Run an explanation call, turning its errors into HTTP answers."""
    conn = connect(settings.database_path)
    try:
        return work(conn)
    except ExplainError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    except OllamaError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    finally:
        conn.close()


def with_review(conn, result: dict) -> dict:
    """Add the user's decision (or None) to an explanation."""
    return {**result, "review": review_for_explanation(conn, result["id"])}


@app.post("/api/explanations")
def create_explanation(req: ExplainRequest) -> dict:
    """Explain an alert or posture event (cached; Llama only when needed; fallback if it fails)."""
    device = device_for(req.deviceId)
    return run_explain(lambda conn: with_review(conn, explain(conn, llama(), device, req.itemId, req.refresh)))


@app.post("/api/explanations/{explanation_id}/answers")
def answer_explanation(explanation_id: int, req: AnswersRequest) -> dict:
    """Store the user's answers to the explanation's questions and return Llama's conclusion."""
    device = device_for(req.deviceId)
    return run_explain(lambda conn: with_review(
        conn, answer_questions(conn, llama(), device, explanation_id, req.answers)))


class ReviewRequest(BaseModel):
    deviceId: str
    explanationId: int
    outcome: str  # hidden / watching / flagged


@app.get("/api/reviews")
def get_reviews(device_id: str | None = None, outcome: str | None = None,
                severity: str | None = None) -> list[dict]:
    """Reviewed alerts for the Reviewed page; flagged first, then most recent."""
    return run_explain(lambda conn: list_reviews(conn, device_id=device_id, outcome=outcome,
                                                 severity=severity))


@app.post("/api/reviews")
def create_review(req: ReviewRequest) -> dict:
    """Save the user's outcome after Llama's conclusion ("flagged" shows fixed steps)."""
    device = device_for(req.deviceId)
    return run_explain(lambda conn: save_review(conn, device, req.explanationId, req.outcome))


@app.delete("/api/reviews/{review_id}", status_code=204)
def bring_back(review_id: int) -> None:
    """Forget the decision, so the alert is open again; the explanation is kept."""
    run_explain(lambda conn: delete_review(conn, review_id))


class SourceChoice(BaseModel):
    name: str  # an adapter name for the slot, or "none"


class GuideQuestion(BaseModel):
    question: str


@app.get("/api/sources")
def sources() -> list[dict]:
    """The Customize page: each slot's current tool, whether it answers, and every option."""
    return overview()


@app.put("/api/sources/{slot}")
def choose_source(slot: str, req: SourceChoice) -> list[dict]:
    """Use another tool for a slot (only tools with an adapter), then show the page again."""
    try:
        save_choice(slot, req.name.strip().lower())
    except UnknownSource as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    collector.restart()
    return overview()


@app.post("/api/sources/{slot}/{name}/ask")
def ask_about_guide(slot: str, name: str, req: GuideQuestion) -> dict:
    """Ask the local Llama a question about one tool's fixed install guide."""
    tool = catalog.find(slot, name)
    if tool is None:
        raise HTTPException(status_code=404, detail=f"No {name} tool in the {slot} slot")
    try:
        return ask_guide(llama(), tool, name in SOURCES[slot], req.question)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


if __name__ == "__main__":
    # Watch only app/ so installing packages into .venv does not trigger a reload
    uvicorn.run(
        "app.main:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=True,
        reload_dirs=[str(Path(__file__).resolve().parent)],
    )
