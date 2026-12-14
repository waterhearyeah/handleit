import logging
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app import ollama_client
from app.alert_chat import ask_about_alert, ask_in_general
from app.config import settings
from app.db import connect
from app.devices import DevicesUnavailable, device_alerts, device_network, device_posture, list_alerts, list_devices
from app.explain import ExplainError, answer_questions, explain, item_context
from app.mitigation import alarms, high_items, plan_done, set_step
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


@app.get("/api/devices/{device_id}/alerts")
def alerts_of_device(device_id: str, range: str = "24h", severity: str = "high,medium,low") -> dict:
    """A Windows device's open alerts for one time range (24h, 3d, 7d, 30d) and the chosen severities."""
    conn = connect(settings.database_path)
    try:
        return device_alerts(conn, device_id, range, tuple(s for s in severity.split(",") if s))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        conn.close()


@app.get("/api/devices/{device_id}/network")
def network(device_id: str, range: str | None = None, severity: str = "high,medium,low") -> dict:
    """A device's DNS activity and open DNS events; use the device's networkId. 404 for other ids.

    `range` (24h, 3d, 7d, 30d; all stored events if left out) and `severity` filter the events.
    """
    try:
        result = device_network(device_id, range_=range, severities=tuple(s for s in severity.split(",") if s))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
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


class ChatTurn(BaseModel):
    question: str
    answer: str


class ChatRequest(BaseModel):
    deviceId: str | None = None  # both set: a question about one alert; neither: a general question
    itemId: str | None = None
    question: str
    history: list[ChatTurn] = []  # this chat's earlier turns, kept by the browser; only the last few are used


@app.post("/api/chat")
def chat(req: ChatRequest) -> dict:
    """Answer the household member's own question, about one alert or in general (local Llama; it only explains)."""
    history = [t.model_dump() for t in req.history]
    if req.deviceId is None and req.itemId is None:
        return run_explain(lambda conn: ask_in_general(conn, llama(), req.question, history))
    if req.deviceId is None or req.itemId is None:
        raise HTTPException(status_code=400, detail="Send deviceId and itemId for one alert, or neither")
    device = device_for(req.deviceId)
    return run_explain(lambda conn: ask_about_alert(conn, llama(), device, req.itemId, req.question, history))


class ReviewRequest(BaseModel):
    deviceId: str
    explanationId: int
    outcome: str  # hidden / watching / flagged


class StepRequest(BaseModel):
    patternKey: str
    stepId: str
    done: bool


def _now() -> datetime:
    return datetime.now(timezone.utc)


@app.get("/api/mitigation")
def mitigation() -> dict:
    """High alerts with their mitigation plans (which ones: see app/mitigation.py); read from the database only."""
    conn = connect(settings.database_path)
    try:
        items = high_items(conn, _now())
    finally:
        conn.close()
    return {"items": items, "alarms": alarms(items)}


@app.get("/api/mitigation/summary")
def mitigation_summary() -> dict:
    """The high alerts that raise the alarm: what makes the Mitigation link glow and the map draw arrows."""
    conn = connect(settings.database_path)
    try:
        return {"alarms": alarms(high_items(conn, _now()))}
    finally:
        conn.close()


@app.post("/api/mitigation/steps", status_code=204)
def mitigation_step(req: StepRequest) -> None:
    """Tick or untick one step of a high alert's plan."""
    conn = connect(settings.database_path)
    try:
        set_step(conn, req.patternKey, req.stepId, req.done)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        conn.close()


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


class LooksFineRequest(BaseModel):
    deviceId: str
    itemId: str
    confirmHigh: bool = False  # the user confirmed hiding a high-risk alert without the full review


@app.post("/api/reviews/looks-fine")
def looks_fine(req: LooksFineRequest) -> dict:
    """ "Looks fine": hide an alert without answering Llama's questions.

    On the Mitigation page the same button reads "Settle" once every step is ticked; the server
    checks the steps itself and stores the review as settled.

    The review still points to the alert's explanation (cached, or written now) so the Reviewed
    page can show what was hidden. A high alert is refused unless the user confirmed it
    (`confirmHigh`, sent only by the Mitigation page after asking); the device page offers
    "Looks fine" for low and medium alerts only.
    """
    device = device_for(req.deviceId)

    def work(conn) -> dict:
        high = item_context(conn, device["id"], req.itemId, _now())["facts"]["severity"] == "high"
        if high and not req.confirmHigh:
            raise ExplainError("High-risk alerts need a full review (Explain) or a confirmed Looks fine on the Mitigation page")
        result = explain(conn, llama(), device, req.itemId)
        if result["id"] is None:  # Llama failed: a standard explanation is not stored, so it cannot be reviewed
            raise ExplainError("The AI is unavailable, so the alert cannot be hidden yet. Try again later.", 503)
        key = conn.execute("SELECT cache_key FROM explanations WHERE id = ?", (result["id"],)).fetchone()[0]
        settled = high and plan_done(conn, key, _now())
        return save_review(conn, device, result["id"], "hidden", quick=True, settled=settled)

    return run_explain(work)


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
