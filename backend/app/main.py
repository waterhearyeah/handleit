import logging
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.devices import DevicesUnavailable, device_posture, list_devices
from app.headwind_poller import start_in_background

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Run the Headwind poller for as long as the API is up."""
    stop = start_in_background()
    yield
    stop.set()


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


@app.get("/api/devices/{device_id}/posture")
def posture(device_id: str) -> dict:
    """Current posture and recent posture events of a Headwind phone; 404 otherwise."""
    result = device_posture(device_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"No posture data for device {device_id}")
    return result


if __name__ == "__main__":
    # Watch only app/ so installing packages into .venv does not trigger a reload
    uvicorn.run(
        "app.main:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=True,
        reload_dirs=[str(Path(__file__).resolve().parent)],
    )
