"""FastAPI application – REST API + web UI."""
import json
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional

from .triage_engine import triage_alert
from .models import TriageReport

BASE_DIR = Path(__file__).parent.parent

app = FastAPI(
    title="AI SOC Triage Agent",
    description="Automated security alert triage powered by AI",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

static_dir = BASE_DIR / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


class AlertInput(BaseModel):
    alert_data: dict


@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    template = BASE_DIR / "templates" / "index.html"
    return HTMLResponse(content=template.read_text(), status_code=200)


@app.post("/api/triage", response_model=TriageReport)
async def triage_endpoint(payload: AlertInput):
    try:
        report = triage_alert(payload.alert_data)
        return report
    except Exception as e:
        raise HTTPException(status_code=422, detail=str(e))


@app.get("/api/samples")
async def list_samples():
    samples_dir = BASE_DIR / "samples"
    files = []
    for f in sorted(samples_dir.glob("*.json")):
        files.append({"name": f.stem, "filename": f.name})
    return {"samples": files}


@app.get("/api/samples/{filename}")
async def get_sample(filename: str):
    samples_dir = BASE_DIR / "samples"
    path = samples_dir / filename
    if not path.exists() or not str(path).startswith(str(samples_dir)):
        raise HTTPException(status_code=404, detail="Sample not found")
    return JSONResponse(content=json.loads(path.read_text()))


@app.get("/health")
async def health():
    return {"status": "ok", "version": "1.0.0"}
