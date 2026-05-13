from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from ..db.database import init_db
from .routes.alerts import router as alerts_router
from .routes.ingest import router as ingest_router
from .routes.stats import router as stats_router

app = FastAPI(
    title="LogSentinel",
    version="1.0.0",
    description=(
        "Real-time security log analysis & threat detection. "
        "Combines rule-based detection (Sigma-style YAML rules) with "
        "unsupervised ML anomaly detection and MITRE ATT&CK mapping."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

init_db()

app.include_router(ingest_router, prefix="/api")
app.include_router(alerts_router, prefix="/api")
app.include_router(stats_router, prefix="/api")

_frontend = Path(__file__).parent.parent.parent / "frontend"
if (_frontend / "static").exists():
    app.mount("/static", StaticFiles(directory=str(_frontend / "static")), name="static")


@app.get("/", include_in_schema=False)
async def serve_dashboard():
    return FileResponse(str(_frontend / "index.html"))


@app.get("/health", tags=["health"])
async def health():
    return {"status": "ok", "service": "LogSentinel"}
