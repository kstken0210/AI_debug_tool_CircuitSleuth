"""[B01] CircuitSleuth FastAPI Application Entrypoint (http://127.0.0.1:8000).

- ID: B01 | Job: Configure FastAPI app, explicit local CORS allowlist, /health, and mount /api/projects & /api/demo
- Depends on: B02 (api/projects), B03 (api/demo), B05 (context/store), B17 (ai/llm_client)
- Test: pytest tests/test_api.py -v
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

_BACKEND_DIR = Path(__file__).resolve().parent
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from ai.llm_client import get_llm_runtime_status  # noqa: E402
from api.demo import router as demo_router  # noqa: E402
from api.projects import build_projects_router  # noqa: E402
from context.store import ProjectStore  # noqa: E402

DEFAULT_CORS_ORIGINS = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
)


def _parse_cors_origins() -> list[str]:
    raw = (os.environ.get("CIRCUITSLEUTH_CORS_ORIGINS") or "").strip()
    if not raw:
        return list(DEFAULT_CORS_ORIGINS)
    origins = [o.strip() for o in raw.split(",") if o.strip() and o.strip() != "*"]
    return origins or list(DEFAULT_CORS_ORIGINS)


def create_app(state_file: Path | None = None) -> FastAPI:
    """Factory creating a cleanly isolated FastAPI application instance (test-friendly)."""
    app = FastAPI(
        title="CircuitSleuth AI Backend (Role 2)",
        version="0.1.0",
        description="Deterministic hardware analyzers + Official Datasheet RAG + Constrained LLM + Output Validator.",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_parse_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type"],
    )

    store = ProjectStore(state_file=state_file)
    app.state.store = store
    app.include_router(build_projects_router(store))
    app.include_router(demo_router)

    @app.get("/health", tags=["system"])
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "circuitsleuth-backend",
            "llm_runtime": get_llm_runtime_status(),
        }

    return app


app = create_app(state_file=_BACKEND_DIR / "data" / "projects.json")
