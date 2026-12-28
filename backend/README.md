# CircuitSleuth Backend (Role 2 — AI Workflow & Engineering Pipeline)

Modular FastAPI backend implementing CircuitSleuth's 4-stage hardware debugging pipeline on `http://127.0.0.1:8000` (matching `frontend/src/services/apiClient.ts` and `frontend/src/types/diagnosis.ts`):

1. **Step A — Structured Input & Deterministic Analyzers (`analyzers/`, `engineering/`, `context/`)**:
   - Stage 0 static credential redaction (`redactor.py`)
   - Firmware parsing & unit validation (`code_analyzer.py`, `units.py`)
   - Hardware Netlist / EDA topology parsing (`circuit_analyzer.py`)
   - Oscilloscope CSV / waveform rise-time & I2C 9th-bit ACK/NACK decoding (`measurement_analyzer.py`)
   - Deterministic physics & solvers (`physics.py`, `i2c_solver.py`, `domain_solvers.py`) for Zone A (I2C), Zone B (Pin Mapping / ESP32 GPIO34–39 Input-only), Zone C (CAN 120 Ω), and Zone D (MOSFET `V_GS` / `P_cond`)
2. **Step B — Lightweight Official Datasheet RAG (`knowledge/retriever.py`, `knowledge/build_index.py`)**:
   - Ranked lookup over curated official datasheet excerpts (with `source_tier="official_datasheet"` and exact page references: BME280 p.32, UM10204 p.48, ESP32-WROOM-32 p.10, SN65HVD230 p.18, IRF540N p.2, AO3400A p.1)
   - Ready for page-level PDF indexing via `python knowledge/build_index.py` once raw official PDFs are placed in `knowledge/datasheets/`
3. **Step C — Dynamic Prompt Assembly + Constrained LLM Client (`ai/llm_client.py`, `ai/prompts/diagnosis.md`)**:
   - Combines schema-validated allowlisted de-identified structured input + RAG chunks + native electronics reasoning instructions
   - Optional Gemini / OpenAI REST API via environment variables (`CIRCUITSLEUTH_API_KEY`); automatically falls back to deterministic offline synthesis when offline, unconfigured, oversized (>128 KiB), or timed out (5.5s, staying within frontend's 8s budget)
4. **Step D — Strict Output Validator (`ai/output_validator.py`)**:
   - Enforces `DiagnosisReport` schema, verifies every cited `evidence_ids` exists, prevents contradictions against deterministic `FAIL`/`MISMATCH` findings, and enforces hardware safety gates

## Quick Start

```powershell
# 1. Create and activate local virtual environment
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Run API server on http://127.0.0.1:8000 (Swagger docs at /docs)
uvicorn main:app --host 127.0.0.1 --port 8000 --reload

# 3. Optional: enable live Gemini / OpenAI API (keep keys in env vars only, never commit!)
$env:CIRCUITSLEUTH_LLM_PROVIDER = "gemini"
$env:CIRCUITSLEUTH_API_KEY = "<YOUR_API_KEY>"
$env:CIRCUITSLEUTH_USE_LIVE_LLM = "true"
uvicorn main:app --host 127.0.0.1 --port 8000

# 4. Run zero-LLM test suite
pytest -v
```

## API Endpoints
- `GET /health` — Server and LLM runtime readiness check
- `POST /api/projects` — Layer 1 intake (code + symptom)
- `POST /api/projects/{project_id}/evidence` — Layer 2 / 3 progressive evidence patch (supports both `application/json` and `multipart/form-data` uploads for QA answers, netlist/hardware files, manual measurements, and waveform CSV / summary)
- `POST /api/projects/{project_id}/analyze` — Run full 4-stage pipeline and return `DiagnosisReport`
- `GET /api/projects/{project_id}/waveform?max_points=1000` — Downsampled waveform points & fault annotations
- `GET /api/projects/{project_id}/pipeline-debug` — Inspect assembled de-identified input, RAG hits, Prompt, and validator status
- `GET /api/demo/presets` — Built-in demo presets (Zone A I2C, Zone B PinMap, Zone C CAN, Zone D MOSFET)
