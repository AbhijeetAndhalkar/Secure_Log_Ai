import uuid
import os
import shutil
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.orm import Session

from database import engine, get_db, Base
from models import SecurityEvent, UploadSummary
from schemas import UploadResponse, ErrorResponse
from routers.events import router as events_router

from parser.log_parser import parse_log_file
from parser.normalizer import normalize_entries
from detector.brute_force import detect_brute_force
from detector.suspicious_ip import detect_suspicious_ips
from scorer.risk_scorer import score_all


# ---------------------------------------------------------------------------
# App initialisation
# ---------------------------------------------------------------------------

# Create all database tables defined in models.py if they don't already exist.
# This runs once at startup — safe to call every time (it's idempotent).
Base.metadata.create_all(bind=engine)

# Temporary folder where uploaded log files are saved before processing.
# We keep it inside the project so it works on any OS without special permissions.
UPLOAD_DIR = Path("./uploads")
UPLOAD_DIR.mkdir(exist_ok=True)

app = FastAPI(
    title="SecureLog AI",
    description=(
        "A security log analyzer that detects brute-force attacks, "
        "suspicious IP activity, and assigns risk scores to each threat."
    ),
    version="1.0.0",
)

# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------

# Mount all /api/events and /api/summary routes from the events router.
app.include_router(events_router)

# ---------------------------------------------------------------------------
# Static files — serves the dashboard HTML
# ---------------------------------------------------------------------------

# Mount the static/ directory so FastAPI serves index.html and any future
# CSS/JS files directly without routing them through Python.
app.mount("/static", StaticFiles(directory="static"), name="static")


# ---------------------------------------------------------------------------
# POST /upload — the core pipeline route
# ---------------------------------------------------------------------------

@app.post(
    "/upload",
    response_model=UploadResponse,
    responses={400: {"model": ErrorResponse}},
    summary="Upload a log file for analysis",
    tags=["Upload"],
)
async def upload_log_file(
    file: UploadFile = File(..., description="A .log or .txt system log file"),
    db:   Session    = Depends(get_db),
):
    """
    Accepts a log file upload and runs the full analysis pipeline:

      1. Validate file type (.log or .txt only)
      2. Save the file to the uploads/ temp directory
      3. Parse every line with log_parser
      4. Normalize / validate with normalizer
      5. Run brute-force detector
      6. Run suspicious-IP detector
      7. Score all findings with risk_scorer
      8. Persist SecurityEvent rows to the database
      9. Persist an UploadSummary row to the database
     10. Clean up the temp file
     11. Return UploadResponse to the client

    Each upload gets a unique UUID so events from different uploads
    can be distinguished in the database.
    """

    # ------------------------------------------------------------------
    # Step 1 — Validate file extension
    # ------------------------------------------------------------------
    filename = file.filename or "unknown.log"
    suffix   = Path(filename).suffix.lower()

    if suffix not in (".log", ".txt"):
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{suffix}'. Only .log and .txt files are accepted.",
        )

    # ------------------------------------------------------------------
    # Step 2 — Save uploaded file to disk temporarily
    # ------------------------------------------------------------------
    # We give it a unique name so concurrent uploads don't overwrite each other.
    upload_id   = str(uuid.uuid4())
    temp_path   = UPLOAD_DIR / f"{upload_id}{suffix}"

    try:
        with open(temp_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to save uploaded file: {exc}",
        )

    # ------------------------------------------------------------------
    # Steps 3–4 — Parse and normalise
    # ------------------------------------------------------------------
    try:
        parsed_lines     = parse_log_file(str(temp_path))
        normalized_lines = normalize_entries(parsed_lines)
    except Exception as exc:
        _cleanup(temp_path)
        raise HTTPException(
            status_code=500,
            detail=f"Log parsing failed: {exc}",
        )

    total_lines_parsed = len(parsed_lines)

    # ------------------------------------------------------------------
    # Steps 5–6 — Run detectors
    # ------------------------------------------------------------------
    brute_force_results  = detect_brute_force(normalized_lines)
    suspicious_ip_results = detect_suspicious_ips(normalized_lines)

    # ------------------------------------------------------------------
    # Step 7 — Score all findings
    # ------------------------------------------------------------------
    scored_events = score_all(brute_force_results, suspicious_ip_results)

    # ------------------------------------------------------------------
    # Step 8 — Persist SecurityEvent rows
    # ------------------------------------------------------------------
    high_count = medium_count = low_count = 0

    for event in scored_events:
        db_event = SecurityEvent(
            upload_id=upload_id,
            ip_address=event.ip_address,
            event_type=event.event_type,
            description=event.description,
            risk_score=event.risk_score,
            risk_level=event.risk_level,
            count=event.count,
        )
        db.add(db_event)

        # Tally risk level counts for the summary
        if event.risk_level == "High":
            high_count += 1
        elif event.risk_level == "Medium":
            medium_count += 1
        else:
            low_count += 1

    # ------------------------------------------------------------------
    # Step 9 — Persist UploadSummary row
    # ------------------------------------------------------------------
    summary = UploadSummary(
        upload_id=upload_id,
        filename=filename,
        total_lines_parsed=total_lines_parsed,
        total_events_detected=len(scored_events),
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
    )
    db.add(summary)

    # Commit both the events and the summary in one transaction.
    # If anything fails here, both are rolled back — no partial writes.
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        _cleanup(temp_path)
        raise HTTPException(
            status_code=500,
            detail=f"Database write failed: {exc}",
        )

    # ------------------------------------------------------------------
    # Step 10 — Clean up temp file
    # ------------------------------------------------------------------
    _cleanup(temp_path)

    # ------------------------------------------------------------------
    # Step 11 — Return response
    # ------------------------------------------------------------------
    return UploadResponse(
        status="success",
        upload_id=upload_id,
        message=(
            f"Analysed '{filename}': {total_lines_parsed} lines parsed, "
            f"{len(scored_events)} security event(s) detected."
        ),
        events_detected=len(scored_events),
    )


# ---------------------------------------------------------------------------
# DELETE /clear — clear all data
# ---------------------------------------------------------------------------

@app.delete("/clear", tags=["System"], summary="Clear all data")
def clear_all_data(db: Session = Depends(get_db)):
    db.query(SecurityEvent).delete()
    db.query(UploadSummary).delete()
    db.commit()
    return {"message": "All data cleared"}


# ---------------------------------------------------------------------------
# GET / — serve the dashboard
# ---------------------------------------------------------------------------

@app.get("/", include_in_schema=False)
async def serve_dashboard():
    """
    Serves the static dashboard HTML file at the root URL.
    `include_in_schema=False` hides this route from the API docs — it's
    a UI route, not an API endpoint.
    """
    dashboard_path = Path("static/index.html")
    if not dashboard_path.exists():
        raise HTTPException(status_code=404, detail="Dashboard not found.")
    return FileResponse(str(dashboard_path))


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get("/health", tags=["System"], summary="Health check")
async def health_check():
    """Simple liveness check — returns OK if the server is running."""
    return {"status": "ok", "service": "SecureLog AI"}


# ---------------------------------------------------------------------------
# Private helper
# ---------------------------------------------------------------------------

def _cleanup(path: Path) -> None:
    """Silently removes a temporary file — ignores errors if already gone."""
    try:
        path.unlink(missing_ok=True)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Entry point — run with: python main.py
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="127.0.0.1",
        port=8000,
        reload=True,   # Auto-reload on file changes during development
    )
