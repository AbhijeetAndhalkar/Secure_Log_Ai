from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import Literal

from database import get_db
from models import SecurityEvent, UploadSummary
from schemas import SecurityEventResponse, UploadSummaryResponse


# ---------------------------------------------------------------------------
# Router setup
# ---------------------------------------------------------------------------
# APIRouter is FastAPI's way of grouping related routes into a module.
# The prefix "/api" means all routes here are accessible at /api/events, etc.
# The tag "Events & Summary" groups them together in the auto-generated
# API docs at http://localhost:8000/docs.

router = APIRouter(
    prefix="/api",
    tags=["Events & Summary"],
)


# ---------------------------------------------------------------------------
# GET /api/events
# ---------------------------------------------------------------------------

@router.get(
    "/events",
    response_model=list[SecurityEventResponse],
    summary="Get all security events",
    description=(
        "Returns all detected security events stored in the database, "
        "ordered newest first. Use `limit` and `offset` for pagination."
    ),
)
def get_all_events(
    limit:  int = Query(default=100, ge=1, le=1000,
                        description="Maximum number of events to return (1–1000)"),
    offset: int = Query(default=0,   ge=0,
                        description="Number of events to skip (for pagination)"),
    db: Session = Depends(get_db),
):
    """
    Fetches all SecurityEvent rows from the database.

    - Ordered by `detected_at` descending — newest events appear first.
    - Supports pagination via `limit` and `offset` query parameters.
    - Example: GET /api/events?limit=20&offset=40 → events 41–60
    """
    events = (
        db.query(SecurityEvent)
        .order_by(desc(SecurityEvent.detected_at))
        .offset(offset)
        .limit(limit)
        .all()
    )
    return events


# ---------------------------------------------------------------------------
# GET /api/events/{risk_level}
# ---------------------------------------------------------------------------

@router.get(
    "/events/{risk_level}",
    response_model=list[SecurityEventResponse],
    summary="Get events filtered by risk level",
    description=(
        "Returns security events filtered to a specific risk level. "
        "Valid values: `Low`, `Medium`, `High` (case-sensitive)."
    ),
)
def get_events_by_risk(
    risk_level: Literal["Low", "Medium", "High"],
    limit:  int = Query(default=100, ge=1, le=1000,
                        description="Maximum number of events to return"),
    offset: int = Query(default=0,   ge=0,
                        description="Number of events to skip"),
    db: Session = Depends(get_db),
):
    """
    Fetches SecurityEvent rows filtered by `risk_level`.

    FastAPI uses `Literal["Low", "Medium", "High"]` to:
      - Validate the path parameter automatically
      - Show valid values in the interactive API docs
      - Return a 422 Unprocessable Entity if an invalid value is passed
        (no manual if/else checking needed)

    Example: GET /api/events/High → only High-risk events
    """
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.risk_level == risk_level)
        .order_by(desc(SecurityEvent.detected_at))
        .offset(offset)
        .limit(limit)
        .all()
    )

    if not events:
        # Return an empty list rather than a 404 — no events of this level
        # is a valid state, not an error.
        return []

    return events


# ---------------------------------------------------------------------------
# GET /api/summary
# ---------------------------------------------------------------------------

@router.get(
    "/summary",
    response_model=list[UploadSummaryResponse],
    summary="Get per-upload summaries",
    description=(
        "Returns one summary record per uploaded log file, "
        "ordered by most recent upload first."
    ),
)
def get_summaries(
    limit:  int = Query(default=50, ge=1, le=200,
                        description="Maximum number of summaries to return"),
    offset: int = Query(default=0,  ge=0,
                        description="Number of summaries to skip"),
    db: Session = Depends(get_db),
):
    """
    Fetches UploadSummary rows — one per log file that was processed.

    Each summary includes:
      - Original filename
      - Total lines parsed
      - Total events detected
      - Breakdown by risk level (high_count, medium_count, low_count)
      - Timestamp of the upload
    """
    summaries = (
        db.query(UploadSummary)
        .order_by(desc(UploadSummary.uploaded_at))
        .offset(offset)
        .limit(limit)
        .all()
    )
    return summaries


# ---------------------------------------------------------------------------
# GET /api/summary/{upload_id}
# ---------------------------------------------------------------------------

@router.get(
    "/summary/{upload_id}",
    response_model=UploadSummaryResponse,
    summary="Get summary for a specific upload",
    description="Returns the summary for a single upload identified by its UUID.",
)
def get_summary_by_id(
    upload_id: str,
    db: Session = Depends(get_db),
):
    """
    Fetches the UploadSummary for one specific upload_id.

    Returns 404 if the upload_id does not exist in the database.
    This allows the dashboard to look up a specific upload's stats
    immediately after the POST /upload call returns the upload_id.
    """
    summary = (
        db.query(UploadSummary)
        .filter(UploadSummary.upload_id == upload_id)
        .first()
    )
    if not summary:
        raise HTTPException(
            status_code=404,
            detail=f"No summary found for upload_id '{upload_id}'",
        )
    return summary


# ---------------------------------------------------------------------------
# GET /api/stats
# ---------------------------------------------------------------------------

@router.get(
    "/stats",
    summary="Get global statistics",
    description="Returns high-level counts across all events in the database.",
)
def get_stats(db: Session = Depends(get_db)):
    """
    Returns a quick statistics snapshot for the dashboard header cards:
      - total_events: all security events ever recorded
      - high / medium / low: counts by risk level
      - total_uploads: number of log files processed

    Uses SQLAlchemy's .count() which translates to a fast SQL COUNT(*) —
    no rows are loaded into memory.
    """
    total_events  = db.query(SecurityEvent).count()
    high_count    = db.query(SecurityEvent).filter(SecurityEvent.risk_level == "High").count()
    medium_count  = db.query(SecurityEvent).filter(SecurityEvent.risk_level == "Medium").count()
    low_count     = db.query(SecurityEvent).filter(SecurityEvent.risk_level == "Low").count()
    total_uploads = db.query(UploadSummary).count()

    return {
        "total_events":  total_events,
        "high_count":    high_count,
        "medium_count":  medium_count,
        "low_count":     low_count,
        "total_uploads": total_uploads,
    }
