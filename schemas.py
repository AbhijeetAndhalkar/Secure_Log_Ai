# pyrefly: ignore [missing-import]
from pydantic import BaseModel, Field
from datetime import datetime
from typing import Optional


# ---------------------------------------------------------------------------
# SecurityEvent schemas
# ---------------------------------------------------------------------------

class SecurityEventBase(BaseModel):
    """
    Fields shared between creating and reading a SecurityEvent.
    This is the common foundation — other schemas build on top of it.
    """
    ip_address:  str
    event_type:  str
    description: str
    risk_score:  float
    risk_level:  str
    count:       int


class SecurityEventCreate(SecurityEventBase):
    """
    Schema used internally when the pipeline saves a new event to the DB.
    Extends the base with upload_id, which is generated at upload time.
    This schema is NOT exposed to the API user — it's for internal use only.
    """
    upload_id: str


class SecurityEventResponse(SecurityEventBase):
    """
    Schema returned to the client in GET /events responses.
    Includes all base fields PLUS the auto-generated id, upload_id,
    and the detected_at timestamp written by the database.
    """
    id:          int
    upload_id:   str
    detected_at: datetime

    # model_config tells Pydantic to read data from SQLAlchemy ORM objects
    # (which have attributes) rather than expecting plain dicts.
    # Without this, Pydantic would fail to serialize SQLAlchemy model instances.
    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# UploadSummary schemas
# ---------------------------------------------------------------------------

class UploadSummaryBase(BaseModel):
    """
    Core fields that describe a completed log file upload.
    """
    filename:              str
    total_lines_parsed:    int
    total_events_detected: int
    high_count:            int
    medium_count:          int
    low_count:             int


class UploadSummaryResponse(UploadSummaryBase):
    """
    Schema returned to the client in GET /summary responses.
    Adds the upload_id and uploaded_at timestamp on top of the base.
    """
    upload_id:   str
    uploaded_at: datetime

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# Upload response schema
# ---------------------------------------------------------------------------

class UploadResponse(BaseModel):
    """
    Immediate response returned right after POST /upload completes.
    Tells the client:
      - whether the upload succeeded
      - the unique upload_id (can be used to query events later)
      - a one-line message
      - how many events were detected in this upload
    """
    status:          str          # "success" or "error"
    upload_id:       str          # UUID identifying this upload session
    message:         str          # Human-readable result message
    events_detected: int = 0      # Total threats found; defaults to 0


# ---------------------------------------------------------------------------
# Generic error schema
# ---------------------------------------------------------------------------

class ErrorResponse(BaseModel):
    """
    Consistent error envelope returned when something goes wrong
    (e.g. unsupported file type, parse failure).
    """
    detail: str   # Plain-English description of the error
