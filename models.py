from sqlalchemy import Column, Integer, String, DateTime, Float, Text
from sqlalchemy.sql import func
from database import Base


# ---------------------------------------------------------------------------
# SecurityEvent — one row per suspicious event detected in a log file
# ---------------------------------------------------------------------------
# Each time the pipeline finds a brute-force attempt or a suspicious IP,
# it creates one SecurityEvent record and stores it here.

class SecurityEvent(Base):
    __tablename__ = "security_events"

    # Primary key — auto-incremented by SQLite
    id = Column(Integer, primary_key=True, index=True)

    # Which upload session produced this event.
    # All events from the same uploaded file share the same upload_id so we
    # can group or filter them later.
    upload_id = Column(String, index=True, nullable=False)

    # The IP address that triggered the event (e.g. "192.168.1.105")
    ip_address = Column(String, nullable=False)

    # Category of the detected threat:
    # "brute_force" | "suspicious_ip"
    event_type = Column(String, nullable=False)

    # Human-readable description of exactly what was flagged
    # e.g. "15 failed login attempts from 192.168.1.105"
    description = Column(Text, nullable=False)

    # Numeric score produced by the risk scorer (0.0 – 10.0)
    risk_score = Column(Float, nullable=False)

    # Categorical label derived from risk_score: "Low" | "Medium" | "High"
    risk_level = Column(String, nullable=False, index=True)

    # How many log lines contributed to this event
    # e.g. number of failed login attempts counted for this IP
    count = Column(Integer, nullable=False, default=0)

    # Wall-clock time when this record was inserted.
    # server_default=func.now() means the database sets this automatically —
    # we never have to pass it manually.
    detected_at = Column(DateTime, server_default=func.now(), nullable=False)


# ---------------------------------------------------------------------------
# UploadSummary — one row per uploaded file
# ---------------------------------------------------------------------------
# After the full pipeline finishes for a file, we write a single summary
# record so the dashboard can show per-upload statistics at a glance.

class UploadSummary(Base):
    __tablename__ = "upload_summaries"

    id = Column(Integer, primary_key=True, index=True)

    # Unique identifier for this upload (we generate a UUID in main.py)
    upload_id = Column(String, unique=True, index=True, nullable=False)

    # Original filename the user uploaded (e.g. "auth.log")
    filename = Column(String, nullable=False)

    # Total number of lines successfully parsed from the file
    total_lines_parsed = Column(Integer, nullable=False, default=0)

    # Total number of security events detected across all detectors
    total_events_detected = Column(Integer, nullable=False, default=0)

    # Breakdown counts by risk level
    high_count   = Column(Integer, nullable=False, default=0)
    medium_count = Column(Integer, nullable=False, default=0)
    low_count    = Column(Integer, nullable=False, default=0)

    # Timestamp of when the upload was processed
    uploaded_at = Column(DateTime, server_default=func.now(), nullable=False)
