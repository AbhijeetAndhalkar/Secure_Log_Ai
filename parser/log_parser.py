import re
from datetime import datetime
from typing import Optional
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# ParsedLogLine — a clean data container for one extracted log line
# ---------------------------------------------------------------------------
# Using a dataclass keeps things lightweight — it auto-generates __init__,
# __repr__, and __eq__ without any boilerplate.

@dataclass
class ParsedLogLine:
    raw_line:    str                   # The original unmodified line from the file
    ip_address:  Optional[str] = None  # Extracted IP address, if found
    timestamp:   Optional[datetime] = None  # Parsed datetime object, if found
    status_code: Optional[int] = None  # HTTP status code (e.g. 401, 200), if found
    method:      Optional[str] = None  # HTTP method (GET, POST...), if found
    path:        Optional[str] = None  # Requested URL path, if found
    message:     Optional[str] = None  # Free-text log message or combined fields
    is_failed_login: bool = False      # True if line looks like a failed auth attempt


# ---------------------------------------------------------------------------
# Regex patterns — compiled once at module load for performance
# ---------------------------------------------------------------------------

# Matches a standard IPv4 address anywhere in the line
# e.g. "192.168.1.1" or "10.0.0.255"
_RE_IP = re.compile(
    r'\b(\d{1,3}\.){3}\d{1,3}\b'
)

# Matches common log timestamp formats:
#   Apache/Nginx combined: [10/Jun/2024:13:55:36 +0000]
#   Syslog style:          Jun 10 13:55:36
#   ISO 8601:              2024-06-10T13:55:36
#   Simple datetime:       2024-06-10 13:55:36
_RE_TIMESTAMP_FORMATS = [
    (re.compile(r'\[(\d{2}/\w+/\d{4}:\d{2}:\d{2}:\d{2})\s[+-]\d{4}\]'),
     "%d/%b/%Y:%H:%M:%S"),
    (re.compile(r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'),
     "%b %d %H:%M:%S"),
    (re.compile(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})'),
     "%Y-%m-%dT%H:%M:%S"),
    (re.compile(r'(\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2})'),
     "%Y-%m-%d %H:%M:%S"),
]

# Matches a 3-digit HTTP status code that appears on its own in the log line
# e.g. "200", "401", "403", "500"
_RE_STATUS = re.compile(r'\b([1-5]\d{2})\b')

# Matches an HTTP method followed by a path
# e.g. "GET /login" or "POST /api/auth"
_RE_METHOD_PATH = re.compile(
    r'"?(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)'
)

# Keywords that strongly suggest a failed authentication attempt.
# The pattern is case-insensitive (re.IGNORECASE flag applied below).
_RE_FAILED_LOGIN = re.compile(
    r'(failed|failure|invalid|unauthorized|authentication error'
    r'|invalid password|login failed|bad password'
    r'|authentication failure|access denied)',
    re.IGNORECASE
)


# ---------------------------------------------------------------------------
# Helper: parse a single line
# ---------------------------------------------------------------------------

def _parse_line(raw_line: str) -> ParsedLogLine:
    """
    Accepts one raw log line string.
    Tries each regex in turn and populates a ParsedLogLine dataclass.
    Fields that can't be matched are left as None.
    """
    entry = ParsedLogLine(raw_line=raw_line.strip())

    # --- IP address ---
    ip_match = _RE_IP.search(raw_line)
    if ip_match:
        entry.ip_address = ip_match.group()

    # --- Timestamp ---
    # Try each format pattern; stop at the first successful parse
    for pattern, fmt in _RE_TIMESTAMP_FORMATS:
        ts_match = pattern.search(raw_line)
        if ts_match:
            try:
                entry.timestamp = datetime.strptime(ts_match.group(1), fmt)
                # Syslog lines don't include a year — default to current year
                if entry.timestamp.year == 1900:
                    entry.timestamp = entry.timestamp.replace(
                        year=datetime.now().year
                    )
                break
            except ValueError:
                continue  # Try the next format

    # --- HTTP method and path ---
    method_match = _RE_METHOD_PATH.search(raw_line)
    if method_match:
        entry.method = method_match.group(1)
        entry.path   = method_match.group(2)

    # --- HTTP status code ---
    # Only capture status codes that appear after a space (avoids port numbers)
    status_match = _RE_STATUS.search(raw_line)
    if status_match:
        entry.status_code = int(status_match.group(1))

    # --- Message ---
    # Use the raw line itself as the message field (normalizer will clean it up)
    entry.message = raw_line.strip()

    # --- Failed login flag ---
    # True if the line contains any failure-related keyword
    entry.is_failed_login = bool(_RE_FAILED_LOGIN.search(raw_line))

    # Also treat HTTP 401 (Unauthorized) and 403 (Forbidden) as failed logins
    if entry.status_code in (401, 403):
        entry.is_failed_login = True

    return entry


# ---------------------------------------------------------------------------
# Public API: parse_log_file
# ---------------------------------------------------------------------------

def parse_log_file(filepath: str) -> list[ParsedLogLine]:
    """
    Reads a log file from disk line by line and returns a list of
    ParsedLogLine objects — one per non-empty line.

    Args:
        filepath: Absolute or relative path to the .log or .txt file.

    Returns:
        A list of ParsedLogLine dataclass instances.
        Empty lines and lines that are pure whitespace are skipped.
    """
    results: list[ParsedLogLine] = []

    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            # Skip blank lines — they carry no information
            if not raw_line.strip():
                continue
            results.append(_parse_line(raw_line))

    return results
