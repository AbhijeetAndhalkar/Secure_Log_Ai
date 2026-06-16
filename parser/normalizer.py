import re
from parser.log_parser import ParsedLogLine


# ---------------------------------------------------------------------------
# Private helpers — cleaning individual fields
# ---------------------------------------------------------------------------

def _clean_ip(ip: str | None) -> str | None:
    """
    Validates that the extracted IP is a real IPv4 address
    (each octet must be 0–255). Returns None if invalid.

    Why: regex alone can match "999.999.999.999" — this guard catches that.
    """
    if ip is None:
        return None
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    try:
        if all(0 <= int(p) <= 255 for p in parts):
            return ip
    except ValueError:
        pass
    return None


def _clean_status_code(code: int | None) -> int | None:
    """
    Confirms the status code is a legitimate HTTP code (100–599).
    Anything outside that range is likely a port number or other digit
    that the regex accidentally picked up.
    """
    if code is None:
        return None
    return code if 100 <= code <= 599 else None


def _clean_message(message: str | None) -> str | None:
    """
    Strips leading/trailing whitespace and collapses internal runs of
    multiple spaces or tabs into a single space.
    e.g. "  Failed   login   from  host  " → "Failed login from host"
    """
    if not message:
        return None
    cleaned = message.strip()
    cleaned = re.sub(r'[ \t]+', ' ', cleaned)  # collapse internal whitespace
    return cleaned if cleaned else None


def _normalize_event_type(entry: ParsedLogLine) -> str:
    """
    Derives a short, consistent event_type label from the log line content.
    This is later used by detectors to categorise events quickly.

    Priority order:
      1. Failed login → "failed_login"
      2. Server error (5xx) → "server_error"
      3. Client error (4xx, not 401/403) → "client_error"
      4. Successful request (2xx) → "success"
      5. Anything else → "unknown"
    """
    if entry.is_failed_login:
        return "failed_login"
    if entry.status_code:
        if 500 <= entry.status_code <= 599:
            return "server_error"
        if 400 <= entry.status_code <= 499:
            return "client_error"
        if 200 <= entry.status_code <= 299:
            return "success"
    return "unknown"


# ---------------------------------------------------------------------------
# NormalizedLogLine — the clean, standardised output of this module
# ---------------------------------------------------------------------------

class NormalizedLogLine:
    """
    A fully validated and standardised version of a ParsedLogLine.
    Fields that failed validation are set to safe defaults (None or "unknown").
    This is the object that detectors and the risk scorer consume.
    """

    __slots__ = (
        "raw_line",
        "ip_address",
        "timestamp",
        "status_code",
        "method",
        "path",
        "message",
        "is_failed_login",
        "event_type",
    )

    def __init__(self, parsed: ParsedLogLine):
        self.raw_line        = parsed.raw_line
        self.ip_address      = _clean_ip(parsed.ip_address)
        self.timestamp       = parsed.timestamp          # Already a datetime or None
        self.status_code     = _clean_status_code(parsed.status_code)
        self.method          = (parsed.method or "").upper() or None
        self.path            = parsed.path
        self.message         = _clean_message(parsed.message)
        self.is_failed_login = parsed.is_failed_login
        self.event_type      = _normalize_event_type(parsed)

    def __repr__(self) -> str:
        return (
            f"NormalizedLogLine(ip={self.ip_address!r}, "
            f"status={self.status_code}, "
            f"event_type={self.event_type!r}, "
            f"failed_login={self.is_failed_login})"
        )


# ---------------------------------------------------------------------------
# Public API: normalize_entries
# ---------------------------------------------------------------------------

def normalize_entries(parsed_lines: list[ParsedLogLine]) -> list[NormalizedLogLine]:
    """
    Takes the raw output from parse_log_file() and returns a cleaned,
    validated list of NormalizedLogLine objects.

    Filtering rules:
      - Lines with no IP address are discarded — detectors need an IP to work.
      - Lines where cleaning invalidated the IP (e.g. octets > 255) are dropped.

    Args:
        parsed_lines: List of ParsedLogLine objects from log_parser.parse_log_file()

    Returns:
        List of NormalizedLogLine objects, ready for the detector modules.
    """
    normalized: list[NormalizedLogLine] = []

    for parsed in parsed_lines:
        entry = NormalizedLogLine(parsed)

        # Discard lines with no usable IP — detectors cannot process them
        if entry.ip_address is None:
            continue

        normalized.append(entry)

    return normalized
