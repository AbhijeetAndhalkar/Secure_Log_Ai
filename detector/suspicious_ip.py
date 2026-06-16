from collections import defaultdict
from dataclasses import dataclass, field
from parser.normalizer import NormalizedLogLine


# ---------------------------------------------------------------------------
# Thresholds — tune these to control detector sensitivity
# ---------------------------------------------------------------------------

# An IP that makes more than this many total requests is considered suspicious.
# High request volume from a single IP can indicate scanning, scraping,
# DDoS participation, or automated probing.
SUSPICIOUS_REQUEST_THRESHOLD = 100

# If an IP generates more than this many requests, it escalates to HIGH risk.
HIGH_VOLUME_THRESHOLD = 500

# If an error rate (4xx + 5xx responses / total requests) exceeds this
# percentage for an IP with significant traffic, it gets flagged.
# e.g. 0.6 = 60% of requests returned errors
ERROR_RATE_THRESHOLD = 0.6

# Minimum requests before we bother calculating error rate.
# Avoids flagging an IP that made just 2 requests and got 1 error (50% rate).
MIN_REQUESTS_FOR_ERROR_RATE = 20


# ---------------------------------------------------------------------------
# SuspiciousIPResult — one result per flagged IP
# ---------------------------------------------------------------------------

@dataclass
class SuspiciousIPResult:
    """
    Represents a single suspicious-IP detection finding.
    One of these is produced for every IP that crosses any detection threshold.
    """
    ip_address:    str         # The offending IP
    total_requests: int        # Total log lines attributed to this IP
    error_count:   int         # How many lines had a 4xx or 5xx status
    error_rate:    float       # error_count / total_requests (0.0 – 1.0)
    reasons:       list[str] = field(default_factory=list)  # Why it was flagged
    description:   str = ""    # Human-readable summary (built after init)

    def build_description(self) -> None:
        """
        Constructs the human-readable description from the reasons list.
        Called after all reasons have been collected.
        """
        reasons_str = "; ".join(self.reasons)
        self.description = (
            f"Suspicious activity from {self.ip_address}: "
            f"{self.total_requests} total requests, "
            f"{self.error_count} errors "
            f"({self.error_rate:.0%} error rate). "
            f"Flags: {reasons_str}."
        )


# ---------------------------------------------------------------------------
# detect_suspicious_ips — the main detection function
# ---------------------------------------------------------------------------

def detect_suspicious_ips(
    entries: list[NormalizedLogLine],
    request_threshold: int = SUSPICIOUS_REQUEST_THRESHOLD,
    high_volume_threshold: int = HIGH_VOLUME_THRESHOLD,
    error_rate_threshold: float = ERROR_RATE_THRESHOLD,
    min_requests_for_error_rate: int = MIN_REQUESTS_FOR_ERROR_RATE,
) -> list[SuspiciousIPResult]:
    """
    Scans normalized log entries and identifies IP addresses exhibiting
    suspicious behaviour based on two independent signals:

      1. HIGH VOLUME — total request count far exceeds normal usage
         (could indicate scanning, scraping, or DDoS participation)

      2. HIGH ERROR RATE — a large proportion of their requests return
         4xx/5xx responses (could indicate probing, path traversal,
         or fuzzing attempts)

    An IP only needs to trigger ONE of these signals to be flagged.

    Args:
        entries:                   Normalized log entries from the normalizer.
        request_threshold:         Min total requests to be considered suspicious.
        high_volume_threshold:     Min requests to be considered HIGH volume.
        error_rate_threshold:      Min error rate (0–1) to flag.
        min_requests_for_error_rate: Min requests before error rate is computed.

    Returns:
        A list of SuspiciousIPResult objects sorted by total_requests descending.
    """

    # Step 1 — Aggregate stats per IP
    # For each IP we track: total requests, and how many returned errors
    total_requests: dict[str, int] = defaultdict(int)
    error_counts:   dict[str, int] = defaultdict(int)

    for entry in entries:
        if not entry.ip_address:
            continue

        total_requests[entry.ip_address] += 1

        # Count 4xx and 5xx responses as errors
        if entry.status_code and entry.status_code >= 400:
            error_counts[entry.ip_address] += 1

    # Step 2 — Evaluate each IP against detection rules
    results: list[SuspiciousIPResult] = []

    for ip, req_count in total_requests.items():
        reasons: list[str] = []

        # --- Signal 1: High total request volume ---
        if req_count >= request_threshold:
            if req_count >= high_volume_threshold:
                reasons.append(
                    f"extremely high request volume ({req_count} requests, "
                    f"threshold: {high_volume_threshold})"
                )
            else:
                reasons.append(
                    f"high request volume ({req_count} requests, "
                    f"threshold: {request_threshold})"
                )

        # --- Signal 2: High error rate ---
        err_count = error_counts.get(ip, 0)
        if req_count >= min_requests_for_error_rate:
            rate = err_count / req_count
            if rate >= error_rate_threshold:
                reasons.append(
                    f"high error rate ({rate:.0%} of requests failed, "
                    f"threshold: {error_rate_threshold:.0%})"
                )
        else:
            rate = err_count / req_count if req_count > 0 else 0.0

        # Only flag IPs that triggered at least one signal
        if not reasons:
            continue

        result = SuspiciousIPResult(
            ip_address=ip,
            total_requests=req_count,
            error_count=err_count,
            error_rate=rate,
            reasons=reasons,
        )
        result.build_description()
        results.append(result)

    # Step 3 — Sort by total requests descending (busiest IPs first)
    results.sort(key=lambda r: r.total_requests, reverse=True)

    return results
