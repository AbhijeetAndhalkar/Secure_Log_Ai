from collections import defaultdict
from dataclasses import dataclass
from parser.normalizer import NormalizedLogLine


# ---------------------------------------------------------------------------
# Thresholds — tune these to control detector sensitivity
# ---------------------------------------------------------------------------

# An IP that exceeds this many failed login attempts is flagged as brute force.
# 5 is a reasonable default: genuine users rarely fail login more than 2–3 times.
BRUTE_FORCE_THRESHOLD = 5

# An IP with this many or more failed attempts is considered HIGH risk.
# Below BRUTE_FORCE_THRESHOLD → not flagged at all.
# Between threshold and HIGH_THRESHOLD → MEDIUM risk.
HIGH_RISK_THRESHOLD = 20


# ---------------------------------------------------------------------------
# BruteForceResult — one result per flagged IP
# ---------------------------------------------------------------------------

@dataclass
class BruteForceResult:
    """
    Represents a single brute-force detection finding.
    One of these is produced for every IP that crosses the threshold.
    """
    ip_address:  str    # The offending IP
    fail_count:  int    # Total failed login attempts counted for this IP
    description: str    # Human-readable summary of the finding


# ---------------------------------------------------------------------------
# detect_brute_force — the main detection function
# ---------------------------------------------------------------------------

def detect_brute_force(
    entries: list[NormalizedLogLine],
    threshold: int = BRUTE_FORCE_THRESHOLD,
) -> list[BruteForceResult]:
    """
    Scans normalized log entries and identifies IP addresses that have
    made an unusually high number of failed login attempts — a classic
    sign of a brute-force or credential-stuffing attack.

    Algorithm:
      1. Walk every log line that is marked as a failed login.
      2. Count occurrences per IP using a dict (O(n) time, O(k) space
         where k = number of unique IPs).
      3. Any IP whose count exceeds `threshold` is flagged.
      4. Return one BruteForceResult per flagged IP, sorted descending
         by fail count (worst offenders first).

    Args:
        entries:   List of NormalizedLogLine objects from the normalizer.
        threshold: Minimum number of failed attempts before an IP is flagged.
                   Defaults to BRUTE_FORCE_THRESHOLD (5).

    Returns:
        A list of BruteForceResult objects — one per suspicious IP.
        Returns an empty list if no brute-force activity is detected.
    """

    # Step 1 — Count failed login attempts per IP
    # defaultdict(int) means we never have to check "is this key present?"
    # before incrementing — missing keys start at 0 automatically.
    fail_counts: dict[str, int] = defaultdict(int)

    for entry in entries:
        if entry.is_failed_login and entry.ip_address:
            fail_counts[entry.ip_address] += 1

    # Step 2 — Flag IPs that exceed the threshold
    results: list[BruteForceResult] = []

    for ip, count in fail_counts.items():
        if count >= threshold:
            description = (
                f"{count} failed login attempt{'s' if count != 1 else ''} "
                f"detected from {ip} "
                f"(threshold: {threshold})"
            )
            results.append(
                BruteForceResult(
                    ip_address=ip,
                    fail_count=count,
                    description=description,
                )
            )

    # Step 3 — Sort by fail count descending so the worst offenders appear first
    results.sort(key=lambda r: r.fail_count, reverse=True)

    return results
