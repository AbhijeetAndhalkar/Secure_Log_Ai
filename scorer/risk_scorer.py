from dataclasses import dataclass
from detector.brute_force import BruteForceResult, HIGH_RISK_THRESHOLD as BF_HIGH
from detector.brute_force import BRUTE_FORCE_THRESHOLD as BF_LOW
from detector.suspicious_ip import SuspiciousIPResult, HIGH_VOLUME_THRESHOLD as SIP_HIGH
from detector.suspicious_ip import SUSPICIOUS_REQUEST_THRESHOLD as SIP_LOW
from detector.suspicious_ip import ERROR_RATE_THRESHOLD


# ---------------------------------------------------------------------------
# Risk level constants
# ---------------------------------------------------------------------------

RISK_LOW    = "Low"
RISK_MEDIUM = "Medium"
RISK_HIGH   = "High"


# ---------------------------------------------------------------------------
# Score bands — numeric score → categorical label
# ---------------------------------------------------------------------------
# Risk score runs from 0.0 to 10.0.
# The boundaries below decide which label gets assigned.

SCORE_LOW_MAX    = 3.9   # 0.0 – 3.9  → Low
SCORE_MEDIUM_MAX = 6.9   # 4.0 – 6.9  → Medium
                          # 7.0 – 10.0 → High


# ---------------------------------------------------------------------------
# ScoredEvent — unified output from the scorer
# ---------------------------------------------------------------------------

@dataclass
class ScoredEvent:
    """
    The final scored record produced for every detected threat.
    This is what gets written into the SecurityEvent table in the database.
    """
    ip_address:  str    # The offending IP
    event_type:  str    # "brute_force" | "suspicious_ip"
    description: str    # Human-readable summary from the detector
    risk_score:  float  # Numeric score 0.0 – 10.0
    risk_level:  str    # "Low" | "Medium" | "High"
    count:       int    # The raw count (fail_count or total_requests)


# ---------------------------------------------------------------------------
# Private helper — convert numeric score to label
# ---------------------------------------------------------------------------

def _score_to_level(score: float) -> str:
    """
    Maps a numeric score in the range [0.0, 10.0] to a risk label.

    Bands:
      0.0 – 3.9  → Low
      4.0 – 6.9  → Medium
      7.0 – 10.0 → High
    """
    if score <= SCORE_LOW_MAX:
        return RISK_LOW
    if score <= SCORE_MEDIUM_MAX:
        return RISK_MEDIUM
    return RISK_HIGH


# ---------------------------------------------------------------------------
# score_brute_force — scores BruteForceResult objects
# ---------------------------------------------------------------------------

def score_brute_force(results: list[BruteForceResult]) -> list[ScoredEvent]:
    """
    Assigns a numeric risk score to each brute-force finding.

    Scoring formula:
      - Starts at a base score of 4.0 (any brute-force is at least Medium risk)
      - Adds proportional bonus points based on how far the fail count
        exceeds the base threshold, capped at 10.0

    Score bands for brute force:
      fail_count < HIGH threshold (20)  → score 4.0 – 6.9  → Medium
      fail_count >= HIGH threshold (20) → score 7.0 – 10.0 → High

    The exact score scales linearly so 20 fails = 7.0, 100 fails = 10.0.

    Args:
        results: List of BruteForceResult objects from detect_brute_force().

    Returns:
        List of ScoredEvent objects with risk_score and risk_level populated.
    """
    scored: list[ScoredEvent] = []

    for r in results:
        if r.fail_count < BF_HIGH:
            # Medium band: scale 5 → 20 fails into 4.0 → 6.9
            # Normalise position within [BF_LOW, BF_HIGH) range
            ratio = (r.fail_count - BF_LOW) / (BF_HIGH - BF_LOW)
            score = 4.0 + ratio * 2.9  # maps to 4.0 – 6.9
        else:
            # High band: scale 20 → 100+ fails into 7.0 → 10.0
            # Use 100 as a practical ceiling; anything above gets capped at 10.0
            ratio = min((r.fail_count - BF_HIGH) / (100 - BF_HIGH), 1.0)
            score = 7.0 + ratio * 3.0  # maps to 7.0 – 10.0

        score = round(min(score, 10.0), 2)
        level = _score_to_level(score)

        scored.append(ScoredEvent(
            ip_address=r.ip_address,
            event_type="brute_force",
            description=r.description,
            risk_score=score,
            risk_level=level,
            count=r.fail_count,
        ))

    return scored


# ---------------------------------------------------------------------------
# score_suspicious_ip — scores SuspiciousIPResult objects
# ---------------------------------------------------------------------------

def score_suspicious_ip(results: list[SuspiciousIPResult]) -> list[ScoredEvent]:
    """
    Assigns a numeric risk score to each suspicious-IP finding.

    Scoring formula:
      - Volume component:  how far total_requests exceeds the request threshold
      - Error component:   how far the error_rate exceeds the error_rate threshold
      - Final score = max(volume_score, error_score) to avoid double-penalising;
        then bumped if both signals are active simultaneously.

    Score bands for suspicious IPs:
      Only volume signal (moderate)   → 4.0 – 5.9  → Medium
      High volume or high error rate  → 6.0 – 7.9  → Medium / High
      Both signals active             → 8.0 – 10.0 → High

    Args:
        results: List of SuspiciousIPResult objects from detect_suspicious_ips().

    Returns:
        List of ScoredEvent objects with risk_score and risk_level populated.
    """
    scored: list[ScoredEvent] = []

    for r in results:
        # --- Volume score component ---
        if r.total_requests >= SIP_HIGH:
            # Extremely high volume: scale SIP_HIGH → 2000 into 7.0 → 9.0
            ratio = min((r.total_requests - SIP_HIGH) / (2000 - SIP_HIGH), 1.0)
            volume_score = 7.0 + ratio * 2.0
        elif r.total_requests >= SIP_LOW:
            # Moderate high volume: scale SIP_LOW → SIP_HIGH into 4.0 → 6.9
            ratio = (r.total_requests - SIP_LOW) / (SIP_HIGH - SIP_LOW)
            volume_score = 4.0 + ratio * 2.9
        else:
            volume_score = 0.0

        # --- Error rate score component ---
        if r.error_rate >= ERROR_RATE_THRESHOLD:
            # Scale error rate from threshold → 1.0 into 5.0 → 8.0
            ratio = min((r.error_rate - ERROR_RATE_THRESHOLD) / (1.0 - ERROR_RATE_THRESHOLD), 1.0)
            error_score = 5.0 + ratio * 3.0
        else:
            error_score = 0.0

        # --- Combine: take the higher of the two, with a boost if both fire ---
        base_score = max(volume_score, error_score)
        both_active = volume_score > 0 and error_score > 0
        score = base_score + (1.0 if both_active else 0.0)

        score = round(min(score, 10.0), 2)
        level = _score_to_level(score)

        scored.append(ScoredEvent(
            ip_address=r.ip_address,
            event_type="suspicious_ip",
            description=r.description,
            risk_score=score,
            risk_level=level,
            count=r.total_requests,
        ))

    return scored


# ---------------------------------------------------------------------------
# score_all — convenience function used by main.py
# ---------------------------------------------------------------------------

def score_all(
    brute_force_results: list[BruteForceResult],
    suspicious_ip_results: list[SuspiciousIPResult],
) -> list[ScoredEvent]:
    """
    Scores all detector results from both detectors in one call and returns
    a single combined list, sorted by risk_score descending.

    This is the only function main.py needs to call.

    Args:
        brute_force_results:   Output of detect_brute_force()
        suspicious_ip_results: Output of detect_suspicious_ips()

    Returns:
        Combined, sorted list of ScoredEvent objects ready for DB insertion.
    """
    all_events: list[ScoredEvent] = []
    all_events.extend(score_brute_force(brute_force_results))
    all_events.extend(score_suspicious_ip(suspicious_ip_results))

    # Sort by risk_score descending — highest risk shown first
    all_events.sort(key=lambda e: e.risk_score, reverse=True)

    return all_events
