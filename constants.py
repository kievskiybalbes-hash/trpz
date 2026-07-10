"""Cross-module constants shared between the analyzer, server and desktop GUI.

Values that are only ever used inside a single module stay local to that
module; only genuinely shared, cross-cutting values live here to avoid a
single dumping-ground file and to avoid import-order surprises.
"""

from enum import IntEnum


class RiskLevel(IntEnum):
    """Severity bucket a file analysis result falls into."""

    LOW = 0
    MEDIUM = 1
    HIGH = 2


# Risk score is always normalised to the 0-100 range by file_parser.analyze_file_bytes().
RISK_SCORE_MIN = 0
RISK_SCORE_MAX = 100

# A score below RISK_SCORE_MEDIUM_THRESHOLD is "low", at/above it but below
# RISK_SCORE_HIGH_THRESHOLD is "medium", at/above RISK_SCORE_HIGH_THRESHOLD is "high".
# These are the single source of truth for risk classification: file_parser.py
# uses them to compute risk_level, and gui.py uses them to render matching
# colors/labels so the UI never contradicts the backend classification.
RISK_SCORE_MEDIUM_THRESHOLD = 25
RISK_SCORE_HIGH_THRESHOLD = 60

RISK_LEVEL_LABELS = {
    RiskLevel.LOW: "Низький ризик",
    RiskLevel.MEDIUM: "Середній ризик",
    RiskLevel.HIGH: "Високий ризик",
}


def risk_level_for_score(score: int) -> RiskLevel:
    """Classify a 0-100 risk score into a :class:`RiskLevel` bucket."""
    if score >= RISK_SCORE_HIGH_THRESHOLD:
        return RiskLevel.HIGH
    if score >= RISK_SCORE_MEDIUM_THRESHOLD:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


# Files whose risk score reaches this threshold are eligible for automatic
# quarantine on the desktop client. Kept distinct from RISK_SCORE_HIGH_THRESHOLD
# on purpose: quarantine is a stricter, deliberately narrower subset of "high risk".
QUARANTINE_RISK_SCORE = 70
