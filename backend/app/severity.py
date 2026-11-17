"""The single place where a Wazuh rule level becomes a severity.

Severity is decided only by Wazuh's rule.level, never by the AI.
"""


def severity_from_level(level: int) -> str:
    """Map a Wazuh rule level (0-15) to low (<=6), medium (7-11) or high (>=12)."""
    if level <= 6:
        return "low"
    if level <= 11:
        return "medium"
    return "high"
