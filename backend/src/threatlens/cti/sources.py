"""Candidate accounts are never silently enabled or replaced."""

from .models import Category, Source

_CANDIDATES = {
    Category.VULNERABILITIES: (
        "CISACyber",
        "CVEnew",
        "VulnCheckAI",
        "watchtowrcyber",
        "thezdi",
        "ProjectZero",
        "Horizon3Attack",
        "Rapid7",
        "TenableSecurity",
        "Synacktiv",
        "GossiTheDog",
        "taviso",
    ),
    Category.BREACHES: (
        "DailyDarkWeb",
        "DarkWebInformer",
        "FalconFeedsio",
        "CyberKnow20",
        "MonThreat",
        "SOSIntel",
        "Bank_Security",
        "troyhunt",
        "briankrebs",
    ),
    Category.RANSOMWARE: (
        "RansomwareNews",
        "TMRansomMon",
        "BrettCallow",
        "ransomwatch",
        "ransomnews",
        "rivitna2",
        "uuallan",
        "BushidoToken",
        "Comparitech",
        "BleepinComputer",
    ),
}


def candidates() -> list[Source]:
    return [
        Source(username=name, category=category)
        for category, names in _CANDIDATES.items()
        for name in names
    ]
