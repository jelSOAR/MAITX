"""MAITX — Malware & AI Threat Exchange.

Open, plain-English threat intelligence platform unifying classic Malware IOCs
and MITRE ATLAS AI/Agentic attack patterns with native TAXII 2.1, STIX 2.1,
EDL, CSV, Sigma YAML, and Sentinel KQL exports.
"""
from pathlib import Path

__version__ = "1.0.0"

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def get_portal_html() -> str:
    """Return the MAITX web explorer HTML."""
    return (TEMPLATES_DIR / "portal.html").read_text(encoding="utf-8")


def get_login_html() -> str:
    """Return the standalone MAITX local node login HTML."""
    return (TEMPLATES_DIR / "login.html").read_text(encoding="utf-8")
