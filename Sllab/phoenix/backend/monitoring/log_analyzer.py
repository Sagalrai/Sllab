"""Deterministic detection rules. No LLM involved."""
import re

RULES = {
    "SQL injection tautology": re.compile(r"'\s*or\s+.+=", re.I),
    "SQL comment after quote": re.compile(r"'.*(--|/\*|#)"),
    "UNION SELECT probe": re.compile(r"\bunion\b.+\bselect\b", re.I),
}

def analyze(username: str):
    return next((name for name, rx in RULES.items() if rx.search(username)), None)
