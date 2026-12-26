"""Static guardrails applied to model output before it is ever executed."""
import re

BANNED = re.compile(r"\b(import|require|eval|Function|fetch|process|globalThis|child_process|REDACTED)\b")

def validate(original: str, fixed: str):
    if fixed.split("{")[0].strip() != original.split("{")[0].strip():
        raise ValueError("Patch changed the function signature")
    if len(fixed) > len(original) * 2 or BANNED.search(fixed):
        raise ValueError("Patch is too large or uses a banned construct")
    if "${" in fixed or "?" not in fixed:
        raise ValueError("Patch is not a parameterized query")
    if len(re.findall(r"^\}", fixed, re.M)) != 1 or not fixed.endswith("}"):
        raise ValueError("Patch must be exactly one function")
