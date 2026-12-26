"""Extracts the function, asks for a fix, and builds the Git diff locally."""
import difflib, hashlib, re
from repair.ai_engine import repair
from repair.patch_validator import validate

SECRET = re.compile(r"(sk-[\w-]{16,}|eyJ[\w.-]{20,}|(?i:password|secret|api_?key|token)\s*[:=]\s*['\"][^'\"]+['\"])")

def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()

def generate(path, finding):
    source = path.read_text()
    blocks = re.finditer(r"^export function .*?^\}", source, re.M | re.S)
    block = next((m for m in blocks
                  if source[:m.start()].count("\n") < finding["line"] <= source[:m.end()].count("\n") + 1), None)
    if not block:
        raise ValueError("No function found around the finding")
    fixed = repair(SECRET.sub("REDACTED", block.group()), finding["message"])
    validate(block.group(), fixed)
    patched = source[:block.start()] + fixed + source[block.end():]
    name = f"{path.parent.name}/{path.name}"
    diff = "".join(difflib.unified_diff(source.splitlines(True), patched.splitlines(True), f"a/{name}", f"b/{name}"))
    return {"diff": diff, "patched": patched, "original": source, "base_sha": sha(source)}
