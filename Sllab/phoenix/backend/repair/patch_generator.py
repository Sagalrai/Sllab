"""Gets a security assessment and builds one-function repair proposals locally."""
import difflib
import hashlib
import re
from collections.abc import Callable
from repair.ai_engine import analyze, repair
from repair.patch_validator import validate

SECRET = re.compile(
    r"""(?ix)
    (?:sk-[\w-]{16,}|eyJ[\w.-]{20,}|AKIA[0-9A-Z]{16})
    |(\b(?:api[_-]?key|secret|password|token|private[_-]?key)\b\s*[:=]\s*["'])
      [^"']+
    """
)


class PatchValidationError(ValueError):
    def __init__(self, message: str, *, repair_generated: bool, proposal: dict | None = None):
        super().__init__(message)
        self.repair_generated = repair_generated
        self.proposal = proposal


class FindingAssessmentError(ValueError):
    def __init__(self, assessment: dict):
        super().__init__(assessment["explanation"])
        self.assessment = assessment


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _redact(source: str) -> str:
    return SECRET.sub(
        lambda match: (
            f'{match.group(1)}[hidden]{match.group(1)[-1]}'
            if match.lastindex
            else "[hidden]"
        ),
        source,
    )


def assess(path, finding, on_retry=None):
    source = _redact(path.read_text())
    context = source
    if len(context) > 40000:
        lines = context.splitlines()
        start = max(0, finding["line"] - 81)
        end = min(len(lines), finding["line"] + 80)
        context = "\n".join(lines[start:end])
    assessment = analyze(context, finding, on_retry)
    if finding.get("confidence") == "low" and assessment["assessment"] == "CONFIRMED":
        assessment = {
            **assessment,
            "assessment": "POTENTIAL",
            "confidence": "low",
            "explanation": (
                "The scanner rule is a low-confidence signal, so Phoenix cannot confirm "
                "the issue from this evidence alone. " + assessment["explanation"]
            ),
        }
    return assessment


def generate(
    path,
    finding,
    on_retry: Callable[[int, float, str], None] | None = None,
    *,
    assessment: dict | None = None,
    feedback: str = "",
):
    source = path.read_text()
    blocks = re.finditer(r"^export function .*?^\}", source, re.M | re.S)
    block = next((m for m in blocks
                  if source[:m.start()].count("\n") < finding["line"] <= source[:m.end()].count("\n") + 1), None)
    if not block:
        raise PatchValidationError(
            "Phoenix could not find a function around the detected issue.",
            repair_generated=False,
        )
    safe_source = _redact(source)
    safe_block = _redact(block.group())
    if assessment is None:
        assessment = assess(path, finding, on_retry)
    if assessment["assessment"] != "CONFIRMED":
        raise FindingAssessmentError(assessment)
    proposal = repair(safe_block, finding, assessment, feedback, on_retry)
    fixed = proposal["replacement"]
    patched = source[:block.start()] + fixed + source[block.end():]
    name = f"{path.parent.name}/{path.name}"
    diff = "".join(difflib.unified_diff(
        source.splitlines(True),
        patched.splitlines(True),
        f"a/{name}",
        f"b/{name}",
    ))
    saved_proposal = {
        "diff": diff,
        "patched": patched,
        "original": source,
        "base_sha": sha(source),
        "assessment": assessment,
        "explanation": proposal["explanation"],
        "remaining_risks": proposal["remaining_risks"],
    }
    try:
        validate(block.group(), fixed, finding)
    except ValueError as exc:
        raise PatchValidationError(
            str(exc),
            repair_generated=True,
            proposal=saved_proposal,
        ) from None
    return saved_proposal
