"""Runs local Semgrep rules against supported source files in a target app."""
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from project_registry import DEFAULT_TARGET

TARGET = DEFAULT_TARGET
SECRET_VALUE = re.compile(
    r"""(?i)(\b(?:api[_-]?key|secret|password|token|private[_-]?key)\b\s*[:=]\s*["'])[^"']+"""
)
SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def _redact(text: str) -> str:
    return SECRET_VALUE.sub(r"\1[hidden]", text)


def scan(target: Path = TARGET):
    target = target.resolve()
    if not target.is_dir():
        raise ValueError(f"Target folder does not exist: {target}")
    rules = Path(__file__).with_name("rules.yml")
    executable = shutil.which("semgrep") or str(Path(sys.executable).with_name("semgrep"))
    command = [
        executable,
        "--config", str(rules),
        "--json",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--exclude", "node_modules",
        "--exclude", ".git",
        "--exclude", ".next",
        "--exclude", ".cache",
        "--exclude", "vendor",
        "--exclude", "dist",
        "--exclude", "build",
        "--exclude", "coverage",
        "--exclude", "**/test/**",
        "--exclude", "**/tests/**",
        "--exclude", "**/__tests__/**",
        "--exclude", "**/*.test.*",
        "--exclude", "**/*.spec.*",
        str(target),
    ]
    p = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if p.returncode not in (0, 1):
        raise RuntimeError(f"Semgrep failed: {p.stderr[-500:]}")
    results = []
    seen = set()
    for result in json.loads(p.stdout)["results"]:
        result_path = Path(result["path"]).resolve()
        try:
            relative_path = result_path.relative_to(target).as_posix()
        except ValueError:
            continue
        extra = result.get("extra", {})
        metadata = extra.get("metadata") or {}
        line = result["start"]["line"]
        end_line = result.get("end", {}).get("line", line)
        category = metadata.get("category", "Security issue")
        message = extra.get("message", "A security rule matched this code.")
        raw_rule_id = result.get("check_id", "")
        canonical_rule_id = (
            f"phoenix.{raw_rule_id.rsplit('.phoenix.', 1)[1]}"
            if ".phoenix." in raw_rule_id
            else raw_rule_id
        )
        fingerprint_input = "\0".join(
            (relative_path, str(category), str(line), str(end_line), message)
        )
        fingerprint = hashlib.sha256(fingerprint_input.encode()).hexdigest()
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        evidence = _redact(extra.get("lines", "").strip())
        if not evidence:
            try:
                source_lines = result_path.read_text(errors="replace").splitlines()
                evidence = "\n".join(
                    source_lines[max(0, line - 2):min(len(source_lines), end_line + 1)]
                )
            except OSError:
                evidence = ""
        confidence = metadata.get("confidence", "low")
        if confidence not in {"high", "medium", "low"}:
            confidence = "low"
        results.append({
            "file": relative_path,
            "line": line,
            "line_end": end_line,
            "message": message,
            "severity": SEVERITY.get(extra.get("severity", "WARNING"), "medium"),
            "category": category,
            "confidence": confidence,
            "finding_status": "potential",
            "rule_id": canonical_rule_id,
            "fingerprint": fingerprint,
            "evidence": evidence,
            "root_cause": metadata.get("root_cause", ""),
            "impact": metadata.get("impact", ""),
            "recommended_fix": metadata.get("recommended_fix", ""),
            "security_property": metadata.get("security_property", ""),
        })
    return results
