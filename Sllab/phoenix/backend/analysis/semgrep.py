"""Runs the local Semgrep rule over a target app's lib/ folder."""
import json, os, shutil, subprocess, sys
from pathlib import Path
from project_registry import DEFAULT_TARGET

TARGET = DEFAULT_TARGET

def scan(target: Path = TARGET):
    target = target.resolve()
    rules = Path(__file__).with_name("rules.yml")
    executable = shutil.which("semgrep") or str(Path(sys.executable).with_name("semgrep"))
    p = subprocess.run([executable, "--config", str(rules), "--json", "--metrics=off", "--disable-version-check", str(target / "lib")],
                       capture_output=True, text=True, timeout=120)
    if p.returncode not in (0, 1):
        raise RuntimeError(f"Semgrep failed: {p.stderr[-500:]}")
    severity = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    return [{
        "file": str(Path(r["path"]).resolve().relative_to(target)),
        "line": r["start"]["line"],
        "message": r["extra"]["message"],
        "severity": severity.get(r["extra"].get("severity", "WARNING"), "medium"),
        "category": "Injection",
    } for r in json.loads(p.stdout)["results"]]
