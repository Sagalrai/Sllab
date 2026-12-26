"""Runs the local Semgrep rule over the target app's lib/ folder."""
import json, os, subprocess
from pathlib import Path

TARGET = Path(os.getenv("PHOENIX_TARGET", "../demo-app")).resolve()

def scan():
    rules = Path(__file__).with_name("rules.yml")
    p = subprocess.run(["semgrep", "--config", str(rules), "--json", "--metrics=off", "--disable-version-check", str(TARGET / "lib")],
                       capture_output=True, text=True, timeout=120)
    if p.returncode not in (0, 1):
        raise RuntimeError(f"Semgrep failed: {p.stderr[-500:]}")
    return [{"file": str(Path(r["path"]).resolve().relative_to(TARGET)), "line": r["start"]["line"],
             "message": r["extra"]["message"]} for r in json.loads(p.stdout)["results"]]
