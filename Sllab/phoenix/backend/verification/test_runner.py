"""Runs the patched file in a throwaway, network-less, read-only container."""
import os, subprocess, tempfile, uuid
from pathlib import Path
from verification.security_tests import TESTS

def verify(patched: str):
    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o755)
        Path(d, "auth.mjs").write_text(patched)
        Path(d, "test.mjs").write_text(TESTS)
        name = f"phoenix-{uuid.uuid4().hex[:8]}"
        cmd = ["docker", "run", "--rm", "--name", name, "--network", "none", "--read-only",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "256m",
               "--pids-limit", "64", "--user", "1000:1000", "-v", f"{d}:/work:ro",
               "phoenix-sandbox", "node", "/work/test.mjs"]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            return False, "Timed out"
        return p.returncode == 0, (p.stdout + p.stderr)[-4000:]
