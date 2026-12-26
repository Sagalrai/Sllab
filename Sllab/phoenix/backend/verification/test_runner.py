"""Tests a patched local target copy in a throwaway, network-less container."""
import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

from analysis.semgrep import TARGET, scan
from verification.security_tests import TESTS

IGNORED = shutil.ignore_patterns(
    ".env", ".env.*", ".git", ".next", "node_modules", "*.db", "*.sqlite", "*.sqlite3"
)

def verify(patched: str, file: str = "lib/auth.mjs", target: Path = TARGET):
    target = target.resolve()
    relative_file = Path(file)
    if relative_file.is_absolute() or ".." in relative_file.parts:
        raise ValueError("Verification file must be inside the demo target")
    source_file = (target / relative_file).resolve()
    if not source_file.is_relative_to(target) or not source_file.is_file():
        raise ValueError("Verification file must be an existing file in the demo target")

    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o755)
        test_target = Path(d, "target-app")
        shutil.copytree(target, test_target, ignore=IGNORED)
        (test_target / relative_file).write_text(patched)
        modules = test_target / "node_modules"
        modules.mkdir()
        (modules / "better-sqlite3").symlink_to("/opt/node_modules/better-sqlite3")
        (test_target / "security.test.mjs").write_text(TESTS)

        name = f"phoenix-{uuid.uuid4().hex[:8]}"
        cmd = [
            "docker", "run", "--rm", "--name", name, "--network", "none", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--memory", "256m", "--cpus", "1",
            "--pids-limit", "64", "--user", "1000:1000",
            "--env", "HOME=/tmp", "--env", "npm_config_cache=/tmp/npm-cache",
            "--mount", f"type=bind,src={test_target},dst=/work,readonly",
            "--workdir", "/work", "phoenix-sandbox", "sh", "-c",
            "npm test && node security.test.mjs",
        ]
        test_passed = False
        test_result = "Docker verification did not run"
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            test_passed = p.returncode == 0
            test_result = (p.stdout + p.stderr)[-6000:]
            if p.returncode:
                test_result = f"Container exited with status {p.returncode}\n{test_result}"
        except subprocess.TimeoutExpired:
            test_result = "Docker test suite timed out after 90 seconds"
            try:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                test_result += "\nWarning: timed-out container cleanup could not be confirmed"
        except OSError as exc:
            test_result = f"Docker verification could not start: {type(exc).__name__}"

        try:
            remaining_findings = scan(test_target)
            semgrep_passed = not remaining_findings
            semgrep_result = (
                "Semgrep rescan: PASS (0 findings)"
                if semgrep_passed
                else "Semgrep rescan: FAIL\n" + "\n".join(
                    f"{f['file']}:{f['line']} — {f['message']}" for f in remaining_findings
                )
            )
        except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
            semgrep_passed = False
            semgrep_result = f"Semgrep rescan: ERROR ({type(exc).__name__}: {exc})"

        report = (
            f"Verification report\n"
            f"Existing demo tests and SQL injection regressions: {'PASS' if test_passed else 'FAIL'}\n"
            f"{test_result}\n"
            f"{semgrep_result}"
        )
        return test_passed and semgrep_passed, report
