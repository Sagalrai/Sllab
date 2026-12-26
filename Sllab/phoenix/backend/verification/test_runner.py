"""Tests a patched local target copy in a throwaway, network-less container."""
from dataclasses import dataclass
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


@dataclass(frozen=True)
class StageResult:
    result: str
    details: str
    retryable: bool = False

    @property
    def passed(self) -> bool:
        return self.result == "passed"


@dataclass(frozen=True)
class VerificationReport:
    docker: StageResult
    semgrep: StageResult

    @property
    def passed(self) -> bool:
        return self.docker.passed and self.semgrep.passed

    @property
    def text(self) -> str:
        docker_label = "PASS" if self.docker.passed else "FAIL"
        semgrep_label = "PASS" if self.semgrep.passed else "FAIL"
        return (
            f"Docker verification: {docker_label}\n{self.docker.details}\n"
            f"Semgrep rescan: {semgrep_label}\n{self.semgrep.details}"
        )


def verify_stages(
    patched: str,
    file: str = "lib/auth.mjs",
    target: Path = TARGET,
    rule_id: str | None = None,
    category: str | None = None,
):
    target = target.resolve()
    relative_file = Path(file)
    if relative_file.is_absolute() or ".." in relative_file.parts:
        raise ValueError("Verification file must be inside the local target")
    candidate = target / relative_file
    source_file = candidate.resolve()
    if (
        not source_file.is_relative_to(target)
        or not source_file.is_file()
        or source_file.suffix not in {".js", ".mjs", ".cjs"}
        or candidate != source_file
    ):
        raise ValueError("Verification file must be an existing file in the local target")

    docker_result = StageResult("failed", "Safe tests could not start.")
    semgrep_result = StageResult("failed", "Semgrep could not check the temporary source copy.")
    with tempfile.TemporaryDirectory() as directory:
        os.chmod(directory, 0o755)
        test_target = Path(directory, "target-app")
        try:
            shutil.copytree(target, test_target, ignore=IGNORED)
            (test_target / relative_file).write_text(patched)
            modules = test_target / "node_modules"
            modules.mkdir()
            (modules / "better-sqlite3").symlink_to("/opt/node_modules/better-sqlite3")
        except OSError as exc:
            message = f"Phoenix could not prepare the safe test copy ({type(exc).__name__})."
            docker_result = StageResult("failed", message, retryable=True)
            semgrep_result = StageResult("failed", message, retryable=True)
        else:
            docker = shutil.which("docker")
            if not docker:
                docker_result = StageResult(
                    "failed", "Docker is not installed or is not available on PATH."
                )
            else:
                name = f"phoenix-{uuid.uuid4().hex[:8]}"
                command = [
                    docker, "run", "--rm", "--name", name, "--network", "none", "--read-only",
                    "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", "--memory", "256m", "--cpus", "1",
                    "--pids-limit", "64", "--user", "1000:1000",
                    "--env", "HOME=/tmp", "--env", "npm_config_cache=/tmp/npm-cache",
                    "--env", f"PHOENIX_VERIFY_FILE=/work/{relative_file.as_posix()}",
                    "--mount", f"type=bind,src={test_target},dst=/work,readonly",
                    "--workdir", "/work", "phoenix-sandbox", "sh", "-c",
                    "npm test && node --check \"$PHOENIX_VERIFY_FILE\""
                    + (" && node security.test.mjs" if category == "SQL Injection" else ""),
                ]
                (test_target / "security.test.mjs").write_text(TESTS)
                try:
                    result = subprocess.run(
                        command, capture_output=True, text=True, timeout=90, check=False
                    )
                    details = (result.stdout + result.stderr)[-6000:]
                    if result.returncode:
                        docker_result = StageResult(
                            "failed",
                            f"Container exited with status {result.returncode}.\n{details}",
                        )
                    else:
                        docker_result = StageResult(
                            "passed", f"Tests passed in Docker.\n{details}"
                        )
                except subprocess.TimeoutExpired:
                    try:
                        subprocess.run(
                            [docker, "rm", "-f", name],
                            capture_output=True,
                            text=True,
                            timeout=10,
                            check=False,
                        )
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                    docker_result = StageResult(
                        "failed", "Docker tests timed out after 90 seconds.", retryable=True
                    )
                except OSError as exc:
                    docker_result = StageResult(
                        "failed",
                        f"Docker could not run the safe tests ({type(exc).__name__}).",
                        retryable=True,
                    )

            try:
                remaining = scan(test_target)
                matching = [
                    finding for finding in remaining
                    if finding["file"] == relative_file.as_posix()
                    and (not rule_id or finding["rule_id"] == rule_id)
                ]
                if matching:
                    details = "The security issue is still present:\n" + "\n".join(
                        f"{finding['file']}:{finding['line']} — {finding['message']}"
                        for finding in matching
                    )
                    semgrep_result = StageResult("failed", details)
                else:
                    semgrep_result = StageResult("passed", "No matching security issues remain.")
            except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
                semgrep_result = StageResult(
                    "failed",
                    f"Semgrep could not finish ({type(exc).__name__}: {str(exc)[:500]}).",
                    retryable=isinstance(exc, subprocess.TimeoutExpired),
                )

    return VerificationReport(docker_result, semgrep_result)


def verify(patched: str, file: str = "lib/auth.mjs", target: Path = TARGET):
    report = verify_stages(patched, file, target)
    return report.passed, report.text
