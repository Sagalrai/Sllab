"""Scans local projects and records each repair and test stage separately."""
import subprocess
import threading
import time
from pathlib import Path

from analysis.semgrep import scan
from database.models import query, record_attempt
from repair.ai_engine import GeminiRequestError
from repair.patch_generator import PatchValidationError, generate
from verification.test_runner import StageResult, VerificationReport, verify_stages

lock = threading.Lock()


def _failure(project, finding_id, stage, message, details, retryable=False):
    status_updates = {
        "repair_generation": {"repair_status": "failed"},
        "patch_validation": {"repair_status": "failed", "validation_status": "failed"},
        "docker_verification": {"docker_status": "failed"},
        "semgrep_rescan": {"semgrep_status": "failed"},
    }.get(stage, {})
    assignments = [
        "status='detected'",
        "application_status='not_requested'",
        "error_stage=?",
        "error_message=?",
        "retryable=?",
        *[f"{name}=?" for name in status_updates],
    ]
    values = [
        stage,
        message[:1000],
        int(retryable),
        *status_updates.values(),
        finding_id,
        project,
    ]
    query(
        f"UPDATE findings SET {', '.join(assignments)} WHERE id=? AND project=?",
        values,
    )
    record_attempt(
        project,
        finding_id,
        stage,
        "failed",
        message,
        details,
        retryable,
    )


def _verification_attempts(project, finding_id, report: VerificationReport):
    record_attempt(
        project,
        finding_id,
        "docker_verification",
        report.docker.result,
        "Safe tests passed in Docker." if report.docker.passed else "Safe tests did not pass.",
        report.docker.details,
        report.docker.retryable,
    )
    record_attempt(
        project,
        finding_id,
        "semgrep_rescan",
        report.semgrep.result,
        "No matching security issues remain."
        if report.semgrep.passed
        else "The security rescan did not confirm the fix.",
        report.semgrep.details,
        report.semgrep.retryable,
    )


def process_finding(project: str, target: Path, finding_id: int, finding: dict):
    query(
        """UPDATE findings SET status='repairing',repair_status='generating',
               validation_status='not_started',docker_status='not_started',
               semgrep_status='not_started',error_stage=NULL,error_message=NULL,retryable=0
           WHERE id=? AND project=?""",
        (finding_id, project),
    )
    record_attempt(
        project,
        finding_id,
        "repair_generation",
        "running",
        "Phoenix is asking Gemini for a fix suggestion.",
    )

    def note_retry(number, delay, kind):
        wait = f"{round(delay)} second(s)"
        record_attempt(
            project,
            finding_id,
            "repair_generation",
            "retrying",
            "Gemini had a temporary problem. Phoenix is trying again.",
            f"Request {number} failed ({kind}); waiting {wait}.",
            retryable=True,
        )

    try:
        patch = generate(target / finding["file"], finding, on_retry=note_retry)
    except GeminiRequestError as exc:
        _failure(
            project,
            finding_id,
            "repair_generation",
            str(exc),
            f"Gemini error type: {exc.kind}; requests made: {exc.attempts}.",
            exc.retryable,
        )
        return
    except PatchValidationError as exc:
        if exc.repair_generated:
            record_attempt(
                project,
                finding_id,
                "repair_generation",
                "passed",
                "Gemini suggested a fix.",
                "The suggestion was received; Phoenix is checking it.",
            )
        _failure(
            project,
            finding_id,
            "patch_validation",
            "Phoenix could not safely use the suggested fix."
            if exc.repair_generated
            else "Phoenix could not find code to match this issue.",
            str(exc),
            retryable=exc.repair_generated,
        )
        return
    except OSError as exc:
        _failure(
            project,
            finding_id,
            "repair_generation",
            "Phoenix could not read the target source file.",
            f"{type(exc).__name__}: {exc}",
            retryable=True,
        )
        return

    record_attempt(
        project,
        finding_id,
        "repair_generation",
        "passed",
        "Gemini suggested a fix.",
        "The repair suggestion was received.",
    )
    record_attempt(
        project,
        finding_id,
        "patch_validation",
        "passed",
        "The suggested fix passed Phoenix's safety checks.",
        "The function signature and allowed code patterns were checked.",
    )
    query(
        """UPDATE findings SET diff=?,patched=?,base_sha=?,original=?,
               repair_status='generated',validation_status='passed',
               docker_status='running',semgrep_status='running',logs=?
           WHERE id=? AND project=?""",
        (
            patch["diff"],
            patch["patched"],
            patch["base_sha"],
            patch["original"],
            "Safe tests and the security rescan are running.",
            finding_id,
            project,
        ),
    )

    try:
        report = verify_stages(patch["patched"], finding["file"], target)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
        report = VerificationReport(
            docker=StageResult(
                "failed",
                f"Phoenix could not start safe tests ({type(exc).__name__}: {str(exc)[:500]}).",
                retryable=True,
            ),
            semgrep=StageResult(
                "failed",
                f"Phoenix could not run the security rescan ({type(exc).__name__}: {str(exc)[:500]}).",
                retryable=True,
            ),
        )

    _verification_attempts(project, finding_id, report)
    if report.passed:
        query(
            """UPDATE findings SET status='awaiting_approval',
                   application_status='awaiting_approval',
                   docker_status='passed',semgrep_status='passed',logs=?,
                   error_stage=NULL,error_message=NULL,retryable=0
               WHERE id=? AND project=?""",
            (report.text, finding_id, project),
        )
        record_attempt(
            project,
            finding_id,
            "approval",
            "waiting",
            "The fix passed its checks and is waiting for your approval.",
            "Phoenix has not changed the target file.",
        )
        return

    failed_stage = "docker_verification" if not report.docker.passed else "semgrep_rescan"
    failed_result = report.docker if failed_stage == "docker_verification" else report.semgrep
    query(
        """UPDATE findings SET status='detected',application_status='not_requested',
               docker_status=?,semgrep_status=?,logs=?,error_stage=?,
               error_message=?,retryable=?
           WHERE id=? AND project=?""",
        (
            report.docker.result,
            report.semgrep.result,
            report.text,
            failed_stage,
            failed_result.details[:1000],
            int(failed_result.retryable),
            finding_id,
            project,
        ),
    )


def retry_repair(project: str, target: Path, finding_id: int):
    with lock:
        rows = query(
            """SELECT id,file,line,message,severity,category
               FROM findings
               WHERE id=? AND project=? AND status='repairing' AND repair_status='generating'""",
            (finding_id, project),
        )
        projects = query(
            "SELECT gemini_enabled FROM projects WHERE id=?",
            (project,),
        )
        if not rows or not projects or not projects[0]["gemini_enabled"]:
            return
        process_finding(project, target, finding_id, rows[0])


def investigate(project: str, target: Path):
    with lock:
        try:
            project_rows = query(
                "SELECT gemini_enabled FROM projects WHERE id=?", (project,)
            )
            if not project_rows:
                record_attempt(
                    project,
                    None,
                    "detection",
                    "failed",
                    "Phoenix could not find this project.",
                    "The project is not registered.",
                )
                return
            findings = scan(target)
        except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
            record_attempt(
                project,
                None,
                "detection",
                "failed",
                "Phoenix could not scan this project.",
                f"{type(exc).__name__}: {str(exc)[:1000]}",
                isinstance(exc, subprocess.TimeoutExpired),
            )
            return

        record_attempt(
            project,
            None,
            "detection",
            "passed",
            f"Scan finished. Phoenix found {len(findings)} security issue(s).",
            f"Semgrep checked {target / 'lib'}.",
        )
        allow_gemini = bool(project_rows[0]["gemini_enabled"])
        for finding in findings:
            record_attempt(
                project,
                None,
                "detection",
                "passed",
                "Phoenix found a security issue.",
                f"{finding['file']}:{finding['line']} — {finding['message']}",
            )
            existing = query(
                """SELECT id FROM findings
                   WHERE project=? AND file=? AND message=?
                     AND status NOT IN ('verified','applied','rejected','rolled_back')
                   ORDER BY id DESC LIMIT 1""",
                (project, finding["file"], finding["message"]),
            )
            if existing:
                continue
            finding_id = query(
                """INSERT INTO findings(
                       project,ts,file,line,message,status,severity,category,
                       application_status,repair_status
                   ) VALUES(?,?,?,?,?,'detected',?,?,'not_requested','not_started')""",
                (
                    project,
                    time.time(),
                    finding["file"],
                    finding["line"],
                    finding["message"],
                    finding["severity"],
                    finding["category"],
                ),
            )
            if not allow_gemini:
                query(
                    "UPDATE findings SET repair_status='not_requested' WHERE id=? AND project=?",
                    (finding_id, project),
                )
                record_attempt(
                    project,
                    finding_id,
                    "repair_generation",
                    "skipped",
                    "No fix was suggested because Gemini is turned off for this project.",
                    "Turn on Gemini for this project to request repair suggestions.",
                )
                continue
            process_finding(project, target, finding_id, finding)
