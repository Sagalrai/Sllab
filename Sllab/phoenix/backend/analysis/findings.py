"""Scans local projects and records each repair and test stage separately."""
import subprocess
import threading
import time
from pathlib import Path

from analysis.semgrep import scan
from database.models import query, record_attempt
from repair.ai_engine import GeminiRequestError
from repair.patch_generator import (
    FindingAssessmentError,
    PatchValidationError,
    assess,
    generate,
)
from verification.test_runner import StageResult, VerificationReport, verify_stages

lock = threading.Lock()
MAX_PROPOSAL_ATTEMPTS = 2


def _failure(
    project,
    finding_id,
    stage,
    message,
    details,
    retryable=False,
    retry_after=None,
):
    status_updates = {
        "repair_generation": {"repair_status": "failed"},
        "patch_validation": {
            "repair_status": "failed",
            "validation_status": "failed",
            "finding_status": "unverified",
        },
        "docker_verification": {
            "docker_status": "failed",
            "finding_status": "verification_failed",
        },
        "semgrep_rescan": {
            "semgrep_status": "failed",
            "finding_status": "verification_failed",
        },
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
        retry_after=retry_after,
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
        assessment = assess(target / finding["file"], finding, on_retry=note_retry)
    except GeminiRequestError as exc:
        _failure(
            project,
            finding_id,
            "repair_generation",
            str(exc),
            f"Gemini error type: {exc.kind}; requests made: {exc.attempts}.",
            exc.retryable,
            exc.retry_after,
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
    assessment_status = assessment["assessment"].lower().replace(" ", "_")
    if assessment_status != "confirmed":
        query(
            """UPDATE findings SET finding_status=?,confidence=?,root_cause=?,evidence=?,
                   impact=?,security_property=?,recommended_fix=?,repair_explanation=?,
                   repair_status='not_requested',error_stage=NULL,error_message=NULL,
                   retryable=0,status='detected',application_status='not_requested'
               WHERE id=? AND project=?""",
            (
                assessment_status,
                assessment["confidence"],
                assessment["root_cause"],
                assessment["evidence"],
                assessment["impact"],
                assessment["security_property"],
                assessment["smallest_fix"],
                assessment["explanation"],
                finding_id,
                project,
            ),
        )
        record_attempt(
            project,
            finding_id,
            "repair_generation",
            "skipped",
            "Gemini could not confirm this issue, so Phoenix did not suggest a fix.",
            assessment["explanation"],
        )
        return

    query(
        """UPDATE findings SET finding_status='confirmed',confidence=?,root_cause=?,
               evidence=?,impact=?,security_property=?,recommended_fix=?,
               repair_explanation=?,repair_status='generating'
           WHERE id=? AND project=?""",
        (
            assessment["confidence"],
            assessment["root_cause"],
            assessment["evidence"],
            assessment["impact"],
            assessment["security_property"],
            assessment["smallest_fix"],
            assessment["explanation"],
            finding_id,
            project,
        ),
    )
    record_attempt(
        project,
        finding_id,
        "detection",
        "confirmed",
        "Gemini confirmed the issue using the scanner evidence and surrounding code.",
        assessment["explanation"],
    )

    proposal_count = query(
        "SELECT COUNT(*) AS count FROM repair_proposals WHERE finding_id=?",
        (finding_id,),
    )[0]["count"]
    remaining_attempts = MAX_PROPOSAL_ATTEMPTS - proposal_count
    if remaining_attempts <= 0:
        _failure(
            project,
            finding_id,
            "repair_generation",
            "Phoenix reached the limit for fix suggestions on this issue.",
            "No more than two repair proposals are generated for one finding.",
        )
        return

    feedback = ""
    for attempt in range(proposal_count + 1, MAX_PROPOSAL_ATTEMPTS + 1):
        try:
            patch = generate(
                target / finding["file"],
                finding,
                on_retry=note_retry,
                assessment=assessment,
                feedback=feedback,
            )
        except GeminiRequestError as exc:
            _failure(
                project,
                finding_id,
                "repair_generation",
                str(exc),
                f"Gemini error type: {exc.kind}; requests made: {exc.attempts}.",
                exc.retryable,
                exc.retry_after,
            )
            return
        except PatchValidationError as exc:
            if exc.proposal:
                proposal_id = query(
                    """INSERT INTO repair_proposals(
                           project,finding_id,attempt,ts,original,explanation,remaining_risks,
                           diff,patched,base_sha,validation_status
                       ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        project, finding_id, attempt, time.time(), exc.proposal["original"],
                        exc.proposal["explanation"], exc.proposal["remaining_risks"],
                        exc.proposal["diff"], exc.proposal["patched"],
                        exc.proposal["base_sha"], "failed",
                    ),
                )
                record_attempt(
                    project,
                    finding_id,
                    "repair_generation",
                    "passed",
                    "Gemini suggested a fix.",
                    f"Proposal {proposal_id} was kept for review.",
                )
                if attempt < MAX_PROPOSAL_ATTEMPTS:
                    feedback = f"Phoenix's local patch checks failed: {exc}"
                    record_attempt(
                        project,
                        finding_id,
                        "patch_validation",
                        "failed",
                        "The suggested change did not pass Phoenix's local safety checks.",
                        str(exc),
                    )
                    continue
            _failure(
                project,
                finding_id,
                "patch_validation",
                "Phoenix could not safely use the suggested fix."
                if exc.repair_generated
                else "Phoenix could not find code to match this issue.",
                str(exc),
                retryable=False,
            )
            return
        except FindingAssessmentError as exc:
            assessment_status = exc.assessment["assessment"].lower().replace(" ", "_")
            query(
                """UPDATE findings SET finding_status=?,confidence=?,repair_status='not_requested',
                       repair_explanation=?,status='detected'
                   WHERE id=? AND project=?""",
                (
                    assessment_status,
                    exc.assessment["confidence"],
                    exc.assessment["explanation"],
                    finding_id,
                    project,
                ),
            )
            record_attempt(
                project,
                finding_id,
                "repair_generation",
                "skipped",
                "Gemini could not confirm this issue, so Phoenix did not suggest a fix.",
                exc.assessment["explanation"],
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
        except Exception as exc:
            _failure(
                project,
                finding_id,
                "repair_generation",
                "Phoenix hit an unexpected problem while preparing a fix. Check the backend log.",
                f"{type(exc).__name__}: the detailed error was kept out of the dashboard.",
                retryable=False,
            )
            return

        proposal_id = query(
            """INSERT INTO repair_proposals(
                   project,finding_id,attempt,ts,original,explanation,remaining_risks,
                   diff,patched,base_sha,validation_status
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (
                project, finding_id, attempt, time.time(), patch["original"],
                patch["explanation"], patch["remaining_risks"], patch["diff"],
                patch["patched"], patch["base_sha"], "passed",
            ),
        )
        record_attempt(
            project,
            finding_id,
            "repair_generation",
            "passed",
            "Gemini suggested a fix.",
            f"Proposal {proposal_id} was saved for audit.",
        )
        record_attempt(
            project,
            finding_id,
            "patch_validation",
            "passed",
            "The suggested fix passed Phoenix's local safety checks.",
            "The function signature, patch size, and category-specific checks were reviewed.",
        )
        query(
            """UPDATE findings SET diff=?,patched=?,base_sha=?,original=?,
                   repair_status='generated',validation_status='passed',
                   docker_status='running',semgrep_status='running',logs=?,
                   repair_explanation=?,remaining_risks=?
               WHERE id=? AND project=?""",
            (
                patch["diff"], patch["patched"], patch["base_sha"],
                patch["original"], "Safe tests and the security rescan are running.",
                patch["explanation"], patch["remaining_risks"], finding_id, project,
            ),
        )

        try:
            report = verify_stages(
                patch["patched"],
                finding["file"],
                target,
                finding.get("rule_id"),
                finding.get("category"),
            )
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
        query(
            """UPDATE repair_proposals SET docker_status=?,semgrep_status=?
               WHERE id=? AND project=?""",
            (report.docker.result, report.semgrep.result, proposal_id, project),
        )
        if report.passed:
            query(
                """UPDATE findings SET status='awaiting_approval',
                       application_status='awaiting_approval',finding_status='repair_proposed',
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
        can_retry_with_feedback = attempt < MAX_PROPOSAL_ATTEMPTS and not failed_result.retryable
        query(
            """UPDATE findings SET status='detected',application_status='not_requested',
                   finding_status=?,validation_status='passed',
                   docker_status=?,semgrep_status=?,logs=?,error_stage=?,
                   error_message=?,retryable=?
               WHERE id=? AND project=?""",
            (
                "verification_failed" if not failed_result.retryable else "unverified",
                report.docker.result, report.semgrep.result, report.text, failed_stage,
                failed_result.details[:1000], int(failed_result.retryable),
                finding_id, project,
            ),
        )
        if not can_retry_with_feedback:
            return
        feedback = report.text[:8000]
        record_attempt(
            project,
            finding_id,
            "repair_generation",
            "retrying",
            "A safe check found a problem. Gemini will try one more focused change.",
            feedback,
        )


def retry_repair(project: str, target: Path, finding_id: int):
    with lock:
        rows = query(
            """SELECT *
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
            f"Semgrep checked supported source files under {target}.",
        )
        allow_gemini = bool(project_rows[0]["gemini_enabled"])
        for finding in findings:
            existing = query(
                """SELECT id FROM findings
                   WHERE project=? AND fingerprint=?
                     AND status NOT IN ('verified','applied','rejected','rolled_back')
                   ORDER BY id DESC LIMIT 1""",
                (project, finding["fingerprint"]),
            )
            if existing:
                record_attempt(
                    project,
                    existing[0]["id"],
                    "detection",
                    "passed",
                    "Phoenix found this security issue again.",
                    f"{finding['file']}:{finding['line']} — {finding['message']}",
                )
                continue
            finding_id = query(
                """INSERT INTO findings(
                       project,ts,file,line,line_end,message,status,severity,category,
                       application_status,repair_status,confidence,finding_status,
                       rule_id,fingerprint,evidence,root_cause,impact,recommended_fix,
                       security_property
                   ) VALUES(?,?,?,?,?,?,
                            ?,?,?,?,?,
                            ?,?,?,?,?,?,?,?,?)""",
                (
                    project,
                    time.time(),
                    finding["file"],
                    finding["line"],
                    finding["line_end"],
                    finding["message"],
                    "detected",
                    finding["severity"],
                    finding["category"],
                    "not_requested",
                    "not_started",
                    finding["confidence"],
                    "potential",
                    finding["rule_id"],
                    finding["fingerprint"],
                    finding["evidence"],
                    finding["root_cause"],
                    finding["impact"],
                    finding["recommended_fix"],
                    finding["security_property"],
                ),
            )
            record_attempt(
                project,
                finding_id,
                "detection",
                "passed",
                "Phoenix found a security issue.",
                f"{finding['file']}:{finding['line']} — {finding['message']}",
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
