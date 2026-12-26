"""Pipeline: scan -> patch -> validate -> verify -> wait for a human."""
import threading, time
from pathlib import Path
from analysis.semgrep import scan
from database.models import query, log
from repair.patch_generator import generate
from verification.test_runner import verify

lock = threading.Lock()  # one repair at a time

def investigate(project: str, target: Path):
    with lock:
        fid = None
        try:
            project_rows = query(
                "SELECT gemini_enabled FROM projects WHERE id=?", (project,)
            )
            if not project_rows:
                raise ValueError("Project is not registered")
            allow_gemini = bool(project_rows[0]["gemini_enabled"])
            findings = scan(target)
            log(project, f"Source scan completed: {len(findings)} finding(s) detected")
            for f in findings:
                if query("SELECT id FROM findings WHERE project=? AND file=? AND status='awaiting_approval'",
                         (project, f["file"])):
                    continue
                fid = query(
                    """INSERT INTO findings(project,ts,file,line,message,status,severity,category)
                       VALUES(?,?,?,?,?,'repairing',?,?)""",
                    (project, time.time(), f["file"], f["line"], f["message"],
                     f["severity"], f["category"]),
                )
                log(project, f"Semgrep found {f['message']} at {f['file']}:{f['line']} for finding {fid}")
                if not allow_gemini:
                    query(
                        """UPDATE findings SET status='detected',application_status='not_requested'
                           WHERE id=? AND project=?""",
                        (fid, project),
                    )
                    log(project, f"Repair generation skipped for finding {fid}: Gemini is not enabled")
                    continue
                patch = generate(target / f["file"], f)
                log(project, f"Gemini proposal generated and passed static validation for finding {fid}")
                query("UPDATE findings SET diff=?,patched=?,base_sha=?,original=?,application_status='verifying' WHERE id=?",
                      (patch["diff"], patch["patched"], patch["base_sha"], patch["original"], fid))
                passed, logs = verify(patch["patched"], f["file"], target)
                status = "awaiting_approval" if passed else "failed"
                app_status = "awaiting_approval" if passed else "failed"
                query("UPDATE findings SET status=?,application_status=?,logs=? WHERE id=?",
                      (status, app_status, logs, fid))
                log(project, f"Isolated verification passed; awaiting approval for finding {fid}" if passed
                    else f"Isolated verification failed for finding {fid}")
        except Exception as e:
            if fid:
                query(
                    """UPDATE findings SET status='failed',application_status='failed',logs=?
                       WHERE id=? AND project=?""",
                    (str(e)[:2000], fid, project),
                )
            log(project, f"Pipeline error for finding {fid}: {type(e).__name__}: {str(e)[:200]}")
