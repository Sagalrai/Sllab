"""Pipeline: scan -> patch -> validate -> verify -> wait for a human."""
import threading, time
from analysis.semgrep import scan, TARGET
from database.models import query, log
from repair.patch_generator import generate
from verification.test_runner import verify

lock = threading.Lock()  # one repair at a time

def investigate(project: str):
    with lock:
        fid = None
        try:
            for f in scan():
                if query("SELECT id FROM findings WHERE project=? AND file=? AND status='awaiting_approval'",
                         (project, f["file"])):
                    continue
                fid = query("INSERT INTO findings(project,ts,file,line,message,status) VALUES(?,?,?,?,?,'repairing')",
                            (project, time.time(), f["file"], f["line"], f["message"]))
                log(project, f"Semgrep found {f['message']} at {f['file']}:{f['line']}")
                patch = generate(TARGET / f["file"], f)
                log(project, "AI patch generated and passed static validation")
                query("UPDATE findings SET diff=?,patched=?,base_sha=?,original=? WHERE id=?",
                      (patch["diff"], patch["patched"], patch["base_sha"], patch["original"], fid))
                passed, logs = verify(patch["patched"])
                status = "awaiting_approval" if passed else "failed"
                query("UPDATE findings SET status=?,logs=? WHERE id=?", (status, logs, fid))
                log(project, "Sandbox tests passed, waiting for approval" if passed else "Sandbox tests failed")
        except Exception as e:
            if fid:
                query("UPDATE findings SET status='failed',logs=? WHERE id=?", (str(e)[:2000], fid))
            log(project, f"Pipeline error: {type(e).__name__}: {str(e)[:200]}")
