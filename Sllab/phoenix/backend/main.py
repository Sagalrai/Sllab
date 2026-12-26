"""Phoenix API. Run: uvicorn main:app   |   Agent token: python main.py token"""
import json, os, secrets, sys, time, sqlite3, shutil, re, subprocess
import hashlib
import stat
import tempfile
from pathlib import Path
import jwt
from dotenv import load_dotenv
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

from analysis.findings import investigate
from analysis.semgrep import scan
from database.models import init, query, log, transition_finding
from monitoring.receiver import router
from project_registry import ensure_default_project, project_id, project_target, validate_target_path
from repair.patch_generator import sha
from verification.test_runner import verify

if __name__ == "__main__" and sys.argv[1:2] == ["token"]:
    project = sys.argv[2] if len(sys.argv) == 3 else "demo"
    if len(sys.argv) > 3 or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", project):
        raise SystemExit("Usage: python main.py token [project-id]")
    init()
    ensure_default_project()
    if not query("SELECT id FROM projects WHERE id=?", (project,)):
        raise SystemExit(f"Unknown project: {project}")
    print(jwt.encode({"project": project, "exp": int(time.time()) + 7 * 86400},
                     os.environ["PHOENIX_JWT_SECRET"], algorithm="HS256"))
    sys.exit()

for key, minimum in (("PHOENIX_JWT_SECRET", 32), ("PHOENIX_ADMIN_KEY", 16)):
    if len(os.getenv(key, "")) < minimum:
        raise SystemExit(f"{key} must be at least {minimum} characters")

init()
ensure_default_project()
app = FastAPI(title="Phoenix")
app.add_middleware(CORSMiddleware, allow_origins=[os.getenv("DASHBOARD_ORIGIN", "http://localhost:3001")],
                   allow_methods=["GET", "POST"], allow_headers=["content-type", "x-admin-key"])
app.include_router(router)
BACKUP_ROOT = Path(os.getenv("PHOENIX_BACKUP_DIR", Path(__file__).resolve().parent / ".phoenix-backups")).resolve()
PATCHABLE_FILES = {Path("lib/auth.mjs")}

class ProjectInput(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    target_path: str = Field(min_length=1, max_length=4096)
    allow_gemini: bool = False

class ProjectGeminiInput(BaseModel):
    allow_gemini: bool

def admin(x_admin_key: str = Header("")):
    if not secrets.compare_digest(x_admin_key.encode(), os.environ["PHOENIX_ADMIN_KEY"].encode()):
        raise HTTPException(401, "Invalid admin key")
    return os.getenv("PHOENIX_ADMIN_ID", "admin")

def docker_available():
    executable = shutil.which("docker")
    if not executable:
        return False
    try:
        result = subprocess.run(
            [executable, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=2, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0

def target_file(relative_file: str, project: str) -> Path:
    rel = Path(relative_file)
    if rel not in PATCHABLE_FILES or rel.is_absolute() or ".." in rel.parts:
        raise HTTPException(400, "Finding path is not patchable")
    root = project_target(project)
    candidate = root / rel
    try:
        path = candidate.resolve()
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(400, "Finding path is not a safe local file") from None
    if path != candidate or not path.is_relative_to(root) or not path.is_file():
        raise HTTPException(400, "Finding path is outside the configured local target")
    return path

def atomic_write(path: Path, content: bytes, mode: int):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.phoenix-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise

def write_backup(backup: Path, content: bytes):
    backup_root = backup.parents[2]
    backup_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(backup_root, 0o700)
    backup.parents[1].mkdir(exist_ok=True, mode=0o700)
    os.chmod(backup.parents[1], 0o700)
    backup.parent.mkdir(exist_ok=True, mode=0o700)
    os.chmod(backup.parent, 0o700)
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(backup.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)

@app.get("/health")
def health():
    return {
        "status": "ok",
        "gemini_configured": bool(os.getenv("GEMINI_API_KEY", "").strip()),
        "semgrep_installed": bool(
            shutil.which("semgrep") or Path(sys.executable).with_name("semgrep").is_file()
        ),
        "docker_available": docker_available(),
    }

@app.get("/projects", dependencies=[Depends(admin)])
def projects():
    result = []
    for row in query(
        "SELECT id,name,target_path,created_at,gemini_enabled FROM projects ORDER BY created_at,id"
    ):
        try:
            project_target(row["id"])
            available = True
        except HTTPException:
            available = False
        result.append({
            "id": row["id"],
            "name": row["name"],
            "target_name": Path(row["target_path"]).name,
            "available": available,
            "gemini_enabled": bool(row["gemini_enabled"]),
            "created_at": row["created_at"],
            "finding_count": query("SELECT COUNT(*) AS count FROM findings WHERE project=?", (row["id"],))[0]["count"],
            "event_count": query("SELECT COUNT(*) AS count FROM events WHERE project=?", (row["id"],))[0]["count"],
        })
    return result

@app.post("/projects", status_code=201, dependencies=[Depends(admin)])
def create_project(payload: ProjectInput):
    name = payload.name.strip()
    if not name:
        raise HTTPException(400, "Project name is required")
    target = validate_target_path(payload.target_path)
    if query("SELECT id FROM projects WHERE target_path=?", (str(target),)):
        raise HTTPException(409, "That local target is already registered")
    identifier = project_id(name)
    try:
        query(
            """INSERT INTO projects(id,name,target_path,created_at,gemini_enabled)
               VALUES(?,?,?,?,?)""",
            (identifier, name, str(target), time.time(), int(payload.allow_gemini)),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(409, "A project with that target already exists") from None
    log(identifier, f"Local source target registered by {os.getenv('PHOENIX_ADMIN_ID', 'admin')}")
    return {
        "id": identifier,
        "name": name,
        "target_name": target.name,
        "available": True,
        "gemini_enabled": payload.allow_gemini,
        "finding_count": 0,
        "event_count": 0,
    }

@app.post("/projects/{project}/gemini")
def set_project_gemini(project: str, payload: ProjectGeminiInput, actor: str = Depends(admin)):
    if not query("SELECT id FROM projects WHERE id=?", (project,)):
        raise HTTPException(404, "Project not found")
    query(
        "UPDATE projects SET gemini_enabled=? WHERE id=?",
        (int(payload.allow_gemini), project),
    )
    log(
        project,
        f"Gemini repair {'enabled' if payload.allow_gemini else 'disabled'} by {actor}",
    )
    return {"ok": True, "gemini_enabled": payload.allow_gemini}

@app.post("/projects/{project}/scan", status_code=202)
def start_scan(project: str, tasks: BackgroundTasks, actor: str = Depends(admin)):
    target = project_target(project)
    log(project, f"Source scan requested by {actor}")
    tasks.add_task(investigate, project, target)
    return {"ok": True, "status": "queued"}

@app.get("/projects/{project}/state", dependencies=[Depends(admin)])
def state(project: str):
    if not query("SELECT id FROM projects WHERE id=?", (project,)):
        raise HTTPException(404, "Project not found")
    events = query("SELECT * FROM events WHERE project=? ORDER BY id DESC LIMIT 100", (project,))
    return {
        "events": [{**json.loads(e["data"]), "id": e["id"], "ts": e["ts"], "rule": e["rule"]} for e in events],
        "findings": query("SELECT id,ts,file,line,message,status,diff,logs,original,patched,decision_by,decision_at,applied_at,application_status,severity,category FROM findings WHERE project=? ORDER BY id DESC", (project,)),
        "timeline": query("SELECT * FROM timeline WHERE project=? ORDER BY id DESC LIMIT 100", (project,)),
    }

@app.post("/projects/{project}/findings/{fid}/approve")
def approve(project: str, fid: int, actor: str = Depends(admin)):
    decision_at = time.time()
    if not transition_finding(
        project, fid, "awaiting_approval", "applying",
        decision_by=actor, decision_at=decision_at, application_status="applying",
    ):
        rows = query("SELECT id FROM findings WHERE id=? AND project=?", (fid, project))
        if not rows:
            raise HTTPException(404, "Finding not found")
        raise HTTPException(409, "Finding is not awaiting approval")

    log(project, f"Patch approved by {actor} at {decision_at:.3f}; application started for finding {fid}")
    rows = query("SELECT * FROM findings WHERE id=? AND project=?", (fid, project))
    finding = rows[0]
    try:
        path = target_file(finding["file"], project)
    except HTTPException as exc:
        transition_finding(project, fid, "applying", "failed", application_status="failed")
        log(project, f"Patch application rejected for finding {fid}: unsafe target path")
        raise exc
    if not finding["patched"] or not finding["base_sha"] or not finding["original"]:
        transition_finding(project, fid, "applying", "failed", application_status="failed")
        log(project, f"Patch application failed for finding {fid}: proposal metadata is incomplete")
        raise HTTPException(409, "Patch proposal is incomplete")

    try:
        original_bytes = path.read_bytes()
    except OSError as exc:
        transition_finding(project, fid, "applying", "failed", application_status="failed")
        log(project, f"Patch application failed for finding {fid}: {type(exc).__name__}")
        raise HTTPException(500, "Could not safely read the target file") from None
    try:
        original_text = original_bytes.decode("utf-8")
    except UnicodeDecodeError:
        transition_finding(project, fid, "applying", "failed", application_status="failed")
        log(project, f"Patch application rejected for finding {fid}: target is not UTF-8")
        raise HTTPException(409, "Target file is not valid UTF-8") from None
    if sha(original_text) != finding["base_sha"]:
        transition_finding(project, fid, "applying", "failed", application_status="failed")
        log(project, f"Patch application rejected for finding {fid}: target changed after verification")
        raise HTTPException(409, "File changed since the patch was generated")
    if original_text != finding["original"]:
        transition_finding(project, fid, "applying", "failed", application_status="failed")
        log(project, f"Patch application rejected for finding {fid}: stored source does not match target")
        raise HTTPException(409, "Stored source does not match the current target")

    mode = stat.S_IMODE(path.stat().st_mode)
    backup_root = BACKUP_ROOT.resolve()
    target = project_target(project)
    if backup_root == target or backup_root.is_relative_to(target):
        transition_finding(project, fid, "applying", "failed", application_status="failed")
        raise HTTPException(500, "Backup directory must be outside the local target")
    backup = (backup_root / str(fid) / finding["file"]).resolve()
    if not backup.is_relative_to(backup_root):
        transition_finding(project, fid, "applying", "failed", application_status="failed")
        raise HTTPException(400, "Backup path is outside the configured backup directory")

    try:
        write_backup(backup, original_bytes)
        if sha(path.read_text(encoding="utf-8")) != finding["base_sha"]:
            transition_finding(project, fid, "applying", "failed", application_status="failed")
            log(project, f"Patch application rejected for finding {fid}: target changed during approval")
            raise HTTPException(409, "File changed during patch approval")
        atomic_write(path, finding["patched"].encode("utf-8"), mode)
    except HTTPException:
        raise
    except OSError as exc:
        try:
            current_bytes = path.read_bytes()
        except OSError:
            current_bytes = None
        if current_bytes != original_bytes and backup.is_file():
            try:
                atomic_write(path, backup.read_bytes(), mode)
            except OSError:
                pass
        try:
            restored = path.read_bytes() == original_bytes
        except OSError:
            restored = False
        status = "rolled_back" if restored and current_bytes != original_bytes else "failed"
        transition_finding(project, fid, "applying", status, application_status=status)
        log(project, f"Patch application failed for finding {fid}: {type(exc).__name__}; status {status}")
        raise HTTPException(500, "Could not safely apply the approved patch") from None

    applied_at = time.time()
    transition_finding(
        project, fid, "applying", "applied",
        applied_at=applied_at, application_status="applied",
    )
    log(project, f"Verified patch bytes applied atomically for finding {fid} at {applied_at:.3f}")

    try:
        tests_passed, verification_report = verify(finding["patched"], finding["file"], target)
        live_findings = scan(target)
        semgrep_passed = not any(item["file"] == finding["file"] for item in live_findings)
        verification_report += (
            "\nOriginal target Semgrep rescan: "
            + ("PASS (vulnerability no longer detected)" if semgrep_passed
               else "FAIL (vulnerability still detected)")
        )
        verified = tests_passed and semgrep_passed
    except Exception as exc:
        verified = False
        verification_report = f"Post-application verification failed: {type(exc).__name__}"

    query("UPDATE findings SET logs=? WHERE id=? AND project=?", (verification_report, fid, project))
    if verified:
        transition_finding(project, fid, "applied", "verified", application_status="verified")
        log(project, f"Post-application tests and Semgrep passed for finding {fid}")
        return {"ok": True, "status": "verified", "verification": verification_report}

    try:
        backup_bytes = backup.read_bytes()
        atomic_write(path, backup_bytes, mode)
    except OSError:
        pass
    try:
        restored = hashlib.sha256(path.read_bytes()).digest() == hashlib.sha256(original_bytes).digest()
    except OSError:
        restored = False
    if restored:
        transition_finding(project, fid, "applied", "rolled_back", application_status="rolled_back")
        log(project, f"Post-application verification failed; original restored from backup for finding {fid}")
        raise HTTPException(422, detail={"status": "rolled_back", "verification": verification_report})
    transition_finding(project, fid, "applied", "failed", application_status="failed")
    log(project, f"CRITICAL: verification failed and automatic rollback failed for finding {fid}")
    raise HTTPException(500, detail={"status": "failed", "verification": verification_report})

@app.post("/projects/{project}/findings/{fid}/reject")
def reject(project: str, fid: int, actor: str = Depends(admin)):
    decision_at = time.time()
    if not transition_finding(
        project, fid, "awaiting_approval", "rejected",
        decision_by=actor, decision_at=decision_at, application_status="rejected",
    ):
        rows = query("SELECT id FROM findings WHERE id=? AND project=?", (fid, project))
        if not rows:
            raise HTTPException(404, "Finding not found")
        raise HTTPException(409, "Finding is not awaiting approval")
    log(project, f"Patch rejected by {actor} at {decision_at:.3f} for finding {fid}")
    return {"ok": True, "status": "rejected"}

@app.post("/projects/{project}/findings/{fid}/retest")
def retest(project: str, fid: int, actor: str = Depends(admin)):
    """Runs the sandbox tests against the file as it is on disk now."""
    rows = query("SELECT file FROM findings WHERE id=? AND project=?", (fid, project))
    if not rows:
        raise HTTPException(404, "No such finding")
    path = target_file(rows[0]["file"], project)
    passed, logs = verify(path.read_text(), rows[0]["file"], project_target(project))
    log(project, f"Re-test requested by {actor} for {rows[0]['file']}: {'passed' if passed else 'failed'}")
    return {"passed": passed, "logs": logs}
