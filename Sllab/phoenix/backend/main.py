"""Phoenix API. Run: uvicorn main:app   |   Agent token: python main.py token"""
import json, os, secrets, sys, time
from pathlib import Path
import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

from analysis.semgrep import TARGET
from database.models import init, query, log
from monitoring.receiver import router
from repair.patch_generator import sha
from verification.test_runner import verify

if __name__ == "__main__" and sys.argv[1:] == ["token"]:
    print(jwt.encode({"project": "demo", "exp": int(time.time()) + 7 * 86400},
                     os.environ["PHOENIX_JWT_SECRET"], algorithm="HS256"))
    sys.exit()

for key, minimum in (("PHOENIX_JWT_SECRET", 32), ("PHOENIX_ADMIN_KEY", 16)):
    if len(os.getenv(key, "")) < minimum:
        raise SystemExit(f"{key} must be at least {minimum} characters")

init()
app = FastAPI(title="Phoenix")
app.add_middleware(CORSMiddleware, allow_origins=[os.getenv("DASHBOARD_ORIGIN", "http://localhost:3001")],
                   allow_methods=["GET", "POST"], allow_headers=["x-admin-key"])
app.include_router(router)

def admin(x_admin_key: str = Header("")):
    if not secrets.compare_digest(x_admin_key.encode(), os.environ["PHOENIX_ADMIN_KEY"].encode()):
        raise HTTPException(401, "Invalid admin key")

@app.get("/projects/{project}/state", dependencies=[Depends(admin)])
def state(project: str):
    events = query("SELECT * FROM events WHERE project=? ORDER BY id DESC LIMIT 100", (project,))
    return {
        "events": [{**json.loads(e["data"]), "id": e["id"], "ts": e["ts"], "rule": e["rule"]} for e in events],
        "findings": query("SELECT id,ts,file,line,message,status,diff,logs,original,patched FROM findings WHERE project=? ORDER BY id DESC", (project,)),
        "timeline": query("SELECT * FROM timeline WHERE project=? ORDER BY id DESC LIMIT 100", (project,)),
    }

@app.post("/projects/{project}/findings/{fid}/approve", dependencies=[Depends(admin)])
def approve(project: str, fid: int):
    rows = query("SELECT * FROM findings WHERE id=? AND project=? AND status='awaiting_approval'", (fid, project))
    if not rows:
        raise HTTPException(409, "Nothing to approve")
    f = rows[0]
    path = TARGET / f["file"]
    if sha(path.read_text()) != f["base_sha"]:
        raise HTTPException(409, "File changed since the patch was generated")
    path.write_text(f["patched"])
    query("UPDATE findings SET status='applied' WHERE id=?", (fid,))
    log(project, f"Developer approved and applied patch to {f['file']}")
    return {"ok": True}

@app.post("/projects/{project}/findings/{fid}/retest", dependencies=[Depends(admin)])
def retest(project: str, fid: int):
    """Runs the sandbox tests against the file as it is on disk now."""
    rows = query("SELECT file FROM findings WHERE id=? AND project=?", (fid, project))
    if not rows:
        raise HTTPException(404, "No such finding")
    passed, logs = verify((TARGET / rows[0]["file"]).read_text())
    log(project, f"Re-test of {rows[0]['file']}: {'passed' if passed else 'failed'}")
    return {"passed": passed, "logs": logs}
