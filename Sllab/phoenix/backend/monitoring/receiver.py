"""Agent event receiver. The JWT decides the project, never the request body."""
import json, os, time
import jwt
from fastapi import APIRouter, BackgroundTasks, Header, HTTPException
from pydantic import BaseModel, Field
from analysis.findings import investigate
from database.models import query, log
from monitoring.log_analyzer import analyze
from project_registry import project_target

router = APIRouter()

class Event(BaseModel):
    type: str = Field(pattern="^(login|admin_login|access_denied)$")
    username: str = Field(max_length=200)
    status: int = Field(ge=100, le=599)
    ip: str = Field(max_length=64)

def project_of(authorization: str = Header("")):
    try:
        claims = jwt.decode(authorization.removeprefix("Bearer "), os.environ["PHOENIX_JWT_SECRET"],
                            algorithms=["HS256"], options={"require": ["exp", "project"]})
        project = claims["project"]
        if not isinstance(project, str) or not query("SELECT id FROM projects WHERE id=?", (project,)):
            raise HTTPException(401, "Invalid agent project")
        return project
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid agent token")

@router.get("/agent/ping")
def ping(authorization: str = Header("")):
    return {"project": project_of(authorization)}

@router.post("/events", status_code=202)
def receive(event: Event, tasks: BackgroundTasks, authorization: str = Header("")):
    project = project_of(authorization)
    rule = analyze(event.username)
    repairable = bool(rule)  # only the SQL rules have an automated repair
    if not rule and event.type == "access_denied":
        rule = "Access control violation"
    elif not rule and event.status == 401:
        recent = query("SELECT data FROM events WHERE project=? AND ts>?", (project, time.time() - 60))
        if sum(json.loads(e["data"])["status"] == 401 for e in recent) == 4:
            rule = "Repeated failed logins"
    query("INSERT INTO events(project,ts,data,rule) VALUES(?,?,?,?)",
          (project, time.time(), json.dumps(event.model_dump()), rule))
    if rule:
        log(project, f"Suspicious login from {event.ip}: {rule} (HTTP {event.status})")
    if repairable:
        tasks.add_task(investigate, project, project_target(project))
    return {"suspicious": bool(rule)}
