"""Registry for explicitly configured local source-checkout targets."""
import os
import re
import time
from pathlib import Path

from fastapi import HTTPException

from database.models import query

PRODUCT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_ROOT = PRODUCT_ROOT / "backend"


def overlaps_product(target: Path) -> bool:
    return target.is_relative_to(PRODUCT_ROOT) or PRODUCT_ROOT.is_relative_to(target)


def configured_path(variable: str, fallback: Path) -> Path:
    value = os.getenv(variable)
    path = Path(value).expanduser() if value else fallback
    if not path.is_absolute():
        path = BACKEND_ROOT / path
    return path.resolve()


DEFAULT_TARGET = configured_path(
    "PHOENIX_TARGET", PRODUCT_ROOT.parent / "Phoenix-Test-Website"
)
TARGET_ROOT = configured_path("PHOENIX_TARGET_ROOT", DEFAULT_TARGET.parent)


def ensure_default_project():
    query(
        """INSERT OR IGNORE INTO projects(id,name,target_path,created_at,gemini_enabled)
           VALUES(?,?,?,?,1)""",
        ("demo", "Phoenix Test Website", str(DEFAULT_TARGET), time.time()),
    )
    query(
        "UPDATE projects SET target_path=?,gemini_enabled=1 WHERE id='demo'",
        (str(DEFAULT_TARGET),),
    )


def project_target(project: str) -> Path:
    rows = query("SELECT target_path FROM projects WHERE id=?", (project,))
    if not rows:
        raise HTTPException(404, "Project not found")
    try:
        target = Path(rows[0]["target_path"]).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(409, "Configured local target is unavailable") from None
    if (
        target == TARGET_ROOT
        or not target.is_relative_to(TARGET_ROOT)
        or overlaps_product(target)
        or not target.is_dir()
    ):
        raise HTTPException(400, "Configured target is outside the approved local target root")
    return target


def validate_target_path(raw_path: str) -> Path:
    try:
        target = Path(raw_path).expanduser().resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(400, "Choose an existing local target directory") from None
    if (
        target == TARGET_ROOT
        or not target.is_relative_to(TARGET_ROOT)
        or overlaps_product(target)
    ):
        raise HTTPException(400, "Target must be a local directory beneath PHOENIX_TARGET_ROOT")
    if not target.is_dir():
        raise HTTPException(400, "Target must be a local directory")
    if not (target / "lib").is_dir() or not (target / "package.json").is_file():
        raise HTTPException(400, "Local source target must contain lib/ and package.json")
    return target


def project_id(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "project"
    return f"{slug}-{os.urandom(3).hex()}"
