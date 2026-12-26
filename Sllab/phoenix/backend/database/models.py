"""SQLite storage. `timeline` is the append-only audit log."""
import json, os, sqlite3, time

DB = os.getenv("PHOENIX_DB", "phoenix.db")

def query(sql, args=()):
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        with con:
            cur = con.execute(sql, args)
            return [dict(r) for r in cur.fetchall()] if cur.description else cur.lastrowid
    finally:
        con.close()

def init():
    query("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, project TEXT, ts REAL, data TEXT, rule TEXT)")
    query("""CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, project TEXT, ts REAL, file TEXT,
             line INTEGER, message TEXT, status TEXT, diff TEXT, patched TEXT, base_sha TEXT, logs TEXT,
             severity TEXT NOT NULL DEFAULT 'high', category TEXT NOT NULL DEFAULT 'Injection')""")
    query("CREATE TABLE IF NOT EXISTS timeline(id INTEGER PRIMARY KEY, project TEXT, ts REAL, message TEXT)")
    query("""CREATE TABLE IF NOT EXISTS projects(
             id TEXT PRIMARY KEY, name TEXT NOT NULL, target_path TEXT NOT NULL UNIQUE,
             created_at REAL NOT NULL, gemini_enabled INTEGER NOT NULL DEFAULT 0)""")

    columns = {c["name"] for c in query("PRAGMA table_info(findings)")}
    migrations = {
        "original": "TEXT",
        "decision_by": "TEXT",
        "decision_at": "REAL",
        "applied_at": "REAL",
        "application_status": "TEXT NOT NULL DEFAULT 'pending'",
        "severity": "TEXT NOT NULL DEFAULT 'high'",
        "category": "TEXT NOT NULL DEFAULT 'Injection'",
    }
    for name, definition in migrations.items():
        if name not in columns:
            query(f"ALTER TABLE findings ADD COLUMN {name} {definition}")
    project_columns = {c["name"] for c in query("PRAGMA table_info(projects)")}
    if "gemini_enabled" not in project_columns:
        query("ALTER TABLE projects ADD COLUMN gemini_enabled INTEGER NOT NULL DEFAULT 0")
    query(
        """UPDATE findings SET application_status=status
           WHERE application_status='pending'
           AND status IN ('awaiting_approval','rejected','applying','applied','verified','failed','rolled_back')"""
    )

def transition_finding(project, finding_id, expected_status, status, **updates):
    allowed = {"decision_by", "decision_at", "applied_at", "application_status", "logs"}
    if updates.keys() - allowed:
        raise ValueError("Unsupported finding transition fields")
    assignments = ["status=?"] + [f"{name}=?" for name in updates]
    values = [status, *updates.values(), finding_id, project, expected_status]
    con = sqlite3.connect(DB, timeout=10)
    try:
        with con:
            cursor = con.execute(
                f"UPDATE findings SET {', '.join(assignments)} WHERE id=? AND project=? AND status=?",
                values,
            )
            return cursor.rowcount == 1
    finally:
        con.close()

def log(project, message):
    query("INSERT INTO timeline(project,ts,message) VALUES(?,?,?)", (project, time.time(), message))
