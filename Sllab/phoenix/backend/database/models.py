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
             severity TEXT NOT NULL DEFAULT 'high', category TEXT NOT NULL DEFAULT 'Injection',
             repair_status TEXT NOT NULL DEFAULT 'not_started',
             validation_status TEXT NOT NULL DEFAULT 'not_started',
             docker_status TEXT NOT NULL DEFAULT 'not_started',
             semgrep_status TEXT NOT NULL DEFAULT 'not_started',
             error_stage TEXT, error_message TEXT, retryable INTEGER NOT NULL DEFAULT 0)""")
    query("CREATE TABLE IF NOT EXISTS timeline(id INTEGER PRIMARY KEY, project TEXT, ts REAL, message TEXT)")
    query("""CREATE TABLE IF NOT EXISTS workflow_attempts(
             id INTEGER PRIMARY KEY,
             project TEXT NOT NULL,
             finding_id INTEGER,
             ts REAL NOT NULL,
             stage TEXT NOT NULL,
             result TEXT NOT NULL,
             summary TEXT NOT NULL,
             details TEXT,
             retryable INTEGER NOT NULL DEFAULT 0,
             retry_after_at REAL)""")
    query("""CREATE TABLE IF NOT EXISTS repair_proposals(
             id INTEGER PRIMARY KEY,
             project TEXT NOT NULL,
             finding_id INTEGER NOT NULL,
             attempt INTEGER NOT NULL,
             ts REAL NOT NULL,
             original TEXT NOT NULL DEFAULT '',
             explanation TEXT NOT NULL DEFAULT '',
             remaining_risks TEXT NOT NULL DEFAULT '',
             diff TEXT NOT NULL,
             patched TEXT NOT NULL,
             base_sha TEXT NOT NULL,
             validation_status TEXT NOT NULL,
             docker_status TEXT NOT NULL DEFAULT 'not_started',
             semgrep_status TEXT NOT NULL DEFAULT 'not_started',
             UNIQUE(finding_id,attempt))""")
    query("CREATE INDEX IF NOT EXISTS workflow_attempts_project_id ON workflow_attempts(project,id)")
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
        "repair_status": "TEXT NOT NULL DEFAULT 'not_started'",
        "validation_status": "TEXT NOT NULL DEFAULT 'not_started'",
        "docker_status": "TEXT NOT NULL DEFAULT 'not_started'",
        "semgrep_status": "TEXT NOT NULL DEFAULT 'not_started'",
        "error_stage": "TEXT",
        "error_message": "TEXT",
        "retryable": "INTEGER NOT NULL DEFAULT 0",
        "line_end": "INTEGER",
        "confidence": "TEXT NOT NULL DEFAULT 'low'",
        "finding_status": "TEXT NOT NULL DEFAULT 'potential'",
        "rule_id": "TEXT",
        "fingerprint": "TEXT",
        "evidence": "TEXT NOT NULL DEFAULT ''",
        "root_cause": "TEXT NOT NULL DEFAULT ''",
        "impact": "TEXT NOT NULL DEFAULT ''",
        "recommended_fix": "TEXT NOT NULL DEFAULT ''",
        "security_property": "TEXT NOT NULL DEFAULT ''",
        "repair_explanation": "TEXT NOT NULL DEFAULT ''",
        "remaining_risks": "TEXT NOT NULL DEFAULT ''",
    }
    for name, definition in migrations.items():
        if name not in columns:
            query(f"ALTER TABLE findings ADD COLUMN {name} {definition}")
    query("DROP INDEX IF EXISTS findings_project_fingerprint")
    query(
        """CREATE UNIQUE INDEX findings_project_fingerprint
           ON findings(project,fingerprint)
           WHERE fingerprint IS NOT NULL
             AND status NOT IN ('verified','applied','rejected','rolled_back')"""
    )
    project_columns = {c["name"] for c in query("PRAGMA table_info(projects)")}
    if "gemini_enabled" not in project_columns:
        query("ALTER TABLE projects ADD COLUMN gemini_enabled INTEGER NOT NULL DEFAULT 0")
    attempt_columns = {
        column["name"] for column in query("PRAGMA table_info(workflow_attempts)")
    }
    if "retry_after_at" not in attempt_columns:
        query("ALTER TABLE workflow_attempts ADD COLUMN retry_after_at REAL")
    query(
        """UPDATE findings SET application_status=status
           WHERE application_status='pending'
           AND status IN ('awaiting_approval','rejected','applying','applied','verified','failed','rolled_back')"""
    )
    query(
        """INSERT INTO workflow_attempts(
               project,finding_id,ts,stage,result,summary,details,retryable
           )
           SELECT f.project,f.id,
               COALESCE((
                   SELECT t.ts FROM timeline t
                   WHERE t.project=f.project
                     AND t.message LIKE '%Gemini API request failed (network or timeout)%'
                   ORDER BY ABS(t.ts-f.ts), t.id
                   LIMIT 1
               ),f.ts),
               'repair_generation','failed',
               'The previous Gemini request failed; its exact cause was not saved.',
               f.logs,1
           FROM findings f
           WHERE f.application_status='failed'
             AND f.logs='Gemini API request failed (network or timeout)'
             AND NOT EXISTS (
                 SELECT 1 FROM workflow_attempts a
                 WHERE a.finding_id=f.id AND a.stage='repair_generation'
             )"""
    )
    query(
        """UPDATE findings
           SET status='detected',application_status='not_requested',
               repair_status='failed',error_stage='repair_generation',
               error_message='The old log did not say whether this was a timeout or connection problem.',
               retryable=1
           WHERE application_status='failed'
             AND logs='Gemini API request failed (network or timeout)'"""
    )

def transition_finding(project, finding_id, expected_status, status, **updates):
    allowed = {
        "decision_by", "decision_at", "applied_at", "application_status", "logs",
        "repair_status", "validation_status", "docker_status", "semgrep_status",
        "error_stage", "error_message", "retryable", "finding_status",
    }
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

def record_attempt(
    project,
    finding_id,
    stage,
    result,
    summary,
    details="",
    retryable=False,
    ts=None,
    retry_after=None,
):
    timestamp = time.time() if ts is None else ts
    retry_after_at = (
        timestamp + max(0.0, retry_after) if retry_after is not None else None
    )
    attempt_id = query(
        """INSERT INTO workflow_attempts(
               project,finding_id,ts,stage,result,summary,details,retryable,retry_after_at
           ) VALUES(?,?,?,?,?,?,?,?,?)""",
        (
            project,
            finding_id,
            timestamp,
            stage,
            result,
            summary[:300],
            details[:12000],
            int(retryable),
            retry_after_at,
        ),
    )
    query(
        "INSERT INTO timeline(project,ts,message) VALUES(?,?,?)",
        (project, timestamp, summary[:300]),
    )
    return attempt_id

def log(project, message):
    query("INSERT INTO timeline(project,ts,message) VALUES(?,?,?)", (project, time.time(), message))
