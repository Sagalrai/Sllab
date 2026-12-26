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
             line INTEGER, message TEXT, status TEXT, diff TEXT, patched TEXT, base_sha TEXT, logs TEXT)""")
    query("CREATE TABLE IF NOT EXISTS timeline(id INTEGER PRIMARY KEY, project TEXT, ts REAL, message TEXT)")

    if "original" not in [c["name"] for c in query("PRAGMA table_info(findings)")]:
        query("ALTER TABLE findings ADD COLUMN original TEXT")

def log(project, message):
    query("INSERT INTO timeline(project,ts,message) VALUES(?,?,?)", (project, time.time(), message))
