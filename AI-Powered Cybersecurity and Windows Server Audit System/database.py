"""Audit store. Backend selected by DATABASE_URL (per spec: SQLite/PostgreSQL).

- Default (unset): SQLite file ``secureops.db`` — zero-config lab setup.
- ``DATABASE_URL=sqlite:///path/to.db`` or a plain ``.db`` path: SQLite.
- ``DATABASE_URL=postgresql://...`` (or ``postgres://...``): PostgreSQL via
  ``psycopg`` v3 (``pip install "psycopg[binary]"``). Schema is backend-portable.
"""
import json
import os
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "secureops.db"


def _backend():
    url = (os.environ.get("DATABASE_URL") or "").strip()
    if not url or url.startswith("sqlite:") or url.endswith(".db"):
        return "sqlite"
    if url.startswith("postgres"):
        return "postgres"
    raise ValueError("Unsupported DATABASE_URL (use sqlite or postgresql://)")


def _sqlite_path():
    url = (os.environ.get("DATABASE_URL") or "").strip()
    if url.startswith("sqlite:"):
        return url.split("sqlite:", 1)[1].lstrip("/")
    if url.endswith(".db"):
        return url
    return str(DB_PATH)


SCHEMA_SQLITE = """
CREATE TABLE IF NOT EXISTS audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT DEFAULT (datetime('now')),
    hostname TEXT,
    raw_json TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER,
    check_id TEXT,
    title TEXT,
    severity TEXT,
    score INTEGER,
    details TEXT,
    remediation TEXT,
    ai_summary TEXT,
    status TEXT DEFAULT 'open',
    FOREIGN KEY (audit_id) REFERENCES audits(id)
);
"""

SCHEMA_PG = [
    """CREATE TABLE IF NOT EXISTS audits (
    id SERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ DEFAULT now(),
    hostname TEXT,
    raw_json TEXT
)""",
    """CREATE TABLE IF NOT EXISTS findings (
    id SERIAL PRIMARY KEY,
    audit_id INTEGER REFERENCES audits(id),
    check_id TEXT,
    title TEXT,
    severity TEXT,
    score INTEGER,
    details TEXT,
    remediation TEXT,
    ai_summary TEXT,
    status TEXT DEFAULT 'open'
)""",
]


def get_db():
    if _backend() == "postgres":
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError:
            raise RuntimeError('PostgreSQL backend needs: pip install "psycopg[binary]"')
        return psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row)
    conn = sqlite3.connect(_sqlite_path())
    conn.row_factory = sqlite3.Row
    return conn


def _q(sql):
    """Translate ? placeholders to backend paramstyle."""
    return sql.replace("?", "%s") if _backend() == "postgres" else sql


def _close(conn):
    try:
        conn.close()
    except Exception:
        pass


def init_db():
    conn = get_db()
    if _backend() == "postgres":
        with conn.cursor() as cur:
            for stmt in SCHEMA_PG:
                cur.execute(stmt)
            cur.execute("ALTER TABLE findings ADD COLUMN IF NOT EXISTS status TEXT DEFAULT 'open'")
            cur.execute("UPDATE findings SET status='open' WHERE status IS NULL")
        conn.commit()
    else:
        conn.executescript(SCHEMA_SQLITE)
        try:
            conn.execute("ALTER TABLE findings ADD COLUMN status TEXT DEFAULT 'open'")
        except Exception:
            pass
        try:
            conn.execute("UPDATE findings SET status='open' WHERE status IS NULL")
        except Exception:
            pass
        conn.commit()
    _close(conn)


def save_audit(hostname, raw):
    conn = get_db()
    payload = json.dumps(raw, default=str)
    if _backend() == "postgres":
        with conn.cursor() as cur:
            cur.execute("INSERT INTO audits (hostname, raw_json) VALUES (%s, %s) RETURNING id",
                        (hostname, payload))
            audit_id = cur.fetchone()["id"]
        conn.commit()
    else:
        cur = conn.execute(_q("INSERT INTO audits (hostname, raw_json) VALUES (?, ?)"),
                           (hostname, payload))
        audit_id = cur.lastrowid
        conn.commit()
    _close(conn)
    return audit_id


def save_findings(audit_id, findings):
    conn = get_db()
    sql = _q("""INSERT INTO findings
               (audit_id, check_id, title, severity, score, details, remediation, ai_summary)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""")
    params = [(audit_id, f.get("check_id"), f.get("title"), f.get("severity"),
               f.get("score", 0), f.get("details", ""), f.get("remediation", ""),
               f.get("ai_summary", "")) for f in findings]
    if _backend() == "postgres":
        with conn.cursor() as cur:
            cur.executemany(sql, params)
        conn.commit()
    else:
        conn.executemany(sql, params)
        conn.commit()
    _close(conn)


def _order():
    return """ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1
           WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, score DESC"""


def _fetch(conn, sql, params=()):
    if _backend() == "postgres":
        with conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
        _close(conn)
        return [dict(r) for r in rows]
    rows = conn.execute(sql, params).fetchall()
    _close(conn)
    return [dict(r) for r in rows]


def latest_findings(limit=200):
    conn = get_db()
    ph = "%s" if _backend() == "postgres" else "?"
    return _fetch(conn,
        f"""SELECT * FROM findings WHERE audit_id = (SELECT MAX(id) FROM audits)
           {_order()} LIMIT {ph}""",
        (limit,))


def findings_for_audit(audit_id, limit=200):
    conn = get_db()
    ph = "%s" if _backend() == "postgres" else "?"
    return _fetch(conn, f"SELECT * FROM findings WHERE audit_id = {ph} {_order()} LIMIT {ph}",
                  (audit_id, limit))


def latest_audit():
    conn = get_db()
    rows = _fetch(conn, "SELECT * FROM audits ORDER BY id DESC LIMIT 1")
    if _backend() == "postgres":
        # created_at is datetime -> stringify for template/API consistency
        for r in rows:
            if r.get("created_at") is not None:
                r["created_at"] = str(r["created_at"])
    return rows[0] if rows else None


def get_audit(audit_id):
    conn = get_db()
    ph = "%s" if _backend() == "postgres" else "?"
    rows = _fetch(conn, f"SELECT * FROM audits WHERE id = {ph}", (audit_id,))
    if rows and rows[0].get("created_at") is not None:
        rows[0]["created_at"] = str(rows[0]["created_at"])
    return rows[0] if rows else None


def prev_audit(audit_id):
    """The audit created just before the given one (None if first)."""
    conn = get_db()
    ph = "%s" if _backend() == "postgres" else "?"
    rows = _fetch(conn,
        f"SELECT * FROM audits WHERE id < {ph} ORDER BY id DESC LIMIT 1", (audit_id,))
    return rows[0] if rows else None


def list_audits(limit=20):
    conn = get_db()
    ph = "%s" if _backend() == "postgres" else "?"
    return _fetch(conn,
        f"""SELECT a.id, a.created_at, a.hostname,
                  (SELECT COUNT(*) FROM findings f WHERE f.audit_id = a.id) AS total,
                  (SELECT COUNT(*) FROM findings f WHERE f.audit_id = a.id AND f.severity IN ('Critical','High')) AS hi,
                  (SELECT COUNT(*) FROM findings f WHERE f.audit_id = a.id AND COALESCE(f.status,'open')='acked') AS acked
           FROM audits a ORDER BY a.id DESC LIMIT {ph}""",
        (limit,))


def set_status(finding_id, status):
    if status not in ("open", "acked"):
        raise ValueError("status must be open or acked")
    conn = get_db()
    ph = "%s" if _backend() == "postgres" else "?"
    if _backend() == "postgres":
        with conn.cursor() as cur:
            cur.execute(f"UPDATE findings SET status = {ph} WHERE id = {ph}", (status, finding_id))
            changed = cur.rowcount
        conn.commit()
        _close(conn)
        return changed
    cur = conn.execute(f"UPDATE findings SET status = {ph} WHERE id = {ph}", (status, finding_id))
    conn.commit()
    changed = cur.rowcount
    _close(conn)
    return changed
