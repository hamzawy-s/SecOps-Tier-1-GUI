import sqlite3
import json
import threading
from pathlib import Path
from datetime import datetime, timezone
from backend.security import DATA_DIR, ensure_data_dir

DB_PATH = DATA_DIR / "portal.db"
_lock = threading.Lock()


def get_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("""
        CREATE TABLE IF NOT EXISTS decision_submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            analyst TEXT NOT NULL,
            decision TEXT NOT NULL,
            notes TEXT NOT NULL,
            idempotency_key TEXT NOT NULL UNIQUE,
            workflow_id TEXT,
            webhook_url TEXT,
            execution_id TEXT,
            response_status INTEGER,
            response_body TEXT,
            ok INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )""")
        cur.execute("""
        CREATE TABLE IF NOT EXISTS workflow_refs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            workflow_id TEXT NOT NULL,
            execution_id TEXT,
            stage TEXT,
            status TEXT,
            details TEXT,
            created_at TEXT NOT NULL
        )""")
        cur.execute("""
        CREATE TABLE IF NOT EXISTS incident_cache (
            incident_id TEXT PRIMARY KEY,
            alert_id TEXT,
            source TEXT,
            data TEXT,
            updated_at TEXT NOT NULL
        )""")
        cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            actor TEXT,
            incident_id TEXT,
            details TEXT,
            created_at TEXT NOT NULL
        )""")
        cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            display_name TEXT,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            created_by TEXT
        )""")
        cur.execute("""
        CREATE TABLE IF NOT EXISTS tier2_decision_submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            analyst TEXT NOT NULL,
            decision TEXT NOT NULL,
            notes TEXT NOT NULL,
            idempotency_key TEXT NOT NULL UNIQUE,
            workflow_id TEXT,
            webhook_url TEXT,
            execution_id TEXT,
            response_status INTEGER,
            response_body TEXT,
            ok INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )""")
        conn.commit()
        conn.close()


def log_audit(event_type, actor=None, incident_id=None, details=None):
    init_db()
    with _lock:
        conn = get_conn()
        conn.execute(
            "INSERT INTO audit_log(event_type, actor, incident_id, details, created_at) VALUES(?,?,?,?,?)",
            (event_type, actor, incident_id, json.dumps(details or {}, ensure_ascii=False), datetime.now(timezone.utc).isoformat())
        )
        conn.commit()
        conn.close()


def save_decision(record: dict):
    init_db()
    with _lock:
        conn = get_conn()
        cur = conn.execute("""
            INSERT INTO decision_submissions
            (incident_id, analyst, decision, notes, idempotency_key, workflow_id, webhook_url, execution_id, response_status, response_body, ok, created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            record["incident_id"], record["analyst"], record["decision"], record["notes"],
            record["idempotency_key"], record.get("workflow_id"), record.get("webhook_url"),
            record.get("execution_id"), record.get("response_status"), record.get("response_body"),
            1 if record.get("ok") else 0, record.get("created_at")
        ))
        conn.commit()
        rid = cur.lastrowid
        conn.close()
        return rid


def get_decision_by_idempotency(key: str):
    init_db()
    conn = get_conn()
    row = conn.execute("SELECT * FROM decision_submissions WHERE idempotency_key=?", (key,)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_decisions(incident_id: str):
    init_db()
    conn = get_conn()
    rows = conn.execute("SELECT * FROM decision_submissions WHERE incident_id=? ORDER BY id DESC", (incident_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def save_workflow_ref(incident_id, workflow_id, execution_id, stage, status, details=None):
    init_db()
    with _lock:
        conn = get_conn()
        conn.execute("""
            INSERT INTO workflow_refs(incident_id, workflow_id, execution_id, stage, status, details, created_at)
            VALUES(?,?,?,?,?,?,?)
        """, (incident_id, workflow_id, execution_id, stage, status, json.dumps(details or {}, ensure_ascii=False), datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()


def list_workflow_refs(incident_id: str):
    init_db()
    conn = get_conn()
    rows = conn.execute("SELECT * FROM workflow_refs WHERE incident_id=? ORDER BY id DESC", (incident_id,)).fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["details"] = json.loads(d.get("details") or "{}")
        except Exception:
            pass
        out.append(d)
    return out


# --- users (RBAC) ---
VALID_ROLES = {"TIER1_ANALYST", "TIER2_ANALYST", "ADMIN"}


def create_user(username, password_hash, role, display_name=None, created_by=None):
    init_db()
    role = str(role or "").strip().upper()
    if role not in VALID_ROLES:
        raise ValueError("Invalid role")
    username = str(username or "").strip()
    if len(username) < 3:
        raise ValueError("Username too short")
    with _lock:
        conn = get_conn()
        cur = conn.execute("""
            INSERT INTO users(username, password_hash, role, display_name, active, created_at, created_by)
            VALUES(?,?,?,?,1,?,?)
        """, (username, password_hash, role, (display_name or username).strip(), datetime.now(timezone.utc).isoformat(), created_by))
        conn.commit()
        rid = cur.lastrowid
        conn.close()
        return rid


def get_user_by_username(username):
    init_db()
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE username=?", (str(username or "").strip(),)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_users():
    init_db()
    conn = get_conn()
    rows = conn.execute("SELECT id, username, role, display_name, active, created_at, created_by FROM users ORDER BY id ASC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def count_active_admins():
    init_db()
    conn = get_conn()
    row = conn.execute("SELECT COUNT(*) AS c FROM users WHERE role='ADMIN' AND active=1").fetchone()
    conn.close()
    return int(row["c"] if row else 0)


def set_user_active(user_id, active):
    init_db()
    with _lock:
        conn = get_conn()
        conn.execute("UPDATE users SET active=? WHERE id=?", (1 if active else 0, int(user_id)))
        conn.commit()
        conn.close()


# --- Tier 2 decision submissions (local audit, separate from Tier 1) ---
def save_tier2_decision(record: dict):
    init_db()
    with _lock:
        conn = get_conn()
        cur = conn.execute("""
            INSERT INTO tier2_decision_submissions
            (incident_id, analyst, decision, notes, idempotency_key, workflow_id, webhook_url, execution_id, response_status, response_body, ok, created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            record["incident_id"], record["analyst"], record["decision"], record["notes"],
            record["idempotency_key"], record.get("workflow_id"), record.get("webhook_url"),
            record.get("execution_id"), record.get("response_status"), record.get("response_body"),
            1 if record.get("ok") else 0, record.get("created_at")
        ))
        conn.commit()
        rid = cur.lastrowid
        conn.close()
        return rid


def get_tier2_decision_by_idempotency(key: str):
    init_db()
    conn = get_conn()
    row = conn.execute("SELECT * FROM tier2_decision_submissions WHERE idempotency_key=?", (key,)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_tier2_decisions(incident_id: str):
    init_db()
    conn = get_conn()
    rows = conn.execute("SELECT * FROM tier2_decision_submissions WHERE incident_id=? ORDER BY id DESC", (incident_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]
