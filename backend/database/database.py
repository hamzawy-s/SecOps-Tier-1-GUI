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
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def _ensure_column(cur, table: str, column: str, decl: str):
    """Add a column to an existing table when it is missing (non-destructive)."""
    existing = {row[1] for row in cur.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in existing:
        cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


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
            email TEXT,
            active INTEGER NOT NULL DEFAULT 1,
            must_change_password INTEGER NOT NULL DEFAULT 0,
            password_changed_at TEXT,
            created_at TEXT NOT NULL,
            created_by TEXT
        )""")
        # Idempotent schema upgrade for databases created before these columns existed.
        _ensure_column(cur, "users", "email", "TEXT")
        _ensure_column(cur, "users", "must_change_password", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(cur, "users", "password_changed_at", "TEXT")
        cur.execute("""
        CREATE TABLE IF NOT EXISTS provisioning_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL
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
        from backend.database.tier3 import ensure_schema
        ensure_schema(cur)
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
VALID_ROLES = {"TIER1_ANALYST", "TIER2_ANALYST", "TIER3_ANALYST", "ADMIN"}


def create_user(username, password_hash, role, display_name=None, created_by=None, email=None, must_change_password=False, password_changed_at=None):
    init_db()
    role = str(role or "").strip().upper()
    if role not in VALID_ROLES:
        raise ValueError("Invalid role")
    username = str(username or "").strip()
    if len(username) < 3:
        raise ValueError("Username too short")
    email = (str(email).strip() if email else None) or None
    with _lock:
        conn = get_conn()
        cur = conn.execute("""
            INSERT INTO users(username, password_hash, role, display_name, email, active,
                              must_change_password, password_changed_at, created_at, created_by)
            VALUES(?,?,?,?,?,1,?,?,?,?)
        """, (
            username, password_hash, role, (display_name or username).strip(), email,
            1 if must_change_password else 0, password_changed_at,
            datetime.now(timezone.utc).isoformat(), created_by,
        ))
        conn.commit()
        rid = cur.lastrowid
        conn.close()
        return rid


def get_user_by_id(user_id):
    init_db()
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE id=?", (int(user_id),)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_admins(include_inactive=True):
    init_db()
    conn = get_conn()
    sql = "SELECT * FROM users WHERE role='ADMIN'"
    if not include_inactive:
        sql += " AND active=1"
    rows = conn.execute(sql + " ORDER BY id ASC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_user_identity(user_id, username, role, display_name, email):
    init_db()
    role = str(role or "").strip().upper()
    if role not in VALID_ROLES:
        raise ValueError("Invalid role")
    username = str(username or "").strip()
    if len(username) < 3:
        raise ValueError("Username too short")
    with _lock:
        conn = get_conn()
        conn.execute(
            "UPDATE users SET username=?, role=?, display_name=?, email=? WHERE id=?",
            (username, role, (display_name or username).strip(), (str(email).strip() if email else None) or None, int(user_id)),
        )
        conn.commit()
        conn.close()


def set_user_password(user_id, password_hash, must_change_password=False):
    init_db()
    with _lock:
        conn = get_conn()
        conn.execute(
            "UPDATE users SET password_hash=?, must_change_password=?, password_changed_at=? WHERE id=?",
            (
                password_hash,
                1 if must_change_password else 0,
                None if must_change_password else datetime.now(timezone.utc).isoformat(),
                int(user_id),
            ),
        )
        conn.commit()
        conn.close()


def set_must_change_password(user_id, required: bool):
    init_db()
    with _lock:
        conn = get_conn()
        conn.execute("UPDATE users SET must_change_password=? WHERE id=?", (1 if required else 0, int(user_id)))
        conn.commit()
        conn.close()


def get_provisioning_state(key: str):
    init_db()
    conn = get_conn()
    row = conn.execute("SELECT value FROM provisioning_state WHERE key=?", (str(key),)).fetchone()
    conn.close()
    return row["value"] if row else None


def set_provisioning_state(key: str, value: str):
    init_db()
    with _lock:
        conn = get_conn()
        conn.execute(
            "INSERT INTO provisioning_state(key, value, updated_at) VALUES(?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (str(key), str(value), datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
        conn.close()


def get_user_by_username(username):
    init_db()
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE username=?", (str(username or "").strip(),)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_users():
    init_db()
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, username, role, display_name, email, active, must_change_password, "
        "password_changed_at, created_at, created_by FROM users ORDER BY id ASC"
    ).fetchall()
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
