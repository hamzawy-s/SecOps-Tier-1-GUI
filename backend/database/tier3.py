import json


def ensure_schema(cur):
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS tier3_cases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL UNIQUE,
        escalation_id TEXT NOT NULL UNIQUE,
        incident_id TEXT NOT NULL,
        source_workflow_id TEXT NOT NULL,
        source_execution_id TEXT NOT NULL,
        source_status TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT 'unknown',
        priority TEXT NOT NULL DEFAULT 'MEDIUM',
        status TEXT NOT NULL DEFAULT 'NEW',
        category TEXT NOT NULL DEFAULT '',
        source_ip TEXT NOT NULL DEFAULT '',
        destination_ip TEXT NOT NULL DEFAULT '',
        affected_host TEXT NOT NULL DEFAULT '',
        affected_assets TEXT NOT NULL DEFAULT '[]',
        detection_source TEXT NOT NULL DEFAULT '',
        first_observed TEXT,
        last_observed TEXT,
        assigned_to TEXT,
        source_context TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        acknowledged_at TEXT,
        contained_at TEXT,
        resolved_at TEXT,
        closed_at TEXT
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_cases_status ON tier3_cases(status);
    CREATE INDEX IF NOT EXISTS ix_tier3_cases_severity ON tier3_cases(severity);
    CREATE INDEX IF NOT EXISTS ix_tier3_cases_incident ON tier3_cases(incident_id);
    CREATE INDEX IF NOT EXISTS ix_tier3_cases_assignment ON tier3_cases(assigned_to);

    CREATE TABLE IF NOT EXISTS tier3_case_status_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL REFERENCES tier3_cases(id) ON DELETE CASCADE,
        from_status TEXT,
        to_status TEXT NOT NULL,
        actor TEXT NOT NULL,
        reason TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_status_history_case ON tier3_case_status_history(case_id, id);

    CREATE TABLE IF NOT EXISTS tier3_notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL REFERENCES tier3_cases(id) ON DELETE CASCADE,
        analyst TEXT NOT NULL,
        note_type TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_notes_case ON tier3_notes(case_id, id);

    CREATE TABLE IF NOT EXISTS tier3_evidence (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL REFERENCES tier3_cases(id) ON DELETE CASCADE,
        evidence_type TEXT NOT NULL,
        title TEXT NOT NULL,
        reference TEXT NOT NULL,
        source TEXT NOT NULL,
        collected_at TEXT,
        sha256 TEXT,
        classification TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT '',
        added_by TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_evidence_case ON tier3_evidence(case_id, id);

    CREATE TABLE IF NOT EXISTS tier3_iocs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        indicator_type TEXT NOT NULL,
        value TEXT NOT NULL,
        source TEXT NOT NULL,
        first_observed TEXT,
        last_observed TEXT,
        confidence INTEGER NOT NULL,
        classification TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(indicator_type, value)
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_iocs_type_value ON tier3_iocs(indicator_type, value);

    CREATE TABLE IF NOT EXISTS tier3_case_iocs (
        case_id INTEGER NOT NULL REFERENCES tier3_cases(id) ON DELETE CASCADE,
        ioc_id INTEGER NOT NULL REFERENCES tier3_iocs(id) ON DELETE CASCADE,
        evidence_id INTEGER REFERENCES tier3_evidence(id) ON DELETE SET NULL,
        linked_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY(case_id, ioc_id)
    );

    CREATE TABLE IF NOT EXISTS tier3_mitre_mappings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL REFERENCES tier3_cases(id) ON DELETE CASCADE,
        tactic TEXT NOT NULL,
        technique_id TEXT NOT NULL,
        technique_name TEXT NOT NULL,
        subtechnique_id TEXT NOT NULL DEFAULT '',
        confidence INTEGER NOT NULL,
        evidence_id INTEGER REFERENCES tier3_evidence(id) ON DELETE SET NULL,
        ioc_id INTEGER REFERENCES tier3_iocs(id) ON DELETE SET NULL,
        timeline_event TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        added_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(case_id, technique_id, subtechnique_id, evidence_id, ioc_id)
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_mitre_case ON tier3_mitre_mappings(case_id, id);

    CREATE TABLE IF NOT EXISTS tier3_hunts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        hunt_id TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        hypothesis TEXT NOT NULL,
        objective TEXT NOT NULL DEFAULT '',
        scope TEXT NOT NULL DEFAULT '',
        earliest TEXT NOT NULL,
        latest TEXT NOT NULL,
        data_sources TEXT NOT NULL DEFAULT '[]',
        search_query TEXT NOT NULL,
        findings TEXT NOT NULL DEFAULT '',
        related_iocs TEXT NOT NULL DEFAULT '[]',
        related_cases TEXT NOT NULL DEFAULT '[]',
        mitre_techniques TEXT NOT NULL DEFAULT '[]',
        analyst TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'DRAFT',
        conclusion TEXT NOT NULL DEFAULT '',
        last_run_status TEXT,
        last_run_at TEXT,
        result_count INTEGER,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_hunts_status ON tier3_hunts(status);

    CREATE TABLE IF NOT EXISTS tier3_hunt_cases (
        hunt_id INTEGER NOT NULL REFERENCES tier3_hunts(id) ON DELETE CASCADE,
        case_id INTEGER NOT NULL REFERENCES tier3_cases(id) ON DELETE CASCADE,
        linked_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY(hunt_id, case_id)
    );

    CREATE TABLE IF NOT EXISTS tier3_hunt_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        hunt_id INTEGER NOT NULL REFERENCES tier3_hunts(id) ON DELETE CASCADE,
        analyst TEXT NOT NULL,
        search_query TEXT NOT NULL,
        earliest TEXT NOT NULL,
        latest TEXT NOT NULL,
        ok INTEGER NOT NULL,
        result_count INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_hunt_runs_hunt ON tier3_hunt_runs(hunt_id, id);

    CREATE TABLE IF NOT EXISTS tier3_response_actions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action_id TEXT NOT NULL UNIQUE,
        case_id INTEGER NOT NULL REFERENCES tier3_cases(id) ON DELETE CASCADE,
        category TEXT NOT NULL,
        target TEXT NOT NULL,
        justification TEXT NOT NULL,
        expected_impact TEXT NOT NULL,
        risk_assessment TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        status TEXT NOT NULL,
        execution_status TEXT NOT NULL DEFAULT 'NOT_EXECUTED',
        approved_by TEXT,
        approval_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED',
        execution_timestamp TEXT,
        execution_evidence TEXT NOT NULL DEFAULT '',
        result TEXT NOT NULL DEFAULT '',
        rollback_instructions TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_actions_status ON tier3_response_actions(status);
    CREATE INDEX IF NOT EXISTS ix_tier3_actions_case ON tier3_response_actions(case_id, id);

    CREATE TABLE IF NOT EXISTS tier3_response_approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action_id INTEGER NOT NULL REFERENCES tier3_response_actions(id) ON DELETE CASCADE,
        decision TEXT NOT NULL,
        analyst TEXT NOT NULL,
        notes TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_approvals_action ON tier3_response_approvals(action_id, id);

    CREATE TABLE IF NOT EXISTS tier3_root_cause (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL UNIQUE REFERENCES tier3_cases(id) ON DELETE CASCADE,
        finding_status TEXT NOT NULL DEFAULT 'SUSPECTED',
        initial_attack_vector TEXT NOT NULL DEFAULT '',
        entry_point TEXT NOT NULL DEFAULT '',
        affected_systems TEXT NOT NULL DEFAULT '',
        attack_timeline TEXT NOT NULL DEFAULT '',
        root_cause TEXT NOT NULL DEFAULT '',
        contributing_factors TEXT NOT NULL DEFAULT '',
        control_failures TEXT NOT NULL DEFAULT '',
        detection_gaps TEXT NOT NULL DEFAULT '',
        compromise_scope TEXT NOT NULL DEFAULT '',
        business_impact TEXT NOT NULL DEFAULT '',
        data_exposure TEXT NOT NULL DEFAULT '',
        persistence_assessment TEXT NOT NULL DEFAULT '',
        lateral_movement_assessment TEXT NOT NULL DEFAULT '',
        confidence INTEGER NOT NULL DEFAULT 0,
        supporting_evidence TEXT NOT NULL DEFAULT '[]',
        corrective_actions TEXT NOT NULL DEFAULT '',
        preventive_actions TEXT NOT NULL DEFAULT '',
        updated_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tier3_remediation (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        remediation_id TEXT NOT NULL UNIQUE,
        case_id INTEGER NOT NULL REFERENCES tier3_cases(id) ON DELETE CASCADE,
        description TEXT NOT NULL,
        responsible_person TEXT NOT NULL,
        priority TEXT NOT NULL,
        due_date TEXT,
        status TEXT NOT NULL DEFAULT 'PENDING',
        verification_criteria TEXT NOT NULL,
        evidence TEXT NOT NULL DEFAULT '',
        completion_timestamp TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_remediation_case ON tier3_remediation(case_id, id);
    CREATE INDEX IF NOT EXISTS ix_tier3_remediation_status ON tier3_remediation(status);

    CREATE TABLE IF NOT EXISTS tier3_lessons (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL REFERENCES tier3_cases(id) ON DELETE CASCADE,
        category TEXT NOT NULL,
        finding TEXT NOT NULL,
        recommendation TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PROPOSED',
        analyst TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_lessons_case ON tier3_lessons(case_id, id);

    CREATE TABLE IF NOT EXISTS tier3_reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        report_id TEXT NOT NULL UNIQUE,
        case_id INTEGER NOT NULL REFERENCES tier3_cases(id) ON DELETE CASCADE,
        generated_by TEXT NOT NULL,
        report_data TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_tier3_reports_case ON tier3_reports(case_id, id);

    CREATE TABLE IF NOT EXISTS tier3_sla_targets (
        severity TEXT PRIMARY KEY,
        acknowledge_minutes INTEGER NOT NULL,
        contain_minutes INTEGER NOT NULL,
        resolve_minutes INTEGER NOT NULL,
        updated_by TEXT NOT NULL DEFAULT 'system',
        updated_at TEXT NOT NULL
    );
    """)
    hunt_columns = {row[1] for row in cur.execute("PRAGMA table_info(tier3_hunts)").fetchall()}
    if "related_cases" not in hunt_columns:
        cur.execute("ALTER TABLE tier3_hunts ADD COLUMN related_cases TEXT NOT NULL DEFAULT '[]'")
    cur.executemany(
        "INSERT OR IGNORE INTO tier3_sla_targets(severity, acknowledge_minutes, contain_minutes, resolve_minutes, updated_at) VALUES(?,?,?,?,?)",
        [
            ("CRITICAL", 15, 60, 1440, _now()),
            ("HIGH", 60, 240, 2880, _now()),
            ("MEDIUM", 240, 1440, 10080, _now()),
            ("LOW", 1440, 4320, 20160, _now()),
            ("INFORMATIONAL", 2880, 10080, 43200, _now()),
        ],
    )


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def _case_id(conn, case_id):
    row = conn.execute("SELECT id FROM tier3_cases WHERE case_id=?", (case_id,)).fetchone()
    return int(row["id"]) if row else None


def _decode(row, fields):
    if not row:
        return None
    value = dict(row)
    for field in fields:
        try:
            value[field] = json.loads(value.get(field) or "[]")
        except (TypeError, ValueError):
            value[field] = []
    return value


def insert_case(record):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute("""
                INSERT OR IGNORE INTO tier3_cases
                (case_id, escalation_id, incident_id, source_workflow_id, source_execution_id,
                 source_status, title, description, severity, priority, category, source_ip,
                 destination_ip, affected_host, affected_assets, detection_source,
                 first_observed, last_observed, source_context, created_at, updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                record["case_id"], record["escalation_id"], record["incident_id"],
                record["source_workflow_id"], record["source_execution_id"], record["source_status"],
                record["title"], record.get("description", ""), record.get("severity", "unknown"),
                record.get("priority", "MEDIUM"), record.get("category", ""), record.get("source_ip", ""),
                record.get("destination_ip", ""), record.get("affected_host", ""),
                json.dumps(record.get("affected_assets", []), ensure_ascii=False),
                record.get("detection_source", ""), record.get("first_observed"), record.get("last_observed"),
                json.dumps(record["source_context"], ensure_ascii=False, default=str),
                record["created_at"], record["updated_at"],
            ))
            inserted = cur.rowcount == 1
            row = conn.execute(
                "SELECT * FROM tier3_cases WHERE escalation_id=?",
                (record["escalation_id"],),
            ).fetchone()
            if inserted and row:
                conn.execute("""
                    INSERT INTO tier3_case_status_history(case_id, from_status, to_status, actor, reason, created_at)
                    VALUES(?,NULL,'NEW','shuffle-sync','Imported from WF3 TIER2_ACTION_REQUIRED',?)
                """, (row["id"], record["created_at"]))
            conn.commit()
            return {"inserted": inserted, "case": _decode(row, ("affected_assets", "source_context"))}
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def list_cases(status=None, severity=None, query=None, limit=200):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        clauses = []
        params = []
        if status:
            clauses.append("status=?")
            params.append(status)
        if severity:
            clauses.append("upper(severity)=?")
            params.append(severity)
        if query:
            clauses.append("(case_id LIKE ? OR incident_id LIKE ? OR title LIKE ? OR affected_host LIKE ?)")
            params.extend([f"%{query}%"] * 4)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = conn.execute(
            "SELECT * FROM tier3_cases" + where + " ORDER BY created_at DESC LIMIT ?",
            (*params, int(limit)),
        ).fetchall()
        return [_decode(row, ("affected_assets", "source_context")) for row in rows]
    finally:
        conn.close()


def get_case(case_id):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        row = conn.execute("SELECT * FROM tier3_cases WHERE case_id=?", (case_id,)).fetchone()
        return _decode(row, ("affected_assets", "source_context"))
    finally:
        conn.close()


def set_assignment(case_id, assigned_to, actor, at):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            internal_id = _case_id(conn, case_id)
            if internal_id is None:
                conn.rollback()
                return False
            conn.execute("UPDATE tier3_cases SET assigned_to=?, updated_at=? WHERE id=?", (assigned_to, at, internal_id))
            conn.execute(
                "INSERT INTO tier3_case_status_history(case_id, from_status, to_status, actor, reason, created_at) VALUES(?,?,?,?,?,?)",
                (internal_id, None, "ASSIGNED", actor, f"Assigned to {assigned_to}", at),
            )
            conn.commit()
            return True
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def transition_case(case_id, expected_status, new_status, actor, reason, at):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT id,status FROM tier3_cases WHERE case_id=?", (case_id,)).fetchone()
            if not row:
                conn.rollback()
                return "missing"
            if row["status"] != expected_status:
                conn.rollback()
                return "conflict"
            fields = ["status=?", "updated_at=?"]
            values = [new_status, at]
            if new_status == "TRIAGED":
                fields.append("acknowledged_at=COALESCE(acknowledged_at,?)")
                values.append(at)
            if new_status == "CONTAINED":
                fields.append("contained_at=?")
                values.append(at)
            if new_status == "RESOLVED":
                fields.append("resolved_at=?")
                values.append(at)
            if new_status == "CLOSED":
                fields.append("closed_at=?")
                values.append(at)
            values.append(row["id"])
            conn.execute(f"UPDATE tier3_cases SET {', '.join(fields)} WHERE id=?", values)
            conn.execute("""
                INSERT INTO tier3_case_status_history(case_id,from_status,to_status,actor,reason,created_at)
                VALUES(?,?,?,?,?,?)
            """, (row["id"], expected_status, new_status, actor, reason, at))
            conn.commit()
            return "ok"
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def add_note(case_id, analyst, note_type, content, at):
    return _insert_child("tier3_notes", case_id, {
        "analyst": analyst, "note_type": note_type, "content": content, "created_at": at,
    }, at)


def add_evidence(case_id, values, at):
    return _insert_child("tier3_evidence", case_id, {**values, "created_at": at}, at)


def _insert_child(table, case_id, values, at):
    from backend.database import database
    allowed = {
        "tier3_notes": ("case_id", "analyst", "note_type", "content", "created_at"),
        "tier3_evidence": ("case_id", "evidence_type", "title", "reference", "source", "collected_at", "sha256", "classification", "notes", "added_by", "created_at"),
    }
    columns = allowed[table]
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            internal_id = _case_id(conn, case_id)
            if internal_id is None:
                return None
            record = {"case_id": internal_id, **values}
            cur = conn.execute(
                f"INSERT INTO {table}({','.join(columns)}) VALUES({','.join('?' for _ in columns)})",
                tuple(record[name] for name in columns),
            )
            conn.execute("UPDATE tier3_cases SET updated_at=? WHERE id=?", (at, internal_id))
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


def list_child(table, case_id):
    from backend.database import database
    allowed = {
        "tier3_case_status_history", "tier3_notes", "tier3_evidence",
        "tier3_mitre_mappings", "tier3_response_actions", "tier3_remediation",
        "tier3_lessons", "tier3_reports",
    }
    if table not in allowed:
        raise ValueError("Invalid Tier 3 child table")
    database.init_db()
    conn = database.get_conn()
    try:
        internal_id = _case_id(conn, case_id)
        if internal_id is None:
            return None
        rows = conn.execute(f"SELECT * FROM {table} WHERE case_id=? ORDER BY id", (internal_id,)).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def add_ioc(case_id, values, at):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            internal_id = _case_id(conn, case_id)
            if internal_id is None:
                conn.rollback()
                return None
            conn.execute("""
                INSERT OR IGNORE INTO tier3_iocs
                (indicator_type,value,source,first_observed,last_observed,confidence,classification,notes,created_by,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)
            """, (
                values["indicator_type"], values["value"], values["source"], values.get("first_observed"),
                values.get("last_observed"), values["confidence"], values["classification"],
                values.get("notes", ""), values["created_by"], at,
            ))
            ioc = conn.execute(
                "SELECT * FROM tier3_iocs WHERE indicator_type=? AND value=?",
                (values["indicator_type"], values["value"]),
            ).fetchone()
            conn.execute("""
                INSERT OR IGNORE INTO tier3_case_iocs(case_id,ioc_id,evidence_id,linked_by,created_at)
                VALUES(?,?,?,?,?)
            """, (internal_id, ioc["id"], values.get("evidence_id"), values["created_by"], at))
            conn.commit()
            return dict(ioc)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def list_iocs(case_id=None, query=None):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        clauses = []
        params = []
        if case_id is not None:
            internal_id = _case_id(conn, case_id)
            if internal_id is None:
                return None
            clauses.append("ci.case_id=?")
            params.append(internal_id)
        if query:
            clauses.append("(i.value LIKE ? OR i.indicator_type LIKE ? OR i.classification LIKE ?)")
            params.extend([f"%{query}%"] * 3)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = conn.execute(
            "SELECT i.*, group_concat(DISTINCT c.case_id) AS related_cases "
            "FROM tier3_iocs i LEFT JOIN tier3_case_iocs ci ON ci.ioc_id=i.id "
            "LEFT JOIN tier3_cases c ON c.id=ci.case_id" + where +
            " GROUP BY i.id ORDER BY i.created_at DESC",
            params,
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def add_mitre(case_id, values):
    return _insert_generic_case_child("tier3_mitre_mappings", case_id, values)


def create_hunt(values, at):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            cur = conn.execute("""
                INSERT INTO tier3_hunts
                (hunt_id,title,hypothesis,objective,scope,earliest,latest,data_sources,search_query,
                 findings,related_iocs,related_cases,mitre_techniques,analyst,status,conclusion,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                values["hunt_id"], values["title"], values["hypothesis"], values.get("objective", ""),
                values.get("scope", ""), values["earliest"], values["latest"],
                json.dumps(values.get("data_sources", [])), values["search_query"],
                values.get("findings", ""), json.dumps(values.get("related_iocs", [])),
                json.dumps(values.get("related_cases", [])),
                json.dumps(values.get("mitre_techniques", [])), values["analyst"],
                values.get("status", "DRAFT"), values.get("conclusion", ""), at, at,
            ))
            for case_id in values.get("related_cases", []):
                internal_case_id = _case_id(conn, case_id)
                conn.execute(
                    "INSERT OR IGNORE INTO tier3_hunt_cases(hunt_id,case_id,linked_by,created_at) VALUES(?,?,?,?)",
                    (cur.lastrowid, internal_case_id, values["analyst"], at),
                )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


def list_hunts():
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        return [_decode(row, ("data_sources", "related_iocs", "related_cases", "mitre_techniques"))
                for row in conn.execute("SELECT * FROM tier3_hunts ORDER BY updated_at DESC").fetchall()]
    finally:
        conn.close()


def get_hunt(hunt_id):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        row = conn.execute("SELECT * FROM tier3_hunts WHERE hunt_id=?", (hunt_id,)).fetchone()
        return _decode(row, ("data_sources", "related_iocs", "related_cases", "mitre_techniques"))
    finally:
        conn.close()


def record_hunt_run(hunt_id, analyst, search_query, earliest, latest, ok, result_count, error, at):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT id FROM tier3_hunts WHERE hunt_id=?", (hunt_id,)).fetchone()
            if not row:
                conn.rollback()
                return False
            conn.execute("""
                INSERT INTO tier3_hunt_runs(hunt_id,analyst,search_query,earliest,latest,ok,result_count,error,created_at)
                VALUES(?,?,?,?,?,?,?,?,?)
            """, (row["id"], analyst, search_query, earliest, latest, int(ok), int(result_count), error, at))
            conn.execute("""
                UPDATE tier3_hunts SET last_run_status=?,last_run_at=?,result_count=?,updated_at=? WHERE id=?
            """, ("SUCCEEDED" if ok else "FAILED", at, int(result_count), at, row["id"]))
            conn.commit()
            return True
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def list_hunt_runs(hunt_id):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        row = conn.execute("SELECT id FROM tier3_hunts WHERE hunt_id=?", (hunt_id,)).fetchone()
        if not row:
            return None
        return [dict(item) for item in conn.execute(
            "SELECT * FROM tier3_hunt_runs WHERE hunt_id=? ORDER BY id DESC LIMIT 100",
            (row["id"],),
        ).fetchall()]
    finally:
        conn.close()


def create_response_action(case_id, values, at):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            internal_id = _case_id(conn, case_id)
            if internal_id is None:
                return None
            cur = conn.execute("""
                INSERT INTO tier3_response_actions
                (action_id,case_id,category,target,justification,expected_impact,risk_assessment,requested_by,
                 status,execution_status,approval_status,execution_evidence,result,rollback_instructions,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                values["action_id"], internal_id, values["category"], values["target"], values["justification"],
                values["expected_impact"], values["risk_assessment"], values["requested_by"], values["status"],
                "NOT_EXECUTED", values["approval_status"], "", "", values.get("rollback_instructions", ""), at, at,
            ))
            conn.execute("UPDATE tier3_cases SET updated_at=? WHERE id=?", (at, internal_id))
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


def get_response_action(action_id):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        row = conn.execute("SELECT * FROM tier3_response_actions WHERE action_id=?", (action_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_response_actions(status=None):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        if status:
            rows = conn.execute(
                "SELECT a.*,c.case_id,c.incident_id FROM tier3_response_actions a JOIN tier3_cases c ON c.id=a.case_id WHERE a.status=? ORDER BY a.created_at DESC",
                (status,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT a.*,c.case_id,c.incident_id FROM tier3_response_actions a JOIN tier3_cases c ON c.id=a.case_id ORDER BY a.created_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def decide_response_action(action_id, expected_status, new_status, approval_status, actor, decision, notes, at):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT id,status FROM tier3_response_actions WHERE action_id=?", (action_id,)).fetchone()
            if not row:
                conn.rollback()
                return "missing"
            if row["status"] != expected_status:
                conn.rollback()
                return "conflict"
            conn.execute("""
                INSERT INTO tier3_response_approvals(action_id,decision,analyst,notes,created_at)
                VALUES(?,?,?,?,?)
            """, (row["id"], decision, actor, notes, at))
            conn.execute("""
                UPDATE tier3_response_actions SET status=?,approval_status=?,approved_by=?,updated_at=? WHERE id=?
            """, (new_status, approval_status, actor, at, row["id"]))
            conn.commit()
            return "ok"
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def update_response_execution(action_id, expected_status, status, execution_status, actor, timestamp, evidence, result):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT id,status,case_id FROM tier3_response_actions WHERE action_id=?", (action_id,)).fetchone()
            if not row:
                conn.rollback()
                return "missing"
            if row["status"] != expected_status:
                conn.rollback()
                return "conflict"
            conn.execute("""
                UPDATE tier3_response_actions SET status=?,execution_status=?,execution_timestamp=?,
                    execution_evidence=?,result=?,updated_at=? WHERE id=?
            """, (status, execution_status, timestamp, evidence, result, timestamp, row["id"]))
            conn.execute("UPDATE tier3_cases SET updated_at=? WHERE id=?", (timestamp, row["case_id"]))
            conn.commit()
            return "ok"
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def save_root_cause(case_id, values, actor, at):
    from backend.database import database
    database.init_db()
    columns = (
        "finding_status", "initial_attack_vector", "entry_point", "affected_systems", "attack_timeline",
        "root_cause", "contributing_factors", "control_failures", "detection_gaps", "compromise_scope",
        "business_impact", "data_exposure", "persistence_assessment", "lateral_movement_assessment",
        "confidence", "supporting_evidence", "corrective_actions", "preventive_actions",
    )
    with database._lock:
        conn = database.get_conn()
        try:
            internal_id = _case_id(conn, case_id)
            if internal_id is None:
                return None
            exists = conn.execute("SELECT id FROM tier3_root_cause WHERE case_id=?", (internal_id,)).fetchone()
            assignments = ",".join(f"{column}=excluded.{column}" for column in columns)
            update = f"""
                INSERT INTO tier3_root_cause(case_id,{','.join(columns)},updated_by,created_at,updated_at)
                VALUES({','.join('?' for _ in range(len(columns)+4))})
                ON CONFLICT(case_id) DO UPDATE SET {assignments},updated_by=excluded.updated_by,updated_at=excluded.updated_at
            """
            vals = []
            for name in columns:
                val = values.get(name, [] if name == "supporting_evidence" else (0 if name == "confidence" else ""))
                vals.append(json.dumps(val, ensure_ascii=False) if name == "supporting_evidence" else val)
            vals.extend([actor, at, at])
            conn.execute(update, (internal_id, *vals))
            conn.execute("UPDATE tier3_cases SET updated_at=? WHERE id=?", (at, internal_id))
            row = conn.execute("SELECT * FROM tier3_root_cause WHERE case_id=?", (internal_id,)).fetchone()
            conn.commit()
            return dict(row)
        finally:
            conn.close()


def get_root_cause(case_id):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        internal_id = _case_id(conn, case_id)
        if internal_id is None:
            return None
        row = conn.execute("SELECT * FROM tier3_root_cause WHERE case_id=?", (internal_id,)).fetchone()
        if not row:
            return None
        result = dict(row)
        try:
            result["supporting_evidence"] = json.loads(result.get("supporting_evidence") or "[]")
        except ValueError:
            result["supporting_evidence"] = []
        return result
    finally:
        conn.close()


def add_remediation(case_id, values, at):
    return _insert_generic_case_child("tier3_remediation", case_id, {**values, "created_at": at, "updated_at": at})


def update_remediation(remediation_id, expected_status, status, evidence, completion_timestamp, at):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT id,status FROM tier3_remediation WHERE remediation_id=?", (remediation_id,)).fetchone()
            if not row:
                conn.rollback()
                return "missing"
            if row["status"] != expected_status:
                conn.rollback()
                return "conflict"
            conn.execute("""
                UPDATE tier3_remediation SET status=?,evidence=?,completion_timestamp=?,updated_at=? WHERE id=?
            """, (status, evidence, completion_timestamp, at, row["id"]))
            conn.commit()
            return "ok"
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def add_lesson(case_id, values, at):
    return _insert_generic_case_child("tier3_lessons", case_id, {**values, "created_at": at})


def _insert_generic_case_child(table, case_id, values):
    from backend.database import database
    columns_by_table = {
        "tier3_mitre_mappings": ("case_id", "tactic", "technique_id", "technique_name", "subtechnique_id", "confidence", "evidence_id", "ioc_id", "timeline_event", "notes", "added_by", "created_at"),
        "tier3_remediation": ("remediation_id", "case_id", "description", "responsible_person", "priority", "due_date", "status", "verification_criteria", "evidence", "completion_timestamp", "created_by", "created_at", "updated_at"),
        "tier3_lessons": ("case_id", "category", "finding", "recommendation", "status", "analyst", "created_at"),
        "tier3_reports": ("report_id", "case_id", "generated_by", "report_data", "created_at"),
    }
    columns = columns_by_table.get(table)
    if not columns:
        raise ValueError("Invalid Tier 3 child table")
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            internal_id = _case_id(conn, case_id)
            if internal_id is None:
                return None
            record = {"case_id": internal_id, **values}
            cur = conn.execute(
                f"INSERT INTO {table}({','.join(columns)}) VALUES({','.join('?' for _ in columns)})",
                tuple(record.get(name) for name in columns),
            )
            conn.execute("UPDATE tier3_cases SET updated_at=? WHERE id=?", (values.get("updated_at") or values.get("created_at"), internal_id))
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


def save_report(case_id, report_id, actor, report_data, at):
    return _insert_generic_case_child("tier3_reports", case_id, {
        "report_id": report_id, "generated_by": actor,
        "report_data": json.dumps(report_data, ensure_ascii=False, default=str),
        "created_at": at,
    })


def get_sla_targets():
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        return {row["severity"]: dict(row) for row in conn.execute("SELECT * FROM tier3_sla_targets").fetchall()}
    finally:
        conn.close()


def save_sla_target(severity, values, actor, at):
    from backend.database import database
    database.init_db()
    with database._lock:
        conn = database.get_conn()
        try:
            conn.execute("""
                INSERT INTO tier3_sla_targets(severity,acknowledge_minutes,contain_minutes,resolve_minutes,updated_by,updated_at)
                VALUES(?,?,?,?,?,?)
                ON CONFLICT(severity) DO UPDATE SET acknowledge_minutes=excluded.acknowledge_minutes,
                    contain_minutes=excluded.contain_minutes,resolve_minutes=excluded.resolve_minutes,
                    updated_by=excluded.updated_by,updated_at=excluded.updated_at
            """, (
                severity, values["acknowledge_minutes"], values["contain_minutes"],
                values["resolve_minutes"], actor, at,
            ))
            conn.commit()
        finally:
            conn.close()


def dashboard_data(at):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        cases = conn.execute("SELECT * FROM tier3_cases").fetchall()
        actions = conn.execute("SELECT status,COUNT(*) AS count FROM tier3_response_actions GROUP BY status").fetchall()
        remediation = conn.execute("SELECT status,COUNT(*) AS count FROM tier3_remediation GROUP BY status").fetchall()
        action_counts = {row["status"]: int(row["count"]) for row in actions}
        remediation_counts = {row["status"]: int(row["count"]) for row in remediation}
        sla_rows = conn.execute("SELECT * FROM tier3_sla_targets").fetchall()
        sla = {row["severity"]: dict(row) for row in sla_rows}
        transitions = conn.execute("""
            SELECT case_id,from_status,to_status,created_at
            FROM tier3_case_status_history ORDER BY id
        """).fetchall()
        acknowledged_at = {}
        contained_at = {}
        for transition in transitions:
            case_key = int(transition["case_id"])
            if transition["from_status"] == "NEW" and case_key not in acknowledged_at:
                acknowledged_at[case_key] = transition["created_at"]
            if transition["to_status"] == "CONTAINED" and case_key not in contained_at:
                contained_at[case_key] = transition["created_at"]
        total_resolution_minutes = 0.0
        resolved_count = 0
        total_acknowledgement_minutes = 0.0
        acknowledged_count = 0
        total_containment_minutes = 0.0
        contained_count = 0
        overdue = 0
        for row in cases:
            created = row["created_at"]
            resolved = row["resolved_at"]
            target = sla.get(str(row["severity"] or "").upper(), {}).get("resolve_minutes")
            try:
                from datetime import datetime
                start = datetime.fromisoformat(created)
                end = datetime.fromisoformat(resolved or at)
                elapsed = (end - start).total_seconds() / 60
                if resolved:
                    total_resolution_minutes += elapsed
                    resolved_count += 1
                is_overdue = False
                case_key = int(row["id"])
                ack_time = acknowledged_at.get(case_key)
                contain_time = contained_at.get(case_key)
                ack_target = sla.get(str(row["severity"] or "").upper(), {}).get("acknowledge_minutes")
                contain_target = sla.get(str(row["severity"] or "").upper(), {}).get("contain_minutes")
                if ack_time:
                    total_acknowledgement_minutes += (datetime.fromisoformat(ack_time) - start).total_seconds() / 60
                    acknowledged_count += 1
                elif not resolved and ack_target and elapsed > ack_target:
                    is_overdue = True
                if contain_time:
                    total_containment_minutes += (datetime.fromisoformat(contain_time) - start).total_seconds() / 60
                    contained_count += 1
                elif not resolved and contain_target and elapsed > contain_target:
                    is_overdue = True
                if not resolved and target and elapsed > target:
                    is_overdue = True
                overdue += int(is_overdue)
            except (TypeError, ValueError):
                continue
        return {
            "total_cases": len(cases),
            "new_escalations": sum(1 for row in cases if row["status"] == "NEW"),
            "under_investigation": sum(1 for row in cases if row["status"] == "UNDER_INVESTIGATION"),
            "critical_incidents": sum(1 for row in cases if str(row["severity"]).upper() == "CRITICAL" and row["status"] not in ("RESOLVED", "CLOSED")),
            "high_incidents": sum(1 for row in cases if str(row["severity"]).upper() == "HIGH" and row["status"] not in ("RESOLVED", "CLOSED")),
            "pending_approvals": action_counts.get("PENDING_APPROVAL", 0),
            "pending_containment": sum(1 for row in cases if row["status"] == "CONTAINMENT_PENDING"),
            "pending_recovery": sum(1 for row in cases if row["status"] == "RECOVERY_PENDING"),
            "resolved_incidents": sum(1 for row in cases if row["status"] in ("RESOLVED", "CLOSED")),
            "overdue_cases": overdue,
            "average_resolution_minutes": round(total_resolution_minutes / resolved_count, 1) if resolved_count else None,
            "average_acknowledgement_minutes": round(total_acknowledgement_minutes / acknowledged_count, 1) if acknowledged_count else None,
            "average_containment_minutes": round(total_containment_minutes / contained_count, 1) if contained_count else None,
            "remediation_counts": remediation_counts,
            "last_updated": at,
        }
    finally:
        conn.close()


def list_audit(limit=200):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        return [dict(row) for row in conn.execute(
            "SELECT id,event_type,actor,incident_id,details,created_at FROM audit_log "
            "WHERE event_type LIKE 'tier3_%' ORDER BY id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()]
    finally:
        conn.close()


def list_approvals():
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        return [dict(row) for row in conn.execute("""
            SELECT a.*,r.action_id,r.category,r.target,r.requested_by,r.status AS action_status,
                   c.case_id,c.incident_id
            FROM tier3_response_actions r
            JOIN tier3_cases c ON c.id=r.case_id
            LEFT JOIN tier3_response_approvals a ON a.action_id=r.id
            WHERE r.status='PENDING_APPROVAL' OR a.id IS NOT NULL
            ORDER BY COALESCE(a.created_at,r.created_at) DESC
        """).fetchall()]
    finally:
        conn.close()


def list_all_remediation():
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        return [dict(row) for row in conn.execute("""
            SELECT r.*,c.case_id AS tier3_case_id,c.incident_id FROM tier3_remediation r
            JOIN tier3_cases c ON c.id=r.case_id ORDER BY r.updated_at DESC
        """).fetchall()]
    finally:
        conn.close()


def get_report(report_id):
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        row = conn.execute("""
            SELECT r.report_id,c.case_id AS tier3_case_id,c.incident_id,
                   r.generated_by,r.created_at,r.report_data
            FROM tier3_reports r
            JOIN tier3_cases c ON c.id=r.case_id WHERE r.report_id=?
        """, (report_id,)).fetchone()
        if not row:
            return None
        result = dict(row)
        try:
            result["report_data"] = json.loads(result["report_data"])
        except (TypeError, ValueError):
            result["report_data"] = {}
        return result
    finally:
        conn.close()


def list_all_reports():
    from backend.database import database
    database.init_db()
    conn = database.get_conn()
    try:
        return [dict(row) for row in conn.execute("""
            SELECT r.report_id,r.case_id,c.case_id AS tier3_case_id,c.incident_id,c.title,
                   r.generated_by,r.created_at
            FROM tier3_reports r JOIN tier3_cases c ON c.id=r.case_id
            ORDER BY r.created_at DESC LIMIT 200
        """).fetchall()]
    finally:
        conn.close()
