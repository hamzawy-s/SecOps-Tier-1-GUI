import hashlib
import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from backend.database import database
from backend.database import tier3 as tier3_db
from backend.integrations import shuffle as shuffle_int
from backend.integrations import splunk as splunk_int


CASE_STATUSES = {
    "NEW", "TRIAGED", "UNDER_INVESTIGATION", "CONTAINMENT_PENDING", "CONTAINED",
    "ERADICATION_PENDING", "ERADICATED", "RECOVERY_PENDING", "RECOVERED",
    "VALIDATION", "RESOLVED", "CLOSED", "ON_HOLD", "PENDING_EXTERNAL_ACTION",
    "REOPENED",
}
CASE_TRANSITIONS = {
    "NEW": {"TRIAGED", "ON_HOLD", "PENDING_EXTERNAL_ACTION"},
    "TRIAGED": {"UNDER_INVESTIGATION", "ON_HOLD", "PENDING_EXTERNAL_ACTION"},
    "UNDER_INVESTIGATION": {"CONTAINMENT_PENDING", "ERADICATION_PENDING", "ON_HOLD", "PENDING_EXTERNAL_ACTION"},
    "CONTAINMENT_PENDING": {"CONTAINED", "UNDER_INVESTIGATION", "ON_HOLD", "PENDING_EXTERNAL_ACTION"},
    "CONTAINED": {"ERADICATION_PENDING", "ON_HOLD", "PENDING_EXTERNAL_ACTION"},
    "ERADICATION_PENDING": {"ERADICATED", "ON_HOLD", "PENDING_EXTERNAL_ACTION"},
    "ERADICATED": {"RECOVERY_PENDING", "ON_HOLD", "PENDING_EXTERNAL_ACTION"},
    "RECOVERY_PENDING": {"RECOVERED", "ON_HOLD", "PENDING_EXTERNAL_ACTION"},
    "RECOVERED": {"VALIDATION", "ON_HOLD"},
    "VALIDATION": {"RESOLVED", "RECOVERY_PENDING", "REOPENED"},
    "RESOLVED": {"CLOSED", "REOPENED"},
    "CLOSED": {"REOPENED"},
    "ON_HOLD": {"TRIAGED", "UNDER_INVESTIGATION", "CONTAINMENT_PENDING", "ERADICATION_PENDING", "RECOVERY_PENDING"},
    "PENDING_EXTERNAL_ACTION": {"TRIAGED", "UNDER_INVESTIGATION", "CONTAINMENT_PENDING", "ERADICATION_PENDING", "RECOVERY_PENDING"},
    "REOPENED": {"TRIAGED", "UNDER_INVESTIGATION"},
}
REMEDIATION_STATUSES = {"PENDING", "IN_PROGRESS", "COMPLETED", "BLOCKED", "VERIFIED"}
REMEDIATION_TRANSITIONS = {
    "PENDING": {"IN_PROGRESS", "BLOCKED"},
    "IN_PROGRESS": {"COMPLETED", "BLOCKED"},
    "BLOCKED": {"IN_PROGRESS"},
    "COMPLETED": {"VERIFIED", "IN_PROGRESS"},
    "VERIFIED": set(),
}
ACTION_CATEGORIES = {
    "BLOCK_IP", "ISOLATE_ENDPOINT", "DISABLE_ACCOUNT", "RESET_CREDENTIALS",
    "BLOCK_DOMAIN", "REMOVE_PERSISTENCE", "QUARANTINE_FILE", "COLLECT_EVIDENCE",
    "REQUEST_MONITORING", "INITIATE_RECOVERY",
}
HIGH_IMPACT_ACTIONS = {
    "BLOCK_IP", "ISOLATE_ENDPOINT", "DISABLE_ACCOUNT", "RESET_CREDENTIALS",
    "BLOCK_DOMAIN", "REMOVE_PERSISTENCE", "QUARANTINE_FILE",
}
IOC_TYPES = {"IPV4", "IPV6", "DOMAIN", "URL", "MD5", "SHA1", "SHA256", "EMAIL", "HOSTNAME", "OTHER"}
IOC_CLASSIFICATIONS = {"UNASSESSED", "NEEDS_REVIEW", "SUSPICIOUS", "CONFIRMED_MALICIOUS", "BENIGN"}
NOTE_TYPES = {"FINDING", "OBSERVATION", "HYPOTHESIS", "QUESTION", "RECOMMENDATION", "GENERAL"}
EVIDENCE_TYPES = {"LOG_REFERENCE", "COMMAND_OUTPUT", "HASH", "SCREENSHOT_REFERENCE", "FILE_REFERENCE", "OTHER"}
SENSITIVE_KEY = re.compile(r"(?:password|passwd|secret|token|api[_-]?key|authorization|cookie)", re.I)
BLOCKED_SPL_COMMAND = re.compile(
    r"\|\s*(?:delete|collect|outputlookup|sendalert|map|script|run|restart|kill|outputcsv|inputlookup\s+append)\b",
    re.I,
)


class Tier3Error(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def _now():
    return datetime.now(timezone.utc).isoformat()


def _text(payload, field, *, required=False, limit=4000):
    value = payload.get(field)
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise Tier3Error(400, f"{field} must be a string")
    value = value.strip()
    if required and not value:
        raise Tier3Error(400, f"{field} is required")
    if len(value) > limit:
        raise Tier3Error(400, f"{field} exceeds the {limit}-character limit")
    return value


def _choice(value, choices, field):
    normalized = str(value or "").strip().upper()
    if normalized not in choices:
        raise Tier3Error(400, f"Invalid {field}")
    return normalized


def _integer(value, field, minimum, maximum):
    if isinstance(value, bool):
        raise Tier3Error(400, f"Invalid {field}")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise Tier3Error(400, f"Invalid {field}")
    if number < minimum or number > maximum:
        raise Tier3Error(400, f"{field} must be between {minimum} and {maximum}")
    return number


def _redact(value, config=None):
    if config is None:
        from backend.security import load_config
        config = load_config()
    if isinstance(value, dict):
        return {
            key: ("[REDACTED]" if SENSITIVE_KEY.search(str(key)) else _redact(item, config))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact(item, config) for item in value]
    if isinstance(value, str):
        from backend.security import redact_text
        return redact_text(value, config)
    return value


def _field(case, *names):
    for source in (case, case.get("tier1_review") if isinstance(case.get("tier1_review"), dict) else {}):
        for name in names:
            value = source.get(name)
            if value not in (None, ""):
                return value
    return ""


def _valid_incident_id(value):
    return bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", str(value or "")))


def _severity(value):
    normalized = str(value or "unknown").strip().upper()
    if normalized not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN"}:
        return "unknown"
    return normalized.lower()


def sync_escalations(cfg, actor):
    result = shuffle_int.get_tier2_cases(cfg, limit=200)
    if not result.get("ok"):
        return {"ok": False, "error": result.get("error") or "Shuffle WF3 execution data is unavailable.", "created": 0}
    created = []
    skipped = 0
    for source in result.get("cases") or []:
        status = str(source.get("status") or source.get("tier2_status") or "").strip().upper()
        execution_id = str(source.get("_source_execution_id") or "").strip()
        incident_id = str(source.get("incident_id") or "").strip()
        if status != "TIER2_ACTION_REQUIRED" or not execution_id or not _valid_incident_id(incident_id):
            continue
        workflow_id = str(source.get("workflow_id") or shuffle_int.KNOWN["wf3"])
        escalation_id = f"{workflow_id}:{execution_id}:{incident_id}"
        digest = hashlib.sha256(escalation_id.encode("utf-8")).hexdigest()[:16].upper()
        title = str(_field(source, "alert_name", "title", "name") or incident_id).strip()[:300]
        raw_severity = _severity(_field(source, "severity"))
        raw_assets = source.get("affected_assets")
        if not isinstance(raw_assets, list):
            raw_assets = []
        tier1_decisions = database.list_decisions(incident_id)
        tier2_decisions = database.list_tier2_decisions(incident_id)
        context = {
            "wf3_case": _redact(source, cfg),
            "tier1_local_decisions": tier1_decisions,
            "tier2_local_decisions": tier2_decisions,
            "workflow_references": database.list_workflow_refs(incident_id),
            "context_availability": {
                "tier1_decisions": "available" if tier1_decisions else "not recorded locally",
                "tier2_decisions": "available" if tier2_decisions else "not recorded locally",
                "original_alert": "available" if any(source.get(k) for k in ("source_incident", "raw_event")) else "not included in WF3 output",
            },
        }
        now = _now()
        record = {
            "case_id": f"T3-{digest}",
            "escalation_id": escalation_id,
            "incident_id": incident_id,
            "source_workflow_id": workflow_id,
            "source_execution_id": execution_id,
            "source_status": status,
            "title": title,
            "description": str(_field(source, "description", "escalation_reason", "tier2_notes") or "")[:4000],
            "severity": raw_severity,
            "priority": raw_severity.upper() if raw_severity != "unknown" else "MEDIUM",
            "category": str(_field(source, "category", "incident_category") or "")[:200],
            "source_ip": str(_field(source, "source_ip", "src_ip") or "")[:100],
            "destination_ip": str(_field(source, "destination_ip", "dest_ip") or "")[:100],
            "affected_host": str(_field(source, "hostname", "host", "affected_host") or "")[:255],
            "affected_assets": raw_assets[:100],
            "detection_source": str(_field(source, "source", "detection_source") or "WF3 execution")[:255],
            "first_observed": _field(source, "first_seen", "detection_time"),
            "last_observed": _field(source, "last_seen"),
            "source_context": context,
            "created_at": now,
            "updated_at": now,
        }
        inserted = tier3_db.insert_case(record)
        if inserted["inserted"]:
            database.log_audit(
                "tier3_case_intake",
                actor=actor,
                incident_id=incident_id,
                details={"case_id": record["case_id"], "workflow_id": workflow_id, "execution_id": execution_id},
            )
            created.append(inserted["case"])
        else:
            skipped += 1
    return {
        "ok": True,
        "created": len(created),
        "skipped_duplicates": skipped,
        "cases": created,
        "source": result.get("source"),
    }


def dashboard():
    now = _now()
    counts = tier3_db.dashboard_data(now)
    cases = tier3_db.list_cases(limit=200)
    counts["critical_cases"] = [case for case in cases if case["severity"] == "critical" and case["status"] not in ("RESOLVED", "CLOSED")][:25]
    counts["active_cases"] = [case for case in cases if case["status"] not in ("RESOLVED", "CLOSED")][:25]
    counts["pending_approval_actions"] = tier3_db.list_response_actions("PENDING_APPROVAL")
    counts["pending_remediation"] = [
        row for case in cases for row in (tier3_db.list_child("tier3_remediation", case["case_id"]) or [])
        if row.get("status") not in ("VERIFIED",)
    ][:50]
    counts["sla_targets"] = tier3_db.get_sla_targets()
    return counts


def list_cases(filters):
    status = filters.get("status")
    severity = filters.get("severity")
    query = filters.get("q")
    if status:
        status = _choice(status, CASE_STATUSES, "status")
    if severity:
        severity = _choice(severity, {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN"}, "severity")
    if query and len(query) > 100:
        raise Tier3Error(400, "Search query is too long")
    return tier3_db.list_cases(status=status, severity=severity, query=query, limit=200)


def case_bundle(case_id):
    case = tier3_db.get_case(case_id)
    if not case:
        raise Tier3Error(404, "Tier 3 case not found")
    bundle = {
        "case": case,
        "status_history": tier3_db.list_child("tier3_case_status_history", case_id),
        "notes": tier3_db.list_child("tier3_notes", case_id),
        "evidence": tier3_db.list_child("tier3_evidence", case_id),
        "iocs": tier3_db.list_iocs(case_id=case_id),
        "mitre_mappings": tier3_db.list_child("tier3_mitre_mappings", case_id),
        "response_actions": tier3_db.list_child("tier3_response_actions", case_id),
        "remediation": tier3_db.list_child("tier3_remediation", case_id),
        "lessons": tier3_db.list_child("tier3_lessons", case_id),
        "root_cause": tier3_db.get_root_cause(case_id),
        "reports": tier3_db.list_child("tier3_reports", case_id),
    }
    source = (case.get("source_context") or {}).get("wf3_case") or {}
    events = []
    def add(timestamp, label, detail, source_label):
        if timestamp:
            events.append({"timestamp": str(timestamp), "event": label, "detail": str(detail or ""), "source": source_label})
    add(source.get("detection_time"), "Detection observed", source.get("alert_name"), "WF3 source context")
    add(source.get("_started_at"), "WF3 execution started", source.get("_source_execution_id"), "Shuffle WF3")
    for decision in ((case.get("source_context") or {}).get("tier1_local_decisions") or []):
        add(decision.get("created_at"), "Tier 1 decision", f"{decision.get('decision')} — {decision.get('analyst')}", "Local portal record")
    for decision in ((case.get("source_context") or {}).get("tier2_local_decisions") or []):
        add(decision.get("created_at"), "Tier 2 decision", f"{decision.get('decision')} — {decision.get('analyst')}", "Local portal record")
    for row in bundle["status_history"] or []:
        add(row.get("created_at"), f"Status: {row.get('to_status')}", row.get("reason"), "Tier 3 case history")
    for row in bundle["notes"] or []:
        add(row.get("created_at"), f"Investigation note ({row.get('note_type')})", row.get("content"), "Tier 3 case notes")
    for row in bundle["response_actions"] or []:
        add(row.get("created_at"), "Response action proposed", row.get("category"), "Tier 3 response record")
    events.sort(key=lambda item: item["timestamp"])
    bundle["timeline"] = events
    bundle["unavailable_context"] = [
        name for name, state in (case.get("source_context") or {}).get("context_availability", {}).items()
        if state != "available"
    ]
    return bundle


def assign_case(case_id, assignee, actor):
    assignee = _text({"assignee": assignee}, "assignee", required=True, limit=80)
    user = database.get_user_by_username(assignee)
    if not user or user.get("active") != 1 or user.get("role") not in {"TIER3_ANALYST", "ADMIN"}:
        raise Tier3Error(400, "Assignee must be an active Tier 3 analyst or administrator")
    at = _now()
    if not tier3_db.set_assignment(case_id, assignee, actor, at):
        raise Tier3Error(404, "Tier 3 case not found")
    database.log_audit("tier3_case_assigned", actor=actor, incident_id=tier3_db.get_case(case_id)["incident_id"], details={"case_id": case_id, "assignee": assignee})
    return tier3_db.get_case(case_id)


def transition_case(case_id, requested_status, reason, actor):
    requested_status = _choice(requested_status, CASE_STATUSES, "status")
    reason = _text({"reason": reason}, "reason", required=True, limit=2000)
    case = tier3_db.get_case(case_id)
    if not case:
        raise Tier3Error(404, "Tier 3 case not found")
    current = case["status"]
    if requested_status not in CASE_TRANSITIONS.get(current, set()):
        raise Tier3Error(409, f"Status transition {current} to {requested_status} is not allowed")
    if requested_status == "RESOLVED":
        _verify_closure_readiness(case_id, current)
    if requested_status == "CLOSED" and current != "RESOLVED":
        raise Tier3Error(409, "A case must be validated and resolved before it can be closed")
    result = tier3_db.transition_case(case_id, current, requested_status, actor, reason, _now())
    if result == "missing":
        raise Tier3Error(404, "Tier 3 case not found")
    if result == "conflict":
        raise Tier3Error(409, "Case status changed concurrently; reload and retry")
    database.log_audit("tier3_case_status_changed", actor=actor, incident_id=case["incident_id"], details={"case_id": case_id, "from": current, "to": requested_status, "reason": reason})
    return tier3_db.get_case(case_id)


def _verify_closure_readiness(case_id, current):
    if current != "VALIDATION":
        raise Tier3Error(409, "Recovery validation is required before resolution")
    tasks = tier3_db.list_child("tier3_remediation", case_id) or []
    if any(task.get("status") != "VERIFIED" for task in tasks):
        raise Tier3Error(409, "All remediation items must be verified before resolution")
    actions = tier3_db.list_child("tier3_response_actions", case_id) or []
    if any(action.get("status") in {"PENDING_APPROVAL", "APPROVED", "EXECUTION_PENDING", "PROPOSED"} for action in actions):
        raise Tier3Error(409, "Resolve or cancel outstanding response actions before closure")


def add_note(case_id, payload, actor):
    if not tier3_db.get_case(case_id):
        raise Tier3Error(404, "Tier 3 case not found")
    note_type = _choice(payload.get("note_type", "GENERAL"), NOTE_TYPES, "note type")
    content = _text(payload, "content", required=True, limit=8000)
    at = _now()
    note_id = tier3_db.add_note(case_id, actor, note_type, content, at)
    database.log_audit("tier3_note_added", actor=actor, incident_id=tier3_db.get_case(case_id)["incident_id"], details={"case_id": case_id, "note_id": note_id, "note_type": note_type})
    return {"id": note_id, "created_at": at}


def add_evidence(case_id, payload, actor):
    if not tier3_db.get_case(case_id):
        raise Tier3Error(404, "Tier 3 case not found")
    evidence_type = _choice(payload.get("evidence_type"), EVIDENCE_TYPES, "evidence type")
    title = _text(payload, "title", required=True, limit=300)
    reference = _text(payload, "reference", required=True, limit=2000)
    source = _text(payload, "source", required=True, limit=500)
    sha256 = _text(payload, "sha256", limit=64).lower()
    if sha256 and not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise Tier3Error(400, "sha256 must contain exactly 64 hexadecimal characters")
    collected_at = _text(payload, "collected_at", limit=80)
    if collected_at:
        try:
            datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
        except ValueError:
            raise Tier3Error(400, "collected_at must be an ISO-8601 timestamp")
    values = {
        "evidence_type": evidence_type, "title": title, "reference": reference, "source": source,
        "collected_at": collected_at or None, "sha256": sha256 or None,
        "classification": _text(payload, "classification", required=True, limit=100),
        "notes": _text(payload, "notes", limit=3000), "added_by": actor,
    }
    at = _now()
    evidence_id = tier3_db.add_evidence(case_id, values, at)
    database.log_audit("tier3_evidence_added", actor=actor, incident_id=tier3_db.get_case(case_id)["incident_id"], details={"case_id": case_id, "evidence_id": evidence_id, "type": evidence_type})
    return {"id": evidence_id, "created_at": at}


def _normalize_ioc(kind, value):
    normalized = str(value or "").strip()
    if not normalized or len(normalized) > 2048:
        raise Tier3Error(400, "IOC value is required and must be 2048 characters or fewer")
    try:
        if kind == "IPV4":
            address = ipaddress.ip_address(normalized)
            if address.version != 4:
                raise ValueError()
            return address.compressed
        if kind == "IPV6":
            address = ipaddress.ip_address(normalized)
            if address.version != 6:
                raise ValueError()
            return address.compressed
    except ValueError:
        raise Tier3Error(400, f"Invalid {kind} indicator")
    if kind in {"MD5", "SHA1", "SHA256"}:
        length = {"MD5": 32, "SHA1": 40, "SHA256": 64}[kind]
        if not re.fullmatch(rf"[a-fA-F0-9]{{{length}}}", normalized):
            raise Tier3Error(400, f"Invalid {kind} hash")
        return normalized.lower()
    if kind == "URL":
        parsed = urlparse(normalized)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise Tier3Error(400, "URL IOC must use http(s) and must not contain credentials")
        return normalized
    if kind == "EMAIL":
        if not re.fullmatch(r"[^@\s]{1,64}@[^@\s.]+(?:\.[^@\s.]+)+", normalized):
            raise Tier3Error(400, "Invalid email indicator")
        return normalized.lower()
    if kind in {"DOMAIN", "HOSTNAME"}:
        candidate = normalized.rstrip(".").lower()
        try:
            ascii_name = candidate.encode("idna").decode("ascii")
        except UnicodeError:
            raise Tier3Error(400, f"Invalid {kind} indicator")
        if len(ascii_name) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*", ascii_name):
            raise Tier3Error(400, f"Invalid {kind} indicator")
        return ascii_name
    return normalized


def add_ioc(case_id, payload, actor):
    case = tier3_db.get_case(case_id)
    if not case:
        raise Tier3Error(404, "Tier 3 case not found")
    kind = _choice(payload.get("indicator_type"), IOC_TYPES, "IOC type")
    classification = _choice(payload.get("classification", "UNASSESSED"), IOC_CLASSIFICATIONS, "IOC classification")
    confidence = _integer(payload.get("confidence", 0), "confidence", 0, 100)
    evidence_id = payload.get("evidence_id")
    if evidence_id not in (None, ""):
        evidence = tier3_db.list_child("tier3_evidence", case_id) or []
        if not any(row["id"] == int(evidence_id) for row in evidence if str(evidence_id).isdigit()):
            raise Tier3Error(400, "Evidence reference does not belong to this case")
        evidence_id = int(evidence_id)
    value = _normalize_ioc(kind, _text(payload, "value", required=True, limit=2048))
    values = {
        "indicator_type": kind, "value": value,
        "source": _text(payload, "source", required=True, limit=500),
        "first_observed": _text(payload, "first_observed", limit=80) or None,
        "last_observed": _text(payload, "last_observed", limit=80) or None,
        "confidence": confidence, "classification": classification,
        "notes": _text(payload, "notes", limit=3000), "created_by": actor,
        "evidence_id": evidence_id,
    }
    item = tier3_db.add_ioc(case_id, values, _now())
    database.log_audit("tier3_ioc_linked", actor=actor, incident_id=case["incident_id"], details={"case_id": case_id, "ioc_id": item["id"], "type": kind})
    return item


def add_mitre(case_id, payload, actor):
    case = tier3_db.get_case(case_id)
    if not case:
        raise Tier3Error(404, "Tier 3 case not found")
    technique_id = _text(payload, "technique_id", required=True, limit=32).upper()
    if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique_id):
        raise Tier3Error(400, "Technique ID must match MITRE ATT&CK format T1234 or T1234.001")
    confidence = _integer(payload.get("confidence", 0), "confidence", 0, 100)
    evidence_id = payload.get("evidence_id") or None
    ioc_id = payload.get("ioc_id") or None
    if evidence_id is not None:
        evidence_rows = tier3_db.list_child("tier3_evidence", case_id) or []
        if not str(evidence_id).isdigit() or not any(row["id"] == int(evidence_id) for row in evidence_rows):
            raise Tier3Error(400, "Evidence reference does not belong to this case")
        evidence_id = int(evidence_id)
    if ioc_id is not None:
        ioc_rows = tier3_db.list_iocs(case_id=case_id) or []
        if not str(ioc_id).isdigit() or not any(row["id"] == int(ioc_id) for row in ioc_rows):
            raise Tier3Error(400, "IOC reference does not belong to this case")
        ioc_id = int(ioc_id)
    values = {
        "tactic": _text(payload, "tactic", required=True, limit=150),
        "technique_id": technique_id,
        "technique_name": _text(payload, "technique_name", required=True, limit=300),
        "subtechnique_id": _text(payload, "subtechnique_id", limit=32).upper(),
        "confidence": confidence,
        "evidence_id": evidence_id,
        "ioc_id": ioc_id,
        "timeline_event": _text(payload, "timeline_event", limit=500),
        "notes": _text(payload, "notes", limit=2000),
        "added_by": actor,
        "created_at": _now(),
    }
    tier3_db.add_mitre(case_id, values)
    database.log_audit("tier3_mitre_mapping_added", actor=actor, incident_id=case["incident_id"], details={"case_id": case_id, "technique_id": technique_id})
    return {"ok": True}


def _validate_hunt_query(query, cfg):
    if not query or len(query) > 2000:
        raise Tier3Error(400, "Search query must be between 1 and 2000 characters")
    if ";" in query or BLOCKED_SPL_COMMAND.search(query):
        raise Tier3Error(400, "Search query contains a blocked command")
    if not re.match(r"^(?:search\b|\|)", query, re.I):
        raise Tier3Error(400, "Search must start with 'search' or a read-only pipeline")
    configured_index = str(cfg.get("splunk_search_index") or "").strip()
    if configured_index and not re.search(r"\bindex\s*=", query, re.I):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", configured_index):
            raise Tier3Error(503, "Configured Splunk search index is invalid; update it in Connections & Settings")
        search_match = re.match(r"^search\b", query, re.I)
        query = (
            f"{query[:search_match.end()]} index={configured_index}{query[search_match.end():]}"
            if search_match else f"search index={configured_index} {query}"
        )
    if not re.search(r"\b(?:index|sourcetype)\s*=", query, re.I):
        raise Tier3Error(400, "Search must scope data with an index= or sourcetype= filter")
    return query


def _validate_earliest(value):
    value = str(value or "").strip()
    match = re.fullmatch(r"-(\d+)(m|h|d|w)", value)
    if not match:
        raise Tier3Error(400, "earliest must be a relative range such as -24h or -7d")
    amount = int(match.group(1))
    multiplier = {"m": 1, "h": 60, "d": 1440, "w": 10080}[match.group(2)]
    if amount < 1 or amount * multiplier > 90 * 1440:
        raise Tier3Error(400, "Hunt range must be between one minute and 90 days")
    return value


def create_hunt(payload, actor):
    title = _text(payload, "title", required=True, limit=200)
    hypothesis = _text(payload, "hypothesis", required=True, limit=3000)
    from backend.security import load_config
    cfg = load_config()
    query = _validate_hunt_query(_text(payload, "search_query", required=True, limit=2000), cfg)
    earliest = _validate_earliest(payload.get("earliest", "-24h"))
    latest = _text(payload, "latest", limit=30) or "now"
    if latest != "now":
        raise Tier3Error(400, "latest currently supports only 'now'")
    status = _choice(payload.get("status", "DRAFT"), {"DRAFT", "ACTIVE", "COMPLETED"}, "hunt status")
    values = {
        "hunt_id": f"HUNT-{uuid.uuid4().hex[:12].upper()}",
        "title": title, "hypothesis": hypothesis,
        "objective": _text(payload, "objective", limit=3000),
        "scope": _text(payload, "scope", limit=3000),
        "earliest": earliest, "latest": latest,
        "data_sources": payload.get("data_sources") if isinstance(payload.get("data_sources"), list) else [],
        "search_query": query,
        "findings": _text(payload, "findings", limit=5000),
        "related_iocs": payload.get("related_iocs") if isinstance(payload.get("related_iocs"), list) else [],
        "related_cases": payload.get("related_cases") if isinstance(payload.get("related_cases"), list) else [],
        "mitre_techniques": payload.get("mitre_techniques") if isinstance(payload.get("mitre_techniques"), list) else [],
        "analyst": actor, "status": status, "conclusion": _text(payload, "conclusion", limit=3000),
    }
    if len(values["data_sources"]) > 30 or len(values["related_iocs"]) > 100 or len(values["related_cases"]) > 100 or len(values["mitre_techniques"]) > 100:
        raise Tier3Error(400, "Hunt relationships and data sources are limited")
    if any(not isinstance(item, str) or len(item) > 200 for item in values["data_sources"] + values["related_iocs"] + values["related_cases"] + values["mitre_techniques"]):
        raise Tier3Error(400, "Hunt relationship values must be short strings")
    for related_case in values["related_cases"]:
        if not tier3_db.get_case(related_case):
            raise Tier3Error(400, "A related Tier 3 case was not found")
    hunt_id = tier3_db.create_hunt(values, _now())
    database.log_audit("tier3_hunt_created", actor=actor, details={"hunt_id": values["hunt_id"]})
    return tier3_db.get_hunt(values["hunt_id"])


def run_hunt(hunt_id, actor, payload=None):
    hunt = tier3_db.get_hunt(hunt_id)
    if not hunt:
        raise Tier3Error(404, "Threat hunt not found")
    from backend.security import load_config
    cfg = load_config()
    query = _validate_hunt_query(_text(payload or {"search_query": hunt["search_query"]}, "search_query", required=True, limit=2000), cfg)
    earliest = _validate_earliest((payload or {}).get("earliest", hunt["earliest"]))
    if not (cfg.get("splunk_username") or cfg.get("splunk_token")):
        raise Tier3Error(503, "Splunk search credentials are not configured")
    result = splunk_int.run_oneshot_search(cfg, query, earliest=earliest, latest="now", count=100)
    at = _now()
    events = result.get("events") if result.get("ok") and isinstance(result.get("events"), list) else []
    failure = None if result.get("ok") else str(result.get("error") or "Splunk search failed")[:500]
    tier3_db.record_hunt_run(hunt_id, actor, query, earliest, "now", bool(result.get("ok")), len(events), failure, at)
    database.log_audit("tier3_hunt_run", actor=actor, details={"hunt_id": hunt_id, "ok": bool(result.get("ok")), "result_count": len(events)})
    if not result.get("ok"):
        raise Tier3Error(502, failure or "Splunk search failed")
    return {"ok": True, "hunt": tier3_db.get_hunt(hunt_id), "events": _redact(events, cfg), "count": len(events), "query": query}


def list_hunt_runs(hunt_id):
    runs = tier3_db.list_hunt_runs(hunt_id)
    if runs is None:
        raise Tier3Error(404, "Threat hunt not found")
    return runs


def create_response_action(case_id, payload, actor):
    case = tier3_db.get_case(case_id)
    if not case:
        raise Tier3Error(404, "Tier 3 case not found")
    category = _choice(payload.get("category"), ACTION_CATEGORIES, "response action category")
    values = {
        "action_id": f"ACT-{uuid.uuid4().hex[:12].upper()}",
        "category": category,
        "target": _text(payload, "target", required=True, limit=1000),
        "justification": _text(payload, "justification", required=True, limit=4000),
        "expected_impact": _text(payload, "expected_impact", required=True, limit=2000),
        "risk_assessment": _text(payload, "risk_assessment", required=True, limit=2000),
        "requested_by": actor,
        "status": "PENDING_APPROVAL" if category in HIGH_IMPACT_ACTIONS else "PROPOSED",
        "approval_status": "PENDING" if category in HIGH_IMPACT_ACTIONS else "NOT_REQUIRED",
        "rollback_instructions": _text(payload, "rollback_instructions", limit=2000),
    }
    tier3_db.create_response_action(case_id, values, _now())
    database.log_audit("tier3_response_action_proposed", actor=actor, incident_id=case["incident_id"], details={"case_id": case_id, "action_id": values["action_id"], "category": category})
    return tier3_db.get_response_action(values["action_id"])


def decide_response_action(action_id, payload, actor):
    action = tier3_db.get_response_action(action_id)
    if not action:
        raise Tier3Error(404, "Response action not found")
    decision = _choice(payload.get("decision"), {"APPROVE", "REJECT"}, "approval decision")
    notes = _text(payload, "notes", required=True, limit=2000)
    if action["status"] != "PENDING_APPROVAL":
        raise Tier3Error(409, "Only actions pending approval can be approved or rejected")
    if action["requested_by"] == actor:
        raise Tier3Error(403, "The requester cannot approve or reject their own high-impact action")
    new_status = "EXECUTION_PENDING" if decision == "APPROVE" else "REJECTED"
    approval_status = "APPROVED" if decision == "APPROVE" else "REJECTED"
    result = tier3_db.decide_response_action(action_id, action["status"], new_status, approval_status, actor, decision, notes, _now())
    if result == "conflict":
        raise Tier3Error(409, "Response action changed concurrently; reload and retry")
    if result == "missing":
        raise Tier3Error(404, "Response action not found")
    database.log_audit("tier3_response_action_" + decision.lower(), actor=actor, incident_id=action.get("incident_id"), details={"action_id": action_id, "notes": notes})
    return tier3_db.get_response_action(action_id)


def record_response_execution(action_id, payload, actor):
    action = tier3_db.get_response_action(action_id)
    if not action:
        raise Tier3Error(404, "Response action not found")
    execution_status = _choice(payload.get("execution_status"), {"EXECUTED", "FAILED", "CANCELLED", "ROLLED_BACK"}, "execution status")
    if action["status"] == "EXECUTION_PENDING" and execution_status != "ROLLED_BACK":
        expected_status = "EXECUTION_PENDING"
    elif action["status"] == "PROPOSED" and action["approval_status"] == "NOT_REQUIRED" and execution_status != "ROLLED_BACK":
        expected_status = "PROPOSED"
    elif action["status"] == "EXECUTED" and execution_status == "ROLLED_BACK":
        expected_status = "EXECUTED"
    else:
        raise Tier3Error(409, "Only approved actions awaiting execution, no-approval proposals, or executed actions being rolled back can be updated")
    evidence = _text(payload, "execution_evidence", required=execution_status in {"EXECUTED", "ROLLED_BACK"}, limit=4000)
    result_text = _text(payload, "result", required=True, limit=2000)
    timestamp = _now()
    new_status = execution_status
    updated = tier3_db.update_response_execution(
        action_id, expected_status, new_status, execution_status, actor, timestamp, evidence, result_text,
    )
    if updated == "conflict":
        raise Tier3Error(409, "Response action changed concurrently; reload and retry")
    if updated == "missing":
        raise Tier3Error(404, "Response action not found")
    database.log_audit("tier3_response_execution_recorded", actor=actor, incident_id=action.get("incident_id"), details={"action_id": action_id, "execution_status": execution_status})
    return tier3_db.get_response_action(action_id)


RCA_FIELDS = {
    "finding_status": ("choice", {"CONFIRMED", "SUSPECTED"}),
    "initial_attack_vector": ("text", 2000), "entry_point": ("text", 2000),
    "affected_systems": ("text", 3000), "attack_timeline": ("text", 5000),
    "root_cause": ("text", 5000), "contributing_factors": ("text", 3000),
    "control_failures": ("text", 3000), "detection_gaps": ("text", 3000),
    "compromise_scope": ("text", 3000), "business_impact": ("text", 3000),
    "data_exposure": ("text", 3000), "persistence_assessment": ("text", 2000),
    "lateral_movement_assessment": ("text", 2000), "confidence": ("integer", 0),
    "supporting_evidence": ("list", 0), "corrective_actions": ("text", 3000),
    "preventive_actions": ("text", 3000),
}


def save_root_cause(case_id, payload, actor):
    case = tier3_db.get_case(case_id)
    if not case:
        raise Tier3Error(404, "Tier 3 case not found")
    values = {}
    for field, (kind, bound) in RCA_FIELDS.items():
        if kind == "choice":
            values[field] = _choice(payload.get(field, "SUSPECTED"), bound, field)
        elif kind == "integer":
            values[field] = _integer(payload.get(field, 0), "confidence", 0, 100)
        elif kind == "list":
            value = payload.get(field, [])
            if not isinstance(value, list) or len(value) > 100:
                raise Tier3Error(400, "supporting_evidence must be a list of at most 100 IDs")
            evidence = tier3_db.list_child("tier3_evidence", case_id) or []
            known = {row["id"] for row in evidence}
            if any(not isinstance(item, int) or item not in known for item in value):
                raise Tier3Error(400, "Root cause evidence must reference evidence attached to this case")
            values[field] = value
        else:
            values[field] = _text(payload, field, limit=bound)
    saved = tier3_db.save_root_cause(case_id, values, actor, _now())
    database.log_audit("tier3_root_cause_saved", actor=actor, incident_id=case["incident_id"], details={"case_id": case_id, "finding_status": values["finding_status"]})
    return saved


def add_remediation(case_id, payload, actor):
    case = tier3_db.get_case(case_id)
    if not case:
        raise Tier3Error(404, "Tier 3 case not found")
    due_date = _text(payload, "due_date", limit=10)
    if due_date:
        try:
            datetime.strptime(due_date, "%Y-%m-%d")
        except ValueError:
            raise Tier3Error(400, "due_date must use YYYY-MM-DD format")
    values = {
        "remediation_id": f"REM-{uuid.uuid4().hex[:12].upper()}",
        "description": _text(payload, "description", required=True, limit=3000),
        "responsible_person": _text(payload, "responsible_person", required=True, limit=200),
        "priority": _choice(payload.get("priority", case["priority"]), {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}, "priority"),
        "due_date": due_date or None,
        "status": "PENDING",
        "verification_criteria": _text(payload, "verification_criteria", required=True, limit=2000),
        "evidence": "",
        "completion_timestamp": None,
        "created_by": actor,
    }
    remediation_id = tier3_db.add_remediation(case_id, values, _now())
    database.log_audit("tier3_remediation_created", actor=actor, incident_id=case["incident_id"], details={"case_id": case_id, "remediation_id": values["remediation_id"]})
    return {"id": remediation_id, **values}


def update_remediation(remediation_id, payload, actor):
    rows = tier3_db.list_all_remediation()
    task = next((row for row in rows if row["remediation_id"] == remediation_id), None)
    if not task:
        raise Tier3Error(404, "Remediation item not found")
    new_status = _choice(payload.get("status"), REMEDIATION_STATUSES, "remediation status")
    if new_status not in REMEDIATION_TRANSITIONS.get(task["status"], set()):
        raise Tier3Error(409, f"Remediation transition {task['status']} to {new_status} is not allowed")
    evidence = _text(payload, "evidence", required=new_status == "VERIFIED", limit=3000)
    completed = _now() if new_status in {"COMPLETED", "VERIFIED"} else None
    updated = tier3_db.update_remediation(remediation_id, task["status"], new_status, evidence, completed, _now())
    if updated == "conflict":
        raise Tier3Error(409, "Remediation item changed concurrently; reload and retry")
    if updated == "missing":
        raise Tier3Error(404, "Remediation item not found")
    case = tier3_db.get_case(task["tier3_case_id"])
    database.log_audit("tier3_remediation_status_changed", actor=actor, incident_id=case["incident_id"], details={"remediation_id": remediation_id, "status": new_status})
    return {"remediation_id": remediation_id, "status": new_status, "evidence": evidence}


def add_lesson(case_id, payload, actor):
    case = tier3_db.get_case(case_id)
    if not case:
        raise Tier3Error(404, "Tier 3 case not found")
    values = {
        "category": _choice(payload.get("category"), {"DETECTION_GAP", "LOGGING_GAP", "FALSE_POSITIVE", "PROCESS", "TRAINING", "RECOMMENDATION"}, "lesson category"),
        "finding": _text(payload, "finding", required=True, limit=3000),
        "recommendation": _text(payload, "recommendation", required=True, limit=3000),
        "status": "PROPOSED",
        "analyst": actor,
    }
    lesson_id = tier3_db.add_lesson(case_id, values, _now())
    database.log_audit("tier3_lesson_proposed", actor=actor, incident_id=case["incident_id"], details={"case_id": case_id, "lesson_id": lesson_id, "category": values["category"]})
    return {"id": lesson_id, **values}


def generate_report(case_id, actor):
    bundle = case_bundle(case_id)
    case = bundle["case"]
    source = (case.get("source_context") or {}).get("wf3_case") or {}
    root_cause = bundle.get("root_cause") or {}
    missing = []
    for label, value in (
        ("Original alert fields", source.get("source_incident") or source.get("raw_event")),
        ("Tier 1 investigation", (case.get("source_context") or {}).get("tier1_local_decisions") or source.get("tier1_notes")),
        ("Tier 2 investigation", (case.get("source_context") or {}).get("tier2_local_decisions") or source.get("tier2_notes")),
        ("Root cause analysis", root_cause.get("root_cause")),
        ("Investigation findings", bundle["notes"]),
    ):
        if not value:
            missing.append(label)
    report = {
        "executive_summary": case.get("description") or "No summary was provided in the WF3 output.",
        "incident_identification": {
            "tier3_case_id": case["case_id"], "incident_id": case["incident_id"],
            "title": case["title"], "severity": case["severity"], "priority": case["priority"],
            "status": case["status"], "category": case["category"],
            "created_at": case["created_at"], "source_workflow_id": case["source_workflow_id"],
            "source_execution_id": case["source_execution_id"],
        },
        "detection_details": {
            "source": case["detection_source"], "first_observed": case["first_observed"],
            "last_observed": case["last_observed"], "source_ip": case["source_ip"],
            "destination_ip": case["destination_ip"], "affected_host": case["affected_host"],
        },
        "tier1_investigation": (case.get("source_context") or {}).get("tier1_local_decisions") or source.get("tier1_review") or "Not available from current source data",
        "tier2_investigation": (case.get("source_context") or {}).get("tier2_local_decisions") or source.get("tier2_review") or "Not available from current source data",
        "tier3_investigation": bundle["notes"],
        "evidence": bundle["evidence"],
        "iocs": bundle["iocs"],
        "mitre_attack": bundle["mitre_mappings"],
        "root_cause_analysis": root_cause or "Not recorded",
        "timeline": bundle["timeline"],
        "containment_and_response_actions": bundle["response_actions"],
        "remediation_and_recovery": bundle["remediation"],
        "lessons_learned": bundle["lessons"],
        "final_resolution": {
            "status": case["status"],
            "resolved_at": case["resolved_at"],
            "closed_at": case["closed_at"],
        },
        "generated_by": actor,
        "generated_at": _now(),
        "missing_or_unavailable_information": missing + bundle["unavailable_context"],
    }
    report_id = f"RPT-{uuid.uuid4().hex[:12].upper()}"
    tier3_db.save_report(case_id, report_id, actor, report, report["generated_at"])
    database.log_audit("tier3_report_generated", actor=actor, incident_id=case["incident_id"], details={"case_id": case_id, "report_id": report_id})
    return {"report_id": report_id, "report": report}


def update_sla(payload, actor):
    severity = _choice(payload.get("severity"), {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}, "severity")
    values = {
        "acknowledge_minutes": _integer(payload.get("acknowledge_minutes"), "acknowledge_minutes", 1, 525600),
        "contain_minutes": _integer(payload.get("contain_minutes"), "contain_minutes", 1, 525600),
        "resolve_minutes": _integer(payload.get("resolve_minutes"), "resolve_minutes", 1, 525600),
    }
    tier3_db.save_sla_target(severity, values, actor, _now())
    database.log_audit("tier3_sla_updated", actor=actor, details={"severity": severity, **values})
    return tier3_db.get_sla_targets()
