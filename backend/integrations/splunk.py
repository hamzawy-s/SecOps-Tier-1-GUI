import json
import time
from typing import Any, Dict, List, Optional, Tuple
import requests

DEFAULT_ALERT_QUERY = 'search (index=* (sourcetype=*alert* OR sourcetype=*nmap* OR "KALI_NMAP_RECON_DETECTION" OR alert_name=*)) NOT source="shuffle:wf1" NOT sourcetype="shuffle:soc:incident" | head 200'


def _base(cfg: dict) -> str:
    scheme = (cfg.get("splunk_scheme") or "https").strip()
    host = (cfg.get("splunk_server") or "").strip()
    port = str(cfg.get("splunk_port") or "8089").strip()
    return f"{scheme}://{host}:{port}"


def _verify(cfg: dict):
    if cfg.get("splunk_verify_tls"):
        ca = cfg.get("splunk_ca_cert")
        return ca if ca else True
    return False


def _auth(cfg: dict, session: requests.Session):
    method = (cfg.get("splunk_auth_method") or "basic").lower()
    if method == "bearer" and cfg.get("splunk_token"):
        session.headers["Authorization"] = f"Bearer {cfg['splunk_token']}"
        return None
    # basic
    user = cfg.get("splunk_username") or ""
    pwd = cfg.get("splunk_password") or ""
    if user:
        return (user, pwd)
    return None


def test_connection(cfg: dict) -> Dict[str, Any]:
    """Test Splunk management API connectivity/auth. Returns status dict."""
    base = _base(cfg)
    url = f"{base}/services/server/info"
    s = requests.Session()
    auth = _auth(cfg, s)
    try:
        r = s.get(url, params={"output_mode": "json"}, auth=auth, verify=_verify(cfg), timeout=10)
    except requests.exceptions.SSLError as e:
        return {"ok": False, "status": "Connection Failed", "error": "TLS/SSL error. Enable self-signed option or provide CA cert.", "detail_type": "ssl"}
    except requests.exceptions.Timeout:
        return {"ok": False, "status": "Connection Failed", "error": "Connection timed out."}
    except requests.exceptions.ConnectionError:
        return {"ok": False, "status": "Connection Failed", "error": f"Cannot connect to Splunk management API at {base}."}
    except Exception as e:
        return {"ok": False, "status": "Connection Failed", "error": "Unexpected connection error."}

    if r.status_code == 200:
        try:
            data = r.json()
        except Exception:
            data = {}
        entry = (data.get("entry") or [{}])[0]
        content = entry.get("content") or {}
        return {
            "ok": True,
            "status": "Connected",
            "server_name": content.get("serverName"),
            "version": content.get("version"),
            "build": content.get("build"),
            "os": content.get("os_name_extended") or content.get("os_name"),
        }
    if r.status_code in (401, 403):
        return {"ok": False, "status": "Authentication Failed", "error": "Splunk authentication failed. Check username/password or token.", "http_status": r.status_code}
    return {"ok": False, "status": "Connection Failed", "error": f"Splunk returned HTTP {r.status_code}.", "http_status": r.status_code}


def test_hec(cfg: dict) -> Dict[str, Any]:
    hec_url = (cfg.get("splunk_hec_url") or "").strip().rstrip("/")
    token = cfg.get("splunk_hec_token") or ""
    if not token:
        return {"ok": False, "status": "Not Configured", "error": "HEC token not set (optional for alert retrieval)."}
    url = f"{hec_url}/services/collector/health"
    try:
        r = requests.get(url, headers={"Authorization": f"Splunk {token}"}, verify=_verify(cfg), timeout=8)
        if r.status_code == 200:
            return {"ok": True, "status": "Connected", "detail": "HEC healthy"}
        if r.status_code in (401, 403):
            return {"ok": False, "status": "Authentication Failed", "error": "HEC token rejected."}
        return {"ok": False, "status": "Connection Failed", "error": f"HEC returned HTTP {r.status_code}."}
    except Exception:
        return {"ok": False, "status": "Connection Failed", "error": f"Cannot reach HEC at {hec_url}."}


def _request_json(cfg: dict, method: str, path: str, params=None, data=None) -> Tuple[int, Any, str]:
    base = _base(cfg)
    url = f"{base}{path}"
    s = requests.Session()
    auth = _auth(cfg, s)
    r = s.request(method, url, params=params, data=data, auth=auth, verify=_verify(cfg), timeout=20)
    text = r.text
    try:
        return r.status_code, r.json(), text
    except Exception:
        return r.status_code, None, text


def list_saved_searches(cfg: dict) -> Dict[str, Any]:
    code, data, _ = _request_json(cfg, "GET", "/services/saved/searches", params={"output_mode": "json", "count": 50})
    if code != 200:
        return {"ok": False, "error": f"HTTP {code}", "items": []}
    items = []
    for e in (data or {}).get("entry", []):
        c = e.get("content", {})
        items.append({
            "name": e.get("name"),
            "search": c.get("search"),
            "description": c.get("description"),
            "disabled": c.get("disabled"),
            "is_scheduled": c.get("is_scheduled"),
            "actions": c.get("actions"),
            "alert_severity": c.get("alert.severity"),
        })
    return {"ok": True, "items": items}


def list_indexes(cfg: dict) -> Dict[str, Any]:
    code, data, _ = _request_json(cfg, "GET", "/services/data/indexes", params={"output_mode": "json", "count": 100})
    if code != 200:
        return {"ok": False, "error": f"HTTP {code}", "items": []}
    items = []
    for e in (data or {}).get("entry", []):
        c = e.get("content", {})
        items.append({"name": e.get("name"), "totalEventCount": c.get("totalEventCount"), "datatype": c.get("datatype")})
    return {"ok": True, "items": items}


def run_oneshot_search(cfg: dict, query: str, earliest: str = "-24h", latest: str = "now", count: int = 200) -> Dict[str, Any]:
    """Run a oneshot search via Splunk export/oneshot. Query must start with 'search' or '|'.
    Uses /services/search/jobs/export for simplicity (streaming JSON rows)."""
    q = (query or "").strip()
    if not q:
        q = DEFAULT_ALERT_QUERY
    if not (q.startswith("search ") or q.startswith("|")):
        q = "search " + q
    base = _base(cfg)
    url = f"{base}/services/search/jobs/export"
    s = requests.Session()
    auth = _auth(cfg, s)
    params = {
        "search": q,
        "earliest_time": earliest,
        "latest_time": latest,
        "output_mode": "json",
        "max_count": str(count),
    }
    try:
        r = s.post(url, data=params, auth=auth, verify=_verify(cfg), timeout=30)
    except requests.exceptions.SSLError:
        return {"ok": False, "error": "TLS/SSL error connecting to Splunk. Check TLS settings.", "events": []}
    except Exception as e:
        return {"ok": False, "error": f"Search request failed: {type(e).__name__}", "events": []}
    if r.status_code in (401, 403):
        return {"ok": False, "error": "Authentication failed for Splunk search.", "events": [], "http_status": r.status_code}
    if r.status_code != 200:
        # try to extract message
        msg = f"Splunk search failed (HTTP {r.status_code})."
        try:
            j = r.json()
            messages = j.get("messages") or []
            if messages:
                msg = messages[0].get("text") or msg
        except Exception:
            pass
        return {"ok": False, "error": msg, "events": [], "http_status": r.status_code}

    events = []
    # export returns newline-delimited JSON objects; last may be empty/result
    for line in r.text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict) and "result" in obj:
            events.append(obj["result"])
        elif isinstance(obj, dict) and obj.get("preview") is False and "result" not in obj:
            # sometimes metadata
            continue
    return {"ok": True, "events": events, "count": len(events)}


def normalize_event(ev: Dict[str, Any], index_hint: int = 0) -> Dict[str, Any]:
    """Normalize a Splunk event into the dashboard alert model. Uses actual fields; no invention."""
    raw = ev.get("_raw")
    # try to parse raw json if present
    parsed_raw = None
    if isinstance(raw, str):
        try:
            parsed_raw = json.loads(raw)
        except Exception:
            parsed_raw = None
    src_obj = parsed_raw if isinstance(parsed_raw, dict) else ev

    def pick(*keys):
        for k in keys:
            # check event then parsed raw
            for source in (ev, src_obj):
                if isinstance(source, dict) and source.get(k) not in (None, ""):
                    return source.get(k)
        return None

    # Avoid treating WF1's own HEC-published incident records as new detections
    source = pick("source")
    sourcetype = pick("sourcetype")
    is_wf1_output = (str(source) == "shuffle:wf1" or str(sourcetype) == "shuffle:soc:incident")

    alert_name = pick("alert_name", "search_name", "name", "signature", "rule_name") or "Security Alert"
    severity = str(pick("severity", "alert.severity", "urgency") or "unknown").lower()
    category = pick("category", "alert_category", "type", "attack_type") or "Uncategorized"
    src_ip = pick("src_ip", "src", "source_ip", "src_addr") or ""
    dest_ip = pick("dest_ip", "dest", "destination_ip", "dst_ip", "dest_addr") or ""
    src_port = pick("src_port", "sport") or ""
    dest_port = pick("dest_port", "dport", "dest_port") or ""
    protocol = pick("protocol", "transport", "proto") or ""
    host = pick("host", "hostname") or ""
    user = pick("user", "username", "src_user") or ""
    detection_rule = pick("search_name", "rule", "detection_rule", "alert_name") or alert_name
    event_count = pick("event_count", "count") or ""
    incident_id = pick("incident_id") or ""
    fingerprint = pick("fingerprint") or ""
    sid = pick("sid", "search_id") or ""

    # time
    t = pick("_time", "time", "timestamp", "received_at", "@timestamp") or ""
    first_seen = pick("first_seen", "earliest") or t
    last_seen = pick("last_seen", "latest") or t

    # stable alert id
    alert_id = incident_id or pick("_cd") or f"{pick('_indextime','')}-{index_hint}"
    if not alert_id or alert_id == "-":
        alert_id = f"evt-{index_hint}-{hash(json.dumps(ev, sort_keys=True, default=str)) & 0xfffffff}"

    status = pick("status") or "Detected"
    # normalize status display
    status_map = {
        "received": "Detected",
        "published": "Published to Shuffle",
        "pending_review": "Pending Tier 1 Review",
        "publish_failed": "Publish Failed",
    }
    status = status_map.get(str(status).lower(), str(status))

    return {
        "alert_id": str(alert_id),
        "incident_id": str(incident_id) if incident_id else str(alert_id),
        "alert_name": str(alert_name),
        "severity": severity,
        "category": str(category),
        "source_ip": str(src_ip),
        "destination_ip": str(dest_ip),
        "source_port": str(src_port),
        "destination_port": str(dest_port),
        "protocol": str(protocol),
        "hostname": str(host),
        "username": str(user),
        "detection_rule": str(detection_rule),
        "detection_time": str(t),
        "first_seen": str(first_seen),
        "last_seen": str(last_seen),
        "status": status,
        "event_count": event_count,
        "source": str(source) if source is not None else "",
        "sourcetype": str(sourcetype) if sourcetype is not None else "",
        "index": str(pick("index") or ""),
        "sid": str(sid) if sid else "",
        "fingerprint": str(fingerprint) if fingerprint else "",
        "raw_event": ev,
        "is_wf1_output": is_wf1_output,
        "record_kind": "wf1_published_incident" if is_wf1_output else "detection_alert",
    }


def _configured_for_search(cfg: dict) -> bool:
    if not cfg.get("splunk_server"):
        return False
    if cfg.get("splunk_auth_method") == "bearer":
        return bool(cfg.get("splunk_token"))
    return bool(cfg.get("splunk_username")) and bool(cfg.get("splunk_password") or cfg.get("splunk_token"))


def get_alerts(cfg: dict, query: str = None, earliest: str = "-24h", latest: str = "now", max_count: int = 100) -> Dict[str, Any]:
    """Raw detection alerts for dashboard (EXCLUDES WF1 published output to prevent ingestion loops/confusion)."""
    if not _configured_for_search(cfg):
        return {"ok": False, "error": "Splunk management API is not configured. Open Connections & Settings and provide Splunk credentials.", "alerts": []}
    q = (query or cfg.get("splunk_alert_query") or DEFAULT_ALERT_QUERY).strip()
    if "NOT source=\"shuffle:wf1\"" not in q and "NOT sourcetype=\"shuffle:soc:incident\"" not in q:
        # keep default safety exclusion
        if q.startswith("search "):
            q = q.replace("search ", 'search NOT source="shuffle:wf1" NOT sourcetype="shuffle:soc:incident" ', 1)
    res = run_oneshot_search(cfg, q, earliest=earliest, latest=latest, count=max_count)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "Splunk search failed"), "alerts": []}

    alerts = []
    for i, ev in enumerate(res.get("events", [])):
        norm = normalize_event(ev, i)
        if norm.get("is_wf1_output"):
            # never display WF1's own published records as "new detections" (prevents loop/confusion)
            continue
        norm["record_kind"] = "detection_alert"
        alerts.append(norm)
    # de-dupe
    seen = set(); deduped=[]
    for a in alerts:
        k = a.get("incident_id") or a.get("fingerprint") or a.get("alert_id")
        if k in seen:
            continue
        seen.add(k); deduped.append(a)
    deduped.sort(key=lambda x: str(x.get("detection_time") or ""), reverse=True)
    return {"ok": True, "alerts": deduped, "count": len(deduped), "query_used": q}


def get_review_queue_incidents(cfg: dict, earliest: str = "-7d", latest: str = "now", count: int = 200, incident_id: str = None) -> Dict[str, Any]:
    """Tier 1 Review Queue source: WF1-published incidents from Splunk (source=shuffle:wf1, sourcetype=shuffle:soc:incident).
    This is a SEPARATE data source from raw detections. No WF1-output mixing into detection alerts."""
    if not _configured_for_search(cfg):
        return {"ok": False, "error": "Splunk management API is not configured. Open Connections & Settings and provide Splunk credentials.", "alerts": []}
    base_q = 'search index=main source="shuffle:wf1" sourcetype="shuffle:soc:incident"'
    if incident_id:
        safe = str(incident_id).replace('"', '').replace('\n', '').replace('\r', '')
        base_q += f' "{safe}"'
    q = base_q + f' | head {int(count)}'
    res = run_oneshot_search(cfg, q, earliest=earliest, latest=latest, count=count)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "Splunk search failed"), "alerts": []}
    alerts = []
    for i, ev in enumerate(res.get("events", [])):
        norm = normalize_event(ev, index_hint=i)
        if not norm.get("is_wf1_output"):
            continue
        norm["status"] = "Published to Splunk (WF1)"
        norm["record_kind"] = "wf1_published_incident"
        alerts.append(norm)
    seen = set(); deduped=[]
    for a in alerts:
        k = a.get("incident_id") or a.get("alert_id")
        if k in seen:
            continue
        seen.add(k); deduped.append(a)
    deduped.sort(key=lambda a: a.get("detection_time") or "", reverse=True)
    return {"ok": True, "alerts": deduped, "count": len(deduped), "query_used": q}
