import json
from typing import Any, Dict, List, Optional
import requests

# Known IDs (verified defaults) - always re-verified via API
KNOWN = {
    "wf1": "cc6a4b1f-bb6a-4cc0-85ae-45d6f4a492d2",
    "wf2": "a162b03a-53c5-4fa0-835a-40e6912d3669",
    "wf3": "c8e8df0b-adcf-4c6f-95b5-c1784e177808",
    "wf2_decision_webhook": "e92b01c7-773a-4e15-9780-8bab7eabad7d",
    "wf2_incident_webhook": "27175e30-52e4-4f42-bf55-1af2d01fa15f",
    "wf3_escalation_webhook": "ecb75d8c-1e84-4557-9785-542cfbc1aa2d",
    "wf3_decision_webhook": "eb542217-ed1c-439f-9596-334ce4e530f3",
}


def _base(cfg: dict) -> str:
    return (cfg.get("shuffle_base_url") or "").strip().rstrip("/")


def _headers(cfg: dict) -> dict:
    return {"Authorization": f"Bearer {cfg.get('shuffle_api_key','')}", "Content-Type": "application/json"}


def test_connection(cfg: dict) -> Dict[str, Any]:
    base = _base(cfg)
    key = cfg.get("shuffle_api_key") or ""
    if not key:
        return {"ok": False, "status": "Not Configured", "error": "Shuffle API key not set."}
    url = f"{base}/workflows"
    try:
        r = requests.get(url, headers=_headers(cfg), timeout=10)
    except requests.exceptions.Timeout:
        return {"ok": False, "status": "Connection Failed", "error": "Connection to Shuffle timed out."}
    except requests.exceptions.ConnectionError:
        return {"ok": False, "status": "Connection Failed", "error": f"Cannot connect to Shuffle at {base}."}
    except Exception:
        return {"ok": False, "status": "Connection Failed", "error": "Unexpected Shuffle connection error."}
    if r.status_code == 200:
        try:
            data = r.json()
        except Exception:
            data = []
        count = len(data) if isinstance(data, list) else len((data or {}).get("data") or [])
        return {"ok": True, "status": "Connected", "workflows_count": count, "base_url": base}
    if r.status_code in (401, 403):
        return {"ok": False, "status": "Authentication Failed", "error": "Shuffle API key was rejected.", "http_status": r.status_code}
    return {"ok": False, "status": "Connection Failed", "error": f"Shuffle returned HTTP {r.status_code}.", "http_status": r.status_code}


def list_workflows(cfg: dict) -> Dict[str, Any]:
    base = _base(cfg)
    r = requests.get(f"{base}/workflows", headers=_headers(cfg), timeout=15)
    if r.status_code != 200:
        return {"ok": False, "error": f"HTTP {r.status_code}", "workflows": []}
    data = r.json()
    items = data if isinstance(data, list) else (data.get("data") or data.get("workflows") or [])
    out = []
    for w in items:
        out.append({"id": w.get("id"), "name": w.get("name"), "status": w.get("status"), "triggers": [
            {"id": t.get("id"), "name": t.get("name"), "type": t.get("trigger_type"), "status": t.get("status")}
            for t in (w.get("triggers") or [])
        ]})
    return {"ok": True, "workflows": out}


def get_workflow(cfg: dict, workflow_id: str) -> Dict[str, Any]:
    base = _base(cfg)
    r = requests.get(f"{base}/workflows/{workflow_id}", headers=_headers(cfg), timeout=15)
    if r.status_code != 200:
        return {"ok": False, "error": f"HTTP {r.status_code}"}
    return {"ok": True, "workflow": r.json()}


def discover_environment(cfg: dict) -> Dict[str, Any]:
    """Verify known IDs/triggers against live Shuffle API."""
    res = {"ok": True, "workflows": {}, "warnings": []}
    wf_res = list_workflows(cfg)
    if not wf_res.get("ok"):
        return {"ok": False, "error": wf_res.get("error"), "workflows": {}, "warnings": ["Could not list workflows"]}
    by_id = {w["id"]: w for w in wf_res.get("workflows", [])}
    for key, wf_id in KNOWN.items():
        if not wf_id.startswith("cc") and not wf_id.startswith("a1") and not wf_id.startswith("c8") and not wf_id.startswith("27") and not wf_id.startswith("e9") and not wf_id.startswith("ec") and not wf_id.startswith("eb"):
            pass
    for label, wf_id in [("WF1", KNOWN["wf1"]), ("WF2", KNOWN["wf2"]), ("WF3", KNOWN["wf3"])]:
        w = by_id.get(wf_id)
        if not w:
            res["warnings"].append(f"{label} ({wf_id}) not found")
            res["workflows"][label] = {"id": wf_id, "found": False}
        else:
            res["workflows"][label] = {"id": wf_id, "found": True, "name": w.get("name"), "status": w.get("status"), "triggers": w.get("triggers")}
    # confirm decision webhook belongs to WF2
    wf2 = by_id.get(KNOWN["wf2"])
    if wf2:
        trig_ids = {t["id"] for t in (wf2.get("triggers") or [])}
        res["wf2_decision_webhook_present"] = KNOWN["wf2_decision_webhook"] in trig_ids
        res["wf2_incident_webhook_present"] = KNOWN["wf2_incident_webhook"] in trig_ids
        if not res["wf2_decision_webhook_present"]:
            res["warnings"].append("WF2 decision webhook ID not found on primary WF2")
    wf3 = by_id.get(KNOWN["wf3"])
    if wf3:
        trig_ids = {t["id"] for t in (wf3.get("triggers") or [])}
        res["wf3_escalation_webhook_present"] = KNOWN["wf3_escalation_webhook"] in trig_ids
    res["known_ids"] = KNOWN
    return res


def submit_decision_webhook(cfg: dict, payload: dict) -> Dict[str, Any]:
    """Submit Tier 1 decision to WF2 decision webhook (existing integration)."""
    base = _base(cfg)  # .../api/v1
    # Webhook URL format: {base}/hooks/webhook_{id}
    webhook_id = KNOWN["wf2_decision_webhook"]
    url = f"{base}/hooks/webhook_{webhook_id}"
    # Shuffle webhooks usually accept the payload as execution argument; send as JSON body.
    try:
        r = requests.post(url, json=payload, headers={"Content-Type": "application/json", "Authorization": f"Bearer {cfg.get('shuffle_api_key','')}"}, timeout=20)
    except Exception as e:
        return {"ok": False, "error": f"Request failed: {type(e).__name__}", "url": url}
    body = None
    text = r.text
    try:
        body = r.json()
    except Exception:
        body = {"raw": text[:1000]}
    # extract execution_id
    execution_id = None
    if isinstance(body, dict):
        execution_id = body.get("execution_id") or body.get("id")
    ok = 200 <= r.status_code < 300
    return {"ok": ok, "status_code": r.status_code, "body": body, "execution_id": execution_id, "webhook_url": url, "workflow_id": KNOWN["wf2"]}


def get_workflow_executions(cfg: dict, workflow_id: str, limit: int = 50) -> Dict[str, Any]:
    base = _base(cfg)
    url = f"{base}/workflows/{workflow_id}/executions"
    try:
        r = requests.get(url, headers=_headers(cfg), timeout=15)
    except Exception as e:
        return {"ok": False, "error": str(type(e).__name__), "executions": []}
    if r.status_code != 200:
        return {"ok": False, "error": f"HTTP {r.status_code}", "executions": []}
    data = r.json()
    items = data if isinstance(data, list) else (data.get("data") or data.get("executions") or [])
    # normalize / trim
    out = []
    for e in items[:limit]:
        out.append({
            "execution_id": e.get("execution_id") or e.get("id"),
            "status": e.get("status"),
            "started_at": e.get("started_at"),
            "completed_at": e.get("completed_at"),
            "workflow_id": e.get("workflow_id"),
            "execution_argument": e.get("execution_argument"),
            "result": e.get("result"),
            "results": _summarize_results(e.get("results") or []),
        })
    return {"ok": True, "executions": out}


def _summarize_results(results: list) -> list:
    out = []
    for r in results:
        a = r.get("action") or {}
        out.append({
            "label": a.get("label") or a.get("name"),
            "status": r.get("status"),
            "id": a.get("id"),
        })
    return out


def find_executions_for_incident(cfg: dict, incident_id: str) -> Dict[str, Any]:
    """Search WF1/WF2/WF3 executions for ones referencing incident_id."""
    found = {"WF1": [], "WF2": [], "WF3": []}
    for label, wf_id in [("WF1", KNOWN["wf1"]), ("WF2", KNOWN["wf2"]), ("WF3", KNOWN["wf3"])]:
        res = get_workflow_executions(cfg, wf_id, limit=100)
        if not res.get("ok"):
            found[label] = {"error": res.get("error"), "matches": []}
            continue
        matches = []
        for ex in res.get("executions", []):
            arg = ex.get("execution_argument")
            blob = json.dumps(arg, ensure_ascii=False) if not isinstance(arg, str) else arg
            if incident_id and incident_id in blob:
                # remove bulky arg from summary
                m = dict(ex)
                m.pop("execution_argument", None)
                matches.append(m)
        found[label] = {"matches": matches, "count": len(matches)}
    return {"ok": True, "incident_id": incident_id, "found": found}
