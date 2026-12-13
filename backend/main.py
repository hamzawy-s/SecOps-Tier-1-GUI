#!/usr/bin/env python3
import json
import os
import sys
import traceback
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from pathlib import Path
from datetime import datetime, timezone

# make package importable when run as script
BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from backend.security import load_config, save_config, public_config, create_session, get_session, clear_session, redact_text, hash_password, verify_password
from backend.database.database import (
    init_db, log_audit,
    save_decision, get_decision_by_idempotency, list_decisions,
    list_workflow_refs, save_workflow_ref,
    create_user, get_user_by_username, list_users, count_active_admins, set_user_active,
    set_user_password,
    save_tier2_decision, get_tier2_decision_by_idempotency, list_tier2_decisions,
)
from backend.integrations import splunk as splunk_int
from backend.integrations import shuffle as shuffle_int

FRONTEND = BASE / "frontend"
TEMPLATES = FRONTEND / "templates"
STATIC = FRONTEND / "static"

TIER1_ROLES = {"TIER1_ANALYST", "ADMIN"}
TIER2_ROLES = {"TIER2_ANALYST", "ADMIN"}
ADMIN_ROLES = {"ADMIN"}
ROLE_HOME = {
    "TIER1_ANALYST": "/#overview",
    "TIER2_ANALYST": "/#tier2-overview",
    "ADMIN": "/#overview",
}
LEGACY_ROLE = "ADMIN"


def json_bytes(obj):
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


def read_body(handler):
    length = int(handler.headers.get("Content-Length") or 0)
    if length <= 0:
        return b""
    return handler.rfile.read(length)


def parse_json_body(handler):
    raw = read_body(handler)
    if not raw:
        return {}
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


class Handler(BaseHTTPRequestHandler):
    server_version = "SOCPortal/1.0"
    sys_version = ""

    def _get_cookie(self, name):
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                if k == name:
                    return v
        return None

    def _set_cookie(self, name, value, attrs="Path=/; HttpOnly; SameSite=Lax"):
        self._extra_headers.append(("Set-Cookie", f"{name}={value}; {attrs}"))

    def _send(self, status, body: bytes, content_type="application/json; charset=utf-8", extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        # CSP: allow self; inline styles/scripts used minimally but we allow 'self' only
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        for k, v in getattr(self, "_extra_headers", []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status, obj, extra_headers=None):
        self._send(status, json_bytes(obj), "application/json; charset=utf-8", extra_headers)

    def _send_html(self, status, html: str):
        self._send(status, html.encode("utf-8"), "text/html; charset=utf-8")

    def _send_file(self, path: Path):
        if not path.exists() or not path.is_file():
            self._send_json(404, {"error": "Not found"})
            return
        # prevent traversal
        try:
            path.resolve().relative_to(FRONTEND.resolve())
        except Exception:
            self._send_json(403, {"error": "Forbidden"})
            return
        ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        data = path.read_bytes()
        # avoid stale JS/CSS during active local development/patching
        headers = []
        if str(path).endswith(('.js', '.css')):
            headers.append(("Cache-Control", "no-store"))
        elif not str(path).endswith('.html'):
            headers.append(("Cache-Control", "public, max-age=120"))
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k,v in headers: self.send_header(k,v)
        self.end_headers()
        self.wfile.write(data)

    def _require_auth_api(self, roles=None, allow_password_change_pending=False):
        sid = self._get_cookie("portal_session")
        sess = get_session(sid)
        if not sess:
            self._send_json(401, {"error": "Authentication required"})
            return None
        # Backward compat: legacy sessions (pre-RBAC) were admin-only.
        if not sess.get("role"):
            sess["role"] = LEGACY_ROLE
        if sess.get("must_change_password") and not allow_password_change_pending:
            self._send_json(403, {"error": "Password change required", "password_change_required": True})
            return None
        if roles:
            role = (sess or {}).get("role")
            if role not in roles:
                self._send_json(403, {"error": "Forbidden"})
                return None
        return sess

    def _user_display(self):
        sess = get_session(self._get_cookie("portal_session")) or {}
        return sess.get("display_name") or sess.get("user")

    def _redirect(self, location: str, status: int = 303):
        body = b""
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _require_csrf(self):
        # Simple CSRF: require custom header for state-changing requests
        hdr = self.headers.get("X-Requested-With")
        if hdr != "XMLHttpRequest":
            self._send_json(403, {"error": "Invalid request"})
            return False
        return True

    def log_message(self, fmt, *args):
        # redact sensitive query/path content
        try:
            msg = fmt % args
        except Exception:
            msg = str(fmt)
        msg = redact_text(msg, load_config())
        sys.stderr.write(f"[{datetime.now().isoformat()}] {self.address_string()} - {msg}\n")

    def do_GET(self):
        self._extra_headers = []
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        # Health (no auth needed for local health check)
        if path == "/api/health":
            return self._send_json(200, {"ok": True, "time": datetime.now(timezone.utc).isoformat()})

        # Static files
        if path.startswith("/static/"):
            rel = path[len("/static/"):]
            return self._send_file((STATIC / rel).resolve())

        # Pages (login-first: no protected page is served without a valid session)
        if path in ("/login", "/login.html"):
            if get_session(self._get_cookie("portal_session")):
                return self._redirect("/")
            return self._serve_page("login.html")
        if path in ("/change-password", "/change-password.html"):
            sess = get_session(self._get_cookie("portal_session"))
            if not sess:
                return self._redirect("/")
            return self._serve_page("change-password.html")
        if path == "/" or path == "/index.html":
            sess = get_session(self._get_cookie("portal_session"))
            if not sess:
                return self._serve_page("login.html")
            if sess.get("must_change_password"):
                return self._redirect("/change-password.html")
            return self._serve_page("index.html")
        if path == "/settings":
            sess = get_session(self._get_cookie("portal_session"))
            if not sess:
                return self._serve_page("login.html")
            if sess.get("must_change_password"):
                return self._redirect("/change-password.html")
            if sess.get("role") != "ADMIN":
                return self._redirect("/")
            return self._serve_page("settings.html")

        # API
        if path.startswith("/api/"):
            return self._handle_api_get(path, qs)

        self._send_json(404, {"error": "Not found"})

    def _serve_page(self, name):
        p = TEMPLATES / name
        if not p.exists():
            return self._send_html(404, "<h1>Not found</h1>")
        sess = get_session(self._get_cookie("portal_session"))
        if not sess:
            login = TEMPLATES / "login.html"
            return self._send_html(200, login.read_text())
        return self._send_html(200, p.read_text())

    def do_POST(self):
        self._extra_headers = []
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/"):
            return self._handle_api_post(path)
        self._send_json(404, {"error": "Not found"})

    # --- API GET ---
    def _handle_api_get(self, path, qs):
        # Legacy first-run setup endpoints are intentionally gone.
        if path.startswith("/api/setup/"):
            return self._send_json(404, {"error": "Not found"})
        # login status (safe for unauthenticated clients; no protected data)
        if path == "/api/auth/me":
            sess = get_session(self._get_cookie("portal_session"))
            cfg = load_config()
            role = (sess or {}).get("role")
            return self._send_json(200, {
                "authenticated": bool(sess),
                "user": (sess or {}).get("user"),
                "display_name": (sess or {}).get("display_name") or (sess or {}).get("user"),
                "email": (sess or {}).get("email"),
                "role": role,
                "must_change_password": bool((sess or {}).get("must_change_password")),
                "redirect": ROLE_HOME.get(role, "/"),
                "configured": bool(cfg.get("configured")),
            })

        # role-aware gating
        tier1_roles = TIER1_ROLES
        tier2_roles = TIER2_ROLES
        admin_roles = ADMIN_ROLES

        # Tier 2 read-only APIs
        if path == "/api/tier2/cases":
            sess = self._require_auth_api(roles=tier2_roles)
            if not sess: return
            cfg = load_config()
            if not (cfg.get("shuffle_api_key") or cfg.get("shuffle_base_url")):
                return self._send_json(200, {"ok": False, "error": "Shuffle is not configured.", "cases": [], "counts": {}})
            res = shuffle_int.get_tier2_cases(cfg, limit=200)
            cases = res.get("cases", []) if res.get("ok") else []
            # attach local Tier 2 decision history summary
            enriched = []
            for c in cases:
                item = dict(c)
                # Defensive normalization for older records (nested tier1_review, unprefixed fields)
                t1 = item.get("tier1_review") if isinstance(item.get("tier1_review"), dict) else {}
                nested = t1.get("tier1_review") if isinstance(t1.get("tier1_review"), dict) else {}
                def pick(*keys):
                    for src in (item, t1, nested):
                        if isinstance(src, dict):
                            for k in keys:
                                v = src.get(k)
                                if v not in (None, ""):
                                    return v
                    return None
                item["tier1_decision"] = pick("tier1_decision", "decision")
                item["tier1_analyst"] = pick("tier1_analyst", "analyst")
                item["tier1_notes"] = pick("tier1_notes", "notes")
                item["tier1_reviewed_at"] = pick("tier1_reviewed_at", "reviewed_at")
                item["alert_name"] = pick("alert_name") or item.get("alert_name")
                item["severity"] = pick("severity") or item.get("severity")
                item["source"] = pick("source") or item.get("source") or "Splunk/WF3"
                item["received_at"] = pick("received_at", "tier2_received_at") or item.get("received_at")

                decs = list_tier2_decisions(item.get("incident_id"))
                last = decs[0] if decs else None
                item["local_last_tier2_decision"] = last["decision"] if last else None
                item["local_last_tier2_analyst"] = last["analyst"] if last else None
                item["local_tier2_decision_time"] = last["created_at"] if last else None
                # normalize display status
                st = str(item.get("status") or item.get("tier2_status") or "UNDER_TIER2_REVIEW")
                item["status"] = st
                item["tier2_status"] = st
                enriched.append(item)
            counts = compute_tier2_counts(enriched)
            return self._send_json(200, {"ok": bool(res.get("ok")), "cases": enriched, "counts": counts, "source": res.get("source"), "error": res.get("error")})

        if path.startswith("/api/tier2/cases/"):
            sess = self._require_auth_api(roles=tier2_roles)
            if not sess: return
            incident_id = path.split("/")[-1]
            cfg = load_config()
            if not (cfg.get("shuffle_api_key") or cfg.get("shuffle_base_url")):
                return self._send_json(200, {"ok": False, "error": "Shuffle is not configured."})
            res = shuffle_int.get_tier2_case(cfg, incident_id)
            if not res.get("ok"):
                return self._send_json(404, {"ok": False, "error": res.get("error", "Case not found")})
            case = res.get("case") or {}
            # Defensive normalization: support new top-level aliases and older nested tier1_review
            t1 = case.get("tier1_review") if isinstance(case.get("tier1_review"), dict) else {}
            nested = t1.get("tier1_review") if isinstance(t1.get("tier1_review"), dict) else {}
            def pick(*keys):
                for src in (case, t1, nested):
                    if isinstance(src, dict):
                        for k in keys:
                            v = src.get(k)
                            if v not in (None, ""):
                                return v
                return None
            case["tier1_decision"] = pick("tier1_decision", "decision")
            case["tier1_analyst"] = pick("tier1_analyst", "analyst")
            case["tier1_notes"] = pick("tier1_notes", "notes")
            case["tier1_reviewed_at"] = pick("tier1_reviewed_at", "reviewed_at")
            case["status"] = case.get("status") or case.get("tier2_status") or "UNDER_TIER2_REVIEW"
            case["tier2_status"] = case.get("tier2_status") or case.get("status")

            case["local_tier2_decisions"] = list_tier2_decisions(incident_id)
            case["local_tier1_decisions"] = list_decisions(incident_id)
            try:
                case["workflow_correlation"] = shuffle_int.find_executions_for_incident(cfg, incident_id)
            except Exception:
                case["workflow_correlation"] = {"ok": False}
            return self._send_json(200, {"ok": True, "case": case, "source": res.get("source")})

        if path == "/api/admin/users":
            sess = self._require_auth_api(roles=admin_roles)
            if not sess: return
            return self._send_json(200, {"ok": True, "users": list_users()})

        sess = self._require_auth_api()
        if not sess:
            return
        # block Tier 1-only endpoints for Tier 2 users (and vice versa for tier2 done above)
        if path in ("/api/connections/status","/api/connections/discover","/api/alerts","/api/review-queue","/api/incidents") or path.startswith("/api/alerts/") or path.startswith("/api/incidents/") or path.startswith("/api/workflows/"):
            if (sess.get("role") not in tier1_roles):
                return self._send_json(403, {"error": "Forbidden"})
        if path in ("/api/config",):
            if (sess.get("role") != "ADMIN"):
                return self._send_json(403, {"error": "Forbidden"})

        if path == "/api/connections/status":
            cfg = load_config()
            # do lightweight status (no deep test) + discovery
            status = {
                "config": public_config(cfg),
                "shuffle": {"status": "Not Configured" if not cfg.get("shuffle_api_key") else "Unknown"},
                "splunk": {"status": "Not Configured" if not (cfg.get("splunk_username") or cfg.get("splunk_token")) else "Unknown"},
            }
            return self._send_json(200, {"ok": True, "status": status})

        if path == "/api/connections/discover":
            cfg = load_config()
            d = shuffle_int.discover_environment(cfg)
            return self._send_json(200, d)

        if path == "/api/alerts":
            cfg = load_config()
            # If splunk not configured, return clear error
            if not (cfg.get("splunk_username") or cfg.get("splunk_token")):
                return self._send_json(200, {"ok": False, "error": "Splunk management API is not configured. Open Connections & Settings and provide Splunk credentials.", "alerts": [], "counts": {}})
            earliest = (qs.get("earliest") or [cfg.get("splunk_time_earliest","-7d")])[0]
            latest = (qs.get("latest") or ["now"])[0]
            q = (qs.get("q") or [None])[0]
            res = splunk_int.get_alerts(cfg, query=q, earliest=earliest, latest=latest, max_count=200)
            if not res.get("ok"):
                res["alerts"] = res.get("alerts", [])
                res["counts"] = {}
                return self._send_json(200, res)
            alerts = res.get("alerts", [])
            enriched = []
            for a in alerts:
                incident_id = a.get("incident_id") or a.get("alert_id")
                decs = list_decisions(incident_id)
                last = decs[0] if decs else None
                a2 = dict(a)
                a2["local_last_decision"] = last["decision"] if last else None
                a2["local_last_analyst"] = last["analyst"] if last else None
                a2["local_decision_time"] = last["created_at"] if last else None
                if last:
                    mapd = {"ESCALATE": "Escalated (Tier 1 submitted)", "RESOLVE": "Resolved (Tier 1 submitted)", "NEEDS_INFO": "Needs Info (Tier 1 submitted)"}
                    a2["workflow_status"] = mapd.get(last["decision"], a2.get("status"))
                else:
                    a2["workflow_status"] = a2.get("status")
                enriched.append(a2)
            counts = compute_counts(enriched)
            return self._send_json(200, {"ok": True, "alerts": enriched, "counts": counts, "query_used": res.get("query_used")})

        if path == "/api/review-queue":
            cfg = load_config()
            if not (cfg.get("splunk_username") or cfg.get("splunk_token")):
                return self._send_json(200, {"ok": False, "error": "Splunk management API is not configured. Open Connections & Settings and provide Splunk credentials.", "alerts": [], "counts": {}})
            earliest = (qs.get("earliest") or ["-7d"])[0]
            latest = (qs.get("latest") or ["now"])[0]
            incident_filter = (qs.get("incident_id") or [None])[0]
            res = splunk_int.get_review_queue_incidents(cfg, earliest=earliest, latest=latest, count=200, incident_id=incident_filter)
            if not res.get("ok"):
                res["alerts"] = res.get("alerts", [])
                res["counts"] = {}
                return self._send_json(200, res)
            alerts = res.get("alerts", [])
            enriched = []
            for a in alerts:
                incident_id = a.get("incident_id") or a.get("alert_id")
                decs = list_decisions(incident_id)
                last = decs[0] if decs else None
                corr = {"ok": False}
                try:
                    if cfg.get("shuffle_api_key"):
                        corr = shuffle_int.find_executions_for_incident(cfg, incident_id)
                except Exception:
                    corr = {"ok": False}
                # determine WF2 intake evidence
                wf2_matches = (((corr.get("found") or {}).get("WF2") or {}).get("matches") or [])
                wf2_intake = None
                for ex in wf2_matches:
                    labels = {r.get("label"): r.get("status") for r in (ex.get("results") or [])}
                    if labels.get("receive_tier1_incident") == "SUCCESS" or labels.get("save_tier1_review_queue") == "SUCCESS":
                        wf2_intake = ex
                        break
                a2 = dict(a)
                a2["local_last_decision"] = last["decision"] if last else None
                a2["local_last_analyst"] = last["analyst"] if last else None
                a2["local_decision_time"] = last["created_at"] if last else None
                a2["wf2_intake_execution_id"] = (wf2_intake or {}).get("execution_id")
                a2["wf2_intake_status"] = (wf2_intake or {}).get("status")
                a2["wf2_correlation_count"] = len(wf2_matches)
                a2["workflow_correlation"] = corr
                # confirmed status based on actual evidence
                if last:
                    mapd = {"ESCALATE": "Escalated (Tier 1 submitted)", "RESOLVE": "Resolved (Tier 1 submitted)", "NEEDS_INFO": "Needs Info (Tier 1 submitted)"}
                    a2["workflow_status"] = mapd.get(last["decision"], "Tier 1 Decision Submitted")
                elif wf2_intake:
                    a2["workflow_status"] = "Pending Tier 1 Review (WF2 intake confirmed)"
                else:
                    a2["workflow_status"] = "Published to Splunk (WF1) - WF2 intake not confirmed"
                enriched.append(a2)
            # Keep only incidents that reached WF2 intake? show all WF1-published but mark clearly; prefer those with WF2 evidence.
            counts = compute_counts(enriched)
            counts["wf2_confirmed"] = sum(1 for a in enriched if a.get("wf2_intake_execution_id"))
            return self._send_json(200, {"ok": True, "alerts": enriched, "counts": counts, "query_used": res.get("query_used"), "source": "splunk_wf1_published_incidents"})

        if path.startswith("/api/alerts/"):
            alert_id = path.split("/", 3)[3]
            return self._handle_get_alert_detail(alert_id, qs)

        if path == "/api/incidents":
            # alias to alerts
            return self._handle_api_get("/api/alerts", qs)

        if path.startswith("/api/incidents/") and path.endswith("/timeline"):
            incident_id = path.split("/")[3]
            return self._handle_timeline(incident_id)

        if path.startswith("/api/workflows/") and path.endswith("/status"):
            incident_id = path.split("/")[3]
            return self._handle_timeline(incident_id)

        return self._send_json(404, {"error": "Not found"})

    def _handle_get_alert_detail(self, alert_id, qs):
        cfg = load_config()
        if not (cfg.get("splunk_username") or cfg.get("splunk_token")):
            return self._send_json(200, {"ok": False, "error": "Splunk not configured"})
        # fetch recent alerts and find match; also try direct search by incident_id
        res = splunk_int.get_alerts(cfg, query=cfg.get("splunk_alert_query"), earliest=cfg.get("splunk_time_earliest","-7d"), latest="now", max_count=300)
        alert = None
        if res.get("ok"):
            for a in res.get("alerts", []):
                if str(a.get("alert_id")) == str(alert_id) or str(a.get("incident_id")) == str(alert_id):
                    alert = a
                    break
        # fallback: targeted search (raw detections)
        if not alert and alert_id:
            q = f'search (index=* (incident_id="{alert_id}" OR "{alert_id}")) NOT source="shuffle:wf1" NOT sourcetype="shuffle:soc:incident" | head 10'
            r2 = splunk_int.get_alerts(cfg, query=q, earliest="-30d", latest="now", max_count=10)
            if r2.get("ok") and r2.get("alerts"):
                alert = r2["alerts"][0]
        # fallback 2: WF1-published Tier 1 review queue incidents (separate source)
        if not alert and alert_id:
            rq = splunk_int.get_review_queue_incidents(cfg, earliest="-30d", latest="now", count=10, incident_id=alert_id)
            if rq.get("ok") and rq.get("alerts"):
                alert = rq["alerts"][0]
        if not alert:
            return self._send_json(404, {"ok": False, "error": "Alert not found in Splunk results. It may be outside the configured time range."})
        incident_id = alert.get("incident_id") or alert.get("alert_id")
        alert["local_decisions"] = list_decisions(incident_id)
        alert["workflow_refs"] = list_workflow_refs(incident_id)
        # attach workflow correlation
        try:
            corr = shuffle_int.find_executions_for_incident(cfg, incident_id)
            alert["workflow_correlation"] = corr
            # enrich review-queue status from confirmed WF2 intake evidence
            if alert.get("record_kind") == "wf1_published_incident":
                wf2_matches = (((corr.get("found") or {}).get("WF2") or {}).get("matches") or [])
                wf2_intake = None
                for ex in wf2_matches:
                    labels = {r.get("label"): r.get("status") for r in (ex.get("results") or [])}
                    if labels.get("receive_tier1_incident") == "SUCCESS" or labels.get("save_tier1_review_queue") == "SUCCESS":
                        wf2_intake = ex
                        break
                if wf2_intake:
                    alert["wf2_intake_execution_id"] = wf2_intake.get("execution_id")
                    alert["workflow_status"] = "Pending Tier 1 Review (WF2 intake confirmed)"
                else:
                    alert["workflow_status"] = alert.get("workflow_status") or "Published to Splunk (WF1)"
        except Exception as e:
            alert["workflow_correlation"] = {"ok": False, "error": "Could not query Shuffle executions"}
        return self._send_json(200, {"ok": True, "alert": alert})

    def _handle_timeline(self, incident_id):
        cfg = load_config()
        decisions = list_decisions(incident_id)
        refs = list_workflow_refs(incident_id)
        corr = {"ok": False}
        try:
            if cfg.get("shuffle_api_key"):
                corr = shuffle_int.find_executions_for_incident(cfg, incident_id)
        except Exception:
            corr = {"ok": False, "error": "Shuffle query failed"}
        timeline = build_timeline(incident_id, decisions, corr)
        return self._send_json(200, {"ok": True, "incident_id": incident_id, "decisions": decisions, "workflow_refs": refs, "correlation": corr, "timeline": timeline})

    # --- API POST ---
    def _handle_api_post(self, path):
        # Legacy first-run setup endpoints are intentionally gone.
        if path.startswith("/api/setup/"):
            return self._send_json(404, {"error": "Not found"})
        if path == "/api/auth/login":
            return self._handle_login()
        if path == "/api/auth/change-password":
            return self._handle_change_password()
        if path == "/api/auth/logout":
            if not self._require_csrf():
                return
            sid = self._get_cookie("portal_session")
            if sid: clear_session(sid)
            self._extra_headers = []
            self._set_cookie("portal_session", "", "Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
            return self._send_json(200, {"ok": True})

        sess = self._require_auth_api()
        if not sess:
            return
        if not self._require_csrf():
            return

        body = parse_json_body(self)
        if body is None:
            return self._send_json(400, {"ok": False, "error": "Invalid JSON body"})

        if path == "/api/connections/test":
            if sess.get("role") != "ADMIN":
                return self._send_json(403, {"error": "Forbidden"})
            return self._handle_test_connections(body)
        if path == "/api/connections/save":
            if sess.get("role") != "ADMIN":
                return self._send_json(403, {"error": "Forbidden"})
            return self._handle_save_connections(body)
        if path.startswith("/api/incidents/") and path.endswith("/decision"):
            if sess.get("role") not in ("TIER1_ANALYST","ADMIN"):
                return self._send_json(403, {"error": "Forbidden"})
            incident_id = path.split("/")[3]
            return self._handle_submit_decision(incident_id, body, sess)

        if path.startswith("/api/tier2/cases/") and path.endswith("/decision"):
            if sess.get("role") not in ("TIER2_ANALYST","ADMIN"):
                return self._send_json(403, {"error": "Forbidden"})
            incident_id = path.split("/")[4]
            return self._handle_submit_tier2_decision(incident_id, body, sess)

        if path == "/api/admin/users":
            if sess.get("role") != "ADMIN":
                return self._send_json(403, {"error": "Forbidden"})
            return self._handle_create_user(body, sess)

        if path.startswith("/api/admin/users/") and path.endswith("/disable"):
            if sess.get("role") != "ADMIN":
                return self._send_json(403, {"error": "Forbidden"})
            try:
                uid = int(path.split("/")[4])
            except Exception:
                return self._send_json(400, {"error": "Invalid user id"})
            return self._handle_disable_user(uid, body, sess)

        return self._send_json(404, {"error": "Not found"})

    def _handle_login(self):
        body = parse_json_body(self)
        if body is None:
            return self._send_json(400, {"ok": False, "error": "Invalid JSON"})
        cfg = load_config()
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")

        # Preferred: users table (RBAC)
        user = None
        try:
            user = get_user_by_username(username)
        except Exception:
            user = None
        if user and int(user.get("active") or 0) == 1 and verify_password(password, user.get("password_hash") or ""):
            role = user.get("role") or "TIER1_ANALYST"
            must_change = bool(user.get("must_change_password"))
            sid = create_session(
                user["username"], role=role, user_id=user.get("id"),
                display_name=user.get("display_name"), email=user.get("email"),
                must_change_password=must_change,
            )
            self._extra_headers = []
            self._set_cookie("portal_session", sid)
            log_audit("login_success", actor=username, details={"remote": self.client_address[0], "role": role})
            return self._send_json(200, {
                "ok": True,
                "user": user["username"],
                "display_name": user.get("display_name") or user["username"],
                "role": role,
                "must_change_password": must_change,
                "redirect": "/change-password.html" if must_change else ROLE_HOME.get(role, "/"),
            })

        # Legacy config-based admin login is only a bridge for databases that have
        # no RBAC user row at all. Once a row exists it is the sole source of truth,
        # so rotating a password can never leave the old one usable here.
        stored = cfg.get("portal_admin_password_hash") or ""
        user_exists = False
        try:
            user_exists = bool(username) and bool(get_user_by_username(username))
        except Exception:
            user_exists = False
        if not user_exists and username and username == cfg.get("portal_admin_user") and verify_password(password, stored):
            existing = None
            try:
                create_user(username, stored, "ADMIN", display_name=username, created_by="legacy-login-migration")
                existing = get_user_by_username(username)
            except Exception:
                existing = None
            must_change = bool((existing or {}).get("must_change_password"))
            sid = create_session(
                username, role="ADMIN", user_id=(existing or {}).get("id"),
                display_name=(existing or {}).get("display_name") or username,
                email=(existing or {}).get("email"),
                must_change_password=must_change,
            )
            self._extra_headers = []
            self._set_cookie("portal_session", sid)
            log_audit("login_success", actor=username, details={"remote": self.client_address[0], "role": "ADMIN", "legacy": True})
            return self._send_json(200, {
                "ok": True, "user": username, "display_name": username, "role": "ADMIN",
                "must_change_password": must_change,
                "redirect": "/change-password.html" if must_change else ROLE_HOME["ADMIN"],
            })

        log_audit("login_failed", actor=username, details={"remote": self.client_address[0]})
        # Deliberately generic: never reveal whether the username or password was wrong.
        return self._send_json(401, {"ok": False, "error": "Invalid username or password"})

    def _handle_change_password(self):
        if not self._require_csrf():
            return
        sess = self._require_auth_api(allow_password_change_pending=True)
        if not sess:
            return
        body = parse_json_body(self)
        if body is None:
            return self._send_json(400, {"ok": False, "error": "Invalid JSON"})
        current = str(body.get("current_password") or "")
        new = str(body.get("new_password") or "")
        confirm = str(body.get("confirm_password") or "")
        if new != confirm:
            return self._send_json(400, {"ok": False, "error": "New passwords do not match."})
        if len(new) < 10 or not any(c.islower() for c in new) or not any(c.isupper() for c in new) or not any(c.isdigit() for c in new):
            return self._send_json(400, {"ok": False, "error": "Password must be at least 10 characters and include upper/lowercase letters and a number."})
        user = get_user_by_username(sess.get("user"))
        if not user or not verify_password(current, user.get("password_hash") or ""):
            return self._send_json(403, {"ok": False, "error": "Current password is incorrect."})
        if new == current:
            return self._send_json(400, {"ok": False, "error": "New password must differ from the current password."})
        new_hash = hash_password(new)
        set_user_password(user["id"], new_hash, must_change_password=False)
        # Keep the legacy config mirror in sync for the Admin account so no code
        # path can fall back to a stale credential.
        if (sess.get("role") or user.get("role")) == "ADMIN":
            try:
                cfg = load_config()
                cfg["portal_admin_user"] = user["username"]
                cfg["portal_admin_password_hash"] = new_hash
                cfg["portal_admin_password"] = ""
                save_config(cfg)
            except Exception:
                pass
        sess["must_change_password"] = False
        log_audit("password_changed", actor=sess.get("user"), details={"remote": self.client_address[0]})
        role = sess.get("role") or user.get("role") or "TIER1_ANALYST"
        return self._send_json(200, {"ok": True, "role": role, "redirect": ROLE_HOME.get(role, "/")})

    def _handle_test_connections(self, body):
        cfg = load_config()
        # merge overrides (do not persist secrets unless asked; but allow testing unsaved values)
        test_cfg = dict(cfg)
        incoming = body.get("config") or {}
        # Only allow known keys
        allowed = set(load_config().keys())
        for k, v in incoming.items():
            if k in allowed:
                # handle masked secret placeholders from UI
                if k in ("splunk_password","splunk_token","splunk_hec_token","shuffle_api_key","portal_admin_password"):
                    if isinstance(v, dict) and v.get("set") and not v.get("value"):
                        continue  # keep existing
                    if isinstance(v, str) and v == "__UNCHANGED__":
                        continue
                test_cfg[k] = v
        which = body.get("which") or "all"
        result = {"ok": True}
        if which in ("splunk", "all"):
            result["splunk"] = splunk_int.test_connection(test_cfg)
            # also test HEC if token provided
            result["splunk_hec"] = splunk_int.test_hec(test_cfg)
            # try to fetch discovery info if connected
            if result["splunk"].get("ok"):
                try:
                    result["splunk_saved_searches"] = splunk_int.list_saved_searches(test_cfg)
                    result["splunk_indexes"] = splunk_int.list_indexes(test_cfg)
                except Exception:
                    pass
        if which in ("shuffle", "all"):
            result["shuffle"] = shuffle_int.test_connection(test_cfg)
            if result["shuffle"].get("ok"):
                result["shuffle_discovery"] = shuffle_int.discover_environment(test_cfg)
        # overall
        result["ok"] = all([
            result.get("splunk", {}).get("ok", True) if which in ("splunk","all") else True,
            result.get("shuffle", {}).get("ok", True) if which in ("shuffle","all") else True,
        ])
        return self._send_json(200, result)

    def _handle_save_connections(self, body):
        cfg = load_config()
        incoming = body.get("config") or {}
        # only known fields
        allowed = set(cfg.keys())
        new_cfg = dict(cfg)
        for k, v in incoming.items():
            if k not in allowed:
                continue
            if k in ("splunk_password","splunk_token","splunk_hec_token","shuffle_api_key","portal_admin_password"):
                # if UI sends __UNCHANGED__ or empty object marker, keep old
                if v == "__UNCHANGED__" or (isinstance(v, dict) and v.get("set") and not v.get("value")):
                    continue
                if isinstance(v, dict) and "value" in v:
                    v = v["value"]
                if v == "" and cfg.get(k):
                    # empty means clear only if explicitly intended; treat empty as unchanged for safety
                    continue
            new_cfg[k] = v
        # admin password change (optional) - update the real RBAC user row, not just legacy config
        if incoming.get("portal_admin_password") and incoming.get("portal_admin_password") != "__UNCHANGED__":
            pw = str(incoming.get("portal_admin_password"))
            if len(pw) < 10 or not any(c.islower() for c in pw) or not any(c.isupper() for c in pw) or not any(c.isdigit() for c in pw):
                return self._send_json(400, {"ok": False, "error": "New password must be at least 10 characters and include upper/lowercase letters and a number."})
            new_hash = hash_password(pw)
            sess = get_session(self._get_cookie("portal_session")) or {}
            actor_user = get_user_by_username(sess.get("user"))
            if not actor_user or actor_user.get("role") != "ADMIN":
                return self._send_json(403, {"ok": False, "error": "Forbidden"})
            set_user_password(actor_user["id"], new_hash, must_change_password=False)
            new_cfg["portal_admin_user"] = actor_user["username"]
            new_cfg["portal_admin_password_hash"] = new_hash
            new_cfg["portal_admin_password"] = ""
        # basic validation
        if new_cfg.get("splunk_scheme") not in ("https", "http"):
            return self._send_json(400, {"ok": False, "error": "Invalid Splunk scheme"})
        if not str(new_cfg.get("splunk_port") or "").isdigit():
            return self._send_json(400, {"ok": False, "error": "Invalid Splunk port"})
        base = (new_cfg.get("shuffle_base_url") or "").strip()
        if base and not (base.startswith("http://") or base.startswith("https://")):
            return self._send_json(400, {"ok": False, "error": "Shuffle base URL must start with http:// or https://"})
        # mark configured only when mandatory fields present (Splunk + Shuffle)
        mandatory_ok = bool(new_cfg.get("splunk_server")) and bool(new_cfg.get("shuffle_base_url")) and bool(new_cfg.get("shuffle_api_key"))
        # also require splunk auth fields
        if new_cfg.get("splunk_auth_method") == "bearer":
            mandatory_ok = mandatory_ok and bool(new_cfg.get("splunk_token"))
        else:
            mandatory_ok = mandatory_ok and bool(new_cfg.get("splunk_username")) and bool(new_cfg.get("splunk_password"))
        if mandatory_ok:
            new_cfg["configured"] = True
        saved = save_config(new_cfg)
        log_audit("config_saved", actor=getattr(self, 'user', None), details={"splunk_server": saved.get("splunk_server"), "shuffle_base_url": saved.get("shuffle_base_url")})
        return self._send_json(200, {"ok": True, "config": public_config(saved)})

    def _handle_submit_decision(self, incident_id, body, sess):
        cfg = load_config()
        decision = str(body.get("decision") or "").strip().upper()
        analyst = str(body.get("analyst") or "").strip()
        notes = str(body.get("notes") or "").strip()
        idempotency_key = str(body.get("idempotency_key") or "").strip()
        # validation
        allowed = {"ESCALATE", "RESOLVE", "NEEDS_INFO"}
        if decision not in allowed:
            return self._send_json(400, {"ok": False, "error": "Invalid decision"})
        if not analyst:
            return self._send_json(400, {"ok": False, "error": "Analyst name is required"})
        if not notes:
            return self._send_json(400, {"ok": False, "error": "Investigation notes are required"})
        if not incident_id:
            return self._send_json(400, {"ok": False, "error": "Incident ID is required"})
        if not idempotency_key:
            # server-side fallback
            import hashlib
            idempotency_key = hashlib.sha256(f"{incident_id}|{analyst}|{decision}|{notes}".encode()).hexdigest()[:32]

        existing = get_decision_by_idempotency(idempotency_key)
        if existing:
            return self._send_json(200, {"ok": True, "duplicate": True, "message": "Decision already submitted (idempotent replay).", "result": existing})

        payload = {
            "incident_id": incident_id,
            "analyst": analyst,
            "decision": decision,
            "notes": notes,
            "source": "soc-analyst-portal",
            "submitted_at": datetime.now(timezone.utc).isoformat(),
        }
        result = shuffle_int.submit_decision_webhook(cfg, payload)
        record = {
            "incident_id": incident_id,
            "analyst": analyst,
            "decision": decision,
            "notes": notes,
            "idempotency_key": idempotency_key,
            "workflow_id": result.get("workflow_id"),
            "webhook_url": result.get("webhook_url"),
            "execution_id": result.get("execution_id"),
            "response_status": result.get("status_code"),
            "response_body": json.dumps(result.get("body"), ensure_ascii=False)[:4000] if result.get("body") is not None else None,
            "ok": bool(result.get("ok")),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            save_decision(record)
        except Exception as e:
            existing = get_decision_by_idempotency(idempotency_key)
            if existing:
                return self._send_json(200, {"ok": True, "duplicate": True, "message": "Decision already submitted.", "result": existing})
            return self._send_json(500, {"ok": False, "error": "Failed to save decision locally."})

        log_audit("decision_submitted", actor=analyst, incident_id=incident_id, details={"decision": decision, "ok": result.get("ok"), "execution_id": result.get("execution_id")})
        if result.get("execution_id"):
            save_workflow_ref(incident_id, result.get("workflow_id"), result.get("execution_id"), "tier1_decision", "submitted", {"decision": decision})

        safe_result = {
            "ok": result.get("ok"),
            "status_code": result.get("status_code"),
            "execution_id": result.get("execution_id"),
            "workflow_id": result.get("workflow_id"),
            "webhook": "WF2 Tier 1 Decision Webhook",
            "response": result.get("body"),
            "error": result.get("error"),
        }
        status = 200 if result.get("ok") else 502
        return self._send_json(status, {"ok": result.get("ok"), "result": safe_result, "message": "Decision submitted to WF2." if result.get("ok") else "Shuffle webhook call failed."})


    def _handle_submit_tier2_decision(self, incident_id, body, sess):
        cfg = load_config()
        decision = str(body.get("decision") or "").strip().upper()
        analyst = str(body.get("analyst") or "").strip()
        notes = str(body.get("notes") or "").strip()
        idempotency_key = str(body.get("idempotency_key") or "").strip()

        allowed = {"RESOLVE", "ESCALATE_TO_ADMIN", "NEEDS_INFO"}
        if decision not in allowed:
            return self._send_json(400, {"ok": False, "error": "Invalid decision"})
        if not analyst:
            return self._send_json(400, {"ok": False, "error": "Analyst name is required"})
        if not notes:
            return self._send_json(400, {"ok": False, "error": "Investigation notes are required"})
        if not incident_id:
            return self._send_json(400, {"ok": False, "error": "Incident ID is required"})
        if not idempotency_key:
            import hashlib
            idempotency_key = hashlib.sha256(f"t2|{incident_id}|{analyst}|{decision}|{notes}".encode()).hexdigest()[:32]

        existing = get_tier2_decision_by_idempotency(idempotency_key)
        if existing:
            return self._send_json(200, {"ok": True, "duplicate": True, "message": "Decision already submitted (idempotent replay).", "result": existing})

        # WF3 validate_tier2_decision requires event_type + incident_id + analyst + notes + decision
        payload = {
            "event_type": "TIER2_DECISION",
            "incident_id": incident_id,
            "analyst": analyst,
            "notes": notes,
            "decision": decision,
            "source": "soc-analyst-portal-tier2",
            "submitted_at": datetime.now(timezone.utc).isoformat(),
        }
        result = shuffle_int.submit_tier2_decision_webhook(cfg, payload)
        record = {
            "incident_id": incident_id,
            "analyst": analyst,
            "decision": decision,
            "notes": notes,
            "idempotency_key": idempotency_key,
            "workflow_id": result.get("workflow_id"),
            "webhook_url": result.get("webhook_url"),
            "execution_id": result.get("execution_id"),
            "response_status": result.get("status_code"),
            "response_body": json.dumps(result.get("body"), ensure_ascii=False)[:4000] if result.get("body") is not None else None,
            "ok": bool(result.get("ok")),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            save_tier2_decision(record)
        except Exception:
            existing = get_tier2_decision_by_idempotency(idempotency_key)
            if existing:
                return self._send_json(200, {"ok": True, "duplicate": True, "message": "Decision already submitted.", "result": existing})
            return self._send_json(500, {"ok": False, "error": "Failed to save decision locally."})

        log_audit("tier2_decision_submitted", actor=analyst, incident_id=incident_id, details={"decision": decision, "ok": result.get("ok"), "execution_id": result.get("execution_id")})
        if result.get("execution_id"):
            save_workflow_ref(incident_id, result.get("workflow_id"), result.get("execution_id"), "tier2_decision", "submitted", {"decision": decision})

        safe_result = {
            "ok": result.get("ok"),
            "status_code": result.get("status_code"),
            "execution_id": result.get("execution_id"),
            "workflow_id": result.get("workflow_id"),
            "webhook": "WF3 Tier 2 Decision Webhook",
            "response": result.get("body"),
            "error": result.get("error"),
        }
        status = 200 if result.get("ok") else 502
        return self._send_json(status, {"ok": result.get("ok"), "result": safe_result, "message": "Decision submitted to WF3." if result.get("ok") else "Shuffle webhook call failed."})


    def _handle_create_user(self, body, sess):
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        role = str(body.get("role") or "").strip().upper()
        display_name = str(body.get("display_name") or username).strip()
        email = str(body.get("email") or "").strip() or None
        if role not in ("TIER1_ANALYST","TIER2_ANALYST","ADMIN"):
            return self._send_json(400, {"ok": False, "error": "Invalid role"})
        if len(username) < 3:
            return self._send_json(400, {"ok": False, "error": "Username must be at least 3 characters"})
        if len(password) < 10 or not any(c.islower() for c in password) or not any(c.isupper() for c in password) or not any(c.isdigit() for c in password):
            return self._send_json(400, {"ok": False, "error": "Password must be at least 10 chars and include upper/lowercase and a number"})
        try:
            if get_user_by_username(username):
                return self._send_json(409, {"ok": False, "error": "Username already exists"})
            # Admin-set passwords are temporary and must be changed at first login.
            uid = create_user(
                username, hash_password(password), role, display_name=display_name,
                created_by=(sess or {}).get("user"), email=email, must_change_password=True,
            )
            log_audit("user_created", actor=(sess or {}).get("user"), details={"username": username, "role": role, "id": uid})
            return self._send_json(200, {"ok": True, "user": {"id": uid, "username": username, "role": role, "display_name": display_name, "email": email, "must_change_password": True}})
        except Exception:
            return self._send_json(500, {"ok": False, "error": "Failed to create user"})


    def _handle_disable_user(self, user_id, body, sess):
        # prevent disabling self or last admin
        try:
            users = list_users()
            target = next((u for u in users if int(u.get("id")) == int(user_id)), None)
            if not target:
                return self._send_json(404, {"ok": False, "error": "User not found"})
            if target.get("username") == (sess or {}).get("user"):
                return self._send_json(400, {"ok": False, "error": "Cannot disable your own account"})
            if target.get("role") == "ADMIN" and int(target.get("active") or 0) == 1 and count_active_admins() <= 1:
                return self._send_json(400, {"ok": False, "error": "Cannot disable the last active admin"})
            set_user_active(user_id, False)
            log_audit("user_disabled", actor=(sess or {}).get("user"), details={"user_id": user_id, "username": target.get("username")})
            return self._send_json(200, {"ok": True})
        except Exception:
            return self._send_json(500, {"ok": False, "error": "Failed to disable user"})


def compute_counts(alerts):
    total = len(alerts)
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    pending = escalated = resolved = 0
    for a in alerts:
        s = str(a.get("severity","" )).lower()
        if s in sev: sev[s] += 1
        st = str(a.get("workflow_status") or a.get("status") or "").lower()
        if "pending" in st or "needs info" in st or "review" in st:
            pending += 1
        if "escalat" in st:
            escalated += 1
        if "resolv" in st or "closed" in st:
            resolved += 1
    return {"total": total, "critical": sev["critical"], "high": sev["high"], "medium": sev["medium"], "low": sev["low"], "pending": pending, "escalated": escalated, "resolved": resolved}


def compute_tier2_counts(cases):
    total = len(cases)
    pending = resolved = escalated = needs_info = 0
    for c in cases:
        st = str(c.get("status") or c.get("tier2_status") or "").upper()
        if st == "UNDER_TIER2_REVIEW" or st == "PENDING_REVIEW":
            pending += 1
        if st == "TIER2_RESOLVED":
            resolved += 1
        if st == "TIER2_ACTION_REQUIRED":
            escalated += 1
        if st == "TIER2_PENDING_INFO":
            needs_info += 1
    return {"total": total, "pending": pending, "resolved": resolved, "escalated": escalated, "needs_info": needs_info}


def build_timeline(incident_id, decisions, correlation):
    stages = []
    def add(name, state, detail=None, ts=None, source=None):
        stages.append({"name": name, "state": state, "detail": detail, "timestamp": ts, "source": source})

    found = (correlation or {}).get("found") or {}
    wf1 = (found.get("WF1") or {}).get("matches") or []
    wf2 = (found.get("WF2") or {}).get("matches") or []
    wf3 = (found.get("WF3") or {}).get("matches") or []

    # WF1
    if wf1:
        ex = wf1[0]
        add("Alert Detected / Received by WF1", "completed", f"WF1 execution {ex.get('execution_id')} ({ex.get('status')})", ex.get("started_at"), "Shuffle WF1")
        # derive publish/normalize from results
        labels = {r.get("label"): r.get("status") for r in (ex.get("results") or [])}
        add("Normalized & Fingerprinted", "completed" if labels.get("normalize_alert")=="SUCCESS" else "in_progress", f"normalize_alert: {labels.get('normalize_alert','unknown')}", None, "WF1")
        pub = labels.get("publish_to_splunk")
        add("Published to Splunk (HEC)", "completed" if pub=="SUCCESS" else ("failed" if pub else "pending"), f"publish_to_splunk: {pub or 'not seen'}", None, "WF1")
        sent = labels.get("send_incident_to_wf2")
        add("Sent to WF2", "completed" if sent=="SUCCESS" else ("failed" if sent else "pending"), f"send_incident_to_wf2: {sent or 'not seen'}", None, "WF1")
    else:
        add("Alert Detected / Received by WF1", "pending", "No WF1 execution found for this incident (may be outside history window).", None, "Shuffle WF1")

    # WF2
    if wf2:
        # intake vs decision executions - heuristic
        for ex in wf2[:5]:
            labels = {r.get("label"): r.get("status") for r in (ex.get("results") or [])}
            if labels.get("receive_tier1_incident") == "SUCCESS":
                add("Received by WF2 (Tier 1 Intake)", "completed", f"WF2 execution {ex.get('execution_id')} ({ex.get('status')})", ex.get("started_at"), "Shuffle WF2")
                add("Pending Tier 1 Review", "completed" if labels.get("save_tier1_review_queue")=="SUCCESS" else "in_progress", "Queued for Tier 1 analyst", None, "WF2")
            if labels.get("receive_tier1_decision") == "SUCCESS" or labels.get("validate_decision") == "SUCCESS":
                add("Tier 1 Decision Processed (WF2)", "completed" if ex.get("status")=="FINISHED" else "in_progress", f"WF2 execution {ex.get('execution_id')} ({ex.get('status')})", ex.get("started_at"), "Shuffle WF2")
                if labels.get("send_escalation_to_wf3") == "SUCCESS":
                    add("Escalated to Tier 2 (WF3 handoff)", "completed", "send_escalation_to_wf3: SUCCESS", None, "WF2")
                if labels.get("route_resolve_tier1") == "SUCCESS" or labels.get("close_case") == "SUCCESS":
                    add("Resolved by Tier 1", "completed", "Resolution path executed", None, "WF2")
    else:
        add("Received by WF2 (Tier 1 Intake)", "pending", "No WF2 execution found for this incident.", None, "Shuffle WF2")

    # local decisions
    for d in decisions[:5]:
        add(f"Tier 1 Decision Submitted ({d.get('decision')})", "completed" if d.get("ok") else "failed",
            f"Analyst: {d.get('analyst')} | Execution: {d.get('execution_id') or 'n/a'} | Webhook {'OK' if d.get('ok') else 'failed'}",
            d.get("created_at"), "Portal -> WF2 webhook")

    # WF3
    if wf3:
        ex = wf3[0]
        labels = {r.get("label"): r.get("status") for r in (ex.get("results") or [])}
        add("Received by WF3 (Tier 2)", "completed", f"WF3 execution {ex.get('execution_id')} ({ex.get('status')})", ex.get("started_at"), "Shuffle WF3")
        if labels.get("send_tier2_decision") == "SUCCESS" or labels.get("close_thehive_case") == "SUCCESS":
            add("Tier 2 Decision / Closure", "completed" if ex.get("status")=="FINISHED" else "in_progress", "WF3 decision/closure actions observed", None, "WF3")
    else:
        # only show if escalated
        if any(d.get("decision") == "ESCALATE" and d.get("ok") for d in decisions):
            add("Received by WF3 (Tier 2)", "pending", "Escalation submitted; no WF3 execution correlated yet.", None, "Shuffle WF3")

    return stages


def _ensure_admin_user_from_legacy(cfg):
    # Backward-compatible migration: create ADMIN user row from legacy config if needed.
    try:
        if cfg.get("admin_initialized") and cfg.get("portal_admin_user") and cfg.get("portal_admin_password_hash"):
            if not get_user_by_username(cfg.get("portal_admin_user")) and count_active_admins() == 0:
                create_user(
                    cfg["portal_admin_user"], cfg["portal_admin_password_hash"], "ADMIN",
                    display_name=cfg.get("portal_admin_user"), created_by="legacy-migration",
                    email="admin@example.test",
                )
    except Exception:
        pass


def _detect_lan_ip():
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # UDP connect performs no network traffic; it selects the outbound interface.
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        return ip if ip and not ip.startswith("127.") else None
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


def run():
    init_db()
    cfg = load_config()  # ensures data dir + config exist
    _ensure_admin_user_from_legacy(cfg)
    host = os.environ.get("PORTAL_HOST", "0.0.0.0")
    port = int(os.environ.get("PORTAL_PORT", "3000"))
    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    server = ThreadingHTTPServer((host, port), Handler)
    lan_ip = None if is_loopback else _detect_lan_ip()
    print(f"SecOps Tier 1 GUI running ({'LOCAL WORKSTATION' if is_loopback else 'LAN HOSTING'})")
    print(f"  Local: http://127.0.0.1:{port}")
    if lan_ip:
        print(f"  LAN:   http://{lan_ip}:{port}")
    elif not is_loopback:
        print("  LAN:   unable to detect this host's LAN IPv4 address automatically")
    if not is_loopback:
        print("WARNING: LAN hosting enabled. Use only on a trusted lab network and keep the host firewall enabled.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run()
