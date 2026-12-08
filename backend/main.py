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
from backend.database.database import init_db, log_audit, save_decision, get_decision_by_idempotency, list_decisions, list_workflow_refs, save_workflow_ref
from backend.integrations import splunk as splunk_int
from backend.integrations import shuffle as shuffle_int

FRONTEND = BASE / "frontend"
TEMPLATES = FRONTEND / "templates"
STATIC = FRONTEND / "static"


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

    def _require_auth_api(self):
        cfg = load_config()
        sid = self._get_cookie("portal_session")
        sess = get_session(sid)
        if not sess:
            self._send_json(401, {"error": "Authentication required"})
            return None
        return sess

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

        # Pages
        if path == "/" or path == "/index.html":
            return self._serve_page("index.html")
        if path == "/settings":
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
        # login status
        if path == "/api/auth/me":
            sess = get_session(self._get_cookie("portal_session"))
            cfg = load_config()
            return self._send_json(200, {
                "authenticated": bool(sess),
                "user": (sess or {}).get("user"),
                "configured": bool(cfg.get("configured")),
                "admin_initialized": bool(cfg.get("admin_initialized")),
                "setup_complete": bool(cfg.get("setup_complete")),
            })

        # first-launch setup endpoint (no auth, only when not initialized)
        if path == "/api/setup/status":
            cfg = load_config()
            return self._send_json(200, {"ok": True, "admin_initialized": bool(cfg.get("admin_initialized")), "configured": bool(cfg.get("configured"))})

        sess = self._require_auth_api()
        if not sess:
            return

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
        if path == "/api/auth/login":
            return self._handle_login()
        if path == "/api/setup/admin":
            return self._handle_setup_admin()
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
            return self._handle_test_connections(body)
        if path == "/api/connections/save":
            return self._handle_save_connections(body)
        if path.startswith("/api/incidents/") and path.endswith("/decision"):
            incident_id = path.split("/")[3]
            return self._handle_submit_decision(incident_id, body, sess)

        return self._send_json(404, {"error": "Not found"})

    def _handle_login(self):
        body = parse_json_body(self)
        if body is None:
            return self._send_json(400, {"ok": False, "error": "Invalid JSON"})
        cfg = load_config()
        if not cfg.get("admin_initialized"):
            return self._send_json(403, {"ok": False, "error": "Initial administrator setup is required.", "setup_required": True})
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        stored = cfg.get("portal_admin_password_hash") or ""
        if username and username == cfg.get("portal_admin_user") and verify_password(password, stored):
            sid = create_session(username)
            self._extra_headers = []
            self._set_cookie("portal_session", sid)
            log_audit("login_success", actor=username, details={"remote": self.client_address[0]})
            return self._send_json(200, {"ok": True, "user": username})
        log_audit("login_failed", actor=username, details={"remote": self.client_address[0]})
        return self._send_json(401, {"ok": False, "error": "Invalid username or password"})

    def _handle_setup_admin(self):
        cfg = load_config()
        if cfg.get("admin_initialized"):
            return self._send_json(403, {"ok": False, "error": "Administrator already initialized. Please sign in."})
        body = parse_json_body(self)
        if body is None:
            return self._send_json(400, {"ok": False, "error": "Invalid JSON"})
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        confirm = str(body.get("confirm_password") or "")
        if len(username) < 3:
            return self._send_json(400, {"ok": False, "error": "Username must be at least 3 characters."})
        if password != confirm:
            return self._send_json(400, {"ok": False, "error": "Passwords do not match."})
        # basic strength policy
        if len(password) < 10 or not any(c.islower() for c in password) or not any(c.isupper() for c in password) or not any(c.isdigit() for c in password):
            return self._send_json(400, {"ok": False, "error": "Password must be at least 10 characters and include upper/lowercase letters and a number."})
        cfg["portal_admin_user"] = username
        cfg["portal_admin_password_hash"] = hash_password(password)
        cfg["portal_admin_password"] = ""
        cfg["admin_initialized"] = True
        save_config(cfg)
        log_audit("admin_initialized", actor=username, details={"remote": self.client_address[0]})
        sid = create_session(username)
        self._extra_headers = []
        self._set_cookie("portal_session", sid)
        return self._send_json(200, {"ok": True, "user": username, "admin_initialized": True})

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
        # admin password change (optional)
        if incoming.get("portal_admin_password") and incoming.get("portal_admin_password") != "__UNCHANGED__":
            pw = str(incoming.get("portal_admin_password"))
            if len(pw) < 10 or not any(c.islower() for c in pw) or not any(c.isupper() for c in pw) or not any(c.isdigit() for c in pw):
                return self._send_json(400, {"ok": False, "error": "New password must be at least 10 characters and include upper/lowercase letters and a number."})
            new_cfg["portal_admin_password_hash"] = hash_password(pw)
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

        # prevent conflicting duplicate for same incident+decision within short window? keep simple: allow different decisions but block exact same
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
            # if unique constraint race
            existing = get_decision_by_idempotency(idempotency_key)
            if existing:
                return self._send_json(200, {"ok": True, "duplicate": True, "message": "Decision already submitted.", "result": existing})
            return self._send_json(500, {"ok": False, "error": "Failed to save decision locally."})

        log_audit("decision_submitted", actor=analyst, incident_id=incident_id, details={"decision": decision, "ok": result.get("ok"), "execution_id": result.get("execution_id")})
        if result.get("execution_id"):
            save_workflow_ref(incident_id, result.get("workflow_id"), result.get("execution_id"), "tier1_decision", "submitted", {"decision": decision})

        # sanitize response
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


def run():
    init_db()
    cfg = load_config()  # ensures data dir + config exist
    host = os.environ.get("PORTAL_HOST", "127.0.0.1")
    port = int(os.environ.get("PORTAL_PORT", "8000"))
    mode = "LOCAL WORKSTATION" if host in ("127.0.0.1", "localhost", "::1") else "LAN HOSTING (explicit)"
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"SecOps Tier 1 GUI running ({mode}) at http://{host}:{port}")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: LAN hosting mode enabled. Ensure firewall/VPN controls and trusted network only.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run()
