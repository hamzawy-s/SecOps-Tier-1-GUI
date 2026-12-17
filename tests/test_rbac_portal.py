"""Integration tests for login-first auth and strict Tier 1 / Tier 2 RBAC.

These tests run the real ThreadingHTTPServer handler against a temporary
SQLite database. They do not contact Splunk or Shuffle.
"""

import http.client
import importlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ACCOUNTS = [
    ("aya", "Aya", "aya.tier1@example.test", "TIER1_ANALYST", "Aya-Test-Pass1", False),
    ("anas", "Anas", "anas.tier2@example.test", "TIER2_ANALYST", "Anas-Test-Pass1", False),
    ("admin", "Admin", "admin@example.test", "ADMIN", "Admin-Test-Pass1", False),
    ("temp", "Temp", "temp@example.test", "TIER1_ANALYST", "Temp-Test-Pass1", True),
]


class Client:
    def __init__(self, port):
        self.port = port
        self.cookie = None
        self.retry_after = None
        self.set_cookie = None

    def request(self, method, path, body=None, csrf=False, host=None, origin=None):
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if csrf:
            headers["X-Requested-With"] = "XMLHttpRequest"
        if host:
            headers["Host"] = host
        if origin:
            headers["Origin"] = origin
        if self.cookie:
            headers["Cookie"] = self.cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        payload = json.dumps(body) if body is not None else None
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        set_cookie = resp.getheader("Set-Cookie")
        if set_cookie:
            self.set_cookie = set_cookie
            self.cookie = set_cookie.split(";", 1)[0]
        self.retry_after = resp.getheader("Retry-After")
        location = resp.getheader("Location")
        conn.close()
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:
            parsed = raw.decode("utf-8", errors="replace")
        return resp.status, parsed, location

    def login(self, username, password):
        return self.request("POST", "/api/auth/login", {"username": username, "password": password})


class PortalHarness:
    def __init__(self, data_dir, port):
        os.environ["SOC_PORTAL_DATA_DIR"] = data_dir
        os.environ["PORTAL_HOST"] = "127.0.0.1"
        os.environ["PORTAL_PORT"] = str(port)

        from backend import security
        importlib.reload(security)
        from backend.database import database
        importlib.reload(database)
        from backend.integrations import shuffle
        importlib.reload(shuffle)
        from backend import main
        importlib.reload(main)

        database.init_db()
        for username, display, email, role, password, must_change in ACCOUNTS:
            if not database.get_user_by_username(username):
                database.create_user(
                    username, security.hash_password(password), role,
                    display_name=display, email=email,
                    must_change_password=must_change, created_by="tests",
                )

        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), main.Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


class RBACPortalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.port = 8031
        cls.harness = PortalHarness(cls.tmp.name, cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.harness.stop()
        cls.tmp.cleanup()

    def client(self):
        return Client(self.port)

    def setUp(self):
        from backend import main
        with main._LOGIN_ATTEMPT_LOCK:
            main._LOGIN_ATTEMPTS.clear()
            main._LOGIN_BLOCKED_UNTIL.clear()

    def login(self, username, password):
        c = self.client()
        status, body, _ = c.login(username, password)
        self.assertEqual(status, 200, body)
        self.assertTrue(body.get("ok"))
        return c, body

    # --- login-first / no setup ---
    def test_unauthenticated_root_serves_login_not_setup(self):
        c = self.client()
        status, body, _ = c.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Sign In", body)
        self.assertNotIn("Create Administrator", body)
        self.assertNotIn("First-Time Setup", body)

    def test_untrusted_host_and_origin_are_rejected(self):
        c = self.client()
        status, body, _ = c.request("GET", "/api/health", host="attacker.example")
        self.assertEqual(status, 421)
        self.assertEqual(body.get("error"), "Host not allowed")

        status, body, _ = c.request(
            "POST", "/api/auth/login",
            {"username": "aya", "password": "Aya-Test-Pass1"},
            origin="https://attacker.example",
        )
        self.assertEqual(status, 403)
        self.assertEqual(body.get("error"), "Origin not allowed")

    def test_configured_lan_host_and_https_origin_are_accepted(self):
        c = self.client()
        with patch.dict(os.environ, {
            "PORTAL_ALLOWED_HOSTS": "192.168.1.12",
            "PORTAL_ALLOWED_ORIGINS": "https://192.168.1.12:3000",
        }):
            status, body, _ = c.request(
                "GET", "/api/health",
                host="192.168.1.12:3000",
                origin="https://192.168.1.12:3000",
            )
        self.assertEqual(status, 200, body)

    def test_secure_cookie_keeps_http_only_and_same_site_attributes(self):
        c = self.client()
        with patch.dict(os.environ, {"PORTAL_COOKIE_SECURE": "1"}):
            status, body, _ = c.login("aya", "Aya-Test-Pass1")
        self.assertEqual(status, 200, body)
        self.assertIn("HttpOnly", c.set_cookie)
        self.assertIn("SameSite=Lax", c.set_cookie)
        self.assertIn("Secure", c.set_cookie)

    def test_setup_admin_endpoint_is_gone(self):
        c = self.client()
        status, body, _ = c.request("POST", "/api/setup/admin", {"username": "x", "password": "y"}, csrf=True)
        self.assertEqual(status, 404)
        self.assertNotIn("setup_required", json.dumps(body))

    def test_unauthenticated_api_returns_401(self):
        c = self.client()
        for path in ("/api/alerts", "/api/review-queue", "/api/tier2/cases", "/api/admin/users"):
            status, body, _ = c.request("GET", path)
            self.assertEqual(status, 401, path)
            self.assertEqual(body.get("error"), "Authentication required")

    def test_invalid_login_is_generic(self):
        c = self.client()
        status, body, _ = c.login("aya", "wrong-password")
        self.assertEqual(status, 401)
        self.assertEqual(body.get("error"), "Invalid username or password")

    def test_missing_and_unknown_login_fields_are_rejected(self):
        c = self.client()
        for body in (
            {"username": "", "password": "Aya-Test-Pass1"},
            {"username": "aya", "password": ""},
        ):
            status, response, _ = c.request("POST", "/api/auth/login", body)
            self.assertEqual(status, 400)
            self.assertFalse(response.get("ok"))

        status, response, _ = c.login("not-a-user", "Wrong-Test-Pass1")
        self.assertEqual(status, 401)
        self.assertEqual(response.get("error"), "Invalid username or password")

    def test_inactive_user_cannot_login(self):
        from backend.database import database
        user = database.get_user_by_username("aya")
        database.set_user_active(user["id"], False)
        try:
            status, body, _ = self.client().login("aya", "Aya-Test-Pass1")
            self.assertEqual(status, 401)
            self.assertEqual(body.get("error"), "Invalid username or password")
        finally:
            database.set_user_active(user["id"], True)

    def test_login_is_rate_limited_after_repeated_failures(self):
        c = self.client()
        for _ in range(5):
            status, _, _ = c.login("aya", "wrong-password")
            self.assertEqual(status, 401)
        status, body, _ = c.login("aya", "Aya-Test-Pass1")
        self.assertEqual(status, 429)
        self.assertGreater(int(c.retry_after), 0)

    def test_tier1_dashboard_opens_after_login(self):
        c, body = self.login("aya", "Aya-Test-Pass1")
        self.assertEqual(body["role"], "TIER1_ANALYST")
        self.assertEqual(body["redirect"], "/#overview")
        status, html, _ = c.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn('id="page-overview"', html)
        self.assertIn('<div class="brand-title">SycOps System</div>', html)
        status, me, _ = c.request("GET", "/api/auth/me")
        self.assertEqual(status, 200)
        self.assertEqual(me["role"], "TIER1_ANALYST")

    def test_dashboard_branding_is_shared_by_all_roles(self):
        from backend import security
        from backend.database import database

        database.create_user(
            "tier3-brand", security.hash_password("Tier3-Brand-Pass1"),
            "TIER3_ANALYST", display_name="Tier 3 Brand",
        )
        for username, password in (
            ("aya", "Aya-Test-Pass1"),
            ("anas", "Anas-Test-Pass1"),
            ("tier3-brand", "Tier3-Brand-Pass1"),
            ("admin", "Admin-Test-Pass1"),
        ):
            with self.subTest(role=username):
                client, _ = self.login(username, password)
                status, html, _ = client.request("GET", "/")
                self.assertEqual(status, 200)
                self.assertIn('<div class="brand-title">SycOps System</div>', html)

    def test_disabled_or_demoted_account_loses_existing_session(self):
        from backend.database import database
        user = database.get_user_by_username("aya")
        c, _ = self.login("aya", "Aya-Test-Pass1")
        database.set_user_active(user["id"], False)
        try:
            status, body, _ = c.request("GET", "/api/auth/me")
            self.assertEqual(status, 200)
            self.assertFalse(body["authenticated"])
            status, _, _ = c.request("GET", "/api/alerts")
            self.assertEqual(status, 401)
        finally:
            database.set_user_active(user["id"], True)

        c, _ = self.login("aya", "Aya-Test-Pass1")
        database.update_user_identity(
            user["id"], user["username"], "TIER2_ANALYST",
            user["display_name"], user["email"],
        )
        try:
            status, body, _ = c.request("GET", "/api/auth/me")
            self.assertEqual(status, 200)
            self.assertFalse(body["authenticated"])
        finally:
            database.update_user_identity(
                user["id"], user["username"], "TIER1_ANALYST",
                user["display_name"], user["email"],
            )

    def test_password_change_invalidates_other_sessions(self):
        from backend.database import database
        from backend.security import hash_password
        user = database.get_user_by_username("aya")
        original_hash = user["password_hash"]
        c, _ = self.login("aya", "Aya-Test-Pass1")
        database.set_user_password(user["id"], hash_password("Rotated-Test-Pass2"))
        try:
            status, body, _ = c.request("GET", "/api/auth/me")
            self.assertEqual(status, 200)
            self.assertFalse(body["authenticated"])
        finally:
            database.set_user_password(user["id"], original_hash)

    def test_session_is_not_restored_in_a_new_process(self):
        c, _ = self.login("aya", "Aya-Test-Pass1")
        sid = c.cookie.split("=", 1)[1]
        probe = subprocess.run(
            [
                sys.executable, "-c",
                "import sys; from backend.security import get_session; "
                "print('expired' if get_session(sys.argv[1]) is None else 'present')",
                sid,
            ],
            cwd=ROOT, env=os.environ.copy(), capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertEqual(probe.stdout.strip(), "expired")

    def test_expired_session_is_rejected(self):
        from backend import security
        sid = security.create_session("expired-test", user_id=0)
        security.SESSIONS[sid]["exp"] = 0
        self.assertIsNone(security.get_session(sid))

    def test_non_loopback_server_bind_is_rejected(self):
        from backend import main
        with patch.dict(os.environ, {"PORTAL_HOST": "0.0.0.0"}):
            with self.assertRaises(SystemExit):
                main.run()

    def test_alert_search_uses_admin_configured_query_only(self):
        from backend import main
        c, _ = self.login("aya", "Aya-Test-Pass1")
        cfg = {
            "splunk_username": "test", "splunk_token": "",
            "splunk_alert_query": "search configured-query",
            "splunk_time_earliest": "-24h",
        }
        with patch.object(main, "load_config", return_value=cfg), patch.object(
            main.splunk_int, "get_alerts",
            return_value={"ok": True, "alerts": [], "query_used": "search configured-query"},
        ) as search:
            status, body, _ = c.request(
                "GET", "/api/alerts?q=search%20%2A%20%7C%20delete%20%2A",
            )
        self.assertEqual(status, 200, body)
        self.assertNotIn("query", search.call_args.kwargs)

    def test_decision_identity_comes_from_authenticated_session(self):
        from backend import main
        c, _ = self.login("aya", "Aya-Test-Pass1")
        result = {
            "ok": True, "status_code": 200, "execution_id": None,
            "workflow_id": None, "webhook_url": None, "body": {"ok": True},
        }
        with patch.object(main.shuffle_int, "submit_decision_webhook", return_value=result) as submit:
            status, body, _ = c.request(
                "POST", "/api/incidents/identity-test/decision",
                {
                    "decision": "RESOLVE", "analyst": "Impersonated User",
                    "notes": "Test evidence", "idempotency_key": "identity-test-key",
                },
                csrf=True,
            )
        self.assertEqual(status, 200, body)
        self.assertEqual(submit.call_args.args[1]["analyst"], "Aya")

    # --- role isolation / IDOR ---
    def test_authenticated_user_is_redirected_away_from_login(self):
        c, _ = self.login("aya", "Aya-Test-Pass1")
        status, _, location = c.request("GET", "/login.html")
        self.assertEqual(status, 303)
        self.assertEqual(location, "/")

    def test_settings_page_is_admin_only(self):
        aya, _ = self.login("aya", "Aya-Test-Pass1")
        status, _, location = aya.request("GET", "/settings")
        self.assertEqual(status, 303)
        self.assertEqual(location, "/")

        admin, _ = self.login("admin", "Admin-Test-Pass1")
        status, body, _ = admin.request("GET", "/settings")
        self.assertEqual(status, 200)
        self.assertIn("Settings", body)

    def test_tier1_is_forbidden_from_tier2_and_admin(self):
        c, body = self.login("aya", "Aya-Test-Pass1")
        self.assertEqual(body["role"], "TIER1_ANALYST")
        for path in ("/api/tier2/cases", "/api/tier2/cases/guessed-id", "/api/admin/users"):
            status, data, _ = c.request("GET", path)
            self.assertEqual(status, 403, path)
            self.assertEqual(data.get("error"), "Forbidden")
        status, data, _ = c.request("POST", "/api/tier2/cases/guessed-id/decision", {"decision": "RESOLVE"}, csrf=True)
        self.assertEqual(status, 403)

    def test_tier2_is_forbidden_from_tier1_and_admin(self):
        c, body = self.login("anas", "Anas-Test-Pass1")
        self.assertEqual(body["role"], "TIER2_ANALYST")
        for path in ("/api/alerts", "/api/review-queue", "/api/incidents/guessed-id", "/api/connections/status", "/api/admin/users"):
            status, data, _ = c.request("GET", path)
            self.assertEqual(status, 403, path)
            self.assertEqual(data.get("error"), "Forbidden")
        status, data, _ = c.request("POST", "/api/incidents/guessed-id/decision", {"decision": "ESCALATE"}, csrf=True)
        self.assertEqual(status, 403)

    def test_tier1_and_tier2_allowed_areas(self):
        aya, _ = self.login("aya", "Aya-Test-Pass1")
        status, data, _ = aya.request("GET", "/api/alerts")
        self.assertEqual(status, 200)
        anas, _ = self.login("anas", "Anas-Test-Pass1")
        status, data, _ = anas.request("GET", "/api/tier2/cases")
        self.assertEqual(status, 200)

    def test_tier1_and_tier2_sessions_are_independent(self):
        aya, _ = self.login("aya", "Aya-Test-Pass1")
        anas, _ = self.login("anas", "Anas-Test-Pass1")

        status, _, _ = aya.request("GET", "/api/alerts")
        self.assertEqual(status, 200)
        status, _, _ = anas.request("GET", "/api/tier2/cases")
        self.assertEqual(status, 200)

        status, _, _ = aya.request("POST", "/api/auth/logout", {}, csrf=True)
        self.assertEqual(status, 200)
        status, _, _ = aya.request("GET", "/api/alerts")
        self.assertEqual(status, 401)
        status, _, _ = anas.request("GET", "/api/tier2/cases")
        self.assertEqual(status, 200)

    def test_tier2_escalation_is_saved_with_authenticated_identity(self):
        from backend import main
        from backend.database import database

        anas, _ = self.login("anas", "Anas-Test-Pass1")
        incident_id = "tier2-escalation-test"
        with patch.object(main.shuffle_int, "submit_tier2_decision_webhook", return_value={
            "ok": True,
            "status_code": 200,
            "execution_id": "test-execution",
            "workflow_id": "test-workflow",
        }):
            status, body, _ = anas.request(
                "POST",
                f"/api/tier2/cases/{incident_id}/decision",
                {
                    "decision": "ESCALATE_TO_ADMIN",
                    "notes": "Synthetic Tier 2 escalation test",
                    "idempotency_key": "tier2-escalation-test-key",
                    "analyst": "forged-client-identity",
                },
                csrf=True,
            )

        self.assertEqual(status, 200, body)
        decisions = database.list_tier2_decisions(incident_id)
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0]["analyst"], "Anas")
        self.assertEqual(decisions[0]["decision"], "ESCALATE_TO_ADMIN")

    def test_admin_can_access_both_areas(self):
        admin, body = self.login("admin", "Admin-Test-Pass1")
        self.assertEqual(body["user"], "admin")
        self.assertEqual(body["role"], "ADMIN")
        for path in ("/api/alerts", "/api/tier2/cases", "/api/admin/users"):
            status, data, _ = admin.request("GET", path)
            self.assertEqual(status, 200, path)

    def create_tier3_case(self, incident_id):
        from backend import main
        admin, _ = self.login("admin", "Admin-Test-Pass1")
        wf3_case = {
            "incident_id": incident_id,
            "status": "TIER2_ACTION_REQUIRED",
            "_source_execution_type": "tier2_decision",
            "_source_execution_id": f"wf3-{incident_id}",
            "_started_at": "2026-12-16T10:00:00+00:00",
            "alert_name": "Test escalation",
            "severity": "high",
            "source_ip": "192.0.2.10",
            "tier1_review": {
                "tier1_analyst": "Aya",
                "tier1_decision": "ESCALATE",
                "tier1_notes": "Tier 1 evidence",
            },
            "tier2_analyst": "Anas",
            "tier2_decision": "ESCALATE_TO_ADMIN",
            "tier2_notes": "Needs Tier 3 review",
            "api_key": "must-not-be-persisted",
        }
        with patch.object(main.shuffle_int, "get_tier2_cases", return_value={
            "ok": True, "source": "wf3_executions", "cases": [wf3_case],
        }):
            status, result, _ = admin.request("POST", "/api/tier3/sync", {}, csrf=True)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["created"], 1)
        return admin, result["cases"][0]["case_id"]

    def test_tier3_endpoints_allow_tier3_role_but_not_tier1_or_tier2(self):
        from backend import main, security
        from backend.database import database

        for username, password in (("aya", "Aya-Test-Pass1"), ("anas", "Anas-Test-Pass1")):
            client, _ = self.login(username, password)
            status, body, _ = client.request("GET", "/api/tier3/dashboard")
            self.assertEqual(status, 403, body)
            status, body, _ = client.request("POST", "/api/tier3/sync", {})
            self.assertEqual(status, 403, body)

        database.create_user(
            "tier3-analyst", security.hash_password("Tier3-Test-Pass1"),
            "TIER3_ANALYST", display_name="Tier 3 Analyst",
        )
        tier3, user = self.login("tier3-analyst", "Tier3-Test-Pass1")
        self.assertEqual(user["role"], "TIER3_ANALYST")
        status, body, _ = tier3.request("GET", "/api/tier3/dashboard")
        self.assertEqual(status, 200, body)
        for path in ("/api/alerts", "/api/tier2/cases", "/api/admin/users"):
            status, body, _ = tier3.request("GET", path)
            self.assertEqual(status, 403, path)

        with patch.object(main.shuffle_int, "get_tier2_cases", return_value={
            "ok": True, "source": "wf3_executions", "cases": [],
        }):
            status, body, _ = tier3.request("POST", "/api/tier3/sync", {}, csrf=True)
        self.assertEqual(status, 200, body)

        admin, _ = self.login("admin", "Admin-Test-Pass1")
        status, body, _ = admin.request("GET", "/api/tier3/dashboard")
        self.assertEqual(status, 200, body)
        status, body, _ = admin.request("POST", "/api/tier3/sync", {})
        self.assertEqual(status, 403, body)

    def test_admin_can_create_tier3_accounts_and_assign_cases_to_them(self):
        admin, case_id = self.create_tier3_case("t3-role-creation")
        status, created, _ = admin.request("POST", "/api/admin/users", {
            "username": "newtier3",
            "display_name": "New Tier 3 Analyst",
            "email": "tier3@example.test",
            "role": "TIER3_ANALYST",
            "password": "Tier3-Create-Pass1",
        }, csrf=True)
        self.assertEqual(status, 200, created)
        self.assertEqual(created["user"]["role"], "TIER3_ANALYST")
        self.assertTrue(created["user"]["must_change_password"])

        from backend import security
        from backend.database import database
        database.create_user(
            "tier3-assignee", security.hash_password("Tier3-Assign-Pass1"),
            "TIER3_ANALYST", display_name="Tier 3 Assignee",
        )
        status, assigned, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/assign", {
            "assignee": "tier3-assignee",
        }, csrf=True)
        self.assertEqual(status, 200, assigned)
        self.assertEqual(assigned["case"]["assigned_to"], "tier3-assignee")

    def test_tier3_intake_uses_only_actual_wf3_escalation_and_is_idempotent(self):
        from backend import main
        from backend.database import tier3 as tier3_db

        admin, _ = self.login("admin", "Admin-Test-Pass1")
        wf3_case = {
            "incident_id": "t3-intake-idempotent",
            "status": "TIER2_ACTION_REQUIRED",
            "_source_execution_type": "tier2_decision",
            "_source_execution_id": "wf3-decision-stable-id",
            "tier2_decision": "ESCALATE_TO_ADMIN",
            "api_key": "must-not-be-persisted",
            "description": "temporary credential TEST-SENSITIVE-VALUE",
        }
        unrelated = {
            "incident_id": "t3-resolved-is-not-an-escalation",
            "status": "TIER2_RESOLVED",
            "_source_execution_type": "tier2_decision",
            "_source_execution_id": "wf3-resolved-id",
        }
        with patch.object(main, "load_config", return_value={
            "splunk_password": "TEST-SENSITIVE-VALUE",
        }), patch.object(main.shuffle_int, "get_tier2_cases", return_value={
            "ok": True, "source": "wf3_executions", "cases": [wf3_case, unrelated],
        }):
            status, first, _ = admin.request("POST", "/api/tier3/sync", {}, csrf=True)
            status_again, second, _ = admin.request("POST", "/api/tier3/sync", {}, csrf=True)

        self.assertEqual(status, 200, first)
        self.assertEqual(first["created"], 1)
        self.assertEqual(status_again, 200, second)
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["skipped_duplicates"], 1)
        cases = tier3_db.list_cases(query="t3-intake-idempotent")
        self.assertEqual([case["incident_id"] for case in cases], ["t3-intake-idempotent"])
        self.assertEqual(cases[0]["source_context"]["wf3_case"]["api_key"], "[REDACTED]")
        self.assertNotIn("TEST-SENSITIVE-VALUE", str(cases[0]["source_context"]))

    def test_tier3_case_transitions_notes_evidence_and_iocs(self):
        from backend.database import tier3 as tier3_db

        admin, case_id = self.create_tier3_case("t3-case-workspace")
        status, body, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/status", {
            "status": "TRIAGED", "reason": "Acknowledged for review",
        }, csrf=True)
        self.assertEqual(status, 200, body)
        status, body, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/status", {
            "status": "CLOSED", "reason": "Skip required investigation stages",
        }, csrf=True)
        self.assertEqual(status, 409, body)

        for text in ("Hypothesis 1", "Confirmed finding 2"):
            status, body, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/notes", {
                "note_type": "FINDING", "content": text,
            }, csrf=True)
            self.assertEqual(status, 200, body)

        status, evidence, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/evidence", {
            "evidence_type": "LOG_REFERENCE", "title": "Firewall event",
            "reference": "splunk://search/job/123", "source": "Splunk",
            "classification": "Internal", "sha256": "a" * 64,
        }, csrf=True)
        self.assertEqual(status, 200, evidence)
        status, ioc, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/iocs", {
            "indicator_type": "IPV4", "value": "192.0.2.55",
            "source": "Case evidence", "classification": "UNASSESSED",
            "confidence": 30, "evidence_id": evidence["evidence"]["id"],
        }, csrf=True)
        self.assertEqual(status, 200, ioc)
        status, invalid, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/iocs", {
            "indicator_type": "IPV4", "value": "not-an-ip",
            "source": "Case evidence",
        }, csrf=True)
        self.assertEqual(status, 400, invalid)

        status, detail, _ = admin.request("GET", f"/api/tier3/cases/{case_id}")
        self.assertEqual(status, 200, detail)
        self.assertEqual(len(detail["notes"]), 2)
        self.assertEqual(detail["iocs"][0]["related_cases"], case_id)
        self.assertEqual(tier3_db.list_child("tier3_case_status_history", case_id)[-1]["to_status"], "TRIAGED")

    def test_high_impact_response_requires_another_admin_approval_and_manual_evidence(self):
        from backend import security
        from backend import main
        from backend.database import database

        admin, case_id = self.create_tier3_case("t3-action-approval")
        status, created, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/response-actions", {
            "category": "ISOLATE_ENDPOINT", "target": "host-17",
            "justification": "Confirmed lateral movement evidence",
            "expected_impact": "Endpoint will lose network access",
            "risk_assessment": "Business service interruption",
            "rollback_instructions": "Restore network access after validation",
        }, csrf=True)
        self.assertEqual(status, 200, created)
        action_id = created["action"]["action_id"]
        self.assertEqual(created["action"]["status"], "PENDING_APPROVAL")

        status, denied, _ = admin.request("POST", f"/api/tier3/response-actions/{action_id}/approval", {
            "decision": "APPROVE", "notes": "Self approval",
        }, csrf=True)
        self.assertEqual(status, 403, denied)

        database.create_user("lead2", security.hash_password("Lead2-Test-Pass1"), "ADMIN", display_name="Lead Two")
        lead, _ = self.login("lead2", "Lead2-Test-Pass1")
        status, approved, _ = lead.request("POST", f"/api/tier3/response-actions/{action_id}/approval", {
            "decision": "APPROVE", "notes": "Approved for manual execution",
        }, csrf=True)
        self.assertEqual(status, 200, approved)
        self.assertEqual(approved["action"]["status"], "EXECUTION_PENDING")

        with patch.object(main.splunk_int, "run_oneshot_search") as search:
            status, executed, _ = lead.request("POST", f"/api/tier3/response-actions/{action_id}/execution", {
                "execution_status": "EXECUTED", "execution_evidence": "Ticket SEC-42",
                "result": "Endpoint isolated manually",
            }, csrf=True)
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["action"]["execution_status"], "EXECUTED")
        search.assert_not_called()

    def test_no_approval_action_can_be_recorded_and_rolled_back_manually(self):
        admin, case_id = self.create_tier3_case("t3-action-no-approval")
        status, created, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/response-actions", {
            "category": "REQUEST_MONITORING", "target": "host-17",
            "justification": "Monitor the endpoint for persistence activity",
            "expected_impact": "Additional telemetry volume",
            "risk_assessment": "Low impact",
            "rollback_instructions": "Remove the temporary monitoring request",
        }, csrf=True)
        self.assertEqual(status, 200, created)
        action_id = created["action"]["action_id"]
        self.assertEqual(created["action"]["status"], "PROPOSED")

        status, executed, _ = admin.request("POST", f"/api/tier3/response-actions/{action_id}/execution", {
            "execution_status": "EXECUTED", "execution_evidence": "Ticket SEC-43",
            "result": "Temporary endpoint monitoring started manually",
        }, csrf=True)
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["action"]["status"], "EXECUTED")

        status, rolled_back, _ = admin.request("POST", f"/api/tier3/response-actions/{action_id}/execution", {
            "execution_status": "ROLLED_BACK", "execution_evidence": "Ticket SEC-44",
            "result": "Temporary endpoint monitoring removed manually",
        }, csrf=True)
        self.assertEqual(status, 200, rolled_back)
        self.assertEqual(rolled_back["action"]["status"], "ROLLED_BACK")

    def test_tier3_remediation_rca_reports_and_sla_metrics(self):
        admin, case_id = self.create_tier3_case("t3-report-remediation")
        status, rca, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/root-cause", {
            "finding_status": "SUSPECTED", "confidence": 40,
            "initial_attack_vector": "Unknown", "root_cause": "Pending evidence",
        }, csrf=True)
        self.assertEqual(status, 200, rca)

        status, created, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/remediation", {
            "description": "Review endpoint persistence",
            "responsible_person": "Anas",
            "priority": "HIGH",
            "due_date": "2027-01-15",
            "verification_criteria": "No persistence artifacts remain",
        }, csrf=True)
        self.assertEqual(status, 200, created)
        remediation_id = created["item"]["remediation_id"]
        for next_status, evidence in (
            ("IN_PROGRESS", ""),
            ("COMPLETED", ""),
            ("VERIFIED", "EDR scan EDR-17"),
        ):
            status, result, _ = admin.request("POST", f"/api/tier3/remediation/{remediation_id}/status", {
                "status": next_status, "evidence": evidence,
            }, csrf=True)
            self.assertEqual(status, 200, result)
            self.assertEqual(result["item"]["status"], next_status)

        status, report_result, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/report", {}, csrf=True)
        self.assertEqual(status, 200, report_result)
        report_id = report_result["report_id"]
        status, report, _ = admin.request("GET", f"/api/tier3/reports/{report_id}")
        self.assertEqual(status, 200, report)
        self.assertEqual(report["report"]["tier3_case_id"], case_id)
        status, reports, _ = admin.request("GET", "/api/tier3/reports")
        self.assertEqual(status, 200, reports)
        self.assertTrue(any(row["report_id"] == report_id for row in reports["reports"]))

        for next_status, reason in (
            ("TRIAGED", "Analyst acknowledged"),
            ("UNDER_INVESTIGATION", "Investigation started"),
            ("CONTAINMENT_PENDING", "Containment plan reviewed"),
            ("CONTAINED", "Containment verified"),
        ):
            status, result, _ = admin.request("POST", f"/api/tier3/cases/{case_id}/status", {
                "status": next_status, "reason": reason,
            }, csrf=True)
            self.assertEqual(status, 200, result)
        status, dashboard, _ = admin.request("GET", "/api/tier3/dashboard")
        self.assertEqual(status, 200, dashboard)
        self.assertIsNotNone(dashboard["average_acknowledgement_minutes"])
        self.assertIsNotNone(dashboard["average_containment_minutes"])

    def test_tier3_threat_hunt_uses_server_side_splunk_and_records_failures(self):
        from backend import main, security
        admin, _ = self.login("admin", "Admin-Test-Pass1")
        config = {"splunk_username": "svc", "splunk_search_index": "lab_logs"}
        with patch.object(security, "load_config", return_value=config), patch.object(
            main.splunk_int, "run_oneshot_search",
            return_value={"ok": True, "events": [{"host": "sensor-1", "api_key": "secret"}]},
        ) as search:
            status, created, _ = admin.request("POST", "/api/tier3/hunts", {
                "title": "Process execution review",
                "hypothesis": "Unexpected process creation may indicate persistence",
                "search_query": "SeArCh sourcetype=sysmon EventCode=1",
                "earliest": "-24h", "latest": "now",
            }, csrf=True)
            self.assertEqual(status, 200, created)
            hunt_id = created["hunt"]["hunt_id"]
            status, run, _ = admin.request("POST", f"/api/tier3/hunts/{hunt_id}/run", {}, csrf=True)

        self.assertEqual(status, 200, run)
        self.assertEqual(run["count"], 1)
        self.assertEqual(run["events"][0]["api_key"], "[REDACTED]")
        self.assertIn("index=lab_logs", search.call_args.args[1])
        self.assertEqual(search.call_args.kwargs["count"], 100)

        status, blocked, _ = admin.request("POST", f"/api/tier3/hunts/{hunt_id}/run", {
            "search_query": "search index=lab_logs | delete",
        }, csrf=True)
        self.assertEqual(status, 400, blocked)
        status, history, _ = admin.request("GET", f"/api/tier3/hunts/{hunt_id}/runs")
        self.assertEqual(status, 200, history)
        self.assertEqual(history["runs"][0]["ok"], 1)

    # --- temporary password flow ---
    def test_temporary_password_must_be_changed(self):
        c = self.client()
        status, body, _ = c.login("temp", "Temp-Test-Pass1")
        self.assertEqual(status, 200)
        self.assertTrue(body["must_change_password"])
        status, data, _ = c.request("GET", "/api/alerts")
        self.assertEqual(status, 403)
        self.assertTrue(data.get("password_change_required"))

        status, data, _ = c.request(
            "POST", "/api/auth/change-password",
            {"current_password": "wrong", "new_password": "New-Test-Pass2", "confirm_password": "New-Test-Pass2"},
            csrf=True,
        )
        self.assertEqual(status, 403)

        status, data, _ = c.request(
            "POST", "/api/auth/change-password",
            {"current_password": "Temp-Test-Pass1", "new_password": "New-Test-Pass2", "confirm_password": "New-Test-Pass2"},
            csrf=True,
        )
        self.assertEqual(status, 200, data)
        self.assertTrue(data.get("ok"))

        status, data, _ = c.request("GET", "/api/alerts")
        self.assertEqual(status, 200)

        c2 = self.client()
        status, body, _ = c2.login("temp", "New-Test-Pass2")
        self.assertEqual(status, 200)
        self.assertFalse(body["must_change_password"])

    def test_logout_requires_csrf_and_clears_session(self):
        c, _ = self.login("aya", "Aya-Test-Pass1")
        status, _, _ = c.request("POST", "/api/auth/logout", {})
        self.assertEqual(status, 403)
        status, _, _ = c.request("POST", "/api/auth/logout", {}, csrf=True)
        self.assertEqual(status, 200)
        status, _, _ = c.request("GET", "/api/alerts")
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
