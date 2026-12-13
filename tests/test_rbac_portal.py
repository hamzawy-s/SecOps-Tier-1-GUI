"""Integration tests for login-first auth and strict Tier 1 / Tier 2 RBAC.

These tests run the real ThreadingHTTPServer handler against a temporary
SQLite database. They do not contact Splunk or Shuffle.
"""

import http.client
import importlib
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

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

    def request(self, method, path, body=None, csrf=False):
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if csrf:
            headers["X-Requested-With"] = "XMLHttpRequest"
        if self.cookie:
            headers["Cookie"] = self.cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        payload = json.dumps(body) if body is not None else None
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        set_cookie = resp.getheader("Set-Cookie")
        if set_cookie:
            self.cookie = set_cookie.split(";", 1)[0]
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

    def test_admin_can_access_both_areas(self):
        admin, body = self.login("admin", "Admin-Test-Pass1")
        self.assertEqual(body["user"], "admin")
        self.assertEqual(body["role"], "ADMIN")
        for path in ("/api/alerts", "/api/tier2/cases", "/api/admin/users"):
            status, data, _ = admin.request("GET", path)
            self.assertEqual(status, 200, path)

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
