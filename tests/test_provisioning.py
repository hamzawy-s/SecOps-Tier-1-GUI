"""Tests for the one-time idempotent account provisioning script."""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "provision-users.py"

BOOTSTRAP = {
    "accounts": [
        {"username": "aya", "display_name": "Aya", "email": "aya.tier1@example.test",
         "role": "TIER1_ANALYST", "password": "Aya-Test-Pass1", "temporary": True},
        {"username": "anas", "display_name": "Anas", "email": "anas.tier2@example.test",
         "role": "TIER2_ANALYST", "password": "Anas-Test-Pass1", "temporary": True},
        {"username": "admin", "display_name": "Admin", "email": "admin@example.test",
         "role": "ADMIN", "password": "Admin-Test-Pass1", "temporary": True},
    ]
}


def run_provision(data_dir: Path, bootstrap: Path, *extra):
    env = dict(os.environ)
    env["SOC_PORTAL_DATA_DIR"] = str(data_dir)
    env["SOC_LAB_LEGACY_DATA_DIR"] = str(data_dir / "does-not-exist")
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--data-dir", str(data_dir),
         "--bootstrap", str(bootstrap), "--no-legacy-migration", *extra],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
    )


def secure_bootstrap_file(path: Path):
    os.chmod(path, 0o600)
    if os.name != "nt":
        return
    env = dict(os.environ)
    env["SOC_BOOTSTRAP_ACL_PATH"] = str(path.resolve())
    powershell = r"""
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [System.Security.AccessControl.FileSecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$acl.SetOwner($me)
foreach ($sidText in @($me.Value, 'S-1-5-18', 'S-1-5-32-544')) {
    $sid = [Security.Principal.SecurityIdentifier]::new($sidText)
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $sid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $env:SOC_BOOTSTRAP_ACL_PATH -AclObject $acl
"""
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", powershell],
        check=True, capture_output=True, text=True, env=env, timeout=20,
    )


class ProvisioningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = Path(self.tmp.name) / "data"
        self.data.mkdir(parents=True, exist_ok=True)
        self.bootstrap = Path(self.tmp.name) / "bootstrap.json"
        self.bootstrap.write_text(json.dumps(BOOTSTRAP), encoding="utf-8")
        secure_bootstrap_file(self.bootstrap)

    def tearDown(self):
        self.tmp.cleanup()

    def db(self):
        conn = sqlite3.connect(str(self.data / "portal.db"))
        conn.row_factory = sqlite3.Row
        return conn

    def test_provisions_three_reserved_accounts_with_hashes(self):
        res = run_provision(self.data, self.bootstrap, "--keep-bootstrap")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        conn = self.db()
        rows = {r["username"]: dict(r) for r in conn.execute("SELECT * FROM users")}
        conn.close()
        self.assertEqual(set(rows), {"aya", "anas", "admin"})
        self.assertEqual(rows["aya"]["role"], "TIER1_ANALYST")
        self.assertEqual(rows["anas"]["role"], "TIER2_ANALYST")
        self.assertEqual(rows["admin"]["role"], "ADMIN")
        for row in rows.values():
            self.assertTrue(row["password_hash"].startswith("pbkdf2$"))
            self.assertEqual(row["must_change_password"], 1)
            self.assertTrue(row["active"])
        raw = (self.data / "portal.db").read_bytes()
        for password in ("Aya-Test-Pass1", "Anas-Test-Pass1", "Admin-Test-Pass1"):
            self.assertNotIn(password.encode(), raw)

    def test_provisions_a_tier3_analyst_account(self):
        data = json.loads(self.bootstrap.read_text(encoding="utf-8"))
        data["accounts"].append({
            "username": "tier3ops", "display_name": "Tier 3 Ops",
            "email": "tier3ops@example.test", "role": "TIER3_ANALYST",
            "password": "Tier3-Ops-Pass1", "temporary": True,
        })
        bootstrap = Path(self.tmp.name) / "tier3-bootstrap.json"
        bootstrap.write_text(json.dumps(data), encoding="utf-8")
        secure_bootstrap_file(bootstrap)

        result = run_provision(self.data, bootstrap, "--keep-bootstrap")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        conn = self.db()
        tier3_user = conn.execute(
            "SELECT role,password_hash,must_change_password FROM users WHERE username='tier3ops'"
        ).fetchone()
        conn.close()
        self.assertEqual(tier3_user["role"], "TIER3_ANALYST")
        self.assertTrue(tier3_user["password_hash"].startswith("pbkdf2$"))
        self.assertEqual(tier3_user["must_change_password"], 1)

    def test_provisioning_is_idempotent_and_preserves_unrelated_users(self):
        res = run_provision(self.data, self.bootstrap, "--keep-bootstrap")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        conn = self.db()
        conn.execute(
            "INSERT INTO users(username,password_hash,role,display_name,email,active,must_change_password,created_at,created_by)"
            " VALUES('unrelated','pbkdf2$200000$abc$def','TIER1_ANALYST','Unrelated','u@example.test',1,0,'x','test')"
        )
        before = {r["username"]: r["password_hash"] for r in conn.execute("SELECT username,password_hash FROM users")}
        conn.commit()
        conn.close()

        res2 = run_provision(self.data, self.bootstrap, "--keep-bootstrap")
        self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
        conn = self.db()
        after = {r["username"]: r["password_hash"] for r in conn.execute("SELECT username,password_hash FROM users")}
        conn.close()
        self.assertEqual(before, after, "re-provisioning must not reset existing passwords")
        self.assertIn("unrelated", after)

    def test_bootstrap_is_removed_after_success(self):
        res = run_provision(self.data, self.bootstrap)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertFalse(self.bootstrap.exists())

    def test_weak_bootstrap_is_rejected(self):
        weak = Path(self.tmp.name) / "weak.json"
        weak.write_text(json.dumps({"accounts": [
            {"username": "admin", "role": "ADMIN", "password": "short"}
        ]}), encoding="utf-8")
        secure_bootstrap_file(weak)
        res = run_provision(self.data, weak, "--keep-bootstrap")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("weak", (res.stderr + res.stdout).lower())

    def test_migrates_single_legacy_admin_and_preserves_records(self):
        # Build a pre-RBAC database: users table without the new columns.
        conn = sqlite3.connect(str(self.data / "portal.db"))
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,"
            " password_hash TEXT NOT NULL, role TEXT NOT NULL, display_name TEXT, active INTEGER NOT NULL DEFAULT 1,"
            " created_at TEXT NOT NULL, created_by TEXT)"
        )
        conn.execute(
            "INSERT INTO users(username,password_hash,role,display_name,active,created_at,created_by)"
            " VALUES('legacyadmin','pbkdf2$200000$abc$def','ADMIN','Legacy Admin',1,'2026-01-01','legacy')"
        )
        conn.execute(
            "CREATE TABLE decision_submissions (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL,"
            " analyst TEXT NOT NULL, decision TEXT NOT NULL, notes TEXT NOT NULL, idempotency_key TEXT NOT NULL UNIQUE,"
            " workflow_id TEXT, webhook_url TEXT, execution_id TEXT, response_status INTEGER, response_body TEXT,"
            " ok INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO decision_submissions(incident_id,analyst,decision,notes,idempotency_key,ok,created_at)"
            " VALUES('INC-OLD','legacyadmin','ESCALATE','keep me','old-key-1',1,'2026-01-01')"
        )
        conn.commit()
        conn.close()

        res = run_provision(self.data, self.bootstrap, "--keep-bootstrap")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

        conn = self.db()
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
        self.assertTrue({"email", "must_change_password", "password_changed_at"} <= cols)
        admins = [dict(r) for r in conn.execute("SELECT * FROM users WHERE role='ADMIN'")]
        self.assertEqual(len(admins), 1)
        self.assertEqual(admins[0]["username"], "admin")
        self.assertEqual(admins[0]["display_name"], "Admin")
        self.assertEqual(admins[0]["email"], "admin@example.test")
        row = conn.execute("SELECT incident_id, analyst, notes FROM decision_submissions WHERE idempotency_key='old-key-1'").fetchone()
        conn.close()
        self.assertIsNotNone(row)
        self.assertEqual((row["incident_id"], row["analyst"], row["notes"]), ("INC-OLD", "legacyadmin", "keep me"))

    def test_multiple_admins_aborts_without_deleting(self):
        res = run_provision(self.data, self.bootstrap, "--keep-bootstrap")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        conn = self.db()
        conn.execute(
            "INSERT INTO users(username,password_hash,role,display_name,active,must_change_password,created_at,created_by)"
            " VALUES('admin2','pbkdf2$200000$x$y','ADMIN','Second Admin',1,0,'2026-01-01','test')"
        )
        conn.commit()
        conn.close()

        res2 = run_provision(self.data, self.bootstrap, "--keep-bootstrap")
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("multiple Admin accounts", res2.stderr + res2.stdout)
        conn = self.db()
        admins = [r["username"] for r in conn.execute("SELECT username FROM users WHERE role='ADMIN' ORDER BY username")]
        conn.close()
        self.assertEqual(admins, ["admin", "admin2"])


if __name__ == "__main__":
    unittest.main()
