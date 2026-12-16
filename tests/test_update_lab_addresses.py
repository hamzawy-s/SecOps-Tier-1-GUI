"""Tests for scripts/update-lab-addresses.py.

These tests are deliberately offline: they never call the live Shuffle or
Splunk APIs and never touch the real lab configuration. They use the standard
library ``unittest`` runner (pytest also discovers them).
"""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "update-lab-addresses.py"
_SPEC = importlib.util.spec_from_file_location("update_lab_addresses", MODULE_PATH)
assert _SPEC and _SPEC.loader
updater = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = updater
_SPEC.loader.exec_module(updater)

SPLUNK_MAC = "00:0c:29:5d:d9:b2"
SHUFFLE_MAC = "00:0c:29:00:a3:a6"
WF_ID = "cc6a4b1f-bb6a-4cc0-85ae-45d6f4a492d2"


def make_cfg(**overrides):
    cfg = {
        "lab": {"subnet": "192.168.1.0/24", "interface": "ens33"},
        "internal_hosts": [],
    }
    cfg.update(overrides)
    return cfg


def make_services():
    return {
        "splunk": updater.ServiceInfo(
            role="splunk",
            mac=SPLUNK_MAC,
            ip="192.168.1.8",
            ports={"api": 8089, "hec": 8088},
        ),
        "shuffle": updater.ServiceInfo(
            role="shuffle",
            mac=SHUFFLE_MAC,
            ip="192.168.1.11",
            ports={"ui": 3001, "api": 5001},
        ),
    }


def make_workflow():
    return {
        "id": WF_ID,
        "name": "WF1 test",
        "actions": [
            {
                "label": "publish_to_splunk",
                "parameters": [
                    {
                        "name": "url",
                        "value": "https://192.168.1.8:8088/services/collector/event",
                    }
                ],
            },
            {
                "label": "internal_handoff",
                "parameters": [
                    {
                        "name": "url",
                        "value": "http://shuffle-backend:5001/api/v1/hooks/webhook_keepme",
                    }
                ],
            },
            {
                "label": "stale_handoff",
                "parameters": [
                    {
                        "name": "url",
                        "value": "http://192.168.1.121:3001/api/v1/hooks/webhook_27175e30-52e4-4f42-bf55-1af2d01fa15f",
                    }
                ],
            },
            {
                "label": "payload_only",
                "parameters": [{"name": "body", "value": "observed host 192.168.1.121"}],
            },
        ],
    }


class TestMacHelpers(unittest.TestCase):
    def test_normalize_mac_accepts_common_formats(self):
        cases = [
            ("00:0C:29:5D:D9:B2", SPLUNK_MAC),
            ("00-0c-29-5d-d9-b2", SPLUNK_MAC),
            ("  00:0c:29:5d:d9:b2  ", SPLUNK_MAC),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(updater.normalize_mac(raw), expected)

    def test_normalize_mac_rejects_invalid(self):
        for raw in ["", "00:0c:29", "zz:00:00:00:00:00", "00:0c:29:5d:d9"]:
            with self.subTest(raw=raw):
                with self.assertRaises(updater.ConfigError):
                    updater.normalize_mac(raw)


class TestUrlHelpers(unittest.TestCase):
    def test_replace_url_host_keeps_port_path_and_query(self):
        url = "https://192.168.1.121:8088/services/collector/event?channel=abc#frag"
        self.assertEqual(
            updater.replace_url_host(url, "192.168.1.8"),
            "https://192.168.1.8:8088/services/collector/event?channel=abc#frag",
        )

    def test_replace_url_host_keeps_userinfo(self):
        url = "http://user:pass@192.168.1.121:3001/api/v1"
        self.assertEqual(
            updater.replace_url_host(url, "192.168.1.11"),
            "http://user:pass@192.168.1.11:3001/api/v1",
        )

    def test_redact_url_hides_userinfo_and_secret_query_values(self):
        shown = updater.redact_url("https://user:pass@host:8088/path?token=abc123&channel=x")
        self.assertNotIn("pass", shown)
        self.assertNotIn("abc123", shown)
        self.assertIn("channel=x", shown)


class TestClassification(unittest.TestCase):
    def test_preserves_internal_docker_host(self):
        result = updater.classify_url(
            "http://shuffle-backend:5001/api/v1/hooks/webhook_abc",
            make_services(),
            make_cfg(),
        )
        self.assertEqual(result.status, "PRESERVE")
        self.assertIsNone(result.target_ip)

    def test_leaves_correct_splunk_hec_url_unchanged(self):
        result = updater.classify_url(
            "https://192.168.1.8:8088/services/collector/event",
            make_services(),
            make_cfg(),
        )
        self.assertEqual(result.status, "UNCHANGED")
        self.assertEqual(result.service, "splunk")

    def test_updates_stale_shuffle_host_only(self):
        result = updater.classify_url(
            "http://192.168.1.121:3001/api/v1/hooks/webhook_27175e30-52e4-4f42-bf55-1af2d01fa15f",
            make_services(),
            make_cfg(),
        )
        self.assertEqual(result.status, "UPDATE")
        self.assertEqual(result.service, "shuffle")
        self.assertEqual(result.target_ip, "192.168.1.11")

    def test_reviews_external_ip(self):
        result = updater.classify_url("https://8.8.8.8:443/x", make_services(), make_cfg())
        self.assertEqual(result.status, "REVIEW")

    def test_reviews_ambiguous_service_hint(self):
        result = updater.classify_url(
            "https://192.168.1.6:3001/services/server/info",
            make_services(),
            make_cfg(),
        )
        self.assertEqual(result.status, "REVIEW")

    def test_host_updates_configured_service(self):
        result = updater.classify_host("192.168.1.121", make_services(), make_cfg(), "shuffle")
        self.assertEqual(result.status, "UPDATE")
        self.assertEqual(result.target_ip, "192.168.1.11")

    def test_host_preserves_hostname(self):
        result = updater.classify_host("shuffle-backend", make_services(), make_cfg(), "shuffle")
        self.assertEqual(result.status, "PRESERVE")


class TestWorkflowPlanning(unittest.TestCase):
    def test_collect_endpoint_refs_skips_non_endpoint_parameter_values(self):
        refs = updater.collect_endpoint_refs(make_workflow())
        paths = {ref.path for ref in refs}
        self.assertIn("$.actions[0].parameters[0].value", paths)
        self.assertIn("$.actions[1].parameters[0].value", paths)
        self.assertIn("$.actions[2].parameters[0].value", paths)
        self.assertNotIn("$.actions[3].parameters[0].value", paths)

    def test_changes_only_stale_endpoint_host(self):
        workflow_cfg = {"id": WF_ID, "key": "WF1", "name": "WF1 test"}
        plan = updater.plan_single_workflow(
            make_cfg(), make_services(), workflow_cfg, make_workflow()
        )

        self.assertEqual(len(plan.updates), 1)
        item = plan.updates[0]
        self.assertEqual(item.path, "$.actions[2].parameters[0].value")
        self.assertEqual(
            item.raw_new,
            "http://192.168.1.11:3001/api/v1/hooks/webhook_27175e30-52e4-4f42-bf55-1af2d01fa15f",
        )
        self.assertEqual(
            plan.updated["actions"][0]["parameters"][0]["value"],
            "https://192.168.1.8:8088/services/collector/event",
        )
        self.assertEqual(
            plan.updated["actions"][1]["parameters"][0]["value"],
            "http://shuffle-backend:5001/api/v1/hooks/webhook_keepme",
        )
        self.assertEqual(
            plan.updated["actions"][3]["parameters"][0]["value"],
            "observed host 192.168.1.121",
        )
        ignored = [change for change in plan.changes if change.status == "IGNORE"]
        self.assertTrue(any(change.old == "192.168.1.121" for change in ignored))


class TestConfigFiles(unittest.TestCase):
    def test_env_file_updates_only_target_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_bytes(
                (
                    "# comment\n"
                    "BASE_URL=http://shuffle-backend:5001\n"
                    "OUTER_HOSTNAME=shuffle-backend\n"
                    'SSO_REDIRECT_URL="http://192.168.1.6:3001"\n'
                    "UNRELATED=keep-me\n"
                ).encode("utf-8")
            )
            env_path.chmod(0o640)
            spec = {
                "keys": {
                    "BASE_URL": {"service": "shuffle", "type": "url", "internal_only": True},
                    "OUTER_HOSTNAME": {"service": "shuffle", "type": "host", "internal_only": True},
                    "SSO_REDIRECT_URL": {"service": "shuffle", "type": "url"},
                }
            }
            plan = updater.plan_env_file(
                env_path, "test .env", spec, make_services(), make_cfg()
            )

            self.assertTrue(plan.exists)
            if os.name != "nt":
                self.assertEqual(plan.mode, 0o640)
            else:
                self.assertEqual(plan.mode, stat.S_IMODE(env_path.stat().st_mode))
            self.assertEqual(len(plan.updates), 1)
            self.assertEqual(plan.updates[0].path, "SSO_REDIRECT_URL")
            self.assertIn('SSO_REDIRECT_URL="http://192.168.1.11:3001"', plan.updated_text)
            self.assertIn("BASE_URL=http://shuffle-backend:5001", plan.updated_text)
            self.assertIn("UNRELATED=keep-me", plan.updated_text)
            self.assertTrue(plan.updated_text.startswith("# comment\n"))

            updater.atomic_write(env_path, plan.updated_bytes, plan.mode)
            updater.verify_file_plan(plan)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(env_path.stat().st_mode), 0o640)

    def test_internal_only_key_with_lan_ip_is_reviewed_not_rewritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            original = "BASE_URL=http://192.168.1.121:5001\n"
            env_path.write_bytes(original.encode("utf-8"))
            spec = {
                "keys": {
                    "BASE_URL": {"service": "shuffle", "type": "url", "internal_only": True}
                }
            }
            plan = updater.plan_env_file(
                env_path, "test .env", spec, make_services(), make_cfg()
            )
            self.assertEqual(plan.updates, [])
            self.assertEqual(plan.changes[0].status, "REVIEW")
            self.assertEqual(plan.updated_text, original)

    def test_json_file_updates_target_and_preserves_everything_else(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            original = {
                "splunk_server": "192.168.1.8",
                "splunk_hec_url": "https://192.168.1.8:8088",
                "shuffle_base_url": "http://192.168.1.121:3001/api/v1",
                "unrelated": {"keep": True},
                "note": "legacy host 192.168.1.121",
            }
            config_path.write_text(json.dumps(original, indent=4) + "\n", encoding="utf-8")
            config_path.chmod(0o600)
            spec = {
                "keys": {
                    "splunk_server": {"service": "splunk", "type": "host"},
                    "splunk_hec_url": {"service": "splunk", "type": "url"},
                    "shuffle_base_url": {"service": "shuffle", "type": "url"},
                }
            }
            plan = updater.plan_json_file(
                config_path, "test config", spec, make_services(), make_cfg()
            )

            self.assertEqual(len(plan.updates), 1)
            self.assertEqual(plan.updates[0].path, "shuffle_base_url")
            updated = json.loads(plan.updated_text)
            self.assertEqual(updated["shuffle_base_url"], "http://192.168.1.11:3001/api/v1")
            self.assertEqual(updated["splunk_server"], "192.168.1.8")
            self.assertEqual(updated["splunk_hec_url"], "https://192.168.1.8:8088")
            self.assertEqual(updated["unrelated"], {"keep": True})
            self.assertEqual(updated["note"], "legacy host 192.168.1.121")

            updater.atomic_write(config_path, plan.updated_bytes, plan.mode)
            updater.verify_file_plan(plan)

    def test_file_backup_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / ".env"
            original = b"SSO_REDIRECT_URL=http://192.168.1.6:3001\n"
            target.write_bytes(original)
            target.chmod(0o600)
            spec = {"keys": {"SSO_REDIRECT_URL": {"service": "shuffle", "type": "url"}}}
            plan = updater.plan_env_file(
                target, "test .env", spec, make_services(), make_cfg()
            )
            backup_dir = Path(tmp) / "backup"
            backup_dir.mkdir()

            entry = updater.backup_file_plan(backup_dir, plan, 1)
            updater.atomic_write(target, plan.updated_bytes, plan.mode)
            self.assertNotEqual(target.read_bytes(), original)

            updater.restore_file_entry(entry)
            self.assertEqual(target.read_bytes(), original)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_parse_env_values_handles_quotes_and_comments(self):
        text = (
            "# BASE_URL=ignored\n"
            'BASE_URL="http://shuffle-backend:5001"\n'
            "SSO_REDIRECT_URL='http://192.168.1.6:3001'\n"
        )
        values = updater.parse_env_values(text)
        self.assertEqual(values["BASE_URL"], "http://shuffle-backend:5001")
        self.assertEqual(values["SSO_REDIRECT_URL"], "http://192.168.1.6:3001")


if __name__ == "__main__":
    unittest.main()
