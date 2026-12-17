"""Static/template checks for the login-first experience."""

from pathlib import Path
import os
from unittest.mock import patch

from backend import main

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "frontend" / "templates"


def test_login_template_has_no_account_setup():
    text = (TEMPLATES / "login.html").read_text(encoding="utf-8")
    assert "Sign In" in text
    assert "Create Administrator" not in text
    assert "First-Time Setup" not in text
    assert "setupAdminBox" not in text
    assert "setupForm" not in text


def test_password_change_template_exists_and_is_separate():
    text = (TEMPLATES / "change-password.html").read_text(encoding="utf-8")
    assert "Change Password" in text
    assert "Create" not in text
    assert "Register" not in text


def test_branding_is_consistent_across_application_templates():
    index = (TEMPLATES / "index.html").read_text(encoding="utf-8")
    login = (TEMPLATES / "login.html").read_text(encoding="utf-8")
    change_password = (TEMPLATES / "change-password.html").read_text(encoding="utf-8")
    settings = (TEMPLATES / "settings.html").read_text(encoding="utf-8")

    assert '<title>SycOps System</title>' in index
    assert '<div class="brand-title">SycOps System</div>' in index
    assert "<h1>SycOps System</h1>" in login
    assert "<title>SycOps System - Sign In</title>" in login
    assert "SycOps System" in change_password
    assert "SycOps System" in settings
    for template in (index, login, change_password, settings):
        assert "SecOps Tier" not in template


def test_login_success_forces_a_dashboard_document_load():
    script = (ROOT / "frontend" / "static" / "js" / "login.js").read_text(encoding="utf-8")
    assert "function authenticatedPageUrl(path)" in script
    assert "`/index.html${target.slice(1)}`" in script


def test_index_has_role_aware_navigation_and_hidden_default_page():
    text = (TEMPLATES / "index.html").read_text(encoding="utf-8")
    assert 'data-role="tier1"' in text
    assert 'data-role="tier2"' in text
    assert 'data-role="admin"' in text
    assert "app-loading" in text
    assert 'id="page-overview" class="page-section" style="display:none"' in text


def test_insecure_lan_bind_requires_explicit_opt_in_and_private_ipv4():
    with patch.dict(os.environ, {"PORTAL_ALLOW_INSECURE_LAN": "0"}):
        assert not main._is_allowed_insecure_lan_bind("192.168.1.20")

    with patch.dict(os.environ, {"PORTAL_ALLOW_INSECURE_LAN": "1"}):
        assert main._is_allowed_insecure_lan_bind("192.168.1.20")
        assert not main._is_allowed_insecure_lan_bind("8.8.8.8")
        assert not main._is_allowed_insecure_lan_bind("0.0.0.0")
