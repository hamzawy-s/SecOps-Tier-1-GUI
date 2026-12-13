"""Static/template checks for the login-first experience."""

from pathlib import Path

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


def test_index_has_role_aware_navigation_and_hidden_default_page():
    text = (TEMPLATES / "index.html").read_text(encoding="utf-8")
    assert 'data-role="tier1"' in text
    assert 'data-role="tier2"' in text
    assert 'data-role="admin"' in text
    assert "app-loading" in text
    assert 'id="page-overview" class="page-section" style="display:none"' in text
