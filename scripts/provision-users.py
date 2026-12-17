#!/usr/bin/env python3
"""One-time, idempotent account provisioning for SycOps System.

Reads account definitions from a protected bootstrap JSON file, creates the
reserved accounts if missing, reconciles their identity/role, and migrates a
single existing Admin account in place when required.

Security properties:
  * Plaintext passwords live only in the gitignored bootstrap file (mode 0600).
  * Only PBKDF2 hashes are written to SQLite.
  * No password, token, or secret is printed or written to logs.
  * The bootstrap file is securely removed after a successful run.
  * Re-running never resets an existing non-Admin password.

Usage:
  python3 scripts/provision-users.py
  python3 scripts/provision-users.py --bootstrap /path/to/bootstrap.json
  python3 scripts/provision-users.py --data-dir ~/.local/share/secops-tier1-gui
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

DEFAULT_BOOTSTRAP = REPO / "scripts" / ".bootstrap-users.json"
MARKER_KEY = "default_accounts_v1"
LEGACY_DATA_DIR = Path.home() / "soc-analyst-portal" / "data"
ADMIN_USERNAME = "admin"
ADMIN_EMAIL = "admin@example.test"


class ProvisionError(RuntimeError):
    pass


@dataclass
class AccountSpec:
    username: str
    display_name: str
    email: str
    role: str
    password: str
    temporary: bool = True


def _validate_spec(raw: dict) -> AccountSpec:
    username = str(raw.get("username") or "").strip()
    password = str(raw.get("password") or "")
    role = str(raw.get("role") or "").strip().upper()
    display_name = str(raw.get("display_name") or username).strip()
    email = str(raw.get("email") or "").strip()
    if len(username) < 3:
        raise ProvisionError(f"invalid username in bootstrap: {username!r}")
    if role not in ("TIER1_ANALYST", "TIER2_ANALYST", "TIER3_ANALYST", "ADMIN"):
        raise ProvisionError(f"invalid role for {username!r}")
    if len(password) < 10 or not any(c.islower() for c in password) or not any(c.isupper() for c in password) or not any(c.isdigit() for c in password):
        raise ProvisionError(f"weak bootstrap password for {username!r}")
    return AccountSpec(username, display_name, email, role, password, bool(raw.get("temporary", True)))



def _validate_windows_bootstrap_acl(path: Path) -> None:
    import subprocess

    if not path.is_file() or path.is_symlink():
        raise ProvisionError("invalid bootstrap file")

    ps = r"""
$ErrorActionPreference = 'Stop'
$p = $env:SOC_BOOTSTRAP_ACL_PATH
$a = Get-Acl -LiteralPath $p
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$allowed = @($me, 'S-1-5-18', 'S-1-5-32-544')
$owner = ([Security.Principal.NTAccount]::new($a.Owner)).Translate(
    [Security.Principal.SecurityIdentifier]
).Value
if ($allowed -notcontains $owner) { exit 10 }
$currentAllowed = $false
foreach ($entry in $a.Access) {
    if ($entry.AccessControlType -ne 'Allow') { continue }
    $sid = $entry.IdentityReference.Translate(
        [Security.Principal.SecurityIdentifier]
    ).Value
    if ($allowed -notcontains $sid) { exit 11 }
    if ($sid -eq $me) { $currentAllowed = $true }
}
if (-not $currentAllowed) { exit 12 }
exit 0
"""

    import os
    env = os.environ.copy()
    env["SOC_BOOTSTRAP_ACL_PATH"] = str(path.resolve())

    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True,
            text=True,
            env=env,
            timeout=20
        )
    except Exception as exc:
        raise ProvisionError("Windows ACL verification unavailable") from exc

    if result.returncode != 0:
        raise ProvisionError(
            "Bootstrap ACL is not private. Allow only current user, SYSTEM and Administrators."
        )

def load_bootstrap(path: Path) -> list[AccountSpec]:
    if not path.exists():
        raise ProvisionError(f"bootstrap file not found: {path}")
    if os.name == "nt":
        _validate_windows_bootstrap_acl(path)
    else:
        st = path.stat()
        if st.st_mode & 0o077:
            raise ProvisionError(
                f"bootstrap file {path} is too permissive (mode {oct(st.st_mode & 0o777)}); "
                "run: chmod 600 <file>"
            )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ProvisionError(f"cannot parse bootstrap JSON: {type(exc).__name__}") from exc
    items = data.get("accounts") if isinstance(data, dict) else data
    if not isinstance(items, list) or not items:
        raise ProvisionError("bootstrap must contain a non-empty 'accounts' list")
    specs = [_validate_spec(x) for x in items if isinstance(x, dict)]
    if len({s.username for s in specs}) != len(specs):
        raise ProvisionError("bootstrap contains duplicate usernames")
    return specs


def migrate_legacy_data(target_dir: Path) -> bool:
    """Copy an older in-repo portal data set into the active data dir once.

    Never overwrites an existing target file. Preserves existing incidents,
    decisions, workflow references, and audit records.
    """
    legacy = Path(os.environ.get("SOC_LAB_LEGACY_DATA_DIR", LEGACY_DATA_DIR)).expanduser()
    if not legacy.exists() or legacy.resolve() == target_dir.resolve():
        return False
    target_dir.mkdir(parents=True, exist_ok=True)
    copied = False
    for name in ("portal.db", "config.json", ".portal_secret"):
        src = legacy / name
        dst = target_dir / name
        if src.exists() and not dst.exists():
            import shutil
            shutil.copy2(src, dst)
            try:
                os.chmod(dst, 0o600)
            except Exception:
                pass
            copied = True
    return copied


def _secure_unlink(path: Path) -> None:
    try:
        size = path.stat().st_size
        with path.open("r+b") as fh:
            fh.write(b"\0" * size)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        pass
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def provision(bootstrap_path: Path, *, remove_bootstrap: bool = True, migrate_legacy: bool = True) -> dict:
    specs = load_bootstrap(bootstrap_path)
    by_name = {s.username: s for s in specs}
    if ADMIN_USERNAME not in by_name:
        raise ProvisionError("bootstrap must include the reserved 'admin' account")
    admin_spec = by_name[ADMIN_USERNAME]

    # Import after any data-dir override has been applied by the caller.
    from backend.security import DATA_DIR, load_config, save_config, hash_password
    from backend.database import database as db

    target = Path(DATA_DIR)
    if migrate_legacy and not (target / "portal.db").exists():
        migrate_legacy_data(target)

    db.init_db()

    # Promote a legacy config-based admin into the users table if none exists yet.
    cfg = load_config()
    if not db.list_admins() and cfg.get("portal_admin_user") and cfg.get("portal_admin_password_hash"):
        db.create_user(
            str(cfg["portal_admin_user"]),
            str(cfg["portal_admin_password_hash"]),
            "ADMIN",
            display_name=str(cfg.get("portal_admin_user")),
            created_by="legacy-migration",
            email=ADMIN_EMAIL,
        )

    marker_present = db.get_provisioning_state(MARKER_KEY) == "done"
    admins = db.list_admins(include_inactive=True)
    if len(admins) > 1:
        # Ambiguous: do not delete or guess. Report and stop.
        names = ", ".join(sorted(a.get("username") or "?" for a in admins))
        raise ProvisionError(
            f"multiple Admin accounts found ({names}); refusing to migrate ambiguity. "
            "Resolve manually, then re-run."
        )

    created: list[str] = []
    reconciled: list[str] = []
    password_initialized: list[str] = []

    if admins:
        admin = admins[0]
        current = str(admin.get("username") or "")
        if current != ADMIN_USERNAME:
            if db.get_user_by_username(ADMIN_USERNAME):
                raise ProvisionError(
                    f"cannot migrate existing Admin {current!r} to {ADMIN_USERNAME!r}: "
                    "the target username is already taken"
                )
            db.update_user_identity(admin["id"], ADMIN_USERNAME, "ADMIN", admin_spec.display_name, admin_spec.email)
            reconciled.append(f"{current} -> {ADMIN_USERNAME}")
            current = ADMIN_USERNAME
        else:
            db.update_user_identity(admin["id"], ADMIN_USERNAME, "ADMIN", admin_spec.display_name, admin_spec.email)
            reconciled.append(ADMIN_USERNAME)

        db.set_user_active(admin["id"], True)
        if not marker_present:
            db.set_user_password(admin["id"], hash_password(admin_spec.password), must_change_password=admin_spec.temporary)
            password_initialized.append(ADMIN_USERNAME)
        admin = db.get_user_by_username(ADMIN_USERNAME)
    else:
        uid = db.create_user(
            ADMIN_USERNAME, hash_password(admin_spec.password), "ADMIN",
            display_name=admin_spec.display_name, created_by="bootstrap-provisioning",
            email=admin_spec.email, must_change_password=admin_spec.temporary,
        )
        created.append(ADMIN_USERNAME)
        password_initialized.append(ADMIN_USERNAME)
        admin = db.get_user_by_id(uid)

    # Provision the remaining reserved accounts by exact username.
    for spec in specs:
        if spec.username == ADMIN_USERNAME:
            continue
        existing = db.get_user_by_username(spec.username)
        if existing:
            db.update_user_identity(existing["id"], spec.username, spec.role, spec.display_name, spec.email)
            db.set_user_active(existing["id"], True)
            reconciled.append(spec.username)
        else:
            db.create_user(
                spec.username, hash_password(spec.password), spec.role,
                display_name=spec.display_name, created_by="bootstrap-provisioning",
                email=spec.email, must_change_password=spec.temporary,
            )
            created.append(spec.username)
            password_initialized.append(spec.username)

    # Keep legacy config metadata in sync for older admin-settings code paths.
    if admin:
        cfg["portal_admin_user"] = ADMIN_USERNAME
        cfg["portal_admin_password_hash"] = admin.get("password_hash") or ""
        cfg["portal_admin_password"] = ""
        cfg["admin_initialized"] = True
        save_config(cfg)

    db.set_provisioning_state(MARKER_KEY, "done")
    db.log_audit(
        "users_provisioned",
        actor="bootstrap-provisioning",
        details={"created": created, "reconciled": reconciled, "password_initialized": password_initialized},
    )

    if remove_bootstrap:
        _secure_unlink(bootstrap_path)

    return {
        "created": created,
        "reconciled": reconciled,
        "password_initialized": password_initialized,
        "bootstrap_removed": remove_bootstrap,
        "data_dir": str(target),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision the reserved SOC portal accounts.")
    parser.add_argument("--bootstrap", default=str(DEFAULT_BOOTSTRAP), help="protected bootstrap JSON file")
    parser.add_argument("--data-dir", default=None, help="override SOC_PORTAL_DATA_DIR")
    parser.add_argument("--keep-bootstrap", action="store_true", help="do not delete the bootstrap file")
    parser.add_argument("--no-legacy-migration", action="store_true", help="do not copy legacy ~/soc-analyst-portal data")
    args = parser.parse_args(argv)

    if args.data_dir:
        os.environ["SOC_PORTAL_DATA_DIR"] = str(Path(args.data_dir).expanduser())

    try:
        result = provision(
            Path(args.bootstrap).expanduser(),
            remove_bootstrap=not args.keep_bootstrap,
            migrate_legacy=not args.no_legacy_migration,
        )
    except ProvisionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        # Never echo raw exception text that could contain a secret.
        print(f"ERROR: provisioning failed ({type(exc).__name__})", file=sys.stderr)
        return 1

    print("Account provisioning complete.")
    print(f"  data dir: {result['data_dir']}")
    print(f"  created: {', '.join(result['created']) or '(none)'}")
    print(f"  reconciled: {', '.join(result['reconciled']) or '(none)'}")
    print(f"  temporary passwords set for: {', '.join(result['password_initialized']) or '(none)'}")
    if result["bootstrap_removed"]:
        print("  bootstrap credential file removed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
