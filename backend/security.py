import os
import json
import base64
import hashlib
import hmac
import secrets
import threading
import time
from pathlib import Path

# --- Paths (configurable, defaults to local app data dir) ---
def _default_data_dir() -> Path:
    env = os.environ.get("SOC_PORTAL_DATA_DIR")
    if env:
        return Path(env).expanduser().resolve()
    # Portable default: OS user data dir (outside source tree)
    home = Path.home()
    if os.name == "nt":
        return (home / ".soc_portal_gui").resolve()
    # Linux/mac
    base = Path(os.environ.get("XDG_DATA_HOME") or (home / ".local" / "share"))
    return (base / "secops-tier1-gui").resolve()

DATA_DIR = _default_data_dir()
CONFIG_PATH = DATA_DIR / "config.json"
SECRET_KEY_PATH = DATA_DIR / ".portal_secret"

_lock = threading.RLock()

# --- Optional Fernet (established crypto) ---
_FERNET = None
try:
    from cryptography.fernet import Fernet  # type: ignore
    _FERNET = Fernet
except Exception:
    _FERNET = None


def ensure_data_dir():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o750)
    except Exception:
        pass


def _load_or_create_secret() -> bytes:
    ensure_data_dir()
    if SECRET_KEY_PATH.exists():
        return SECRET_KEY_PATH.read_bytes()
    # Fernet key when available (urlsafe base64 32-byte key); else raw 32 bytes for legacy fallback
    key = _FERNET.generate_key() if _FERNET else secrets.token_bytes(32)
    SECRET_KEY_PATH.write_bytes(key if isinstance(key, bytes) else key.encode())
    try:
        os.chmod(SECRET_KEY_PATH, 0o600)
    except Exception:
        pass
    return key if isinstance(key, bytes) else key.encode()


def _encrypt(plaintext: str) -> str:
    key = _load_or_create_secret()
    if _FERNET:
        try:
            f = _FERNET(key)
            return "enc:fernet:" + f.encrypt(plaintext.encode("utf-8")).decode("ascii")
        except Exception:
            # key may be legacy raw bytes; fall back
            pass
    # stdlib fallback (authenticated XOR-stream) - legacy
    data = plaintext.encode("utf-8")
    raw_key = hashlib.sha256(key).digest()
    nonce = secrets.token_bytes(16)
    stream = b""
    counter = 0
    while len(stream) < len(data):
        stream += hashlib.sha256(raw_key + nonce + counter.to_bytes(4, "big")).digest()
        counter += 1
    ct = bytes(a ^ b for a, b in zip(data, stream))
    mac = hmac.new(raw_key, nonce + ct, hashlib.sha256).digest()
    payload = base64.urlsafe_b64encode(nonce + mac + ct).decode("ascii")
    return "enc:v1:" + payload


def _decrypt(token: str) -> str:
    if not isinstance(token, str) or not token.startswith("enc:"):
        return token
    key = _load_or_create_secret()
    if token.startswith("enc:fernet:") and _FERNET:
        f = _FERNET(key)
        return f.decrypt(token[len("enc:fernet:"):].encode("ascii")).decode("utf-8")
    if token.startswith("enc:v1:"):
        raw = base64.urlsafe_b64decode(token[len("enc:v1:"):].encode("ascii"))
        nonce, mac, ct = raw[:16], raw[16:48], raw[48:]
        # Older portal releases used the raw key file bytes directly; newer
        # releases derive a 32-byte key with SHA-256. Support both so existing
        # encrypted secrets survive the data-directory migration.
        candidates = [hashlib.sha256(key).digest()]
        if len(key) == 32:
            candidates.append(key)
        for raw_key in candidates:
            expected = hmac.new(raw_key, nonce + ct, hashlib.sha256).digest()
            if not hmac.compare_digest(mac, expected):
                continue
            stream = b""
            counter = 0
            while len(stream) < len(ct):
                stream += hashlib.sha256(raw_key + nonce + counter.to_bytes(4, "big")).digest()
                counter += 1
            return bytes(a ^ b for a, b in zip(ct, stream)).decode("utf-8")
        raise ValueError("Config decryption failed")
    # unknown format
    return ""


SENSITIVE_FIELDS = {
    "splunk_password", "splunk_token", "splunk_hec_token",
    "shuffle_api_key",
}


def _protect_config(config: dict) -> dict:
    out = json.loads(json.dumps(config))
    for k in SENSITIVE_FIELDS:
        v = out.get(k)
        if isinstance(v, str) and v and not v.startswith("enc:"):
            out[k] = _encrypt(v)
    # never store plaintext admin password
    if out.get("portal_admin_password"):
        out["portal_admin_password"] = ""
    return out


def _unprotect_config(config: dict) -> dict:
    out = json.loads(json.dumps(config))
    for k in SENSITIVE_FIELDS:
        v = out.get(k)
        if isinstance(v, str) and v.startswith("enc:"):
            try:
                out[k] = _decrypt(v)
            except Exception:
                out[k] = ""
    # never expose legacy plaintext password field
    if out.get("portal_admin_password"):
        # migrate legacy plaintext to hash if no hash exists
        if not out.get("portal_admin_password_hash") and out.get("portal_admin_user"):
            out["portal_admin_password_hash"] = hash_password(out["portal_admin_password"])
            out["admin_initialized"] = True
        out["portal_admin_password"] = ""
    return out


DEFAULT_CONFIG = {
    "splunk_server": "",
    "splunk_port": "8089",
    "splunk_scheme": "https",
    "splunk_auth_method": "basic",  # basic | bearer
    "splunk_username": "",
    "splunk_password": "",
    "splunk_token": "",
    "splunk_hec_url": "",
    "splunk_hec_token": "",
    "splunk_verify_tls": True,
    "splunk_ca_cert": "",
    "splunk_search_index": "",
    "splunk_alert_query": 'search (index=* (sourcetype=*alert* OR sourcetype=*nmap* OR "KALI_NMAP_RECON_DETECTION" OR alert_name=*)) NOT source="shuffle:wf1" NOT sourcetype="shuffle:soc:incident" | head 200',
    "splunk_time_earliest": "-24h",

    "shuffle_base_url": "",
    "shuffle_api_key": "",

    "portal_admin_user": "",
    "portal_admin_password": "",       # never persisted
    "portal_admin_password_hash": "",  # pbkdf2 hash
    "admin_initialized": False,
    "configured": False,
    "setup_complete": False,
}

def load_config() -> dict:
    ensure_data_dir()
    with _lock:
        if not CONFIG_PATH.exists():
            cfg = dict(DEFAULT_CONFIG)
            # No dev defaults. Env seeding only for explicit deployment use (not mandatory).
            env_map = {
                "splunk_server": "SPLUNK_SERVER_ADDRESS",
                "splunk_hec_url": "SPLUNK_HEC_URL",
                "splunk_hec_token": "SPLUNK_HEC_TOKEN",
                "shuffle_base_url": "SHUFFLE_BASE_URL",
                "shuffle_api_key": "SHUFFLE_API_KEY",
            }
            for k, env in env_map.items():
                val = os.environ.get(env)
                if val:
                    cfg[k] = val
            save_config(cfg)
            return cfg
        try:
            raw = json.loads(CONFIG_PATH.read_text())
        except Exception:
            raw = dict(DEFAULT_CONFIG)
        merged = dict(DEFAULT_CONFIG)
        merged.update(raw)
        # migrate legacy default admin/admin
        if merged.get("portal_admin_password") == "admin" and merged.get("portal_admin_user") == "admin" and not merged.get("portal_admin_password_hash"):
            # force setup on fresh portable behavior? keep as not initialized for safety
            merged["portal_admin_password"] = ""
            merged["portal_admin_user"] = ""
            merged["admin_initialized"] = False
            merged["configured"] = False
        return _unprotect_config(merged)


def save_config(config: dict) -> dict:
    ensure_data_dir()
    merged = dict(DEFAULT_CONFIG)
    merged.update(config or {})
    merged["splunk_verify_tls"] = str(merged.get("splunk_verify_tls")).lower() in ("true", "1", "yes", "on")
    merged["splunk_port"] = str(merged.get("splunk_port") or "8089").strip()
    merged["splunk_server"] = str(merged.get("splunk_server") or "").strip()
    merged["shuffle_base_url"] = str(merged.get("shuffle_base_url") or "").strip().rstrip("/")
    merged["admin_initialized"] = bool(merged.get("portal_admin_password_hash")) and bool(merged.get("portal_admin_user"))
    merged["setup_complete"] = bool(merged.get("admin_initialized")) and bool(merged.get("configured"))
    protected = _protect_config(merged)
    with _lock:
        CONFIG_PATH.write_text(json.dumps(protected, indent=2))
        try:
            os.chmod(CONFIG_PATH, 0o600)
        except Exception:
            pass
    return merged


def public_config(config: dict) -> dict:
    safe = {}
    for k, v in config.items():
        if k in SENSITIVE_FIELDS:
            safe[k] = {"set": bool(v)}
        elif k == "portal_admin_password_hash":
            safe[k] = {"set": bool(v)}
        elif k == "portal_admin_password":
            continue
        else:
            safe[k] = v
    return safe


def redact_text(text: str, config: dict = None) -> str:
    if not text:
        return text
    secrets_to_mask = []
    cfg = config or {}
    for k in SENSITIVE_FIELDS:
        v = cfg.get(k)
        if isinstance(v, str) and len(v) >= 6:
            secrets_to_mask.append(v)
    for env in ("SPLUNK_HEC_TOKEN", "SHUFFLE_API_KEY", "SPLUNK_PASSWORD"):
        v = os.environ.get(env)
        if v and len(v) >= 6:
            secrets_to_mask.append(v)
    out = str(text)
    for s in secrets_to_mask:
        out = out.replace(s, "[REDACTED]")
    return out


# --- Password hashing (stdlib PBKDF2) ---
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return "pbkdf2$200000$" + base64.urlsafe_b64encode(salt).decode() + "$" + base64.urlsafe_b64encode(dk).decode()


def verify_password(password: str, stored: str) -> bool:
    if not stored or not isinstance(stored, str):
        return False
    try:
        if stored.startswith("pbkdf2$"):
            parts = stored.split("$")
            iterations = int(parts[1])
            salt = base64.urlsafe_b64decode(parts[2].encode())
            expected = base64.urlsafe_b64decode(parts[3].encode())
            dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
            return hmac.compare_digest(dk, expected)
    except Exception:
        return False
    # legacy plaintext (migration only) - constant time compare
    return hmac.compare_digest(stored, password)


# --- simple session auth ---
SESSIONS = {}
SESS_TTL = 8 * 3600
_sessions_lock = threading.RLock()


def create_session(username: str, role: str = "ADMIN", user_id=None, display_name=None, email=None,
                   must_change_password: bool = False, password_changed_at=None) -> str:
    sid = secrets.token_urlsafe(32)
    with _sessions_lock:
        SESSIONS[sid] = {
            "user": username,
            "role": role,
            "user_id": user_id,
            "display_name": display_name or username,
            "email": email or "",
            "must_change_password": bool(must_change_password),
            "password_changed_at": password_changed_at,
            "exp": time.time() + SESS_TTL,
        }
    return sid


def get_session(sid: str):
    if not sid:
        return None
    with _sessions_lock:
        s = SESSIONS.get(sid)
        if not s:
            return None
        if s["exp"] < time.time():
            SESSIONS.pop(sid, None)
            return None
        return s


def clear_session(sid: str):
    with _sessions_lock:
        SESSIONS.pop(sid, None)
