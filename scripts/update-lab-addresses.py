#!/usr/bin/env python3
"""SOC lab IP address updater.

Discovers the Splunk and Shuffle VMs by MAC address, audits genuine endpoint
references in Shuffle workflows and in local configuration files, and updates
only the host portion of those references.

Safety model
------------
* Dry-run is the default.  Nothing is written without ``--apply``.
* Only URL/host values in known endpoint fields and known config keys are
  considered.  IP addresses found in payloads, descriptions, comments, or
  unrelated settings are reported but never changed.
* Internal Docker names (for example ``shuffle-backend:5001``) are always
  preserved.
* Every write is preceded by a timestamped backup (0600) and is verified.
* On a workflow/file verification failure the run is rolled back.
* Services are never restarted and Linux networking is never modified.
* Secrets are never printed.

This script intentionally uses only the Python standard library so it can run
on either the Shuffle or the Splunk VM.
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime as _dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCRIPT_VERSION = "1.0.0"
DEFAULT_CONFIG_PATH = Path(__file__).resolve().with_name("lab-addresses.config.json")
DEFAULT_BACKUP_DIR = Path.home() / ".local" / "state" / "soc-lab-address-updater" / "backups"
DEFAULT_SHUFFLE_KEY_FILE = Path.home() / ".config" / "soc-lab-updater" / "shuffle_api_key"

MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
URL_LIKE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
LAB_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SECRET_KEY_RE = re.compile(r"(pass|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|cookie|credential)", re.I)

ENDPOINT_FIELD_NAMES = {
    "url", "uri", "endpoint", "endpoint_url", "webhook", "webhook_url",
    "host", "hostname", "server", "server_address", "address",
    "base_url", "api_url", "target_url", "callback_url",
}
HOST_FIELD_NAMES = {"host", "hostname", "server", "server_address", "address"}

INTERNAL_HOSTS_DEFAULT = {
    "shuffle-backend", "shuffle-frontend", "shuffle-orborus",
    "shuffle-opensearch", "shuffle-security", "shuffle-cache",
    "backend", "frontend", "localhost", "127.0.0.1", "::1",
}


class ConfigError(Exception):
    pass


class DiscoveryError(Exception):
    pass


class AuthError(Exception):
    pass


class ApiError(Exception):
    pass


class PlanError(Exception):
    pass


class ApplyError(Exception):
    pass


@dataclass
class ServiceInfo:
    role: str
    mac: str
    ip: str | None = None
    interface: str | None = None
    local: bool = False
    ports: dict[str, int] = field(default_factory=dict)
    port_status: dict[int, bool] = field(default_factory=dict)

    def is_reachable(self) -> bool:
        return any(self.port_status.values())


@dataclass
class Classification:
    status: str
    service: str | None = None
    target_ip: str | None = None
    reason: str = ""


@dataclass
class AuditItem:
    target: str
    location: str
    status: str
    service: str | None = None
    old: str | None = None
    new: str | None = None
    raw_old: str | None = None
    raw_new: str | None = None
    path: str | None = None
    reason: str = ""
    secret: bool = False


@dataclass
class EndpointRef:
    path: str
    field: str
    value: str
    parent: Any
    key: Any


@dataclass
class WorkflowPlan:
    key: str
    name: str
    workflow_id: str
    original: dict
    updated: dict
    changes: list[AuditItem]

    @property
    def updates(self) -> list[AuditItem]:
        return [c for c in self.changes if c.status == "UPDATE"]


@dataclass
class FilePlan:
    path: Path
    display_path: str
    label: str
    kind: str
    exists: bool
    original_bytes: bytes = b""
    updated_bytes: bytes = b""
    original_text: str = ""
    updated_text: str = ""
    changes: list[AuditItem] = field(default_factory=list)
    mode: int = 0o600
    required: bool = False
    spec: dict = field(default_factory=dict)

    @property
    def updates(self) -> list[AuditItem]:
        return [c for c in self.changes if c.status == "UPDATE"]


@dataclass
class CheckResult:
    name: str
    status: str
    detail: str = ""


@dataclass
class SplunkCreds:
    username: str | None = None
    password: str | None = None
    token: str | None = None
    hec_token: str | None = None
    auth_method: str = "basic"
    scheme: str = "https"
    verify_tls: bool = False
    ca_cert: str | None = None
    source: str = "none"


@dataclass
class Plan:
    cfg: dict
    services: dict[str, ServiceInfo]
    workflows: list[WorkflowPlan] = field(default_factory=list)
    files: list[FilePlan] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    api_key_source: str | None = None
    splunk_creds_source: str | None = None
    splunk_creds: SplunkCreds | None = None
    current_checks: list[CheckResult] = field(default_factory=list)
    splunk_audit: list[AuditItem] = field(default_factory=list)

    @property
    def updates(self) -> list[AuditItem]:
        out: list[AuditItem] = []
        for wf in self.workflows:
            out.extend(wf.updates)
        for fp in self.files:
            out.extend(fp.updates)
        return out


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def now_utc() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def expand_path(value: str | Path) -> Path:
    return Path(os.path.expanduser(os.path.expandvars(str(value)))).resolve()


def normalize_mac(value: str) -> str:
    mac = str(value or "").strip().lower().replace("-", ":")
    if not MAC_RE.match(mac):
        raise ConfigError(f"Invalid MAC address: {value!r}")
    return mac


def is_ipv4(value: str) -> bool:
    if not IPV4_RE.match(str(value or "")):
        return False
    try:
        ipaddress.IPv4Address(str(value))
        return True
    except ipaddress.AddressValueError:
        return False


def in_network(value: str, network: ipaddress.IPv4Network) -> bool:
    try:
        return ipaddress.IPv4Address(value) in network
    except (ipaddress.AddressValueError, ValueError):
        return False


def run_cmd(args: list[str], timeout: float = 8.0) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_text_exact(path: Path) -> tuple[str, bytes]:
    raw = path.read_bytes()
    return raw.decode("utf-8"), raw


def atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass


def redact_url(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "<unparseable>"
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "<redacted>@" + netloc.rsplit("@", 1)[1]
    query: list[tuple[str, str]] = []
    for key, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
        if SECRET_KEY_RE.search(key):
            value = "<redacted>"
        query.append((key, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, netloc, parts.path, urllib.parse.urlencode(query), parts.fragment)
    )


def redact_value(value: str, keys: list[str] | None = None) -> str:
    text = str(value)
    if not text:
        return text
    if URL_LIKE_RE.match(text):
        return redact_url(text)
    if any(k and k.lower() in text.lower() for k in (keys or [])):
        return "<redacted>"
    return redact_url(text) if "://" in text else text


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def load_config(path: Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            cfg = json.load(handle)
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(cfg, dict):
        raise ConfigError("Config file must contain a JSON object.")

    cfg.setdefault("lab", {})
    cfg.setdefault("discovery", {})
    cfg.setdefault("services", {})
    cfg.setdefault("workflows", [])
    cfg.setdefault("config_targets", {})
    cfg.setdefault("internal_hosts", [])
    cfg.setdefault("auth", {})
    cfg.setdefault("audit", {})
    cfg.setdefault("backup_dir", str(DEFAULT_BACKUP_DIR))

    try:
        network = ipaddress.ip_network(str(cfg["lab"].get("subnet", "")).strip(), strict=False)
    except ValueError as exc:
        raise ConfigError(f"lab.subnet is not a valid IPv4 network: {cfg['lab'].get('subnet')!r}") from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise ConfigError("lab.subnet must be an IPv4 network.")

    for role in ("splunk", "shuffle"):
        if role not in cfg["services"]:
            raise ConfigError(f"services.{role} is required.")
        service = cfg["services"][role]
        if not isinstance(service, dict):
            raise ConfigError(f"services.{role} must be an object.")
        service["mac"] = normalize_mac(service.get("mac", ""))
        service.setdefault("ports", {})
        if not isinstance(service["ports"], dict) or not service["ports"]:
            raise ConfigError(f"services.{role}.ports must be a non-empty object.")
        for name, port in service["ports"].items():
            try:
                service["ports"][name] = int(port)
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"services.{role}.ports.{name} must be an integer.") from exc
        service.setdefault("tcp_check_ports", list(service["ports"].values()))
        service["tcp_check_ports"] = [int(p) for p in service["tcp_check_ports"]]

    if cfg["services"]["splunk"]["mac"] == cfg["services"]["shuffle"]["mac"]:
        raise ConfigError("Splunk and Shuffle MAC addresses must be different.")

    for workflow in cfg["workflows"]:
        if not isinstance(workflow, dict):
            raise ConfigError("Each workflows entry must be an object.")
        if not UUID_RE.match(str(workflow.get("id", ""))):
            raise ConfigError(f"Invalid workflow id: {workflow.get('id')!r}")
        workflow.setdefault("enabled", True)
        workflow.setdefault("key", str(workflow["id"])[:8])

    return cfg


def load_shuffle_api_key(cfg: dict, args: argparse.Namespace) -> tuple[str, str]:
    auth = cfg.get("auth") or {}
    if args.shuffle_api_key_file:
        path = expand_path(args.shuffle_api_key_file)
        if not path.exists():
            raise AuthError(f"Shuffle API key file not found: {path}")
        key = path.read_text(encoding="utf-8").strip()
        if not key:
            raise AuthError(f"Shuffle API key file is empty: {path}")
        return key, f"file {path}"

    env_name = str(auth.get("shuffle_api_key_env") or "SHUFFLE_API_KEY")
    env_value = os.environ.get(env_name, "").strip()
    if env_value:
        return env_value, f"environment variable {env_name}"

    path = expand_path(auth.get("shuffle_api_key_file") or DEFAULT_SHUFFLE_KEY_FILE)
    if path.exists():
        key = path.read_text(encoding="utf-8").strip()
        if key:
            return key, f"file {path}"

    if not args.non_interactive and sys.stdin.isatty():
        import getpass
        key = getpass.getpass("Shuffle API key: ").strip()
        if key:
            return key, "interactive prompt"

    raise AuthError(
        "No Shuffle API key found. Set the SHUFFLE_API_KEY environment variable, "
        f"create {DEFAULT_SHUFFLE_KEY_FILE} (mode 0600), or run interactively."
    )


# ---------------------------------------------------------------------------
# MAC / IP discovery
# ---------------------------------------------------------------------------

def read_local_interfaces() -> list[dict]:
    interfaces: dict[str, dict] = {}
    net_dir = Path("/sys/class/net")
    if net_dir.exists():
        for entry in net_dir.iterdir():
            mac = ""
            try:
                mac = entry.joinpath("address").read_text(encoding="utf-8").strip().lower()
            except OSError:
                pass
            interfaces[entry.name] = {"name": entry.name, "mac": mac, "ips": []}

    result = run_cmd(["ip", "-4", "-o", "addr", "show"])
    if result is not None and result.returncode == 0:
        for line in result.stdout.splitlines():
            match = re.match(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/", line)
            if not match:
                continue
            iface = match.group(1).split("@", 1)[0]
            ip = match.group(2)
            interfaces.setdefault(iface, {"name": iface, "mac": "", "ips": []})
            if ip not in interfaces[iface]["ips"]:
                interfaces[iface]["ips"].append(ip)
    return list(interfaces.values())


def read_neighbors(interface: str | None = None) -> list[dict]:
    args = ["ip", "neigh", "show"]
    if interface:
        args.extend(["dev", interface])
    result = run_cmd(args)
    neighbors: list[dict] = []
    if result is None or result.returncode != 0:
        return neighbors
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2 or not is_ipv4(parts[0]):
            continue
        iface = interface
        if "dev" in parts:
            dev_index = parts.index("dev")
            if dev_index + 1 < len(parts):
                iface = parts[dev_index + 1]
        mac = None
        if "lladdr" in parts:
            mac_index = parts.index("lladdr")
            if mac_index + 1 < len(parts):
                mac = parts[mac_index + 1].lower()
        if mac and MAC_RE.match(mac):
            neighbors.append({"ip": parts[0], "interface": iface, "mac": mac, "state": parts[-1]})
    return neighbors


def ping_host(ip: str, timeout: float = 1.0) -> bool:
    wait = max(1, int(round(timeout)))
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", str(wait), "-n", ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=wait + 3,
            check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def tcp_check(ip: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((ip, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def active_scan(
    subnet: ipaddress.IPv4Network,
    timeout: float,
    workers: int,
    max_hosts: int,
    exclude_ips: set[str],
) -> int:
    hosts = [str(host) for host in subnet.hosts() if str(host) not in exclude_ips]
    if len(hosts) > max_hosts:
        hosts = hosts[:max_hosts]
    if not hosts:
        return 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        list(pool.map(lambda host: ping_host(host, timeout), hosts))
    return len(hosts)


def discover_services(cfg: dict) -> tuple[dict[str, ServiceInfo], list[str]]:
    lab = cfg["lab"]
    discovery = cfg.get("discovery") or {}
    subnet = ipaddress.ip_network(str(lab["subnet"]), strict=False)
    interface = lab.get("interface")
    warnings: list[str] = []

    local_interfaces = read_local_interfaces()
    local_by_mac: dict[str, list[dict]] = {}
    for iface in local_interfaces:
        mac = iface.get("mac") or ""
        if mac and mac != "00:00:00:00:00:00":
            local_by_mac.setdefault(mac, []).append(iface)

    neighbors = read_neighbors(interface)
    services: dict[str, ServiceInfo] = {}
    unresolved: list[str] = []

    for role, service_cfg in cfg["services"].items():
        mac = normalize_mac(service_cfg.get("mac", ""))
        service = ServiceInfo(
            role=role,
            mac=mac,
            ports={name: int(port) for name, port in (service_cfg.get("ports") or {}).items()},
        )
        services[role] = service

        if mac in local_by_mac:
            candidates: list[str] = []
            for iface in local_by_mac[mac]:
                for ip in iface.get("ips") or []:
                    if in_network(ip, subnet):
                        candidates.append(ip)
            candidates = sorted(set(candidates))
            if len(candidates) == 1:
                service.ip = candidates[0]
                service.interface = local_by_mac[mac][0].get("name")
                service.local = True
                continue
            if len(candidates) > 1:
                raise DiscoveryError(
                    f"MAC {mac} ({role}) is local but has multiple IPv4 addresses in {subnet}: "
                    + ", ".join(candidates)
                )
            raise DiscoveryError(
                f"MAC {mac} ({role}) is local but has no IPv4 address in {subnet}. "
                "Check lab.interface/lab.subnet."
            )

        matches = [neighbor for neighbor in neighbors if neighbor["mac"] == mac]
        if not matches:
            unresolved.append(role)
            continue
        ips = sorted({neighbor["ip"] for neighbor in matches})
        if len(ips) > 1:
            raise DiscoveryError(
                f"MAC {mac} ({role}) appears on multiple IPs: {', '.join(ips)}. Refusing to guess."
            )
        service.ip = ips[0]
        service.interface = matches[0].get("interface")

    if unresolved and discovery.get("active_scan", True):
        exclude = {ip for iface in local_interfaces for ip in (iface.get("ips") or [])}
        print(
            f"[discovery] MAC(s) not in the neighbor table: {', '.join(unresolved)}; "
            f"ping-scanning {subnet} to refresh ARP ...",
            flush=True,
        )
        scanned = active_scan(
            subnet,
            float(discovery.get("ping_timeout_seconds", 1)),
            int(discovery.get("scan_workers", 64)),
            int(discovery.get("max_scan_hosts", 254)),
            exclude,
        )
        print(f"[discovery] scan sent to {scanned} address(es); re-reading ARP table.", flush=True)
        wanted = {services[role].mac for role in unresolved}
        for attempt in range(6):
            time.sleep(0.4 if attempt else 0.6)
            neighbors = read_neighbors(interface)
            if wanted.issubset({neighbor["mac"] for neighbor in neighbors}):
                break
        for role in list(unresolved):
            mac = services[role].mac
            matches = [neighbor for neighbor in neighbors if neighbor["mac"] == mac]
            if not matches:
                continue
            ips = sorted({neighbor["ip"] for neighbor in matches})
            if len(ips) > 1:
                raise DiscoveryError(
                    f"MAC {mac} ({role}) appears on multiple IPs: {', '.join(ips)}. Refusing to guess."
                )
            services[role].ip = ips[0]
            services[role].interface = matches[0].get("interface")
            unresolved.remove(role)

    if unresolved:
        missing = ", ".join(f"{role} ({services[role].mac})" for role in unresolved)
        raise DiscoveryError(
            f"Could not find MAC address(es) {missing} on the LAN. "
            "Power on the VM(s), ensure they are on the same L2 network, or enable discovery.active_scan. "
            "No changes were made."
        )

    seen_ips: dict[str, str] = {}
    for role, service in services.items():
        if not service.ip:
            raise DiscoveryError(f"No IPv4 address was discovered for {role}.")
        if service.ip in seen_ips:
            raise DiscoveryError(
                f"MAC discovery is ambiguous: {role} and {seen_ips[service.ip]} both resolved to {service.ip}."
            )
        seen_ips[service.ip] = role
        if not in_network(service.ip, subnet):
            raise DiscoveryError(
                f"{role} ({service.mac}) resolved to {service.ip}, which is outside "
                f"lab.subnet {subnet}. Refusing to update. Fix lab.subnet if this is intentional."
            )

    for role, service in services.items():
        if service.local:
            continue
        ping_host(service.ip, timeout=float(discovery.get("ping_timeout_seconds", 1)))
        after = [neighbor for neighbor in read_neighbors(service.interface) if neighbor["ip"] == service.ip]
        if after and after[0]["mac"] != service.mac:
            raise DiscoveryError(
                f"ARP changed for {service.ip}: expected {service.mac}, saw {after[0]['mac']}. "
                "Possible IP conflict. Refusing to update."
            )
        if not after:
            warnings.append(f"ARP entry for {role} {service.ip} expired after the reachability probe.")

    checks: list[tuple[str, int, str]] = []
    for role, service in services.items():
        if not service.ip:
            continue
        for port in cfg["services"][role].get("tcp_check_ports") or []:
            checks.append((role, int(port), service.ip))
    with ThreadPoolExecutor(max_workers=8) as pool:
        future_map = {
            pool.submit(tcp_check, ip, port, 2.0): (role, port)
            for role, port, ip in checks
        }
        for future, (role, port) in future_map.items():
            ok = False
            try:
                ok = future.result()
            except Exception:
                ok = False
            services[role].port_status[port] = ok

    for role, service in services.items():
        if not service.is_reachable():
            warnings.append(
                f"{role} ({service.ip}) was discovered by MAC but none of its checked TCP ports are open: "
                + ", ".join(str(p) for p in sorted(service.port_status))
            )

    return services, warnings


# ---------------------------------------------------------------------------
# URL / endpoint classification
# ---------------------------------------------------------------------------

def parse_url(url: str) -> tuple[urllib.parse.SplitResult, str, int, str] | None:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https", "ws", "wss"):
        return None
    host = parts.hostname
    if not host:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if parts.scheme.lower() in ("https", "wss") else 80
    return parts, host, int(port), parts.path or "/"


def replace_url_host(url: str, new_host: str) -> str:
    parts = urllib.parse.urlsplit(url)
    netloc = parts.netloc
    userinfo = ""
    hostport = netloc
    if "@" in hostport:
        userinfo, hostport = hostport.rsplit("@", 1)
        userinfo += "@"
    if hostport.startswith("["):
        raise ValueError("IPv6 URLs are not supported by this updater")
    if ":" in hostport:
        _old_host, port = hostport.rsplit(":", 1)
        if not port.isdigit():
            raise ValueError(f"Unsupported URL port: {port!r}")
        new_netloc = f"{userinfo}{new_host}:{port}"
    else:
        new_netloc = f"{userinfo}{new_host}"
    return urllib.parse.urlunsplit(
        (parts.scheme, new_netloc, parts.path, parts.query, parts.fragment)
    )


def is_internal_host(host: str, internal_hosts: set[str]) -> bool:
    value = str(host or "").strip().lower().rstrip(".")
    if not value:
        return False
    if value in internal_hosts or value == "localhost" or value == "::1":
        return True
    if value.startswith("127."):
        return True
    return False


def infer_service(host: str, port: int, path: str, services: dict[str, ServiceInfo]) -> tuple[str | None, bool]:
    hints: set[str] = set()
    for role, service in services.items():
        if port in service.ports.values():
            hints.add(role)
        if service.ip and host == service.ip:
            hints.add(role)
    lowered = path.lower()
    if (
        lowered.startswith("/services/")
        or lowered.startswith("/en-us/app/")
        or lowered.startswith("/app/")
        or lowered.startswith("/manager")
    ):
        hints.add("splunk")
    if lowered.startswith("/api/v1/") or lowered.startswith("/api/v2/"):
        hints.add("shuffle")
    if len(hints) == 1:
        return hints.pop(), False
    if len(hints) > 1:
        return None, True
    return None, False


def classify_url(
    url: str,
    services: dict[str, ServiceInfo],
    cfg: dict,
    explicit_service: str | None = None,
) -> Classification:
    parsed = parse_url(url)
    if parsed is None:
        return Classification("SKIP", explicit_service, None, "not an http/https/ws/wss URL")
    _parts, host, port, path = parsed
    internal_hosts = set(INTERNAL_HOSTS_DEFAULT)
    internal_hosts.update(str(host).lower() for host in (cfg.get("internal_hosts") or []))

    if is_internal_host(host, internal_hosts):
        return Classification("PRESERVE", explicit_service, None, "internal Docker/loopback host")
    if not is_ipv4(host):
        return Classification("PRESERVE", explicit_service, None, "DNS name or placeholder host")

    subnet = ipaddress.ip_network(str(cfg["lab"]["subnet"]), strict=False)
    if not in_network(host, subnet):
        return Classification(
            "REVIEW", explicit_service, None,
            f"IP {host} is outside lab subnet {subnet}; not changed automatically",
        )

    inferred, ambiguous = infer_service(host, port, path, services)
    if ambiguous:
        return Classification(
            "REVIEW", explicit_service, None,
            "host/port/path point at different services; not safe to update automatically",
        )
    service = explicit_service or inferred
    if explicit_service and inferred and inferred != explicit_service:
        return Classification(
            "REVIEW", explicit_service, None,
            f"URL looks like {inferred}, but the configured target is {explicit_service}",
        )
    if service is None:
        return Classification(
            "REVIEW", None, None,
            "could not determine which service this URL belongs to",
        )
    service_info = services.get(service)
    if service_info is None or not service_info.ip:
        return Classification("REVIEW", service, None, f"{service} IP was not discovered")
    if host == service_info.ip:
        return Classification(
            "UNCHANGED", service, service_info.ip,
            f"host already matches discovered {service} IP",
        )
    return Classification(
        "UPDATE", service, service_info.ip,
        f"host {host} differs from discovered {service} IP {service_info.ip}",
    )


def classify_host(
    value: str,
    services: dict[str, ServiceInfo],
    cfg: dict,
    explicit_service: str | None = None,
) -> Classification:
    text = str(value or "").strip()
    internal_hosts = set(INTERNAL_HOSTS_DEFAULT)
    internal_hosts.update(str(host).lower() for host in (cfg.get("internal_hosts") or []))

    if not is_ipv4(text):
        if is_internal_host(text, internal_hosts):
            return Classification("PRESERVE", explicit_service, None, "internal hostname")
        return Classification("PRESERVE", explicit_service, None, "not an IPv4 address")

    subnet = ipaddress.ip_network(str(cfg["lab"]["subnet"]), strict=False)
    if not in_network(text, subnet):
        return Classification(
            "REVIEW", explicit_service, None,
            f"IP {text} is outside lab subnet {subnet}; not changed automatically",
        )
    if explicit_service is None:
        matches = [role for role, service in services.items() if service.ip == text]
        if len(matches) == 1:
            return Classification("UNCHANGED", matches[0], text, f"matches discovered {matches[0]} IP")
        return Classification(
            "REVIEW", None, None,
            "no service context for this bare IP; not changed automatically",
        )
    service_info = services.get(explicit_service)
    if service_info is None or not service_info.ip:
        return Classification("REVIEW", explicit_service, None, f"{explicit_service} IP was not discovered")
    if text == service_info.ip:
        return Classification(
            "UNCHANGED", explicit_service, service_info.ip,
            f"already matches discovered {explicit_service} IP",
        )
    return Classification(
        "UPDATE", explicit_service, service_info.ip,
        f"{text} differs from discovered {explicit_service} IP {service_info.ip}",
    )


def collect_endpoint_refs(workflow: dict) -> list[EndpointRef]:
    refs: list[EndpointRef] = []
    endpoint_names = {name.lower() for name in ENDPOINT_FIELD_NAMES}

    def walk(obj: Any, path: str) -> None:
        if isinstance(obj, dict):
            for key, value in obj.items():
                child = f"{path}.{key}"
                if key == "parameters" and isinstance(value, list):
                    for index, parameter in enumerate(value):
                        if not isinstance(parameter, dict):
                            continue
                        name = parameter.get("name")
                        if isinstance(name, str) and name.lower() in endpoint_names:
                            parameter_value = parameter.get("value")
                            if isinstance(parameter_value, str) and parameter_value.strip():
                                refs.append(
                                    EndpointRef(
                                        path=f"{child}[{index}].value",
                                        field=name,
                                        value=parameter_value,
                                        parent=parameter,
                                        key="value",
                                    )
                                )
                    # Parameter values are payloads; do not treat IPs inside them as endpoints.
                    continue
                if (
                    isinstance(key, str)
                    and key.lower() in endpoint_names
                    and isinstance(value, str)
                    and value.strip()
                ):
                    refs.append(EndpointRef(path=child, field=key, value=value, parent=obj, key=key))
                walk(value, child)
        elif isinstance(obj, list):
            for index, value in enumerate(obj):
                walk(value, f"{path}[{index}]")

    walk(workflow, "$")
    return refs


def describe_ref(workflow: dict, ref: EndpointRef) -> str:
    match = re.match(r"^\$\.actions\[(\d+)\]", ref.path)
    if match:
        index = int(match.group(1))
        actions = workflow.get("actions") or []
        if index < len(actions) and isinstance(actions[index], dict):
            action = actions[index]
            label = action.get("label") or action.get("name") or f"action {index}"
            return f"{ref.path} [{label}]"
    match = re.match(r"^\$\.triggers\[(\d+)\]", ref.path)
    if match:
        index = int(match.group(1))
        triggers = workflow.get("triggers") or []
        if index < len(triggers) and isinstance(triggers[index], dict):
            trigger = triggers[index]
            label = trigger.get("name") or trigger.get("id") or f"trigger {index}"
            return f"{ref.path} [{label}]"
    return ref.path


def leaf_values(obj: Any, path: str = "$") -> dict[str, Any]:
    values: dict[str, Any] = {}
    if isinstance(obj, dict):
        for key, value in obj.items():
            values.update(leaf_values(value, f"{path}.{key}"))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            values.update(leaf_values(value, f"{path}[{index}]"))
    else:
        values[path] = obj
    return values


def diff_json(before: Any, after: Any, path: str = "$") -> dict[str, tuple[Any, Any]]:
    changes: dict[str, tuple[Any, Any]] = {}
    if type(before) is not type(after):
        return {path: (before, after)}
    if isinstance(before, dict):
        for key in before.keys() | after.keys():
            if key not in before:
                changes[f"{path}.{key}"] = (None, after[key])
            elif key not in after:
                changes[f"{path}.{key}"] = (before[key], None)
            else:
                changes.update(diff_json(before[key], after[key], f"{path}.{key}"))
    elif isinstance(before, list):
        if len(before) != len(after):
            return {path: (before, after)}
        for index, (left, right) in enumerate(zip(before, after)):
            changes.update(diff_json(left, right, f"{path}[{index}]"))
    elif before != after:
        changes[path] = (before, after)
    return changes


def find_non_endpoint_ips(
    obj: Any,
    endpoint_paths: set[str],
    cfg: dict,
    path: str = "$",
) -> list[tuple[str, str]]:
    subnet = ipaddress.ip_network(str(cfg["lab"]["subnet"]), strict=False)
    found: set[tuple[str, str]] = set()

    def walk(value: Any, current: str) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                walk(child, f"{current}.{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{current}[{index}]")
        elif isinstance(value, str) and current not in endpoint_paths:
            for match in LAB_IP_RE.finditer(value):
                ip = match.group(0)
                if is_ipv4(ip) and in_network(ip, subnet):
                    found.add((current, ip))

    walk(obj, path)
    return sorted(found)


# ---------------------------------------------------------------------------
# Shuffle API client
# ---------------------------------------------------------------------------

class ShuffleAPI:
    def __init__(self, base_url: str, api_key: str, timeout: float = 25.0) -> None:
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: dict | None = None) -> Any:
        url = f"{self.base_url}{path}"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Accept": "application/json",
        }
        data = None
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            try:
                exc.read()
            except Exception:
                pass
            raise ApiError(f"Shuffle API {method} {path} returned HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            raise ApiError(f"Cannot reach Shuffle API at {self.base_url}: {reason}") from exc
        except TimeoutError as exc:
            raise ApiError(f"Shuffle API timed out: {method} {path}") from exc
        if not raw.strip():
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ApiError(f"Shuffle API returned non-JSON data for {method} {path}") from exc

    def list_workflows(self) -> list[dict]:
        data = self._request("GET", "/workflows")
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            items = data.get("data") or data.get("workflows") or []
            return items if isinstance(items, list) else []
        return []

    def get_workflow(self, workflow_id: str) -> dict:
        data = self._request("GET", f"/workflows/{workflow_id}")
        return self._normalize_workflow(data, workflow_id)

    def put_workflow(self, workflow_id: str, workflow: dict) -> Any:
        data = self._request("PUT", f"/workflows/{workflow_id}", workflow)
        if isinstance(data, dict) and data.get("success") is False:
            raise ApiError(f"Shuffle rejected the save for workflow {workflow_id}")
        return data

    @staticmethod
    def _normalize_workflow(data: Any, workflow_id: str) -> dict:
        if isinstance(data, dict) and isinstance(data.get("workflow"), dict) and "id" not in data:
            data = data["workflow"]
        if not isinstance(data, dict):
            raise ApiError(f"Unexpected Shuffle response for workflow {workflow_id}")
        if data.get("id") != workflow_id:
            raise ApiError(f"Workflow ID mismatch for {workflow_id}; refusing to modify it")
        if not isinstance(data.get("actions"), list):
            raise ApiError(f"Workflow {workflow_id} response has no actions array; refusing to modify it")
        return data


# ---------------------------------------------------------------------------
# Workflow planning / verification
# ---------------------------------------------------------------------------

def plan_single_workflow(
    cfg: dict,
    services: dict[str, ServiceInfo],
    workflow_cfg: dict,
    original: dict,
) -> WorkflowPlan:
    workflow_id = str(workflow_cfg["id"])
    key = str(workflow_cfg.get("key") or workflow_id[:8])
    name = str(workflow_cfg.get("name") or key)
    candidate = copy.deepcopy(original)
    refs = collect_endpoint_refs(original)
    candidate_refs = {ref.path: ref for ref in collect_endpoint_refs(candidate)}
    changes: list[AuditItem] = []

    for ref in refs:
        field = ref.field.lower()
        is_host_only = field in HOST_FIELD_NAMES and not URL_LIKE_RE.match(ref.value)
        classification = (
            classify_host(ref.value, services, cfg, None)
            if is_host_only
            else classify_url(ref.value, services, cfg, None)
        )
        old_display = redact_url(ref.value) if URL_LIKE_RE.match(ref.value) else redact_value(ref.value)
        item = AuditItem(
            target=f"{key} {name}".strip(),
            location=describe_ref(original, ref),
            status=classification.status,
            service=classification.service,
            old=old_display,
            raw_old=ref.value,
            path=ref.path,
            reason=classification.reason,
        )

        if classification.status == "UPDATE":
            if not classification.target_ip:
                item.status = "REVIEW"
                item.reason = "no target IP was discovered"
            else:
                try:
                    new_raw = (
                        classification.target_ip
                        if is_host_only
                        else replace_url_host(ref.value, classification.target_ip)
                    )
                except ValueError as exc:
                    item.status = "REVIEW"
                    item.reason = str(exc)
                else:
                    candidate_ref = candidate_refs.get(ref.path)
                    if candidate_ref is None:
                        raise PlanError(f"Internal error: could not locate workflow field {ref.path}")
                    candidate_ref.parent[candidate_ref.key] = new_raw
                    item.new = redact_url(new_raw) if URL_LIKE_RE.match(new_raw) else new_raw
                    item.raw_new = new_raw
        changes.append(item)

    planned_paths = {item.path for item in changes if item.status == "UPDATE"}
    actual_diff = diff_json(original, candidate)
    if set(actual_diff.keys()) != planned_paths:
        unexpected = sorted(set(actual_diff.keys()) - planned_paths)
        raise PlanError(
            f"Internal safety check failed for {key}: the candidate changes fields that were not planned: "
            + ", ".join(unexpected[:6])
        )

    endpoint_paths = {ref.path for ref in refs}
    for location, ip in find_non_endpoint_ips(original, endpoint_paths, cfg):
        changes.append(
            AuditItem(
                target=f"{key} {name}".strip(),
                location=location,
                status="IGNORE",
                old=ip,
                raw_old=ip,
                reason="IP appears in a non-endpoint field; reported but not changed",
            )
        )

    return WorkflowPlan(
        key=key,
        name=name,
        workflow_id=workflow_id,
        original=original,
        updated=candidate,
        changes=changes,
    )


def plan_workflows(cfg: dict, services: dict[str, ServiceInfo], api: ShuffleAPI) -> list[WorkflowPlan]:
    plans: list[WorkflowPlan] = []
    for workflow_cfg in cfg.get("workflows") or []:
        if not workflow_cfg.get("enabled", True):
            continue
        original = api.get_workflow(str(workflow_cfg["id"]))
        plans.append(plan_single_workflow(cfg, services, workflow_cfg, original))
    return plans


def verify_workflow_saved(plan: WorkflowPlan, saved: dict) -> None:
    if saved.get("id") != plan.workflow_id:
        raise ApplyError(f"{plan.key}: workflow ID changed after save")
    if saved.get("name") != plan.original.get("name"):
        raise ApplyError(f"{plan.key}: workflow name changed after save")
    for field_name in ("actions", "branches", "triggers"):
        before = len(plan.original.get(field_name) or [])
        after = len(saved.get(field_name) or [])
        if before != after:
            raise ApplyError(f"{plan.key}: {field_name} count changed after save ({before} -> {after})")

    original_leaves = leaf_values(plan.original)
    saved_leaves = leaf_values(saved)
    updated_paths = {item.path for item in plan.updates if item.path}

    mismatches: list[str] = []
    for path, value in original_leaves.items():
        if path in updated_paths:
            continue
        if path not in saved_leaves:
            mismatches.append(f"{path} (missing)")
        elif saved_leaves[path] != value:
            mismatches.append(path)
        if len(mismatches) >= 6:
            break
    if mismatches:
        raise ApplyError(
            f"{plan.key}: fields other than the intended URL values changed after save: "
            + ", ".join(mismatches)
        )

    for item in plan.updates:
        if not item.path:
            raise ApplyError(f"{plan.key}: planned update is missing its JSON path")
        if saved_leaves.get(item.path) != item.raw_new:
            raise ApplyError(f"{plan.key}: saved value at {item.path} does not match the intended value")


# ---------------------------------------------------------------------------
# Configuration-file planning / verification
# ---------------------------------------------------------------------------

def split_env_value(raw: str) -> tuple[str, str, str]:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
        return raw[0], raw[1:-1], raw[-1]
    return "", raw, ""


def parse_env_values(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
        if not match:
            continue
        _quote_open, value, _quote_close = split_env_value(match.group(2).strip())
        values[match.group(1)] = value
    return values


def missing_file_plan(path: Path, label: str, kind: str, spec: dict, required: bool) -> FilePlan:
    return FilePlan(
        path=path,
        display_path=str(path),
        label=label,
        kind=kind,
        exists=False,
        changes=[
            AuditItem(
                target=label,
                location=str(path),
                status="SKIP",
                reason="file not found on this host" + (" (required)" if required else "; optional target"),
            )
        ],
        required=required,
        spec=spec,
    )


def plan_env_file(path: Path, label: str, spec: dict, services: dict[str, ServiceInfo], cfg: dict) -> FilePlan:
    if not path.exists():
        return missing_file_plan(path, label, "env", spec, bool(spec.get("required")))
    original_text, original_bytes = read_text_exact(path)
    mode = stat.S_IMODE(path.stat().st_mode)
    target_keys = spec.get("keys") or {}
    internal_hosts = set(INTERNAL_HOSTS_DEFAULT)
    internal_hosts.update(str(host).lower() for host in (cfg.get("internal_hosts") or []))
    subnet = ipaddress.ip_network(str(cfg["lab"]["subnet"]), strict=False)

    lines = original_text.splitlines(keepends=True)
    changes: list[AuditItem] = []
    new_lines: list[str] = []

    for line_number, raw_line in enumerate(lines, start=1):
        if raw_line.endswith("\r\n"):
            body, newline = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n"):
            body, newline = raw_line[:-1], "\n"
        else:
            body, newline = raw_line, ""

        match = re.match(r"^(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$", body)
        if not match or body.lstrip().startswith("#"):
            new_lines.append(raw_line)
            continue

        prefix, key, separator, raw_value = match.groups()
        quote_open, value, quote_close = split_env_value(raw_value.strip())

        if key in target_keys:
            key_spec = target_keys[key] or {}
            if key_spec.get("internal_only"):
                internal = is_internal_host(value, internal_hosts)
                changes.append(
                    AuditItem(
                        target=label,
                        location=key,
                        status="PRESERVE" if internal else "REVIEW",
                        service=key_spec.get("service"),
                        old=redact_value(value),
                        raw_old=value,
                        path=key,
                        reason=(
                            "internal Docker/loopback value; preserved"
                            if internal
                            else "key is configured as internal-only but does not contain an internal host; not changed"
                        ),
                    )
                )
                new_lines.append(raw_line)
                continue

            value_type = str(key_spec.get("type") or "url").lower()
            service = key_spec.get("service")
            classification = (
                classify_host(value, services, cfg, service)
                if value_type == "host"
                else classify_url(value, services, cfg, service)
            )
            old_display = redact_url(value) if URL_LIKE_RE.match(value) else redact_value(value)
            item = AuditItem(
                target=label,
                location=key,
                status=classification.status,
                service=classification.service,
                old=old_display,
                raw_old=value,
                path=key,
                reason=classification.reason,
            )
            if classification.status == "UPDATE" and classification.target_ip:
                try:
                    new_raw = (
                        classification.target_ip
                        if value_type == "host"
                        else replace_url_host(value, classification.target_ip)
                    )
                except ValueError as exc:
                    item.status = "REVIEW"
                    item.reason = str(exc)
                else:
                    item.new = redact_url(new_raw) if URL_LIKE_RE.match(new_raw) else new_raw
                    item.raw_new = new_raw
                    body = f"{prefix}{key}{separator}{quote_open}{new_raw}{quote_close}"
                    raw_line = body + newline
            changes.append(item)
            new_lines.append(raw_line)
            continue

        # Non-target key: report but never change.
        ips = sorted({m.group(0) for m in LAB_IP_RE.finditer(value) if is_ipv4(m.group(0)) and in_network(m.group(0), subnet)})
        if ips:
            secret_key = bool(SECRET_KEY_RE.search(key))
            changes.append(
                AuditItem(
                    target=label,
                    location=key,
                    status="REVIEW",
                    old=None if secret_key else ", ".join(ips),
                    raw_old=None,
                    path=key,
                    reason=(
                        "lab IP present in a secret-looking key; not inspected or changed"
                        if secret_key
                        else "lab IP present in a non-target key; not changed automatically"
                    ),
                    secret=secret_key,
                )
            )
        new_lines.append(raw_line)

    updated_text = "".join(new_lines)
    return FilePlan(
        path=path,
        display_path=str(path),
        label=label,
        kind="env",
        exists=True,
        original_bytes=original_bytes,
        updated_bytes=updated_text.encode("utf-8"),
        original_text=original_text,
        updated_text=updated_text,
        changes=changes,
        mode=mode,
        required=bool(spec.get("required")),
        spec=spec,
    )


def plan_json_file(path: Path, label: str, spec: dict, services: dict[str, ServiceInfo], cfg: dict) -> FilePlan:
    if not path.exists():
        return missing_file_plan(path, label, "json", spec, bool(spec.get("required")))
    original_text, original_bytes = read_text_exact(path)
    mode = stat.S_IMODE(path.stat().st_mode)
    try:
        data = json.loads(original_text)
    except json.JSONDecodeError as exc:
        raise PlanError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise PlanError(f"{path}: expected a JSON object")

    updated = copy.deepcopy(data)
    target_keys = spec.get("keys") or {}
    changes: list[AuditItem] = []
    subnet = ipaddress.ip_network(str(cfg["lab"]["subnet"]), strict=False)

    for key, key_spec in target_keys.items():
        key_spec = key_spec or {}
        if key not in data:
            changes.append(
                AuditItem(
                    target=label,
                    location=key,
                    status="SKIP",
                    reason="key not present in this config file",
                )
            )
            continue
        value = data.get(key)
        if not isinstance(value, str):
            changes.append(
                AuditItem(
                    target=label,
                    location=key,
                    status="SKIP",
                    reason="value is not a string",
                )
            )
            continue
        value_type = str(key_spec.get("type") or "url").lower()
        service = key_spec.get("service")
        classification = (
            classify_host(value, services, cfg, service)
            if value_type == "host"
            else classify_url(value, services, cfg, service)
        )
        old_display = redact_url(value) if URL_LIKE_RE.match(value) else redact_value(value)
        item = AuditItem(
            target=label,
            location=key,
            status=classification.status,
            service=classification.service,
            old=old_display,
            raw_old=value,
            path=key,
            reason=classification.reason,
        )
        if classification.status == "UPDATE" and classification.target_ip:
            try:
                new_raw = (
                    classification.target_ip
                    if value_type == "host"
                    else replace_url_host(value, classification.target_ip)
                )
            except ValueError as exc:
                item.status = "REVIEW"
                item.reason = str(exc)
            else:
                item.new = redact_url(new_raw) if URL_LIKE_RE.match(new_raw) else new_raw
                item.raw_new = new_raw
                updated[key] = new_raw
        changes.append(item)

    for key, value in data.items():
        if key in target_keys or not isinstance(value, str):
            continue
        ips = sorted({m.group(0) for m in LAB_IP_RE.finditer(value) if is_ipv4(m.group(0)) and in_network(m.group(0), subnet)})
        if not ips:
            continue
        secret_key = bool(SECRET_KEY_RE.search(key))
        changes.append(
            AuditItem(
                target=label,
                location=key,
                status="REVIEW",
                old=None if secret_key else ", ".join(ips),
                raw_old=None,
                path=key,
                reason=(
                    "lab IP present in a secret-looking key; not inspected or changed"
                    if secret_key
                    else "lab IP present in a non-target key; not changed automatically"
                ),
                secret=secret_key,
            )
        )

    newline = "\r\n" if "\r\n" in original_text else "\n"
    dumped = json.dumps(updated, indent=2, ensure_ascii=False)
    if newline == "\r\n":
        dumped = dumped.replace("\n", "\r\n")
    updated_text = dumped + newline

    return FilePlan(
        path=path,
        display_path=str(path),
        label=label,
        kind="json",
        exists=True,
        original_bytes=original_bytes,
        updated_bytes=updated_text.encode("utf-8"),
        original_text=original_text,
        updated_text=updated_text,
        changes=changes,
        mode=mode,
        required=bool(spec.get("required")),
        spec=spec,
    )


def plan_text_file(path: Path, label: str, spec: dict, services: dict[str, ServiceInfo], cfg: dict) -> FilePlan:
    if not path.exists():
        return missing_file_plan(path, label, "text", spec, bool(spec.get("required")))
    original_text, original_bytes = read_text_exact(path)
    mode = stat.S_IMODE(path.stat().st_mode)
    patterns = [re.compile(str(pattern)) for pattern in (spec.get("patterns") or [])]
    service = spec.get("service")
    subnet = ipaddress.ip_network(str(cfg["lab"]["subnet"]), strict=False)

    lines = original_text.splitlines(keepends=True)
    changes: list[AuditItem] = []
    new_lines: list[str] = []

    for line_number, raw_line in enumerate(lines, start=1):
        if raw_line.endswith("\r\n"):
            body, newline = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n"):
            body, newline = raw_line[:-1], "\n"
        else:
            body, newline = raw_line, ""

        if not body.lstrip() or body.lstrip().startswith("#"):
            new_lines.append(raw_line)
            continue

        matched = False
        for pattern in patterns:
            match = pattern.match(body)
            if not match:
                continue
            groups = match.groups()
            if len(groups) >= 3:
                prefix, value, suffix = groups[0], groups[1], groups[2]
            elif len(groups) == 2:
                prefix, value, suffix = groups[0], groups[1], ""
            else:
                continue
            classification = classify_url(value, services, cfg, service)
            old_display = redact_url(value)
            item = AuditItem(
                target=label,
                location=f"line {line_number}",
                status=classification.status,
                service=classification.service,
                old=old_display,
                raw_old=value,
                path=f"line {line_number}",
                reason=classification.reason,
            )
            if classification.status == "UPDATE" and classification.target_ip:
                try:
                    new_raw = replace_url_host(value, classification.target_ip)
                except ValueError as exc:
                    item.status = "REVIEW"
                    item.reason = str(exc)
                else:
                    item.new = redact_url(new_raw)
                    if spec.get("read_only"):
                        item.status = "REVIEW"
                        item.reason = (
                            item.reason
                            + "; this target is read-only, so the proposed value is reported but not written"
                        )
                    else:
                        item.raw_new = new_raw
                        body = f"{prefix}{new_raw}{suffix}"
                        raw_line = body + newline
            changes.append(item)
            matched = True
            break

        if not matched:
            ips = sorted({m.group(0) for m in LAB_IP_RE.finditer(body) if is_ipv4(m.group(0)) and in_network(m.group(0), subnet)})
            if ips:
                secret_line = bool(SECRET_KEY_RE.search(body.split("=", 1)[0]) if "=" in body else False)
                changes.append(
                    AuditItem(
                        target=label,
                        location=f"line {line_number}",
                        status="REVIEW",
                        old=None if secret_line else ", ".join(ips),
                        path=f"line {line_number}",
                        reason="lab IP on a line that does not match a configured endpoint pattern; not changed",
                        secret=secret_line,
                    )
                )
        new_lines.append(raw_line)

    updated_text = "".join(new_lines)
    return FilePlan(
        path=path,
        display_path=str(path),
        label=label,
        kind="text",
        exists=True,
        original_bytes=original_bytes,
        updated_bytes=updated_text.encode("utf-8"),
        original_text=original_text,
        updated_text=updated_text,
        changes=changes,
        mode=mode,
        required=bool(spec.get("required")),
        spec=spec,
    )


def plan_config_files(cfg: dict, services: dict[str, ServiceInfo]) -> list[FilePlan]:
    targets = cfg.get("config_targets") or {}
    plans: list[FilePlan] = []

    shuffle_env = targets.get("shuffle_env")
    if isinstance(shuffle_env, dict) and shuffle_env.get("enabled", True):
        path = expand_path(shuffle_env.get("path", "~/Shuffle/.env"))
        plans.append(
            plan_env_file(
                path,
                str(shuffle_env.get("label") or "Shuffle .env"),
                shuffle_env,
                services,
                cfg,
            )
        )

    for spec in targets.get("json_configs") or []:
        if not isinstance(spec, dict) or not spec.get("enabled", True):
            continue
        path = expand_path(spec.get("path", ""))
        plans.append(
            plan_json_file(
                path,
                str(spec.get("label") or path.name),
                spec,
                services,
                cfg,
            )
        )

    for spec in targets.get("text_configs") or []:
        if not isinstance(spec, dict) or not spec.get("enabled", True):
            continue
        path = expand_path(spec.get("path", ""))
        plans.append(
            plan_text_file(
                path,
                str(spec.get("label") or path.name),
                spec,
                services,
                cfg,
            )
        )

    return plans


def verify_file_plan(plan: FilePlan) -> None:
    if not plan.exists:
        return
    current_bytes = plan.path.read_bytes()
    if plan.kind == "env":
        current_text = current_bytes.decode("utf-8")
        before = parse_env_values(plan.original_text)
        after = parse_env_values(current_text)
        target_keys = set((plan.spec.get("keys") or {}).keys())
        for item in plan.updates:
            if not item.path or after.get(item.path) != item.raw_new:
                raise ApplyError(f"{plan.display_path}: {item.location} did not verify after write")
        for key, value in before.items():
            if key in target_keys:
                continue
            if after.get(key) != value:
                raise ApplyError(f"{plan.display_path}: non-target key {key} changed unexpectedly")
    elif plan.kind == "json":
        try:
            data = json.loads(current_bytes.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ApplyError(f"{plan.display_path}: written file is not valid JSON: {exc}") from exc
        original = json.loads(plan.original_text)
        target_keys = set((plan.spec.get("keys") or {}).keys())
        for item in plan.updates:
            if not item.path or data.get(item.path) != item.raw_new:
                raise ApplyError(f"{plan.display_path}: {item.location} did not verify after write")
        for key, value in original.items():
            if key in target_keys:
                continue
            if data.get(key) != value:
                raise ApplyError(f"{plan.display_path}: non-target key {key} changed unexpectedly")
    else:
        if current_bytes != plan.updated_bytes:
            raise ApplyError(f"{plan.display_path}: written content does not match the planned content")


# ---------------------------------------------------------------------------
# Splunk credentials / audit / validation
# ---------------------------------------------------------------------------

def _plain_string(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    return None


def load_splunk_creds(cfg: dict, file_plans: list[FilePlan]) -> SplunkCreds:
    creds = SplunkCreds()
    source_parts: list[str] = []

    for plan in file_plans:
        if plan.kind != "json" or not plan.exists:
            continue
        try:
            data = json.loads(plan.original_text)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        username = _plain_string(data.get("splunk_username"))
        password = _plain_string(data.get("splunk_password"))
        token = _plain_string(data.get("splunk_token"))
        hec_token = _plain_string(data.get("splunk_hec_token"))
        if not any((username, password, token, hec_token)):
            continue
        creds.username = username or creds.username
        creds.password = password or creds.password
        creds.token = token or creds.token
        creds.hec_token = hec_token or creds.hec_token
        creds.auth_method = _plain_string(data.get("splunk_auth_method")) or creds.auth_method
        creds.scheme = _plain_string(data.get("splunk_scheme")) or creds.scheme
        verify = data.get("splunk_verify_tls")
        if isinstance(verify, bool):
            creds.verify_tls = verify
        creds.ca_cert = _plain_string(data.get("splunk_ca_cert")) or creds.ca_cert
        source_parts.append(plan.display_path)
        break

    auth = cfg.get("auth") or {}

    def env_override(env_key: str, attr: str) -> None:
        name = str(auth.get(env_key) or "").strip()
        if not name:
            return
        value = os.environ.get(name, "").strip()
        if value:
            setattr(creds, attr, value)
            if f"env {name}" not in source_parts:
                source_parts.append(f"env {name}")

    env_override("splunk_username_env", "username")
    env_override("splunk_password_env", "password")
    env_override("splunk_token_env", "token")
    env_override("splunk_hec_token_env", "hec_token")
    creds.source = " + ".join(source_parts) if source_parts else "none"
    return creds


def _ssl_context(verify_tls: bool, ca_cert: str | None) -> ssl.SSLContext:
    if not verify_tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if ca_cert:
        return ssl.create_default_context(cafile=str(expand_path(ca_cert)))
    return ssl.create_default_context()


def http_get(
    url: str,
    headers: dict[str, str] | None,
    creds: SplunkCreds,
    timeout: float = 8.0,
) -> tuple[int, bytes]:
    request_headers = dict(headers or {})
    if "Authorization" not in request_headers:
        if creds.auth_method.lower() == "bearer" and creds.token:
            request_headers["Authorization"] = f"Bearer {creds.token}"
        elif creds.username:
            raw = f"{creds.username}:{creds.password or ''}".encode("utf-8")
            request_headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    request = urllib.request.Request(url, headers=request_headers, method="GET")
    context = _ssl_context(creds.verify_tls, creds.ca_cert)
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read()
        except Exception:
            body = b""
        return exc.code, body


def validate_shuffle(services: dict[str, ServiceInfo], api: ShuffleAPI | None) -> list[CheckResult]:
    checks: list[CheckResult] = []
    shuffle = services.get("shuffle")
    if not shuffle or not shuffle.ip:
        return [CheckResult("Shuffle service", "FAIL", "Shuffle IP not discovered")]

    for port_name, port in shuffle.ports.items():
        ok = shuffle.port_status.get(port, False)
        checks.append(
            CheckResult(
                f"Shuffle TCP {shuffle.ip}:{port} ({port_name})",
                "PASS" if ok else "FAIL",
                "open" if ok else "closed/filtered",
            )
        )

    if api is None:
        checks.append(CheckResult("Shuffle API", "SKIP", "workflow API not used in this mode"))
        return checks
    try:
        workflows = api.list_workflows()
    except ApiError as exc:
        checks.append(CheckResult("Shuffle API GET /workflows", "FAIL", str(exc)))
    else:
        checks.append(
            CheckResult(
                "Shuffle API GET /workflows",
                "PASS",
                f"{len(workflows)} workflow(s) visible",
            )
        )
    return checks


def validate_splunk(
    cfg: dict,
    services: dict[str, ServiceInfo],
    creds: SplunkCreds,
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    splunk = services.get("splunk")
    if not splunk or not splunk.ip:
        return [CheckResult("Splunk service", "FAIL", "Splunk IP not discovered")]

    service_cfg = cfg["services"]["splunk"]
    ports = service_cfg.get("ports") or {}
    api_port = int(ports.get("api", 8089))
    hec_port = int(ports.get("hec", 8088))
    health = service_cfg.get("health") or {}
    api_path = str(health.get("api_path") or "/services/server/info")
    hec_path = str(health.get("hec_path") or "/services/collector/health")

    api_open = splunk.port_status.get(api_port, tcp_check(splunk.ip, api_port, 2.0))
    hec_open = splunk.port_status.get(hec_port, tcp_check(splunk.ip, hec_port, 2.0))
    checks.append(
        CheckResult(
            f"Splunk API TCP {splunk.ip}:{api_port}",
            "PASS" if api_open else "FAIL",
            "open" if api_open else "closed/filtered",
        )
    )
    checks.append(
        CheckResult(
            f"Splunk HEC TCP {splunk.ip}:{hec_port}",
            "PASS" if hec_open else "FAIL",
            "open" if hec_open else "closed/filtered",
        )
    )

    if not api_open:
        checks.append(CheckResult("Splunk API authentication", "SKIP", "management port is not reachable"))
    elif not (creds.username or creds.token):
        checks.append(CheckResult("Splunk API authentication", "SKIP", "no Splunk credentials available"))
    else:
        url = f"{creds.scheme}://{splunk.ip}:{api_port}{api_path}?output_mode=json"
        try:
            status, _body = http_get(url, {}, creds)
        except Exception as exc:
            checks.append(CheckResult("Splunk API GET /services/server/info", "FAIL", type(exc).__name__))
        else:
            if status == 200:
                checks.append(CheckResult("Splunk API GET /services/server/info", "PASS", "authenticated"))
            elif status in (401, 403):
                checks.append(CheckResult("Splunk API GET /services/server/info", "FAIL", f"authentication rejected (HTTP {status})"))
            else:
                checks.append(CheckResult("Splunk API GET /services/server/info", "FAIL", f"HTTP {status}"))

    if not hec_open:
        checks.append(CheckResult("Splunk HEC health", "SKIP", "HEC port is not reachable"))
    elif not creds.hec_token:
        checks.append(CheckResult("Splunk HEC health", "SKIP", "no HEC token available"))
    else:
        url = f"{creds.scheme}://{splunk.ip}:{hec_port}{hec_path}"
        try:
            status, _body = http_get(url, {"Authorization": f"Splunk {creds.hec_token}"}, creds)
        except Exception as exc:
            checks.append(CheckResult("Splunk HEC health", "FAIL", type(exc).__name__))
        else:
            if status == 200:
                checks.append(CheckResult("Splunk HEC health", "PASS", "healthy"))
            elif status in (401, 403):
                checks.append(CheckResult("Splunk HEC health", "FAIL", f"HEC token rejected (HTTP {status})"))
            else:
                checks.append(CheckResult("Splunk HEC health", "FAIL", f"HTTP {status}"))

    return checks


def audit_splunk_saved_searches(
    cfg: dict,
    services: dict[str, ServiceInfo],
    creds: SplunkCreds,
) -> list[AuditItem]:
    if not (cfg.get("audit") or {}).get("splunk_saved_searches", True):
        return []
    splunk = services.get("splunk")
    if not splunk or not splunk.ip:
        return [AuditItem("Splunk saved searches", "n/a", "SKIP", reason="Splunk IP not discovered")]
    service_cfg = cfg["services"]["splunk"]
    api_port = int((service_cfg.get("ports") or {}).get("api", 8089))
    if not splunk.port_status.get(api_port, tcp_check(splunk.ip, api_port, 2.0)):
        return [
            AuditItem(
                "Splunk saved searches",
                "n/a",
                "SKIP",
                reason=f"Splunk management port {splunk.ip}:{api_port} is not reachable; Splunk alert actions were not audited",
            )
        ]
    if not (creds.username or creds.token):
        return [
            AuditItem(
                "Splunk saved searches",
                "n/a",
                "SKIP",
                reason="no Splunk credentials available; Splunk alert actions were not audited",
            )
        ]

    url = f"{creds.scheme}://{splunk.ip}:{api_port}/services/saved/searches?output_mode=json&count=0"
    try:
        status, body = http_get(url, {}, creds, timeout=15.0)
    except Exception as exc:
        return [AuditItem("Splunk saved searches", "n/a", "SKIP", reason=f"request failed: {type(exc).__name__}")]
    if status != 200:
        return [AuditItem("Splunk saved searches", "n/a", "SKIP", reason=f"Splunk returned HTTP {status}")]
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return [AuditItem("Splunk saved searches", "n/a", "SKIP", reason="Splunk returned non-JSON data")]

    items: list[AuditItem] = []
    entries = payload.get("entry") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        entries = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "<unnamed>")
        content = entry.get("content") if isinstance(entry.get("content"), dict) else {}
        for key in (
            "action.webhook.param.url",
            "action.webhook.url",
            "action.webhook.param.endpoint",
        ):
            value = content.get(key)
            if not isinstance(value, str) or not value:
                continue
            classification = classify_url(value, services, cfg, "shuffle")
            if classification.status in ("UPDATE", "REVIEW"):
                items.append(
                    AuditItem(
                        target=f"Splunk saved search {name}",
                        location=key,
                        status=classification.status,
                        service=classification.service,
                        old=redact_url(value),
                        raw_old=value,
                        new=(
                            redact_url(replace_url_host(value, classification.target_ip))
                            if classification.status == "UPDATE" and classification.target_ip
                            else None
                        ),
                        raw_new=(
                            replace_url_host(value, classification.target_ip)
                            if classification.status == "UPDATE" and classification.target_ip
                            else None
                        ),
                        reason=(
                            "Splunk-side alert action would need updating; "
                            "this tool reports it but does not write to Splunk in this version"
                        ),
                    )
                )
    if not items:
        items.append(
            AuditItem(
                "Splunk saved searches",
                "action.webhook.param.url",
                "UNCHANGED",
                reason="no stale Shuffle webhook URL found in Splunk saved searches",
            )
        )
    return items


# ---------------------------------------------------------------------------
# Plan construction / reporting
# ---------------------------------------------------------------------------

def build_plan(cfg: dict, args: argparse.Namespace) -> tuple[Plan, ShuffleAPI | None]:
    services, warnings = discover_services(cfg)
    api: ShuffleAPI | None = None
    api_key_source: str | None = None
    workflows: list[WorkflowPlan] = []

    if not args.skip_workflows:
        key, api_key_source = load_shuffle_api_key(cfg, args)
        base_url = str(cfg["services"]["shuffle"].get("api_base") or "").strip()
        if not base_url:
            api_port = int((cfg["services"]["shuffle"].get("ports") or {}).get("api", 5001))
            host = "127.0.0.1" if services["shuffle"].local else services["shuffle"].ip
            base_url = f"http://{host}:{api_port}/api/v1"
        api = ShuffleAPI(base_url, key)
        # Fail fast on authentication/connectivity before touching anything.
        api.list_workflows()
        workflows = plan_workflows(cfg, services, api)

    files = plan_config_files(cfg, services)
    splunk_creds = load_splunk_creds(cfg, files)

    checks: list[CheckResult] = []
    checks.extend(validate_shuffle(services, api))
    checks.extend(validate_splunk(cfg, services, splunk_creds))
    splunk_audit = audit_splunk_saved_searches(cfg, services, splunk_creds)

    plan = Plan(
        cfg=cfg,
        services=services,
        workflows=workflows,
        files=files,
        warnings=warnings,
        api_key_source=api_key_source,
        splunk_creds_source=splunk_creds.source,
        current_checks=checks,
        splunk_audit=splunk_audit,
        splunk_creds=splunk_creds,
    )
    return plan, api


STATUS_LABELS = {
    "UPDATE": "[CHANGE]",
    "UNCHANGED": "[OK]",
    "PRESERVE": "[KEEP]",
    "REVIEW": "[REVIEW]",
    "IGNORE": "[IGNORE]",
    "SKIP": "[SKIP]",
}


def print_plan(plan: Plan, args: argparse.Namespace) -> None:
    cfg = plan.cfg
    print("=" * 78)
    print(f"SOC lab IP address updater v{SCRIPT_VERSION}")
    print(f"Mode: {'APPLY' if args.apply else 'DRY-RUN'}")
    print(f"Time: {now_utc()}")
    print(f"Config: {expand_path(args.config)}")
    print("=" * 78)

    print("\n[1] MAC discovery")
    for role in ("splunk", "shuffle"):
        service = plan.services.get(role)
        if not service:
            continue
        port_text = " ".join(
            f"{port}={'open' if ok else 'closed'}" for port, ok in sorted(service.port_status.items())
        )
        print(
            f"  {role:8} {service.mac}  {service.ip:15}  "
            f"iface={service.interface or '?':<8} local={'yes' if service.local else 'no':<3}  {port_text}"
        )
    for warning in plan.warnings:
        print(f"  WARN: {warning}")
    print(f"  Shuffle API key source: {plan.api_key_source or 'not used'}")
    print(f"  Splunk credential source: {plan.splunk_creds_source or 'none'}")

    print("\n[2] Shuffle workflow audit")
    if not plan.workflows:
        print("  (skipped: --skip-workflows)")
    for workflow in plan.workflows:
        print(f"\n  {workflow.key}: {workflow.name}")
        print(f"    id: {workflow.workflow_id}")
        endpoint_items = [item for item in workflow.changes if item.status != "IGNORE"]
        if not endpoint_items:
            print("    no endpoint references found")
        for item in endpoint_items:
            print(f"    {item.location}")
            print(f"      status : {STATUS_LABELS.get(item.status, item.status)} {item.status}")
            if item.service:
                print(f"      service: {item.service}")
            if item.old is not None:
                print(f"      current: {item.old}")
            if item.new is not None:
                print(f"      proposed: {item.new}")
            if item.reason:
                print(f"      reason : {item.reason}")
        for item in [c for c in workflow.changes if c.status == "IGNORE"]:
            print(f"    {item.location}: {item.reason} ({item.old})")

    print("\n[3] Config-file audit")
    if not plan.files:
        print("  (no config targets enabled)")
    for file_plan in plan.files:
        print(f"\n  {file_plan.label}")
        print(f"    path: {file_plan.display_path}")
        if not file_plan.exists:
            for item in file_plan.changes:
                print(f"    {STATUS_LABELS.get(item.status, item.status)} {item.reason}")
            continue
        if not file_plan.changes:
            print("    no IP references found in configured keys")
        for item in file_plan.changes:
            print(f"    {item.location}: {STATUS_LABELS.get(item.status, item.status)} {item.status}")
            if item.old is not None:
                print(f"      current: {item.old}")
            if item.new is not None:
                print(f"      proposed: {item.new}")
            if item.reason:
                print(f"      reason : {item.reason}")

    print("\n[4] Splunk alert-action audit")
    if not plan.splunk_audit:
        print("  (disabled)")
    for item in plan.splunk_audit:
        print(f"  {STATUS_LABELS.get(item.status, item.status)} {item.target}")
        if item.location and item.location != "n/a":
            print(f"    {item.location}")
        if item.old is not None:
            print(f"    current: {item.old}")
        if item.new is not None:
            print(f"    proposed: {item.new}")
        if item.reason:
            print(f"    reason : {item.reason}")

    print("\n[5] Proposed changes")
    updates = plan.updates
    if not updates:
        print("  No changes needed.")
    else:
        for index, item in enumerate(updates, start=1):
            print(f"  {index}. {item.target}")
            print(f"     {item.location}")
            print(f"     - {item.old}")
            print(f"     + {item.new}")
        if any(
            "SSO" in (item.location or "").upper()
            or "REDIRECT" in (item.location or "").upper()
            for item in updates
        ):
            print(
                "  NOTE: SSO redirect changes affect the login flow. "
                "Review carefully; a Shuffle restart is required for .env changes."
            )

    print("\n[6] Validation (current state)")
    for check in plan.current_checks:
        print(f"  [{check.status}] {check.name}: {check.detail}")

    print("\n[7] Result")
    if args.apply:
        print(f"  APPLY: {len(updates)} change(s) will be written and verified.")
    else:
        print(f"  DRY-RUN: {len(updates)} change(s) proposed. No files or workflows were modified.")
        if updates:
            print("  Review the proposed changes above, then re-run with --apply.")
        print("  Note: Shuffle .env changes require a Shuffle restart to take effect; this tool never restarts services.")
        if any(check.status == "FAIL" for check in plan.current_checks if check.name.startswith("Splunk")):
            print("  WARNING: Splunk is not reachable; Splunk-side references could not be audited or validated.")


def print_post_apply(
    plan: Plan,
    content_checks: list[CheckResult],
    service_checks: list[CheckResult],
) -> None:
    print("\n[8] Post-apply validation")
    for check in content_checks + service_checks:
        print(f"  [{check.status}] {check.name}: {check.detail}")
    print("\n" + "=" * 78)
    if any(check.status == "FAIL" for check in content_checks):
        print("APPLY FAILED CONTENT VERIFICATION")
    elif any(check.status == "FAIL" for check in service_checks):
        print("APPLY COMPLETED WITH SERVICE VALIDATION WARNINGS")
    else:
        print("APPLY COMPLETED AND VERIFIED")
    print("=" * 78)


# ---------------------------------------------------------------------------
# Backups / apply / rollback
# ---------------------------------------------------------------------------

def utc_slug() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def safe_backup_name(value: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")
    return cleaned or fallback


def create_backup_dir(cfg: dict) -> Path:
    root = expand_path(cfg.get("backup_dir") or DEFAULT_BACKUP_DIR)
    ensure_private_dir(root)
    stamp = utc_slug()
    candidate = root / stamp
    suffix = 1
    while candidate.exists():
        candidate = root / f"{stamp}-{suffix}"
        suffix += 1
    ensure_private_dir(candidate)
    ensure_private_dir(candidate / "files")
    ensure_private_dir(candidate / "workflows")
    return candidate


def write_manifest(backup_dir: Path, manifest: dict) -> None:
    target = backup_dir / "manifest.json"
    payload = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    atomic_write(target, payload, 0o600)


def backup_file_plan(backup_dir: Path, plan: FilePlan, index: int) -> dict:
    name = safe_backup_name(plan.path.name, f"file{index}")
    backup_path = backup_dir / "files" / f"{index:03d}-{name}"
    atomic_write(backup_path, plan.original_bytes, 0o600)
    return {
        "kind": "file",
        "path": str(plan.path),
        "label": plan.label,
        "backup": str(backup_path),
        "mode": plan.mode,
        "sha256": sha256_bytes(plan.original_bytes),
        "size": len(plan.original_bytes),
    }


def backup_workflow_plan(backup_dir: Path, plan: WorkflowPlan) -> dict:
    name = safe_backup_name(f"{plan.key}-{plan.workflow_id}", plan.workflow_id)
    backup_path = backup_dir / "workflows" / f"{name}.json"
    payload = json.dumps(plan.original, indent=2, sort_keys=True).encode("utf-8")
    atomic_write(backup_path, payload, 0o600)
    return {
        "kind": "workflow",
        "id": plan.workflow_id,
        "key": plan.key,
        "name": plan.name,
        "backup": str(backup_path),
        "sha256": sha256_bytes(payload),
    }


def restore_file_entry(entry: dict) -> None:
    path = Path(str(entry["path"]))
    backup_path = Path(str(entry["backup"]))
    if not backup_path.exists():
        raise ApplyError(f"Rollback backup is missing: {backup_path}")
    data = backup_path.read_bytes()
    expected = str(entry.get("sha256") or "")
    if expected and sha256_bytes(data) != expected:
        raise ApplyError(f"Rollback backup checksum mismatch: {backup_path}")
    mode = int(entry.get("mode") or 0o600)
    atomic_write(path, data, mode)


def restore_workflow_entry(entry: dict, api: ShuffleAPI) -> None:
    backup_path = Path(str(entry["backup"]))
    if not backup_path.exists():
        raise ApplyError(f"Rollback backup is missing: {backup_path}")
    data = backup_path.read_bytes()
    expected = str(entry.get("sha256") or "")
    if expected and sha256_bytes(data) != expected:
        raise ApplyError(f"Rollback backup checksum mismatch: {backup_path}")
    try:
        workflow = json.loads(data.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ApplyError(f"Rollback backup is not valid JSON: {backup_path}") from exc
    workflow_id = str(entry["id"])
    if workflow.get("id") != workflow_id:
        raise ApplyError(f"Rollback backup workflow ID mismatch for {workflow_id}")
    api.put_workflow(workflow_id, workflow)
    saved = api.get_workflow(workflow_id)
    if saved.get("id") != workflow_id:
        raise ApplyError(f"Rollback GET returned the wrong workflow for {workflow_id}")
    before = leaf_values(workflow)
    after = leaf_values(saved)
    mismatches = [path for path, value in before.items() if after.get(path) != value]
    if mismatches:
        raise ApplyError(
            f"Rollback of {workflow_id} did not restore all fields: " + ", ".join(mismatches[:6])
        )


def rollback_from_manifest(manifest_path: Path, cfg: dict, args: argparse.Namespace) -> int:
    if not manifest_path.exists():
        print(f"ERROR: backup manifest not found: {manifest_path}", file=sys.stderr)
        return 1
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"ERROR: invalid backup manifest: {exc}", file=sys.stderr)
        return 1
    entries = manifest.get("entries") or []
    if not isinstance(entries, list) or not entries:
        print("ERROR: backup manifest has no entries to restore.", file=sys.stderr)
        return 1

    print("=" * 78)
    print("SOC lab IP address updater - ROLLBACK")
    print(f"Backup: {manifest_path.parent}")
    print(f"Created: {manifest.get('created_at', 'unknown')}")
    print(f"Entries: {len(entries)}")
    for entry in entries:
        if entry.get("kind") == "workflow":
            print(f"  workflow {entry.get('key')} {entry.get('id')}")
        else:
            print(f"  file     {entry.get('path')}")
    print("=" * 78)

    if not args.yes:
        if not sys.stdin.isatty():
            print("Refusing to roll back without --yes in a non-interactive session.", file=sys.stderr)
            return 1
        answer = input("Type ROLLBACK to restore these backups: ").strip()
        if answer != "ROLLBACK":
            print("Rollback cancelled.")
            return 1

    api: ShuffleAPI | None = None
    needs_api = any(entry.get("kind") == "workflow" for entry in entries)
    if needs_api:
        try:
            key, _source = load_shuffle_api_key(cfg, args)
        except AuthError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        base_url = str(cfg["services"]["shuffle"].get("api_base") or "").strip()
        if not base_url:
            base_url = "http://127.0.0.1:5001/api/v1"
        api = ShuffleAPI(base_url, key)

    failures = 0
    for entry in reversed(entries):
        try:
            if entry.get("kind") == "workflow":
                if api is None:
                    raise ApplyError("Shuffle API client is not available")
                restore_workflow_entry(entry, api)
                print(f"  restored workflow {entry.get('key')} ({entry.get('id')})")
            elif entry.get("kind") == "file":
                restore_file_entry(entry)
                print(f"  restored file {entry.get('path')}")
            else:
                print(f"  SKIP unknown entry kind: {entry.get('kind')}", file=sys.stderr)
        except Exception as exc:  # noqa: BLE001 - report and continue restoring the rest
            failures += 1
            print(f"  FAILED to restore {entry.get('path') or entry.get('id')}: {exc}", file=sys.stderr)

    print("=" * 78)
    if failures:
        print(f"ROLLBACK COMPLETED WITH {failures} FAILURE(S)")
        return 1
    print("ROLLBACK COMPLETED AND VERIFIED")
    return 0


def apply_plan(plan: Plan, api: ShuffleAPI | None, args: argparse.Namespace) -> int:
    updates = plan.updates
    if not updates:
        print("\nNothing to apply: no changes are needed.")
        return 0

    if not args.yes:
        if not sys.stdin.isatty():
            print(
                "Refusing to apply changes without --yes in a non-interactive session.",
                file=sys.stderr,
            )
            return 1
        print(f"\nAbout to write {len(updates)} change(s).")
        answer = input("Type APPLY to continue: ").strip()
        if answer != "APPLY":
            print("Apply cancelled. No changes were made.")
            return 1

    try:
        backup_dir = create_backup_dir(plan.cfg)
    except OSError as exc:
        print(f"ERROR: could not create backup directory: {exc}", file=sys.stderr)
        return 1
    manifest: dict = {
        "version": SCRIPT_VERSION,
        "created_at": now_utc(),
        "config": str(expand_path(args.config)),
        "services": {
            role: {"mac": service.mac, "ip": service.ip}
            for role, service in plan.services.items()
        },
        "entries": [],
    }

    # Back up every target before writing anything.
    try:
        file_entries: list[dict] = []
        for index, file_plan in enumerate([fp for fp in plan.files if fp.updates], start=1):
            entry = backup_file_plan(backup_dir, file_plan, index)
            manifest["entries"].append(entry)
            file_entries.append(entry)
        workflow_entries: list[dict] = []
        for workflow in [wf for wf in plan.workflows if wf.updates]:
            entry = backup_workflow_plan(backup_dir, workflow)
            manifest["entries"].append(entry)
            workflow_entries.append(entry)
        write_manifest(backup_dir, manifest)
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: could not create backups; nothing was changed: {exc}", file=sys.stderr)
        return 1

    print(f"\nBackups written to {backup_dir}")

    applied: list[dict] = []
    content_checks: list[CheckResult] = []
    try:
        for file_plan in [fp for fp in plan.files if fp.updates]:
            atomic_write(file_plan.path, file_plan.updated_bytes, file_plan.mode)
            applied.append({"kind": "file", "plan": file_plan})
            verify_file_plan(file_plan)
            content_checks.append(
                CheckResult(
                    f"file {file_plan.display_path}",
                    "PASS",
                    f"{len(file_plan.updates)} field(s) updated and verified",
                )
            )
            print(f"  wrote {file_plan.display_path} ({len(file_plan.updates)} change(s))")

        if api is not None:
            for workflow in [wf for wf in plan.workflows if wf.updates]:
                api.put_workflow(workflow.workflow_id, workflow.updated)
                applied.append({"kind": "workflow", "plan": workflow})
                saved = api.get_workflow(workflow.workflow_id)
                verify_workflow_saved(workflow, saved)
                content_checks.append(
                    CheckResult(
                        f"workflow {workflow.key}",
                        "PASS",
                        f"{len(workflow.updates)} field(s) updated and verified",
                    )
                )
                print(
                    f"  updated workflow {workflow.key} ({workflow.workflow_id}) "
                    f"({len(workflow.updates)} change(s))"
                )
    except Exception as exc:  # noqa: BLE001 - roll back on any failure
        print(f"\nERROR during apply: {exc}", file=sys.stderr)
        print("Rolling back changes made in this run ...", file=sys.stderr)
        rollback_failures = 0
        for applied_entry in reversed(applied):
            try:
                if applied_entry["kind"] == "file":
                    file_plan = applied_entry["plan"]
                    atomic_write(file_plan.path, file_plan.original_bytes, file_plan.mode)
                    print(f"  rolled back file {file_plan.display_path}", file=sys.stderr)
                elif applied_entry["kind"] == "workflow" and api is not None:
                    workflow = applied_entry["plan"]
                    api.put_workflow(workflow.workflow_id, workflow.original)
                    restored = api.get_workflow(workflow.workflow_id)
                    before = leaf_values(workflow.original)
                    after = leaf_values(restored)
                    mismatches = [
                        path for path, value in before.items() if after.get(path) != value
                    ]
                    if restored.get("id") != workflow.workflow_id or mismatches:
                        raise ApplyError(
                            f"workflow {workflow.key} did not roll back cleanly"
                        )
                    print(f"  rolled back workflow {workflow.key}", file=sys.stderr)
            except Exception as rollback_exc:  # noqa: BLE001
                rollback_failures += 1
                print(
                    f"  FAILED to roll back {applied_entry.get('kind')}: {rollback_exc}",
                    file=sys.stderr,
                )
        if rollback_failures:
            print(
                f"\nAutomatic rollback had {rollback_failures} failure(s). "
                f"Restore manually from {backup_dir}",
                file=sys.stderr,
            )
            return 1
        print("\nAll changes from this run were rolled back.", file=sys.stderr)
        return 1

    service_checks: list[CheckResult] = []
    if not args.skip_workflows and api is not None:
        try:
            workflows = api.list_workflows()
        except ApiError as exc:
            service_checks.append(CheckResult("Shuffle API after apply", "FAIL", str(exc)))
        else:
            service_checks.append(
                CheckResult(
                    "Shuffle API after apply",
                    "PASS",
                    f"{len(workflows)} workflow(s) visible",
                )
            )
    creds = plan.splunk_creds or SplunkCreds()
    service_checks.extend(validate_splunk(plan.cfg, plan.services, creds))

    print_post_apply(plan, content_checks, service_checks)
    print(f"\nRollback command: {sys.argv[0]} --rollback {backup_dir}")
    return 0 if all(check.status != "FAIL" for check in content_checks) else 1


def list_backups(cfg: dict) -> int:
    root = expand_path(cfg.get("backup_dir") or DEFAULT_BACKUP_DIR)
    if not root.exists():
        print(f"No backups found at {root}")
        return 0
    entries = sorted(path for path in root.iterdir() if path.is_dir() and (path / "manifest.json").exists())
    if not entries:
        print(f"No backups found at {root}")
        return 0
    print(f"Backups in {root}:")
    for path in entries:
        try:
            manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            print(f"  {path.name}  (invalid manifest)")
            continue
        print(
            f"  {path.name}  {manifest.get('created_at', '?')}  "
            f"{len(manifest.get('entries') or [])} entr(y/ies)"
        )
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Discover the SOC lab Splunk/Shuffle VMs by MAC address, audit genuine endpoint "
            "references, and update only the host portion of those references. "
            "Dry-run is the default; pass --apply to write."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  update-lab-addresses.py                       # dry-run audit\n"
            "  update-lab-addresses.py --apply               # write after confirmation\n"
            "  update-lab-addresses.py --apply --yes         # write without prompting\n"
            "  update-lab-addresses.py --rollback latest     # restore the newest backup\n"
            "  update-lab-addresses.py --list-backups        # show available backups\n"
        ),
    )
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help="path to the JSON config")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="write changes (default is dry-run)")
    mode.add_argument("--dry-run", action="store_true", help="explicitly run without writing (default)")
    mode.add_argument("--rollback", metavar="BACKUP", help="restore a backup directory, or 'latest'")
    mode.add_argument("--list-backups", action="store_true", help="list available backups")
    parser.add_argument("--yes", action="store_true", help="do not prompt before applying or rolling back")
    parser.add_argument(
        "--skip-workflows",
        action="store_true",
        help="skip the Shuffle API workflow audit (config files are still audited)",
    )
    parser.add_argument(
        "--shuffle-api-key-file",
        help="read the Shuffle API key from this file instead of the environment/default path",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="never prompt for the Shuffle API key",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {SCRIPT_VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cfg = load_config(expand_path(args.config))
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.list_backups:
        return list_backups(cfg)

    if args.rollback:
        if args.rollback == "latest":
            root = expand_path(cfg.get("backup_dir") or DEFAULT_BACKUP_DIR)
            candidates = (
                sorted(
                    path
                    for path in root.iterdir()
                    if path.is_dir() and (path / "manifest.json").exists()
                )
                if root.exists()
                else []
            )
            if not candidates:
                print(f"ERROR: no backups found in {root}", file=sys.stderr)
                return 1
            manifest_path = candidates[-1] / "manifest.json"
        else:
            manifest_path = expand_path(args.rollback) / "manifest.json"
        return rollback_from_manifest(manifest_path, cfg, args)

    try:
        plan, api = build_plan(cfg, args)
    except (ConfigError, DiscoveryError, AuthError, ApiError, PlanError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print_plan(plan, args)

    if args.apply:
        return apply_plan(plan, api, args)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted. No changes were made.", file=sys.stderr)
        sys.exit(130)
