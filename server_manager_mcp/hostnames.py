"""Cross-platform local hostname manager (roshi.<service>.local) & hosts-file sync helper."""

from __future__ import annotations

import json
import os
import platform
import re
import socket
import struct
import sys
import threading
from pathlib import Path
from typing import Any, Callable

from .db import ServerManagerDB
from .platform_net import get_lan_ipv4_addresses, get_primary_lan_ipv4, is_admin_or_root, is_loopback_ip, is_private_lan_ip

MANAGED_START = "# >>> ROSHI SERVER MANAGER HOSTNAMES >>>"
MANAGED_END = "# <<< ROSHI SERVER MANAGER HOSTNAMES <<<"

# Canonical local hostnames for Roshi / TWiN MCPs (dynamically extended by plugin.json discovery)
CANONICAL_ROSHI_HOSTNAMES: dict[str, str] = {
    "roshi-speech-mcp": "roshi.speech.local",
    "roshi-model-manager-mcp": "roshi.models.local",
    "roshi-agent-board-mcp": "roshi.board.local",
    "roshi-recorder-mcp": "roshi.recorder.local",
    "roshi-signal-mcp": "roshi.signal.local",
    "roshi-google-chat-mcp": "roshi.chat.local",
    "roshi-google-messages-mcp": "roshi.messages.local",
    "roshi-server-manager-mcp": "roshi.servers.local",
    "roshi-transcription-mcp": "roshi.transcription.local",
    "roshi-diarization-mcp": "roshi.diarization.local",
    "roshi-one-legal-mcp": "roshi.onelegal.local",
    "roshi-environment-mcp": "roshi.env.local",
    "roshi-echoaction-mcp": "roshi.echoaction.local",
    "roshi-disk-space-mcp": "roshi.disk.local",
    "roshi-tyler-tech-mcp": "roshi.tyler.local",
    "roshi-truefiling-mcp": "roshi.truefiling.local",
    "roshi-ftr-mcp": "roshi.ftr.local",
    "roshi-chase-mcp": "roshi.chase.local",
    "roshi-google-music-mcp": "roshi.music.local",
    "roshi-cert-manager-mcp": "roshi.certs.local",
}

# Canonical sibling Roshi MCP daemons (server_id, display_name, hostname, default_port)
CANONICAL_ROSHI_SIBLINGS: tuple[tuple[str, str, str, int], ...] = (
    ("roshi-speech-mcp", "Roshi's Speech MCP", "roshi.speech.local", 8765),
    ("roshi-model-manager-mcp", "Roshi's Model Manager", "roshi.models.local", 8780),
    ("roshi-agent-board-mcp", "Roshi's Agent Board", "roshi.board.local", 8785),
    ("roshi-recorder-mcp", "Roshi's Recorder MCP", "roshi.recorder.local", 8786),
    ("roshi-signal-mcp", "Roshi's Signal MCP", "roshi.signal.local", 8787),
    ("roshi-google-chat-mcp", "Roshi's Google Chat MCP", "roshi.chat.local", 8788),
    ("roshi-google-messages-mcp", "Roshi's Google Messages MCP", "roshi.messages.local", 8789),
    ("roshi-transcription-mcp", "Roshi's Transcription MCP", "roshi.transcription.local", 8791),
    ("roshi-one-legal-mcp", "Roshi's One Legal MCP", "roshi.onelegal.local", 8794),
    ("roshi-environment-mcp", "Roshi's Environment Manager", "roshi.env.local", 8795),
    ("roshi-echoaction-mcp", "Roshi's EchoAction MCP", "roshi.echoaction.local", 8796),
    ("roshi-disk-space-mcp", "Roshi's Disk Space MCP", "roshi.disk.local", 8797),
    ("roshi-tyler-tech-mcp", "Roshi's Tyler Tech MCP", "roshi.tyler.local", 8798),
    ("roshi-truefiling-mcp", "Roshi's TrueFiling MCP", "roshi.truefiling.local", 8799),
    ("roshi-ftr-mcp", "Roshi's FTR MCP", "roshi.ftr.local", 8801),
    ("roshi-chase-mcp", "Roshi's Chase MCP", "roshi.chase.local", 8802),
    ("roshi-google-music-mcp", "Roshi's Google Music MCP", "roshi.music.local", 8803),
    ("roshi-cert-manager-mcp", "Roshi's Certificate Manager", "roshi.certs.local", 8804),
)

# Canonical daemon launch specs for on-demand socket activation when a PWA/browser visits https://roshi.<service>.local/
ROSHI_MCP_DAEMON_SPECS: dict[str, dict[str, Any]] = {
    "roshi-speech-mcp": {
        "name": "Roshi's Speech MCP",
        "hostname": "roshi.speech.local",
        "port": 8765,
        "health_path": "/health",
        "args": ["-m", "speech_mcp.cli", "serve", "--host", "127.0.0.1", "--port", "8765"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-model-manager-mcp": {
        "name": "Roshi's Model Manager MCP",
        "hostname": "roshi.models.local",
        "port": 8780,
        "health_path": "/api/v1/health",
        "args": ["-m", "model_manager_mcp.daemon"],
        "category": "ai",
        "avatar_preset": "ai-shrine",
        "auto_start": True,
    },
    "roshi-agent-board-mcp": {
        "name": "Roshi's Agent Board MCP",
        "hostname": "roshi.board.local",
        "port": 8785,
        "health_path": "/api/health",
        "args": ["run_cli.py", "daemon-run"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": True,
    },
    "roshi-recorder-mcp": {
        "name": "Roshi's Recorder MCP",
        "hostname": "roshi.recorder.local",
        "port": 8786,
        "health_path": "/api/v1/health",
        "args": ["-m", "recorder_mcp.cli", "hosting", "serve", "--port", "8786"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-signal-mcp": {
        "name": "Roshi's Signal MCP",
        "hostname": "roshi.signal.local",
        "port": 8787,
        "health_path": "/api/v1/health",
        "args": ["-m", "signal_mcp.cli", "hosting", "serve", "--port", "8787"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-google-chat-mcp": {
        "name": "Roshi's Google Chat MCP",
        "hostname": "roshi.chat.local",
        "port": 8788,
        "health_path": "/api/v1/health",
        "args": ["-m", "gchat_mcp.cli", "hosting", "serve", "--port", "8788"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-google-messages-mcp": {
        "name": "Roshi's Google Messages MCP",
        "hostname": "roshi.messages.local",
        "port": 8789,
        "health_path": "/api/v1/health",
        "args": ["-m", "gmessages_mcp.cli", "hosting", "serve", "--port", "8789"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-transcription-mcp": {
        "name": "Roshi's Transcription MCP",
        "hostname": "roshi.transcription.local",
        "port": 8791,
        "health_path": "/api/v1/health",
        "args": ["-m", "diarization_mcp.cli", "hosting", "serve", "--port", "8791"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-one-legal-mcp": {
        "name": "Roshi's One Legal MCP",
        "hostname": "roshi.onelegal.local",
        "port": 8794,
        "health_path": "/api/v1/health",
        "args": ["-m", "one_legal_mcp.cli", "dashboard", "--host", "127.0.0.1", "--port", "8794"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-environment-mcp": {
        "name": "Roshi's Environment MCP",
        "hostname": "roshi.env.local",
        "port": 8795,
        "health_path": "/api/v1/health",
        "args": ["run_cli.py", "daemon-run", "--host", "127.0.0.1", "--port", "8795"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": True,
    },
    "roshi-disk-space-mcp": {
        "name": "Roshi's Disk Space MCP",
        "hostname": "roshi.disk.local",
        "port": 8797,
        "health_path": "/api/v1/health",
        "args": ["run_cli.py", "serve", "--port", "8797"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-tyler-tech-mcp": {
        "name": "Roshi's Tyler Tech MCP",
        "hostname": "roshi.tyler.local",
        "port": 8798,
        "health_path": "/api/v1/health",
        "args": ["-m", "tyler_tech_mcp.cli", "dashboard", "--host", "127.0.0.1", "--port", "8798"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-truefiling-mcp": {
        "name": "Roshi's TrueFiling MCP",
        "hostname": "roshi.truefiling.local",
        "port": 8799,
        "health_path": "/api/v1/health",
        "args": ["-m", "truefiling_mcp.cli", "dashboard", "--port", "8799"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-chase-mcp": {
        "name": "Roshi's Chase MCP",
        "hostname": "roshi.chase.local",
        "port": 8802,
        "health_path": "/api/v1/health",
        "args": ["-m", "chase_mcp.cli", "dashboard", "--port", "8802"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
    "roshi-ftr-mcp": {
        "name": "Roshi's FTR MCP",
        "hostname": "roshi.ftr.local",
        "port": 8801,
        "health_path": "/api/v1/health",
        "args": ["-m", "ftr_mcp.cli", "dashboard", "--host", "127.0.0.1", "--port", "8801"],
        "category": "media",
        "avatar_preset": "media-wave",
        "auto_start": False,
    },
    "roshi-google-music-mcp": {
        "name": "Roshi's Google Music MCP",
        "hostname": "roshi.music.local",
        "port": 8803,
        "health_path": "/api/v1/health",
        "args": ["-m", "google_music_mcp.cli", "hosting", "serve", "--port", "8803"],
        "category": "media",
        "avatar_preset": "media-wave",
        "auto_start": False,
    },
    "roshi-cert-manager-mcp": {
        "name": "Roshi's Certificate Manager",
        "hostname": "roshi.certs.local",
        "port": 8804,
        "health_path": "/api/v1/health",
        "args": ["-m", "cert_manager_mcp.cli", "hosting", "serve", "--port", "8804"],
        "category": "mcp",
        "avatar_preset": "mcp-bridge",
        "auto_start": False,
    },
}


def discover_installed_roshi_plugins(plugins_root: Path | None = None) -> list[dict[str, Any]]:
    """Dynamically discover installed Roshi MCP plugins & their declared daemon hostnames/ports.

    Scans `~/.gemini/config/plugins/roshi-*/plugin.json` (or `ROSHI_PLUGINS_DIR`) so brand-new
    Roshi MCPs automatically receive TLS SANs, mDNS resolution, hosts-file sync, and reverse-proxy
    routes without hardcoding them in Server Manager.
    """
    if plugins_root is None:
        env_dir = (os.environ.get("ROSHI_PLUGINS_DIR") or "").strip()
        plugins_root = Path(env_dir) if env_dir else (Path.home() / ".gemini" / "config" / "plugins")
    if not plugins_root.is_dir():
        return []
    discovered: list[dict[str, Any]] = []
    for sub in sorted(plugins_root.iterdir()):
        if not sub.is_dir() or not sub.name.lower().startswith("roshi-"):
            continue
        manifest = sub / "plugin.json"
        if not manifest.is_file():
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        pid = str(data.get("name") or sub.name).strip().lower()
        display_name = str(data.get("displayName") or pid).strip()
        daemon = data.get("daemon") if isinstance(data.get("daemon"), dict) else {}
        raw_host = str(daemon.get("hostname") or data.get("canonical_url") or CANONICAL_ROSHI_HOSTNAMES.get(pid) or "").strip()
        hostname = normalize_local_hostname(raw_host, pid) if raw_host else slugify_hostname(pid)
        raw_port = daemon.get("port")
        port: int | None = None
        if raw_port is not None:
            try:
                port = int(raw_port)
            except (TypeError, ValueError):
                port = None
        discovered.append(
            {
                "server_id": pid,
                "name": display_name,
                "hostname": hostname,
                "port": port,
                "health_path": str(daemon.get("health_path") or "/api/v1/health"),
                "args": list(daemon.get("args") or []) if isinstance(daemon.get("args"), list) else [],
                "plugin_dir": str(sub),
            }
        )
    return discovered


def get_hosts_file_path() -> Path:
    if sys.platform == "win32":
        return Path(r"C:\Windows\System32\drivers\etc\hosts")
    return Path("/etc/hosts")


def slugify_hostname(name: str) -> str:
    """Derive a clean `roshi.<slug>.local` hostname from a server name or ID."""
    raw = (name or "").strip().lower()
    if raw in CANONICAL_ROSHI_HOSTNAMES:
        return CANONICAL_ROSHI_HOSTNAMES[raw]
    # Strip common prefixes/suffixes like roshi-, -mcp, roshi's
    cleaned = re.sub(r"^roshi['’]?s?\s+", "", raw)
    cleaned = re.sub(r"^roshi[-_\s]+", "", cleaned)
    cleaned = re.sub(r"[-_\s]+mcp$", "", cleaned)
    slug = re.sub(r"[^a-z0-9]+", "-", cleaned).strip("-") or "service"
    return f"roshi.{slug}.local"


def normalize_local_hostname(hostname: str | None, fallback_name: str = "") -> str:
    raw = (hostname or "").strip().lower()
    if not raw:
        return slugify_hostname(fallback_name) if fallback_name else ""
    raw = re.sub(r"^https?://", "", raw).split("/", 1)[0].split(":", 1)[0]
    raw = re.sub(r"[^a-z0-9.-]+", "", raw).strip(".")
    if not raw:
        return slugify_hostname(fallback_name) if fallback_name else ""
    if "." not in raw:
        return f"roshi.{raw}.local"
    return raw


def localhost_alias_for(hostname: str) -> str:
    """Return an RFC 6761 zero-admin `.localhost` alias (works in every browser with zero hosts edit)."""
    h = normalize_local_hostname(hostname)
    if not h:
        return ""
    if h.endswith(".local"):
        return h[: -len(".local")] + ".localhost"
    if h.endswith(".localhost"):
        return h
    return f"{h}.localhost"


def collect_hostname_routes(
    db: ServerManagerDB,
    daemon_port: int = 8790,
    port_80_active: bool = False,
    self_exposure: str = "local_only",
) -> list[dict[str, Any]]:
    """Return all registered local hostname routes (including Server Manager & all 10 sibling Roshi services)."""
    _ = port_80_active  # canonical route URLs always use https://<hostname>/
    routes: list[dict[str, Any]] = [
        {
            "server_id": "roshi-server-manager-mcp",
            "name": "Roshi's Server Manager",
            "hostname": "roshi.servers.local",
            "localhost_alias": "roshi.servers.localhost",
            "target_host": "127.0.0.1",
            "port": int(daemon_port),
            "expected_exposure": self_exposure or "local_only",
            "url": "https://roshi.servers.local/",
            "zero_config_url": "https://roshi.servers.localhost/",
            "builtin": True,
        }
    ]
    seen = {"roshi.servers.local"}
    for srv in db.list_servers():
        hn = normalize_local_hostname(srv.get("local_hostname"), srv.get("name", ""))
        if not hn or hn in seen:
            continue
        seen.add(hn)
        port = srv.get("port")
        routes.append(
            {
                "server_id": srv["server_id"],
                "name": srv["name"],
                "hostname": hn,
                "localhost_alias": localhost_alias_for(hn),
                "target_host": "127.0.0.1"
                if (srv.get("bind_host") in ("", "0.0.0.0", "::", "*", "localhost", "127.0.0.1"))
                else srv["bind_host"],
                "port": int(port) if port else None,
                "expected_exposure": srv.get("expected_exposure") or "local_only",
                "url": f"https://{hn}/" if port else "",
                "direct_url": f"https://{hn}/" if port else "",
                "zero_config_url": f"https://{localhost_alias_for(hn)}/" if port else "",
                "builtin": False,
            }
        )

    # Built-in fallback routes for all canonical sibling Roshi local daemons
    # so every canonical https://roshi.<service>.local/ works automatically!
    builtin_siblings = CANONICAL_ROSHI_SIBLINGS
    for sid, sname, shost, sport in builtin_siblings:
        if shost in seen:
            continue
        seen.add(shost)
        routes.append(
            {
                "server_id": sid,
                "name": sname,
                "hostname": shost,
                "localhost_alias": localhost_alias_for(shost),
                "target_host": "127.0.0.1",
                "port": sport,
                "expected_exposure": "local_only",
                "url": f"https://{shost}/",
                "direct_url": f"https://{shost}/",
                "zero_config_url": f"https://{localhost_alias_for(shost)}/",
                "builtin": False,
                "fallback_route": True,
            }
        )

    # Auto-discovered installed Roshi plugins (`~/.gemini/config/plugins/roshi-*/plugin.json`)
    for plug in discover_installed_roshi_plugins():
        phost = normalize_local_hostname(plug.get("hostname"), plug.get("server_id", ""))
        if not phost or phost in seen:
            continue
        seen.add(phost)
        pport = plug.get("port")
        routes.append(
            {
                "server_id": plug["server_id"],
                "name": plug["name"],
                "hostname": phost,
                "localhost_alias": localhost_alias_for(phost),
                "target_host": "127.0.0.1",
                "port": pport,
                "expected_exposure": "local_only",
                "url": f"https://{phost}/",
                "direct_url": f"https://{phost}/",
                "zero_config_url": f"https://{localhost_alias_for(phost)}/",
                "builtin": False,
                "discovered_plugin": True,
            }
        )
    return routes


# ── Zero-Admin Pure-Python mDNS Responder (RFC 6762, UDP 5353) ────────────────


def _encode_dns_name(name: str) -> bytes:
    parts = [p.encode("ascii") for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _parse_dns_questions(packet: bytes) -> list[tuple[str, int, int]]:
    """Parse DNS question section into [(qname_lower, qtype, qclass), ...]."""
    if len(packet) < 12:
        return []
    qdcount = struct.unpack("!H", packet[4:6])[0]
    offset = 12
    questions: list[tuple[str, int, int]] = []
    for _ in range(min(qdcount, 16)):
        labels: list[str] = []
        jumped = False
        orig_offset = offset
        hops = 0
        while offset < len(packet) and hops < 32:
            hops += 1
            length = packet[offset]
            if length == 0:
                offset += 1
                break
            if (length & 0xC0) == 0xC0:
                if offset + 1 >= len(packet):
                    return questions
                ptr = ((length & 0x3F) << 8) | packet[offset + 1]
                if not jumped:
                    orig_offset = offset + 2
                    jumped = True
                offset = ptr
            else:
                offset += 1
                if offset + length > len(packet):
                    return questions
                labels.append(packet[offset : offset + length].decode("ascii", errors="ignore"))
                offset += length
        if jumped:
            offset = orig_offset
        if offset + 4 > len(packet):
            break
        qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
        offset += 4
        qname = ".".join(labels).lower()
        if qname:
            questions.append((qname, qtype, qclass))
    return questions


def get_machine_mdns_slug() -> str:
    """Return clean RFC 1123/6762 lowercase machine prefix slug, e.g. `codex-prime`."""
    raw = (socket.gethostname() or "").strip().split(".", 1)[0]
    return re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")


def get_machine_mdns_hostnames() -> tuple[str, set[str]]:
    """Return `(primary_mdns, aliases)` for this host's machine name, e.g. `('codex-prime.local', {'codex-prime.local', 'codex_prime.local'})`."""
    raw = (socket.gethostname() or "").strip().split(".", 1)[0]
    slug = get_machine_mdns_slug()
    primary = f"{slug}.local" if slug else ""
    aliases: set[str] = set()
    if primary:
        aliases.add(primary)
    raw_low = raw.lower().strip(".")
    if raw_low:
        aliases.add(f"{raw_low}.local")
    return primary, aliases


def build_single_label_mdns_hostname(canonical_hostname: str, machine_slug: str | None = None) -> str:
    """Build single-label RFC 6762 mDNS hostname, e.g. `codex-prime-roshi-env.local`.

    Single-label `.local` names resolve natively via mDNS on Windows 10/11 (dnscache),
    iOS, macOS, Android 12+, and Linux Avahi with zero `hosts` file edits.
    """
    hn = (canonical_hostname or "").strip().lower().rstrip(".")
    slug = (machine_slug or get_machine_mdns_slug()).strip().lower().strip("-")
    if not hn:
        return f"{slug}.local" if slug else ""
    base = hn[:-6] if hn.endswith(".local") else hn
    base_slug = re.sub(r"[^a-z0-9-]+", "-", base).strip("-")
    if slug and base_slug and not base_slug.startswith(f"{slug}-"):
        label = f"{slug}-{base_slug}"
    else:
        label = base_slug or slug
    label = label[:63].strip("-")
    return f"{label}.local" if label else ""


def build_machine_prefixed_hostname(canonical_hostname: str, machine_slug: str | None = None) -> str:
    """Prefix a canonical `.local` hostname with the machine slug, e.g. `codex-prime.roshi.env.local`."""
    hn = (canonical_hostname or "").strip().lower().rstrip(".")
    slug = (machine_slug or get_machine_mdns_slug()).strip().lower().strip(".")
    if not hn:
        return f"{slug}.local" if slug else ""
    if not slug or hn.startswith(f"{slug}."):
        return hn
    return f"{slug}.{hn}"


def strip_machine_hostname_prefix(host: str) -> str:
    """Normalize `<machine>-roshi-<svc>.local` or `<machine>.roshi.<svc>.local` back to `roshi.<svc>.local`."""
    h = (host or "").strip().lower().split(":", 1)[0].rstrip(".")
    if not h:
        return ""
    slug = get_machine_mdns_slug()
    raw_low = (socket.gethostname() or "").strip().split(".", 1)[0].lower().strip(".")
    for pref in (slug, raw_low):
        if not pref:
            continue
        # 1. Single-label mDNS form: `<machine>-roshi-<svc>.local` -> `roshi.<svc>.local`
        if h.startswith(f"{pref}-roshi-") and h.endswith(".local"):
            svc = h[len(f"{pref}-roshi-") : -len(".local")].strip("-")
            if svc:
                return f"roshi.{svc}.local"
        # 2. Multi-label dotted form: `<machine>.roshi.<svc>.local` -> `roshi.<svc>.local`
        if h.startswith(f"{pref}.") and len(h) > len(pref) + 1:
            candidate = h[len(pref) + 1 :]
            if "." in candidate:
                return candidate
    return h


def build_mdns_a_response(
    qname: str,
    ip_v4: str = "127.0.0.1",
    ttl: int = 120,
    tx_id: int = 0,
    *,
    legacy_question: tuple[str, int, int] | None = None,
    cache_flush: bool = True,
) -> bytes:
    """Build a minimal RFC 6762 mDNS A-record response packet mapping qname -> ip_v4."""
    q_bytes = b""
    qdcount = 0
    if legacy_question is not None:
        lq_name, lq_type, lq_class = legacy_question
        q_bytes = _encode_dns_name(lq_name) + struct.pack("!HH", lq_type, lq_class & 0x7FFF)
        qdcount = 1
    # Header: ID, Flags (0x8400 = standard response, authoritative), QDCOUNT, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x8400, qdcount, 1, 0, 0)
    # Answer: Name, Type=A (1), Class=IN|cache-flush (0x8001) or IN (0x0001), TTL, RDLENGTH=4, IPv4 bytes
    rdata = socket.inet_aton(ip_v4)
    rr_class = 0x8001 if cache_flush else 0x0001
    answer = _encode_dns_name(qname) + struct.pack("!HHIH", 1, rr_class, int(ttl), len(rdata)) + rdata
    return header + q_bytes + answer


class MDNSResponder:
    """Zero-admin cross-platform mDNS responder on UDP 5353.

    Answers `roshi.*.local` with `127.0.0.1` for loopback queries, and answers
    with this machine's primary private LAN IPv4 address for LAN queries when
    the target service has `expected_exposure == 'intranet'`.
    """

    MDNS_ADDR = "224.0.0.251"
    MDNS_PORT = 5353

    def __init__(
        self,
        get_hostnames_fn: Callable[[], set[str]],
        get_intranet_hostnames_fn: Callable[[], set[str]] | None = None,
        get_lan_ip_fn: Callable[[], str | None] | None = None,
    ) -> None:
        self._get_hostnames = get_hostnames_fn
        self._get_intranet_hostnames = get_intranet_hostnames_fn
        self._get_lan_ip = get_lan_ip_fn or get_primary_lan_ipv4
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self.active = False
        self.error = ""

    def resolve_answer_ip(self, qname: str, sender_ip: str) -> str | None:
        """Return the IPv4 answer for an mDNS query from sender_ip, or None to ignore."""
        clean_name = (qname or "").strip().lower().rstrip(".")
        if not clean_name:
            return None
        if is_loopback_ip(sender_ip):
            known = {h.strip().lower().rstrip(".") for h in self._get_hostnames()}
            return "127.0.0.1" if clean_name in known else None
        if is_private_lan_ip(sender_ip):
            if self._get_intranet_hostnames is None:
                return None
            intranet_hosts = {h.strip().lower().rstrip(".") for h in self._get_intranet_hostnames()}
            if clean_name not in intranet_hosts:
                return None
            lan_ip = self._get_lan_ip()
            if lan_ip and is_private_lan_ip(lan_ip):
                return lan_ip
            return None
        return None

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return self.active
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            sock.bind(("", self.MDNS_PORT))
            joined = False
            for iface in ["0.0.0.0", *get_lan_ipv4_addresses()]:
                try:
                    mreq = struct.pack("=4s4s", socket.inet_aton(self.MDNS_ADDR), socket.inet_aton(iface))
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                    joined = True
                except OSError:
                    continue
            if not joined:
                raise OSError("Failed to join mDNS multicast group 224.0.0.251")
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            except OSError:
                pass
            sock.settimeout(1.0)
        except OSError as exc:
            self.error = str(exc)
            self.active = False
            try:
                sock.close()
            except Exception:
                pass
            return False

        self._sock = sock
        self.active = True
        self._thread = threading.Thread(target=self._serve_loop, daemon=True, name="rsm-mdns")
        self._thread.start()
        self.announce_machine()
        return True

    def announce_machine(self) -> None:
        """Send an unsolicited RFC 6762 A-record announcement for `<machine-name>.local` on active LAN interfaces."""
        primary_mdns, _aliases = get_machine_mdns_hostnames()
        if primary_mdns:
            self.announce_hostnames([primary_mdns])

    def announce_hostnames(self, hostnames: list[str] | set[str]) -> int:
        """Send unsolicited RFC 6762 A-record announcements for one or more `.local` hostnames on active LAN interfaces."""
        if not self._sock:
            return 0
        lan_ip = self._get_lan_ip()
        if not lan_ip or not is_private_lan_ip(lan_ip):
            return 0
        clean_hosts = sorted({(h or "").strip().lower().rstrip(".") for h in hostnames if (h or "").strip().lower().rstrip(".").endswith(".local")})
        if not clean_hosts:
            return 0
        sent = 0
        ifaces = get_lan_ipv4_addresses() or ["0.0.0.0"]
        for hn in clean_hosts:
            pkt = build_mdns_a_response(hn, lan_ip, ttl=120, tx_id=0, cache_flush=True)
            for iface in ifaces:
                try:
                    if iface != "0.0.0.0":
                        self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(iface))
                    self._sock.sendto(pkt, (self.MDNS_ADDR, self.MDNS_PORT))
                    sent += 1
                except OSError:
                    continue
        return sent

    def refresh_multicast_membership(self) -> list[str]:
        """Ensure all currently active LAN IPv4 interfaces are joined to the 224.0.0.251 mDNS multicast group."""
        if not self._sock:
            return []
        joined_ifaces: list[str] = []
        for iface in ["0.0.0.0", *get_lan_ipv4_addresses()]:
            try:
                mreq = struct.pack("=4s4s", socket.inet_aton(self.MDNS_ADDR), socket.inet_aton(iface))
                self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                joined_ifaces.append(iface)
            except OSError:
                continue
        return joined_ifaces

    def stop(self) -> None:
        self._stop.set()
        self.active = False
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            flags = struct.unpack("!H", data[2:4])[0]
            # Ignore responses (QR bit set)
            if flags & 0x8000:
                continue
            tx_id = struct.unpack("!H", data[0:2])[0]
            questions = _parse_dns_questions(data)
            if not questions:
                continue
            sender_ip = addr[0] if addr else ""
            for qname, qtype, qclass in questions:
                # Match A (1) or ANY (255) queries for our registered .local hostnames
                if qtype not in (1, 255):
                    continue
                answer_ip = self.resolve_answer_ip(qname, sender_ip)
                if not answer_ip:
                    continue
                resp = build_mdns_a_response(qname, answer_ip, ttl=120, tx_id=0, cache_flush=True)
                try:
                    # RFC 6762 §6.7 legacy unicast query (non-5353 source port) -> echo TXID & Question, TTL=10, no cache-flush
                    if addr[1] != self.MDNS_PORT:
                        resp_legacy = build_mdns_a_response(
                            qname,
                            answer_ip,
                            ttl=10,
                            tx_id=tx_id,
                            legacy_question=(qname, qtype, qclass),
                            cache_flush=False,
                        )
                        self._sock.sendto(resp_legacy, addr)
                    elif qclass & 0x8000:
                        self._sock.sendto(resp, addr)
                    self._sock.sendto(resp, (self.MDNS_ADDR, self.MDNS_PORT))
                except OSError:
                    pass


def render_hosts_block(routes: list[dict[str, Any]]) -> str:
    lines = [MANAGED_START]
    ordered: list[str] = []
    seen: set[str] = set()
    for r in routes:
        hn = (r.get("hostname") or "").strip().lower()
        if hn and hn not in seen:
            seen.add(hn)
            ordered.append(hn)
    # Always include every canonical Roshi ecosystem `.local` hostname so one hosts sync covers the entire suite
    for hn in CANONICAL_ROSHI_HOSTNAMES.values():
        if hn not in seen:
            seen.add(hn)
            ordered.append(hn)
    for hn in ordered:
        lines.append(f"127.0.0.1 {hn}")
    lines.append(MANAGED_END)
    return "\n".join(lines) + "\n"


def get_hosts_sync_status(
    db: ServerManagerDB,
    daemon_port: int = 8790,
    *,
    mdns_active: bool = False,
    port_80_active: bool = False,
    self_exposure: str = "local_only",
) -> dict[str, Any]:
    routes = collect_hostname_routes(
        db,
        daemon_port=daemon_port,
        port_80_active=port_80_active,
        self_exposure=self_exposure,
    )
    hosts_path = get_hosts_file_path()
    desired = {r["hostname"] for r in routes if r.get("hostname")} | set(CANONICAL_ROSHI_HOSTNAMES.values())
    present: set[str] = set()
    try:
        content = hosts_path.read_text(encoding="utf-8", errors="ignore")
        for hn in desired:
            if re.search(rf"(?m)^\s*(?:127\.0\.0\.1|::1)\s+.*\b{re.escape(hn)}\b", content):
                present.add(hn)
    except Exception:
        content = ""

    missing = sorted(desired - present)
    return {
        "os": platform.system(),
        "hosts_path": str(hosts_path),
        "admin_or_root": is_admin_or_root(),
        "mdns_active": mdns_active,
        "port_80_active": port_80_active,
        "synced": len(missing) == 0,
        "synced_count": len(present),
        "missing_hostnames": missing,
        "routes": routes,
        "hosts_block": render_hosts_block(routes),
    }


def sync_hosts_file(db: ServerManagerDB, daemon_port: int = 8790, dry_run: bool = False) -> dict[str, Any]:
    """Write the managed `roshi.*.local` entries into the OS hosts file (cross-platform, elevation-aware)."""
    status = get_hosts_sync_status(db, daemon_port=daemon_port)
    block = status["hosts_block"]
    hosts_path = Path(status["hosts_path"])

    if dry_run:
        return {"status": "dry_run", **status}

    if not is_admin_or_root():
        if sys.platform == "win32":
            cmd_hint = (
                f"Run PowerShell as Administrator and append the managed block to {hosts_path}"
            )
        else:
            cmd_hint = f"sudo tee -a {hosts_path} <<'EOF'\n{block}EOF"
        return {
            "status": "elevation_required",
            "message": f"Updating {hosts_path} requires Administrator/sudo privileges. Zero-config *.localhost URLs already work without elevation!",
            "command_hint": cmd_hint,
            **status,
        }

    existing = hosts_path.read_text(encoding="utf-8", errors="ignore") if hosts_path.exists() else ""
    pattern = re.compile(rf"{re.escape(MANAGED_START)}.*?{re.escape(MANAGED_END)}\r?\n?", re.DOTALL)
    if pattern.search(existing):
        new_text = pattern.sub(block, existing)
    else:
        sep = "" if (not existing or existing.endswith("\n")) else "\n"
        new_text = existing + sep + "\n" + block

    hosts_path.write_text(new_text, encoding="utf-8")
    return {"status": "synced", **get_hosts_sync_status(db, daemon_port=daemon_port)}
