"""Always-on cross-platform Supervisor Daemon: HTTP + SSE API, live dashboard, continuous port/traffic/threat monitor."""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import platform
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import psutil

from .avatars import get_preset_asset, list_avatar_presets, save_uploaded_avatar
from .browser_profiles import (
    launch_browser_with_profile,
    list_all_browser_profiles_summary,
    remove_account_profile_mapping,
    resolve_profile_for_account,
    save_account_profile_mapping,
)
from .config import ServerManagerConfig, ensure_daemon_token, load_config, mask_token, save_hosting_settings, save_settings
from .dashboard import DASHBOARD_HTML
from .db import ServerManagerDB
from .desktop_app import (
    APP_DESCRIPTION,
    APP_NAME,
    APP_SHORT_NAME,
    CANONICAL_HOSTNAME,
    SERVICE_WORKER_JS,
    build_manifest_json,
    dismiss_app_install_prompt,
    get_app_install_status,
    install_local_desktop_app,
    is_loopback_request,
    open_dashboard_window,
)
from .hostnames import (
    CANONICAL_ROSHI_HOSTNAMES,
    MDNSResponder,
    build_machine_prefixed_hostname,
    build_single_label_mdns_hostname,
    collect_hostname_routes,
    get_hosts_sync_status,
    get_machine_mdns_hostnames,
    get_machine_mdns_slug,
    normalize_local_hostname,
    strip_machine_hostname_prefix,
    sync_hosts_file,
)
from .installer import run_ecosystem_install
from .tls import (
    DynamicSNIManager,
    add_custom_domain,
    audit_trust_stores,
    build_client_ssl_context,
    build_ios_mobileconfig,
    build_ssl_context,
    ensure_roshi_tls_certs,
    export_ca_sync_bundle,
    get_ca_cert_fingerprint_sha256,
    get_ca_trust_status,
    import_ca_sync_bundle,
    inspect_tls_certificates,
    install_ca_trust,
    issue_service_certificate,
    list_issued_service_certificates,
    load_custom_domains,
    remove_custom_domain,
    render_trust_bootstrap_html,
)
from .keisaku import (
    find_app_mode_browser,
    get_roshi_speech_status,
    notify_roshi_speech,
    render_keisaku_standalone_html,
    resolve_threat_alert,
    trigger_blatant_alert,
)
from .platform_net import (
    detect_firewall_backend,
    get_desktop_session_info,
    get_lan_ipv4_addresses,
    get_os_notification_status,
    get_primary_lan_ipv4,
    install_os_autostart,
    is_admin_or_root,
    is_loopback_ip,
    is_private_lan_ip,
    remove_os_autostart,
)
from .scanner import scan_listening_ports
from .supervisor import ServerSupervisor
from .threat_detector import ThreatDetector
from .traffic import NetworkTrafficMonitor
from .twin_bridge import TwinBridgeHub, ensure_native_messaging_registered

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"


class DaemonCore:
    """Shared state and continuous background monitor for Roshi's Server Manager."""

    def __init__(self, cfg: ServerManagerConfig) -> None:
        self.cfg = cfg
        self.cfg.ensure_dirs()
        self.db = ServerManagerDB(cfg.db_path)
        self.supervisor = ServerSupervisor(cfg, self.db)
        self.traffic = NetworkTrafficMonitor(self.db)
        self.detector = ThreatDetector(cfg, self.db)
        self.twin_bridge = TwinBridgeHub(daemon_port=cfg.daemon_port)

        self._lock = threading.RLock()
        self._wake_locks: dict[str, threading.Lock] = {}
        self._wake_last_spawn: dict[str, float] = {}
        self._stop_event = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        self._last_scan: dict[str, Any] = {}
        self._last_traffic: dict[str, Any] = {}
        self._state_version = 0
        self._state_cond = threading.Condition()
        self.mdns = MDNSResponder(
            self._get_local_mdns_hostnames,
            get_intranet_hostnames_fn=self._get_intranet_mdns_hostnames,
            get_lan_ip_fn=get_primary_lan_ipv4,
        )
        self.port_80_active = False
        self.port_443_active = False
        self.sni_manager: DynamicSNIManager | None = None
        self._last_cert_reconcile_ts: float = 0.0
        self._last_known_lan_ips: tuple[str, ...] = ()

    def _get_local_mdns_hostnames(self) -> set[str]:
        routes = collect_hostname_routes(
            self.db,
            daemon_port=self.cfg.daemon_port,
            port_80_active=self.port_80_active,
            self_exposure=self.cfg.hosting_mode,
        )
        names: set[str] = set()
        for r in routes:
            hn = (r.get("hostname") or "").strip().lower()
            if hn.endswith(".local"):
                names.add(hn)
                for cand in (build_single_label_mdns_hostname(hn), build_machine_prefixed_hostname(hn)):
                    if cand:
                        names.add(cand)
        for hn in CANONICAL_ROSHI_HOSTNAMES.values():
            low = hn.strip().lower()
            if low.endswith(".local"):
                names.add(low)
                for cand in (build_single_label_mdns_hostname(low), build_machine_prefixed_hostname(low)):
                    if cand:
                        names.add(cand)
        for dom in load_custom_domains(self.cfg):
            low = dom.strip().lower()
            if low.endswith(".local") and not low.startswith("*."):
                names.add(low)
                for cand in (build_single_label_mdns_hostname(low), build_machine_prefixed_hostname(low)):
                    if cand:
                        names.add(cand)
        _primary, machine_aliases = get_machine_mdns_hostnames()
        names.update(machine_aliases)
        return names

    def _get_intranet_mdns_hostnames(self) -> set[str]:
        routes = collect_hostname_routes(
            self.db,
            daemon_port=self.cfg.daemon_port,
            port_80_active=self.port_80_active,
            self_exposure=self.cfg.hosting_mode,
        )
        names: set[str] = set()
        for r in routes:
            hn = (r.get("hostname") or "").strip().lower()
            if hn.endswith(".local") and r.get("expected_exposure") in ("intranet", "exposed_internet"):
                names.add(hn)
                for cand in (build_single_label_mdns_hostname(hn), build_machine_prefixed_hostname(hn)):
                    if cand:
                        names.add(cand)
        # Always advertise this machine's `<machine-name>.local` mDNS name to LAN devices
        _primary, machine_aliases = get_machine_mdns_hostnames()
        names.update(machine_aliases)
        return names

    def get_hosting_status(self) -> dict[str, Any]:
        """Return safe, secret-free hosting & intranet access info for Server Manager itself."""
        mode = self.cfg.hosting_mode if self.cfg.hosting_mode in ("local_only", "intranet") else "local_only"
        lan_ips = get_lan_ipv4_addresses()
        primary_lan_ip = lan_ips[0] if lan_ips else None
        machine_mdns = build_single_label_mdns_hostname(CANONICAL_HOSTNAME)
        mdns_url = (
            f"http://{machine_mdns}/"
            if (machine_mdns and self.port_80_active)
            else (f"http://{machine_mdns}:{self.cfg.daemon_port}/" if machine_mdns else "")
        )
        intranet_urls: list[str] = []
        if mode == "intranet":
            if mdns_url:
                intranet_urls.append(mdns_url)
            for ip in lan_ips:
                intranet_urls.append(f"http://{ip}:{self.cfg.daemon_port}/")
                if self.port_443_active:
                    intranet_urls.append(f"https://{ip}/")
            intranet_urls.append(self.cfg.dashboard_url)

        auth_required = bool(self.cfg.require_auth or mode == "intranet")
        if mode == "intranet":
            ip_note = f" (or http://{primary_lan_ip}:{self.cfg.daemon_port}/)" if primary_lan_ip else ""
            connect_instructions = (
                f"Server Manager Intranet (LAN) mode is enabled. Access from another device on the same private LAN at "
                f"{self.cfg.dashboard_url}{ip_note} using header 'Authorization: Bearer <token>' "
                f"(token stored with 0600 permissions in {self.cfg.settings_path}). "
                f"Install the Roshi Local Root CA ({self.cfg.daemon_base_url}/api/v1/tls/ca.crt) for trusted HTTPS."
            )
        else:
            connect_instructions = (
                f"Server Manager is in Local Only mode (loopback). Access locally at {self.cfg.dashboard_url}. "
                "Enable Intranet mode to access Server Manager from other devices on your private LAN with Bearer auth."
            )

        return {
            "service": "roshi-server-manager-mcp",
            "mode": mode,
            "exposure": mode,
            "bind_host": self.cfg.daemon_host,
            "port": self.cfg.daemon_port,
            "canonical_url": self.cfg.dashboard_url,
            "zero_config_url": "https://roshi.servers.localhost/",
            "mdns_hostname": machine_mdns,
            "mdns_url": mdns_url,
            "lan_ips": lan_ips,
            "primary_lan_ip": primary_lan_ip,
            "intranet_urls": intranet_urls,
            "auth_required": auth_required,
            "token_configured": bool(self.cfg.daemon_token),
            "token_preview": mask_token(self.cfg.daemon_token),
            "token_path": str(self.cfg.settings_path),
            "port_443_active": self.port_443_active,
            "mdns_active": self.mdns.active,
            "connect_instructions": connect_instructions,
        }

    def set_hosting_mode(
        self,
        mode: str | None = None,
        *,
        require_auth: bool = True,
        rotate_token: bool = False,
    ) -> dict[str, Any]:
        """Switch Server Manager between local_only and intranet (auto-generating a 0600 Bearer token) or rotate token."""
        target_mode: str | None = None
        if mode is not None and str(mode).strip() != "":
            raw = str(mode).strip().lower()
            if raw in ("local", "local_only", "loopback"):
                target_mode = "local_only"
            elif raw in ("intranet", "lan"):
                target_mode = "intranet"
            else:
                raise ValueError("Invalid hosting mode. Expected 'local_only' or 'intranet'.")

        rotated = False
        if rotate_token:
            ensure_daemon_token(self.cfg, rotate=True)
            rotated = True

        if target_mode == "intranet":
            # Mandatory Bearer token by default when enabling intranet hosting
            if require_auth and not self.cfg.daemon_token:
                ensure_daemon_token(self.cfg, rotate=False)
            save_hosting_settings(
                self.cfg,
                hosting_mode="intranet",
                daemon_host="0.0.0.0",
                require_auth=bool(require_auth),
                daemon_token=self.cfg.daemon_token,
            )
            self.db.add_event(
                "hosting_mode_changed",
                "Server Manager hosting switched to INTRANET (LAN) with Bearer auth enabled.",
                severity="warn",
                payload={"mode": "intranet", "require_auth": bool(require_auth)},
            )
        elif target_mode == "local_only":
            save_hosting_settings(
                self.cfg,
                hosting_mode="local_only",
                daemon_host="127.0.0.1",
                require_auth=False,
            )
            self.db.add_event(
                "hosting_mode_changed",
                "Server Manager hosting switched to LOCAL ONLY (127.0.0.1).",
                severity="info",
                payload={"mode": "local_only"},
            )
        elif rotated:
            self.db.add_event(
                "hosting_token_rotated",
                "Rotated Server Manager Bearer token (saved with 0600 permissions).",
                severity="info",
            )

        self.reconcile_certificates(force=False, reason=f"hosting_{target_mode or 'updated'}", announce_mdns=True)
        self.notify_state_changed()
        return {"status": "ok", "rotated": rotated, **self.get_hosting_status()}

    def _get_all_tls_hostnames(self) -> list[str]:
        routes = collect_hostname_routes(self.db, daemon_port=self.cfg.daemon_port, port_80_active=self.port_80_active)
        out: list[str] = []
        seen: set[str] = set()

        def _add(h: str) -> None:
            v = (h or "").strip().lower()
            if v and v not in seen:
                seen.add(v)
                out.append(v)

        for r in routes:
            if r.get("hostname"):
                _add(r["hostname"])
                _add(build_single_label_mdns_hostname(r["hostname"]))
                _add(build_machine_prefixed_hostname(r["hostname"]))
            if r.get("localhost_alias"):
                _add(r["localhost_alias"])
        for hn in CANONICAL_ROSHI_HOSTNAMES.values():
            _add(hn)
            _add(build_single_label_mdns_hostname(hn))
            _add(build_machine_prefixed_hostname(hn))
        for dom in load_custom_domains(self.cfg):
            _add(dom)
            if dom.endswith(".local") and not dom.startswith("*."):
                _add(build_single_label_mdns_hostname(dom))
                _add(build_machine_prefixed_hostname(dom))
        primary_m, _ = get_machine_mdns_hostnames()
        if primary_m:
            _add(primary_m)
        return out

    def _get_tls_extra_ips(self) -> list[str]:
        """Return active private LAN IPv4 addresses so HTTPS certs always cover local LAN interfaces."""
        try:
            return list(get_lan_ipv4_addresses())
        except Exception:
            return []

    def _is_allowed_sni_hostname(self, hostname: str) -> bool:
        """Return True if an incoming SNI hostname belongs to Roshi's local ecosystem or registered/custom domains."""
        hn = (hostname or "").strip().lower().rstrip(".")
        if not hn:
            return False
        known = {h.lower() for h in self._get_all_tls_hostnames()}
        if hn in known:
            return True
        stripped = strip_machine_hostname_prefix(hn)
        if stripped and stripped in known:
            return True
        if hn.endswith(".localhost") and (hn[:-10] + ".local") in known:
            return True
        # Allow any roshi.<slug>.local or <machine>-roshi-<slug>.local pattern
        slug = get_machine_mdns_slug()
        if hn.startswith("roshi.") and (hn.endswith(".local") or hn.endswith(".localhost")):
            return True
        if slug and hn.startswith(f"{slug}-roshi-") and hn.endswith(".local"):
            return True
        if slug and hn.startswith(f"{slug}.roshi.") and hn.endswith(".local"):
            return True
        return False

    def _record_cert_reload_event(self, res: dict[str, Any]) -> None:
        try:
            reason = str(res.get("reload_reason") or res.get("reason") or "reconcile")
            serial = str(res.get("live_serial_hex") or (res.get("leaf") or {}).get("serial_hex") or "")
            dns_cnt = len(res.get("dns_sans") or [])
            ip_cnt = len(res.get("ip_sans") or [])
            self.db.add_event(
                "tls_cert_reloaded",
                f"TLS certificate reconciled & hot-reloaded ({reason}): {dns_cnt} DNS SANs, {ip_cnt} IP SANs (serial {serial[:12]}).",
                severity="info",
                payload={
                    "reason": reason,
                    "serial_hex": serial,
                    "dns_san_count": dns_cnt,
                    "ip_san_count": ip_cnt,
                    "hot_reloaded": bool(res.get("hot_reloaded")),
                },
            )
        except Exception:
            pass

    def reconcile_certificates(
        self,
        *,
        force: bool = False,
        force_ca: bool = False,
        extra_hostnames: list[str] | None = None,
        reason: str = "reconcile",
        announce_mdns: bool = True,
    ) -> dict[str, Any]:
        """Ensure TLS certs match all registered MCPs, plugins, mDNS aliases, custom domains & LAN IPs, and hot-reload Port 443."""
        self._last_cert_reconcile_ts = time.monotonic()
        self._last_known_lan_ips = tuple(sorted(self._get_tls_extra_ips()))
        if self.sni_manager is not None:
            res = self.sni_manager.reload(
                extra_hostnames=extra_hostnames,
                force=force,
                force_ca=force_ca,
                reason=reason,
            )
        else:
            hostnames = self._get_all_tls_hostnames()
            if extra_hostnames:
                hostnames.extend(extra_hostnames)
            res = ensure_roshi_tls_certs(
                self.cfg,
                hostnames,
                extra_ips=self._get_tls_extra_ips(),
                force_regenerate_leaf=force,
                force_regenerate_ca=force_ca,
                preserve_existing_ips=False,
            )
            res["hot_reloaded"] = False
            res["reload_reason"] = reason
            if res.get("regenerated"):
                self._record_cert_reload_event(res)

        mdns_announced = 0
        if announce_mdns and self.mdns.active:
            try:
                self.mdns.refresh_multicast_membership()
                mdns_announced = self.mdns.announce_hostnames(self._get_intranet_mdns_hostnames())
            except Exception:
                mdns_announced = 0
        res["mdns_announced_packets"] = mdns_announced
        return res

    def get_certificates_status(self) -> dict[str, Any]:
        """Return full parsed certificate, SAN drift, live Port-443 reload, and custom-domain status."""
        return inspect_tls_certificates(
            self.cfg,
            self._get_all_tls_hostnames(),
            desired_extra_ips=self._get_tls_extra_ips(),
            port_443_active=self.port_443_active,
            sni_manager=self.sni_manager,
        )

    def run_cycle(self, force_refresh_network: bool = False, emit_popups: bool = True) -> dict[str, Any]:
        self.supervisor.tick_managed_servers()
        # Periodic / LAN-IP-change auto-reconcile of TLS SANs, expiry renewal, and mDNS announcements
        try:
            now_mono = time.monotonic()
            cur_lan_ips = tuple(sorted(self._get_tls_extra_ips()))
            lan_changed = bool(self._last_known_lan_ips and cur_lan_ips != self._last_known_lan_ips)
            if lan_changed or (now_mono - self._last_cert_reconcile_ts) >= 60.0:
                self.reconcile_certificates(
                    force=False,
                    reason="lan_ip_changed" if lan_changed else "periodic_watch",
                    announce_mdns=lan_changed,
                )
        except Exception:
            pass
        scan = scan_listening_ports(
            self.db,
            include_upnp=self.cfg.check_upnp,
            include_firewall=self.cfg.check_firewall,
            force_refresh_network=force_refresh_network,
        )
        traffic = self.traffic.snapshot(live_listeners=scan.get("listeners"))
        new_alerts: list[dict[str, Any]] = []
        if self.cfg.keisaku_enabled:
            new_alerts = self.detector.evaluate(scan, traffic)

        with self._lock:
            self._last_scan = scan
            self._last_traffic = traffic

        if self.cfg.keisaku_enabled and emit_popups and new_alerts:
            for al in new_alerts:
                try:
                    trigger_blatant_alert(self.cfg, self.db, al)
                except Exception:
                    pass

        self.notify_state_changed()
        return {"scan": scan, "traffic": traffic, "new_alerts": new_alerts}

    def set_keisaku_enabled(self, enabled: bool) -> dict[str, Any]:
        """Enable or disable Roshi's Watch (Keisaku) security monitoring & popups."""
        flag = bool(enabled)
        save_settings(self.cfg, {"keisaku_enabled": flag})
        self.db.add_event(
            "keisaku_toggled",
            f"Roshi's Watch (Keisaku) security monitoring turned {'ON' if flag else 'OFF'}.",
            severity="info",
            payload={"keisaku_enabled": flag},
        )
        self.notify_state_changed()
        return {
            "status": "ok",
            "keisaku_enabled": bool(self.cfg.keisaku_enabled),
            "config": self.cfg.to_safe_dict(),
        }

    def notify_state_changed(self) -> None:
        with self._state_cond:
            self._state_version += 1
            self._state_cond.notify_all()

    def _ensure_core_boot_quartet_registered(self) -> None:
        """Self-healing startup check: ensure OS boot autostart for Server Manager and auto_start=True
        for every installed Core Boot Quartet MCP (Environment, Model Manager, Agent Board).
        """
        if os.environ.get("ROSHI_DISABLE_AUTOSTART", "").strip().lower() in ("1", "true", "yes"):
            return
        if os.environ.get("CI", "").strip().lower() in ("1", "true", "yes") or os.environ.get("PYTEST_CURRENT_TEST"):
            return

        # 1. Self-heal Server Manager's own OS login autostart entry if missing or unbranded
        try:
            from .platform_net import install_os_autostart

            preview = install_os_autostart(self.cfg, dry_run=True)
            target = Path(preview.get("target", ""))
            expected = preview.get("content", "")
            needs_install = (not target.exists()) or (
                expected and target.read_text(encoding="utf-8", errors="replace").strip() != expected.strip()
            )
            if needs_install:
                install_os_autostart(self.cfg, dry_run=False)
        except Exception:
            pass

        # 2. Ensure every installed Core Boot Quartet sibling is registered with branded launcher + auto_start=True
        try:
            from .process_identity import compact_launcher_env, ensure_branded_launcher

            plugins_dir = Path.home() / ".gemini" / "config" / "plugins"
            quartet_specs = (
                {
                    "server_id": "roshi-environment-mcp",
                    "name": "Roshi's Environment MCP",
                    "blurb": "Unified Roshi MCP Marketplace, system tracker, Boss of the Model Work Day, and multi-host plugin installer.",
                    "local_hostname": "roshi.env.local",
                    "port": 8795,
                    "health_url": "https://roshi.env.local/api/v1/health",
                    "args": ["run_cli.py", "daemon-run", "--host", "127.0.0.1", "--port", "8795"],
                    "category": "mcp",
                    "avatar_preset": "mcp-bridge",
                },
                {
                    "server_id": "roshi-model-manager-mcp",
                    "name": "Roshi's Model Manager MCP",
                    "blurb": "Universal local AI model manager, weight deduplicator, and GPU VRAM lease orchestrator.",
                    "local_hostname": "roshi.models.local",
                    "port": 8780,
                    "health_url": "https://roshi.models.local/api/v1/health",
                    "args": ["-m", "model_manager_mcp.daemon"],
                    "category": "ai",
                    "avatar_preset": "ai-shrine",
                },
                {
                    "server_id": "roshi-agent-board-mcp",
                    "name": "Roshi's Agent Board MCP",
                    "blurb": "100% local cross-project, cross-AI real-time message board and orchestration bus.",
                    "local_hostname": "roshi.board.local",
                    "port": 8785,
                    "health_url": "https://roshi.board.local/api/health",
                    "args": ["run_cli.py", "daemon-run"],
                    "category": "mcp",
                    "avatar_preset": "mcp-bridge",
                },
            )
            for spec in quartet_specs:
                sid = spec["server_id"]
                inst_dir = plugins_dir / sid
                if not inst_dir.exists():
                    continue
                venv_dir = Path.home() / ".cache" / sid / "venv"
                logo_png = inst_dir / "assets" / "logo.png"
                version = "0.1.0"
                pjson = inst_dir / "plugin.json"
                if pjson.exists():
                    try:
                        version = str(json.loads(pjson.read_text(encoding="utf-8")).get("version") or version)
                    except Exception:
                        pass
                exe, _extra = ensure_branded_launcher(
                    plugin_id=sid,
                    display_name=spec["name"],
                    venv_dir=venv_dir,
                    logo_png_path=logo_png if logo_png.exists() else None,
                    version=version,
                )
                existing = self.db.get_server(sid, include_env_values=True) or {}
                self.supervisor.register_server(
                    {
                        "server_id": sid,
                        "name": spec["name"],
                        "blurb": spec["blurb"],
                        "local_hostname": spec["local_hostname"],
                        "port": existing.get("port") or spec["port"],
                        "bind_host": existing.get("bind_host") or "127.0.0.1",
                        "expected_exposure": existing.get("expected_exposure") or "local_only",
                        "category": spec["category"],
                        "avatar_kind": "preset",
                        "avatar_value": spec["avatar_preset"],
                        "health_url": spec["health_url"],
                        "command": str(exe),
                        "args": list(spec["args"]),
                        "cwd": str(inst_dir),
                        "env": compact_launcher_env(inst_dir, venv_dir),
                        "tags": ["roshi-mcp", "twin", "core-boot"],
                        "managed": True,
                        "auto_start": True,
                        "auto_restart": True,
                        "allow_port_conflict": True,
                    }
                )
        except Exception:
            pass

    def _is_loopback_port_open(self, port: int, host: str = "127.0.0.1") -> bool:
        import socket

        try:
            with socket.create_connection((host, int(port)), timeout=0.18):
                return True
        except OSError:
            return False

    def wake_on_demand_service(self, target: dict[str, Any], wait_timeout: float = 3.2) -> dict[str, Any]:
        """Socket-activation style on-demand daemon wake when a PWA/browser hits https://roshi.<service>.local/."""
        sid = str(target.get("server_id") or "").strip()
        port = int(target.get("port") or 0)
        if not sid or not port or sid == "roshi-server-manager-mcp":
            return {"awake": False, "waking": False, "error": "Unsupported wake target"}

        if self._is_loopback_port_open(port):
            return {"awake": True, "waking": False}

        with self._lock:
            wlock = self._wake_locks.setdefault(sid, threading.Lock())

        with wlock:
            if self._is_loopback_port_open(port):
                return {"awake": True, "waking": False}

            now = time.monotonic()
            last_spawn = self._wake_last_spawn.get(sid, 0.0)
            spawn_error = ""

            # Single-flight cooldown: avoid spawning duplicate daemons if already booting
            if (now - last_spawn) >= 8.0:
                srv = self.db.get_server(sid, include_env_values=True)
                if not srv or not srv.get("command"):
                    # Auto-resolve from canonical Roshi MCP daemon specs + installed plugin directory
                    from .hostnames import ROSHI_MCP_DAEMON_SPECS
                    from .process_identity import compact_launcher_env, ensure_branded_launcher

                    spec = ROSHI_MCP_DAEMON_SPECS.get(sid)
                    if spec:
                        inst_dir = Path.home() / ".gemini" / "config" / "plugins" / sid
                        if inst_dir.exists():
                            venv_dir = Path.home() / ".cache" / sid / "venv"
                            logo_png = inst_dir / "assets" / "logo.png"
                            exe, _extra = ensure_branded_launcher(
                                plugin_id=sid,
                                display_name=spec["name"],
                                venv_dir=venv_dir,
                                logo_png_path=logo_png if logo_png.exists() else None,
                            )
                            if exe.exists():
                                existing = srv or {}
                                srv = self.supervisor.register_server(
                                    {
                                        "server_id": sid,
                                        "name": spec["name"],
                                        "blurb": existing.get("blurb") or f"Roshi MCP service ({spec['hostname']})",
                                        "local_hostname": spec["hostname"],
                                        "port": existing.get("port") or spec["port"],
                                        "bind_host": existing.get("bind_host") or "127.0.0.1",
                                        "expected_exposure": existing.get("expected_exposure") or "local_only",
                                        "category": spec["category"],
                                        "avatar_kind": "preset",
                                        "avatar_value": spec["avatar_preset"],
                                        "health_url": f"https://{spec['hostname']}{spec['health_path']}",
                                        "command": str(exe),
                                        "args": list(spec["args"]),
                                        "cwd": str(inst_dir),
                                        "env": compact_launcher_env(inst_dir, venv_dir),
                                        "tags": ["roshi-mcp", "twin", "on-demand-wake"],
                                        "managed": True,
                                        "auto_start": bool(spec.get("auto_start", False)),
                                        "auto_restart": bool(spec.get("auto_start", False)),
                                        "allow_port_conflict": True,
                                    }
                                )

                if srv and srv.get("command"):
                    try:
                        # Clear stale running status if PID died so start_server launches cleanly
                        if srv.get("status") == "running":
                            self.db.update_server_runtime(sid, status="stopped", clear_pid=True)
                        self._wake_last_spawn[sid] = time.monotonic()
                        self.supervisor.start_server(sid)
                    except Exception as exc:
                        spawn_error = str(exc)
                else:
                    return {"awake": False, "waking": False, "error": f"No launch command or installed plugin found for '{sid}'."}

        # Wait outside the per-service lock up to wait_timeout so parallel requests benefit immediately
        deadline = time.monotonic() + max(0.2, float(wait_timeout))
        while time.monotonic() < deadline:
            if self._is_loopback_port_open(port):
                return {"awake": True, "waking": False}
            time.sleep(0.12)

        return {"awake": False, "waking": not bool(spawn_error), "error": spawn_error}

    def start_monitor(self) -> None:
        if self._monitor_thread and self._monitor_thread.is_alive():
            return
        self._ensure_core_boot_quartet_registered()
        if not (
            os.environ.get("ROSHI_DISABLE_AUTOSTART", "").strip().lower() in ("1", "true", "yes")
            or os.environ.get("CI", "").strip().lower() in ("1", "true", "yes")
            or os.environ.get("PYTEST_CURRENT_TEST")
        ):
            try:
                ensure_native_messaging_registered(daemon_port=self.cfg.daemon_port)
            except Exception:
                pass
        self.supervisor.auto_start_configured_servers()

        def _loop() -> None:
            while not self._stop_event.is_set():
                try:
                    self.run_cycle(force_refresh_network=False, emit_popups=True)
                except Exception:
                    pass
                interval = max(2.0, float(self.cfg.scan_interval_sec or 4.0))
                self._stop_event.wait(interval)

        self._monitor_thread = threading.Thread(target=_loop, daemon=True, name="rsm-monitor")
        self._monitor_thread.start()
        self.mdns.start()

    def stop_monitor(self) -> None:
        self._stop_event.set()
        self.mdns.stop()
        self.notify_state_changed()

    def get_full_state(self) -> dict[str, Any]:
        with self._lock:
            if not self._last_scan:
                self.run_cycle(force_refresh_network=False, emit_popups=False)
            scan = self._last_scan
            traffic = self._last_traffic

        listeners = scan.get("listeners") or []
        app_exe, app_name = find_app_mode_browser()
        return {
            "host": platform.node(),
            "os": f"{platform.system()} {platform.release()}",
            "pid": os.getpid(),
            "config": self.cfg.to_safe_dict(),
            "hosting": self.get_hosting_status(),
            "os_notifications": get_os_notification_status(),
            "desktop_session": get_desktop_session_info(),
            "speech_status": get_roshi_speech_status(self.cfg),
            "app_browser": {"available": bool(app_exe), "name": app_name or "none"},
            "hostnames": get_hosts_sync_status(
                self.db,
                daemon_port=self.cfg.daemon_port,
                mdns_active=self.mdns.active,
                port_80_active=self.port_80_active,
                self_exposure=self.cfg.hosting_mode,
            ),
            "tls": self.get_certificates_status(),
            "servers": self.supervisor.list_servers(live_listeners=listeners),
            "scan": scan,
            "traffic": traffic,
            "alerts": self.db.list_alerts(status="all", limit=100),
            "allowlist": self.db.list_allowlist_rules(),
            "forensics": self.db.list_forensics(limit=40),
            "events": self.db.list_events(limit=60),
            "intel": self.detector.get_intel_status(),
            "twin_bridge": self.twin_bridge.state_summary(),
        }

    def doctor(self) -> dict[str, Any]:
        st = self.get_full_state()
        open_alerts = [a for a in st["alerts"] if a["status"] == "open"]
        return {
            "status": "ok",
            "host": st["host"],
            "os": st["os"],
            "admin_or_root": is_admin_or_root(),
            "firewall_backend": detect_firewall_backend(),
            "os_notifications": st["os_notifications"],
            "desktop_session": st["desktop_session"],
            "speech_status": st["speech_status"],
            "app_browser": st["app_browser"],
            "tls": st["tls"],
            "hosting": st["hosting"],
            "config": st["config"],
            "registered_servers_count": len(st["servers"]),
            "open_ports_counts": st["scan"].get("counts", {}),
            "traffic_scope_counts": st["traffic"].get("scope_counts", {}),
            "open_threat_alerts_count": len(open_alerts),
            "allowlist_rules_count": len(st["allowlist"]),
            "forensics_count": len(st["forensics"]),
            "intel": st["intel"],
        }

    def trigger_test_alert(self, launch_popup: bool = True) -> dict[str, Any]:
        """Create a safe simulated C2 beacon alert so the user can test Roshi's Keisaku popup & controls."""
        test_fp = f"test-keisaku-{uuid.uuid4().hex[:8]}"
        alert, _ = self.db.create_or_bump_alert(
            {
                "fingerprint": test_fp,
                "category": "c2_beacon",
                "severity": "critical",
                "title": "[SIMULATED] Suspicious periodic beacon to 203.0.113.42:4444 (dozing_monk.bin)",
                "summary": (
                    "This is a safe test alert from Roshi's Server Manager. No real process will be terminated if you "
                    "choose Strike with Keisaku — a simulated forensic snapshot will be saved instead."
                ),
                "pid": 0,
                "process_name": "dozing_monk_test.bin",
                "exe_path": "/tmp/dozing_monk_test.bin (simulated)",
                "local_addr": "127.0.0.1",
                "local_port": 54321,
                "remote_addr": "203.0.113.42",
                "remote_port": 4444,
                "exposure": "internet_outbound",
                "evidence": {
                    "is_test": True,
                    "mean_interval_sec": 30.0,
                    "cv": 0.03,
                    "samples": 6,
                },
            }
        )
        popup_res = {"popup_launched": False, "method": "disabled"}
        if launch_popup:
            popup_res = trigger_blatant_alert(self.cfg, self.db, alert)
        self.db.add_event("test_keisaku_alert", "Triggered safe test Roshi Keisaku warning.", severity="warn")
        self.notify_state_changed()
        return {"status": "ok", "alert": alert, "popup": popup_res}


def build_http_server(
    core: DaemonCore,
    host: str | None = None,
    port: int | None = None,
    require_auth: bool = False,
    allow_loopback_without_auth: bool = False,
) -> ThreadingHTTPServer:
    bind_host = host or core.cfg.daemon_host
    bind_port = int(core.cfg.daemon_port if port is None else port)
    token = core.cfg.daemon_token

    if bind_host not in ("127.0.0.1", "localhost", "::1") and not (require_auth and token):
        raise ValueError(
            "Refusing to bind Server Manager Daemon to non-loopback address without --require-auth and ROSHI_SERVER_DAEMON_TOKEN."
        )

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _client_ip(self) -> str:
            addr = getattr(self, "client_address", None)
            if isinstance(addr, (tuple, list)) and addr:
                return str(addr[0] or "127.0.0.1")
            return "127.0.0.1"

        def _enforce_self_lan_policy(self, *, head_only: bool = False) -> bool:
            """Block non-loopback clients from accessing Server Manager itself unless Intranet mode is enabled."""
            client_ip = self._client_ip()
            if is_loopback_ip(client_ip):
                return True
            if not is_private_lan_ip(client_ip):
                if head_only:
                    self.send_response(403)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self._send_json(
                        {"error": "Public internet access is blocked. Roshi Server Manager only permits Local or Intranet (LAN) access."},
                        status=403,
                    )
                return False
            if core.cfg.hosting_mode != "intranet" and bind_host in ("127.0.0.1", "localhost", "::1"):
                if head_only:
                    self.send_response(403)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self._send_json(
                        {"error": "Service is configured for Local Only access. Enable Intranet access in its dashboard or Roshi Server Manager."},
                        status=403,
                    )
                return False
            return True

        def _check_auth(self, *, head_only: bool = False) -> bool:
            if not self._enforce_self_lan_policy(head_only=head_only):
                return False
            client_ip = self._client_ip()
            if allow_loopback_without_auth and is_loopback_ip(client_ip):
                return True
            active_token = core.cfg.daemon_token or token
            must_auth = bool(
                require_auth
                or (not is_loopback_ip(client_ip) and (core.cfg.require_auth or core.cfg.hosting_mode == "intranet" or bool(active_token)))
                or (active_token and bind_host not in ("127.0.0.1", "localhost", "::1"))
            )
            if not must_auth:
                return True
            from .lan_share import verify_bearer_or_cookie

            if active_token and verify_bearer_or_cookie(self.headers, active_token):
                return True
            if head_only:
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._send_json({"error": "Unauthorized"}, status=401)
            return False

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 8 * 1024 * 1024))
            try:
                val = json.loads(raw.decode("utf-8"))
                return val if isinstance(val, dict) else {}
            except Exception:
                return {}

        def _send_bytes(self, data: bytes, content_type: str, status: int = 200, extra_headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, obj: Any, status: int = 200, extra_headers: dict[str, str] | None = None) -> None:
            data = json.dumps(obj, default=str).encode("utf-8")
            self._send_bytes(data, "application/json; charset=utf-8", status=status, extra_headers=extra_headers)

        def _resolve_target_exposure(self, target: dict[str, Any]) -> str:
            """Look up the authoritative expected_exposure for a proxied route from SQLite DB (default 'local_only')."""
            sid = target.get("server_id")
            if sid:
                srv = core.db.get_server(str(sid))
                if srv and srv.get("expected_exposure"):
                    return str(srv["expected_exposure"])
            target_host = (target.get("hostname") or "").strip().lower()
            target_port = target.get("port")
            for srv in core.db.list_servers():
                srv_hn = normalize_local_hostname(srv.get("local_hostname"), srv.get("name", "")).lower()
                if (target_host and srv_hn == target_host) or (target_port and srv.get("port") == target_port):
                    return str(srv.get("expected_exposure") or "local_only")
            return "local_only"

        def _maybe_proxy_by_hostname(self, method: str) -> bool:
            """If Host header matches a registered `roshi.<service>.local` / `<machine>-roshi-<service>.local` / `<machine>.roshi.<service>.local` route, reverse-proxy to that server."""
            raw_host_hdr = (self.headers.get("Host") or "").strip().lower().split(":", 1)[0]
            host_hdr = strip_machine_hostname_prefix(raw_host_hdr) or raw_host_hdr
            primary_machine_mdns, machine_aliases = get_machine_mdns_hostnames()
            self_hosts = {"127.0.0.1", "localhost", "::1", "roshi.servers.local", "roshi.servers.localhost"} | set(machine_aliases)
            if not host_hdr or host_hdr in self_hosts or raw_host_hdr in self_hosts:
                return False
            routes = collect_hostname_routes(core.db, daemon_port=core.cfg.daemon_port, self_exposure=core.cfg.hosting_mode)
            target = next(
                (
                    r
                    for r in routes
                    if not r.get("builtin")
                    and r.get("port")
                    and host_hdr in (r["hostname"], r["localhost_alias"])
                ),
                None,
            )
            if not target:
                # Never silently fall through unknown `.local` / `.localhost` hostnames (e.g. wrong machine prefix) to Server Manager's own UI!
                if raw_host_hdr.endswith((".local", ".localhost")):
                    slug = get_machine_mdns_slug()
                    msg = (
                        f"Unknown Roshi local hostname '{raw_host_hdr}' on this machine "
                        f"(machine prefix here is '{slug}', e.g. '{slug}-roshi-env.local')."
                    )
                    if method == "HEAD":
                        self.send_response(404)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    else:
                        self._send_json({"error": msg, "host": raw_host_hdr, "machine_slug": slug}, status=404)
                    return True
                return False

            # Enforce Local Only / Intranet (LAN) exposure policy for non-loopback clients
            client_ip = self._client_ip()
            if not is_loopback_ip(client_ip):
                expected_exposure = self._resolve_target_exposure(target)
                if not is_private_lan_ip(client_ip):
                    if expected_exposure != "exposed_internet":
                        err_msg = (
                            "Service is configured for Local Only access. Enable Intranet access in its dashboard or Roshi Server Manager."
                            if expected_exposure == "local_only"
                            else "Service is configured for Intranet (LAN) access only. Public internet clients are blocked."
                        )
                        if method == "HEAD":
                            self.send_response(403)
                            self.send_header("Content-Length", "0")
                            self.end_headers()
                        else:
                            self._send_json({"error": err_msg}, status=403)
                        return True
                elif expected_exposure not in ("intranet", "exposed_internet"):
                    if method == "HEAD":
                        self.send_response(403)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    else:
                        self._send_json(
                            {
                                "error": "Service is configured for Local Only access. Enable Intranet access in its dashboard or Roshi Server Manager."
                            },
                            status=403,
                        )
                    return True

            upstream_url = f"http://{target['target_host']}:{int(target['port'])}{self.path}"
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(min(length, 16 * 1024 * 1024)) if length > 0 else None
            fwd_headers = {
                k: v
                for k, v in self.headers.items()
                if k.lower() not in ("host", "connection", "content-length")
            }
            fwd_headers["X-Forwarded-For"] = client_ip
            fwd_headers["X-Real-IP"] = client_ip
            fwd_headers["X-Forwarded-Host"] = host_hdr
            accept_hdr = (self.headers.get("Accept") or "").lower()
            is_sse_req = (
                method == "GET"
                and (
                    "text/event-stream" in accept_hdr
                    or self.path.split("?", 1)[0].rstrip("/").endswith(("/events/stream", "/stream", "/events"))
                )
            )
            def _render_waking_html(service_name: str, hostname: str) -> bytes:
                import html as _html

                safe_name = _html.escape(service_name or hostname or "Roshi App")
                safe_host = _html.escape(hostname or "")
                return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Starting {safe_name}…</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: radial-gradient(circle at 50% 35%, #111d30 0%, #08101c 75%);
    color: #e6eef8; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }}
  .card {{
    text-align: center; padding: 36px 40px; border-radius: 18px; max-width: 420px; width: 90%;
    background: rgba(14, 23, 38, 0.92); border: 1px solid rgba(212, 168, 83, 0.35);
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
  }}
  .enso {{
    width: 58px; height: 58px; margin: 0 auto 20px; border-radius: 50%;
    border: 4px solid rgba(212, 168, 83, 0.18); border-top-color: #d4a853; border-right-color: #f0c975;
    animation: spin 0.95s linear infinite;
  }}
  @keyframes spin {{ to {{ transform: rotate(360deg); }} }}
  h1 {{ margin: 0 0 8px; font-size: 20px; font-weight: 700; color: #f8fafc; }}
  p {{ margin: 0 0 18px; font-size: 14px; color: #9aa9be; line-height: 1.5; }}
  .host {{
    display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px;
    font-family: ui-monospace, Menlo, Consolas, monospace;
    color: #d4a853; background: rgba(212, 168, 83, 0.12); border: 1px solid rgba(212, 168, 83, 0.3);
  }}
  button {{
    display: none; margin-top: 16px; padding: 8px 18px; border-radius: 10px; cursor: pointer;
    background: #d4a853; color: #08101c; border: none; font-weight: 700; font-size: 13px;
  }}
</style>
</head>
<body>
  <div class="card">
    <div class="enso" id="spinner"></div>
    <h1>Waking {safe_name}…</h1>
    <p id="msg">Starting the local Roshi service on demand. Your app will open automatically in a moment.</p>
    <div class="host">https://{safe_host}/</div>
    <div><button id="retry" onclick="location.reload()">Retry Now</button></div>
  </div>
  <script>
    (function() {{
      var attempts = 0;
      var maxAttempts = 35;
      function poll() {{
        attempts++;
        fetch(window.location.href, {{ method: "HEAD", cache: "no-store" }})
          .then(function(r) {{
            if (r.ok || (r.status >= 200 && r.status < 500)) {{
              window.location.reload();
              return;
            }}
            next();
          }})
          .catch(next);
      }}
      function next() {{
        if (attempts >= maxAttempts) {{
          document.getElementById("msg").textContent = "This service is taking longer than expected to start.";
          document.getElementById("spinner").style.animationPlayState = "paused";
          document.getElementById("retry").style.display = "inline-block";
          return;
        }}
        setTimeout(poll, 750);
      }}
      setTimeout(poll, 650);
    }})();
  </script>
</body>
</html>""".encode("utf-8")

            def _do_proxy_once() -> bool:
                if is_sse_req:
                    sse_timeout = httpx.Timeout(connect=10.0, read=None, write=10.0, pool=10.0)
                    with httpx.Client(timeout=sse_timeout, trust_env=False, follow_redirects=False) as client:
                        with client.stream(method, upstream_url, headers=fwd_headers) as resp:
                            ctype_up = (resp.headers.get("content-type") or "").lower()
                            if "text/event-stream" in ctype_up:
                                self.send_response(resp.status_code)
                                for hk, hv in resp.headers.items():
                                    if hk.lower() not in ("transfer-encoding", "connection", "content-encoding", "content-length"):
                                        self.send_header(hk, hv)
                                self.send_header("Cache-Control", "no-cache")
                                self.send_header("X-Accel-Buffering", "no")
                                self.send_header("Connection", "close")
                                self.close_connection = True
                                self.end_headers()
                                try:
                                    for chunk in resp.iter_raw():
                                        if chunk:
                                            self.wfile.write(chunk)
                                            self.wfile.flush()
                                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                                    pass
                                return True
                            raw = resp.read()
                            self.send_response(resp.status_code)
                            for hk, hv in resp.headers.items():
                                if hk.lower() not in ("transfer-encoding", "connection", "content-encoding", "content-length"):
                                    self.send_header(hk, hv)
                            self.send_header("Content-Length", str(len(raw)))
                            self.end_headers()
                            self.wfile.write(raw)
                    return True

                with httpx.Client(timeout=15.0, trust_env=False, follow_redirects=False) as client:
                    resp = client.request(method, upstream_url, content=body, headers=fwd_headers)
                    if method == "HEAD" and resp.status_code in (405, 501):
                        resp = client.request("GET", upstream_url, headers=fwd_headers)
                self.send_response(resp.status_code)
                for hk, hv in resp.headers.items():
                    if hk.lower() not in ("transfer-encoding", "connection", "content-encoding", "content-length"):
                        self.send_header(hk, hv)
                if method == "HEAD":
                    clen = resp.headers.get("content-length") or str(len(resp.content))
                    self.send_header("Content-Length", clen)
                    self.end_headers()
                else:
                    self.send_header("Content-Length", str(len(resp.content)))
                    self.end_headers()
                    self.wfile.write(resp.content)
                return True

            is_html_nav = method == "GET" and ("text/html" in accept_hdr or self.path in ("/", "/index.html"))
            try:
                return _do_proxy_once()
            except (httpx.ConnectError, httpx.ConnectTimeout, ConnectionRefusedError, OSError) as exc:
                wake = core.wake_on_demand_service(target, wait_timeout=3.2 if is_html_nav else 1.5)
                if wake.get("awake"):
                    try:
                        return _do_proxy_once()
                    except Exception as exc2:
                        exc = exc2
                if wake.get("waking"):
                    if method == "HEAD":
                        self.send_response(503)
                        self.send_header("Retry-After", "1")
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    elif is_html_nav:
                        html_bytes = _render_waking_html(str(target.get("name") or ""), str(target.get("hostname") or ""))
                        self.send_response(503)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header("Retry-After", "1")
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("Content-Length", str(len(html_bytes)))
                        self.end_headers()
                        self.wfile.write(html_bytes)
                    else:
                        self._send_json(
                            {
                                "status": "waking",
                                "service": target.get("name"),
                                "hostname": target.get("hostname"),
                                "retry_after_seconds": 1,
                            },
                            status=503,
                        )
                    return True
                if method == "HEAD":
                    self.send_response(502)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self._send_json(
                        {"error": f"Upstream '{target['name']}' ({target['hostname']} -> :{target['port']}) unreachable: {exc}"},
                        status=502,
                    )
            except Exception as exc:
                if method == "HEAD":
                    self.send_response(502)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self._send_json(
                        {"error": f"Upstream '{target['name']}' ({target['hostname']} -> :{target['port']}) unreachable: {exc}"},
                        status=502,
                    )
            return True

        def do_HEAD(self) -> None:  # noqa: N802
            if self._maybe_proxy_by_hostname("HEAD"):
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                data = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return

            if path == "/api/v1/health":
                if not self._check_auth(head_only=True):
                    return
                data = json.dumps({"status": "ok", "pid": os.getpid(), "version": "0.1.0"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return

            if path in ("/assets/logo.png", "/assets/logo.svg"):
                fname = path.rsplit("/", 1)[-1]
                logo = ASSETS_DIR / fname
                if logo.exists():
                    ctype = "image/png" if fname.endswith(".png") else "image/svg+xml"
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(logo.stat().st_size))
                    self.end_headers()
                    return

            if path == "/manifest.webmanifest":
                data = json.dumps(build_manifest_json(APP_NAME, APP_SHORT_NAME, APP_DESCRIPTION)).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/manifest+json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                return

            if path == "/sw.js":
                data = SERVICE_WORKER_JS.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Service-Worker-Allowed", "/")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                return

            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_OPTIONS(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            origin = (self.headers.get("Origin") or "").strip()
            is_ext_origin = origin.startswith(("chrome-extension://", "moz-extension://"))
            if parsed.path.startswith("/api/v1/twin-bridge/") and is_loopback_ip(self._client_ip()) and is_ext_origin:
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
                self.send_header("Access-Control-Max-Age", "300")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(405)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _maybe_serve_trust_bootstrap(self, path: str) -> bool:
            """Serve public Root CA certificate bootstrap endpoints (`/trust`, `.crt`, `.mobileconfig`) to loopback & private LAN."""
            if path not in ("/trust", "/trust/", "/trust/roshi-local-ca.crt", "/trust/roshi-local-ca.mobileconfig"):
                return False
            client_ip = self._client_ip()
            if not is_loopback_ip(client_ip):
                if not is_private_lan_ip(client_ip):
                    self._send_json({"error": "Local CA certificate download is restricted to loopback and private LAN."}, status=403)
                    return True
                any_intranet = core.cfg.hosting_mode == "intranet" or any(
                    s.get("expected_exposure") in ("intranet", "exposed_internet") for s in core.db.list_servers()
                )
                if not any_intranet:
                    self._send_json({"error": "No Roshi service is currently enabled for Intranet (LAN) access."}, status=403)
                    return True
            info = ensure_roshi_tls_certs(core.cfg, core._get_all_tls_hostnames())
            ca_path = Path(info["ca_cert_path"])
            if not ca_path.is_file():
                self._send_json({"error": "Roshi Local CA certificate is not generated yet."}, status=404)
                return True
            if path == "/trust/roshi-local-ca.crt":
                self._send_bytes(
                    ca_path.read_bytes(),
                    "application/x-x509-ca-cert",
                    extra_headers={"Content-Disposition": 'attachment; filename="roshi-local-ca.crt"'},
                )
                return True
            if path == "/trust/roshi-local-ca.mobileconfig":
                prof = build_ios_mobileconfig(ca_path, machine_name=platform.node())
                self._send_bytes(
                    prof,
                    "application/x-apple-aspen-config",
                    extra_headers={"Content-Disposition": 'attachment; filename="roshi-local-ca.mobileconfig"'},
                )
                return True
            fp = get_ca_cert_fingerprint_sha256(ca_path)
            lan_ip = get_primary_lan_ipv4() or ""
            html_bytes = render_trust_bootstrap_html(
                fingerprint_sha256=fp,
                machine_name=platform.node(),
                lan_ip=lan_ip,
            )
            self._send_bytes(html_bytes, "text/html; charset=utf-8")
            return True

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if self._maybe_serve_trust_bootstrap(path):
                return
            if self._maybe_proxy_by_hostname("GET"):
                return
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                if not self._enforce_self_lan_policy(head_only=False):
                    return
                client_ip = self._client_ip()
                if not is_loopback_ip(client_ip):
                    from .lan_share import render_lan_signin_gate_html, verify_bearer_or_cookie

                    active_token = core.cfg.daemon_token or token
                    if active_token and not verify_bearer_or_cookie(self.headers, active_token):
                        self._send_bytes(
                            render_lan_signin_gate_html("Roshi's Server Manager", canonical_hostname=CANONICAL_HOSTNAME),
                            "text/html; charset=utf-8",
                        )
                        return
                from .lan_share import LAN_SHARE_WIDGET_SCRIPT

                html_out = DASHBOARD_HTML.replace("</body>", LAN_SHARE_WIDGET_SCRIPT + "\n</body>", 1) if "roshi-lan-qr-widget" not in DASHBOARD_HTML else DASHBOARD_HTML
                self._send_bytes(html_out.encode("utf-8"), "text/html; charset=utf-8")
                return

            if path.startswith("/keisaku/"):
                aid = urllib.parse.unquote(path.split("/", 2)[2]).strip()
                alert = core.db.get_alert(aid)
                if not alert:
                    self._send_bytes(
                        b"<html><body style='background:#08101c;color:#e6eef8;font-family:sans-serif;padding:24px;'><h2>Alert not found or already cleared.</h2></body></html>",
                        "text/html; charset=utf-8",
                        status=404,
                    )
                    return
                html_doc = render_keisaku_standalone_html(alert, core.cfg.dashboard_url)
                self._send_bytes(html_doc.encode("utf-8"), "text/html; charset=utf-8")
                return

            if path in ("/assets/logo.png", "/assets/logo.svg", "/assets/mokugyo.png", "/assets/mokugyo-mallet.png"):
                fname = path.rsplit("/", 1)[-1]
                logo = ASSETS_DIR / fname
                if logo.exists():
                    ctype = "image/png" if fname.endswith(".png") else "image/svg+xml"
                    self._send_bytes(logo.read_bytes(), ctype)
                    return
                self._send_json({"error": "logo not found"}, status=404)
                return

            if path == "/manifest.webmanifest":
                data = json.dumps(build_manifest_json(APP_NAME, APP_SHORT_NAME, APP_DESCRIPTION), indent=2).encode("utf-8")
                self._send_bytes(data, "application/manifest+json; charset=utf-8")
                return

            if path == "/sw.js":
                data = SERVICE_WORKER_JS.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Service-Worker-Allowed", "/")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(data)
                return

            if path.startswith("/api/v1/avatars/preset/"):
                pid = path.rsplit("/", 1)[-1]
                data_bytes, ctype = get_preset_asset(pid)
                self._send_bytes(data_bytes, ctype)
                return

            if path.startswith("/api/v1/avatars/file/"):
                fname = urllib.parse.unquote(path.rsplit("/", 1)[-1])
                if not fname or "/" in fname or "\\" in fname or ".." in fname:
                    self._send_json({"error": "invalid filename"}, status=400)
                    return
                fpath = core.cfg.avatars_dir / fname
                if not fpath.exists() or not fpath.is_file():
                    self._send_json({"error": "avatar not found"}, status=404)
                    return
                ctype = mimetypes.guess_type(str(fpath))[0] or "application/octet-stream"
                self._send_bytes(fpath.read_bytes(), ctype)
                return

            if not self._check_auth():
                return

            if path == "/api/v1/health":
                from . import __version__

                self._send_json({"status": "ok", "pid": os.getpid(), "version": __version__})
                return

            if path == "/api/v1/hosting":
                self._send_json(core.get_hosting_status())
                return

            if path == "/api/v1/hosting/share":
                if not is_loopback_request(self._client_ip(), self.headers):
                    self._send_json({"error": "LAN QR/share links are restricted to the host machine."}, status=403)
                    return
                from .lan_share import build_lan_share_payload

                hinfo = core.get_hosting_status()
                active_token = core.cfg.daemon_token or token
                self._send_json(
                    build_lan_share_payload(
                        service_name="Roshi's Server Manager",
                        local_hostname=CANONICAL_HOSTNAME,
                        port=int(core.cfg.daemon_port),
                        lan_ips=list(hinfo.get("lan_ips") or []),
                        bearer_token=active_token,
                        intranet_enabled=bool(hinfo.get("intranet_enabled")),
                    )
                )
                return

            if path == "/api/v1/app/status":
                self._send_json(
                    get_app_install_status(
                        app_name=APP_NAME,
                        short_name=APP_SHORT_NAME,
                        canonical_hostname=CANONICAL_HOSTNAME,
                        state_dir=core.cfg.state_dir,
                    )
                )
                return

            if path == "/api/v1/doctor":
                self._send_json(core.doctor())
                return

            if path == "/api/v1/state":
                self._send_json(core.get_full_state())
                return

            if path == "/api/v1/avatars/presets":
                self._send_json({"presets": list_avatar_presets()})
                return

            if path == "/api/v1/servers":
                st = core.get_full_state()
                self._send_json({"servers": st["servers"]})
                return

            if path.startswith("/api/v1/servers/") and path.endswith("/logs"):
                sid = urllib.parse.unquote(path.split("/")[4])
                tail = int((qs.get("tail") or ["120"])[0])
                try:
                    self._send_json(core.supervisor.read_server_logs(sid, tail_lines=tail))
                except KeyError as exc:
                    self._send_json({"error": str(exc)}, status=404)
                return

            if path.startswith("/api/v1/servers/") and path.endswith("/health"):
                sid = urllib.parse.unquote(path.split("/")[4])
                try:
                    self._send_json(core.supervisor.check_health(sid))
                except KeyError as exc:
                    self._send_json({"error": str(exc)}, status=404)
                return

            if path == "/api/v1/scan":
                st = core.get_full_state()
                self._send_json(st["scan"])
                return

            if path == "/api/v1/traffic":
                scope = (qs.get("scope") or ["all"])[0]
                st = core.get_full_state()
                if scope == "all":
                    self._send_json(st["traffic"])
                else:
                    self._send_json(core.traffic.snapshot(scope_filter=scope, live_listeners=st["scan"].get("listeners")))
                return

            if path == "/api/v1/alerts":
                status = (qs.get("status") or ["all"])[0]
                self._send_json({"alerts": core.db.list_alerts(status=status, limit=150)})
                return

            if path == "/api/v1/allowlist":
                self._send_json({"rules": core.db.list_allowlist_rules()})
                return

            if path == "/api/v1/forensics":
                self._send_json({"forensics": core.db.list_forensics(limit=60)})
                return

            if path == "/api/v1/hostnames":
                self._send_json(
                    get_hosts_sync_status(
                        core.db,
                        daemon_port=core.cfg.daemon_port,
                        mdns_active=core.mdns.active,
                        port_80_active=core.port_80_active,
                    )
                )
                return

            if path in ("/api/v1/tls", "/api/v1/certs/status"):
                self._send_json(core.get_certificates_status())
                return

            if path == "/api/v1/certs/trust-audit":
                self._send_json(audit_trust_stores(core.cfg, port_443_active=core.port_443_active))
                return

            if path == "/api/v1/certs/issued":
                self._send_json({"certs": list_issued_service_certificates(core.cfg)})
                return

            if path == "/api/v1/certs/custom-domains":
                self._send_json({"domains": load_custom_domains(core.cfg)})
                return

            if path == "/api/v1/browser/profiles":
                browser_q = (qs.get("browser") or [""])[0].strip() or None
                account_q = (qs.get("account") or [""])[0].strip() or None
                mcp_q = (qs.get("mcp_id") or [""])[0].strip()
                out = list_all_browser_profiles_summary(browser_id=browser_q)
                if account_q:
                    out["resolved"] = resolve_profile_for_account(
                        account_hint=account_q,
                        browser_id=browser_q or out["preferred_browser"],
                        mcp_id=mcp_q,
                    )
                self._send_json(out)
                return

            if path == "/api/v1/browser/windows":
                browser_q = (qs.get("browser") or [""])[0].strip() or None
                pdir_q = (qs.get("profile_directory") or [""])[0].strip() or None
                account_q = (qs.get("account_hint") or qs.get("account") or [""])[0].strip() or None
                sid_q = (qs.get("session_id") or [""])[0].strip() or None
                include_tabs_q = (qs.get("include_tabs") or ["true"])[0].strip().lower() not in ("0", "false", "no")
                self._send_json(
                    core.twin_bridge.list_browser_windows_and_tabs(
                        session_id=sid_q,
                        browser=browser_q,
                        profile_directory=pdir_q,
                        account_hint=account_q,
                        include_tabs=include_tabs_q,
                    )
                )
                return

            if path == "/api/v1/twin-bridge/status":
                browser_q = (qs.get("browser") or [""])[0].strip() or None
                pdir_q = (qs.get("profile_directory") or [""])[0].strip() or None
                account_q = (qs.get("account_hint") or [""])[0].strip() or None
                mcp_q = (qs.get("mcp_id") or [""])[0].strip()
                self._send_json(
                    core.twin_bridge.status(
                        browser=browser_q,
                        profile_directory=pdir_q,
                        account_hint=account_q,
                        mcp_id=mcp_q,
                    )
                )
                return

            if path == "/api/v1/twin-bridge/stream":
                if not is_loopback_ip(self._client_ip()):
                    self._send_json({"error": "TWiN's Bridge stream is loopback-only."}, status=403)
                    return
                if not core.twin_bridge.verify_bearer(self.headers.get("Authorization", "")):
                    self._send_json({"error": "Unauthorized TWiN's Bridge stream."}, status=401)
                    return
                sid = (qs.get("session_id") or [""])[0].strip()
                sess = core.twin_bridge.get_session(sid)
                if sess is None:
                    self._send_json({"error": "Unknown TWiN's Bridge session_id."}, status=404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                core.twin_bridge.attach_stream(sid)
                try:
                    self.wfile.write(b": twin-bridge-stream-ready\n\n")
                    self.wfile.flush()
                    while not core._stop_event.is_set() and core.twin_bridge.get_session(sid) is sess:
                        try:
                            cmd = sess.command_queue.get_nowait()
                        except Exception:
                            cmd = None
                        if cmd is not None:
                            data_str = json.dumps(cmd, separators=(",", ":"), default=str)
                            self.wfile.write(f"event: command\ndata: {data_str}\n\n".encode("utf-8"))
                            self.wfile.flush()
                            continue
                        with sess.cond:
                            sess.cond.wait(timeout=10.0)
                        if sess.command_queue.empty():
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    core.twin_bridge.detach_stream(sid)
                return

            if path == "/api/v1/tls/ca.crt":
                info = ensure_roshi_tls_certs(
                    core.cfg,
                    core._get_all_tls_hostnames(),
                    extra_ips=core._get_tls_extra_ips(),
                )
                ca_path = Path(info["ca_cert_path"])
                if ca_path.exists():
                    self._send_bytes(ca_path.read_bytes(), "application/x-x509-ca-cert")
                    return
                self._send_json({"error": "CA cert not available"}, status=404)
                return

            if path == "/api/v1/events":
                # Server-Sent Events live stream
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                last_v = -1
                try:
                    while not core._stop_event.is_set():
                        with core._state_cond:
                            if core._state_version == last_v:
                                core._state_cond.wait(timeout=5.0)
                            cur_v = core._state_version
                        if cur_v != last_v:
                            last_v = cur_v
                            payload = json.dumps(core.get_full_state(), default=str)
                            self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        else:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return

            self._send_json({"error": f"Unknown endpoint: {path}"}, status=404)

        def do_POST(self) -> None:  # noqa: N802
            if self._maybe_proxy_by_hostname("POST"):
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path == "/api/v1/hosting/session":
                import hmac as _hmac
                from .lan_share import build_session_set_cookie_header

                if not self._enforce_self_lan_policy(head_only=False):
                    return
                body = self._read_json()
                active_token = (core.cfg.daemon_token or token or "").strip()
                auth_hdr = self.headers.get("Authorization", "")
                provided = str(body.get("token") or "").strip()
                if not provided and auth_hdr.lower().startswith("bearer "):
                    provided = auth_hdr[7:].strip()
                if not active_token or not provided or not _hmac.compare_digest(provided, active_token):
                    self._send_json({"error": "Invalid Intranet access token."}, status=401)
                    return
                is_https = (self.headers.get("X-Forwarded-Proto") or "").strip().lower() == "https"
                self._send_json(
                    {"status": "ok", "paired": True},
                    extra_headers={"Set-Cookie": build_session_set_cookie_header(active_token, secure=is_https)},
                )
                return

            if not self._check_auth():
                return
            body = self._read_json()

            try:
                if path == "/api/v1/hosting":
                    action = str(body.get("action") or "").strip().lower()
                    mode = body.get("mode")
                    rotate = bool(body.get("rotate_token", False))
                    req_auth = bool(body.get("require_auth", True))
                    if action == "status":
                        self._send_json(core.get_hosting_status())
                        return
                    if action in ("enable_intranet", "enable-intranet"):
                        mode = "intranet"
                    elif action in ("disable_intranet", "disable-intranet"):
                        mode = "local_only"
                    elif action in ("rotate_token", "rotate-token"):
                        rotate = True
                    res = core.set_hosting_mode(mode=mode, require_auth=req_auth, rotate_token=rotate)
                    self._send_json(res)
                    return

                if path == "/api/v1/app/install":
                    if not is_loopback_request(self._client_ip(), self.headers):
                        self._send_json(
                            {"error": "Only local loopback requests may install the local desktop app."},
                            status=403,
                        )
                        return
                    res = install_local_desktop_app(
                        app_name=APP_NAME,
                        short_name=APP_SHORT_NAME,
                        canonical_hostname=CANONICAL_HOSTNAME,
                        port=core.cfg.daemon_port,
                        logo_path=ASSETS_DIR / "logo.png",
                        state_dir=core.cfg.state_dir,
                        create_desktop_shortcut=bool(body.get("create_desktop_shortcut", True)),
                    )
                    self._send_json(res, status=200 if res.get("installed") else 400)
                    return

                if path == "/api/v1/app/dismiss-install":
                    if not is_loopback_request(self._client_ip(), self.headers):
                        self._send_json(
                            {"error": "Only local loopback requests may dismiss the local app install prompt."},
                            status=403,
                        )
                        return
                    res = dismiss_app_install_prompt(
                        core.cfg.state_dir,
                        dismissed=bool(body.get("dismissed", True)),
                    )
                    self._send_json(res)
                    return

                if path == "/api/v1/app/open":
                    if not is_loopback_request(self._client_ip(), self.headers):
                        self._send_json(
                            {"error": "Only local loopback requests may launch the local desktop app window."},
                            status=403,
                        )
                        return
                    res = open_dashboard_window(
                        app_name=APP_NAME,
                        short_name=APP_SHORT_NAME,
                        canonical_hostname=CANONICAL_HOSTNAME,
                        port=core.cfg.daemon_port,
                        state_dir=core.cfg.state_dir,
                        start_path=str(body.get("path") or "/"),
                        prefer_https=bool(body.get("prefer_https", True)),
                        allow_daemon_delegate=False,
                        wait_for_promote=False,
                    )
                    self._send_json(res)
                    return

                if path == "/api/v1/servers":
                    srv = core.supervisor.register_server(body)
                    cert_sync = core.reconcile_certificates(
                        force=False,
                        reason=f"server_registered:{srv.get('server_id') or srv.get('name') or 'unknown'}",
                        announce_mdns=True,
                    )
                    core.notify_state_changed()
                    self._send_json(
                        {
                            "status": "ok",
                            "server": srv,
                            "tls_sync": {
                                "regenerated": bool(cert_sync.get("regenerated")),
                                "hot_reloaded": bool(cert_sync.get("hot_reloaded")),
                                "dns_san_count": len(cert_sync.get("dns_sans") or []),
                                "mdns_announced_packets": int(cert_sync.get("mdns_announced_packets") or 0),
                            },
                        }
                    )
                    return

                if path.startswith("/api/v1/servers/") and path.endswith("/exposure"):
                    sid = urllib.parse.unquote(path.split("/")[4])
                    exposure = str(body.get("exposure") or body.get("mode") or "local_only")
                    res = core.supervisor.set_server_exposure(
                        sid,
                        exposure=exposure,
                        require_auth=bool(body.get("require_auth", True)),
                        dry_run=bool(body.get("dry_run", False)),
                    )
                    if not bool(body.get("dry_run", False)):
                        res["tls_sync"] = core.reconcile_certificates(
                            force=False,
                            reason=f"exposure_changed:{sid}:{exposure}",
                            announce_mdns=True,
                        )
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path.startswith("/api/v1/servers/") and path.endswith("/start"):
                    sid = urllib.parse.unquote(path.split("/")[4])
                    res = core.supervisor.start_server(sid)
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path.startswith("/api/v1/servers/") and path.endswith("/stop"):
                    sid = urllib.parse.unquote(path.split("/")[4])
                    res = core.supervisor.stop_server(sid, force=bool(body.get("force")))
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path.startswith("/api/v1/servers/") and path.endswith("/restart"):
                    sid = urllib.parse.unquote(path.split("/")[4])
                    res = core.supervisor.restart_server(sid)
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path == "/api/v1/ports/allocate":
                    port = core.supervisor.allocate_free_port(
                        start_port=int(body.get("start_port") or 8100),
                        end_port=int(body.get("end_port") or 8999),
                        host=str(body.get("host") or "127.0.0.1"),
                    )
                    self._send_json({"status": "ok", "port": port})
                    return

                if path == "/api/v1/avatars/upload":
                    saved = save_uploaded_avatar(
                        core.cfg.avatars_dir,
                        filename=str(body.get("filename") or "avatar.png"),
                        data_b64=str(body.get("data_b64") or ""),
                    )
                    self._send_json({"status": "ok", **saved})
                    return

                if path == "/api/v1/scan":
                    res = core.run_cycle(
                        force_refresh_network=bool(body.get("force_refresh", True)),
                        emit_popups=bool(body.get("emit_popups", True)),
                    )
                    self._send_json(res["scan"])
                    return

                if path == "/api/v1/alerts/test":
                    res = core.trigger_test_alert(launch_popup=bool(body.get("launch_popup", True)))
                    self._send_json(res)
                    return

                if path == "/api/v1/speech/test":
                    res = notify_roshi_speech(
                        core.cfg,
                        {
                            "alert_id": "speech-test",
                            "severity": "high",
                            "title": "Test spoken alert from Roshi Server Manager",
                        },
                        force=True,
                    )
                    self._send_json(res)
                    return

                if path.startswith("/api/v1/alerts/") and path.endswith("/resolve"):
                    aid = urllib.parse.unquote(path.split("/")[4])
                    res = resolve_threat_alert(
                        core.cfg,
                        core.db,
                        aid,
                        decision=str(body.get("decision") or ""),
                        block_firewall=bool(body.get("block_firewall", False)),
                        snooze_minutes=body.get("snooze_minutes"),
                        note=str(body.get("note") or ""),
                        dry_run=bool(body.get("dry_run", False)),
                    )
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path == "/api/v1/allowlist":
                    rule = core.db.add_allowlist_rule(
                        match_type=str(body.get("match_type") or "process_name"),
                        match_value=str(body.get("match_value") or ""),
                        category=str(body.get("category") or "*"),
                        label=str(body.get("label") or ""),
                        note=str(body.get("note") or ""),
                    )
                    core.notify_state_changed()
                    self._send_json({"status": "ok", "rule": rule})
                    return

                if path == "/api/v1/threat-intel/refresh":
                    res = core.detector.refresh_threat_intel()
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path == "/api/v1/keisaku/toggle":
                    raw_en = body.get("enabled")
                    if raw_en is None:
                        target_en = not bool(core.cfg.keisaku_enabled)
                    elif isinstance(raw_en, str):
                        target_en = raw_en.strip().lower() in ("1", "true", "yes", "on")
                    else:
                        target_en = bool(raw_en)
                    self._send_json(core.set_keisaku_enabled(target_en))
                    return

                if path == "/api/v1/settings":
                    prev_keisaku = bool(core.cfg.keisaku_enabled)
                    save_settings(core.cfg, body)
                    if bool(core.cfg.keisaku_enabled) != prev_keisaku:
                        core.db.add_event(
                            "keisaku_toggled",
                            f"Roshi's Watch (Keisaku) security monitoring turned {'ON' if core.cfg.keisaku_enabled else 'OFF'}.",
                            severity="info",
                            payload={"keisaku_enabled": bool(core.cfg.keisaku_enabled)},
                        )
                    core.notify_state_changed()
                    self._send_json({"status": "ok", "config": core.cfg.to_safe_dict()})
                    return

                if path == "/api/v1/hostnames/sync":
                    dry = bool(body.get("dry_run", False))
                    if not dry and bool(body.get("allow_elevation", True)) and not is_admin_or_root():
                        res = run_ecosystem_install(
                            core.cfg,
                            trust_ca=False,
                            sync_hosts=True,
                            allow_elevation=True,
                            dry_run=False,
                        )
                        hs = res.get("hostnames") or get_hosts_sync_status(
                            core.db,
                            daemon_port=core.cfg.daemon_port,
                            mdns_active=core.mdns.active,
                            port_80_active=core.port_80_active,
                        )
                        out = {"status": "synced" if hs.get("synced") else "elevation_required", **hs, "elevation": res.get("elevation")}
                        core.notify_state_changed()
                        self._send_json(out)
                        return
                    res = sync_hosts_file(
                        core.db,
                        daemon_port=core.cfg.daemon_port,
                        dry_run=dry,
                    )
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path == "/api/v1/install/setup":
                    res = run_ecosystem_install(
                        core.cfg,
                        trust_ca=bool(body.get("trust_ca", True)),
                        sync_hosts=bool(body.get("sync_hosts", True)),
                        allow_elevation=bool(body.get("allow_elevation", True)),
                        install_autostart=bool(body.get("install_autostart", False)),
                        dry_run=bool(body.get("dry_run", False)),
                    )
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path == "/api/v1/browser/profiles/map":
                    if not is_loopback_request(self.client_address[0]):
                        self._send_json({"error": "Browser profile mapping is loopback-only."}, status=403)
                        return
                    action_m = str(body.get("action") or "map").strip().lower()
                    if action_m == "unmap":
                        res = remove_account_profile_mapping(
                            str(body.get("account_key") or ""),
                            mcp_id=str(body.get("mcp_id") or ""),
                        )
                    else:
                        res = save_account_profile_mapping(
                            str(body.get("account_key") or ""),
                            str(body.get("profile_directory") or ""),
                            browser_id=str(body.get("browser") or "chrome"),
                            mcp_id=str(body.get("mcp_id") or ""),
                        )
                    self._send_json(res)
                    return

                if path == "/api/v1/browser/open":
                    if not is_loopback_request(self.client_address[0]):
                        self._send_json({"error": "Browser launch is loopback-only."}, status=403)
                        return
                    res = launch_browser_with_profile(
                        str(body.get("url") or ""),
                        browser_id=body.get("browser"),
                        profile_directory=body.get("profile_directory"),
                        account_hint=body.get("account_hint"),
                        mcp_id=str(body.get("mcp_id") or ""),
                        new_window=bool(body.get("new_window", False)),
                    )
                    self._send_json(res)
                    return

                if path == "/api/v1/browser/tabs/cleanup":
                    if not is_loopback_request(self._client_ip(), self.headers):
                        self._send_json({"error": "Browser tab cleanup is loopback-only."}, status=403)
                        return
                    win_raw = body.get("window_id")
                    win_val = int(win_raw) if win_raw is not None and str(win_raw).strip() != "" else None
                    res = core.twin_bridge.cleanup_tabs(
                        session_id=body.get("session_id") or None,
                        browser=body.get("browser") or None,
                        profile_directory=body.get("profile_directory") or None,
                        account_hint=body.get("account_hint") or None,
                        window_id=win_val,
                        url_prefix=str(body.get("url_prefix") or ""),
                        domain=str(body.get("domain") or ""),
                        deduplicate=bool(body.get("deduplicate", True)),
                        close_zombies=bool(body.get("close_zombies", False)),
                        strip_hash=bool(body.get("strip_hash", True)),
                        strip_query=bool(body.get("strip_query", False)),
                        preserve_pinned=bool(body.get("preserve_pinned", True)),
                        preserve_active=bool(body.get("preserve_active", False)),
                        preserve_controlled=bool(body.get("preserve_controlled", True)),
                        dry_run=bool(body.get("dry_run", False)),
                    )
                    self._send_json(res)
                    return

                if path == "/api/v1/browser/windows/close-zombies":
                    if not is_loopback_request(self._client_ip(), self.headers):
                        self._send_json({"error": "Closing browser windows is loopback-only."}, status=403)
                        return
                    res = core.twin_bridge.close_zombie_windows(
                        session_id=body.get("session_id") or None,
                        browser=body.get("browser") or None,
                        profile_directory=body.get("profile_directory") or None,
                        account_hint=body.get("account_hint") or None,
                        dry_run=bool(body.get("dry_run", False)),
                    )
                    self._send_json(res)
                    return

                if path == "/api/v1/browser/windows/close":
                    if not is_loopback_request(self._client_ip(), self.headers):
                        self._send_json({"error": "Closing browser windows is loopback-only."}, status=403)
                        return
                    try:
                        wid = int(body.get("window_id") or body.get("windowId") or 0)
                    except (TypeError, ValueError):
                        wid = 0
                    if wid <= 0:
                        self._send_json({"ok": False, "error": "Valid positive window_id is required."}, status=400)
                        return
                    code, res = core.twin_bridge.close_browser_window(
                        wid,
                        session_id=body.get("session_id") or None,
                        browser=body.get("browser") or None,
                        profile_directory=body.get("profile_directory") or None,
                        account_hint=body.get("account_hint") or None,
                        dry_run=bool(body.get("dry_run", False)),
                    )
                    self._send_json(res, status=code)
                    return

                if path == "/api/v1/browser/tabs/close":
                    if not is_loopback_request(self._client_ip(), self.headers):
                        self._send_json({"error": "Closing browser tabs is loopback-only."}, status=403)
                        return
                    try:
                        tid = int(body.get("tab_id") or body.get("tabId") or 0)
                    except (TypeError, ValueError):
                        tid = 0
                    if tid <= 0:
                        self._send_json({"ok": False, "error": "Valid positive tab_id is required."}, status=400)
                        return
                    code, res = core.twin_bridge.close_browser_tab(
                        tid,
                        session_id=body.get("session_id") or None,
                        browser=body.get("browser") or None,
                        profile_directory=body.get("profile_directory") or None,
                        account_hint=body.get("account_hint") or None,
                    )
                    self._send_json(res, status=code)
                    return

                if path == "/api/v1/browser/tabs/activate":
                    if not is_loopback_request(self._client_ip(), self.headers):
                        self._send_json({"error": "Activating browser tabs is loopback-only."}, status=403)
                        return
                    try:
                        tid = int(body.get("tab_id") or body.get("tabId") or 0)
                    except (TypeError, ValueError):
                        tid = 0
                    if tid <= 0:
                        self._send_json({"ok": False, "error": "Valid positive tab_id is required."}, status=400)
                        return
                    code, res = core.twin_bridge.activate_browser_tab(
                        tid,
                        session_id=body.get("session_id") or None,
                        browser=body.get("browser") or None,
                        profile_directory=body.get("profile_directory") or None,
                        account_hint=body.get("account_hint") or None,
                        focus_window=bool(body.get("focus_window", True)),
                    )
                    self._send_json(res, status=code)
                    return

                if path == "/api/v1/browser/tabs/release":
                    if not is_loopback_request(self._client_ip(), self.headers):
                        self._send_json({"error": "Releasing browser tabs is loopback-only."}, status=403)
                        return
                    try:
                        tid = int(body.get("tab_id") or body.get("tabId") or 0)
                    except (TypeError, ValueError):
                        tid = 0
                    if tid <= 0:
                        self._send_json({"ok": False, "error": "Valid positive tab_id is required."}, status=400)
                        return
                    code, res = core.twin_bridge.release_browser_tab(
                        tid,
                        session_id=body.get("session_id") or None,
                        browser=body.get("browser") or None,
                        profile_directory=body.get("profile_directory") or None,
                        account_hint=body.get("account_hint") or None,
                        keep_debugger=bool(body.get("keep_debugger", False)),
                    )
                    self._send_json(res, status=code)
                    return

                if path in (
                    "/api/v1/twin-bridge/register",
                    "/api/v1/twin-bridge/heartbeat",
                    "/api/v1/twin-bridge/unregister",
                    "/api/v1/twin-bridge/reply",
                    "/api/v1/twin-bridge/dispatch",
                ):
                    if not is_loopback_ip(self._client_ip()):
                        self._send_json({"error": "TWiN's Bridge endpoints are strictly loopback-only."}, status=403)
                        return
                    if not core.twin_bridge.verify_bearer(self.headers.get("Authorization", "")):
                        self._send_json({"error": "Unauthorized TWiN's Bridge request."}, status=401)
                        return
                    if path == "/api/v1/twin-bridge/register":
                        self._send_json(core.twin_bridge.register_session(body))
                        return
                    if path == "/api/v1/twin-bridge/heartbeat":
                        self._send_json(core.twin_bridge.heartbeat_session(body))
                        return
                    if path == "/api/v1/twin-bridge/unregister":
                        self._send_json(core.twin_bridge.unregister_session(str(body.get("session_id") or "")))
                        return
                    if path == "/api/v1/twin-bridge/reply":
                        self._send_json(core.twin_bridge.resolve_reply(body))
                        return
                    if path == "/api/v1/twin-bridge/dispatch":
                        code, res = core.twin_bridge.dispatch_command(
                            str(body.get("action") or ""),
                            body.get("params") if isinstance(body.get("params"), dict) else {},
                            session_id=body.get("session_id"),
                            browser=body.get("browser"),
                            profile_directory=body.get("profile_directory"),
                            account_hint=body.get("account_hint"),
                            mcp_id=str(body.get("mcp_id") or ""),
                            timeout=float(body.get("timeout") or 45.0),
                        )
                        self._send_json(res, status=code)
                        return

                if path == "/api/v1/twin-bridge/register-origin":
                    if not is_loopback_ip(self._client_ip()):
                        self._send_json({"error": "Origin registration is loopback-only."}, status=403)
                        return
                    origin_hdr = (self.headers.get("Origin") or "").strip()
                    code, res = core.twin_bridge.register_extension_origin(
                        str(body.get("extension_id") or ""),
                        origin_header=origin_hdr,
                        require_manifest_match=bool(body.get("require_manifest_match", True)),
                    )
                    if origin_hdr.startswith(("chrome-extension://", "moz-extension://")):
                        raw_bytes = json.dumps(res, default=str).encode("utf-8")
                        self.send_response(code)
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                        self.send_header("Access-Control-Allow-Origin", origin_hdr)
                        self.send_header("Content-Length", str(len(raw_bytes)))
                        self.send_header("Cache-Control", "no-store")
                        self.end_headers()
                        self.wfile.write(raw_bytes)
                        return
                    self._send_json(res, status=code)
                    return

                if path == "/api/v1/twin-bridge/install-native-host":
                    if not is_loopback_ip(self._client_ip()):
                        self._send_json({"error": "Native host install is loopback-only."}, status=403)
                        return
                    ext_ids = body.get("extension_ids") if isinstance(body.get("extension_ids"), list) else None
                    res = ensure_native_messaging_registered(
                        daemon_port=core.cfg.daemon_port,
                        extra_extension_ids=[str(x) for x in ext_ids] if ext_ids else None,
                        dry_run=bool(body.get("dry_run", False)),
                    )
                    core.twin_bridge.refresh_auth()
                    self._send_json(res)
                    return

                if path == "/api/v1/twin-bridge/bind-profile":
                    if not is_loopback_ip(self._client_ip()):
                        self._send_json({"error": "Profile binding is loopback-only."}, status=403)
                        return
                    res = core.twin_bridge.bind_session_profile(
                        str(body.get("session_id") or ""),
                        str(body.get("profile_directory") or ""),
                    )
                    self._send_json(res, status=200 if res.get("ok") else 404)
                    return

                if path == "/api/v1/tls/trust":
                    res = install_ca_trust(
                        core.cfg,
                        core._get_all_tls_hostnames(),
                        dry_run=bool(body.get("dry_run", False)),
                    )
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path in ("/api/v1/tls/regenerate", "/api/v1/certs/reconcile"):
                    force_flag = True if path == "/api/v1/tls/regenerate" else bool(body.get("force", False))
                    extra_h = body.get("extra_hostnames") if isinstance(body.get("extra_hostnames"), list) else None
                    res = core.reconcile_certificates(
                        force=force_flag,
                        extra_hostnames=[str(x) for x in extra_h] if extra_h else None,
                        reason=str(body.get("reason") or ("manual_regenerate" if force_flag else "manual_reconcile")),
                        announce_mdns=bool(body.get("announce_mdns", True)),
                    )
                    core.notify_state_changed()
                    self._send_json({"status": "regenerated" if res.get("regenerated") else "up_to_date", **res})
                    return

                if path == "/api/v1/certs/custom-domains":
                    dom = str(body.get("domain") or "").strip()
                    res = add_custom_domain(core.cfg, dom)
                    sync_res = core.reconcile_certificates(
                        force=False,
                        reason=f"custom_domain_added:{res['domain']}",
                        announce_mdns=True,
                    )
                    core.notify_state_changed()
                    self._send_json({**res, "tls_sync": sync_res})
                    return

                if path == "/api/v1/certs/issue":
                    if not is_loopback_ip(self._client_ip()):
                        self._send_json({"error": "Issuing standalone private-key certificates is loopback-only."}, status=403)
                        return
                    cn = str(body.get("common_name") or "").strip()
                    dns_sans = body.get("dns_sans") if isinstance(body.get("dns_sans"), list) else None
                    ip_sans = body.get("ip_sans") if isinstance(body.get("ip_sans"), list) else None
                    res = issue_service_certificate(
                        core.cfg,
                        common_name=cn,
                        dns_sans=[str(x) for x in dns_sans] if dns_sans else None,
                        ip_sans=[str(x) for x in ip_sans] if ip_sans else None,
                        validity_days=int(body.get("validity_days") or 397),
                        export_pfx=bool(body.get("export_pfx", False)),
                        pfx_passphrase=str(body.get("pfx_passphrase") or ""),
                        output_dir=body.get("output_dir") or None,
                    )
                    core.db.add_event(
                        "tls_service_cert_issued",
                        f"Issued standalone service certificate for {res['common_name']} ({res['cert_path']}).",
                        severity="info",
                        payload={"common_name": res["common_name"], "cert_path": res["cert_path"]},
                    )
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path == "/api/v1/certs/mdns/announce":
                    joined = core.mdns.refresh_multicast_membership() if core.mdns.active else []
                    targets = body.get("hostnames") if isinstance(body.get("hostnames"), list) else list(core._get_intranet_mdns_hostnames())
                    sent = core.mdns.announce_hostnames(targets) if core.mdns.active else 0
                    self._send_json(
                        {
                            "status": "announced" if core.mdns.active else "mdns_inactive",
                            "mdns_active": core.mdns.active,
                            "interfaces": joined,
                            "hostnames": sorted(set(str(h) for h in targets)),
                            "packets_sent": sent,
                        }
                    )
                    return

                if path == "/api/v1/certs/ca/rotate":
                    if not is_loopback_ip(self._client_ip()):
                        self._send_json({"error": "Root CA rotation is loopback-only."}, status=403)
                        return
                    dry = bool(body.get("dry_run", True))
                    confirm = bool(body.get("confirm", False))
                    if dry or not confirm:
                        self._send_json(
                            {
                                "status": "dry_run",
                                "warning": "Rotating the Roshi Local Root CA creates a brand-new CA keypair (backing up the old CA) and requires re-trusting the CA on this host and LAN devices. Pass dry_run=False and confirm=True to proceed.",
                                "current_ca": core.get_certificates_status().get("ca"),
                            }
                        )
                        return
                    res = core.reconcile_certificates(force=True, force_ca=True, reason="ca_rotated", announce_mdns=True)
                    core.db.add_event(
                        "tls_ca_rotated",
                        "Rotated Roshi Local Root CA and hot-reloaded Port-443 leaf certificate.",
                        severity="warn",
                    )
                    core.notify_state_changed()
                    self._send_json({"status": "ca_rotated", **res})
                    return

                if path == "/api/v1/certs/ca/export-sync":
                    if not is_loopback_ip(self._client_ip()):
                        self._send_json({"error": "CA sync export is loopback-only."}, status=403)
                        return
                    res = export_ca_sync_bundle(
                        core.cfg,
                        passphrase=str(body.get("passphrase") or ""),
                        output_path=body.get("output_path") or None,
                    )
                    self._send_json(res)
                    return

                if path == "/api/v1/certs/ca/import-sync":
                    if not is_loopback_ip(self._client_ip()):
                        self._send_json({"error": "CA sync import is loopback-only."}, status=403)
                        return
                    res = import_ca_sync_bundle(
                        core.cfg,
                        bundle_path=str(body.get("bundle_path") or ""),
                        passphrase=str(body.get("passphrase") or ""),
                        hostnames=core._get_all_tls_hostnames(),
                        extra_ips=core._get_tls_extra_ips(),
                    )
                    core.reconcile_certificates(force=True, reason="ca_sync_imported", announce_mdns=True)
                    core.notify_state_changed()
                    self._send_json(res)
                    return

                if path == "/api/v1/daemon/autostart":
                    act = str(body.get("action") or "install").lower()
                    if act == "remove":
                        res = remove_os_autostart()
                    else:
                        res = install_os_autostart(core.cfg, dry_run=bool(body.get("dry_run", False)))
                    self._send_json(res)
                    return

                if path == "/api/v1/daemon/shutdown":
                    self._send_json({"status": "shutting_down"})
                    threading.Thread(target=lambda: (time.sleep(0.2), core.stop_monitor(), os._exit(0)), daemon=True).start()
                    return

                self._send_json({"error": f"Unknown endpoint: {path}"}, status=404)
            except KeyError as exc:
                self._send_json({"error": str(exc)}, status=404)
            except (ValueError, RuntimeError) as exc:
                self._send_json({"error": str(exc)}, status=400)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=500)

        def do_DELETE(self) -> None:  # noqa: N802
            if self._maybe_proxy_by_hostname("DELETE"):
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path == "/api/v1/hosting/session":
                from .lan_share import build_clear_session_cookie_header

                self._send_json(
                    {"status": "signed_out"},
                    extra_headers={"Set-Cookie": build_clear_session_cookie_header()},
                )
                return
            if not self._check_auth():
                return
            try:
                if path.startswith("/api/v1/servers/"):
                    sid = urllib.parse.unquote(path.split("/")[4])
                    res = core.supervisor.unregister_server(sid, stop_if_running=True)
                    core.reconcile_certificates(force=False, reason=f"server_unregistered:{sid}", announce_mdns=True)
                    core.notify_state_changed()
                    self._send_json(res)
                    return
                if path.startswith("/api/v1/certs/custom-domains/"):
                    dom = urllib.parse.unquote(path.split("/", 5)[5])
                    res = remove_custom_domain(core.cfg, dom)
                    sync_res = core.reconcile_certificates(force=False, reason=f"custom_domain_removed:{dom}", announce_mdns=True)
                    core.notify_state_changed()
                    self._send_json({**res, "tls_sync": sync_res})
                    return
                if path.startswith("/api/v1/allowlist/"):
                    rid = urllib.parse.unquote(path.split("/")[4])
                    ok = core.db.delete_allowlist_rule(rid)
                    core.notify_state_changed()
                    self._send_json({"status": "deleted" if ok else "not_found", "rule_id": rid})
                    return
                self._send_json({"error": f"Unknown endpoint: {path}"}, status=404)
            except KeyError as exc:
                self._send_json({"error": str(exc)}, status=404)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=500)

    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

        def handle_error(self, request: Any, client_address: Any) -> None:
            import ssl as _ssl

            _, exc, _ = sys.exc_info()
            if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError, _ssl.SSLError)):
                return
            super().handle_error(request, client_address)

    if bind_port not in (0, 80, 443):
        from .lan_share import bind_http_server_with_fallback

        srv, actual_port, fell_back = bind_http_server_with_fallback(
            ReusableThreadingHTTPServer, bind_host, bind_port, Handler
        )
        if fell_back and actual_port > 0:
            core.cfg.daemon_port = actual_port
        return srv
    return ReusableThreadingHTTPServer((bind_host, bind_port), Handler)


# ── Background Daemon Control ─────────────────────────────────────────────────


def is_daemon_running(cfg: ServerManagerConfig) -> tuple[bool, dict[str, Any]]:
    headers = {"Authorization": f"Bearer {cfg.daemon_token}"} if cfg.daemon_token else {}
    verify = build_client_ssl_context(cfg)
    urls = [cfg.daemon_base_url.rstrip("/")]
    lb = cfg.daemon_loopback_url.rstrip("/")
    if lb not in urls:
        urls.append(lb)
    for base in urls:
        try:
            with httpx.Client(timeout=1.5, trust_env=False, verify=verify) as client:
                r = client.get(f"{base}/api/v1/health", headers=headers)
                if r.status_code == 200:
                    return (True, r.json())
        except Exception:
            continue
    return (False, {})


def start_daemon_background(cfg: ServerManagerConfig, wait_sec: float = 8.0) -> dict[str, Any]:
    up, info = is_daemon_running(cfg)
    if up:
        return {"status": "already_running", "dashboard_url": cfg.dashboard_url, **info}

    cfg.ensure_dirs()
    log_path = cfg.logs_dir / "daemon.log"
    log_fh = open(log_path, "ab")
    repo_root = str(Path(__file__).resolve().parent.parent)
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = repo_root + (os.pathsep + existing_pp if existing_pp else "")

    py_exe = sys.executable
    try:
        from .process_identity import ensure_branded_launcher

        venv_dir = Path(sys.executable).resolve().parent.parent
        if not (venv_dir / "pyvenv.cfg").exists():
            cand = Path.home() / ".cache" / "roshi-server-manager-mcp" / "venv"
            if (cand / "pyvenv.cfg").exists():
                venv_dir = cand
        logo_png = Path(repo_root) / "assets" / "logo.png"
        branded_exe, extra_env = ensure_branded_launcher(
            plugin_id="roshi-server-manager-mcp",
            display_name="Roshi's Server Manager MCP",
            venv_dir=venv_dir,
            logo_png_path=logo_png if logo_png.exists() else None,
        )
        if branded_exe.exists():
            py_exe = str(branded_exe)
            env.update(extra_env)
    except Exception:
        if sys.platform == "win32":
            pyw = Path(py_exe).with_name("pythonw.exe")
            if pyw.exists():
                py_exe = str(pyw)

    cmd = [
        py_exe,
        "-m",
        "server_manager_mcp.daemon",
        "serve",
        "--host",
        cfg.daemon_host,
        "--port",
        str(cfg.daemon_port),
    ]
    if cfg.hosting_mode == "intranet" or cfg.require_auth or cfg.daemon_host not in ("127.0.0.1", "localhost", "::1"):
        ensure_daemon_token(cfg, rotate=False)
        cmd.append("--require-auth")
    kwargs: dict[str, Any] = {
        "env": env,
        "stdout": log_fh,
        "stderr": subprocess.STDOUT,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    else:
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **kwargs)
    log_fh.close()

    deadline = time.time() + wait_sec
    while time.time() < deadline:
        up, info = is_daemon_running(cfg)
        if up:
            return {"status": "started", "pid": info.get("pid", proc.pid), "dashboard_url": cfg.dashboard_url, "log_path": str(log_path)}
        time.sleep(0.25)

    return {
        "status": "starting_timeout",
        "pid": proc.pid,
        "dashboard_url": cfg.dashboard_url,
        "log_path": str(log_path),
    }


def stop_daemon_background(cfg: ServerManagerConfig) -> dict[str, Any]:
    up, info = is_daemon_running(cfg)
    if not up:
        return {"status": "not_running"}
    headers = {"Authorization": f"Bearer {cfg.daemon_token}"} if cfg.daemon_token else {}
    verify = build_client_ssl_context(cfg)
    shutdown_sent = False
    for base in (cfg.daemon_base_url.rstrip("/"), cfg.daemon_loopback_url.rstrip("/")):
        try:
            with httpx.Client(timeout=2.5, trust_env=False, verify=verify) as client:
                client.post(f"{base}/api/v1/daemon/shutdown", headers=headers)
            shutdown_sent = True
            break
        except Exception:
            continue
    if not shutdown_sent:
        pid = info.get("pid")
        if pid and psutil.pid_exists(int(pid)):
            try:
                psutil.Process(int(pid)).terminate()
            except Exception:
                pass
    time.sleep(0.4)
    return {"status": "stopped", "pid": info.get("pid")}


def serve_forever(host: str | None = None, port: int | None = None, require_auth: bool = False) -> int:
    try:
        from .process_identity import apply_current_process_identity

        apply_current_process_identity("roshi-server-manager-mcp", "Roshi's Server Manager MCP")
    except Exception:
        pass
    cfg = load_config()
    if host:
        cfg.daemon_host = host
    if port is not None:
        cfg.daemon_port = int(port)
    # Single-instance guard: never spawn a duplicate daemon on an ephemeral fallback port
    # (which would overwrite twin_bridge_auth.json and split-brain TWiN's Bridge SSE streams!)
    if cfg.daemon_port > 0:
        already_up, existing_info = is_daemon_running(cfg)
        existing_pid = int(existing_info.get("pid") or 0) if isinstance(existing_info, dict) else 0
        if already_up and existing_pid != os.getpid():
            return 0
    explicit_require_auth = bool(require_auth)
    if cfg.hosting_mode == "intranet" or cfg.daemon_host not in ("127.0.0.1", "localhost", "::1"):
        ensure_daemon_token(cfg, rotate=False)
        if cfg.hosting_mode == "intranet" and cfg.require_auth:
            require_auth = True
    core = DaemonCore(cfg)
    server = build_http_server(
        core,
        host=cfg.daemon_host,
        port=cfg.daemon_port,
        require_auth=require_auth,
        allow_loopback_without_auth=not explicit_require_auth,
    )

    any_intranet = cfg.hosting_mode == "intranet" or any(
        s.get("expected_exposure") in ("intranet", "exposed_internet") for s in core.db.list_servers()
    )
    proxy_bind_host = "0.0.0.0" if any_intranet else "127.0.0.1"
    if any_intranet:
        ensure_daemon_token(cfg, rotate=False)
    proxy_require_auth = bool(any_intranet)

    # Opportunistic port-80 reverse-proxy listener so `http://roshi.servers.local/`
    # (and `http://roshi.<service>.local/`) work with NO port number whenever port 80 is bindable!
    port80_server: ThreadingHTTPServer | None = None
    if cfg.daemon_port != 80:
        try:
            port80_server = build_http_server(
                core,
                host=proxy_bind_host,
                port=80,
                require_auth=proxy_require_auth,
                allow_loopback_without_auth=not explicit_require_auth,
            )
            core.port_80_active = True
            threading.Thread(
                target=port80_server.serve_forever,
                kwargs={"poll_interval": 0.5},
                daemon=True,
                name="rsm-port80-router",
            ).start()
        except OSError:
            core.port_80_active = False
            port80_server = None

    # Opportunistic port-443 HTTPS reverse-proxy listener using DynamicSNIManager
    # so `https://roshi.<service>.local/` + mDNS hostnames hot-reload with ZERO restarts!
    port443_server: ThreadingHTTPServer | None = None
    if cfg.daemon_port != 443:
        try:
            core.sni_manager = DynamicSNIManager(
                core.cfg,
                get_hostnames_fn=core._get_all_tls_hostnames,
                get_extra_ips_fn=core._get_tls_extra_ips,
                is_allowed_sni_fn=core._is_allowed_sni_hostname,
                on_reload_fn=core._record_cert_reload_event,
            )
            port443_server = build_http_server(
                core,
                host=proxy_bind_host,
                port=443,
                require_auth=proxy_require_auth,
                allow_loopback_without_auth=not explicit_require_auth,
            )
            port443_server.socket = core.sni_manager.master_context.wrap_socket(port443_server.socket, server_side=True)
            core.port_443_active = True
            threading.Thread(
                target=port443_server.serve_forever,
                kwargs={"poll_interval": 0.5},
                daemon=True,
                name="rsm-port443-https",
            ).start()
        except Exception:
            core.port_443_active = False
            core.sni_manager = None
            if port443_server is not None:
                try:
                    port443_server.server_close()
                except Exception:
                    pass
                port443_server = None

    cfg.daemon_pid_path.write_text(str(os.getpid()), encoding="utf-8")
    core.start_monitor()
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        core.stop_monitor()
        server.server_close()
        if port80_server is not None:
            try:
                port80_server.shutdown()
                port80_server.server_close()
            except Exception:
                pass
        if port443_server is not None:
            try:
                port443_server.shutdown()
                port443_server.server_close()
            except Exception:
                pass
        try:
            cfg.daemon_pid_path.unlink(missing_ok=True)
        except Exception:
            pass
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Roshi's Server Manager Always-On Daemon")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Run daemon in foreground")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--require-auth", action="store_true")

    sub.add_parser("start", help="Start daemon in background")
    sub.add_parser("stop", help="Stop background daemon")
    sub.add_parser("status", help="Check daemon status")

    args = parser.parse_args()
    cfg = load_config()
    if args.cmd == "serve":
        return serve_forever(host=args.host, port=args.port, require_auth=args.require_auth)
    if args.cmd == "start":
        print(json.dumps(start_daemon_background(cfg), indent=2))
        return 0
    if args.cmd == "stop":
        print(json.dumps(stop_daemon_background(cfg), indent=2))
        return 0
    if args.cmd == "status":
        up, info = is_daemon_running(cfg)
        print(json.dumps({"running": up, "dashboard_url": cfg.dashboard_url, **info}, indent=2))
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
