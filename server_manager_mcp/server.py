"""FastMCP server for Roshi's Server Manager MCP."""

from __future__ import annotations

import json
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:  # pragma: no cover - fallback for mcp 1.x
    from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[assignment]

from .client import ServerManagerClient
from .config import load_config
from .daemon import (
    is_daemon_running,
    start_daemon_background,
    stop_daemon_background,
)
from .desktop_app import (
    APP_NAME,
    APP_SHORT_NAME,
    CANONICAL_HOSTNAME,
    open_dashboard_window,
)
from .platform_net import install_os_autostart, remove_os_autostart

mcp = MCPServer(
    "roshi-server-manager-mcp",
    instructions=(
        "Cross-platform local server & port manager and network security guardian. "
        "Handles server registration (with avatars & blurbs), port allocation, start/stop/restart, "
        "port & exposure discovery (local_only / intranet / exposed_internet), live local-vs-internet network traffic, "
        "behavioral threat detection (beacons, C2, reverse shells, LOLBins, suspicious listeners), and "
        "Roshi's Keisaku warning & remediation workflow. Always default to dry_run=True before executing "
        "a Keisaku strike or firewall block from an agent tool call unless the user explicitly confirmed."
    ),
)


def _client() -> ServerManagerClient:
    return ServerManagerClient(load_config(), auto_start=True)


def _fmt(data: Any) -> str:
    return json.dumps(data, indent=2, default=str)


@mcp.tool()
def server_manager_doctor() -> str:
    """Inspect OS/firewall adapter, always-on daemon health, registered server count, open port exposure counts, and active threat alerts."""
    return _fmt(_client().get("/api/v1/doctor"))


@mcp.tool()
def manage_daemon(action: str = "status", dry_run: bool = False) -> str:
    """Control the always-on local Server Manager Daemon & web dashboard.

    Actions: status, start, stop, restart, dashboard_url, install_autostart, remove_autostart.
    """
    cfg = load_config()
    act = (action or "status").strip().lower()
    if act == "status":
        up, info = is_daemon_running(cfg)
        return _fmt({"running": up, "dashboard_url": cfg.dashboard_url, **info})
    if act == "start":
        return _fmt(start_daemon_background(cfg))
    if act == "stop":
        return _fmt(stop_daemon_background(cfg))
    if act == "restart":
        stop_daemon_background(cfg)
        return _fmt(start_daemon_background(cfg))
    if act == "dashboard_url":
        up, _ = is_daemon_running(cfg)
        if not up:
            start_daemon_background(cfg)
        return _fmt({"dashboard_url": cfg.dashboard_url, "events_sse_url": f"{cfg.daemon_base_url}/api/v1/events"})
    if act == "install_autostart":
        return _fmt(install_os_autostart(cfg, dry_run=dry_run))
    if act == "remove_autostart":
        return _fmt(remove_os_autostart())
    return _fmt({"status": "error", "error": f"Unknown action '{action}'."})


@mcp.tool()
def open_dashboard(start_path: str = "/") -> str:
    """Open Roshi's Server Manager dashboard (https://roshi.servers.local/) as an installed local PWA/Desktop App (preferred) or native chromeless app window.

    Automatically starts the local daemon if needed and delegates across isolated Windows desktops.
    """
    cfg = load_config()
    res = open_dashboard_window(
        app_name=APP_NAME,
        short_name=APP_SHORT_NAME,
        canonical_hostname=CANONICAL_HOSTNAME,
        port=cfg.daemon_port,
        state_dir=cfg.state_dir,
        ensure_daemon_fn=lambda: start_daemon_background(cfg),
        bearer_token=cfg.daemon_token or "",
        start_path=start_path or "/",
    )
    return _fmt(res)


@mcp.tool()
def manage_hosting(action: str = "status", require_auth: bool = True) -> str:
    """Manage Server Manager's own Local-Only / Intranet (LAN) hosting and Bearer authentication.

    Actions: status, enable_intranet, disable_intranet, start, stop, rotate_token.
    """
    cfg = load_config()
    act = (action or "status").strip().lower().replace("-", "_")
    if act == "start":
        return _fmt(start_daemon_background(cfg))
    if act == "stop":
        return _fmt(stop_daemon_background(cfg))
    if act == "status":
        return _fmt(_client().get_hosting())
    if act == "enable_intranet":
        return _fmt(_client().set_hosting(mode="intranet", require_auth=require_auth))
    if act == "disable_intranet":
        return _fmt(_client().set_hosting(mode="local_only"))
    if act == "rotate_token":
        return _fmt(_client().set_hosting(rotate_token=True))
    return _fmt({"status": "error", "error": f"Unknown hosting action '{action}'."})


@mcp.tool()
def set_server_exposure(
    server_id: str,
    exposure: str = "local_only",
    require_auth: bool = True,
    dry_run: bool = False,
) -> str:
    """Toggle any registered server or canonical Roshi MCP between 'local_only' and 'intranet' (LAN).

    Updates Server Manager's exposure policy, LAN reverse-proxy allowlist, and mDNS answers,
    and pushes POST /api/v1/hosting to sibling Roshi MCPs so Bearer auth is enabled automatically.
    """
    return _fmt(
        _client().set_server_exposure(
            server_id=server_id,
            exposure=exposure,
            require_auth=require_auth,
            dry_run=dry_run,
        )
    )


@mcp.tool()
def list_servers() -> str:
    """List all registered servers with their avatars, blurbs, status, ports, and live network exposure."""
    return _fmt(_client().get("/api/v1/servers"))


@mcp.tool()
def register_server(
    name: str,
    blurb: str = "",
    port: int | None = None,
    local_hostname: str = "",
    command: str = "",
    args: list[str] | None = None,
    cwd: str = "",
    bind_host: str = "127.0.0.1",
    expected_exposure: str = "local_only",
    category: str = "",
    avatar_kind: str = "preset",
    avatar_value: str = "",
    health_url: str = "",
    tags: list[str] | None = None,
    auto_start: bool = False,
    auto_restart: bool = False,
    server_id: str | None = None,
) -> str:
    """Register or update a server with its port, local hostname (e.g. roshi.speech.local), blurb, avatar, command, and exposure policy."""
    payload = {
        "server_id": server_id,
        "name": name,
        "blurb": blurb,
        "port": port,
        "local_hostname": local_hostname,
        "command": command,
        "args": args or [],
        "cwd": cwd,
        "bind_host": bind_host,
        "expected_exposure": expected_exposure,
        "category": category,
        "avatar_kind": avatar_kind,
        "avatar_value": avatar_value,
        "health_url": health_url,
        "tags": tags or [],
        "auto_start": auto_start,
        "auto_restart": auto_restart,
    }
    return _fmt(_client().post("/api/v1/servers", payload))


@mcp.tool()
def manage_local_hostnames(action: str = "list", dry_run: bool = True) -> str:
    """List or sync local `roshi.<service>.local` hostnames to the OS hosts file (Windows/macOS/Linux) plus zero-config `.localhost` aliases.

    Actions: list, sync.
    """
    act = (action or "list").strip().lower()
    if act == "sync":
        return _fmt(_client().post("/api/v1/hostnames/sync", {"dry_run": dry_run}))
    return _fmt(_client().get("/api/v1/hostnames"))


@mcp.tool()
def manage_local_https(action: str = "status", dry_run: bool = True) -> str:
    """Inspect, set up, trust, reconcile, or regenerate the shared Roshi Local Root CA & multi-SAN TLS cert powering HTTPS on port 443 for all `roshi.*.local` and mDNS domains.

    Actions: status, setup (trust CA + sync roshi.*.local hosts in one step), trust, reconcile (auto-sync SANs + zero-restart Port-443 hot-reload + mDNS announce), regenerate (force reissue + live hot-reload), trust_audit, announce_mdns.
    """
    act = (action or "status").strip().lower()
    if act == "setup":
        return _fmt(_client().post("/api/v1/install/setup", {"trust_ca": True, "sync_hosts": True, "dry_run": dry_run}))
    if act == "trust":
        return _fmt(_client().post("/api/v1/tls/trust", {"dry_run": dry_run}))
    if act == "reconcile":
        return _fmt(_client().post("/api/v1/certs/reconcile", {"force": False, "announce_mdns": True}))
    if act == "regenerate":
        return _fmt(_client().post("/api/v1/tls/regenerate", {"announce_mdns": True}))
    if act in ("trust_audit", "audit"):
        return _fmt(_client().get("/api/v1/certs/trust-audit"))
    if act in ("announce_mdns", "mdns"):
        return _fmt(_client().post("/api/v1/certs/mdns/announce", {}))
    return _fmt(_client().get("/api/v1/tls"))


@mcp.tool()
def manage_certificates(
    action: str = "status",
    domain: str = "",
    common_name: str = "",
    dns_sans: list[str] | None = None,
    ip_sans: list[str] | None = None,
    validity_days: int = 397,
    export_pfx: bool = False,
    dry_run: bool = True,
) -> str:
    """Manage Roshi's shared Local Root CA, live Port-443 hot-reloading leaf certs, custom local domains, mDNS announcements, and standalone service cert issuance.

    Actions:
      - status: Full parsed X.509 CA + leaf inspection, SAN drift, expiry countdown, and live Port-443 SNI status.
      - reconcile: Sync SANs/IPs across all registered MCPs, discovered plugins, and custom domains + zero-restart Port-443 hot-reload + mDNS announce.
      - regenerate: Force-reissue leaf cert and hot-reload Port 443 live.
      - trust_audit: Audit trust across OS Root, Node.js, Python, Git, and Firefox.
      - add_domain / remove_domain / list_domains: Manage custom local domains with instant cert hot-reload.
      - issue_cert / list_issued: Issue or list standalone PEM/PFX certs signed by the Roshi Local Root CA.
      - announce_mdns: Broadcast unsolicited RFC 6762 mDNS announcements for active `.local` hostnames.
    """
    act = (action or "status").strip().lower().replace("-", "_")
    if act == "reconcile":
        return _fmt(_client().post("/api/v1/certs/reconcile", {"force": False, "announce_mdns": True}))
    if act == "regenerate":
        return _fmt(_client().post("/api/v1/tls/regenerate", {"announce_mdns": True}))
    if act in ("trust_audit", "audit"):
        return _fmt(_client().get("/api/v1/certs/trust-audit"))
    if act == "list_domains":
        return _fmt(_client().get("/api/v1/certs/custom-domains"))
    if act == "add_domain":
        return _fmt(_client().post("/api/v1/certs/custom-domains", {"domain": domain}))
    if act == "remove_domain":
        import urllib.parse as _up

        return _fmt(_client().delete(f"/api/v1/certs/custom-domains/{_up.quote(domain, safe='')}"))
    if act == "list_issued":
        return _fmt(_client().get("/api/v1/certs/issued"))
    if act == "issue_cert":
        if dry_run:
            return _fmt(
                {
                    "status": "dry_run",
                    "common_name": common_name,
                    "dns_sans": dns_sans or [common_name],
                    "ip_sans": ip_sans or [],
                    "validity_days": validity_days,
                    "export_pfx": export_pfx,
                    "note": "Re-run with dry_run=False to issue and write the signed certificate and private key.",
                }
            )
        return _fmt(
            _client().post(
                "/api/v1/certs/issue",
                {
                    "common_name": common_name,
                    "dns_sans": dns_sans or [],
                    "ip_sans": ip_sans or [],
                    "validity_days": validity_days,
                    "export_pfx": export_pfx,
                },
            )
        )
    if act == "announce_mdns":
        return _fmt(_client().post("/api/v1/certs/mdns/announce", {}))
    return _fmt(_client().get("/api/v1/certs/status"))


@mcp.tool()
def manage_browser_profiles(
    action: str = "list",
    browser: str = "chrome",
    account_hint: str = "",
    profile_directory: str = "",
    mcp_id: str = "",
    url: str = "",
    new_window: bool = False,
) -> str:
    """Discover Chromium `--profile-directory` profiles, map accounts/MCPs to profiles, or launch Chrome directly to a target URL in the exact profile (even when closed).

    Actions:
      - list: List discovered Chrome/Edge/Brave profiles from Local State + saved account mappings.
      - resolve: Resolve which `--profile-directory` matches `account_hint` (email/alias/profile name).
      - map: Save a persistent `account_hint` -> `profile_directory` mapping in shared TWiN/Roshi-MCP preferences.
      - unmap: Remove a saved mapping.
      - open: Open `url` directly in the resolved `--profile-directory` (auto-launches Chrome if closed).
    """
    act = (action or "list").strip().lower()
    if act == "resolve":
        return _fmt(
            _client().get(
                "/api/v1/browser/profiles",
                params={"browser": browser, "account": account_hint, "mcp_id": mcp_id},
            )
        )
    if act in ("map", "unmap"):
        return _fmt(
            _client().post(
                "/api/v1/browser/profiles/map",
                {
                    "action": act,
                    "browser": browser,
                    "account_key": account_hint,
                    "profile_directory": profile_directory,
                    "mcp_id": mcp_id,
                },
            )
        )
    if act == "open":
        return _fmt(
            _client().post(
                "/api/v1/browser/open",
                {
                    "url": url,
                    "browser": browser,
                    "profile_directory": profile_directory or None,
                    "account_hint": account_hint or None,
                    "mcp_id": mcp_id,
                    "new_window": new_window,
                },
            )
        )
    return _fmt(_client().get("/api/v1/browser/profiles", params={"browser": browser} if browser else None))


@mcp.tool()
def manage_twin_bridge(
    action: str = "status",
    browser: str = "",
    profile_directory: str = "",
    account_hint: str = "",
    extension_id: str = "",
    session_id: str = "",
    dry_run: bool = False,
) -> str:
    """Manage TWiN's Bridge MV3 extension sessions and OS Native Messaging registration (`com.twin.roshi_bridge`).

    Actions:
      - status / sessions: Show connected TWiN's Bridge browser sessions, active controlled tabs, and recent activity.
      - install: Install or refresh OS-native Native Messaging host manifests for Chrome, Edge, Brave, Vivaldi, Opera, Chromium, and Firefox.
      - register_extension: Authorize a specific unpacked or Store Chrome/Edge `extension_id` in Native Messaging `allowed_origins`.
      - bind_profile: Bind a live TWiN's Bridge `session_id` to a specific `--profile-directory`.
    """
    act = (action or "status").strip().lower()
    if act == "install":
        return _fmt(
            _client().post(
                "/api/v1/twin-bridge/install-native-host",
                {
                    "extension_ids": [extension_id] if extension_id else None,
                    "dry_run": dry_run,
                },
            )
        )
    if act in ("register_extension", "register-extension", "register"):
        return _fmt(
            _client().post(
                "/api/v1/twin-bridge/register-origin",
                {
                    "extension_id": extension_id,
                    "require_manifest_match": False,
                },
            )
        )
    if act in ("bind_profile", "bind-profile"):
        return _fmt(
            _client().post(
                "/api/v1/twin-bridge/bind-profile",
                {
                    "session_id": session_id,
                    "profile_directory": profile_directory,
                },
            )
        )
    if act in ("windows", "tabs"):
        wparams: dict[str, Any] = {}
        if browser:
            wparams["browser"] = browser
        if profile_directory:
            wparams["profile_directory"] = profile_directory
        if account_hint:
            wparams["account_hint"] = account_hint
        if session_id:
            wparams["session_id"] = session_id
        return _fmt(_client().get("/api/v1/browser/windows", params=wparams or None))
    params = {}
    if browser:
        params["browser"] = browser
    if profile_directory:
        params["profile_directory"] = profile_directory
    if account_hint:
        params["account_hint"] = account_hint
    return _fmt(_client().get("/api/v1/twin-bridge/status", params=params or None))


@mcp.tool()
def list_browser_windows(
    browser: str = "",
    profile_directory: str = "",
    account_hint: str = "",
    session_id: str = "",
    include_tabs: bool = True,
) -> str:
    """List open browser windows, tabs, duplicate tabs, and zombie single-tab windows across paired TWiN's Bridge profiles (Domain Blocklist filtered)."""
    params: dict[str, Any] = {"include_tabs": "true" if include_tabs else "false"}
    if browser:
        params["browser"] = browser
    if profile_directory:
        params["profile_directory"] = profile_directory
    if account_hint:
        params["account_hint"] = account_hint
    if session_id:
        params["session_id"] = session_id
    return _fmt(_client().get("/api/v1/browser/windows", params=params))


@mcp.tool()
def cleanup_tabs(
    browser: str = "",
    profile_directory: str = "",
    account_hint: str = "",
    session_id: str = "",
    window_id: int | None = None,
    url_prefix: str = "",
    domain: str = "",
    deduplicate: bool = True,
    close_zombies: bool = False,
    strip_hash: bool = True,
    strip_query: bool = False,
    preserve_pinned: bool = True,
    preserve_active: bool = False,
    preserve_controlled: bool = True,
    dry_run: bool = True,
) -> str:
    """Deduplicate open tabs (and optionally close zombie single-tab windows) across paired TWiN's Bridge browser profiles while preserving pinned tabs, active/controlled tabs, and each profile's last remaining tab. Defaults to dry_run=True; set dry_run=False to close planned tabs."""
    payload: dict[str, Any] = {
        "deduplicate": deduplicate,
        "close_zombies": close_zombies,
        "strip_hash": strip_hash,
        "strip_query": strip_query,
        "preserve_pinned": preserve_pinned,
        "preserve_active": preserve_active,
        "preserve_controlled": preserve_controlled,
        "dry_run": dry_run,
    }
    if browser:
        payload["browser"] = browser
    if profile_directory:
        payload["profile_directory"] = profile_directory
    if account_hint:
        payload["account_hint"] = account_hint
    if session_id:
        payload["session_id"] = session_id
    if window_id is not None:
        payload["window_id"] = window_id
    if url_prefix:
        payload["url_prefix"] = url_prefix
    if domain:
        payload["domain"] = domain
    return _fmt(_client().post("/api/v1/browser/tabs/cleanup", payload, timeout=30.0))


@mcp.tool()
def close_zombie_windows(
    browser: str = "",
    profile_directory: str = "",
    account_hint: str = "",
    session_id: str = "",
    dry_run: bool = True,
) -> str:
    """Close leftover single-tab zombie windows (blank, new-tab, or idle https://roshi.servers.local/ windows) across paired TWiN's Bridge profiles while always preserving at least one open window per profile. Defaults to dry_run=True; set dry_run=False to close."""
    payload: dict[str, Any] = {"dry_run": dry_run}
    if browser:
        payload["browser"] = browser
    if profile_directory:
        payload["profile_directory"] = profile_directory
    if account_hint:
        payload["account_hint"] = account_hint
    if session_id:
        payload["session_id"] = session_id
    return _fmt(_client().post("/api/v1/browser/windows/close-zombies", payload, timeout=25.0))


@mcp.tool()
def control_server(server_id: str, action: str = "start", force: bool = False) -> str:
    """Control a registered server: action='start' | 'stop' | 'restart' | 'health' | 'logs' | 'unregister'."""
    act = (action or "").strip().lower()
    if act == "start":
        return _fmt(_client().post(f"/api/v1/servers/{server_id}/start"))
    if act == "stop":
        return _fmt(_client().post(f"/api/v1/servers/{server_id}/stop", {"force": force}))
    if act == "restart":
        return _fmt(_client().post(f"/api/v1/servers/{server_id}/restart"))
    if act == "health":
        return _fmt(_client().get(f"/api/v1/servers/{server_id}/health"))
    if act == "logs":
        return _fmt(_client().get(f"/api/v1/servers/{server_id}/logs"))
    if act in ("unregister", "delete", "remove"):
        return _fmt(_client().delete(f"/api/v1/servers/{server_id}"))
    return _fmt({"error": f"Unknown action '{action}'."})


@mcp.tool()
def allocate_free_port(start_port: int = 8100, end_port: int = 8999, host: str = "127.0.0.1") -> str:
    """Find and return a free, unreserved port on the host."""
    return _fmt(_client().post("/api/v1/ports/allocate", {"start_port": start_port, "end_port": end_port, "host": host}))


@mcp.tool()
def scan_ports_and_servers(force_refresh: bool = True) -> str:
    """Discover all listening ports & running servers and classify each as local_only, intranet, or exposed_internet (checking NICs, UPnP forwards, tunnels, and OS firewall)."""
    return _fmt(_client().post("/api/v1/scan", {"force_refresh": force_refresh, "emit_popups": True}))


@mcp.tool()
def get_network_traffic(scope: str = "all") -> str:
    """Inspect live network traffic across servers & processes split by scope ('all' | 'local' | 'intranet' | 'internet')."""
    return _fmt(_client().get("/api/v1/traffic", params={"scope": scope}))


@mcp.tool()
def list_threat_alerts(status: str = "open") -> str:
    """List threat/anomaly alerts detected by Roshi's Watch (status: 'open' | 'snoozed' | 'resolved' | 'all')."""
    return _fmt(_client().get("/api/v1/alerts", params={"status": status}))


@mcp.tool()
def resolve_threat_alert(
    alert_id: str,
    decision: str = "pass",
    block_firewall: bool = False,
    snooze_minutes: int | None = None,
    note: str = "",
    dry_run: bool = True,
) -> str:
    """Act on a threat alert with Roshi's Keisaku: decision='strike' (kill + forensic snapshot + optional OS firewall block) | 'pass' (snooze) | 'not_a_threat' (allowlist). Defaults to dry_run=True."""
    return _fmt(
        _client().post(
            f"/api/v1/alerts/{alert_id}/resolve",
            {
                "decision": decision,
                "block_firewall": block_firewall,
                "snooze_minutes": snooze_minutes,
                "note": note,
                "dry_run": dry_run,
            },
        )
    )


@mcp.tool()
def trigger_test_keisaku_alert(launch_popup: bool = True) -> str:
    """Trigger a safe simulated threat alert to preview Roshi's always-on-top Keisaku desktop warning popup."""
    return _fmt(_client().post("/api/v1/alerts/test", {"launch_popup": launch_popup}))


@mcp.tool()
def refresh_threat_intel() -> str:
    """Download/refresh the local Abuse.ch Feodo Tracker C2 botnet IP blocklist cache."""
    return _fmt(_client().post("/api/v1/threat-intel/refresh"))


@mcp.tool()
def manage_settings(
    keisaku_enabled: bool | None = None,
    popup_alerts_enabled: bool | None = None,
    popup_mode: str | None = None,
    speech_alerts_enabled: bool | None = None,
    speech_profile: str | None = None,
    speech_voice_profile: str | None = None,
    speech_chime: str | None = None,
    speech_chime_only: bool | None = None,
    scan_interval_sec: float | None = None,
    alert_snooze_minutes: int | None = None,
    check_upnp: bool | None = None,
    check_firewall: bool | None = None,
    alert_on_new_intranet_listener: bool | None = None,
    alert_on_new_internet_listener: bool | None = None,
) -> str:
    """Update Roshi Server Manager guardian settings. Set keisaku_enabled=False to completely turn off Keisaku security monitoring and alerts while keeping server, port, and local HTTPS management active (popup_mode: standalone_browser | tkinter | both | dashboard_only; speech_profile: fast | quality | instant)."""
    updates = {
        k: v
        for k, v in {
            "keisaku_enabled": keisaku_enabled,
            "popup_alerts_enabled": popup_alerts_enabled,
            "popup_mode": popup_mode,
            "speech_alerts_enabled": speech_alerts_enabled,
            "speech_profile": speech_profile,
            "speech_voice_profile": speech_voice_profile,
            "speech_chime": speech_chime,
            "speech_chime_only": speech_chime_only,
            "scan_interval_sec": scan_interval_sec,
            "alert_snooze_minutes": alert_snooze_minutes,
            "check_upnp": check_upnp,
            "check_firewall": check_firewall,
            "alert_on_new_intranet_listener": alert_on_new_intranet_listener,
            "alert_on_new_internet_listener": alert_on_new_internet_listener,
        }.items()
        if v is not None
    }
    return _fmt(_client().post("/api/v1/settings", updates))


def main() -> None:
    import os
    import threading

    try:
        from .process_identity import apply_current_process_identity

        apply_current_process_identity("roshi-server-manager-mcp", "Roshi's Server Manager MCP")
    except Exception:
        pass

    if os.environ.get("ROSHI_SERVER_MCP_NO_AUTOSTART_DAEMON", "").strip().lower() not in ("1", "true", "yes"):
        def _warm_daemon() -> None:
            try:
                cfg = load_config()
                up, _ = is_daemon_running(cfg)
                if not up:
                    start_daemon_background(cfg, wait_sec=5.0)
            except Exception:
                pass

        threading.Thread(target=_warm_daemon, daemon=True, name="rsm-mcp-warm").start()
    mcp.run()


if __name__ == "__main__":
    main()
