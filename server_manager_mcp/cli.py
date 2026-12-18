"""CLI entrypoint (`roshi-servers`) for managing Roshi's Server Manager daemon, HTTPS CA, hostnames, servers, ports, traffic, and alerts."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .client import ServerManagerClient
from .config import load_config, save_settings
from .daemon import is_daemon_running, start_daemon_background, stop_daemon_background
from .db import ServerManagerDB
from .desktop_app import (
    APP_NAME,
    APP_SHORT_NAME,
    CANONICAL_HOSTNAME,
    install_local_desktop_app,
    open_dashboard_window,
)
from .hostnames import collect_hostname_routes, get_hosts_sync_status, sync_hosts_file
from .installer import run_ecosystem_install, run_elevated_worker
from .platform_net import install_os_autostart, remove_os_autostart
from .tls import ensure_roshi_tls_certs, get_ca_trust_status, install_ca_trust


def main() -> int:
    parser = argparse.ArgumentParser(prog="roshi-servers", description="Roshi's Server Manager CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_setup = sub.add_parser("setup", help="Generate & trust the Shared Roshi Local HTTPS CA and sync roshi.*.local hostnames")
    p_setup.add_argument("--no-trust", action="store_true", help="Skip OS Root CA trust step")
    p_setup.add_argument("--no-hosts", action="store_true", help="Skip OS hosts file sync step")
    p_setup.add_argument("--no-elevate", action="store_true", help="Do not request OS elevation (UAC/sudo)")
    p_setup.add_argument("--autostart", action="store_true", help="Also enable OS login autostart")
    p_setup.add_argument("--start-daemon", action="store_true", help="Ensure the always-on daemon is running afterwards")
    p_setup.add_argument("--first-run", action="store_true", help="Skip if already initialized once")
    p_setup.add_argument("--elevated-worker", action="store_true", help="Internal elevated worker entrypoint")
    p_setup.add_argument("--dry-run", action="store_true", help="Preview setup actions without modifying OS state")

    p_https = sub.add_parser("https", help="Inspect, trust, reconcile, or regenerate the Shared Roshi Local HTTPS CA & leaf cert")
    p_https.add_argument("action", choices=["status", "trust", "reconcile", "regenerate", "trust-audit", "announce-mdns"])
    p_https.add_argument("--dry-run", action="store_true")

    p_hosts = sub.add_parser("hostnames", help="Inspect or sync canonical roshi.*.local entries to the OS hosts file")
    p_hosts.add_argument("action", choices=["status", "sync"])
    p_hosts.add_argument("--elevate", action="store_true", help="Request OS elevation (UAC/sudo) if needed")
    p_hosts.add_argument("--dry-run", action="store_true")

    sub.add_parser("doctor", help="Inspect host, firewall, ports, traffic, and alerts")
    sub.add_parser("dashboard", help="Ensure daemon is running and open the live web dashboard")

    p_d = sub.add_parser("daemon", help="Control always-on background daemon")
    p_d.add_argument("action", choices=["start", "stop", "status", "restart", "install-autostart", "remove-autostart"])

    p_host = sub.add_parser("hosting", help="Manage Server Manager Local-Only / Intranet (LAN) hosting, Bearer auth, & Desktop App")
    p_host.add_argument(
        "action",
        choices=[
            "status",
            "enable-intranet",
            "disable-intranet",
            "start",
            "stop",
            "rotate-token",
            "open-dashboard",
            "install-app",
        ],
    )
    p_host.add_argument("--no-auth", action="store_true", help="Disable Bearer auth (not recommended for intranet)")
    p_host.add_argument("--no-desktop-shortcut", action="store_true", help="Skip creating a Desktop shortcut during install-app")

    p_exp = sub.add_parser("exposure", help="Toggle exposure policy (local_only | intranet) for a server or Roshi MCP")
    p_exp.add_argument("server_id", help="Server ID or canonical Roshi MCP ID (e.g., roshi-model-manager-mcp)")
    p_exp.add_argument("exposure", choices=["local_only", "intranet"])
    p_exp.add_argument("--no-auth", action="store_true", help="Do not request Bearer auth on sibling sync")
    p_exp.add_argument("--dry-run", action="store_true", help="Preview changes without modifying state")

    sub.add_parser("scan", help="Scan open ports and running servers with exposure classification")
    p_tr = sub.add_parser("traffic", help="Show live local vs intranet vs internet traffic")
    p_tr.add_argument("--scope", default="all", choices=["all", "local", "intranet", "internet"])

    sub.add_parser("servers", help="List registered servers")
    p_start = sub.add_parser("start", help="Start a registered server")
    p_start.add_argument("server_id")
    p_stop = sub.add_parser("stop", help="Stop a registered server")
    p_stop.add_argument("server_id")

    p_alerts = sub.add_parser("alerts", help="List security alerts")
    p_alerts.add_argument("--status", default="open", choices=["open", "snoozed", "resolved", "all"])
    p_kei = sub.add_parser("keisaku", help="Easily turn Roshi's Watch (Keisaku) security monitoring on, off, or check status")
    p_kei.add_argument("action", choices=["on", "off", "status"])
    sub.add_parser("test-keisaku", help="Trigger a safe simulated Keisaku desktop warning popup")

    p_bw = sub.add_parser("browser-windows", help="List browser windows & tabs across paired TWiN's Bridge profiles")
    p_bw.add_argument("--browser", default="")
    p_bw.add_argument("--profile", default="")
    p_bw.add_argument("--account", default="")
    p_bw.add_argument("--no-tabs", action="store_true")

    p_ct = sub.add_parser("cleanup-tabs", help="Deduplicate tabs (and optionally close zombie windows) across paired TWiN's Bridge profiles")
    p_ct.add_argument("--browser", default="")
    p_ct.add_argument("--profile", default="")
    p_ct.add_argument("--domain", default="")
    p_ct.add_argument("--url-prefix", default="")
    p_ct.add_argument("--close-zombies", action="store_true")
    p_ct.add_argument("--dry-run", action="store_true")

    p_cz = sub.add_parser("close-zombies", help="Close single-tab zombie windows across paired TWiN's Bridge profiles")
    p_cz.add_argument("--browser", default="")
    p_cz.add_argument("--profile", default="")
    p_cz.add_argument("--dry-run", action="store_true")

    args = parser.parse_args()
    cfg = load_config()

    if args.cmd == "setup":
        if args.elevated_worker:
            print(json.dumps(run_elevated_worker(cfg, trust_ca=not args.no_trust, sync_hosts=not args.no_hosts), indent=2, default=str))
            return 0
        res = run_ecosystem_install(
            cfg,
            trust_ca=not args.no_trust,
            sync_hosts=not args.no_hosts,
            allow_elevation=not args.no_elevate,
            install_autostart=args.autostart,
            first_run_only=args.first_run,
            dry_run=args.dry_run,
        )
        if args.start_daemon and not args.dry_run:
            res["daemon"] = start_daemon_background(cfg)
        print(json.dumps(res, indent=2, default=str))
        return 0

    if args.cmd == "https":
        up, _ = is_daemon_running(cfg)
        if up and args.action in ("status", "reconcile", "regenerate", "trust-audit", "announce-mdns"):
            client = ServerManagerClient(cfg, auto_start=False)
            if args.action == "status":
                print(json.dumps(client.get("/api/v1/certs/status"), indent=2, default=str))
            elif args.action == "reconcile":
                print(json.dumps(client.post("/api/v1/certs/reconcile", {"force": False, "announce_mdns": True}), indent=2, default=str))
            elif args.action == "regenerate":
                print(json.dumps(client.post("/api/v1/tls/regenerate", {"announce_mdns": True}), indent=2, default=str))
            elif args.action == "trust-audit":
                print(json.dumps(client.get("/api/v1/certs/trust-audit"), indent=2, default=str))
            elif args.action == "announce-mdns":
                print(json.dumps(client.post("/api/v1/certs/mdns/announce", {}), indent=2, default=str))
            return 0
        cfg.ensure_dirs()
        db = ServerManagerDB(cfg.db_path)
        routes = collect_hostname_routes(db, daemon_port=cfg.daemon_port, port_80_active=True)
        hostnames = [r["hostname"] for r in routes if r.get("hostname")]
        if args.action == "status":
            print(json.dumps(get_ca_trust_status(cfg), indent=2, default=str))
        elif args.action == "trust":
            print(json.dumps(install_ca_trust(cfg, hostnames, dry_run=args.dry_run), indent=2, default=str))
        elif args.action in ("regenerate", "reconcile"):
            print(json.dumps(ensure_roshi_tls_certs(cfg, hostnames, force_regenerate_leaf=(args.action == "regenerate")), indent=2, default=str))
        else:
            from .tls import audit_trust_stores

            print(json.dumps(audit_trust_stores(cfg), indent=2, default=str))
        return 0

    if args.cmd == "hostnames":
        cfg.ensure_dirs()
        db = ServerManagerDB(cfg.db_path)
        if args.action == "status":
            print(json.dumps(get_hosts_sync_status(db, daemon_port=cfg.daemon_port), indent=2, default=str))
        elif args.action == "sync":
            if args.elevate and not args.dry_run:
                res = run_ecosystem_install(cfg, trust_ca=False, sync_hosts=True, allow_elevation=True)
            else:
                res = sync_hosts_file(db, daemon_port=cfg.daemon_port, dry_run=args.dry_run)
            print(json.dumps(res, indent=2, default=str))
        return 0

    client = ServerManagerClient(cfg, auto_start=True)

    if args.cmd == "doctor":
        print(json.dumps(client.get("/api/v1/doctor"), indent=2))
        return 0
    if args.cmd == "dashboard":
        res = open_dashboard_window(
            app_name=APP_NAME,
            short_name=APP_SHORT_NAME,
            canonical_hostname=CANONICAL_HOSTNAME,
            port=cfg.daemon_port,
            state_dir=cfg.state_dir,
            ensure_daemon_fn=lambda: start_daemon_background(cfg),
            bearer_token=cfg.daemon_token or "",
        )
        print(json.dumps(res, indent=2))
        return 0
    if args.cmd == "daemon":
        if args.action == "start":
            print(json.dumps(start_daemon_background(cfg), indent=2))
        elif args.action == "stop":
            print(json.dumps(stop_daemon_background(cfg), indent=2))
        elif args.action == "restart":
            stop_daemon_background(cfg)
            print(json.dumps(start_daemon_background(cfg), indent=2))
        elif args.action == "status":
            up, info = is_daemon_running(cfg)
            print(json.dumps({"running": up, "dashboard_url": cfg.dashboard_url, **info}, indent=2))
        elif args.action == "install-autostart":
            print(json.dumps(install_os_autostart(cfg), indent=2))
        elif args.action == "remove-autostart":
            print(json.dumps(remove_os_autostart(), indent=2))
        return 0
    if args.cmd == "hosting":
        act = args.action
        if act == "start":
            print(json.dumps(start_daemon_background(cfg), indent=2))
        elif act == "stop":
            print(json.dumps(stop_daemon_background(cfg), indent=2))
        elif act == "status":
            print(json.dumps(client.get_hosting(), indent=2))
        elif act == "enable-intranet":
            print(json.dumps(client.set_hosting(mode="intranet", require_auth=not args.no_auth), indent=2))
        elif act == "disable-intranet":
            print(json.dumps(client.set_hosting(mode="local_only"), indent=2))
        elif act == "rotate-token":
            print(json.dumps(client.set_hosting(rotate_token=True), indent=2))
        elif act == "open-dashboard":
            res = open_dashboard_window(
                app_name=APP_NAME,
                short_name=APP_SHORT_NAME,
                canonical_hostname=CANONICAL_HOSTNAME,
                port=cfg.daemon_port,
                state_dir=cfg.state_dir,
                ensure_daemon_fn=lambda: start_daemon_background(cfg),
                bearer_token=cfg.daemon_token or "",
            )
            print(json.dumps(res, indent=2))
        elif act == "install-app":
            logo_path = Path(__file__).resolve().parent.parent / "assets" / "logo.png"
            res = install_local_desktop_app(
                app_name=APP_NAME,
                short_name=APP_SHORT_NAME,
                canonical_hostname=CANONICAL_HOSTNAME,
                port=cfg.daemon_port,
                logo_path=logo_path,
                state_dir=cfg.state_dir,
                create_desktop_shortcut=not args.no_desktop_shortcut,
            )
            print(json.dumps(res, indent=2))
        return 0
    if args.cmd == "exposure":
        print(
            json.dumps(
                client.set_server_exposure(
                    args.server_id,
                    args.exposure,
                    require_auth=not args.no_auth,
                    dry_run=args.dry_run,
                ),
                indent=2,
            )
        )
        return 0
    if args.cmd == "scan":
        print(json.dumps(client.post("/api/v1/scan", {"force_refresh": True}), indent=2))
        return 0
    if args.cmd == "traffic":
        print(json.dumps(client.get("/api/v1/traffic", params={"scope": args.scope}), indent=2))
        return 0
    if args.cmd == "servers":
        print(json.dumps(client.get("/api/v1/servers"), indent=2))
        return 0
    if args.cmd == "start":
        print(json.dumps(client.post(f"/api/v1/servers/{args.server_id}/start"), indent=2))
        return 0
    if args.cmd == "stop":
        print(json.dumps(client.post(f"/api/v1/servers/{args.server_id}/stop"), indent=2))
        return 0
    if args.cmd == "keisaku":
        up, _ = is_daemon_running(cfg)
        if args.action == "status":
            if up:
                st = client.get("/api/v1/state")
                en = bool((st.get("config") or {}).get("keisaku_enabled", True))
            else:
                en = bool(cfg.keisaku_enabled)
            print(json.dumps({"keisaku_enabled": en, "daemon_running": up}, indent=2))
            return 0
        target = args.action == "on"
        if up:
            print(json.dumps(client.post("/api/v1/keisaku/toggle", {"enabled": target}), indent=2))
        else:
            save_settings(cfg, {"keisaku_enabled": target})
            print(json.dumps({"status": "ok", "keisaku_enabled": cfg.keisaku_enabled, "daemon_running": False}, indent=2))
        return 0

    if args.cmd == "alerts":
        print(json.dumps(client.get("/api/v1/alerts", params={"status": args.status}), indent=2))
        return 0
    if args.cmd == "test-keisaku":
        print(json.dumps(client.post("/api/v1/alerts/test", {"launch_popup": True}), indent=2))
        return 0
    if args.cmd == "browser-windows":
        q: dict[str, str] = {"include_tabs": "false" if args.no_tabs else "true"}
        if args.browser:
            q["browser"] = args.browser
        if args.profile:
            q["profile_directory"] = args.profile
        if args.account:
            q["account_hint"] = args.account
        print(json.dumps(client.get("/api/v1/browser/windows", params=q), indent=2))
        return 0
    if args.cmd == "cleanup-tabs":
        payload = {
            "browser": args.browser,
            "profile_directory": args.profile,
            "domain": args.domain,
            "url_prefix": args.url_prefix,
            "close_zombies": bool(args.close_zombies),
            "dry_run": bool(args.dry_run),
        }
        print(json.dumps(client.post("/api/v1/browser/tabs/cleanup", payload, timeout=30.0), indent=2))
        return 0
    if args.cmd == "close-zombies":
        payload = {
            "browser": args.browser,
            "profile_directory": args.profile,
            "dry_run": bool(args.dry_run),
        }
        print(json.dumps(client.post("/api/v1/browser/windows/close-zombies", payload, timeout=25.0), indent=2))
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
