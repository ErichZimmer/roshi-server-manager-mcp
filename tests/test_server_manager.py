"""Comprehensive test suite for Roshi's Server Manager MCP."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

from server_manager_mcp.avatars import auto_match_avatar, save_uploaded_avatar
from server_manager_mcp.config import ServerManagerConfig
from server_manager_mcp.daemon import DaemonCore, build_http_server
from server_manager_mcp.db import ServerManagerDB
from server_manager_mcp.keisaku import resolve_threat_alert
from server_manager_mcp.platform_net import build_firewall_block_commands, classify_ip_scope
from server_manager_mcp.scanner import scan_listening_ports
from server_manager_mcp.supervisor import ServerSupervisor
from server_manager_mcp.threat_detector import ThreatDetector
from server_manager_mcp.traffic import NetworkTrafficMonitor


def _make_cfg(tmp_path: Path) -> ServerManagerConfig:
    cfg = ServerManagerConfig(
        data_dir=tmp_path / "RoshiServers",
        state_dir=tmp_path / ".roshi-server-manager-mcp",
        popup_alerts_enabled=False,
        check_upnp=False,
        check_firewall=False,
    )
    cfg.ensure_dirs()
    return cfg


def test_classify_ip_scope_cross_platform() -> None:
    assert classify_ip_scope("127.0.0.1") == "local"
    assert classify_ip_scope("::1") == "local"
    assert classify_ip_scope("::ffff:127.0.0.1") == "local"
    assert classify_ip_scope("localhost") == "local"
    assert classify_ip_scope("192.168.1.42") == "intranet"
    assert classify_ip_scope("10.0.0.9") == "intranet"
    assert classify_ip_scope("172.20.5.1") == "intranet"
    assert classify_ip_scope("100.64.12.5") == "intranet"  # Tailscale / CGNAT
    assert classify_ip_scope("0.0.0.0") == "wildcard"
    assert classify_ip_scope("::") == "wildcard"
    assert classify_ip_scope("8.8.8.8") == "internet"
    assert classify_ip_scope("2606:4700:4700::1111") == "internet"


def test_cross_platform_firewall_command_builders(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake_exe = tmp_path / "bad.bin"
    fake_exe.write_bytes(b"fake")

    monkeypatch.setattr("server_manager_mcp.platform_net.detect_firewall_backend", lambda: "windows_advfirewall")
    win_plan = build_firewall_block_commands(rule_name="TestRule", exe_path=str(fake_exe), remote_ip="203.0.113.5")
    assert any("netsh" in cmd and "dir=out" in cmd for cmd in win_plan["shell_preview"])
    assert any("remoteip=203.0.113.5" in cmd for cmd in win_plan["shell_preview"])

    monkeypatch.setattr("server_manager_mcp.platform_net.detect_firewall_backend", lambda: "macos_alf")
    mac_plan = build_firewall_block_commands(rule_name="TestRule", exe_path=str(fake_exe))
    assert any("socketfilterfw --blockapp" in cmd for cmd in mac_plan["shell_preview"])

    monkeypatch.setattr("server_manager_mcp.platform_net.detect_firewall_backend", lambda: "linux_ufw")
    ufw_plan = build_firewall_block_commands(rule_name="TestRule", remote_ip="203.0.113.5", local_port=4444)
    assert any("ufw deny out to 203.0.113.5" in cmd for cmd in ufw_plan["shell_preview"])
    assert any("ufw deny 4444" in cmd for cmd in ufw_plan["shell_preview"])


def test_avatars_auto_match_and_upload(tmp_path: Path) -> None:
    assert auto_match_avatar(name="Ollama Local", port=11434)[0] == "ai-shrine"
    assert auto_match_avatar(name="Postgres Main", port=5432)[0] == "database-pagoda"
    assert auto_match_avatar(name="Redis Cache", port=6379)[0] == "cache-bolt"

    tiny_svg = base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>").decode("ascii")
    res = save_uploaded_avatar(tmp_path / "avatars", "custom.svg", f"data:image/svg+xml;base64,{tiny_svg}")
    assert res["avatar_kind"] == "file"
    assert (tmp_path / "avatars" / res["avatar_value"]).exists()


def test_server_lifecycle_and_port_discovery(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    db = ServerManagerDB(cfg.db_path)
    sup = ServerSupervisor(cfg, db)

    port = sup.allocate_free_port(start_port=18100, end_port=18999)
    srv = sup.register_server(
        {
            "name": "Test Mini HTTP",
            "blurb": "Ephemeral test HTTP server",
            "port": port,
            "bind_host": "127.0.0.1",
            "expected_exposure": "local_only",
            "command": sys.executable,
            "args": ["-m", "http.server", str(port), "--bind", "127.0.0.1"],
            "cwd": str(tmp_path),
        }
    )
    assert srv["port"] == port
    assert srv["avatar_url"].startswith("/api/v1/avatars/preset/")

    # Port conflict protection
    with pytest.raises(ValueError, match="already registered"):
        sup.register_server({"name": "Duplicate Port", "port": port})

    started = sup.start_server(srv["server_id"])
    assert started["status"] == "started"
    assert started["pid"] > 0

    try:
        # Wait briefly for listener socket to bind
        healthy = False
        for _ in range(20):
            h = sup.check_health(srv["server_id"])
            if h["healthy"]:
                healthy = True
                break
            time.sleep(0.15)
        assert healthy

        scan = scan_listening_ports(db, include_upnp=False, include_firewall=False)
        found = [l for l in scan["listeners"] if l["port"] == port]
        assert found, "Started server should appear in port scan"
        assert found[0]["exposure"] == "local_only"
        assert found[0]["registered"] is True
        assert found[0]["server_id"] == srv["server_id"]

        logs = sup.read_server_logs(srv["server_id"])
        assert any("Starting Test Mini HTTP" in line for line in logs["lines"])
    finally:
        stopped = sup.stop_server(srv["server_id"])
        assert stopped["status"] == "stopped"


def test_threat_detector_beaconing_lolbin_allowlist_and_keisaku(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    cfg.beacon_min_samples = 5
    db = ServerManagerDB(cfg.db_path)
    detector = ThreatDetector(cfg, db)

    # 1. Seed baseline cleanly
    detector.evaluate({"listeners": []}, {"connections": []})

    # 2. LOLBin talking to public internet -> fires reverse_shell_lolbin
    alerts = detector.evaluate(
        {"listeners": []},
        {
            "connections": [
                {
                    "scope": "internet",
                    "pid": 999991,
                    "process_name": "powershell.exe",
                    "exe_path": "",
                    "local_ip": "192.168.1.10",
                    "local_port": 51234,
                    "remote_ip": "198.51.100.77",
                    "remote_port": 443,
                    "remote_hostname": "",
                    "status": "ESTABLISHED",
                }
            ]
        },
    )
    assert any(a["category"] == "reverse_shell_lolbin" for a in alerts)
    lol_alert = next(a for a in alerts if a["category"] == "reverse_shell_lolbin")

    # 3. "Let it pass" snoozes the alert and prevents immediate re-trigger
    snoozed = resolve_threat_alert(cfg, db, lol_alert["alert_id"], decision="pass", snooze_minutes=30)
    assert snoozed["status"] == "snoozed"
    alerts_again = detector.evaluate(
        {"listeners": []},
        {
            "connections": [
                {
                    "scope": "internet",
                    "pid": 999991,
                    "process_name": "powershell.exe",
                    "exe_path": "",
                    "local_ip": "192.168.1.10",
                    "local_port": 51234,
                    "remote_ip": "198.51.100.77",
                    "remote_port": 443,
                    "remote_hostname": "",
                    "status": "ESTABLISHED",
                }
            ]
        },
    )
    assert not alerts_again

    # 4. "Not a threat" allowlists and stops alerts permanently
    trusted = resolve_threat_alert(cfg, db, lol_alert["alert_id"], decision="not_a_threat")
    assert trusted["status"] == "trusted"
    assert db.is_allowlisted(category="reverse_shell_lolbin", process_name="powershell.exe")

    # 5. Beaconing cadence detection (5 periodic callbacks ~10s apart -> low jitter CV)
    from collections import deque

    beacon_hits = deque([1000.0, 1010.0, 1020.2, 1030.1, 1040.0])
    b_res = detector._analyze_beaconing(beacon_hits)
    assert b_res is not None
    assert b_res["cv"] < 0.05

    # 6. Keisaku Strike on a real disposable sleeper process -> forensic snapshot + termination
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        strike_alert, _ = db.create_or_bump_alert(
            {
                "fingerprint": "strike-test-fp",
                "category": "known_c2_ioc",
                "severity": "critical",
                "title": "Test disposable offender",
                "summary": "Disposable python sleeper for Keisaku strike verification",
                "pid": sleeper.pid,
                "process_name": "python",
                "exe_path": sys.executable,
                "remote_addr": "203.0.113.9",
                "remote_port": 4444,
            }
        )
        # Dry run first
        preview = resolve_threat_alert(cfg, db, strike_alert["alert_id"], decision="strike", block_firewall=True, dry_run=True)
        assert preview["status"] == "dry_run"
        assert preview["would_kill_pid"] == sleeper.pid

        # Real strike
        struck = resolve_threat_alert(cfg, db, strike_alert["alert_id"], decision="strike", block_firewall=False, dry_run=False)
        assert struck["status"] == "struck"
        assert struck["kill_result"]["killed"] is True
        fpath = Path(struck["forensic_path"])
        assert fpath.exists()
        dump = json.loads(fpath.read_text(encoding="utf-8"))
        assert dump["process_snapshot"]["pid"] == sleeper.pid
    finally:
        if sleeper.poll() is None:
            sleeper.kill()


def test_daemon_http_api_end_to_end(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    core = DaemonCore(cfg)
    httpd = build_http_server(core, host="127.0.0.1", port=0)
    port = httpd.server_address[1]
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()

    try:
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            r_html = client.get(f"{base}/")
            assert r_html.status_code == 200
            assert "Roshi's Server Manager" in r_html.text

            r_head_root = client.head(f"{base}/")
            assert r_head_root.status_code == 200
            assert int(r_head_root.headers.get("content-length", "0")) > 0

            r_head_health = client.head(f"{base}/api/v1/health")
            assert r_head_health.status_code == 200

            r_doc = client.get(f"{base}/api/v1/doctor")
            assert r_doc.status_code == 200
            assert r_doc.json()["status"] == "ok"

            r_pre = client.get(f"{base}/api/v1/avatars/presets")
            assert len(r_pre.json()["presets"]) >= 10

            r_reg = client.post(
                f"{base}/api/v1/servers",
                json={"name": "API Demo", "blurb": "Local API test", "port": 18991},
            )
            assert r_reg.status_code == 200
            sid = r_reg.json()["server"]["server_id"]

            r_tr = client.get(f"{base}/api/v1/traffic")
            assert r_tr.status_code == 200
            assert "scope_counts" in r_tr.json()

            r_test = client.post(f"{base}/api/v1/alerts/test", json={"launch_popup": False})
            assert r_test.status_code == 200
            aid = r_test.json()["alert"]["alert_id"]

            r_kei_page = client.get(f"{base}/keisaku/{aid}")
            assert r_kei_page.status_code == 200
            assert "ROSHI'S WATCH" in r_kei_page.text
            assert "STRIKE WITH KEISAKU" in r_kei_page.text

            r_res = client.post(f"{base}/api/v1/alerts/{aid}/resolve", json={"decision": "strike", "dry_run": False})
            assert r_res.status_code == 200
            assert r_res.json()["status"] == "struck"

            r_doc2 = client.get(f"{base}/api/v1/doctor")
            doc_json = r_doc2.json()
            assert "os_notifications" in doc_json
            assert "speech_status" in doc_json
            assert "app_browser" in doc_json

            r_del = client.delete(f"{base}/api/v1/servers/{sid}")
            assert r_del.status_code == 200
    finally:
        core.stop_monitor()
        httpd.shutdown()
        httpd.server_close()


def test_cross_platform_macos_and_linux_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from server_manager_mcp.keisaku import find_app_mode_browser
    from server_manager_mcp.platform_net import get_os_notification_status, install_os_autostart

    cfg = _make_cfg(tmp_path)

    # Linux browser discovery (shutil.which)
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/chromium" if name == "chromium" else None)
    exe, label = find_app_mode_browser()
    assert exe == "/usr/bin/chromium"
    assert label == "Chromium"

    # Linux GNOME DND detection
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/gsettings" if name == "gsettings" else None)
    monkeypatch.setattr("server_manager_mcp.platform_net._run_quiet", lambda cmd, timeout=2.5: (0, "false\n", ""))
    st_linux = get_os_notification_status()
    assert st_linux["dnd_active"] is True
    assert st_linux["toasts_enabled"] is False

    # Linux XDG autostart dry-run fallback when systemctl isn't present
    monkeypatch.setattr("shutil.which", lambda name: None)
    auto_xdg = install_os_autostart(cfg, dry_run=True)
    assert auto_xdg["platform"] == "linux_xdg"
    assert ".desktop" in auto_xdg["target"]

    # macOS LaunchAgent autostart dry-run + Do Not Disturb check
    monkeypatch.setattr("platform.system", lambda: "Darwin")
    auto_mac = install_os_autostart(cfg, dry_run=True)
    assert auto_mac["platform"] == "macos"
    assert "com.roshi.server-manager.plist" in auto_mac["target"]

    monkeypatch.setattr("server_manager_mcp.platform_net._run_quiet", lambda cmd, timeout=2.5: (0, "1\n", ""))
    st_mac = get_os_notification_status()
    assert st_mac["dnd_active"] is True
    assert st_mac["toasts_enabled"] is False


def test_alert_coalescing_escalation_and_local_hostnames(tmp_path: Path) -> None:
    from server_manager_mcp.hostnames import get_hosts_sync_status, localhost_alias_for, slugify_hostname

    cfg = _make_cfg(tmp_path)
    db = ServerManagerDB(cfg.db_path)

    # 1. Repeated hits for same fingerprint coalesce into ONE alert and escalate severity
    first_alert, pop1 = db.create_or_bump_alert(
        {
            "fingerprint": "same-proc-fp",
            "category": "exfil_or_scan_burst",
            "severity": "low",
            "title": "High external fan-out burst",
            "summary": "Burst 1",
            "process_name": "noisy.exe",
            "remote_addr": "1.1.1.1",
            "remote_port": 443,
        }
    )
    assert pop1 is True
    assert first_alert["severity"] == "low"

    for i in range(2, 11):
        bumped, pop_n = db.create_or_bump_alert(
            {
                "fingerprint": "same-proc-fp",
                "category": "exfil_or_scan_burst",
                "severity": "low",
                "title": "High external fan-out burst",
                "summary": f"Burst {i}",
                "process_name": "noisy.exe",
                "remote_addr": f"198.51.100.{i}",
                "remote_port": 443,
            }
        )
        assert pop_n is False
        assert bumped["alert_id"] == first_alert["alert_id"]

    all_alerts = db.list_alerts(status="all")
    assert len(all_alerts) == 1
    assert all_alerts[0]["severity"] == "critical"  # escalated after 10 hits
    assert all_alerts[0]["evidence"]["occurrence_count"] == 10
    assert "[×10]" in all_alerts[0]["title"]

    # 2. Canonical Roshi local hostnames & zero-config .localhost aliases
    assert slugify_hostname("roshi-recorder-mcp") == "roshi.recorder.local"
    assert slugify_hostname("roshi-speech-mcp") == "roshi.speech.local"
    assert localhost_alias_for("roshi.speech.local") == "roshi.speech.localhost"

    sup = ServerSupervisor(cfg, db)
    s = sup.register_server({"name": "roshi-speech-mcp", "blurb": "Local TTS", "port": 8765})
    assert s["local_hostname"] == "roshi.speech.local"
    assert s["localhost_alias"] == "roshi.speech.localhost"

    hstatus = get_hosts_sync_status(db, daemon_port=8790)
    hosts = [r["hostname"] for r in hstatus["routes"]]
    assert "roshi.servers.local" in hosts
    assert "roshi.speech.local" in hosts
    assert "roshi.models.local" in hosts
    assert "roshi.board.local" in hosts
    assert "roshi.env.local" in hosts
    assert "roshi.onelegal.local" in hosts
    route_by_host = {r["hostname"]: r for r in hstatus["routes"]}
    assert route_by_host["roshi.servers.local"]["url"] == "https://roshi.servers.local/"
    assert route_by_host["roshi.env.local"]["url"] == "https://roshi.env.local/"
    assert route_by_host["roshi.env.local"]["port"] == 8795
    assert route_by_host["roshi.onelegal.local"]["url"] == "https://roshi.onelegal.local/"
    assert route_by_host["roshi.onelegal.local"]["port"] == 8794
    assert cfg.dashboard_url == "https://roshi.servers.local/"
    assert cfg.daemon_base_url == "https://roshi.servers.local"

    # 3. Verify mDNS A-record packet encoding & question parsing
    from server_manager_mcp.hostnames import _encode_dns_name, _parse_dns_questions, build_mdns_a_response
    import struct

    q_pkt = struct.pack("!HHHHHH", 0x1234, 0, 1, 0, 0, 0) + _encode_dns_name("roshi.servers.local") + struct.pack("!HH", 1, 1)
    parsed = _parse_dns_questions(q_pkt)
    assert parsed == [("roshi.servers.local", 1, 1)]
    resp = build_mdns_a_response("roshi.servers.local", "127.0.0.1")
    assert b"\x7f\x00\x00\x01" in resp


def test_shared_roshi_tls_ca_and_leaf_sans(tmp_path: Path) -> None:
    from server_manager_mcp.tls import build_ssl_context, ensure_roshi_tls_certs, install_ca_trust

    cfg = _make_cfg(tmp_path)
    info = ensure_roshi_tls_certs(cfg, ["roshi.custom.local", "roshi.servers.local"])
    assert info["ready"] is True
    assert Path(info["ca_cert_path"]).exists()
    assert Path(info["leaf_cert_path"]).exists()
    assert "roshi.servers.local" in info["dns_sans"]
    assert "roshi.models.local" in info["dns_sans"]
    assert "roshi.board.local" in info["dns_sans"]
    assert "roshi.env.local" in info["dns_sans"]
    assert "roshi.onelegal.local" in info["dns_sans"]
    assert "roshi.custom.local" in info["dns_sans"]
    assert "roshi.custom.localhost" in info["dns_sans"]

    ctx, _ = build_ssl_context(cfg, ["roshi.custom.local"])
    assert ctx is not None

    dry = install_ca_trust(cfg, ["roshi.servers.local"], dry_run=True)
    assert dry["status"] == "dry_run"


def test_unified_ecosystem_install_flow(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from server_manager_mcp.installer import get_install_marker_path, run_ecosystem_install, run_elevated_worker

    cfg = _make_cfg(tmp_path)
    fake_hosts = tmp_path / "hosts"
    fake_hosts.write_text("# existing hosts\n127.0.0.1 localhost\n", encoding="utf-8")

    # Keep test hermetic even on machines where Roshi CA & hosts are already installed
    monkeypatch.setattr("server_manager_mcp.hostnames.get_hosts_file_path", lambda: fake_hosts)
    monkeypatch.setattr("server_manager_mcp.installer.get_ca_trust_status", lambda *a, **kw: {"trusted": False})

    # 1. Dry run generates CA + leaf cert and previews trust + hosts sync without touching OS
    dry = run_ecosystem_install(cfg, dry_run=True)
    assert dry["status"] == "dry_run"
    assert dry["certs"]["ready"] is True
    assert Path(dry["certs"]["ca_cert_path"]).exists()
    assert not get_install_marker_path(cfg).exists()

    # 2. Non-interactive (pytest / CI / isolated desktop) generates certs safely without hanging on GUI prompts
    deferred = run_ecosystem_install(cfg, dry_run=False)
    assert deferred["interactive_desktop"] is False
    assert deferred["status"] != "configured"
    assert deferred["certs"]["ready"] is True
    assert not get_install_marker_path(cfg).exists()

    # 3. Single-instance lock prevents parallel MCP launches from popping duplicate prompts
    run_lock = cfg.state_dir / ".install_run.lock"
    run_lock.write_text("99999", encoding="utf-8")
    try:
        dup = run_ecosystem_install(cfg, first_run_only=True)
        assert dup["status"] == "already_in_progress"
    finally:
        run_lock.unlink(missing_ok=True)

    # 4. Elevated worker writes managed roshi.*.local block cleanly into hosts file
    monkeypatch.setattr("server_manager_mcp.hostnames.is_admin_or_root", lambda: True)
    monkeypatch.setattr("server_manager_mcp.installer.is_admin_or_root", lambda: True)
    monkeypatch.setattr("server_manager_mcp.installer.install_ca_trust", lambda *a, **kw: {"status": "trusted"})
    monkeypatch.setattr("server_manager_mcp.installer.get_ca_trust_status", lambda *a, **kw: {"trusted": True})

    wres = run_elevated_worker(cfg, trust_ca=True, sync_hosts=True)
    assert wres["status"] == "ok"
    assert wres["hosts_sync"]["status"] == "synced"
    hosts_text = fake_hosts.read_text(encoding="utf-8")
    assert "127.0.0.1 roshi.servers.local" in hosts_text
    assert "127.0.0.1 roshi.models.local" in hosts_text
    assert "127.0.0.1 roshi.board.local" in hosts_text
    assert "127.0.0.1 roshi.speech.local" in hosts_text

    # 5. Subsequent first_run_only call sees both configured, writes marker, and short-circuits on repeat
    done = run_ecosystem_install(cfg, first_run_only=True)
    assert done["status"] == "configured"
    assert get_install_marker_path(cfg).exists()

    again = run_ecosystem_install(cfg, first_run_only=True)
    assert again["status"] == "already_initialized"


def test_trusted_os_av_vpn_and_runtime_auto_allow() -> None:
    from server_manager_mcp.threat_detector import is_trusted_os_or_vendor_binary

    # Windows Defender, OS services, VPNs, and Node runtime -> auto-trusted against generic beacon/fanout noise
    assert is_trusted_os_or_vendor_binary(
        r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpDefenderCoreService.exe",
        "MpDefenderCoreService.exe",
    )
    assert is_trusted_os_or_vendor_binary(r"C:\Program Files\NordVPN\nordvpn-service.exe", "nordvpn-service.exe")
    assert is_trusted_os_or_vendor_binary(r"C:\Program Files\nodejs\node.exe", "node.exe")
    assert is_trusted_os_or_vendor_binary("/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect", "XProtect")
    assert is_trusted_os_or_vendor_binary("/usr/lib/systemd/systemd-resolved", "systemd-resolved")

    # Impersonated names in temp/public folders or raw LOLBin shells MUST NEVER be auto-trusted
    assert not is_trusted_os_or_vendor_binary(
        r"C:\Users\Public\MpDefenderCoreService.exe", "MpDefenderCoreService.exe"
    )
    assert not is_trusted_os_or_vendor_binary(
        r"C:\Users\example\AppData\Local\Temp\node.exe", "node.exe"
    )
    assert not is_trusted_os_or_vendor_binary(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe"
    )
    assert not is_trusted_os_or_vendor_binary(
        r"C:\Users\example\Downloads\mystery_stealer.exe", "mystery_stealer.exe"
    )


def test_process_provenance_and_keisaku_html_context() -> None:
    import os
    from server_manager_mcp.keisaku import render_keisaku_standalone_html
    from server_manager_mcp.threat_detector import collect_process_context

    # 1. Live capture on current pytest process collects cmdline, cwd, parent_chain, and started_age
    live = collect_process_context(os.getpid())
    assert live["cmdline"]
    assert live["cwd"]
    assert live["started_age"]
    assert isinstance(live["parent_chain"], list)

    # 2. Fallback cmdline extracts related paths AND redacts tokens/passwords
    redacted = collect_process_context(
        None,
        fallback_cmdline=r"python.exe -m http.server 8788 --directory C:\demo\site --token my_secret_123",
    )
    assert "[REDACTED]" in redacted["cmdline"]
    assert "my_secret_123" not in redacted["cmdline"]
    assert r"C:\demo\site" in redacted["related_paths"]

    # 3. Standalone Keisaku HTML renders parent ancestry, command line, working dir, and related files
    html = render_keisaku_standalone_html(
        {
            "alert_id": "alt-ctx-test",
            "severity": "medium",
            "category": "exposure_mismatch",
            "title": "Test context alert",
            "summary": "Port 8788 exposed",
            "pid": None,
            "process_name": "python.exe",
            "exe_path": r"C:\Python313\python.exe",
            "local_addr": "0.0.0.0",
            "local_port": 8788,
            "exposure": "intranet",
            "evidence": {
                "process_context": {
                    "cmdline": r"python.exe -m http.server 8788 --directory C:\demo\site",
                    "cwd": r"C:\demo",
                    "username": "codex",
                    "started_age": "12m 5s ago",
                    "parent_chain": [{"pid": 100, "name": "Antigravity.exe"}, {"pid": 200, "name": "powershell.exe"}],
                    "related_paths": [r"C:\demo\site"],
                    "open_files": [r"C:\demo\app.log"],
                }
            },
        },
        "https://roshi.servers.local",
    )
    assert "Launched By:" in html
    assert "Antigravity.exe" in html
    assert "powershell.exe" in html
    assert "Command Line:" in html
    assert r"C:\demo\site" in html
    assert "Related Files" in html
    assert r"C:\demo\app.log" in html


def test_browser_profile_discovery_resolution_and_launch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from server_manager_mcp.browser_profiles import (
        discover_browser_profiles,
        launch_browser_with_profile,
        remove_account_profile_mapping,
        resolve_profile_for_account,
        save_account_profile_mapping,
    )

    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    fake_ud = tmp_path / "ChromeUserData"
    fake_ud.mkdir(parents=True)
    (fake_ud / "Local State").write_text(
        json.dumps(
            {
                "profile": {
                    "last_used": "Default",
                    "last_active_profiles": ["Default", "Profile 2"],
                    "info_cache": {
                        "Default": {"name": "Personal", "user_name": "jane@example.com", "gaia_name": "Jane Doe"},
                        "Profile 1": {"name": "Work", "user_name": "jane@acme.example", "gaia_name": "Jane Work"},
                        "Profile 2": {"name": "Legal", "user_name": "counsel@firm.example", "gaia_name": "Counsel"},
                        "Guest Profile": {"name": "Guest", "user_name": ""},
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    profs = discover_browser_profiles("chrome", user_data_dir=fake_ud)
    assert [p["profile_directory"] for p in profs] == ["Default", "Profile 1", "Profile 2"]

    # Auto-resolve by email from Local State
    r_email = resolve_profile_for_account("jane@acme.example", browser_id="chrome", user_data_dir=fake_ud)
    assert r_email["resolved"] is True
    assert r_email["profile_directory"] == "Profile 1"
    assert r_email["source"] == "local_state_email"

    # Saved MCP-specific mapping overrides default discovery
    save_account_profile_mapping("primary", "Profile 2", browser_id="chrome", mcp_id="roshi-tyler-tech-mcp")
    r_saved = resolve_profile_for_account("primary", browser_id="chrome", mcp_id="roshi-tyler-tech-mcp", user_data_dir=fake_ud)
    assert r_saved["resolved"] is True
    assert r_saved["profile_directory"] == "Profile 2"
    assert r_saved["source"].startswith("saved_mapping:")

    # Launching passes --profile-directory=<dir> right onto the target URL (never about:blank)
    launched_cmds: list[list[str]] = []
    monkeypatch.setattr("server_manager_mcp.browser_profiles.get_browser_user_data_dir", lambda _b="chrome": fake_ud)
    monkeypatch.setattr("server_manager_mcp.browser_profiles.find_browser_executable", lambda _b="chrome": "/fake/chrome")
    monkeypatch.setattr("subprocess.Popen", lambda cmd, **kw: launched_cmds.append(list(cmd)))

    res = launch_browser_with_profile(
        "https://chat.google.com/",
        browser_id="chrome",
        account_hint="jane@acme.example",
        mcp_id="roshi-google-chat-mcp",
    )
    assert res["launched"] is True
    assert res["profile_directory"] == "Profile 1"
    assert launched_cmds == [["/fake/chrome", "--profile-directory=Profile 1", "https://chat.google.com/"]]

    with pytest.raises(ValueError, match="about:blank"):
        launch_browser_with_profile("about:blank")

    rem = remove_account_profile_mapping("primary", mcp_id="roshi-tyler-tech-mcp")
    assert rem["status"] == "removed"





def test_all_eleven_canonical_roshi_hostnames_ports_and_tls_sans(tmp_path: Path) -> None:
    from server_manager_mcp.hostnames import CANONICAL_ROSHI_HOSTNAMES, collect_hostname_routes
    from server_manager_mcp.scanner import WELL_KNOWN_SERVICES
    from server_manager_mcp.tls import ensure_roshi_tls_certs

    expected = {
        "roshi-speech-mcp": ("roshi.speech.local", 8765),
        "roshi-model-manager-mcp": ("roshi.models.local", 8780),
        "roshi-agent-board-mcp": ("roshi.board.local", 8785),
        "roshi-recorder-mcp": ("roshi.recorder.local", 8786),
        "roshi-signal-mcp": ("roshi.signal.local", 8787),
        "roshi-google-chat-mcp": ("roshi.chat.local", 8788),
        "roshi-google-messages-mcp": ("roshi.messages.local", 8789),
        "roshi-server-manager-mcp": ("roshi.servers.local", 8790),
        "roshi-transcription-mcp": ("roshi.transcription.local", 8791),
        "roshi-one-legal-mcp": ("roshi.onelegal.local", 8794),
        "roshi-environment-mcp": ("roshi.env.local", 8795),
    }

    cfg = _make_cfg(tmp_path)
    db = ServerManagerDB(cfg.db_path)
    routes = collect_hostname_routes(db, daemon_port=8790)
    by_host = {r["hostname"]: r for r in routes}
    cert_info = ensure_roshi_tls_certs(cfg, [r["hostname"] for r in routes])

    for sid, (hostname, port) in expected.items():
        assert CANONICAL_ROSHI_HOSTNAMES[sid] == hostname
        assert hostname in by_host, f"Missing route for {hostname}"
        assert by_host[hostname]["port"] == port
        assert by_host[hostname]["url"] == f"https://{hostname}/"
        assert by_host[hostname]["expected_exposure"] == "local_only"
        assert port in WELL_KNOWN_SERVICES
        assert hostname in cert_info["dns_sans"]
        assert hostname.replace(".local", ".localhost") in cert_info["dns_sans"]


def test_ip_helpers_and_mdns_lan_vs_loopback_resolution() -> None:
    from server_manager_mcp.hostnames import MDNSResponder
    from server_manager_mcp.platform_net import is_loopback_ip, is_private_lan_ip

    assert is_loopback_ip("127.0.0.1") is True
    assert is_loopback_ip("::1") is True
    assert is_loopback_ip("::ffff:127.0.0.1") is True
    assert is_loopback_ip("localhost") is True
    assert is_loopback_ip("192.168.1.50") is False
    assert is_loopback_ip("8.8.8.8") is False

    assert is_private_lan_ip("192.168.1.50") is True
    assert is_private_lan_ip("10.0.0.15") is True
    assert is_private_lan_ip("172.20.4.2") is True
    assert is_private_lan_ip("100.64.0.9") is True
    assert is_private_lan_ip("::ffff:192.168.1.50") is True
    assert is_private_lan_ip("127.0.0.1") is False
    assert is_private_lan_ip("224.0.0.251") is False
    assert is_private_lan_ip("8.8.8.8") is False

    responder = MDNSResponder(
        get_hostnames_fn=lambda: {"roshi.servers.local", "roshi.models.local", "roshi.speech.local"},
        get_intranet_hostnames_fn=lambda: {"roshi.models.local"},
        get_lan_ip_fn=lambda: "192.168.1.42",
    )
    # Loopback queries always receive 127.0.0.1 for known hostnames
    assert responder.resolve_answer_ip("roshi.speech.local", "127.0.0.1") == "127.0.0.1"
    assert responder.resolve_answer_ip("roshi.models.local", "::1") == "127.0.0.1"
    assert responder.resolve_answer_ip("unknown.local", "127.0.0.1") is None

    # LAN queries ONLY get an answer for intranet-enabled services, returning the machine's primary LAN IPv4
    assert responder.resolve_answer_ip("roshi.speech.local", "192.168.1.99") is None
    assert responder.resolve_answer_ip("roshi.models.local", "192.168.1.99") == "192.168.1.42"

    # Public internet queries are never answered
    assert responder.resolve_answer_ip("roshi.models.local", "8.8.8.8") is None


def test_set_server_exposure_db_sync_and_token_redaction(tmp_path: Path) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    received_payloads: list[dict[str, object]] = []

    class MockSiblingHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/api/v1/hosting":
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                payload = json.loads(raw.decode("utf-8"))
                received_payloads.append(payload)
                resp = json.dumps(
                    {
                        "status": "ok",
                        "mode": payload.get("mode"),
                        "require_auth": payload.get("require_auth"),
                        "daemon_token": "SUPER_SECRET_RAW_TOKEN_VALUE",
                        "token_preview": "SUPE...ALUE",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    mock_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockSiblingHandler)
    mock_port = mock_srv.server_address[1]
    t = threading.Thread(target=mock_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()

    try:
        cfg = _make_cfg(tmp_path)
        db = ServerManagerDB(cfg.db_path)
        sup = ServerSupervisor(cfg, db)

        srv = sup.register_server(
            {
                "server_id": "mock-sibling-mcp",
                "name": "Mock Sibling MCP",
                "port": mock_port,
                "local_hostname": "roshi.mock-sibling.local",
                "bind_host": "127.0.0.1",
                "expected_exposure": "local_only",
            }
        )
        sid = srv["server_id"]

        # 1. Dry-run previews without modifying DB or calling sibling
        dry = sup.set_server_exposure(sid, "intranet", require_auth=True, dry_run=True)
        assert dry["status"] == "dry_run"
        assert dry["exposure"] == "intranet"
        assert db.get_server(sid)["expected_exposure"] == "local_only"
        assert len(received_payloads) == 0

        # 2. Live toggle to intranet pushes POST /api/v1/hosting and strips any raw token from response
        res = sup.set_server_exposure(sid, "intranet", require_auth=True, dry_run=False)
        assert res["status"] == "ok"
        assert res["exposure"] == "intranet"
        assert res["bind_host"] == "0.0.0.0"
        assert res["canonical_url"] == "https://roshi.mock-sibling.local/"
        assert res["auth_required"] is True
        assert res["remote_sync_result"]["synced"] is True
        assert received_payloads[-1] == {"mode": "intranet", "require_auth": True}
        assert "SUPER_SECRET_RAW_TOKEN_VALUE" not in json.dumps(res)
        assert res["remote_sync_result"]["response"].get("token_preview") == "SUPE...ALUE"
        assert all("127.0.0.1" not in u for u in res["intranet_urls"])
        assert db.get_server(sid)["expected_exposure"] == "intranet"
        assert db.get_server(sid)["bind_host"] == "0.0.0.0"

        # 3. Toggle back to local_only
        back = sup.set_server_exposure(sid, "local_only", dry_run=False)
        assert back["exposure"] == "local_only"
        assert back["bind_host"] == "127.0.0.1"
        assert back["intranet_urls"] == []
        assert db.get_server(sid)["expected_exposure"] == "local_only"

        # 4. Managed server without /api/v1/hosting updates DB cleanly and flags restart_required
        plain = sup.register_server(
            {
                "server_id": "plain-managed",
                "name": "Plain Managed Server",
                "port": 18995,
                "command": sys.executable,
                "managed": True,
                "status": "running",
                "local_hostname": "roshi.plain-managed.local",
            }
        )
        plain_res = sup.set_server_exposure(plain["server_id"], "intranet", dry_run=False)
        assert plain_res["exposure"] == "intranet"
        assert plain_res["remote_sync_result"]["synced"] is False
        assert plain_res["restart_required"] is True

        # 5. Canonical Roshi sibling auto-registers if not yet in DB
        auto_res = sup.set_server_exposure("roshi-recorder-mcp", "intranet", dry_run=False)
        assert auto_res["server_id"] == "roshi-recorder-mcp"
        assert auto_res["canonical_url"] == "https://roshi.recorder.local/"
        assert db.get_server("roshi-recorder-mcp")["expected_exposure"] == "intranet"
    finally:
        mock_srv.shutdown()
        mock_srv.server_close()


def test_self_hosting_endpoints_and_lan_403_enforcement(tmp_path: Path) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    # 1. Spin up a tiny upstream service representing a sibling Roshi MCP
    class UpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps(
                {
                    "upstream": "roshi-recorder-mcp",
                    "xff": self.headers.get("X-Forwarded-For", ""),
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
    upstream_port = upstream.server_address[1]
    t_up = threading.Thread(target=upstream.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t_up.start()

    # 2. Spin up Server Manager daemon with a switchable simulated client IP for proxy enforcement testing
    cfg = _make_cfg(tmp_path)
    core = DaemonCore(cfg)
    httpd = build_http_server(core, host="127.0.0.1", port=0)

    simulated_client_ip = {"value": None}
    orig_finish = httpd.finish_request

    def _finish_with_sim_ip(request: object, client_address: tuple[str, int]) -> None:
        sim = simulated_client_ip["value"]
        addr = (sim, client_address[1]) if sim else client_address
        orig_finish(request, addr)

    httpd.finish_request = _finish_with_sim_ip  # type: ignore[method-assign]
    port = httpd.server_address[1]
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()

    try:
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            # A. Self hosting endpoints (GET / POST /api/v1/hosting) + token secret protection
            h0 = client.get(f"{base}/api/v1/hosting")
            assert h0.status_code == 200
            assert h0.json()["mode"] == "local_only"
            assert h0.json()["token_configured"] is False

            h1 = client.post(f"{base}/api/v1/hosting", json={"mode": "intranet", "require_auth": True})
            assert h1.status_code == 200
            h1_json = h1.json()
            assert h1_json["mode"] == "intranet"
            assert h1_json["bind_host"] == "0.0.0.0"
            assert h1_json["auth_required"] is True
            assert h1_json["token_configured"] is True
            assert h1_json["token_preview"]

            # Verify token was persisted to settings.json and NEVER leaked in GET/POST/state responses
            saved_settings = json.loads(cfg.settings_path.read_text(encoding="utf-8"))
            raw_token = saved_settings["daemon_token"]
            assert raw_token and raw_token.startswith("rsm_")
            assert raw_token not in h1.text

            h_get = client.get(f"{base}/api/v1/hosting")
            assert h_get.status_code == 200
            assert raw_token not in h_get.text

            st_get = client.get(f"{base}/api/v1/state")
            assert st_get.status_code == 200
            assert raw_token not in st_get.text
            assert st_get.json()["hosting"]["mode"] == "intranet"

            # Rotate token cleanly without leaking
            h_rot = client.post(f"{base}/api/v1/hosting", json={"rotate_token": True})
            assert h_rot.status_code == 200
            assert h_rot.json()["rotated"] is True
            new_token = json.loads(cfg.settings_path.read_text(encoding="utf-8"))["daemon_token"]
            assert new_token != raw_token
            assert new_token not in h_rot.text

            # Switch Server Manager back to local_only
            h_back = client.post(f"{base}/api/v1/hosting", json={"mode": "local_only"})
            assert h_back.status_code == 200
            assert h_back.json()["mode"] == "local_only"
            assert h_back.json()["bind_host"] == "127.0.0.1"

            # B. Register upstream sibling as local_only
            r_reg = client.post(
                f"{base}/api/v1/servers",
                json={
                    "server_id": "roshi-recorder-mcp",
                    "name": "Roshi Recorder",
                    "port": upstream_port,
                    "local_hostname": "roshi.recorder.local",
                    "expected_exposure": "local_only",
                },
            )
            assert r_reg.status_code == 200

            # Loopback client proxies cleanly to local_only route
            r_local_ok = client.get(f"{base}/ping", headers={"Host": "roshi.recorder.local", "Connection": "close"})
            assert r_local_ok.status_code == 200
            assert r_local_ok.json()["upstream"] == "roshi-recorder-mcp"

            # Non-loopback private LAN client is BLOCKED with 403 on local_only route
            simulated_client_ip["value"] = "192.168.1.55"
            with httpx.Client(timeout=10.0, trust_env=False) as lan_client:
                r_lan_blocked = lan_client.get(
                    f"{base}/ping",
                    headers={"Host": "roshi.recorder.local", "Connection": "close"},
                )
            assert r_lan_blocked.status_code == 403
            assert r_lan_blocked.json()["error"] == (
                "Service is configured for Local Only access. Enable Intranet access in its dashboard or Roshi Server Manager."
            )

            # Reset to loopback, toggle server exposure to intranet via HTTP endpoint
            simulated_client_ip["value"] = None
            r_exp = client.post(
                f"{base}/api/v1/servers/roshi-recorder-mcp/exposure",
                json={"exposure": "intranet", "require_auth": True},
                headers={"Connection": "close"},
            )
            assert r_exp.status_code == 200
            assert r_exp.json()["exposure"] == "intranet"

            # Now private LAN client succeeds through reverse proxy!
            simulated_client_ip["value"] = "192.168.1.55"
            with httpx.Client(timeout=10.0, trust_env=False) as lan_client:
                r_lan_ok = lan_client.get(
                    f"{base}/ping",
                    headers={"Host": "roshi.recorder.local", "Connection": "close"},
                )
            assert r_lan_ok.status_code == 200
            assert r_lan_ok.json()["upstream"] == "roshi-recorder-mcp"
            assert r_lan_ok.json()["xff"] == "192.168.1.55"

            # Public internet client is STILL blocked with 403 even when intranet is enabled
            simulated_client_ip["value"] = "8.8.8.8"
            with httpx.Client(timeout=10.0, trust_env=False) as pub_client:
                r_pub_blocked = pub_client.get(
                    f"{base}/ping",
                    headers={"Host": "roshi.recorder.local", "Connection": "close"},
                )
            assert r_pub_blocked.status_code == 403

            # Server Manager's own API enforces 403 when local_only and 401/200 Bearer auth when intranet
            simulated_client_ip["value"] = "192.168.1.55"
            with httpx.Client(timeout=10.0, trust_env=False) as lan_client:
                r_self_lan_403 = lan_client.get(f"{base}/api/v1/hosting", headers={"Connection": "close"})
            assert r_self_lan_403.status_code == 403

            simulated_client_ip["value"] = None
            client.post(f"{base}/api/v1/hosting", json={"mode": "intranet", "require_auth": True})
            active_tok = json.loads(cfg.settings_path.read_text(encoding="utf-8"))["daemon_token"]

            simulated_client_ip["value"] = "192.168.1.55"
            with httpx.Client(timeout=10.0, trust_env=False) as lan_client:
                r_self_lan_401 = lan_client.get(f"{base}/api/v1/hosting", headers={"Connection": "close"})
                assert r_self_lan_401.status_code == 401
                r_self_lan_200 = lan_client.get(
                    f"{base}/api/v1/hosting",
                    headers={"Authorization": f"Bearer {active_tok}", "Connection": "close"},
                )
                assert r_self_lan_200.status_code == 200
                assert r_self_lan_200.json()["mode"] == "intranet"
                assert active_tok not in r_self_lan_200.text

            # C. Dashboard HTML includes Intranet controls & zero raw 127.0.0.1:87xx URLs
            simulated_client_ip["value"] = None
            r_dash = client.get(f"{base}/")
            assert r_dash.status_code == 200
            assert "Server Manager Hosting &amp; Intranet Access" in r_dash.text
            assert "Intranet Access Info" in r_dash.text
            assert "Enable Intranet" in r_dash.text
            assert "/exposure" in r_dash.text
            assert "http://127.0.0.1:87" not in r_dash.text
            assert "http://localhost:87" not in r_dash.text
    finally:
        core.stop_monitor()
        httpd.shutdown()
        httpd.server_close()
        upstream.shutdown()
        upstream.server_close()


def test_twin_bridge_hub_auth_dispatch_and_origin_guards(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import httpx
    from server_manager_mcp.daemon import DaemonCore, build_http_server
    from server_manager_mcp.twin_bridge import ensure_bridge_auth, get_twin_bridge_auth_path

    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    cfg = _make_cfg(tmp_path)
    core = DaemonCore(cfg)
    httpd = build_http_server(core, host="127.0.0.1", port=0, allow_loopback_without_auth=True)
    port = httpd.server_address[1]
    auth = ensure_bridge_auth(daemon_port=port)
    core.twin_bridge.daemon_port = port
    core.twin_bridge.refresh_auth()
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            # Unauthorized dispatch / register MUST be rejected with 401
            r_unauth = client.post(f"{base}/api/v1/twin-bridge/dispatch", json={"action": "ping"})
            assert r_unauth.status_code == 401

            tok = auth["token"]
            hdrs = {"Authorization": f"Bearer {tok}", "Connection": "close"}

            # Register a simulated Chrome Profile 1 session
            r_reg = client.post(
                f"{base}/api/v1/twin-bridge/register",
                headers=hdrs,
                json={
                    "session_id": "sess-prof1",
                    "extension_id": "abcdefghijklmnopabcdefghijklmnop",
                    "browser": "chrome",
                    "profile_directory": "Profile 1",
                    "profile_email": "jane@example.com",
                    "paused": False,
                },
            )
            assert r_reg.status_code == 200
            assert r_reg.json()["ok"] is True

            # Status endpoint exposes safe session info and NEVER leaks the auth token
            r_stat = client.get(f"{base}/api/v1/twin-bridge/status")
            assert r_stat.status_code == 200
            st = r_stat.json()
            assert st["connected"] is True
            assert st["session_count"] == 1
            assert tok not in r_stat.text

            # Simulated Native Host SSE stream receives command and posts reply asynchronously
            received_cmds: list[dict] = []

            def _sim_native_host() -> None:
                with httpx.Client(timeout=10.0, trust_env=False) as s_client:
                    with s_client.stream("GET", f"{base}/api/v1/twin-bridge/stream?session_id=sess-prof1", headers=hdrs) as resp:
                        assert resp.status_code == 200
                        for line in resp.iter_lines():
                            if line.startswith("data: "):
                                cmd = json.loads(line[6:])
                                received_cmds.append(cmd)
                                s_client.post(
                                    f"{base}/api/v1/twin-bridge/reply",
                                    headers=hdrs,
                                    json={
                                        "session_id": "sess-prof1",
                                        "request_id": cmd["request_id"],
                                        "ok": True,
                                        "result": {"cookies": [{"name": "SID", "value": "ok", "domain": ".google.com"}]},
                                    },
                                )
                                break

            sse_thread = threading.Thread(target=_sim_native_host, daemon=True)
            sse_thread.start()
            time.sleep(0.15)

            r_disp = client.post(
                f"{base}/api/v1/twin-bridge/dispatch",
                headers=hdrs,
                json={
                    "action": "cookies.getAll",
                    "params": {"domains": ["google.com"]},
                    "browser": "chrome",
                    "profile_directory": "Profile 1",
                    "mcp_id": "roshi-google-chat-mcp",
                },
            )
            assert r_disp.status_code == 200
            disp_data = r_disp.json()
            assert disp_data["ok"] is True
            assert disp_data["result"]["cookies"][0]["name"] == "SID"
            sse_thread.join(timeout=3.0)
            assert len(received_cmds) == 1

            # Pausing session blocks command dispatch cleanly with 409 BRIDGE_PAUSED
            r_hb = client.post(
                f"{base}/api/v1/twin-bridge/heartbeat",
                headers=hdrs,
                json={"session_id": "sess-prof1", "paused": True},
            )
            assert r_hb.status_code == 200
            r_paused = client.post(
                f"{base}/api/v1/twin-bridge/dispatch",
                headers=hdrs,
                json={"action": "cookies.getAll", "params": {"domains": ["google.com"]}},
            )
            assert r_paused.status_code == 409
            assert r_paused.json()["error_code"] == "BRIDGE_PAUSED"

            # Unverified / mismatched extension Origin header is rejected
            r_bad_origin = client.post(
                f"{base}/api/v1/twin-bridge/register-origin",
                headers={"Origin": "https://evil.example.com", "Connection": "close"},
                json={"extension_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
            )
            assert r_bad_origin.status_code == 403
            assert get_twin_bridge_auth_path().is_file()
    finally:
        core.stop_monitor()
        httpd.shutdown()
        httpd.server_close()


def test_keisaku_master_toggle_config_daemon_api_and_ui(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from server_manager_mcp.config import load_config, save_settings
    from server_manager_mcp.dashboard import DASHBOARD_HTML
    from server_manager_mcp.keisaku import render_keisaku_standalone_html, trigger_blatant_alert

    monkeypatch.setenv("ROSHI_SERVERS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ROSHI_SERVER_MANAGER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("ROSHI_SERVER_KEISAKU_ENABLED", raising=False)

    cfg = load_config()
    assert cfg.keisaku_enabled is True
    assert cfg.to_safe_dict()["keisaku_enabled"] is True

    # Persist OFF across reload
    save_settings(cfg, {"keisaku_enabled": False})
    reloaded = load_config()
    assert reloaded.keisaku_enabled is False

    # Env override works too
    monkeypatch.setenv("ROSHI_SERVER_KEISAKU_ENABLED", "true")
    assert load_config().keisaku_enabled is True
    monkeypatch.delenv("ROSHI_SERVER_KEISAKU_ENABLED", raising=False)

    # Daemon skips threat evaluation and popups while keisaku_enabled is False
    core = DaemonCore(reloaded)
    eval_calls: list[int] = []
    monkeypatch.setattr(core.detector, "evaluate", lambda scan, traffic: (eval_calls.append(1), [{"alert_id": "a1"}])[1])
    res_off = core.run_cycle(emit_popups=False)
    assert res_off["new_alerts"] == []
    assert eval_calls == []

    # Direct trigger_blatant_alert refuses non-test alerts when keisaku_enabled is False
    suppressed = trigger_blatant_alert(reloaded, core.db, {"alert_id": "alt-1", "fingerprint": "fp-1", "evidence": {}})
    assert suppressed["popup_launched"] is False
    assert suppressed.get("disabled") is True

    # HTTP toggle endpoint flips off <-> on and updates state
    httpd = build_http_server(core, host="127.0.0.1", port=0)
    port = httpd.server_address[1]
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()
    try:
        with httpx.Client(timeout=5.0, trust_env=False) as client:
            r_on = client.post(f"{base}/api/v1/keisaku/toggle", json={"enabled": True})
            assert r_on.status_code == 200
            assert r_on.json()["keisaku_enabled"] is True

            st_on = client.get(f"{base}/api/v1/state").json()
            assert st_on["config"]["keisaku_enabled"] is True

            # Omitting enabled flips current state (True -> False)
            r_flip = client.post(f"{base}/api/v1/keisaku/toggle", json={})
            assert r_flip.status_code == 200
            assert r_flip.json()["keisaku_enabled"] is False
            assert load_config().keisaku_enabled is False
    finally:
        core.stop_monitor()
        httpd.shutdown()
        httpd.server_close()

    # Standalone popup HTML and Dashboard HTML expose one-click Turn Off Keisaku controls
    popup_html = render_keisaku_standalone_html(
        {"alert_id": "alt-ui1", "severity": "high", "category": "c2_beacon", "title": "Test", "summary": "Test"},
        "https://roshi.servers.local",
    )
    assert "Turn Off Keisaku Alerts" in popup_html
    assert "/api/v1/keisaku/toggle" in popup_html
    assert "btn-toggle-keisaku" in DASHBOARD_HTML
    assert "set-keisaku-enabled" in DASHBOARD_HTML
    assert "keisaku-off-banner" in DASHBOARD_HTML
    assert "/api/v1/keisaku/toggle" in DASHBOARD_HTML


def test_twin_bridge_multi_profile_sse_guard_and_strict_no_cdp_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from server_manager_mcp.twin_bridge import TwinBridgeHub, scan_installed_twin_bridge_extensions
    from server_manager_mcp import twin_bridge_client as tbc

    # 1. Multi-profile extension scan returns BOTH Default and Profile 12 even with identical extension_id
    fake_udir = tmp_path / "ChromeUserData"
    ext_id = "baajggmkoofopnkkpfjhhlgdcbidddkd"
    for pdir in ("Default", "Profile 12"):
        p = fake_udir / pdir / "Preferences"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            json.dumps(
                {
                    "extensions": {
                        "settings": {
                            ext_id: {
                                "manifest": {"name": "TWiN's Bridge"},
                                "path": "/opt/twin-bridge/extension",
                            }
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
    found = scan_installed_twin_bridge_extensions(user_data_dirs={"chrome": fake_udir})
    assert {(d["browser"], d["profile_directory"], d["extension_id"]) for d in found} == {
        ("chrome", "Default", ext_id),
        ("chrome", "Profile 12", ext_id),
    }

    # 2. _match_session respects explicit profile_directory (never silently returns Profile 12 when Default requested)
    sessions = [
        {"session_id": "s12", "browser": "chrome", "profile_directory": "Profile 12", "paused": False, "sse_connected": True},
        {"session_id": "sdef_dead", "browser": "chrome", "profile_directory": "Default", "paused": False, "sse_connected": False},
    ]
    assert tbc._match_session(sessions, browser_id="chrome", profile_directory="Default") is None
    assert tbc._match_session(sessions, browser_id="chrome", profile_directory="Profile 12")["session_id"] == "s12"

    # 3. Hub dispatch fails fast with 503 NO_SSE_STREAM when session has no active SSE reader
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    hub = TwinBridgeHub(daemon_port=8790)
    hub.register_session(
        {
            "session_id": "ghost-1",
            "extension_id": ext_id,
            "browser": "chrome",
            "profile_directory": "Default",
        }
    )
    code, res = hub.dispatch_command("ping", {}, session_id="ghost-1", timeout=0.6)
    assert code == 503
    assert res["error_code"] == "NO_SSE_STREAM"

    # 4. ensure_twin_bridge_session(raise_if_installed=True) raises TwinBridgeInstalledButUnavailableError
    #    instead of returning None when Bridge IS installed on the target profile (blocking silent CDP prompts)
    monkeypatch.setattr(
        tbc,
        "get_twin_bridge_status",
        lambda **kw: {
            "server_manager_online": True,
            "extension_installed": True,
            "target_profile_extension_installed": True,
            "target_browser": "chrome",
            "target_profile_directory": "Default",
            "sessions": [{"session_id": "p1", "browser": "chrome", "profile_directory": "Default", "paused": True, "sse_connected": True}],
        },
    )
    with pytest.raises(tbc.TwinBridgeInstalledButUnavailableError):
        tbc.ensure_twin_bridge_session(
            "https://chat.google.com/",
            browser_id="chrome",
            profile_directory="Default",
            raise_if_installed=True,
        )

    # 5. When target_profile_extension_installed is False (another profile without Bridge), returns None cleanly
    monkeypatch.setattr(
        tbc,
        "get_twin_bridge_status",
        lambda **kw: {
            "server_manager_online": True,
            "extension_installed": True,
            "target_profile_extension_installed": False,
            "target_browser": "chrome",
            "target_profile_directory": "Profile 7",
            "sessions": [],
        },
    )
    assert (
        tbc.ensure_twin_bridge_session(
            "https://chat.google.com/",
            browser_id="chrome",
            profile_directory="Profile 7",
            raise_if_installed=True,
        )
        is None
    )


def test_browser_window_and_tab_hygiene_hub_http_dashboard_and_mcp(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import httpx
    from server_manager_mcp import server as mcp_server
    from server_manager_mcp.dashboard import DASHBOARD_HTML
    from server_manager_mcp.twin_bridge import TwinBridgeHub

    monkeypatch.setenv("ROSHI_SERVERS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ROSHI_SERVERS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))

    cfg = _make_cfg(tmp_path)
    cfg.ensure_dirs()
    core = DaemonCore(cfg)
    hub = core.twin_bridge
    assert isinstance(hub, TwinBridgeHub)

    # Register two streaming sessions + one paused session:
    # - s1 ("Profile 1"): modern v1.0.1 supporting windows.list / windows.close / tabs.deduplicate
    # - s2 ("Profile 2"): legacy v1.0.0 triggering tabs.list + tabs.close fallback
    # - s3 ("Profile 3"): paused session reported safely
    hub.register_session(
        {
            "session_id": "s1",
            "extension_id": "a" * 32,
            "browser": "chrome",
            "version": "1.0.1",
            "profile_directory": "Profile 1",
            "profile_display_name": "Work Profile",
            "controlled_tabs": [{"tabId": 102, "mcpId": "roshi-google-chat-mcp", "serviceName": "Roshi Google Chat", "mode": "watching"}],
        }
    )
    hub.attach_stream("s1")

    hub.register_session(
        {
            "session_id": "s2",
            "extension_id": "b" * 32,
            "browser": "chrome",
            "version": "1.0.0",
            "profile_directory": "Profile 2",
            "profile_display_name": "Legacy Profile",
        }
    )
    hub.attach_stream("s2")

    hub.register_session(
        {
            "session_id": "s3",
            "extension_id": "c" * 32,
            "browser": "msedge",
            "version": "1.0.1",
            "profile_directory": "Profile 3",
            "paused": True,
        }
    )
    hub.attach_stream("s3")

    dispatched_log: list[tuple[str, str, dict[str, Any]]] = []
    closed_windows_s1: list[int] = []
    closed_tabs_s2: list[int] = []

    def _fake_dispatch(
        action: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
        **kwargs: Any,
    ) -> tuple[int, dict[str, Any]]:
        p = dict(params or {})
        sid = session_id or "s1"
        dispatched_log.append((sid, action, p))

        if sid == "s1":
            if action == "windows.list":
                wins = [
                    {
                        "id": 11,
                        "focused": True,
                        "state": "normal",
                        "type": "normal",
                        "tabCount": 3,
                        "visibleTabCount": 3,
                        "blockedTabCount": 0,
                        "isZombieCandidate": False,
                        "tabs": [
                            {"id": 101, "windowId": 11, "url": "https://example.com/doc#a", "title": "Doc Pinned", "active": False, "pinned": True, "status": "complete"},
                            {"id": 102, "windowId": 11, "url": "https://example.com/doc#b", "title": "Doc Dup", "active": True, "pinned": False, "status": "complete", "controlled": True, "controlledService": "Roshi Google Chat"},
                            {"id": 103, "windowId": 11, "url": "https://example.com/doc#c", "title": "Doc Extra", "active": False, "pinned": False, "status": "complete"},
                        ],
                    },
                    {
                        "id": 12,
                        "focused": False,
                        "state": "normal",
                        "type": "popup",
                        "tabCount": 1,
                        "visibleTabCount": 1,
                        "blockedTabCount": 0,
                        "isZombieCandidate": True,
                        "tabs": [
                            {"id": 104, "windowId": 12, "url": "https://roshi.servers.local/", "title": "Roshi Server Manager", "active": True, "pinned": False, "status": "complete"},
                        ],
                    },
                ]
                return 200, {"ok": True, "session_id": "s1", "result": {"windows": [w for w in wins if w["id"] not in closed_windows_s1], "blocked_tab_count": 0}}
            if action == "tabs.deduplicate":
                dry = bool(p.get("dry_run"))
                return 200, {
                    "ok": True,
                    "session_id": "s1",
                    "result": {
                        "dry_run": dry,
                        "duplicate_groups": 1,
                        "closed_count": 0 if dry else 1,
                        "would_close_count": 1,
                        "skipped_count": 1,
                        "closed_tab_ids": [] if dry else [103],
                        "kept_tab_ids": [101],
                        "planned": [{"tabId": 103, "windowId": 11, "keptTabId": 101}],
                    },
                }
            if action == "windows.close":
                wid = int(p["windowId"])
                closed_windows_s1.append(wid)
                return 200, {"ok": True, "session_id": "s1", "result": {"closed": True, "windowId": wid}}
            if action == "tabs.activate":
                return 200, {"ok": True, "session_id": "s1", "result": {"tab": {"id": p["tabId"], "active": True}}}
            if action == "indicator.clear":
                return 200, {"ok": True, "session_id": "s1", "result": {"ok": True, "released": True}}
            if action == "tabs.close":
                return 200, {"ok": True, "session_id": "s1", "result": {"closed": True, "tabId": p["tabId"]}}

        if sid == "s2":
            # Legacy v1.0.0 rejects windows.list, windows.close, and tabs.deduplicate -> exercises fallback path
            if action in ("windows.list", "windows.close", "tabs.deduplicate"):
                return 502, {"ok": False, "error": f"Unsupported TWiN's Bridge action: {action}"}
            if action == "tabs.list":
                # Two windows, BOTH single-tab zombies -> close_zombie_windows must preserve 1!
                all_tabs = [
                    {"id": 201, "windowId": 21, "url": "https://roshi.servers.local/", "title": "Zombie 1", "active": True, "status": "complete"},
                    {"id": 202, "windowId": 22, "url": "about:blank", "title": "Blank Zombie 2", "active": True, "status": "complete"},
                    {"id": 203, "windowId": 23, "url": "https://dup.example.org/page", "title": "Dup A", "active": True, "status": "complete"},
                    {"id": 204, "windowId": 23, "url": "https://dup.example.org/page#frag", "title": "Dup B", "active": False, "status": "complete"},
                ]
                return 200, {"ok": True, "session_id": "s2", "result": {"tabs": [t for t in all_tabs if t["id"] not in closed_tabs_s2]}}
            if action == "tabs.close":
                tid = int(p["tabId"])
                closed_tabs_s2.append(tid)
                return 200, {"ok": True, "session_id": "s2", "result": {"closed": True, "tabId": tid}}

        return 404, {"ok": False, "error": "Unknown test session"}

    monkeypatch.setattr(hub, "dispatch_command", _fake_dispatch)

    # 1. Cross-profile window listing aggregates modern + legacy fallback + paused safely
    listed = hub.list_browser_windows_and_tabs()
    assert listed["summary"]["connected_profiles_count"] == 2
    assert listed["summary"]["paused_profiles_count"] == 1
    assert listed["summary"]["total_windows"] == 5
    assert listed["summary"]["zombie_windows"] == 3  # win 12 on s1, wins 21 & 22 on s2
    assert listed["summary"]["duplicate_tabs"] == 3  # 2 extra on s1 + 1 extra on s2
    p2 = next(p for p in listed["profiles"] if p["session_id"] == "s2")
    assert p2["fallback_mode"] == "tabs.list"

    # 2. HTTP endpoints & asset route via real HTTP server
    httpd = build_http_server(core, host="127.0.0.1", port=0)
    port = httpd.server_address[1]
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()
    try:
        with httpx.Client(timeout=5.0, trust_env=False) as client:
            r_win = client.get(f"{base}/api/v1/browser/windows")
            assert r_win.status_code == 200
            assert r_win.json()["summary"]["total_tabs"] == 8

            # Non-loopback client blocked from tab mutation even if authorized
            r_lan_block = client.post(
                f"{base}/api/v1/browser/tabs/cleanup",
                json={"dry_run": True},
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
            assert r_lan_block.status_code == 403

            # Dry-run cleanup previews without closing on either profile
            r_dry = client.post(f"{base}/api/v1/browser/tabs/cleanup", json={"dry_run": True, "close_zombies": True})
            assert r_dry.status_code == 200
            d_dry = r_dry.json()
            assert d_dry["deduplicated_closed_count"] == 0
            assert d_dry["deduplicated_would_close_count"] == 2  # 1 on s1 + 1 on s2 fallback
            assert d_dry["zombie_cleanup"]["would_close_windows_count"] == 3  # 1 on s1 + 2 on s2
            assert closed_windows_s1 == []
            assert closed_tabs_s2 == []

            # Live cleanup executes deduplicate + zombie window close while protecting last window if all zombie
            r_exec = client.post(f"{base}/api/v1/browser/tabs/cleanup", json={"dry_run": False, "close_zombies": True})
            assert r_exec.status_code == 200
            d_exec = r_exec.json()
            assert d_exec["deduplicated_closed_count"] == 2
            assert 204 in closed_tabs_s2 or 203 in closed_tabs_s2
            assert 12 in closed_windows_s1
            assert d_exec["zombie_cleanup"]["closed_windows_count"] == 3

            # Activate / release / close tab endpoints
            assert client.post(f"{base}/api/v1/browser/tabs/activate", json={"session_id": "s1", "tab_id": 102}).status_code == 200
            assert client.post(f"{base}/api/v1/browser/tabs/release", json={"session_id": "s1", "tab_id": 102}).status_code == 200
            assert client.post(f"{base}/api/v1/browser/tabs/close", json={"session_id": "s1", "tab_id": 102}).status_code == 200

            # Mokugyo loader asset endpoint serves cleanly
            assert client.get(f"{base}/assets/mokugyo.png").status_code == 200

        # 3. Verify MCP tool wrappers delegate cleanly to Daemon endpoints with dry_run=True default
        fake_client = type(
            "_FakeMCPClient",
            (),
            {
                "get": lambda self, path, params=None, timeout=15.0: json.loads(
                    httpx.get(f"{base}{path}", params=params, timeout=5.0, trust_env=False).text
                ),
                "post": lambda self, path, payload=None, timeout=20.0: json.loads(
                    httpx.post(f"{base}{path}", json=payload or {}, timeout=5.0, trust_env=False).text
                ),
            },
        )()
        monkeypatch.setattr(mcp_server, "_client", lambda: fake_client)

        win_tool = json.loads(mcp_server.list_browser_windows())
        assert win_tool["ok"] is True
        clean_tool = json.loads(mcp_server.cleanup_tabs(dry_run=True))
        assert clean_tool["dry_run"] is True
        zomb_tool = json.loads(mcp_server.close_zombie_windows(dry_run=True))
        assert zomb_tool["dry_run"] is True
        bridge_win_tool = json.loads(mcp_server.manage_twin_bridge(action="windows"))
        assert bridge_win_tool["ok"] is True
    finally:
        core.stop_monitor()
        httpd.shutdown()
        httpd.server_close()

    # 4. Last-window zombie guard when ALL open windows are zombies
    s_only_zombies = TwinBridgeHub(daemon_port=8790)
    s_only_zombies.register_session({"session_id": "sz", "extension_id": "d" * 32, "browser": "chrome", "profile_directory": "Profile 9"})
    s_only_zombies.attach_stream("sz")
    z_closed: list[int] = []

    def _zombie_dispatch(action: str, params: dict[str, Any] | None = None, **_: Any) -> tuple[int, dict[str, Any]]:
        if action == "windows.list":
            return 200, {
                "ok": True,
                "result": {
                    "windows": [
                        {"id": 1, "focused": True, "tabCount": 1, "visibleTabCount": 1, "blockedTabCount": 0, "isZombieCandidate": True, "tabs": [{"id": 1, "windowId": 1, "url": "https://roshi.servers.local/"}]},
                        {"id": 2, "focused": False, "tabCount": 1, "visibleTabCount": 1, "blockedTabCount": 0, "isZombieCandidate": True, "tabs": [{"id": 2, "windowId": 2, "url": "about:blank"}]},
                    ]
                },
            }
        if action == "windows.close":
            wid = int((params or {})["windowId"])
            z_closed.append(wid)
            return 200, {"ok": True, "result": {"closed": True, "windowId": wid}}
        return 400, {"ok": False, "error": "unexpected"}

    monkeypatch.setattr(s_only_zombies, "dispatch_command", _zombie_dispatch)
    z_res = s_only_zombies.close_zombie_windows(dry_run=False)
    assert z_res["closed_windows_count"] == 1
    assert z_res["protected_last_windows_count"] == 1
    assert z_closed == [2]  # Preserves focused Window 1!

    # 5. Dashboard HTML exposes the new Browser Windows & Tabs panel and valid JS
    assert "tab-browser" in DASHBOARD_HTML
    assert "panel-browser" in DASHBOARD_HTML
    assert "/api/v1/browser/windows" in DASHBOARD_HTML
    assert "/api/v1/browser/tabs/cleanup" in DASHBOARD_HTML
    assert "/api/v1/browser/windows/close-zombies" in DASHBOARD_HTML


def test_twin_bridge_host_compacts_tabs_adopts_sid_and_windows_launcher_uses_python_exe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import sys as _sys
    from server_manager_mcp import twin_bridge as tb
    from server_manager_mcp.twin_bridge_host import BridgeHostRunner, _compact_controlled_tabs

    # 1. _compact_controlled_tabs strips bulky indicatorConfig / logoDataUri payloads
    bloated = [
        {
            "tabId": 7,
            "mcpId": "roshi-google-chat-mcp",
            "serviceName": "Google Chat",
            "statusText": "Connected",
            "mode": "watching",
            "url": "https://chat.google.com/",
            "title": "Chat",
            "indicatorConfig": {"logoDataUri": "data:image/png;base64," + "X" * 500_000},
        }
    ]
    compacted = _compact_controlled_tabs(bloated)
    assert len(compacted) == 1
    assert "indicatorConfig" not in compacted[0]
    assert compacted[0]["tabId"] == 7

    # 2. hello & reply adopt returned session_id and strip bulky controlled_tabs
    posted: list[tuple[str, dict[str, Any]]] = []
    sent_ext: list[dict[str, Any]] = []
    runner = BridgeHostRunner()
    monkeypatch.setattr(runner, "_ensure_sse_thread", lambda: None)
    monkeypatch.setattr(runner, "_send_to_extension", lambda p: sent_ext.append(p))

    def fake_post(path: str, body: dict[str, Any], timeout: float = 4.0, **_: Any) -> dict[str, Any]:
        posted.append((path, body))
        if path == "/api/v1/twin-bridge/register":
            return {"ok": True, "session_id": "adopted-sid-123"}
        return {"ok": True}

    monkeypatch.setattr(runner, "_post_json", fake_post)
    runner._handle_inbound_from_extension(
        {
            "type": "hello",
            "session_id": "",
            "extension_id": "eldpjgaepaanleenodeodnkkngjjocbc",
            "controlled_tabs": bloated,
        }
    )
    assert runner._session_id == "adopted-sid-123"
    assert runner._hello_payload["session_id"] == "adopted-sid-123"
    assert "indicatorConfig" not in posted[0][1]["controlled_tabs"][0]

    runner._handle_inbound_from_extension(
        {
            "type": "reply",
            "request_id": "req-1",
            "ok": True,
            "result": {"controlled_tabs": bloated},
        }
    )
    assert posted[-1][0] == "/api/v1/twin-bridge/reply"
    assert posted[-1][1]["session_id"] == "adopted-sid-123"
    assert "indicatorConfig" not in posted[-1][1]["result"]["controlled_tabs"][0]

    # 3. Windows native-host launcher resolves python.exe instead of console entrypoint .exe
    import types as _types

    fake_scripts = tmp_path / "Scripts"
    fake_scripts.mkdir()
    fake_entry = fake_scripts / "roshi-server-manager-mcp.exe"
    fake_py = fake_scripts / "python.exe"
    fake_entry.write_bytes(b"")
    fake_py.write_bytes(b"")

    class _DummyKey:
        def __enter__(self) -> "_DummyKey":
            return self

        def __exit__(self, *_: Any) -> None:
            return None

    fake_winreg = _types.SimpleNamespace(
        HKEY_CURRENT_USER=object(),
        REG_SZ=1,
        CreateKey=lambda root, sub: _DummyKey(),
        SetValueEx=lambda key, name, res, typ, val: None,
    )
    monkeypatch.setitem(_sys.modules, "winreg", fake_winreg)
    monkeypatch.setattr(_sys, "platform", "win32")
    monkeypatch.setattr(_sys, "executable", str(fake_entry))
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "home"))
    res = tb.ensure_native_messaging_registered(
        dry_run=False,
        extra_extension_ids=["eldpjgaepaanleenodeodnkkngjjocbc"],
    )
    bat_text = Path(res["launcher_path"]).read_text(encoding="utf-8")
    assert str(fake_py) in bat_text
    assert "roshi-server-manager-mcp.exe" not in bat_text











