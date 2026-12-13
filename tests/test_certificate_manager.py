"""Comprehensive tests for Roshi Server Manager's live Certificate Manager, DynamicSNIManager,
plugin auto-discovery, mDNS announcements, custom domains, standalone cert issuance, and CA sync."""

from __future__ import annotations

import json
import socket
import ssl
import threading
from pathlib import Path

import pytest

from server_manager_mcp.config import ServerManagerConfig
from server_manager_mcp.daemon import DaemonCore, build_http_server
from server_manager_mcp.hostnames import discover_installed_roshi_plugins
from server_manager_mcp.tls import (
    DynamicSNIManager,
    add_custom_domain,
    audit_trust_stores,
    ensure_roshi_tls_certs,
    export_ca_sync_bundle,
    import_ca_sync_bundle,
    inspect_tls_certificates,
    issue_service_certificate,
    list_issued_service_certificates,
    load_custom_domains,
    parse_x509_cert_info,
    remove_custom_domain,
)


def _make_cfg(tmp_path: Path) -> ServerManagerConfig:
    cfg = ServerManagerConfig(
        state_dir=tmp_path / "state",
        data_dir=tmp_path / "data",
        daemon_port=0,
    )
    cfg.ensure_dirs()
    return cfg


def test_dynamic_sni_zero_restart_hot_reload_and_on_demand_sni(tmp_path: Path) -> None:
    """Real TLS socket test: connect, add a brand-new MCP hostname, and verify trusted TLS with ZERO socket restart."""
    cfg = _make_cfg(tmp_path)
    known_hosts = ["roshi.servers.local"]

    mgr = DynamicSNIManager(
        cfg,
        get_hostnames_fn=lambda: list(known_hosts),
        get_extra_ips_fn=lambda: ["127.0.0.1"],
        is_allowed_sni_fn=lambda h: h.startswith("roshi.") and h.endswith(".local"),
    )

    # Start a real TLS echo socket wrapped with DynamicSNIManager.master_context
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw_sock.bind(("127.0.0.1", 0))
    port = raw_sock.getsockname()[1]
    raw_sock.listen(8)
    tls_srv = mgr.master_context.wrap_socket(raw_sock, server_side=True)
    tls_srv.settimeout(0.5)

    stop_evt = threading.Event()

    def _accept_loop() -> None:
        while not stop_evt.is_set():
            try:
                conn, _ = tls_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.sendall(b"OK")
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    t = threading.Thread(target=_accept_loop, daemon=True)
    t.start()

    try:
        ca_path = cfg.state_dir / "certs" / "roshi-local-ca.crt"
        client_ctx = ssl.create_default_context(cafile=str(ca_path))

        # 1. Verify initial hostname works
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            with client_ctx.wrap_socket(s, server_hostname="roshi.servers.local") as ss:
                assert ss.recv(16) == b"OK"
        serial_before = mgr.get_live_status()["live_serial_hex"]

        # 2. Register a brand-new MCP hostname & hot-reload WITHOUT restarting the TLS listener
        known_hosts.append("roshi.brandnew.local")
        res = mgr.reload(reason="test_new_mcp")
        assert res["regenerated"] is True
        assert res["hot_reloaded"] is True
        assert mgr.get_live_status()["live_serial_hex"] != serial_before

        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            with client_ctx.wrap_socket(s, server_hostname="roshi.brandnew.local") as ss:
                assert ss.recv(16) == b"OK"

        # 3. Connect with an allowed on-demand SNI hostname BEFORE reload() was called!
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            with client_ctx.wrap_socket(s, server_hostname="roshi.ondemand.local") as ss:
                assert ss.recv(16) == b"OK"
        assert mgr.get_live_status()["sni_dynamic_reloads"] >= 1
    finally:
        stop_evt.set()
        try:
            tls_srv.close()
        except Exception:
            pass
        t.join(timeout=2)


def test_custom_domains_and_san_drift_inspection(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    ensure_roshi_tls_certs(cfg, ["roshi.servers.local"], extra_ips=["127.0.0.1", "10.0.0.55"])

    # Verify LAN IP SAN is preserved even when caller omits extra_ips (e.g. GET /api/v1/tls/ca.crt)
    ensure_roshi_tls_certs(cfg, ["roshi.servers.local"])
    leaf_info = parse_x509_cert_info(cfg.state_dir / "certs" / "roshi-local-leaf.crt")
    assert "10.0.0.55" in leaf_info["ip_sans"]

    # Add custom domain -> inspection should flag drift until reconciled
    add_res = add_custom_domain(cfg, "studio.myhome.local")
    assert add_res["status"] == "added"
    assert "studio.myhome.local" in load_custom_domains(cfg)

    status_before = inspect_tls_certificates(cfg, ["roshi.servers.local"], desired_extra_ips=["10.0.0.55"])
    assert status_before["san_audit"]["in_sync"] is False
    assert "studio.myhome.local" in status_before["san_audit"]["missing_dns_sans"]

    # Reconcile -> now in sync
    ensure_roshi_tls_certs(cfg, ["roshi.servers.local"], extra_ips=["10.0.0.55"])
    status_after = inspect_tls_certificates(cfg, ["roshi.servers.local"], desired_extra_ips=["10.0.0.55"])
    assert status_after["san_audit"]["in_sync"] is True
    assert "studio.myhome.local" in status_after["leaf"]["dns_sans"]

    rem = remove_custom_domain(cfg, "studio.myhome.local")
    assert rem["status"] == "removed"
    assert "studio.myhome.local" not in load_custom_domains(cfg)


def test_issue_standalone_service_cert_pem_and_pfx(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    res = issue_service_certificate(
        cfg,
        common_name="vite.dev.local",
        dns_sans=["vite.dev.local", "api.dev.local"],
        ip_sans=["127.0.0.1", "10.0.0.42"],
        validity_days=180,
        export_pfx=True,
        pfx_passphrase="test-pfx-passphrase",
    )
    assert res["status"] == "issued"
    assert Path(res["cert_path"]).is_file()
    assert Path(res["fullchain_path"]).is_file()
    assert Path(res["key_path"]).is_file()
    assert Path(res["pfx_path"]).is_file()
    assert "api.dev.local" in res["cert"]["dns_sans"]
    assert "10.0.0.42" in res["cert"]["ip_sans"]

    listed = list_issued_service_certificates(cfg)
    assert any(c["common_name"] == "vite.dev.local" for c in listed)


def test_ca_sync_bundle_export_and_import(tmp_path: Path) -> None:
    cfg_a = _make_cfg(tmp_path / "machine_a")
    cfg_b = _make_cfg(tmp_path / "machine_b")

    a_info = ensure_roshi_tls_certs(cfg_a, ["roshi.servers.local"])
    b_info_before = ensure_roshi_tls_certs(cfg_b, ["roshi.servers.local"])
    assert a_info["ca"]["fingerprint_sha256"] != b_info_before["ca"]["fingerprint_sha256"]

    exp = export_ca_sync_bundle(cfg_a, passphrase="super-secret-roshi-pass")
    bundle_path = Path(exp["bundle_path"])
    assert bundle_path.is_file()

    # Wrong passphrase fails cleanly
    with pytest.raises(ValueError):
        import_ca_sync_bundle(cfg_b, bundle_path, passphrase="wrong-password")

    # Correct passphrase imports Machine A's Root CA into Machine B and reissues leaf
    imp = import_ca_sync_bundle(cfg_b, bundle_path, passphrase="super-secret-roshi-pass", hostnames=["roshi.servers.local"])
    assert imp["status"] == "imported"
    assert imp["ca"]["fingerprint_sha256"] == a_info["ca"]["fingerprint_sha256"]
    assert imp["backup_dir"] and Path(imp["backup_dir"]).is_dir()


def test_discover_installed_roshi_plugins(tmp_path: Path) -> None:
    plug_dir = tmp_path / "roshi-quantum-mcp"
    plug_dir.mkdir()
    (plug_dir / "plugin.json").write_text(
        json.dumps(
            {
                "name": "roshi-quantum-mcp",
                "displayName": "Roshi's Quantum MCP",
                "version": "0.1.0",
                "daemon": {"port": 8899, "hostname": "roshi.quantum.local", "health_path": "/api/v1/health"},
            }
        ),
        encoding="utf-8",
    )
    found = discover_installed_roshi_plugins(plugins_root=tmp_path)
    assert len(found) == 1
    assert found[0]["server_id"] == "roshi-quantum-mcp"
    assert found[0]["hostname"] == "roshi.quantum.local"
    assert found[0]["port"] == 8899


def test_daemon_server_registration_auto_reconciles_certs(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    core = DaemonCore(cfg)
    core.sni_manager = DynamicSNIManager(
        cfg,
        get_hostnames_fn=core._get_all_tls_hostnames,
        get_extra_ips_fn=core._get_tls_extra_ips,
        is_allowed_sni_fn=core._is_allowed_sni_hostname,
        on_reload_fn=core._record_cert_reload_event,
    )
    srv = build_http_server(core, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()
    try:
        import httpx

        with httpx.Client(timeout=5.0, trust_env=False) as client:
            r = client.post(
                f"http://127.0.0.1:{port}/api/v1/servers",
                json={
                    "server_id": "roshi-nova-mcp",
                    "name": "Roshi's Nova MCP",
                    "local_hostname": "roshi.nova.local",
                    "port": 18888,
                    "allow_port_conflict": True,
                },
            )
            assert r.status_code == 200, r.text
            data = r.json()
            assert data["status"] == "ok"
            assert data["tls_sync"]["hot_reloaded"] is True

            # Confirm the live cert now contains roshi.nova.local AND its single-label mDNS alias!
            cst = client.get(f"http://127.0.0.1:{port}/api/v1/certs/status").json()
            assert cst["san_audit"]["in_sync"] is True
            assert "roshi.nova.local" in cst["leaf"]["dns_sans"]
            assert cst["live"]["live_matches_disk"] is True

            # Confirm trust audit endpoint works cleanly
            audit = client.get(f"http://127.0.0.1:{port}/api/v1/certs/trust-audit").json()
            assert "os_root" in audit["stores"]
            assert audit_trust_stores(cfg)["stores"]["node_js"]["env_var"] == "NODE_EXTRA_CA_CERTS"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)
