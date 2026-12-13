"""Shared Roshi Local Root CA, multi-SAN + dynamic SNI TLS certificate manager (Windows, macOS, Linux).

Generates ONE reusable local Root CA (`~/.roshi-server-manager-mcp/certs/roshi-local-ca.crt`)
and signs a multi-SAN leaf certificate covering all `roshi.<service>.local`, `*.localhost`,
single-label mDNS (`<machine>-roshi-<service>.local`), machine-prefixed mDNS, custom local
domains, and active LAN IPv4 addresses.

Features:
- Zero-restart live Port-443 hot-reload via `DynamicSNIManager` (`SSLContext.sni_callback`
  + atomic context swap) whenever MCPs register, exposure changes, or LAN IPs shift.
- Real X.509 certificate inspection (expiry countdown, issuer match, real SAN drift detection).
- Automatic renewal within 30 days of expiry, on CA rotation, or on SAN/IP drift.
- Custom local domain persistence, standalone service cert issuance (PEM + PKCS#12/PFX),
  multi-store trust audit (OS, NSS/Firefox, Python, Node, Git), and passphrase-encrypted
  Root CA sync bundles for multi-machine LAN trust.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .config import ServerManagerConfig
from .platform_net import is_admin_or_root

CA_COMMON_NAME = "Roshi Local Ecosystem Root CA"
DEFAULT_LEAF_VALIDITY_DAYS = 397  # Modern Chrome/Edge/Safari maximum leaf validity
DEFAULT_LEAF_RENEW_BEFORE_DAYS = 30
DEFAULT_CA_VALIDITY_DAYS = 3650
CUSTOM_DOMAINS_FILENAME = "custom_domains.json"
ISSUED_CERTS_DIRNAME = "issued"

_DOMAIN_RE = re.compile(r"^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def get_certs_dir(cfg: ServerManagerConfig) -> Path:
    d = cfg.state_dir / "certs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _restrict_key_permissions(path: Path) -> None:
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _cert_not_before_utc(cert: Any) -> datetime.datetime:
    dt = getattr(cert, "not_valid_before_utc", None)
    if dt is not None:
        return dt
    return cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)


def _cert_not_after_utc(cert: Any) -> datetime.datetime:
    dt = getattr(cert, "not_valid_after_utc", None)
    if dt is not None:
        return dt
    return cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)


# ── Custom Local Domains Persistence ──────────────────────────────────────────


def normalize_custom_domain(domain: str) -> str:
    raw = (domain or "").strip().lower()
    raw = re.sub(r"^https?://", "", raw).split("/", 1)[0].split(":", 1)[0].strip(".")
    if not raw or not _DOMAIN_RE.match(raw):
        return ""
    return raw


def load_custom_domains(cfg: ServerManagerConfig) -> list[str]:
    path = get_certs_dir(cfg) / CUSTOM_DOMAINS_FILENAME
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        items = data.get("domains") if isinstance(data, dict) else data
        if not isinstance(items, list):
            return []
        cleaned = sorted({d for raw in items if (d := normalize_custom_domain(str(raw)))})
        return cleaned
    except Exception:
        return []


def save_custom_domains(cfg: ServerManagerConfig, domains: list[str] | set[str]) -> list[str]:
    cleaned = sorted({d for raw in domains if (d := normalize_custom_domain(str(raw)))})
    path = get_certs_dir(cfg) / CUSTOM_DOMAINS_FILENAME
    tmp = path.with_suffix(".tmp")
    tmp.write_text(
        json.dumps({"domains": cleaned, "updated_at": _utc_now().isoformat()}, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(str(tmp), str(path))
    return cleaned


def add_custom_domain(cfg: ServerManagerConfig, domain: str) -> dict[str, Any]:
    clean = normalize_custom_domain(domain)
    if not clean:
        raise ValueError(f"Invalid custom domain '{domain}'. Provide a valid hostname like 'myapp.local'.")
    cur = set(load_custom_domains(cfg))
    added = clean not in cur
    cur.add(clean)
    saved = save_custom_domains(cfg, cur)
    return {"status": "added" if added else "already_exists", "domain": clean, "domains": saved}


def remove_custom_domain(cfg: ServerManagerConfig, domain: str) -> dict[str, Any]:
    clean = normalize_custom_domain(domain) or (domain or "").strip().lower()
    cur = set(load_custom_domains(cfg))
    removed = clean in cur
    cur.discard(clean)
    saved = save_custom_domains(cfg, cur)
    return {"status": "removed" if removed else "not_found", "domain": clean, "domains": saved}


# ── Real X.509 Certificate Parsing & Validation ──────────────────────────────


def parse_x509_cert_info(cert_path: Path, *, renew_before_days: int = DEFAULT_LEAF_RENEW_BEFORE_DAYS) -> dict[str, Any]:
    """Parse real X.509 metadata (dates, serial, fingerprints, DNS/IP SANs) from a PEM cert file."""
    if not cert_path.is_file():
        return {"exists": False, "path": str(cert_path)}
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.x509.oid import NameOID

        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        now = _utc_now()
        nb = _cert_not_before_utc(cert)
        na = _cert_not_after_utc(cert)
        days_remaining = round((na - now).total_seconds() / 86400.0, 2)
        expired = now >= na or now < nb
        expiring_soon = (not expired) and (days_remaining <= renew_before_days)

        def _get_cn(name: x509.Name) -> str:
            attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
            return str(attrs[0].value) if attrs else ""

        def _get_org(name: x509.Name) -> str:
            attrs = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
            return str(attrs[0].value) if attrs else ""

        dns_sans: list[str] = []
        ip_sans: list[str] = []
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            dns_sans = sorted({str(d).lower() for d in san.get_values_for_type(x509.DNSName)})
            ip_sans = sorted({str(ip) for ip in san.get_values_for_type(x509.IPAddress)})
        except x509.ExtensionNotFound:
            pass

        is_ca = False
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            is_ca = bool(bc.ca)
        except x509.ExtensionNotFound:
            pass

        ski = ""
        try:
            ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest.hex().lower()
        except x509.ExtensionNotFound:
            pass

        aki = ""
        try:
            aki_ext = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
            if aki_ext.key_identifier:
                aki = aki_ext.key_identifier.hex().lower()
        except x509.ExtensionNotFound:
            pass

        sha256_hex = cert.fingerprint(hashes.SHA256()).hex().upper()
        sha256_colon = ":".join(sha256_hex[i : i + 2] for i in range(0, len(sha256_hex), 2))
        sha1_hex = cert.fingerprint(hashes.SHA1()).hex().lower()

        pub = cert.public_key()
        key_alg = type(pub).__name__
        curve = getattr(getattr(pub, "curve", None), "name", "")
        if curve:
            key_alg = f"ECDSA ({curve})"
        elif hasattr(pub, "key_size"):
            key_alg = f"{key_alg} ({pub.key_size}-bit)"

        return {
            "exists": True,
            "path": str(cert_path),
            "subject_cn": _get_cn(cert.subject),
            "subject_org": _get_org(cert.subject),
            "issuer_cn": _get_cn(cert.issuer),
            "serial_hex": format(cert.serial_number, "x"),
            "fingerprint_sha256": sha256_colon,
            "fingerprint_sha1": sha1_hex,
            "not_before": nb.isoformat(),
            "not_after": na.isoformat(),
            "days_remaining": days_remaining,
            "expired": expired,
            "expiring_soon": expiring_soon,
            "is_valid": not expired,
            "is_ca": is_ca,
            "key_algorithm": key_alg,
            "ski": ski,
            "aki": aki,
            "dns_sans": dns_sans,
            "ip_sans": ip_sans,
            "dns_san_count": len(dns_sans),
            "ip_san_count": len(ip_sans),
        }
    except Exception as exc:
        return {"exists": True, "path": str(cert_path), "parse_error": str(exc), "is_valid": False}


def _extract_existing_ip_sans(leaf_crt: Path, sans_meta: Path) -> list[str]:
    info = parse_x509_cert_info(leaf_crt)
    if info.get("ip_sans"):
        return list(info["ip_sans"])
    if sans_meta.is_file():
        out: list[str] = []
        for line in sans_meta.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("IP:"):
                out.append(line[3:].strip())
        return out
    return []


def _leaf_needs_reissue(
    ca_crt: Path,
    leaf_crt: Path,
    leaf_key: Path,
    desired_dns: list[str],
    desired_ips: list[str],
    *,
    renew_before_days: int = DEFAULT_LEAF_RENEW_BEFORE_DAYS,
) -> tuple[bool, str]:
    if not (leaf_crt.exists() and leaf_key.exists()):
        return (True, "leaf_missing")
    leaf_info = parse_x509_cert_info(leaf_crt, renew_before_days=renew_before_days)
    if leaf_info.get("parse_error"):
        return (True, "leaf_corrupt")
    if leaf_info.get("expired"):
        return (True, "leaf_expired")
    if leaf_info.get("expiring_soon"):
        return (True, "leaf_expiring_soon")

    ca_info = parse_x509_cert_info(ca_crt, renew_before_days=180)
    if ca_info.get("ski") and leaf_info.get("aki") and ca_info["ski"] != leaf_info["aki"]:
        return (True, "ca_rotated_issuer_mismatch")

    cur_dns = set(leaf_info.get("dns_sans") or [])
    cur_ips = set(leaf_info.get("ip_sans") or [])
    want_dns = {d.lower() for d in desired_dns}
    want_ips = {str(ipaddress.ip_address(ip)) for ip in desired_ips}
    if cur_dns != want_dns:
        return (True, "dns_san_drift")
    if cur_ips != want_ips:
        return (True, "ip_san_drift")
    return (False, "up_to_date")


def _compute_desired_sans(
    cfg: ServerManagerConfig,
    hostnames: list[str] | set[str],
    *,
    extra_ips: list[str] | set[str] | None = None,
    preserve_existing_ips: bool = True,
) -> tuple[list[str], list[str], list[str]]:
    """Return `(sorted_dns, sorted_ips, custom_domains)` merging canonical, registered, custom, and IP SANs."""
    custom_domains = load_custom_domains(cfg)
    desired_dns: set[str] = {
        "localhost",
        "*.roshi.local",
        "*.roshi.localhost",
        "roshi.servers.local",
        "roshi.servers.localhost",
        "roshi.models.local",
        "roshi.models.localhost",
        "roshi.board.local",
        "roshi.board.localhost",
        "roshi.speech.local",
        "roshi.speech.localhost",
        "roshi.recorder.local",
        "roshi.recorder.localhost",
        "roshi.signal.local",
        "roshi.signal.localhost",
        "roshi.chat.local",
        "roshi.chat.localhost",
        "roshi.messages.local",
        "roshi.messages.localhost",
        "roshi.transcription.local",
        "roshi.transcription.localhost",
        "roshi.env.local",
        "roshi.env.localhost",
        "roshi.onelegal.local",
        "roshi.onelegal.localhost",
        "roshi.disk.local",
        "roshi.disk.localhost",
        "roshi.tyler.local",
        "roshi.tyler.localhost",
        "roshi.truefiling.local",
        "roshi.truefiling.localhost",
        "roshi.ftr.local",
        "roshi.ftr.localhost",
        "roshi.chase.local",
        "roshi.chase.localhost",
        "roshi.music.local",
        "roshi.music.localhost",
        "roshi.echoaction.local",
        "roshi.echoaction.localhost",
        "roshi.certs.local",
        "roshi.certs.localhost",
    }
    for hn in [*hostnames, *custom_domains]:
        clean = (hn or "").strip().lower().rstrip(".")
        if clean and "." in clean:
            desired_dns.add(clean)
            if clean.endswith(".local") and not clean.startswith("*."):
                desired_dns.add(clean[: -len(".local")] + ".localhost")

    desired_ips: list[str] = ["127.0.0.1", "::1"]
    raw_ips: list[str] = []
    if extra_ips is not None:
        raw_ips.extend(str(ip) for ip in extra_ips)
    elif preserve_existing_ips:
        certs_dir = get_certs_dir(cfg)
        raw_ips.extend(_extract_existing_ip_sans(certs_dir / "roshi-local-leaf.crt", certs_dir / "leaf_sans.txt"))

    for raw_ip in raw_ips:
        clean_ip = (raw_ip or "").strip().strip("[]").split("%", 1)[0]
        try:
            normalized = str(ipaddress.ip_address(clean_ip))
        except ValueError:
            continue
        if normalized not in desired_ips:
            desired_ips.append(normalized)

    return (sorted(desired_dns), sorted(desired_ips), custom_domains)


def ensure_roshi_tls_certs(
    cfg: ServerManagerConfig,
    hostnames: list[str] | set[str],
    *,
    extra_ips: list[str] | set[str] | None = None,
    force_regenerate_leaf: bool = False,
    force_regenerate_ca: bool = False,
    preserve_existing_ips: bool = True,
    renew_before_days: int = DEFAULT_LEAF_RENEW_BEFORE_DAYS,
) -> dict[str, Any]:
    """Ensure the shared Roshi Local Root CA and multi-SAN leaf certificate exist, are unexpired, and cover all hostnames/IPs."""
    certs_dir = get_certs_dir(cfg)
    ca_crt = certs_dir / "roshi-local-ca.crt"
    ca_key = certs_dir / "roshi-local-ca.key"
    leaf_crt = certs_dir / "roshi-local-leaf.crt"
    leaf_key = certs_dir / "roshi-local-leaf.key"
    sans_meta = certs_dir / "leaf_sans.txt"

    sorted_dns, sorted_ips, custom_domains = _compute_desired_sans(
        cfg,
        hostnames,
        extra_ips=extra_ips,
        preserve_existing_ips=preserve_existing_ips,
    )
    sorted_meta_lines = [*sorted_dns, *(f"IP:{ip}" for ip in sorted_ips)]

    lock_file = certs_dir / ".certgen.lock"
    acquired = False
    for _ in range(40):
        try:
            fd = os.open(str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            acquired = True
            break
        except FileExistsError:
            try:
                if (datetime.datetime.now().timestamp() - lock_file.stat().st_mtime) > 15.0:
                    lock_file.unlink(missing_ok=True)
            except OSError:
                pass
            time.sleep(0.05)

    regenerated = False
    reason = "up_to_date"
    try:
        ca_info_pre = parse_x509_cert_info(ca_crt, renew_before_days=180)
        need_ca = (
            force_regenerate_ca
            or not (ca_crt.exists() and ca_key.exists())
            or bool(ca_info_pre.get("parse_error"))
            or bool(ca_info_pre.get("expired"))
        )
        if need_ca:
            need_leaf = True
            reason = "ca_rotated" if force_regenerate_ca else "ca_created"
        elif force_regenerate_leaf:
            need_leaf = True
            reason = "forced_regenerate"
        else:
            need_leaf, reason = _leaf_needs_reissue(
                ca_crt,
                leaf_crt,
                leaf_key,
                sorted_dns,
                sorted_ips,
                renew_before_days=renew_before_days,
            )

        if need_ca or need_leaf:
            if force_regenerate_ca and ca_crt.exists():
                _backup_ca_files(certs_dir)
            _generate_with_cryptography(
                ca_crt=ca_crt,
                ca_key=ca_key,
                leaf_crt=leaf_crt,
                leaf_key=leaf_key,
                dns_names=sorted_dns,
                ip_names=sorted_ips,
                create_ca=need_ca,
            )
            sans_meta.write_text("\n".join(sorted_meta_lines) + "\n", encoding="utf-8")
            regenerated = True
        elif not sans_meta.exists():
            sans_meta.write_text("\n".join(sorted_meta_lines) + "\n", encoding="utf-8")
    finally:
        if acquired:
            try:
                lock_file.unlink(missing_ok=True)
            except OSError:
                pass

    ca_info = parse_x509_cert_info(ca_crt, renew_before_days=180)
    leaf_info = parse_x509_cert_info(leaf_crt, renew_before_days=renew_before_days)

    return {
        "ready": ca_crt.exists() and leaf_crt.exists() and leaf_key.exists(),
        "regenerated": regenerated,
        "reason": reason,
        "ca_cert_path": str(ca_crt),
        "leaf_cert_path": str(leaf_crt),
        "leaf_key_path": str(leaf_key),
        "dns_sans": sorted_dns,
        "ip_sans": sorted_ips,
        "custom_domains": custom_domains,
        "ca_common_name": CA_COMMON_NAME,
        "ca": ca_info,
        "leaf": leaf_info,
    }


def _backup_ca_files(certs_dir: Path) -> Path | None:
    ca_crt = certs_dir / "roshi-local-ca.crt"
    ca_key = certs_dir / "roshi-local-ca.key"
    if not (ca_crt.exists() or ca_key.exists()):
        return None
    stamp = _utc_now().strftime("%Y%m%dT%H%M%SZ")
    bdir = certs_dir / "backups" / stamp
    bdir.mkdir(parents=True, exist_ok=True)
    if ca_crt.exists():
        shutil.copy2(ca_crt, bdir / "roshi-local-ca.crt")
    if ca_key.exists():
        dst_key = bdir / "roshi-local-ca.key"
        shutil.copy2(ca_key, dst_key)
        _restrict_key_permissions(dst_key)
    return bdir


def _sign_leaf_cert(
    *,
    root_priv: Any,
    root_cert: Any,
    common_name: str,
    dns_names: list[str],
    ip_names: list[str],
    validity_days: int = DEFAULT_LEAF_VALIDITY_DAYS,
) -> tuple[bytes, bytes, Any]:
    """Generate an ECDSA P-256 leaf key + X.509 cert signed by the shared Root CA.

    Returns `(key_pem_bytes, fullchain_pem_bytes, srv_cert_obj)`.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = _utc_now()
    safe_days = max(1, min(int(validity_days), DEFAULT_LEAF_VALIDITY_DAYS))
    srv_priv = ec.generate_private_key(ec.SECP256R1())
    srv_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Roshi / TWiN Local Ecosystem"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    san_entries: list[x509.GeneralName] = [x509.DNSName(d) for d in dns_names]
    for ip_str in ip_names:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))

    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_subject)
        .issuer_name(root_cert.subject)
        .public_key(srv_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=safe_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_priv.public_key()), critical=False)
        .sign(private_key=root_priv, algorithm=hashes.SHA256())
    )
    key_pem = srv_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    fullchain_pem = srv_cert.public_bytes(serialization.Encoding.PEM) + root_cert.public_bytes(
        serialization.Encoding.PEM
    )
    return (key_pem, fullchain_pem, srv_cert)


def _atomic_write_bytes(path: Path, data: bytes, *, restrict: bool = False) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    tmp.write_bytes(data)
    if restrict:
        _restrict_key_permissions(tmp)
    os.replace(str(tmp), str(path))
    if restrict:
        _restrict_key_permissions(path)


def _generate_with_cryptography(
    *,
    ca_crt: Path,
    ca_key: Path,
    leaf_crt: Path,
    leaf_key: Path,
    dns_names: list[str],
    ip_names: list[str] | None = None,
    create_ca: bool,
) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = _utc_now()

    if create_ca:
        root_priv = ec.generate_private_key(ec.SECP256R1())
        ca_subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Roshi / TWiN Local Ecosystem"),
                x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME),
            ]
        )
        root_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_subject)
            .issuer_name(ca_subject)
            .public_key(root_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=DEFAULT_CA_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_priv.public_key()), critical=False)
            .sign(private_key=root_priv, algorithm=hashes.SHA256())
        )
        _atomic_write_bytes(
            ca_key,
            root_priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            restrict=True,
        )
        _atomic_write_bytes(ca_crt, root_cert.public_bytes(serialization.Encoding.PEM))
    else:
        root_priv = serialization.load_pem_private_key(ca_key.read_bytes(), password=None)
        root_cert = x509.load_pem_x509_certificate(ca_crt.read_bytes())

    key_pem, fullchain_pem, _ = _sign_leaf_cert(
        root_priv=root_priv,
        root_cert=root_cert,
        common_name="roshi.servers.local",
        dns_names=dns_names,
        ip_names=ip_names or ["127.0.0.1", "::1"],
        validity_days=DEFAULT_LEAF_VALIDITY_DAYS,
    )
    _atomic_write_bytes(leaf_key, key_pem, restrict=True)
    _atomic_write_bytes(leaf_crt, fullchain_pem)


# ── Standalone External Service Certificate Issuance ─────────────────────────


def issue_service_certificate(
    cfg: ServerManagerConfig,
    *,
    common_name: str,
    dns_sans: list[str] | None = None,
    ip_sans: list[str] | None = None,
    validity_days: int = DEFAULT_LEAF_VALIDITY_DAYS,
    export_pfx: bool = False,
    pfx_passphrase: str = "",
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Mint a standalone PEM (and optional PKCS#12 .pfx) leaf cert signed by the Roshi Local Root CA."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cn = normalize_custom_domain(common_name)
    if not cn:
        raise ValueError(f"Invalid common_name '{common_name}'. Provide a valid hostname like 'app.roshi.local'.")

    # Ensure Root CA exists first (preserve existing leaf SANs/IPs)
    ensure_roshi_tls_certs(cfg, [cn])
    certs_dir = get_certs_dir(cfg)
    ca_crt = certs_dir / "roshi-local-ca.crt"
    ca_key = certs_dir / "roshi-local-ca.key"
    root_priv = serialization.load_pem_private_key(ca_key.read_bytes(), password=None)
    root_cert = x509.load_pem_x509_certificate(ca_crt.read_bytes())

    clean_dns: set[str] = {cn}
    for d in dns_sans or []:
        nd = normalize_custom_domain(d)
        if nd:
            clean_dns.add(nd)
    clean_ips: list[str] = []
    for raw_ip in ip_sans or []:
        ip_s = (raw_ip or "").strip().strip("[]").split("%", 1)[0]
        try:
            norm_ip = str(ipaddress.ip_address(ip_s))
        except ValueError:
            continue
        if norm_ip not in clean_ips:
            clean_ips.append(norm_ip)

    key_pem, fullchain_pem, srv_cert = _sign_leaf_cert(
        root_priv=root_priv,
        root_cert=root_cert,
        common_name=cn,
        dns_names=sorted(clean_dns),
        ip_names=clean_ips,
        validity_days=validity_days,
    )
    leaf_only_pem = srv_cert.public_bytes(serialization.Encoding.PEM)

    slug = re.sub(r"[^a-z0-9._-]+", "-", cn).strip("-") or "service"
    out_root = Path(output_dir) if output_dir else (certs_dir / ISSUED_CERTS_DIRNAME / slug)
    out_root.mkdir(parents=True, exist_ok=True)
    cert_path = out_root / f"{slug}.crt"
    fullchain_path = out_root / f"{slug}-fullchain.pem"
    key_path = out_root / f"{slug}.key"
    _atomic_write_bytes(cert_path, leaf_only_pem)
    _atomic_write_bytes(fullchain_path, fullchain_pem)
    _atomic_write_bytes(key_path, key_pem, restrict=True)

    pfx_path_str = ""
    if export_pfx:
        from cryptography.hazmat.primitives.serialization import pkcs12

        srv_priv = serialization.load_pem_private_key(key_pem, password=None)
        enc = (
            serialization.BestAvailableEncryption(pfx_passphrase.encode("utf-8"))
            if pfx_passphrase
            else serialization.NoEncryption()
        )
        pfx_bytes = pkcs12.serialize_key_and_certificates(
            name=cn.encode("utf-8"),
            key=srv_priv,
            cert=srv_cert,
            cas=[root_cert],
            encryption_algorithm=enc,
        )
        pfx_path = out_root / f"{slug}.pfx"
        _atomic_write_bytes(pfx_path, pfx_bytes, restrict=True)
        pfx_path_str = str(pfx_path)

    info = parse_x509_cert_info(cert_path)
    return {
        "status": "issued",
        "common_name": cn,
        "slug": slug,
        "output_dir": str(out_root),
        "cert_path": str(cert_path),
        "fullchain_path": str(fullchain_path),
        "key_path": str(key_path),
        "pfx_path": pfx_path_str,
        "ca_cert_path": str(ca_crt),
        "cert": info,
    }


def list_issued_service_certificates(cfg: ServerManagerConfig) -> list[dict[str, Any]]:
    base = get_certs_dir(cfg) / ISSUED_CERTS_DIRNAME
    if not base.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for sub in sorted(base.iterdir()):
        if not sub.is_dir():
            continue
        crt = sub / f"{sub.name}.crt"
        if not crt.is_file():
            crts = list(sub.glob("*.crt"))
            crt = crts[0] if crts else crt
        if not crt.is_file():
            continue
        info = parse_x509_cert_info(crt)
        items.append(
            {
                "slug": sub.name,
                "common_name": info.get("subject_cn") or sub.name,
                "output_dir": str(sub),
                "cert_path": str(crt),
                "fullchain_path": str(sub / f"{sub.name}-fullchain.pem"),
                "key_path": str(sub / f"{sub.name}.key"),
                "pfx_path": str(sub / f"{sub.name}.pfx") if (sub / f"{sub.name}.pfx").is_file() else "",
                "cert": info,
            }
        )
    return items


# ── Encrypted Multi-Machine Root CA Sync Bundle ──────────────────────────────


def export_ca_sync_bundle(cfg: ServerManagerConfig, passphrase: str, output_path: str | Path | None = None) -> dict[str, Any]:
    """Export the Roshi Local Root CA (cert + key) encrypted with AES-256-GCM + PBKDF2-HMAC-SHA256 for LAN machine sync."""
    if not passphrase or len(passphrase) < 8:
        raise ValueError("Passphrase must be at least 8 characters to protect the Root CA private key.")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    certs_dir = get_certs_dir(cfg)
    ca_crt = certs_dir / "roshi-local-ca.crt"
    ca_key = certs_dir / "roshi-local-ca.key"
    if not (ca_crt.is_file() and ca_key.is_file()):
        raise FileNotFoundError("Roshi Local Root CA has not been generated yet.")

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    iterations = 600_000
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    key = kdf.derive(passphrase.encode("utf-8"))
    payload = json.dumps(
        {
            "ca_crt_pem": ca_crt.read_text(encoding="utf-8"),
            "ca_key_pem": ca_key.read_text(encoding="utf-8"),
            "ca_common_name": CA_COMMON_NAME,
            "exported_at": _utc_now().isoformat(),
        }
    ).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, payload, b"roshi-ca-sync-v1")
    ca_info = parse_x509_cert_info(ca_crt, renew_before_days=180)
    bundle = {
        "format": "roshi-ca-sync-v1",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "cipher": "AES-256-GCM",
        "ca_fingerprint_sha256": ca_info.get("fingerprint_sha256", ""),
        "ca_serial_hex": ca_info.get("serial_hex", ""),
        "exported_at": _utc_now().isoformat(),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }
    stamp = _utc_now().strftime("%Y%m%dT%H%M%SZ")
    out_path = Path(output_path) if output_path else (certs_dir / "backups" / f"roshi-ca-sync-{stamp}.roshica")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_bytes(out_path, (json.dumps(bundle, indent=2) + "\n").encode("utf-8"), restrict=True)
    return {
        "status": "exported",
        "bundle_path": str(out_path),
        "ca_fingerprint_sha256": ca_info.get("fingerprint_sha256", ""),
        "ca_serial_hex": ca_info.get("serial_hex", ""),
    }


def import_ca_sync_bundle(
    cfg: ServerManagerConfig,
    bundle_path: str | Path,
    passphrase: str,
    *,
    hostnames: list[str] | set[str] | None = None,
    extra_ips: list[str] | set[str] | None = None,
) -> dict[str, Any]:
    """Decrypt and install a shared Roshi Local Root CA bundle from another machine, backing up any prior CA."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    p = Path(bundle_path)
    if not p.is_file():
        raise FileNotFoundError(f"CA sync bundle not found: {p}")
    bundle = json.loads(p.read_text(encoding="utf-8"))
    if bundle.get("format") != "roshi-ca-sync-v1":
        raise ValueError("Unsupported CA sync bundle format.")

    salt = base64.b64decode(bundle["salt_b64"])
    nonce = base64.b64decode(bundle["nonce_b64"])
    ct = base64.b64decode(bundle["ciphertext_b64"])
    iterations = int(bundle.get("iterations") or 600_000)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    key = kdf.derive(passphrase.encode("utf-8"))
    try:
        plain = AESGCM(key).decrypt(nonce, ct, b"roshi-ca-sync-v1")
    except Exception as exc:
        raise ValueError("Failed to decrypt CA sync bundle — check passphrase.") from exc

    data = json.loads(plain.decode("utf-8"))
    ca_crt_pem = str(data.get("ca_crt_pem") or "").encode("utf-8")
    ca_key_pem = str(data.get("ca_key_pem") or "").encode("utf-8")
    # Validate CA cert and private key match before touching disk
    cert_obj = x509.load_pem_x509_certificate(ca_crt_pem)
    priv_obj = serialization.load_pem_private_key(ca_key_pem, password=None)
    if cert_obj.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != priv_obj.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ):
        raise ValueError("CA certificate and private key in bundle do not match.")

    certs_dir = get_certs_dir(cfg)
    backup_dir = _backup_ca_files(certs_dir)
    _atomic_write_bytes(certs_dir / "roshi-local-ca.key", ca_key_pem, restrict=True)
    _atomic_write_bytes(certs_dir / "roshi-local-ca.crt", ca_crt_pem)

    # Immediately reissue leaf signed by the imported CA
    reissued = ensure_roshi_tls_certs(
        cfg,
        hostnames or [],
        extra_ips=extra_ips,
        force_regenerate_leaf=True,
    )
    return {
        "status": "imported",
        "backup_dir": str(backup_dir) if backup_dir else "",
        "ca": reissued.get("ca"),
        "leaf": reissued.get("leaf"),
    }


# ── Zero-Restart Live Hot-Reload + Dynamic SNI Manager ───────────────────────


class DynamicSNIManager:
    """Thread-safe TLS manager for Port-443 supporting zero-restart hot-reload & on-demand SNI issuance.

    Wraps the listening socket with a master `SSLContext` whose `sni_callback` atomically assigns
    the latest hot-reloaded `SSLContext` to every incoming connection. When a newly registered
    hostname or mDNS alias arrives via SNI before a background reconcile has completed, it can
    immediately reissue/cache a trusted leaf signed by the Roshi Local Root CA without dropping
    connections or restarting the daemon.
    """

    def __init__(
        self,
        cfg: ServerManagerConfig,
        *,
        get_hostnames_fn: Callable[[], list[str]],
        get_extra_ips_fn: Callable[[], list[str]] | None = None,
        is_allowed_sni_fn: Callable[[str], bool] | None = None,
        on_reload_fn: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.cfg = cfg
        self._get_hostnames = get_hostnames_fn
        self._get_extra_ips = get_extra_ips_fn or (lambda: [])
        self._is_allowed_sni = is_allowed_sni_fn
        self._on_reload = on_reload_fn
        self._lock = threading.RLock()

        self._master_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._master_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._current_ctx: ssl.SSLContext | None = None
        self._last_info: dict[str, Any] = {}
        self._active_dns_sans: set[str] = set()
        self._active_ip_sans: set[str] = set()
        self._active_serial: str = ""
        self._active_fingerprint_sha256: str = ""
        self._reload_count: int = 0
        self._sni_dynamic_reloads: int = 0
        self._last_reloaded_at: str = ""
        self._last_reload_reason: str = ""

        # Initial load
        self.reload(force=False, reason="startup")
        self._master_ctx.sni_callback = self._handle_sni

    @property
    def master_context(self) -> ssl.SSLContext:
        return self._master_ctx

    def _build_fresh_ctx(self, cert_path: str, key_path: str) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        return ctx

    def _hostname_covered(self, server_name: str) -> bool:
        hn = (server_name or "").strip().lower().rstrip(".")
        if not hn:
            return True
        if hn in self._active_dns_sans:
            return True
        # Wildcard match (single-label only per RFC 6125, e.g. *.roshi.local)
        parts = hn.split(".", 1)
        if len(parts) == 2 and f"*.{parts[1]}" in self._active_dns_sans:
            return True
        return False

    def reload(
        self,
        *,
        extra_hostnames: list[str] | set[str] | None = None,
        force: bool = False,
        force_ca: bool = False,
        reason: str = "reconcile",
    ) -> dict[str, Any]:
        """Reconcile SANs/IPs/expiry, regenerate leaf on disk if needed, and hot-swap live Port-443 SSLContext."""
        with self._lock:
            hostnames = list(self._get_hostnames())
            if extra_hostnames:
                hostnames.extend(str(h) for h in extra_hostnames if h)
            extra_ips = list(self._get_extra_ips())

            info = ensure_roshi_tls_certs(
                self.cfg,
                hostnames,
                extra_ips=extra_ips,
                force_regenerate_leaf=force,
                force_regenerate_ca=force_ca,
                preserve_existing_ips=False if extra_ips else True,
            )
            leaf_meta = info.get("leaf") or {}
            disk_serial = str(leaf_meta.get("serial_hex") or "")
            disk_fp = str(leaf_meta.get("fingerprint_sha256") or "")

            need_swap = (
                self._current_ctx is None
                or info.get("regenerated")
                or (disk_serial and disk_serial != self._active_serial)
            )
            hot_reloaded = False
            if need_swap and info.get("ready"):
                new_ctx = self._build_fresh_ctx(info["leaf_cert_path"], info["leaf_key_path"])
                self._current_ctx = new_ctx
                # Also update master_ctx for any client/OpenSSL build that skips sni_callback on IP-only connects
                try:
                    self._master_ctx.load_cert_chain(
                        certfile=info["leaf_cert_path"],
                        keyfile=info["leaf_key_path"],
                    )
                except Exception:
                    pass
                self._active_dns_sans = {d.lower() for d in (leaf_meta.get("dns_sans") or info.get("dns_sans") or [])}
                self._active_ip_sans = set(leaf_meta.get("ip_sans") or info.get("ip_sans") or [])
                self._active_serial = disk_serial
                self._active_fingerprint_sha256 = disk_fp
                self._reload_count += 1
                self._last_reloaded_at = _utc_now().isoformat()
                self._last_reload_reason = reason
                hot_reloaded = True

            self._last_info = info
            result = {
                **info,
                "hot_reloaded": hot_reloaded,
                "live_serial_hex": self._active_serial,
                "live_fingerprint_sha256": self._active_fingerprint_sha256,
                "reload_count": self._reload_count,
                "last_reloaded_at": self._last_reloaded_at,
                "reload_reason": reason,
            }

        if hot_reloaded and self._on_reload is not None and reason != "startup":
            try:
                self._on_reload(result)
            except Exception:
                pass
        return result

    def _handle_sni(self, ssl_sock: ssl.SSLSocket, server_name: str | None, _initial_ctx: ssl.SSLContext) -> None:
        """OpenSSL Server Name Indication callback: always serves the latest hot-reloaded SSLContext."""
        try:
            hn = (server_name or "").strip().lower().rstrip(".")
            if hn and not self._hostname_covered(hn):
                allowed = False
                if self._is_allowed_sni is not None:
                    try:
                        allowed = bool(self._is_allowed_sni(hn))
                    except Exception:
                        allowed = False
                if allowed:
                    self._sni_dynamic_reloads += 1
                    self.reload(extra_hostnames=[hn], force=False, reason=f"sni_on_demand:{hn}")
            with self._lock:
                ctx = self._current_ctx
            if ctx is not None:
                ssl_sock.context = ctx
        except Exception:
            # Never break the handshake callback; fall back to master_ctx
            return None

    def get_live_status(self) -> dict[str, Any]:
        with self._lock:
            certs_dir = get_certs_dir(self.cfg)
            disk_leaf = parse_x509_cert_info(certs_dir / "roshi-local-leaf.crt")
            disk_serial = str(disk_leaf.get("serial_hex") or "")
            return {
                "live_hot_reload_enabled": True,
                "sni_callback_active": self._master_ctx.sni_callback is not None,
                "live_serial_hex": self._active_serial,
                "live_fingerprint_sha256": self._active_fingerprint_sha256,
                "disk_serial_hex": disk_serial,
                "live_matches_disk": bool(self._active_serial and self._active_serial == disk_serial),
                "reload_count": self._reload_count,
                "sni_dynamic_reloads": self._sni_dynamic_reloads,
                "last_reloaded_at": self._last_reloaded_at,
                "last_reload_reason": self._last_reload_reason,
                "active_dns_san_count": len(self._active_dns_sans),
                "active_ip_san_count": len(self._active_ip_sans),
            }


def build_ssl_context(
    cfg: ServerManagerConfig,
    hostnames: list[str] | set[str],
    *,
    extra_ips: list[str] | set[str] | None = None,
) -> tuple[ssl.SSLContext, dict[str, Any]]:
    info = ensure_roshi_tls_certs(cfg, hostnames, extra_ips=extra_ips)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=info["leaf_cert_path"], keyfile=info["leaf_key_path"])
    return (ctx, info)


def build_client_ssl_context(cfg: ServerManagerConfig | None = None) -> ssl.SSLContext | bool:
    """Return a client SSLContext trusting both system CAs and the shared Roshi Local Root CA if present."""
    candidates: list[Path] = []
    if cfg is not None:
        candidates.append(cfg.state_dir / "certs" / "roshi-local-ca.crt")
    candidates.append(Path.home() / ".roshi-server-manager-mcp" / "certs" / "roshi-local-ca.crt")
    for ca_path in candidates:
        if ca_path.exists():
            try:
                ctx = ssl.create_default_context()
                ctx.load_verify_locations(cafile=str(ca_path))
                return ctx
            except Exception:
                continue
    return True


def _run_quiet(cmd: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    try:
        kwargs: dict[str, Any] = {"capture_output": True, "text": True, "timeout": timeout}
        if sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(cmd, **kwargs)
        return (p.returncode, p.stdout or "", p.stderr or "")
    except Exception as exc:
        return (-1, "", str(exc))


def _get_ca_sha1_thumbprint(ca_crt: Path) -> str:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        cert = x509.load_pem_x509_certificate(ca_crt.read_bytes())
        return cert.fingerprint(hashes.SHA1()).hex().lower()
    except Exception:
        return ""


def get_ca_trust_status(cfg: ServerManagerConfig, *, port_443_active: bool = False) -> dict[str, Any]:
    """Check whether the exact current shared Roshi Local Root CA is trusted by the OS trust store."""
    certs_dir = get_certs_dir(cfg)
    ca_crt = certs_dir / "roshi-local-ca.crt"
    leaf_crt = certs_dir / "roshi-local-leaf.crt"
    sys_name = platform.system().lower()
    trusted = False
    trusted_stores: list[str] = []
    detail = "CA certificate not generated yet."
    thumbprint = _get_ca_sha1_thumbprint(ca_crt) if ca_crt.exists() else ""

    if ca_crt.exists():
        if sys_name == "windows":
            query = thumbprint or CA_COMMON_NAME
            rc_user, out_user, _ = _run_quiet(["certutil", "-user", "-verifystore", "Root", query], timeout=5.0)
            trusted_user = rc_user == 0 and (
                thumbprint in out_user.replace(" ", "").lower()
                if thumbprint
                else CA_COMMON_NAME.lower() in out_user.lower()
            )
            rc_mach, out_mach, _ = _run_quiet(["certutil", "-verifystore", "Root", query], timeout=5.0)
            trusted_mach = rc_mach == 0 and (
                thumbprint in out_mach.replace(" ", "").lower()
                if thumbprint
                else CA_COMMON_NAME.lower() in out_mach.lower()
            )
            if trusted_mach:
                trusted_stores.append("windows_local_machine_root")
            if trusted_user:
                trusted_stores.append("windows_current_user_root")
            trusted = trusted_user or trusted_mach
            if trusted_mach:
                detail = "Trusted in Windows LocalMachine Root Store (all browsers, Antigravity, PowerShell, local apps)."
            elif trusted_user:
                detail = "Trusted in Windows Current-User Root Store (Chrome, Edge, Antigravity, PowerShell)."
            else:
                detail = "CA generated, not yet trusted in Windows Root Store — click 'Trust Roshi Local CA' (or run 'roshi-servers setup')."
        elif sys_name == "darwin":
            rc, out, _ = _run_quiet(["security", "find-certificate", "-c", CA_COMMON_NAME], timeout=5.0)
            trusted = rc == 0 and CA_COMMON_NAME.lower() in out.lower()
            if trusted:
                trusted_stores.append("macos_keychain")
            detail = (
                "Trusted in macOS Keychain."
                if trusted
                else "CA generated, not yet added to macOS Keychain — run 'roshi-servers setup' or click 'Trust Roshi Local CA'."
            )
        else:
            sys_paths = (
                Path("/usr/local/share/ca-certificates/roshi-local-ca.crt"),
                Path("/etc/pki/ca-trust/source/anchors/roshi-local-ca.crt"),
            )
            sys_trusted = any(p.exists() for p in sys_paths)
            nss_trusted = False
            nss_db = Path.home() / ".pki" / "nssdb"
            if shutil.which("certutil") and nss_db.exists():
                rc_nss, out_nss, _ = _run_quiet(["certutil", "-d", f"sql:{nss_db}", "-L", "-n", CA_COMMON_NAME], timeout=4.0)
                nss_trusted = rc_nss == 0 and CA_COMMON_NAME.lower() in out_nss.lower()
            if sys_trusted:
                trusted_stores.append("linux_system_ca")
            if nss_trusted:
                trusted_stores.append("linux_nssdb")
            trusted = sys_trusted or nss_trusted
            if sys_trusted:
                detail = "Installed in Linux system CA trust store."
            elif nss_trusted:
                detail = "Trusted in Linux user NSS browser store (~/.pki/nssdb)."
            else:
                detail = "CA generated, not yet installed in Linux trust store — run 'roshi-servers setup'."

    return {
        "os": platform.system(),
        "ca_exists": ca_crt.exists(),
        "leaf_exists": leaf_crt.exists(),
        "ca_cert_path": str(ca_crt),
        "ca_download_url": "/api/v1/tls/ca.crt",
        "ca_common_name": CA_COMMON_NAME,
        "trusted": trusted,
        "trusted_stores": trusted_stores,
        "port_443_active": port_443_active,
        "detail": detail,
    }


def audit_trust_stores(cfg: ServerManagerConfig, *, port_443_active: bool = False) -> dict[str, Any]:
    """Audit Roshi Local Root CA trust across OS Root, Node.js, Python/requests, Git, and Firefox/NSS."""
    os_trust = get_ca_trust_status(cfg, port_443_active=port_443_active)
    ca_path = os_trust["ca_cert_path"]
    ca_norm = os.path.normcase(os.path.abspath(ca_path)) if os.path.exists(ca_path) else ""

    def _env_matches(var_name: str) -> dict[str, Any]:
        val = (os.environ.get(var_name) or "").strip()
        matches = bool(val and ca_norm and os.path.normcase(os.path.abspath(val)) == ca_norm)
        return {"env_var": var_name, "value": val, "configured": matches}

    node_env = _env_matches("NODE_EXTRA_CA_CERTS")
    py_ssl_env = _env_matches("SSL_CERT_FILE")
    req_env = _env_matches("REQUESTS_CA_BUNDLE")

    git_ca = ""
    git_configured = False
    if shutil.which("git"):
        rc, out, _ = _run_quiet(["git", "config", "--global", "--get", "http.sslCAInfo"], timeout=3.0)
        if rc == 0:
            git_ca = out.strip()
            git_configured = bool(git_ca and ca_norm and os.path.normcase(os.path.abspath(git_ca)) == ca_norm)

    # Check Firefox profile presence (Windows/macOS/Linux)
    ff_profiles: list[str] = []
    if sys.platform == "win32":
        ff_root = Path(os.environ.get("APPDATA", "")) / "Mozilla" / "Firefox" / "Profiles"
    elif sys.platform == "darwin":
        ff_root = Path.home() / "Library" / "Application Support" / "Firefox" / "Profiles"
    else:
        ff_root = Path.home() / ".mozilla" / "firefox"
    if ff_root.is_dir():
        for prof in ff_root.iterdir():
            if prof.is_dir() and (prof / "cert9.db").is_file():
                ff_profiles.append(prof.name)

    sys_name = platform.system().lower()
    if sys_name == "windows":
        env_snippets = {
            "powershell": (
                f'$env:NODE_EXTRA_CA_CERTS = "{ca_path}"\n'
                f'$env:REQUESTS_CA_BUNDLE = "{ca_path}"\n'
                f'$env:SSL_CERT_FILE = "{ca_path}"'
            ),
            "powershell_persistent": (
                f'[Environment]::SetEnvironmentVariable("NODE_EXTRA_CA_CERTS", "{ca_path}", "User")'
            ),
            "git": f'git config --global http.sslCAInfo "{ca_path}"',
            "firefox_note": "Firefox on Windows trusts the OS Root Store when `security.enterprise_roots.enabled = true` in about:config (default on modern Windows).",
        }
    else:
        env_snippets = {
            "shell": (
                f'export NODE_EXTRA_CA_CERTS="{ca_path}"\n'
                f'export REQUESTS_CA_BUNDLE="{ca_path}"\n'
                f'export SSL_CERT_FILE="{ca_path}"'
            ),
            "git": f'git config --global http.sslCAInfo "{ca_path}"',
            "firefox_note": "Set `security.enterprise_roots.enabled = true` in Firefox about:config or import roshi-local-ca.crt under Privacy & Security -> Certificates.",
        }

    return {
        "os_trust": os_trust,
        "stores": {
            "os_root": {
                "trusted": bool(os_trust.get("trusted")),
                "stores": os_trust.get("trusted_stores") or [],
                "detail": os_trust.get("detail", ""),
            },
            "node_js": {
                "trusted": node_env["configured"],
                "env_var": "NODE_EXTRA_CA_CERTS",
                "current_value": node_env["value"],
                "recommended_value": ca_path,
            },
            "python_requests": {
                "trusted": py_ssl_env["configured"] or req_env["configured"],
                "ssl_cert_file": py_ssl_env["value"],
                "requests_ca_bundle": req_env["value"],
                "note": "Roshi MCP clients trust the Roshi Local Root CA automatically via build_client_ssl_context(); set NODE_EXTRA_CA_CERTS/SSL_CERT_FILE only for third-party CLIs.",
            },
            "git": {
                "trusted": git_configured,
                "current_value": git_ca,
            },
            "firefox": {
                "profiles_detected": len(ff_profiles),
                "enterprise_roots_supported": True,
                "note": env_snippets["firefox_note"],
            },
        },
        "env_snippets": env_snippets,
        "ca_fingerprint_sha256": get_ca_cert_fingerprint_sha256(Path(ca_path)),
    }


def inspect_tls_certificates(
    cfg: ServerManagerConfig,
    desired_hostnames: list[str] | set[str],
    *,
    desired_extra_ips: list[str] | set[str] | None = None,
    port_443_active: bool = False,
    sni_manager: DynamicSNIManager | None = None,
) -> dict[str, Any]:
    """Comprehensive certificate health, real X.509 metadata, SAN drift, and live Port-443 sync status."""
    certs_dir = get_certs_dir(cfg)
    ca_crt = certs_dir / "roshi-local-ca.crt"
    leaf_crt = certs_dir / "roshi-local-leaf.crt"
    leaf_key = certs_dir / "roshi-local-leaf.key"

    sorted_dns, sorted_ips, custom_domains = _compute_desired_sans(
        cfg,
        desired_hostnames,
        extra_ips=desired_extra_ips,
        preserve_existing_ips=desired_extra_ips is None,
    )
    ca_info = parse_x509_cert_info(ca_crt, renew_before_days=180)
    leaf_info = parse_x509_cert_info(leaf_crt, renew_before_days=DEFAULT_LEAF_RENEW_BEFORE_DAYS)
    trust = get_ca_trust_status(cfg, port_443_active=port_443_active)

    cur_dns = set(leaf_info.get("dns_sans") or [])
    cur_ips = set(leaf_info.get("ip_sans") or [])
    want_dns = set(sorted_dns)
    want_ips = set(sorted_ips)

    missing_dns = sorted(want_dns - cur_dns)
    extra_dns = sorted(cur_dns - want_dns)
    missing_ips = sorted(want_ips - cur_ips)
    extra_ips_drift = sorted(cur_ips - want_ips)
    needs_reissue, reissue_reason = _leaf_needs_reissue(
        ca_crt,
        leaf_crt,
        leaf_key,
        sorted_dns,
        sorted_ips,
    )

    live_status = sni_manager.get_live_status() if sni_manager is not None else {
        "live_hot_reload_enabled": False,
        "sni_callback_active": False,
        "live_matches_disk": False,
    }
    in_sync = (not needs_reissue) and (not missing_dns) and (not missing_ips)
    if sni_manager is not None and port_443_active:
        in_sync = in_sync and bool(live_status.get("live_matches_disk"))

    return {
        **trust,
        "ca": ca_info,
        "leaf": leaf_info,
        "live": live_status,
        "custom_domains": custom_domains,
        "issued_service_certs": list_issued_service_certificates(cfg),
        "san_audit": {
            "in_sync": in_sync,
            "needs_reissue": needs_reissue,
            "reissue_reason": reissue_reason,
            "desired_dns_count": len(sorted_dns),
            "active_dns_count": len(cur_dns),
            "desired_ip_count": len(sorted_ips),
            "active_ip_count": len(cur_ips),
            "missing_dns_sans": missing_dns,
            "extra_dns_sans": extra_dns,
            "missing_ip_sans": missing_ips,
            "extra_ip_sans": extra_ips_drift,
            "desired_dns_sans": sorted_dns,
            "desired_ip_sans": sorted_ips,
        },
    }


def install_ca_trust(cfg: ServerManagerConfig, hostnames: list[str] | set[str], *, dry_run: bool = False) -> dict[str, Any]:
    """Install the shared Roshi Local Root CA into the OS trust store (Windows/macOS/Linux)."""
    cert_info = ensure_roshi_tls_certs(cfg, hostnames)
    ca_crt = cert_info["ca_cert_path"]
    sys_name = platform.system().lower()
    elevated = is_admin_or_root()

    if not dry_run:
        cur_status = get_ca_trust_status(cfg)
        if cur_status.get("trusted"):
            return {
                "status": "already_trusted",
                "platform": sys_name,
                "ca_cert_path": ca_crt,
                "trust": cur_status,
            }

    if sys_name == "windows":
        cmd = ["certutil", "-addstore", "Root", ca_crt] if elevated else ["certutil", "-user", "-addstore", "Root", ca_crt]
        if dry_run:
            return {
                "status": "dry_run",
                "platform": "windows",
                "store": "LocalMachine" if elevated else "CurrentUser",
                "command": " ".join(cmd),
                "ca_cert_path": ca_crt,
            }
        kwargs: dict[str, Any] = {"capture_output": True, "text": True, "timeout": 45.0}
        if elevated:
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(cmd, **kwargs)
            ok = proc.returncode == 0
            return {
                "status": "trusted" if ok else "failed",
                "platform": "windows",
                "store": "LocalMachine" if elevated else "CurrentUser",
                "command": " ".join(cmd),
                "stdout": (proc.stdout or "").strip(),
                "stderr": (proc.stderr or "").strip(),
                "trust": get_ca_trust_status(cfg),
            }
        except Exception as exc:
            return {"status": "error", "platform": "windows", "error": str(exc), "command": " ".join(cmd)}

    if sys_name == "darwin":
        if elevated:
            cmd = ["security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", ca_crt]
        else:
            keychain = str(Path.home() / "Library" / "Keychains" / "login.keychain-db")
            cmd = ["security", "add-trusted-cert", "-r", "trustRoot", "-k", keychain, ca_crt]
        if dry_run:
            return {"status": "dry_run", "platform": "macos", "command": " ".join(cmd), "ca_cert_path": ca_crt}
        rc, out, err = _run_quiet(cmd, timeout=30.0)
        return {
            "status": "trusted" if rc == 0 else "elevation_or_prompt_required",
            "platform": "macos",
            "command": " ".join(cmd),
            "stdout": out.strip(),
            "stderr": err.strip(),
            "trust": get_ca_trust_status(cfg),
        }

    nss_db = Path.home() / ".pki" / "nssdb"
    nss_cmd = ["certutil", "-d", f"sql:{nss_db}", "-A", "-t", "C,,", "-n", CA_COMMON_NAME, "-i", ca_crt]
    sudo_hint = f"sudo cp {ca_crt} /usr/local/share/ca-certificates/roshi-local-ca.crt && sudo update-ca-certificates"
    if dry_run:
        return {"status": "dry_run", "platform": "linux", "nss_command": " ".join(nss_cmd), "system_command": sudo_hint}

    sys_ok = False
    if elevated:
        try:
            deb_dir = Path("/usr/local/share/ca-certificates")
            rhel_dir = Path("/etc/pki/ca-trust/source/anchors")
            if deb_dir.exists() and shutil.which("update-ca-certificates"):
                shutil.copy2(ca_crt, deb_dir / "roshi-local-ca.crt")
                rc_u, _, _ = _run_quiet(["update-ca-certificates"], timeout=15.0)
                sys_ok = rc_u == 0
            elif rhel_dir.exists() and shutil.which("update-ca-trust"):
                shutil.copy2(ca_crt, rhel_dir / "roshi-local-ca.crt")
                rc_u, _, _ = _run_quiet(["update-ca-trust", "extract"], timeout=15.0)
                sys_ok = rc_u == 0
        except OSError:
            sys_ok = False

    nss_ok = False
    if shutil.which("certutil") and nss_db.exists():
        rc, _, _ = _run_quiet(nss_cmd, timeout=8.0)
        nss_ok = rc == 0

    status = "trusted" if sys_ok else ("trusted_nss" if nss_ok else "elevation_required")
    return {
        "status": status,
        "platform": "linux",
        "system_trusted": sys_ok,
        "nss_trusted": nss_ok,
        "system_command": sudo_hint,
        "trust": get_ca_trust_status(cfg),
    }


def _pem_cert_to_der(pem_bytes: bytes) -> bytes:
    """Extract raw DER bytes from the first PEM certificate block (pure stdlib)."""
    lines = [
        l.strip()
        for l in pem_bytes.decode("ascii", errors="ignore").splitlines()
        if l.strip() and not l.strip().startswith("-----")
    ]
    return base64.b64decode("".join(lines)) if lines else b""


def get_ca_cert_fingerprint_sha256(ca_crt_path: Path) -> str:
    """Return colon-separated SHA-256 fingerprint of the public Root CA cert for visual verification."""
    if not ca_crt_path.is_file():
        return ""
    der = _pem_cert_to_der(ca_crt_path.read_bytes())
    if not der:
        return ""
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def build_ios_mobileconfig(ca_crt_path: Path, *, machine_name: str = "") -> bytes:
    """Build a valid Apple `.mobileconfig` XML profile embedding the public Roshi Local Root CA."""
    import html as _html
    import uuid

    der = _pem_cert_to_der(ca_crt_path.read_bytes()) if ca_crt_path.is_file() else b""
    b64 = base64.b64encode(der).decode("ascii")
    b64_wrapped = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    host_label = _html.escape(machine_name.strip() or "Local Host")
    cert_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"roshi-local-ca-cert:{b64[:32]}"))
    prof_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"roshi-local-ca-profile:{b64[:32]}"))
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>roshi-local-ca.crt</string>
      <key>PayloadContent</key>
      <data>
{b64_wrapped}
      </data>
      <key>PayloadDescription</key>
      <string>Trusts local HTTPS dashboards hosted by Roshi MCPs on {host_label}.</string>
      <key>PayloadDisplayName</key>
      <string>{_html.escape(CA_COMMON_NAME)}</string>
      <key>PayloadIdentifier</key>
      <string>local.roshi.ca.cert</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>{cert_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>1-time public Root CA certificate for trusted local HTTPS &amp; installable PWAs across Roshi MCPs on {host_label}.</string>
  <key>PayloadDisplayName</key>
  <string>Roshi Local HTTPS ({host_label})</string>
  <key>PayloadIdentifier</key>
  <string>local.roshi.ca.profile</string>
  <key>PayloadOrganization</key>
  <string>Roshi / TWiN Local Ecosystem</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{prof_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"""
    return xml.encode("utf-8")


def render_trust_bootstrap_html(*, fingerprint_sha256: str, machine_name: str = "", lan_ip: str = "") -> bytes:
    """Render sleek dark-gold LAN-only certificate install guide for iOS, Android, macOS, Windows, and Linux."""
    import html as _html

    safe_host = _html.escape(machine_name.strip() or "this computer")
    safe_fp = _html.escape(fingerprint_sha256 or "unavailable")
    safe_ip = _html.escape(lan_ip or "")
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Trust Roshi Local HTTPS Certificate</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: radial-gradient(circle at 50% 25%, #111d30 0%, #08101c 75%);
    color: #e6eef8; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    padding: 18px;
  }}
  .card {{
    width: 100%; max-width: 500px; padding: 26px 24px; border-radius: 18px;
    background: rgba(14, 23, 38, 0.95); border: 1px solid rgba(212, 168, 83, 0.36);
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
  }}
  .pill {{
    display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700;
    color: #7dd3fc; background: rgba(56, 189, 248, 0.14); border: 1px solid rgba(56, 189, 248, 0.34);
    margin-bottom: 10px;
  }}
  h1 {{ margin: 0 0 8px; font-size: 21px; color: #f8fafc; }}
  p {{ margin: 0 0 14px; font-size: 13.5px; color: #9aa9be; line-height: 1.5; }}
  .btns {{ display: flex; flex-direction: column; gap: 10px; margin: 16px 0; }}
  a.btn {{
    display: block; text-align: center; text-decoration: none; padding: 12px 16px; border-radius: 10px;
    font-weight: 700; font-size: 14px;
  }}
  a.btn-primary {{ background: linear-gradient(135deg, #d4a853, #e6c278); color: #08101c; }}
  a.btn-secondary {{ background: #132035; color: #e6eef8; border: 1px solid #2b3c54; }}
  .steps {{
    background: #08101c; border: 1px solid #1e2d44; border-radius: 12px; padding: 14px 16px;
    font-size: 13px; color: #c7d4e6; line-height: 1.55; margin-top: 12px;
  }}
  .steps h3 {{ margin: 0 0 6px; font-size: 13px; color: #f3d285; }}
  .steps ol {{ margin: 0; padding-left: 18px; }}
  .fp {{
    margin-top: 14px; padding: 10px 12px; border-radius: 10px; background: rgba(8,16,28,0.85);
    border: 1px solid rgba(255,255,255,0.08); font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 11px; color: #9aa9be; word-break: break-all;
  }}
  .fp strong {{ display: block; color: #e6eef8; font-family: system-ui, sans-serif; margin-bottom: 4px; font-size: 11.5px; }}
</style>
</head>
<body>
  <div class="card">
    <div class="pill">LOCAL LAN HTTPS SETUP &bull; PUBLIC CERT ONLY</div>
    <h1>Trust Roshi Local HTTPS</h1>
    <p>Install this 1-time public Root CA certificate from <strong>{safe_host}</strong>{f" ({safe_ip})" if safe_ip else ""} to unlock green-padlock HTTPS and <strong>Add to Home Screen (PWA)</strong> across all Roshi MCPs on your Wi-Fi.</p>
    <div class="btns">
      <a class="btn btn-primary" id="ios-btn" href="/trust/roshi-local-ca.mobileconfig">Download for iPhone / iPad / Mac (.mobileconfig)</a>
      <a class="btn btn-secondary" id="crt-btn" href="/trust/roshi-local-ca.crt">Download for Android / Windows / Linux (.crt)</a>
    </div>
    <div class="steps" id="os-steps"></div>
    <div class="fp">
      <strong>SHA-256 Certificate Fingerprint (verify matches host PC):</strong>
      {safe_fp}
    </div>
  </div>
  <script>
    (function(){{
      var ua = navigator.userAgent || '';
      var box = document.getElementById('os-steps');
      var iosBtn = document.getElementById('ios-btn');
      var crtBtn = document.getElementById('crt-btn');
      if (/iPhone|iPad|iPod/i.test(ua)) {{
        box.innerHTML = '<h3>iPhone / iPad (2 quick steps)</h3><ol><li>Tap the gold <strong>.mobileconfig</strong> button above and tap <strong>Allow</strong>.</li><li>Open <strong>Settings &rarr; Profile Downloaded &rarr; Install</strong>, then enable trust at <strong>Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings</strong>.</li></ol>';
      }} else if (/Android/i.test(ua)) {{
        iosBtn.className = 'btn btn-secondary'; crtBtn.className = 'btn btn-primary';
        box.innerHTML = '<h3>Android (2 quick steps)</h3><ol><li>Tap the gold <strong>.crt</strong> button above to download <code>roshi-local-ca.crt</code>.</li><li>Open <strong>Settings &rarr; Security &rarr; Encryption &amp; credentials &rarr; Install a certificate &rarr; CA certificate</strong> and pick the file.</li></ol>';
      }} else if (/Macintosh/i.test(ua)) {{
        box.innerHTML = '<h3>macOS</h3><ol><li>Download <strong>.mobileconfig</strong> (or <strong>.crt</strong>), open it in <strong>System Settings &rarr; Profiles</strong> or <strong>Keychain Access</strong>, and set to <strong>Always Trust</strong>.</li></ol>';
      }} else if (/Windows/i.test(ua)) {{
        iosBtn.className = 'btn btn-secondary'; crtBtn.className = 'btn btn-primary';
        box.innerHTML = '<h3>Windows (No Admin Required)</h3><ol><li>Download <strong>roshi-local-ca.crt</strong> above.</li><li>Double-click &rarr; <strong>Install Certificate &rarr; Current User &rarr; Place in Trusted Root Certification Authorities</strong> (or run <code>certutil -user -addstore Root roshi-local-ca.crt</code>).</li></ol>';
      }} else {{
        iosBtn.className = 'btn btn-secondary'; crtBtn.className = 'btn btn-primary';
        box.innerHTML = '<h3>Linux / Other Devices</h3><ol><li>Download <strong>roshi-local-ca.crt</strong> and install it into your OS/browser CA store (e.g. <code>sudo cp roshi-local-ca.crt /usr/local/share/ca-certificates/ &amp;&amp; sudo update-ca-certificates</code>).</li></ol>';
      }}
    }})();
  </script>
</body>
</html>"""
    return doc.encode("utf-8")
