"""Roshi Server Manager Hub for TWiN's Bridge MV3 extension & OS Native Messaging.

Coordinates live extension sessions across Chrome, Edge, Brave, Vivaldi, Opera, Arc,
Chromium, and Firefox via authenticated loopback SSE push + REST command dispatch.

SECURITY:
- Shared auth secret lives exclusively in `<TWiN/Roshi-MCP>/shared/twin_bridge_auth.json` (0600 POSIX).
- Every stream/register/reply/dispatch call requires BOTH loopback IP AND Bearer secret match.
- Safe status endpoints NEVER expose cookies, session tokens, or the shared bridge secret.
"""

from __future__ import annotations

import hmac
import json
import os
import queue
import re
import secrets
import sys
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .browser_profiles import (
    discover_browser_profiles,
    get_twin_roshi_shared_dir,
    resolve_profile_for_account,
)

NATIVE_HOST_NAME = "com.twin.roshi_bridge"
FIREFOX_EXTENSION_ID = "twin-bridge@roshi.local"
TARGET_EXTENSION_NAME = "TWiN's Bridge"
_EXT_ID_RE = re.compile(r"^[a-p]{32}$")
_ZOMBIE_HOSTNAMES = {"roshi.servers.local", "roshi.servers.localhost"}


def _is_zombie_window_tab_url(raw_url: str) -> bool:
    u = str(raw_url or "").strip().lower()
    if not u or u in (
        "about:blank",
        "about:newtab",
        "chrome://newtab/",
        "chrome://new-tab-page/",
        "edge://newtab/",
    ):
        return True
    try:
        parsed = urllib.parse.urlparse(u)
    except Exception:
        return False
    host = (parsed.hostname or "").strip().lower()
    if host in _ZOMBIE_HOSTNAMES:
        path = parsed.path or "/"
        return path in ("", "/") and not parsed.query
    return False


def _canonical_dedupe_url(
    raw_url: str,
    *,
    strip_hash: bool = True,
    strip_query: bool = False,
) -> str:
    text = str(raw_url or "").strip()
    if not text:
        return ""
    try:
        parsed = urllib.parse.urlparse(text)
    except Exception:
        return ""
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        return ""
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        netloc = f"[{host}]" if ":" in host else host
    elif port:
        netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    else:
        netloc = f"[{host}]" if ":" in host else host
    if parsed.username:
        auth_part = urllib.parse.quote(parsed.username)
        if parsed.password:
            auth_part = f"{auth_part}:{urllib.parse.quote(parsed.password)}"
        netloc = f"{auth_part}@{netloc}"
    return urllib.parse.urlunparse(
        (
            scheme,
            netloc,
            parsed.path or "/",
            parsed.params,
            "" if strip_query else parsed.query,
            "" if strip_hash else parsed.fragment,
        )
    )


def _is_unsupported_bridge_action(res: dict[str, Any] | None) -> bool:
    if not isinstance(res, dict):
        return False
    msg = str(res.get("error") or "").lower()
    return "unsupported twin's bridge action" in msg or "unsupported twin’s bridge action" in msg


def get_twin_bridge_auth_path() -> Path:
    return get_twin_roshi_shared_dir() / "twin_bridge_auth.json"


def _expand(raw: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(raw)))


def _chromium_user_data_dirs() -> dict[str, Path]:
    if sys.platform == "win32":
        return {
            "chrome": _expand(r"%LOCALAPPDATA%\Google\Chrome\User Data"),
            "msedge": _expand(r"%LOCALAPPDATA%\Microsoft\Edge\User Data"),
            "brave": _expand(r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data"),
            "vivaldi": _expand(r"%LOCALAPPDATA%\Vivaldi\User Data"),
            "opera": _expand(r"%APPDATA%\Opera Software\Opera Stable"),
            "chromium": _expand(r"%LOCALAPPDATA%\Chromium\User Data"),
        }
    if sys.platform == "darwin":
        return {
            "chrome": _expand("~/Library/Application Support/Google/Chrome"),
            "msedge": _expand("~/Library/Application Support/Microsoft Edge"),
            "brave": _expand("~/Library/Application Support/BraveSoftware/Brave-Browser"),
            "vivaldi": _expand("~/Library/Application Support/Vivaldi"),
            "opera": _expand("~/Library/Application Support/com.operasoftware.Opera"),
            "arc": _expand("~/Library/Application Support/Arc/User Data"),
            "chromium": _expand("~/Library/Application Support/Chromium"),
        }
    return {
        "chrome": _expand("~/.config/google-chrome"),
        "msedge": _expand("~/.config/microsoft-edge"),
        "brave": _expand("~/.config/BraveSoftware/Brave-Browser"),
        "vivaldi": _expand("~/.config/vivaldi"),
        "opera": _expand("~/.config/opera"),
        "chromium": _expand("~/.config/chromium"),
    }


def scan_installed_twin_bridge_extensions(
    *,
    user_data_dirs: dict[str, Path] | None = None,
) -> list[dict[str, str]]:
    """Inspect Chromium Preferences/Secure Preferences for installed TWiN's Bridge extension IDs."""
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    udirs = user_data_dirs if user_data_dirs is not None else _chromium_user_data_dirs()
    for browser_id, udir in udirs.items():
        if not udir.is_dir():
            continue
        for pdir in udir.iterdir():
            if not pdir.is_dir():
                continue
            for fname in ("Preferences", "Secure Preferences"):
                pf = pdir / fname
                if not pf.is_file():
                    continue
                try:
                    data = json.loads(pf.read_text(encoding="utf-8", errors="ignore"))
                except Exception:
                    continue
                settings = ((data.get("extensions") or {}).get("settings")) if isinstance(data, dict) else None
                if not isinstance(settings, dict):
                    continue
                for ext_id, meta in settings.items():
                    if not isinstance(meta, dict):
                        continue
                    eid = str(ext_id).strip()
                    manifest = meta.get("manifest") if isinstance(meta.get("manifest"), dict) else {}
                    name = str(manifest.get("name") or "").strip()
                    epath = str(meta.get("path") or "").replace("\\", "/").lower()
                    if name == TARGET_EXTENSION_NAME or epath.endswith("twin-bridge/extension"):
                        key = (browser_id, pdir.name, eid)
                        if key in seen:
                            continue
                        seen.add(key)
                        found.append(
                            {
                                "browser": browser_id,
                                "extension_id": eid,
                                "profile_directory": pdir.name,
                                "name": name or TARGET_EXTENSION_NAME,
                            }
                        )
    return found


def ensure_bridge_auth(
    *,
    daemon_port: int = 8790,
    extra_extension_ids: list[str] | None = None,
) -> dict[str, Any]:
    path = get_twin_bridge_auth_path()
    data: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}

    if not data.get("token"):
        data["token"] = f"twinb_{secrets.token_urlsafe(32)}"
    data["port"] = int(daemon_port or data.get("port") or 8790)
    data["canonical_url"] = "https://roshi.servers.local"

    ids = [str(x).strip() for x in (data.get("allowed_extension_ids") or []) if _EXT_ID_RE.match(str(x).strip())]
    for eid in extra_extension_ids or []:
        clean = str(eid).strip().removeprefix("chrome-extension://").rstrip("/")
        if _EXT_ID_RE.match(clean) and clean not in ids:
            ids.append(clean)
    data["allowed_extension_ids"] = ids

    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return data


def ensure_native_messaging_registered(
    *,
    daemon_port: int = 8790,
    extra_extension_ids: list[str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Install/update `com.twin.roshi_bridge` Native Messaging Host manifests & registry keys."""
    discovered = scan_installed_twin_bridge_extensions()
    discovered_ids = [d["extension_id"] for d in discovered if _EXT_ID_RE.match(d.get("extension_id", ""))]
    all_extra = list(extra_extension_ids or []) + discovered_ids

    auth = ensure_bridge_auth(daemon_port=daemon_port, extra_extension_ids=all_extra)
    origins: list[str] = []
    seen: set[str] = set()
    for eid in auth.get("allowed_extension_ids") or []:
        if _EXT_ID_RE.match(str(eid)):
            o = f"chrome-extension://{eid}/"
            if o not in seen:
                seen.add(o)
                origins.append(o)
    env_ids = os.environ.get("ROSHI_TWIN_BRIDGE_EXTENSION_IDS", "")
    for chunk in env_ids.split(","):
        clean = chunk.strip().removeprefix("chrome-extension://").rstrip("/")
        if _EXT_ID_RE.match(clean):
            o = f"chrome-extension://{clean}/"
            if o not in seen:
                seen.add(o)
                origins.append(o)

    manifest_origins = origins if origins else ["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]
    shared_dir = get_twin_roshi_shared_dir()
    bin_dir = shared_dir / "bin"
    manifests_dir = shared_dir / "native_messaging"
    host_script = Path(__file__).resolve().parent / "twin_bridge_host.py"
    py_path = Path(sys.executable)
    if sys.platform == "win32" and py_path.name.lower() not in ("python.exe", "pythonw.exe"):
        candidate = py_path.parent / "python.exe"
        if candidate.exists():
            py_path = candidate
    py_exe = str(py_path)

    launcher_path = bin_dir / ("twin-bridge-host.bat" if sys.platform == "win32" else "twin-bridge-host")
    chromium_manifest = {
        "name": NATIVE_HOST_NAME,
        "description": "TWiN's Bridge — Local OS Native Messaging Host for TWiN & Roshi MCPs",
        "path": str(launcher_path),
        "type": "stdio",
        "allowed_origins": manifest_origins,
    }
    firefox_manifest = {
        "name": NATIVE_HOST_NAME,
        "description": "TWiN's Bridge — Local OS Native Messaging Host for TWiN & Roshi MCPs",
        "path": str(launcher_path),
        "type": "stdio",
        "allowed_extensions": [FIREFOX_EXTENSION_ID],
    }

    chromium_manifest_path = manifests_dir / f"{NATIVE_HOST_NAME}.chromium.json"
    firefox_manifest_path = manifests_dir / f"{NATIVE_HOST_NAME}.firefox.json"

    if not dry_run:
        bin_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            launcher_path.write_text(f'@echo off\r\n"{py_exe}" -u "{host_script}" %*\r\n', encoding="utf-8")
        else:
            launcher_path.write_text(f'#!/bin/sh\nexec "{py_exe}" -u "{host_script}" "$@"\n', encoding="utf-8")
            try:
                os.chmod(launcher_path, 0o755)
            except OSError:
                pass
        manifests_dir.mkdir(parents=True, exist_ok=True)
        chromium_manifest_path.write_text(json.dumps(chromium_manifest, indent=2) + "\n", encoding="utf-8")
        firefox_manifest_path.write_text(json.dumps(firefox_manifest, indent=2) + "\n", encoding="utf-8")

    targets: list[dict[str, str]] = []
    if sys.platform == "win32":
        reg_keys = (
            ("chrome", rf"Software\Google\Chrome\NativeMessagingHosts\{NATIVE_HOST_NAME}", chromium_manifest_path),
            ("msedge", rf"Software\Microsoft\Edge\NativeMessagingHosts\{NATIVE_HOST_NAME}", chromium_manifest_path),
            ("brave", rf"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{NATIVE_HOST_NAME}", chromium_manifest_path),
            ("vivaldi", rf"Software\Vivaldi\NativeMessagingHosts\{NATIVE_HOST_NAME}", chromium_manifest_path),
            ("opera", rf"Software\Opera Software\NativeMessagingHosts\{NATIVE_HOST_NAME}", chromium_manifest_path),
            ("chromium", rf"Software\Chromium\NativeMessagingHosts\{NATIVE_HOST_NAME}", chromium_manifest_path),
            ("firefox", rf"Software\Mozilla\NativeMessagingHosts\{NATIVE_HOST_NAME}", firefox_manifest_path),
        )
        if not dry_run:
            import winreg

            for bid, subkey, mpath in reg_keys:
                try:
                    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, subkey) as key:
                        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(mpath))
                    targets.append({"browser": bid, "target": f"HKCU\\{subkey}", "manifest": str(mpath)})
                except OSError:
                    pass
        else:
            for bid, subkey, mpath in reg_keys:
                targets.append({"browser": bid, "target": f"HKCU\\{subkey}", "manifest": str(mpath)})
    else:
        if sys.platform == "darwin":
            dirs = {
                "chrome": _expand("~/Library/Application Support/Google/Chrome/NativeMessagingHosts"),
                "msedge": _expand("~/Library/Application Support/Microsoft Edge/NativeMessagingHosts"),
                "brave": _expand("~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                "vivaldi": _expand("~/Library/Application Support/Vivaldi/NativeMessagingHosts"),
                "opera": _expand("~/Library/Application Support/com.operasoftware.Opera/NativeMessagingHosts"),
                "arc": _expand("~/Library/Application Support/Arc/User Data/NativeMessagingHosts"),
                "chromium": _expand("~/Library/Application Support/Chromium/NativeMessagingHosts"),
                "firefox": _expand("~/Library/Application Support/Mozilla/NativeMessagingHosts"),
            }
        else:
            dirs = {
                "chrome": _expand("~/.config/google-chrome/NativeMessagingHosts"),
                "msedge": _expand("~/.config/microsoft-edge/NativeMessagingHosts"),
                "brave": _expand("~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                "vivaldi": _expand("~/.config/vivaldi/NativeMessagingHosts"),
                "opera": _expand("~/.config/opera/NativeMessagingHosts"),
                "chromium": _expand("~/.config/chromium/NativeMessagingHosts"),
                "firefox": _expand("~/.mozilla/native-messaging-hosts"),
            }
        for bid, mdir in dirs.items():
            dest = mdir / f"{NATIVE_HOST_NAME}.json"
            payload = firefox_manifest if bid == "firefox" else chromium_manifest
            if not dry_run:
                mdir.mkdir(parents=True, exist_ok=True)
                dest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            targets.append({"browser": bid, "target": str(dest), "manifest": str(dest)})

    return {
        "installed": not dry_run,
        "dry_run": dry_run,
        "host_name": NATIVE_HOST_NAME,
        "launcher_path": str(launcher_path),
        "allowed_origins": origins,
        "discovered_extensions": discovered,
        "targets": targets,
    }


@dataclass
class BridgeSession:
    session_id: str
    extension_id: str
    browser: str
    version: str = "1.0.0"
    profile_directory: str = ""
    profile_display_name: str = ""
    profile_email: str = ""
    paused: bool = False
    capabilities: dict[str, Any] = field(default_factory=dict)
    controlled_tabs: list[dict[str, Any]] = field(default_factory=list)
    connected_at: float = field(default_factory=time.time)
    last_seen_at: float = field(default_factory=time.time)
    active_streams: int = 0
    command_queue: queue.Queue[dict[str, Any]] = field(default_factory=queue.Queue)
    cond: threading.Condition = field(default_factory=threading.Condition)

    def safe_dict(self) -> dict[str, Any]:
        safe_tabs = [
            {
                "tabId": t.get("tabId"),
                "mcpId": t.get("mcpId", ""),
                "serviceName": t.get("serviceName", ""),
                "statusText": t.get("statusText", ""),
                "mode": t.get("mode", "active"),
                "url": t.get("url", ""),
                "title": t.get("title", ""),
            }
            for t in (self.controlled_tabs or [])
            if isinstance(t, dict)
        ]
        return {
            "session_id": self.session_id,
            "extension_id": self.extension_id,
            "browser": self.browser,
            "version": self.version,
            "profile_directory": self.profile_directory,
            "profile_display_name": self.profile_display_name,
            "profile_email": self.profile_email,
            "paused": bool(self.paused),
            "sse_connected": self.active_streams > 0,
            "capabilities": dict(self.capabilities or {}),
            "controlled_tabs_count": len(safe_tabs),
            "controlled_tabs": safe_tabs,
            "connected_at": self.connected_at,
            "last_seen_at": self.last_seen_at,
        }


@dataclass
class PendingCommand:
    request_id: str
    session_id: str
    event: threading.Event = field(default_factory=threading.Event)
    ok: bool = False
    result: Any = None
    error: str = ""
    error_code: str = ""


class TwinBridgeHub:
    """In-memory command router & session registry for TWiN's Bridge Native Messaging hosts."""

    def __init__(self, *, daemon_port: int = 8790) -> None:
        self.daemon_port = int(daemon_port or 8790)
        self._lock = threading.RLock()
        self._sessions: dict[str, BridgeSession] = {}
        self._pending: dict[str, PendingCommand] = {}
        self._activity: list[dict[str, Any]] = []
        self._auth = ensure_bridge_auth(daemon_port=self.daemon_port)

    def refresh_auth(self) -> dict[str, Any]:
        self._auth = ensure_bridge_auth(daemon_port=self.daemon_port)
        return self._auth

    def verify_bearer(self, auth_header: str) -> bool:
        token = str(self._auth.get("token") or "")
        if not token:
            self.refresh_auth()
            token = str(self._auth.get("token") or "")
        if not token or not auth_header.startswith("Bearer "):
            return False
        provided = auth_header[7:].strip()
        return hmac.compare_digest(provided, token)

    def _record_activity(self, mcp_id: str, action: str, detail: str, ok: bool = True) -> None:
        with self._lock:
            self._activity.insert(
                0,
                {
                    "at": time.time(),
                    "mcp_id": mcp_id or "twin-roshi-mcp",
                    "action": action,
                    "detail": detail,
                    "ok": bool(ok),
                },
            )
            del self._activity[30:]

    def register_session(self, payload: dict[str, Any]) -> dict[str, Any]:
        sid = str(payload.get("session_id") or uuid.uuid4().hex)
        ext_id = str(payload.get("extension_id") or "")
        browser = str(payload.get("browser") or payload.get("browser_hint") or "chrome").strip().lower() or "chrome"
        pdir = str(payload.get("profile_directory") or "").strip()
        pdisp = str(payload.get("profile_display_name") or "").strip()
        pemail = str(payload.get("profile_email") or "").strip()

        discovered = discover_browser_profiles(browser)
        recommended: dict[str, Any] | None = None
        if not pdir:
            if len(discovered) == 1:
                recommended = discovered[0]
            else:
                last_used = next((p for p in discovered if p.get("is_last_used")), None)
                if last_used:
                    recommended = last_used

        with self._lock:
            sess = self._sessions.get(sid)
            if sess is None:
                sess = BridgeSession(
                    session_id=sid,
                    extension_id=ext_id,
                    browser=browser,
                )
                self._sessions[sid] = sess
            sess.extension_id = ext_id or sess.extension_id
            sess.browser = browser
            sess.version = str(payload.get("version") or sess.version)
            sess.profile_directory = pdir or sess.profile_directory
            sess.profile_display_name = pdisp or sess.profile_display_name
            sess.profile_email = pemail or sess.profile_email
            sess.paused = bool(payload.get("paused", False))
            sess.capabilities = dict(payload.get("capabilities") or sess.capabilities)
            if isinstance(payload.get("controlled_tabs"), list):
                sess.controlled_tabs = list(payload["controlled_tabs"])
            sess.last_seen_at = time.time()

        if _EXT_ID_RE.match(ext_id):
            allowed = self._auth.get("allowed_extension_ids") or []
            if ext_id not in allowed:
                ensure_bridge_auth(daemon_port=self.daemon_port, extra_extension_ids=[ext_id])
                self.refresh_auth()

        self._record_activity("twin-bridge", "session_connected", f"{browser} ({pdir or 'auto'})")
        return {
            "ok": True,
            "session_id": sid,
            "browser": browser,
            "server_manager_url": "https://roshi.servers.local",
            "discovered_profiles": discovered,
            "recommended_profile": recommended,
        }

    def heartbeat_session(self, payload: dict[str, Any]) -> dict[str, Any]:
        sid = str(payload.get("session_id") or "")
        with self._lock:
            sess = self._sessions.get(sid)
            if sess is None:
                return self.register_session(payload)
            if "profile_directory" in payload:
                sess.profile_directory = str(payload.get("profile_directory") or "").strip()
            if "profile_display_name" in payload:
                sess.profile_display_name = str(payload.get("profile_display_name") or "").strip()
            if "profile_email" in payload:
                sess.profile_email = str(payload.get("profile_email") or "").strip()
            if "paused" in payload:
                sess.paused = bool(payload.get("paused"))
            if isinstance(payload.get("controlled_tabs"), list):
                sess.controlled_tabs = list(payload["controlled_tabs"])
            sess.last_seen_at = time.time()
        return {"ok": True, "session_id": sid}

    def unregister_session(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            removed = self._sessions.pop(session_id, None)
            if removed is not None:
                with removed.cond:
                    removed.cond.notify_all()
            for req_id, pend in list(self._pending.items()):
                if pend.session_id == session_id:
                    pend.ok = False
                    pend.error = "Browser session closed before completing command."
                    pend.error_code = "NO_SESSION"
                    pend.event.set()
                    self._pending.pop(req_id, None)
        return {"ok": True, "removed": removed is not None}

    def bind_session_profile(self, session_id: str, profile_directory: str) -> dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return {"ok": False, "error": f"Unknown session {session_id!r}"}
            sess.profile_directory = profile_directory.strip()
            return {"ok": True, "session": sess.safe_dict()}

    def get_session(self, session_id: str) -> BridgeSession | None:
        with self._lock:
            return self._sessions.get(session_id)

    def attach_stream(self, session_id: str) -> None:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is not None:
                sess.active_streams += 1
                sess.last_seen_at = time.time()

    def detach_stream(self, session_id: str) -> None:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is not None:
                sess.active_streams = max(0, sess.active_streams - 1)

    def resolve_target_session(
        self,
        *,
        session_id: str | None = None,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        mcp_id: str = "",
    ) -> BridgeSession | None:
        with self._lock:
            if session_id and session_id in self._sessions:
                return self._sessions[session_id]

            active = [s for s in self._sessions.values() if not s.paused]
            if not active:
                return None
            # Prefer sessions that currently have a live SSE stream attached
            streamed = [s for s in active if s.active_streams > 0]
            if streamed:
                active = streamed

            bid = (browser or "").strip().lower()
            pdir = (profile_directory or "").strip().lower()
            if not pdir and (account_hint or mcp_id):
                res = resolve_profile_for_account(
                    account_hint=account_hint,
                    browser_id=bid or "chrome",
                    mcp_id=mcp_id,
                )
                if res.get("resolved") and res.get("profile_directory"):
                    pdir = str(res["profile_directory"]).strip().lower()
                    bid = str(res.get("browser") or bid).strip().lower()

            if bid and pdir:
                for s in active:
                    if s.browser.lower() == bid and s.profile_directory.lower() == pdir:
                        return s
            if pdir:
                for s in active:
                    if s.profile_directory.lower() == pdir:
                        return s
            if account_hint and "@" in account_hint:
                alow = account_hint.strip().lower()
                for s in active:
                    if s.profile_email.strip().lower() == alow:
                        return s
            if bid:
                matches = [s for s in active if s.browser.lower() == bid]
                if matches:
                    matches.sort(key=lambda s: s.last_seen_at, reverse=True)
                    return matches[0]

            active.sort(key=lambda s: s.last_seen_at, reverse=True)
            return active[0]

    def dispatch_command(
        self,
        action: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        mcp_id: str = "",
        timeout: float = 45.0,
    ) -> tuple[int, dict[str, Any]]:
        sess = self.resolve_target_session(
            session_id=session_id,
            browser=browser,
            profile_directory=profile_directory,
            account_hint=account_hint,
            mcp_id=mcp_id,
        )
        if sess is None:
            # Check if paused
            with self._lock:
                if any(s.paused for s in self._sessions.values()):
                    return 409, {
                        "ok": False,
                        "error_code": "BRIDGE_PAUSED",
                        "error": "TWiN's Bridge is currently paused by the user in their browser popup.",
                    }
            return 404, {
                "ok": False,
                "error_code": "NO_SESSION",
                "error": "No active TWiN's Bridge browser session is connected.",
            }

        if sess.paused and action not in ("ping", "status"):
            return 409, {
                "ok": False,
                "error_code": "BRIDGE_PAUSED",
                "error": "TWiN's Bridge is currently paused by the user.",
            }

        # Guard against dispatching into a heartbeat-only session with no live SSE command stream
        if sess.active_streams <= 0:
            wait_sse_deadline = time.monotonic() + min(3.0, max(0.5, float(timeout)))
            while time.monotonic() < wait_sse_deadline:
                with self._lock:
                    cur = self._sessions.get(sess.session_id)
                    if cur is not None and cur.active_streams > 0:
                        sess = cur
                        break
                time.sleep(0.1)
            if sess.active_streams <= 0:
                self._record_activity(mcp_id, action, "no live SSE stream", ok=False)
                return 503, {
                    "ok": False,
                    "session_id": sess.session_id,
                    "error_code": "NO_SSE_STREAM",
                    "error": (
                        "TWiN's Bridge session has no active SSE command stream attached "
                        "(native host may be reconnecting)."
                    ),
                }

        req_id = uuid.uuid4().hex
        pend = PendingCommand(request_id=req_id, session_id=sess.session_id)
        with self._lock:
            self._pending[req_id] = pend

        cmd_payload = {
            "request_id": req_id,
            "action": action,
            "params": params or {},
        }
        with sess.cond:
            sess.command_queue.put(cmd_payload)
            sess.cond.notify_all()

        finished = pend.event.wait(timeout=max(1.0, float(timeout)))
        with self._lock:
            self._pending.pop(req_id, None)

        if not finished:
            self._record_activity(mcp_id, action, "timed out", ok=False)
            return 504, {
                "ok": False,
                "error_code": "TIMEOUT",
                "error": f"TWiN's Bridge timed out waiting for '{action}' after {timeout:.0f}s.",
            }

        self._record_activity(mcp_id, action, f"{sess.browser} ({sess.profile_directory or 'auto'})", ok=pend.ok)
        if not pend.ok:
            status_code = 409 if pend.error_code == "BRIDGE_PAUSED" else 502
            return status_code, {
                "ok": False,
                "session_id": sess.session_id,
                "error_code": pend.error_code or "BRIDGE_COMMAND_ERROR",
                "error": pend.error or "Command failed in browser extension.",
            }

        return 200, {
            "ok": True,
            "session_id": sess.session_id,
            "browser": sess.browser,
            "profile_directory": sess.profile_directory,
            "result": pend.result,
        }

    def resolve_reply(self, payload: dict[str, Any]) -> dict[str, Any]:
        req_id = str(payload.get("request_id") or "")
        with self._lock:
            pend = self._pending.get(req_id)
        if pend is None:
            return {"ok": False, "error": "Unknown or expired request_id"}
        pend.ok = bool(payload.get("ok", True))
        pend.result = payload.get("result")
        pend.error = str(payload.get("error") or "")
        pend.error_code = str(payload.get("error_code") or "")
        pend.event.set()
        return {"ok": True}

    def register_extension_origin(
        self,
        extension_id: str,
        *,
        origin_header: str = "",
        require_manifest_match: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        clean = str(extension_id or "").strip().removeprefix("chrome-extension://").rstrip("/")
        if not _EXT_ID_RE.match(clean):
            return 400, {"ok": False, "error": "Invalid Chromium extension ID format."}
        if origin_header:
            expected_origin = f"chrome-extension://{clean}"
            if origin_header.rstrip("/").lower() != expected_origin.lower():
                return 403, {"ok": False, "error": "Origin header does not match extension_id."}

        discovered = scan_installed_twin_bridge_extensions()
        matched_disk = [d for d in discovered if d["extension_id"] == clean]
        if require_manifest_match and not matched_disk:
            # Also allow if already present in auth allowed_extension_ids
            existing = self._auth.get("allowed_extension_ids") or []
            if clean not in existing:
                return 403, {
                    "ok": False,
                    "error": (
                        f"Extension ID {clean!r} was not verified in local browser Preferences as '{TARGET_EXTENSION_NAME}'. "
                        "Use Server Manager's `manage_twin_bridge(action='register_extension', extension_id=...)` to authorize it explicitly."
                    ),
                }

        reg = ensure_native_messaging_registered(
            daemon_port=self.daemon_port,
            extra_extension_ids=[clean],
        )
        self.refresh_auth()
        self._record_activity("twin-bridge", "register_origin", clean)
        return 200, {"ok": True, "extension_id": clean, **reg}

    def status(
        self,
        *,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        mcp_id: str = "",
    ) -> dict[str, Any]:
        discovered_exts = scan_installed_twin_bridge_extensions()
        with self._lock:
            sessions = [s.safe_dict() for s in self._sessions.values()]
            recent = list(self._activity[:20])
        active_sessions = [s for s in sessions if not s.get("paused")]
        sse_sessions = [s for s in active_sessions if s.get("sse_connected")]
        allowed_ids = list(self._auth.get("allowed_extension_ids") or [])
        ext_installed = bool(discovered_exts or allowed_ids or sessions)

        # Resolve target browser & profile_directory so callers know whether TWiN's Bridge
        # is specifically installed for the requested profile (not just globally on another profile).
        target_browser = (browser or "").strip().lower()
        target_pdir = (profile_directory or "").strip()
        if not target_pdir and (account_hint or mcp_id):
            try:
                resolved_prof = resolve_profile_for_account(
                    account_hint=account_hint,
                    browser_id=target_browser or "chrome",
                    mcp_id=mcp_id,
                )
                if resolved_prof.get("resolved") and resolved_prof.get("profile_directory"):
                    target_pdir = str(resolved_prof["profile_directory"]).strip()
                    if not target_browser and resolved_prof.get("browser"):
                        target_browser = str(resolved_prof["browser"]).strip().lower()
            except Exception:
                pass

        installed_profiles: list[dict[str, str]] = []
        seen_prof: set[tuple[str, str]] = set()
        for d in discovered_exts:
            key = (str(d.get("browser") or "").lower(), str(d.get("profile_directory") or "").lower())
            if key not in seen_prof:
                seen_prof.add(key)
                installed_profiles.append(
                    {
                        "browser": str(d.get("browser") or ""),
                        "profile_directory": str(d.get("profile_directory") or ""),
                        "extension_id": str(d.get("extension_id") or ""),
                    }
                )
        for s in sessions:
            key = (str(s.get("browser") or "").lower(), str(s.get("profile_directory") or "").lower())
            if key[1] and key not in seen_prof:
                seen_prof.add(key)
                installed_profiles.append(
                    {
                        "browser": str(s.get("browser") or ""),
                        "profile_directory": str(s.get("profile_directory") or ""),
                        "extension_id": str(s.get("extension_id") or ""),
                    }
                )

        if target_pdir:
            tb_low = target_browser or "chrome"
            tp_low = target_pdir.lower()
            target_profile_ext_installed = any(
                (not tb_low or p["browser"].lower() == tb_low) and p["profile_directory"].lower() == tp_low
                for p in installed_profiles
            )
        elif target_browser:
            target_profile_ext_installed = any(
                p["browser"].lower() == target_browser for p in installed_profiles
            ) or bool(allowed_ids and not discovered_exts)
        else:
            target_profile_ext_installed = ext_installed

        matched = None
        if browser or profile_directory or account_hint:
            ms = self.resolve_target_session(
                browser=browser,
                profile_directory=profile_directory,
                account_hint=account_hint,
                mcp_id=mcp_id,
            )
            matched = ms.safe_dict() if ms else None

        return {
            "server_manager_online": True,
            "host_name": NATIVE_HOST_NAME,
            "extension_installed": ext_installed,
            "target_profile_extension_installed": target_profile_ext_installed,
            "target_browser": target_browser or None,
            "target_profile_directory": target_pdir or None,
            "extension_installed_profiles": installed_profiles,
            "connected": bool(active_sessions),
            "sse_connected_session_count": len(sse_sessions),
            "session_count": len(sessions),
            "active_session_count": len(active_sessions),
            "sessions": sessions,
            "matching_session": matched,
            "discovered_extensions": discovered_exts,
            "recent_activity": recent,
        }

    def state_summary(self) -> dict[str, Any]:
        """Lightweight session summary safe for SSE state snapshots (zero disk I/O)."""
        with self._lock:
            sessions = [s.safe_dict() for s in self._sessions.values()]
        active = [s for s in sessions if not s.get("paused") and s.get("sse_connected")]
        return {
            "session_count": len(sessions),
            "active_session_count": len(active),
            "sessions": sessions,
        }

    def _select_target_sessions(
        self,
        *,
        session_id: str | None = None,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> list[BridgeSession]:
        with self._lock:
            all_sessions = list(self._sessions.values())

        if session_id:
            return [s for s in all_sessions if s.session_id == session_id]

        bid = (browser or "").strip().lower()
        pdir = (profile_directory or "").strip().lower()
        if not pdir and account_hint:
            try:
                resolved = resolve_profile_for_account(
                    account_hint=account_hint,
                    browser_id=bid or "chrome",
                )
                if resolved.get("resolved") and resolved.get("profile_directory"):
                    pdir = str(resolved["profile_directory"]).strip().lower()
                    if not bid and resolved.get("browser"):
                        bid = str(resolved["browser"]).strip().lower()
            except Exception:
                pass

        matched: list[BridgeSession] = []
        hint_low = (account_hint or "").strip().lower()
        for s in all_sessions:
            if bid and s.browser.lower() != bid:
                continue
            if pdir and s.profile_directory.lower() != pdir:
                continue
            if hint_low and "@" in hint_low and not pdir:
                if s.profile_email.strip().lower() != hint_low:
                    continue
            matched.append(s)

        matched.sort(
            key=lambda s: (
                s.active_streams > 0 and not s.paused,
                not s.paused,
                s.browser.lower(),
                s.profile_directory.lower(),
                s.session_id,
            ),
            reverse=True,
        )
        return matched

    @staticmethod
    def _group_tabs_into_windows(
        tabs: list[dict[str, Any]],
        *,
        controlled_tabs: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        ctrl_map = {
            int(t["tabId"]): t
            for t in (controlled_tabs or [])
            if isinstance(t, dict) and t.get("tabId")
        }
        grouped: dict[int, list[dict[str, Any]]] = {}
        for t in tabs:
            if not isinstance(t, dict) or not t.get("id"):
                continue
            wid = int(t.get("windowId") or 1)
            tid = int(t["id"])
            ctrl = ctrl_map.get(tid)
            tab_item = {
                "id": tid,
                "windowId": wid,
                "url": str(t.get("url") or ""),
                "title": str(t.get("title") or ""),
                "active": bool(t.get("active")),
                "pinned": bool(t.get("pinned")),
                "index": int(t.get("index") or 0),
                "incognito": bool(t.get("incognito")),
                "status": str(t.get("status") or ""),
                "controlled": bool(ctrl),
                "controlledService": str((ctrl or {}).get("serviceName") or (ctrl or {}).get("mcpId") or ""),
                "controlledMode": str((ctrl or {}).get("mode") or ""),
            }
            grouped.setdefault(wid, []).append(tab_item)

        windows: list[dict[str, Any]] = []
        for wid, wtabs in sorted(grouped.items()):
            wtabs.sort(key=lambda item: (item.get("index", 0), item["id"]))
            is_zombie = len(wtabs) == 1 and _is_zombie_window_tab_url(wtabs[0].get("url", ""))
            windows.append(
                {
                    "id": wid,
                    "focused": any(t["active"] for t in wtabs) and len(grouped) == 1,
                    "state": "normal",
                    "type": "normal",
                    "incognito": any(t["incognito"] for t in wtabs),
                    "alwaysOnTop": False,
                    "tabCount": len(wtabs),
                    "visibleTabCount": len(wtabs),
                    "blockedTabCount": 0,
                    "isZombieCandidate": is_zombie,
                    "tabs": wtabs,
                }
            )
        return windows

    @staticmethod
    def _annotate_profile_windows(
        windows: list[dict[str, Any]],
        *,
        include_tabs: bool = True,
    ) -> tuple[list[dict[str, Any]], int, int]:
        """Count canonical duplicate tabs and zombie windows across a profile's windows."""
        url_counts: dict[str, int] = {}
        for w in windows:
            for t in w.get("tabs") or []:
                canon = _canonical_dedupe_url(str(t.get("url") or ""), strip_hash=True, strip_query=False)
                if canon:
                    url_counts[canon] = url_counts.get(canon, 0) + 1

        dup_extra_count = sum(max(0, c - 1) for c in url_counts.values())
        zombie_count = 0
        normalized_windows: list[dict[str, Any]] = []
        for w in windows:
            raw_tabs = list(w.get("tabs") or [])
            tabs_out: list[dict[str, Any]] = []
            for t in raw_tabs:
                canon = _canonical_dedupe_url(str(t.get("url") or ""), strip_hash=True, strip_query=False)
                t_copy = dict(t)
                t_copy["isDuplicate"] = bool(canon and url_counts.get(canon, 0) > 1)
                tabs_out.append(t_copy)
            raw_count = int(w.get("tabCount") if w.get("tabCount") is not None else len(raw_tabs))
            blocked_count = int(w.get("blockedTabCount") or 0)
            is_zombie = bool(
                w.get("isZombieCandidate")
                if "isZombieCandidate" in w
                else (raw_count == 1 and blocked_count == 0 and len(tabs_out) == 1 and _is_zombie_window_tab_url(tabs_out[0].get("url", "")))
            )
            if is_zombie:
                zombie_count += 1
            win_out = {
                "id": int(w.get("id") or 0),
                "focused": bool(w.get("focused")),
                "state": str(w.get("state") or "normal"),
                "type": str(w.get("type") or "normal"),
                "incognito": bool(w.get("incognito")),
                "alwaysOnTop": bool(w.get("alwaysOnTop")),
                "top": w.get("top"),
                "left": w.get("left"),
                "width": w.get("width"),
                "height": w.get("height"),
                "tabCount": raw_count,
                "visibleTabCount": int(w.get("visibleTabCount") if w.get("visibleTabCount") is not None else len(tabs_out)),
                "blockedTabCount": blocked_count,
                "isZombieCandidate": is_zombie,
                "tabs": tabs_out if include_tabs else [],
            }
            normalized_windows.append(win_out)
        return normalized_windows, dup_extra_count, zombie_count

    def list_browser_windows_and_tabs(
        self,
        *,
        session_id: str | None = None,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        include_tabs: bool = True,
        timeout: float = 12.0,
    ) -> dict[str, Any]:
        targets = self._select_target_sessions(
            session_id=session_id,
            browser=browser,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        profiles_out: list[dict[str, Any]] = []
        total_windows = 0
        total_tabs = 0
        total_duplicates = 0
        total_zombies = 0
        total_blocked = 0
        connected_profiles = 0
        paused_profiles = 0

        for sess in targets:
            sdict = sess.safe_dict()
            profile_entry: dict[str, Any] = {
                "session_id": sess.session_id,
                "browser": sess.browser,
                "version": sess.version,
                "extension_id": sess.extension_id,
                "profile_directory": sess.profile_directory or "Default",
                "profile_display_name": sess.profile_display_name,
                "profile_email": sess.profile_email,
                "paused": bool(sess.paused),
                "sse_connected": sess.active_streams > 0,
                "controlled_tabs_count": len(sess.controlled_tabs or []),
                "ok": False,
                "fallback_mode": "",
                "error": "",
                "windows": [],
                "window_count": 0,
                "tab_count": 0,
                "duplicate_tab_count": 0,
                "zombie_window_count": 0,
                "blocked_tab_count": 0,
            }
            if sess.paused:
                paused_profiles += 1
                profile_entry["error"] = "TWiN's Bridge is paused on this profile."
                profile_entry["error_code"] = "BRIDGE_PAUSED"
                profiles_out.append(profile_entry)
                continue
            if sess.active_streams <= 0:
                profile_entry["error"] = "No live SSE command stream attached yet."
                profile_entry["error_code"] = "NO_SSE_STREAM"
                profiles_out.append(profile_entry)
                continue

            code, res = self.dispatch_command(
                "windows.list",
                {"include_tabs": True},
                session_id=sess.session_id,
                mcp_id="roshi-server-manager-mcp",
                timeout=timeout,
            )
            raw_windows: list[dict[str, Any]] = []
            blocked_count = 0
            if code == 200 and res.get("ok"):
                payload = res.get("result") or {}
                raw_windows = list(payload.get("windows") or [])
                blocked_count = int(payload.get("blocked_tab_count") or 0)
                profile_entry["ok"] = True
            elif _is_unsupported_bridge_action(res):
                code2, res2 = self.dispatch_command(
                    "tabs.list",
                    {},
                    session_id=sess.session_id,
                    mcp_id="roshi-server-manager-mcp",
                    timeout=timeout,
                )
                if code2 == 200 and res2.get("ok"):
                    raw_tabs = list((res2.get("result") or {}).get("tabs") or [])
                    raw_windows = self._group_tabs_into_windows(raw_tabs, controlled_tabs=sdict["controlled_tabs"])
                    profile_entry["ok"] = True
                    profile_entry["fallback_mode"] = "tabs.list"
                else:
                    profile_entry["error"] = str(res2.get("error") or "Failed to list tabs.")
                    profile_entry["error_code"] = str(res2.get("error_code") or "BRIDGE_ERROR")
                    profiles_out.append(profile_entry)
                    continue
            else:
                profile_entry["error"] = str(res.get("error") or "Failed to list browser windows.")
                profile_entry["error_code"] = str(res.get("error_code") or "BRIDGE_ERROR")
                profiles_out.append(profile_entry)
                continue

            connected_profiles += 1
            norm_windows, dup_count, zombie_count = self._annotate_profile_windows(
                raw_windows,
                include_tabs=include_tabs,
            )
            tab_sum = sum(w["visibleTabCount"] for w in norm_windows)
            profile_entry["windows"] = norm_windows
            profile_entry["window_count"] = len(norm_windows)
            profile_entry["tab_count"] = tab_sum
            profile_entry["duplicate_tab_count"] = dup_count
            profile_entry["zombie_window_count"] = zombie_count
            profile_entry["blocked_tab_count"] = blocked_count
            profiles_out.append(profile_entry)

            total_windows += len(norm_windows)
            total_tabs += tab_sum
            total_duplicates += dup_count
            total_zombies += zombie_count
            total_blocked += blocked_count

        discovered_exts = scan_installed_twin_bridge_extensions()
        connected_keys = {
            (str(p["browser"]).lower(), str(p["profile_directory"]).lower())
            for p in profiles_out
        }
        disconnected_paired = [
            d
            for d in discovered_exts
            if (str(d.get("browser") or "").lower(), str(d.get("profile_directory") or "").lower()) not in connected_keys
        ]

        return {
            "ok": True,
            "summary": {
                "paired_profiles_count": len(profiles_out) + len(disconnected_paired),
                "connected_profiles_count": connected_profiles,
                "paused_profiles_count": paused_profiles,
                "disconnected_paired_count": len(disconnected_paired),
                "total_windows": total_windows,
                "total_tabs": total_tabs,
                "duplicate_tabs": total_duplicates,
                "zombie_windows": total_zombies,
                "blocked_tabs_hidden": total_blocked,
            },
            "profiles": profiles_out,
            "disconnected_paired_profiles": disconnected_paired,
        }

    def close_browser_window(
        self,
        window_id: int,
        *,
        session_id: str | None = None,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        dry_run: bool = False,
        timeout: float = 15.0,
    ) -> tuple[int, dict[str, Any]]:
        wid = int(window_id)
        code, res = self.dispatch_command(
            "windows.close",
            {"windowId": wid, "dry_run": bool(dry_run)},
            session_id=session_id,
            browser=browser,
            profile_directory=profile_directory,
            account_hint=account_hint,
            mcp_id="roshi-server-manager-mcp",
            timeout=timeout,
        )
        if code == 200 or not _is_unsupported_bridge_action(res):
            return code, res

        # Graceful fallback for older TWiN's Bridge v1.0.0 sessions using tabs.list + tabs.close
        code2, res2 = self.dispatch_command(
            "tabs.list",
            {},
            session_id=session_id,
            browser=browser,
            profile_directory=profile_directory,
            account_hint=account_hint,
            mcp_id="roshi-server-manager-mcp",
            timeout=timeout,
        )
        if code2 != 200:
            return code2, res2
        all_tabs = list((res2.get("result") or {}).get("tabs") or [])
        win_tabs = [t for t in all_tabs if int(t.get("windowId") or 0) == wid]
        other_win_ids = {int(t.get("windowId") or 0) for t in all_tabs if int(t.get("windowId") or 0) != wid}
        if not win_tabs:
            return 200, {"ok": True, "result": {"closed": False, "reason": "already_closed", "windowId": wid, "fallback_mode": "tabs.list"}}
        if not other_win_ids:
            return 200, {"ok": True, "result": {"closed": False, "last_window_protected": True, "windowId": wid, "fallback_mode": "tabs.list"}}
        if dry_run:
            return 200, {
                "ok": True,
                "result": {"dry_run": True, "would_close": True, "windowId": wid, "tabCount": len(win_tabs), "fallback_mode": "tabs.list"},
            }
        closed_ids: list[int] = []
        for t in win_tabs:
            tid = int(t["id"])
            tc, tr = self.dispatch_command(
                "tabs.close",
                {"tabId": tid},
                session_id=res2.get("session_id") or session_id,
                mcp_id="roshi-server-manager-mcp",
                timeout=timeout,
            )
            if tc == 200 and (tr.get("result") or {}).get("closed"):
                closed_ids.append(tid)
        return 200, {
            "ok": True,
            "session_id": res2.get("session_id") or session_id,
            "result": {"closed": bool(closed_ids), "windowId": wid, "closed_tab_ids": closed_ids, "fallback_mode": "tabs.list"},
        }

    def close_browser_tab(
        self,
        tab_id: int,
        *,
        session_id: str | None = None,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        timeout: float = 15.0,
    ) -> tuple[int, dict[str, Any]]:
        return self.dispatch_command(
            "tabs.close",
            {"tabId": int(tab_id)},
            session_id=session_id,
            browser=browser,
            profile_directory=profile_directory,
            account_hint=account_hint,
            mcp_id="roshi-server-manager-mcp",
            timeout=timeout,
        )

    def activate_browser_tab(
        self,
        tab_id: int,
        *,
        session_id: str | None = None,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        focus_window: bool = True,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, Any]]:
        return self.dispatch_command(
            "tabs.activate",
            {"tabId": int(tab_id), "focus_window": bool(focus_window)},
            session_id=session_id,
            browser=browser,
            profile_directory=profile_directory,
            account_hint=account_hint,
            mcp_id="roshi-server-manager-mcp",
            timeout=timeout,
        )

    def release_browser_tab(
        self,
        tab_id: int,
        *,
        session_id: str | None = None,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        keep_debugger: bool = False,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, Any]]:
        return self.dispatch_command(
            "indicator.clear",
            {"tabId": int(tab_id), "keep_debugger": bool(keep_debugger)},
            session_id=session_id,
            browser=browser,
            profile_directory=profile_directory,
            account_hint=account_hint,
            mcp_id="roshi-server-manager-mcp",
            timeout=timeout,
        )

    def cleanup_tabs(
        self,
        *,
        session_id: str | None = None,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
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
        dry_run: bool = False,
        timeout: float = 20.0,
    ) -> dict[str, Any]:
        targets = self._select_target_sessions(
            session_id=session_id,
            browser=browser,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        active_targets = [s for s in targets if not s.paused and s.active_streams > 0]
        per_profile: list[dict[str, Any]] = []
        total_closed_tabs = 0
        total_would_close_tabs = 0
        total_skipped_tabs = 0

        if deduplicate:
            for sess in active_targets:
                params: dict[str, Any] = {
                    "strip_hash": bool(strip_hash),
                    "strip_query": bool(strip_query),
                    "preserve_pinned": bool(preserve_pinned),
                    "preserve_active": bool(preserve_active),
                    "preserve_controlled": bool(preserve_controlled),
                    "dry_run": bool(dry_run),
                }
                if window_id is not None:
                    params["windowId"] = int(window_id)
                if url_prefix:
                    params["url_prefix"] = str(url_prefix)
                if domain:
                    params["domain"] = str(domain)

                code, res = self.dispatch_command(
                    "tabs.deduplicate",
                    params,
                    session_id=sess.session_id,
                    mcp_id="roshi-server-manager-mcp",
                    timeout=timeout,
                )
                if code == 200 and res.get("ok"):
                    payload = dict(res.get("result") or {})
                elif _is_unsupported_bridge_action(res):
                    payload = self._fallback_deduplicate_tabs(
                        sess,
                        window_id=window_id,
                        url_prefix=url_prefix,
                        domain=domain,
                        strip_hash=strip_hash,
                        strip_query=strip_query,
                        preserve_pinned=preserve_pinned,
                        preserve_active=preserve_active,
                        preserve_controlled=preserve_controlled,
                        dry_run=dry_run,
                        timeout=timeout,
                    )
                else:
                    per_profile.append(
                        {
                            "session_id": sess.session_id,
                            "browser": sess.browser,
                            "profile_directory": sess.profile_directory or "Default",
                            "ok": False,
                            "error": str(res.get("error") or "tabs.deduplicate failed"),
                            "error_code": str(res.get("error_code") or "BRIDGE_ERROR"),
                        }
                    )
                    continue

                closed_cnt = int(payload.get("closed_count") or 0)
                would_cnt = int(payload.get("would_close_count") if payload.get("would_close_count") is not None else len(payload.get("planned") or []))
                skipped_cnt = int(payload.get("skipped_count") or 0)
                total_closed_tabs += closed_cnt
                total_would_close_tabs += would_cnt
                total_skipped_tabs += skipped_cnt
                per_profile.append(
                    {
                        "session_id": sess.session_id,
                        "browser": sess.browser,
                        "profile_directory": sess.profile_directory or "Default",
                        "ok": True,
                        **payload,
                    }
                )

        zombie_res: dict[str, Any] | None = None
        if close_zombies:
            zombie_res = self.close_zombie_windows(
                session_id=session_id,
                browser=browser,
                profile_directory=profile_directory,
                account_hint=account_hint,
                dry_run=dry_run,
                timeout=timeout,
            )

        return {
            "ok": True,
            "dry_run": bool(dry_run),
            "targeted_profiles": len(active_targets),
            "deduplicated_closed_count": total_closed_tabs,
            "deduplicated_would_close_count": total_would_close_tabs,
            "skipped_count": total_skipped_tabs,
            "profiles": per_profile,
            "zombie_cleanup": zombie_res,
        }

    def _fallback_deduplicate_tabs(
        self,
        sess: BridgeSession,
        *,
        window_id: int | None,
        url_prefix: str,
        domain: str,
        strip_hash: bool,
        strip_query: bool,
        preserve_pinned: bool,
        preserve_active: bool,
        preserve_controlled: bool,
        dry_run: bool,
        timeout: float,
    ) -> dict[str, Any]:
        code, res = self.dispatch_command(
            "tabs.list",
            {},
            session_id=sess.session_id,
            mcp_id="roshi-server-manager-mcp",
            timeout=timeout,
        )
        if code != 200 or not res.get("ok"):
            return {"ok": False, "error": str(res.get("error") or "tabs.list failed"), "closed_count": 0, "would_close_count": 0, "planned": []}

        all_tabs = list((res.get("result") or {}).get("tabs") or [])
        ctrl_ids = {int(t["tabId"]) for t in (sess.controlled_tabs or []) if isinstance(t, dict) and t.get("tabId")}
        remaining_real = sum(1 for t in all_tabs if str(t.get("url") or "") != "about:blank")
        groups: dict[str, list[dict[str, Any]]] = {}
        pref = url_prefix.lower().strip()
        dom = domain.lower().strip()

        for t in all_tabs:
            tid = int(t.get("id") or 0)
            if tid <= 0:
                continue
            if window_id is not None and int(t.get("windowId") or 0) != int(window_id):
                continue
            raw_u = str(t.get("url") or "")
            low_u = raw_u.lower()
            if pref and not low_u.startswith(pref):
                continue
            if dom and dom not in low_u:
                continue
            canon = _canonical_dedupe_url(raw_u, strip_hash=strip_hash, strip_query=strip_query)
            if canon:
                groups.setdefault(canon, []).append(t)

        kept_ids: list[int] = []
        closed_ids: list[int] = []
        planned: list[dict[str, Any]] = []
        skipped = 0
        dup_groups = 0

        for canon, items in groups.items():
            if len(items) < 2:
                continue
            dup_groups += 1
            items.sort(
                key=lambda t: (
                    bool(t.get("pinned")),
                    int(t.get("id") or 0) in ctrl_ids,
                    bool(t.get("active")),
                    str(t.get("status") or "") == "complete",
                    int(t.get("id") or 0),
                ),
                reverse=True,
            )
            keeper = items[0]
            kept_ids.append(int(keeper["id"]))
            for dup in items[1:]:
                did = int(dup["id"])
                if preserve_pinned and dup.get("pinned"):
                    skipped += 1
                    continue
                if preserve_active and dup.get("active"):
                    skipped += 1
                    continue
                if preserve_controlled and did in ctrl_ids:
                    skipped += 1
                    continue
                is_real = str(dup.get("url") or "") != "about:blank"
                if is_real and remaining_real <= 1:
                    skipped += 1
                    continue
                planned.append(
                    {
                        "tabId": did,
                        "windowId": int(dup.get("windowId") or 0),
                        "keptTabId": int(keeper["id"]),
                        "canonicalUrl": canon,
                        "url": str(dup.get("url") or ""),
                        "title": str(dup.get("title") or ""),
                    }
                )
                if not dry_run:
                    self.close_browser_tab(did, session_id=sess.session_id, timeout=timeout)
                if is_real:
                    remaining_real -= 1
                closed_ids.append(did)

        return {
            "dry_run": bool(dry_run),
            "fallback_mode": "tabs.list",
            "duplicate_groups": dup_groups,
            "closed_count": 0 if dry_run else len(closed_ids),
            "would_close_count": len(planned),
            "skipped_count": skipped,
            "closed_tab_ids": [] if dry_run else closed_ids,
            "kept_tab_ids": kept_ids,
            "planned": planned,
        }

    def close_zombie_windows(
        self,
        *,
        session_id: str | None = None,
        browser: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        dry_run: bool = False,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        snapshot = self.list_browser_windows_and_tabs(
            session_id=session_id,
            browser=browser,
            profile_directory=profile_directory,
            account_hint=account_hint,
            include_tabs=True,
            timeout=timeout,
        )
        results: list[dict[str, Any]] = []
        closed_total = 0
        would_close_total = 0
        protected_last_total = 0

        for prof in snapshot.get("profiles") or []:
            if not prof.get("ok"):
                continue
            sid = str(prof.get("session_id") or "")
            wins = list(prof.get("windows") or [])
            zombies = [w for w in wins if w.get("isZombieCandidate")]
            if not zombies:
                results.append(
                    {
                        "session_id": sid,
                        "browser": prof.get("browser"),
                        "profile_directory": prof.get("profile_directory"),
                        "closed_windows": [],
                        "would_close_windows": [],
                        "protected_windows": [],
                    }
                )
                continue

            # Never close ALL windows in a browser profile (protect at least 1 window).
            non_zombie_wins = [w for w in wins if not w.get("isZombieCandidate")]
            zombies_sorted = sorted(
                zombies,
                key=lambda w: (not bool(w.get("focused")), int(w.get("id") or 0)),
                reverse=True,
            )
            protected_wids: list[int] = []
            if not non_zombie_wins and zombies_sorted:
                # Keep the most recently focused / lowest zombie window when every window is empty/home
                zombies_by_keep = sorted(
                    zombies,
                    key=lambda w: (bool(w.get("focused")), -int(w.get("id") or 0)),
                    reverse=True,
                )
                keep_win = zombies_by_keep[0]
                protected_wids.append(int(keep_win["id"]))
                protected_last_total += 1
                close_targets = [w for w in zombies_sorted if int(w["id"]) != int(keep_win["id"])]
            else:
                close_targets = zombies_sorted

            closed_wids: list[int] = []
            would_wids: list[dict[str, Any]] = []
            errors: list[dict[str, Any]] = []
            for zw in close_targets:
                wid = int(zw["id"])
                tab_url = str(((zw.get("tabs") or [{}])[0] or {}).get("url") or "")
                would_wids.append({"windowId": wid, "tabUrl": tab_url})
                would_close_total += 1
                if dry_run:
                    continue
                code, res = self.close_browser_window(
                    wid,
                    session_id=sid,
                    dry_run=False,
                    timeout=timeout,
                )
                rpayload = res.get("result") or {}
                if code == 200 and rpayload.get("closed"):
                    closed_wids.append(wid)
                    closed_total += 1
                elif code == 200 and rpayload.get("last_window_protected"):
                    protected_wids.append(wid)
                    protected_last_total += 1
                else:
                    errors.append({"windowId": wid, "error": res.get("error") or "close failed"})

            results.append(
                {
                    "session_id": sid,
                    "browser": prof.get("browser"),
                    "profile_directory": prof.get("profile_directory"),
                    "closed_windows": closed_wids,
                    "would_close_windows": would_wids if dry_run else [],
                    "protected_windows": protected_wids,
                    "errors": errors,
                }
            )

        return {
            "ok": True,
            "dry_run": bool(dry_run),
            "closed_windows_count": closed_total,
            "would_close_windows_count": would_close_total if dry_run else closed_total,
            "protected_last_windows_count": protected_last_total,
            "profiles": results,
        }
