"""Zero-dependency TWiN's Bridge Python Client for all Roshi & TWiN MCPs.

Allows any Roshi MCP (`roshi-google-chat-mcp`, `roshi-google-messages-mcp`, `roshi-recorder-mcp`,
`roshi-tyler-tech-mcp`, `roshi-one-legal-mcp`, and future tools) to:
1. Check whether TWiN's Bridge is installed / connected via Roshi Server Manager.
2. Auto-wake the exact `--profile-directory` cleanly onto a real target URL if the browser is closed.
3. Pull fresh domain-scoped cookies silently (`cookies.getAll`) with zero visible tabs or CDP prompts.
4. Drive live browser tabs with a Playwright-compatible `TwinBridgeContext` / `TwinBridgePage` wrapper
   and global Roshi "Under Agent Control" visual tab indicators.

Falls back gracefully (`available=False` / raises `TwinBridgeUnavailableError`) when TWiN's Bridge
is not installed, paused, or Server Manager is offline so MCPs seamlessly use live CDP / Playwright.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable


class TwinBridgeUnavailableError(RuntimeError):
    """Raised when TWiN's Bridge cannot serve the request (not installed or Server Manager offline)."""


class TwinBridgeInstalledButUnavailableError(PermissionError):
    """Raised when TWiN's Bridge IS installed for the target profile, so callers must NOT silently fall back to CDP remote-debugging prompts."""


def _get_shared_dir() -> Path:
    override = os.environ.get("TWIN_ROSHI_HOME", "").strip()
    if override:
        base = Path(os.path.expanduser(override))
    elif sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        base = Path(local_app) / "TWiN" / "Roshi-MCP"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / "TWiN" / "Roshi-MCP"
    else:
        xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        base = Path(xdg) / "TWiN" / "Roshi-MCP"
    return base / "shared"


def _load_bridge_auth() -> tuple[int, str]:
    auth_path = _get_shared_dir() / "twin_bridge_auth.json"
    if auth_path.is_file():
        try:
            raw = json.loads(auth_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return int(raw.get("port") or 8790), str(raw.get("token") or "")
        except Exception:
            pass
    return 8790, ""


def _loopback_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def sanitize_playwright_cookies(cookies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sanitize cookie dicts cleanly for Playwright `context.add_cookies(...)`."""
    sanitized: list[dict[str, Any]] = []
    for c in cookies or []:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()
        value = c.get("value")
        if not name or value is None:
            continue
        domain = str(c.get("domain") or "").strip()
        if not domain:
            continue
        entry: dict[str, Any] = {
            "name": name,
            "value": str(value),
            "domain": domain,
            "path": str(c.get("path") or "/").strip() or "/",
            "secure": bool(c.get("secure", True)),
            "httpOnly": bool(c.get("httpOnly", False)),
        }
        exp = c.get("expires")
        if isinstance(exp, (int, float)) and exp > 0:
            entry["expires"] = float(exp)
        same_site = c.get("sameSite")
        if same_site in ("Strict", "Lax", "None"):
            entry["sameSite"] = same_site
        sanitized.append(entry)
    return sanitized


def build_httpx_cookies(cookies: list[dict[str, Any]]) -> Any:
    """Build a domain/path-scoped `httpx.Cookies` jar preserving exact subdomain scoping."""
    import httpx

    jar = httpx.Cookies()
    for c in cookies or []:
        name = str(c.get("name") or "").strip()
        val = str(c.get("value") or "")
        dom = str(c.get("domain") or "").strip()
        path = str(c.get("path") or "/").strip() or "/"
        if name and dom:
            jar.set(name, val, domain=dom, path=path)
    return jar


def _has_local_bridge_pairing() -> bool:
    """Return True if local Server Manager shared auth shows at least one paired TWiN's Bridge extension."""
    auth_path = _get_shared_dir() / "twin_bridge_auth.json"
    if not auth_path.is_file():
        return False
    try:
        raw = json.loads(auth_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return bool(raw.get("allowed_extension_ids"))
    except Exception:
        pass
    return False


def get_twin_bridge_status(
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
    mcp_id: str = "",
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Query Roshi Server Manager's TWiN's Bridge status (safe metadata only, never throws)."""
    port, _token = _load_bridge_auth()
    params = {}
    if browser_id:
        params["browser"] = browser_id
    if profile_directory:
        params["profile_directory"] = profile_directory
    if account_hint:
        params["account_hint"] = account_hint
    if mcp_id:
        params["mcp_id"] = mcp_id
    qs = f"?{urllib.parse.urlencode(params)}" if params else ""
    url = f"http://127.0.0.1:{port}/api/v1/twin-bridge/status{qs}"
    opener = _loopback_opener()
    eff_timeout = max(0.2, float(timeout))
    for attempt in range(2):
        req = urllib.request.Request(url, method="GET")
        try:
            with opener.open(req, timeout=eff_timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if isinstance(data, dict):
                    return data
        except Exception:
            if attempt == 0:
                time.sleep(0.15)
                continue
    return {
        "server_manager_online": False,
        "extension_installed": False,
        "connected": False,
        "session_count": 0,
        "active_session_count": 0,
        "sessions": [],
    }


def _match_session(
    sessions: list[dict[str, Any]],
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
    require_sse: bool = True,
) -> dict[str, Any] | None:
    active = [s for s in (sessions or []) if not s.get("paused")]
    if not active:
        return None
    if require_sse:
        streamed = [s for s in active if s.get("sse_connected", True)]
        if streamed:
            active = streamed
        elif any("sse_connected" in s for s in active):
            # Server Manager explicitly reported sse_connected=False on every active session
            return None
    bid = (browser_id or "").strip().lower()
    pdir = (profile_directory or "").strip().lower()
    hint = (account_hint or "").strip().lower()

    if bid and pdir:
        for s in active:
            if str(s.get("browser") or "").lower() == bid and str(s.get("profile_directory") or "").lower() == pdir:
                return s
    if pdir:
        for s in active:
            if str(s.get("profile_directory") or "").lower() == pdir:
                return s
        # Caller explicitly targeted a specific profile; only fall back to a session with unknown/blank profile
        unknown_prof = [
            s for s in active
            if not str(s.get("profile_directory") or "").strip()
            and (not bid or str(s.get("browser") or "").lower() == bid)
        ]
        return unknown_prof[0] if unknown_prof else None
    if hint and "@" in hint:
        for s in active:
            if str(s.get("profile_email") or "").strip().lower() == hint:
                return s
        # Caller explicitly targeted a specific email; never collide with a session belonging
        # to a DIFFERENT known email (only allow a session with blank/unknown profile_email).
        unknown_email = [
            s for s in active
            if not str(s.get("profile_email") or "").strip()
            and (not bid or str(s.get("browser") or "").lower() == bid)
        ]
        return unknown_email[0] if unknown_email else None
    if bid:
        same_browser = [s for s in active if str(s.get("browser") or "").lower() == bid]
        if same_browser:
            return same_browser[0]
        return None
    return active[0]


def _is_target_bridge_installed(
    st: dict[str, Any],
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
) -> bool:
    if not isinstance(st, dict) or not st.get("server_manager_online"):
        return False
    if "target_profile_extension_installed" in st:
        return bool(st.get("target_profile_extension_installed"))
    if profile_directory:
        pdir_low = profile_directory.strip().lower()
        bid_low = (browser_id or "").strip().lower()
        exts = list(st.get("extension_installed_profiles") or st.get("discovered_extensions") or [])
        if exts:
            return any(
                (not bid_low or str(e.get("browser") or "").lower() == bid_low)
                and str(e.get("profile_directory") or "").lower() == pdir_low
                for e in exts
            )
    return bool(st.get("extension_installed"))


def _cdp_fallback_forced_by_env() -> bool:
    return (os.environ.get("ROSHI_ALLOW_CDP_FALLBACK") or "").strip().lower() in ("1", "true", "yes", "on")


def ensure_twin_bridge_session(
    target_url: str,
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
    mcp_id: str = "",
    wait_seconds: float = 20.0,
    wake_if_closed: bool = True,
    raise_if_installed: bool = False,
) -> dict[str, Any] | None:
    """Return a ready TWiN's Bridge session dict, waking the resolved browser profile if closed.

    When `raise_if_installed=True` (and `ROSHI_ALLOW_CDP_FALLBACK` is not set), raises
    `TwinBridgeInstalledButUnavailableError` instead of returning `None` whenever TWiN's Bridge
    IS installed for the target profile — preventing callers from silently falling back to
    Chrome's interactive `"Allow remote debugging?"` CDP prompt while the user is away.
    """
    st = get_twin_bridge_status(
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
        mcp_id=mcp_id,
    )
    if not st.get("server_manager_online"):
        if (
            raise_if_installed
            and _has_local_bridge_pairing()
            and not _cdp_fallback_forced_by_env()
        ):
            raise TwinBridgeInstalledButUnavailableError(
                "TWiN's Bridge is paired locally, but Roshi Server Manager did not answer "
                "/api/v1/twin-bridge/status in time; refusing to fall back to Chrome remote debugging."
            )
        return None

    eff_pdir = profile_directory or st.get("target_profile_directory") or None
    eff_bid = browser_id or st.get("target_browser") or None
    sessions = list(st.get("sessions") or [])
    matched = _match_session(
        sessions,
        browser_id=eff_bid,
        profile_directory=eff_pdir,
        account_hint=account_hint,
    )
    if matched is not None:
        return matched

    target_installed = _is_target_bridge_installed(st, browser_id=eff_bid, profile_directory=eff_pdir)
    strict = bool(raise_if_installed and target_installed and not _cdp_fallback_forced_by_env())

    # If all matching sessions are paused, respect user pause without spawning windows!
    if sessions and all(s.get("paused") for s in sessions):
        if strict:
            raise TwinBridgeInstalledButUnavailableError(
                "TWiN's Bridge is currently paused in your browser toolbar popup. "
                "Resume TWiN's Bridge to continue (not falling back to Chrome remote debugging)."
            )
        return None

    # Only wake a closed browser if TWiN's Bridge extension is actually installed for this target
    if not wake_if_closed or not target_installed:
        return None

    clean_url = (target_url or "").strip()
    if not clean_url or clean_url.lower() == "about:blank":
        return None

    # If a session exists with sse_connected=False, give its native host up to 3s to attach SSE before launching a new window
    has_reconnecting_session = _match_session(
        sessions,
        browser_id=eff_bid,
        profile_directory=eff_pdir,
        account_hint=account_hint,
        require_sse=False,
    ) is not None
    if has_reconnecting_session:
        reconnect_deadline = time.monotonic() + 3.0
        while time.monotonic() < reconnect_deadline:
            time.sleep(0.25)
            st = get_twin_bridge_status(
                browser_id=eff_bid,
                profile_directory=eff_pdir,
                account_hint=account_hint,
                mcp_id=mcp_id,
            )
            matched = _match_session(
                list(st.get("sessions") or []),
                browser_id=eff_bid,
                profile_directory=eff_pdir,
                account_hint=account_hint,
            )
            if matched is not None:
                return matched

    port, _token = _load_bridge_auth()
    open_payload = {
        "url": clean_url,
        "browser": eff_bid,
        "profile_directory": eff_pdir,
        "account_hint": account_hint,
        "mcp_id": mcp_id,
    }
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/v1/browser/open",
        data=json.dumps(open_payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    launched = False
    try:
        with _loopback_opener().open(req, timeout=4.0) as resp:
            opened = json.loads(resp.read().decode("utf-8"))
            launched = bool(isinstance(opened, dict) and opened.get("launched"))
    except Exception:
        launched = False

    if not launched:
        if strict:
            raise TwinBridgeInstalledButUnavailableError(
                f"TWiN's Bridge is installed for {eff_bid or 'chrome'} ({eff_pdir or 'Default'}), "
                "but Server Manager could not launch the browser window. Refusing to fall back to CDP remote debugging."
            )
        return None

    deadline = time.monotonic() + max(2.0, float(wait_seconds))
    while time.monotonic() < deadline:
        st = get_twin_bridge_status(
            browser_id=eff_bid,
            profile_directory=eff_pdir,
            account_hint=account_hint,
            mcp_id=mcp_id,
        )
        cur_sessions = list(st.get("sessions") or [])
        if cur_sessions and all(s.get("paused") for s in cur_sessions):
            if strict:
                raise TwinBridgeInstalledButUnavailableError(
                    "TWiN's Bridge is paused in your browser toolbar popup. Resume it to continue."
                )
            return None
        matched = _match_session(
            cur_sessions,
            browser_id=eff_bid,
            profile_directory=eff_pdir,
            account_hint=account_hint,
        )
        if matched is not None:
            return matched
        time.sleep(0.25)

    if strict:
        raise TwinBridgeInstalledButUnavailableError(
            f"TWiN's Bridge is installed for {eff_bid or 'chrome'} ({eff_pdir or 'Default'}), "
            f"so this MCP did NOT fall back to Chrome's 'Allow remote debugging?' prompt. "
            f"Chrome was launched, but TWiN's Bridge did not connect within {wait_seconds:.0f}s — "
            "check that the TWiN's Bridge extension is enabled and connected to Roshi Server Manager."
        )
    return None


class TwinBridgeClient:
    """Authenticated loopback RPC client to Roshi Server Manager's TWiN's Bridge hub."""

    def __init__(
        self,
        *,
        mcp_id: str = "twin-roshi-mcp",
        session_id: str = "",
        browser_id: str = "",
        profile_directory: str = "",
        account_hint: str = "",
    ) -> None:
        self.mcp_id = mcp_id
        self.session_id = session_id
        self.browser_id = browser_id
        self.profile_directory = profile_directory
        self.account_hint = account_hint

    def dispatch(
        self,
        action: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 45.0,
        _retry_reconnect: bool = True,
    ) -> Any:
        port, token = _load_bridge_auth()
        if not token:
            raise TwinBridgeUnavailableError("TWiN's Bridge shared auth token is not initialized.")

        payload_params = dict(params or {})
        payload_params.setdefault("mcp_id", self.mcp_id)
        body = {
            "action": action,
            "params": payload_params,
            "session_id": self.session_id or None,
            "browser": self.browser_id or None,
            "profile_directory": self.profile_directory or None,
            "account_hint": self.account_hint or None,
            "mcp_id": self.mcp_id,
            "timeout": float(timeout),
        }
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/twin-bridge/dispatch",
            data=json.dumps(body, separators=(",", ":")).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
            },
            method="POST",
        )
        try:
            with _loopback_opener().open(req, timeout=float(timeout) + 5.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(raw)
                msg = str(err_obj.get("error") or raw)
                code = str(err_obj.get("error_code") or "")
            except Exception:
                msg = raw or str(exc)
                code = ""
            if code == "BRIDGE_PAUSED":
                raise TwinBridgeInstalledButUnavailableError(msg) from exc
            if _retry_reconnect and action != "ping" and (
                exc.code in (404, 503) or code in ("NO_SESSION", "NO_SSE_STREAM")
            ):
                # Session may have rotated after Chrome/SW wake — re-resolve once before failing
                fresh = ensure_twin_bridge_session(
                    "",
                    browser_id=self.browser_id or None,
                    profile_directory=self.profile_directory or None,
                    account_hint=self.account_hint or None,
                    mcp_id=self.mcp_id,
                    wait_seconds=5.0,
                    wake_if_closed=False,
                    raise_if_installed=False,
                )
                if fresh is not None and fresh.get("session_id"):
                    self.session_id = str(fresh["session_id"])
                    return self.dispatch(action, params, timeout=timeout, _retry_reconnect=False)
            if exc.code in (404, 409, 503) or code in ("NO_SESSION", "NO_SSE_STREAM", "BRIDGE_PAUSED"):
                raise TwinBridgeUnavailableError(msg) from exc
            raise RuntimeError(msg) from exc
        except (urllib.error.URLError, OSError) as exc:
            raise TwinBridgeUnavailableError(f"Server Manager TWiN's Bridge unreachable: {exc}") from exc

        if not isinstance(data, dict) or not data.get("ok"):
            err_msg = str((data or {}).get("error") or "TWiN's Bridge command failed.")
            err_code = (data or {}).get("error_code")
            if err_code == "BRIDGE_PAUSED":
                raise TwinBridgeInstalledButUnavailableError(err_msg)
            if err_code in ("NO_SESSION", "NO_SSE_STREAM"):
                raise TwinBridgeUnavailableError(err_msg)
            raise RuntimeError(err_msg)
        if not self.session_id and data.get("session_id"):
            self.session_id = str(data["session_id"])
        return data.get("result")

    def ping(self, *, timeout: float = 2.0) -> bool:
        """Fast liveness check against the active TWiN's Bridge extension session."""
        try:
            self.dispatch("ping", {}, timeout=timeout)
            return True
        except Exception:
            return False

    def get_cookies(
        self,
        *,
        domains: list[str] | None = None,
        urls: list[str] | None = None,
        names: list[str] | None = None,
        timeout: float = 15.0,
    ) -> list[dict[str, Any]]:
        res = self.dispatch(
            "cookies.getAll",
            {
                "domains": list(domains or []),
                "urls": list(urls or []),
                "names": list(names or []),
            },
            timeout=timeout,
        )
        return sanitize_playwright_cookies((res or {}).get("cookies") or [])

    def is_tab_responsive(self, tab_id: int, *, timeout: float = 3.5) -> bool:
        """Fast non-debugger liveness probe; returns False when a tab is wedged or blocked by a modal dialog."""
        try:
            res = self.dispatch(
                "scripting.action",
                {"tabId": int(tab_id), "action": "page_info"},
                timeout=timeout,
            )
            info = (res or {}).get("result")
            return isinstance(info, dict) and bool(info.get("url") or info.get("readyState"))
        except Exception:
            return False

    def list_windows(
        self,
        *,
        include_tabs: bool = True,
        window_types: list[str] | None = None,
        timeout: float = 12.0,
    ) -> dict[str, Any]:
        """List browser windows and tabs across the paired profile (blocklist-filtered)."""
        payload: dict[str, Any] = {"include_tabs": bool(include_tabs)}
        if window_types:
            payload["window_types"] = [str(wt) for wt in window_types if str(wt).strip()]
        res = self.dispatch("windows.list", payload, timeout=timeout)
        return dict(res or {})

    def close_window(
        self,
        window_id: int,
        *,
        dry_run: bool = False,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """Close a browser window cleanly while preserving the profile's last remaining window."""
        res = self.dispatch(
            "windows.close",
            {"windowId": int(window_id), "dry_run": bool(dry_run)},
            timeout=timeout,
        )
        return dict(res or {})

    def deduplicate_tabs(
        self,
        *,
        window_id: int | None = None,
        url_prefix: str = "",
        domain: str = "",
        strip_hash: bool = True,
        strip_query: bool = False,
        preserve_pinned: bool = True,
        preserve_active: bool = False,
        preserve_controlled: bool = True,
        dry_run: bool = False,
        timeout: float = 20.0,
    ) -> dict[str, Any]:
        """Deduplicate matching open tabs within the paired browser profile."""
        payload: dict[str, Any] = {
            "strip_hash": bool(strip_hash),
            "strip_query": bool(strip_query),
            "preserve_pinned": bool(preserve_pinned),
            "preserve_active": bool(preserve_active),
            "preserve_controlled": bool(preserve_controlled),
            "dry_run": bool(dry_run),
        }
        if window_id is not None:
            payload["windowId"] = int(window_id)
        if url_prefix:
            payload["url_prefix"] = str(url_prefix)
        if domain:
            payload["domain"] = str(domain)
        res = self.dispatch("tabs.deduplicate", payload, timeout=timeout)
        return dict(res or {})

    def ensure_tab(
        self,
        url: str,
        *,
        match_prefixes: list[str] | None = None,
        activate: bool = True,
        focus_window: bool = False,
        navigate_if_different: bool = False,
        indicator: dict[str, Any] | None = None,
        exclude_tab_ids: list[int] | set[int] | None = None,
        force_new: bool = False,
        timeout: float = 40.0,
    ) -> tuple[dict[str, Any], bool]:
        payload: dict[str, Any] = {
            "url": url,
            "match_prefixes": ["__never_reuse__"] if force_new else match_prefixes,
            "activate": activate,
            "focus_window": bool(focus_window),
            "navigate_if_different": navigate_if_different,
            "indicator": indicator,
            "timeout_ms": int(timeout * 1000),
        }
        if force_new:
            payload["force_new"] = True
        if exclude_tab_ids:
            payload["exclude_tab_ids"] = [int(x) for x in exclude_tab_ids if int(x) > 0]
        res = self.dispatch(
            "tabs.ensure",
            payload,
            timeout=timeout + 5.0,
        )
        tab = (res or {}).get("tab") or {}
        return tab, bool((res or {}).get("opened_new", False))

    def open_context_and_page(
        self,
        target_url: str,
        *,
        match_prefixes: list[str] | None = None,
        activate: bool = True,
        focus_window: bool = False,
        service_name: str = "TWiN's Bridge",
        status_text: str = "Agent Active",
        exclude_tab_ids: list[int] | set[int] | None = None,
        force_new: bool = False,
        probe_timeout: float = 3.5,
    ) -> tuple["TwinBridgeContext", "TwinBridgePage", bool]:
        indicator = {
            "serviceName": service_name,
            "statusText": status_text,
            "mode": "active",
        }
        excluded = {int(x) for x in (exclude_tab_ids or []) if int(x) > 0}
        prefixes = [
            str(p).lower()
            for p in (match_prefixes or [target_url.split("#")[0].split("?")[0]])
            if str(p).strip()
        ]

        if not force_new:
            try:
                listed = self.dispatch("tabs.list", {}, timeout=8.0) or {}
                tabs = list(listed.get("tabs") or [])
            except Exception:
                tabs = []

            candidates = [
                t
                for t in tabs
                if t.get("id")
                and int(t["id"]) not in excluded
                and any(str(t.get("url") or "").lower().startswith(mp) for mp in prefixes)
            ]
            candidates.sort(
                key=lambda t: (
                    str(t.get("status") or "") == "complete",
                    bool(t.get("active")),
                    int(t.get("id") or 0),
                ),
                reverse=True,
            )

            for cand in candidates:
                tid = int(cand["id"])
                if str(cand.get("status") or "") != "complete":
                    excluded.add(tid)
                    continue
                if self.is_tab_responsive(tid, timeout=probe_timeout):
                    if activate:
                        try:
                            self.dispatch(
                                "tabs.activate",
                                {"tabId": tid, "focus_window": bool(focus_window)},
                                timeout=6.0,
                            )
                        except Exception:
                            pass
                    try:
                        self.dispatch(
                            "indicator.set",
                            {"tabId": tid, **indicator},
                            timeout=6.0,
                        )
                    except Exception:
                        pass
                    ctx = TwinBridgeContext(self)
                    page = TwinBridgePage(self, tid, initial_url=str(cand.get("url") or target_url))
                    return ctx, page, False
                excluded.add(tid)

            # Every existing matching tab was wedged/unresponsive (or none existed): open a clean new tab!
            if candidates:
                force_new = True

        tab, opened_new = self.ensure_tab(
            target_url,
            match_prefixes=match_prefixes,
            activate=activate,
            focus_window=focus_window,
            indicator=indicator,
            exclude_tab_ids=excluded or None,
            force_new=force_new,
        )
        ctx = TwinBridgeContext(self)
        page = TwinBridgePage(self, int(tab["id"]), initial_url=str(tab.get("url") or target_url))
        return ctx, page, opened_new


def _js_call_expression(script_or_fn: str, arg: Any = None) -> str:
    """Convert Playwright-style arrow/function expressions or inline JS cleanly for Runtime.evaluate."""
    stripped = (script_or_fn or "").strip()
    arg_json = json.dumps(arg) if arg is not None else "undefined"
    is_fn = bool(
        re.match(r"^(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)", stripped)
    )
    if is_fn:
        if arg is not None:
            return f"({stripped})({arg_json})"
        return f"({stripped})()"
    return stripped


class TwinBridgeKeyboard:
    def __init__(self, page: "TwinBridgePage") -> None:
        self._page = page

    def press(self, key: str) -> None:
        key_str = str(key or "Enter")
        # Prefer pure DOM key dispatch for common Enter without requiring debugger infobar if already scripted;
        # fall back cleanly to CDP Input.dispatchKeyEvent when attached or needed.
        if self._page._debugger_attached or key_str not in ("Enter", "Escape", "Tab"):
            vk = {"Enter": 13, "Escape": 27, "Tab": 9, "Backspace": 8}.get(key_str, 0)
            self._page.client.dispatch(
                "cdp.command",
                {
                    "tabId": self._page.tab_id,
                    "method": "Input.dispatchKeyEvent",
                    "params": {"type": "keyDown", "key": key_str, "windowsVirtualKeyCode": vk},
                },
            )
            self._page.client.dispatch(
                "cdp.command",
                {
                    "tabId": self._page.tab_id,
                    "method": "Input.dispatchKeyEvent",
                    "params": {"type": "keyUp", "key": key_str, "windowsVirtualKeyCode": vk},
                },
            )
            return
        self._page.client.dispatch(
            "scripting.action",
            {"tabId": self._page.tab_id, "action": "dom_press_key", "args": {"key": key_str}},
        )


class TwinBridgeLocator:
    """Playwright Locator-compatible wrapper backed by TWiN's Bridge."""

    def __init__(self, page: "TwinBridgePage", selector: str, index: int = 0) -> None:
        self._page = page
        self._selector = selector
        self._index = index

    @property
    def first(self) -> "TwinBridgeLocator":
        return TwinBridgeLocator(self._page, self._selector, index=0)

    @property
    def last(self) -> "TwinBridgeLocator":
        return TwinBridgeLocator(self._page, self._selector, index=-1)

    def nth(self, idx: int) -> "TwinBridgeLocator":
        return TwinBridgeLocator(self._page, self._selector, index=int(idx))

    def locator(self, child_selector: str) -> "TwinBridgeLocator":
        # Compound selector support for simple child queries
        combined = f"{self._selector} {child_selector}".strip()
        return TwinBridgeLocator(self._page, combined, index=0)

    def _query_raw(self, index: int = 0) -> dict[str, Any]:
        res = self._page.client.dispatch(
            "scripting.action",
            {
                "tabId": self._page.tab_id,
                "action": "query_selectors",
                "args": {"selector": self._selector, "index": index},
            },
        )
        return (res or {}).get("result") or {}

    def _resolved_index(self) -> int:
        if self._index >= 0:
            return self._index
        count = int(self._query_raw(0).get("count") or 0)
        return max(0, count - 1)

    def _query(self) -> dict[str, Any]:
        if self._index >= 0:
            return self._query_raw(self._index)
        first = self._query_raw(0)
        count = int(first.get("count") or 0)
        if count <= 1:
            return first
        return self._query_raw(count - 1)

    def count(self) -> int:
        return int(self._query().get("count") or 0)

    def is_visible(self) -> bool:
        return bool(self._query().get("visible", False))

    def is_enabled(self) -> bool:
        return bool(self._query().get("enabled", False))

    def wait_for(self, *, state: str = "visible", timeout: float = 15_000) -> None:
        res = self._page.client.dispatch(
            "scripting.action",
            {
                "tabId": self._page.tab_id,
                "action": "wait_selector",
                "args": {
                    "selector": self._selector,
                    "state": state,
                    "timeout_ms": int(timeout),
                },
            },
            timeout=max(10.0, float(timeout) / 1000.0 + 5.0),
        )
        out = (res or {}).get("result") or {}
        if not out.get("found"):
            raise TimeoutError(f"Locator {self._selector!r} did not reach state={state!r} within {timeout}ms.")

    def click(self, timeout: float | None = None) -> None:
        if timeout:
            self.wait_for(state="visible", timeout=timeout)
        idx = self._resolved_index()
        res = self._page.client.dispatch(
            "scripting.action",
            {
                "tabId": self._page.tab_id,
                "action": "dom_click",
                "args": {"selector": self._selector, "index": idx},
            },
        )
        out = (res or {}).get("result") or {}
        if not out.get("ok"):
            raise RuntimeError(out.get("error") or f"Failed to click {self._selector!r}")

    def hover(self, timeout: float | None = None) -> None:
        if timeout:
            self.wait_for(state="visible", timeout=timeout)
        idx = self._resolved_index()
        res = self._page.client.dispatch(
            "scripting.action",
            {
                "tabId": self._page.tab_id,
                "action": "dom_hover",
                "args": {"selector": self._selector, "index": idx},
            },
        )
        out = (res or {}).get("result") or {}
        if not out.get("ok"):
            raise RuntimeError(out.get("error") or f"Failed to hover {self._selector!r}")

    def fill(self, value: str) -> None:
        idx = self._resolved_index()
        res = self._page.client.dispatch(
            "scripting.action",
            {
                "tabId": self._page.tab_id,
                "action": "dom_fill",
                "args": {"selector": self._selector, "index": idx, "value": str(value)},
            },
        )
        out = (res or {}).get("result") or {}
        if not out.get("ok"):
            raise RuntimeError(out.get("error") or f"Failed to fill {self._selector!r}")

    def set_input_files(self, files: str | list[str]) -> None:
        file_list = [str(files)] if isinstance(files, (str, Path)) else [str(f) for f in files]
        self._page._debugger_attached = True
        self._page.client.dispatch(
            "cdp.set_file_input_files",
            {
                "tabId": self._page.tab_id,
                "selector": self._selector,
                "files": file_list,
            },
        )


class TwinBridgePage:
    """Playwright Page-compatible wrapper backed by TWiN's Bridge (`tabs` + `scripting` + `debugger`)."""

    def __init__(self, client: TwinBridgeClient, tab_id: int, *, initial_url: str = "") -> None:
        self.client = client
        self.tab_id = int(tab_id)
        self._cached_url = initial_url
        self._closed = False
        self._debugger_attached = False
        self.keyboard = TwinBridgeKeyboard(self)

    @property
    def url(self) -> str:
        if self._closed:
            return self._cached_url
        try:
            res = self.client.dispatch(
                "scripting.action",
                {"tabId": self.tab_id, "action": "page_info"},
                timeout=6.0,
            )
            info = (res or {}).get("result") or {}
            if info.get("url"):
                self._cached_url = str(info["url"])
        except Exception:
            pass
        return self._cached_url

    def is_closed(self) -> bool:
        return self._closed

    def bring_to_front(self) -> None:
        self.client.dispatch("tabs.activate", {"tabId": self.tab_id})

    def goto(self, url: str, *, wait_until: str = "domcontentloaded", timeout: float = 40_000) -> None:
        res = self.client.dispatch(
            "tabs.navigate",
            {"tabId": self.tab_id, "url": url, "timeout_ms": int(timeout)},
            timeout=max(15.0, float(timeout) / 1000.0 + 5.0),
        )
        tab = (res or {}).get("tab") or {}
        if tab.get("url"):
            self._cached_url = str(tab["url"])

    def wait_for_timeout(self, ms: float) -> None:
        time.sleep(max(0.0, float(ms) / 1000.0))

    def wait_for_selector(self, selector: str, *, state: str = "attached", timeout: float = 15_000) -> Any:
        loc = self.locator(selector)
        loc.wait_for(state=state, timeout=timeout)
        return loc

    def wait_for_url(self, pattern: Any, *, timeout: float = 60_000) -> str:
        deadline = time.monotonic() + max(1.0, float(timeout) / 1000.0)
        while time.monotonic() < deadline:
            cur = self.url
            if isinstance(pattern, re.Pattern):
                if pattern.search(cur):
                    return cur
            elif callable(pattern):
                if pattern(cur):
                    return cur
            elif str(pattern) in cur:
                return cur
            time.sleep(0.5)
        raise TimeoutError(f"Timed out waiting for URL matching {pattern!r} (last URL: {self._cached_url})")

    def locator(self, selector: str) -> TwinBridgeLocator:
        return TwinBridgeLocator(self, selector)

    def scripting_action(self, action: str, args: dict[str, Any] | None = None, *, timeout: float = 30.0) -> Any:
        res = self.client.dispatch(
            "scripting.action",
            {"tabId": self.tab_id, "action": action, "args": args or {}},
            timeout=timeout,
        )
        return (res or {}).get("result")

    def set_indicator(
        self,
        status_text: str,
        *,
        mode: str = "active",
        service_name: str = "TWiN's Bridge",
    ) -> bool:
        try:
            self.client.dispatch(
                "indicator.set",
                {
                    "tabId": self.tab_id,
                    "serviceName": service_name,
                    "statusText": status_text,
                    "mode": mode,
                },
            )
            return True
        except Exception:
            return False

    def clear_indicator(self) -> bool:
        try:
            self.client.dispatch("indicator.clear", {"tabId": self.tab_id})
            return True
        except Exception:
            return False

    def is_responsive(self, *, timeout: float = 3.5) -> bool:
        if self._closed:
            return False
        return self.client.is_tab_responsive(self.tab_id, timeout=timeout)

    def evaluate(self, script_or_fn: str, arg: Any = None, *, timeout: float = 45.0) -> Any:
        expr = _js_call_expression(script_or_fn, arg)
        self._debugger_attached = True
        res = self.client.dispatch(
            "cdp.evaluate",
            {"tabId": self.tab_id, "expression": expr, "awaitPromise": True},
            timeout=timeout,
        )
        return (res or {}).get("value")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.client.dispatch("tabs.close", {"tabId": self.tab_id})
        except Exception:
            pass


class TwinBridgeContext:
    """Playwright BrowserContext-compatible wrapper backed by TWiN's Bridge."""

    def __init__(self, client: TwinBridgeClient) -> None:
        self.client = client

    @property
    def pages(self) -> list[TwinBridgePage]:
        res = self.client.dispatch("tabs.list", {})
        return [
            TwinBridgePage(self.client, int(t["id"]), initial_url=str(t.get("url") or ""))
            for t in (res or {}).get("tabs") or []
            if t.get("id")
        ]

    def new_page(self, url: str = "https://roshi.servers.local/") -> TwinBridgePage:
        tab, _ = self.client.ensure_tab(url, match_prefixes=["__never_reuse__"], activate=True)
        return TwinBridgePage(self.client, int(tab["id"]), initial_url=str(tab.get("url") or url))

    def cookies(self, urls: str | list[str] | None = None) -> list[dict[str, Any]]:
        url_list = [str(urls)] if isinstance(urls, str) else list(urls or [])
        domains: list[str] = []
        for u in url_list:
            parsed = urllib.parse.urlparse(u)
            host = (parsed.hostname or u).strip().lower()
            if host:
                domains.append(host)
                parts = host.split(".")
                if len(parts) >= 2:
                    domains.append(".".join(parts[-2:]))
        return self.client.get_cookies(urls=url_list or None, domains=list(dict.fromkeys(domains)) or None)
