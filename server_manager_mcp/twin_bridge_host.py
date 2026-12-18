"""Cross-platform OS-native Messaging Host (`com.twin.roshi_bridge`) for TWiN's Bridge.

Bridges browser extension stdin/stdout (4-byte little-endian length-prefixed JSON)
with Roshi Server Manager's authenticated loopback hub (`127.0.0.1:<port>/api/v1/twin-bridge/*`)
using 100% Python stdlib so any Python 3.10+ environment runs with zero extra packages.

SECURITY:
- Reads auth secret strictly from `<TWiN/Roshi-MCP>/shared/twin_bridge_auth.json`.
- Communicates solely over `127.0.0.1` (bypassing any system HTTP proxy).
- Never prints secrets, cookies, or diagnostic logs to stdout (which carries Native Messaging frames).
"""

from __future__ import annotations

import json
import os
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

MAX_MESSAGE_BYTES = 32 * 1024 * 1024
DEFAULT_SERVER_MANAGER_PORT = 8790


def get_twin_roshi_shared_dir() -> Path:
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
    shared = base / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    return shared


def get_auth_file_path() -> Path:
    return get_twin_roshi_shared_dir() / "twin_bridge_auth.json"


def _log_line(msg: str) -> None:
    try:
        log_dir = get_twin_roshi_shared_dir() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "twin_bridge_host.log"
        # Trim oversized log safely
        if log_file.is_file() and log_file.stat().st_size > 1_048_576:
            log_file.write_text("", encoding="utf-8")
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write(f"[{ts}] {msg}\n")
    except Exception:
        pass


def load_bridge_auth() -> dict[str, Any]:
    path = get_auth_file_path()
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except Exception:
            pass
    return {}


def _configure_binary_stdio() -> None:
    if sys.platform == "win32":
        import msvcrt

        for stream in (sys.stdin, sys.stdout):
            try:
                msvcrt.setmode(stream.fileno(), os.O_BINARY)
            except Exception:
                pass


def read_native_message(stream: Any) -> dict[str, Any] | None:
    """Read one 4-byte little-endian length-prefixed JSON message from `stream` (None on EOF)."""
    header = stream.read(4)
    if not header:
        return None
    if len(header) < 4:
        raise EOFError("Truncated Native Messaging 4-byte length header.")
    (length,) = struct.unpack("<I", header)
    if length == 0:
        return {}
    if length > MAX_MESSAGE_BYTES:
        raise ValueError(f"Native Messaging payload exceeds limit: {length} bytes.")

    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError("Unexpected EOF while reading Native Messaging payload.")
        chunks.append(chunk)
        remaining -= len(chunk)
    payload = b"".join(chunks).decode("utf-8")
    obj = json.loads(payload)
    return obj if isinstance(obj, dict) else {"value": obj}


def write_native_message(stream: Any, payload: dict[str, Any], lock: threading.Lock | None = None) -> None:
    """Write one 4-byte little-endian length-prefixed JSON frame safely."""
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    frame = struct.pack("<I", len(raw)) + raw
    if lock is not None:
        with lock:
            stream.write(frame)
            stream.flush()
    else:
        stream.write(frame)
        stream.flush()


def _detect_parent_browser_exe() -> str:
    """Best-effort inspect parent process executable path on Windows/macOS/Linux."""
    ppid = os.getppid()
    if not ppid or ppid <= 0:
        return ""
    try:
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(ppid))
            if handle:
                try:
                    buf_len = wintypes.DWORD(1024)
                    buf = ctypes.create_unicode_buffer(1024)
                    if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
                        return str(buf.value or "")
                finally:
                    kernel32.CloseHandle(handle)
        elif sys.platform.startswith("linux"):
            exe_link = Path(f"/proc/{ppid}/exe")
            if exe_link.exists():
                return str(exe_link.resolve())
            comm = Path(f"/proc/{ppid}/comm")
            if comm.is_file():
                return comm.read_text(encoding="utf-8", errors="ignore").strip()
        elif sys.platform == "darwin":
            import subprocess

            out = subprocess.check_output(["ps", "-p", str(ppid), "-o", "comm="], text=True, timeout=1.0)
            return out.strip()
    except Exception:
        pass
    return ""


def classify_browser(parent_exe: str, browser_hint: str = "", user_agent: str = "") -> str:
    low_exe = (parent_exe or "").lower()
    if "msedge" in low_exe or "microsoft edge" in low_exe:
        return "msedge"
    if "brave" in low_exe:
        return "brave"
    if "vivaldi" in low_exe:
        return "vivaldi"
    if "opera" in low_exe:
        return "opera"
    if "\\arc\\" in low_exe or "/arc.app/" in low_exe:
        return "arc"
    if "firefox" in low_exe:
        return "firefox"
    if "google\\chrome" in low_exe or "google/chrome" in low_exe or "google chrome" in low_exe:
        return "chrome"
    if "chromium" in low_exe:
        return "chromium"

    hint = (browser_hint or "").strip().lower()
    if hint in ("chrome", "msedge", "brave", "vivaldi", "opera", "arc", "chromium", "firefox"):
        return hint
    ua = (user_agent or "").lower()
    if "edg/" in ua:
        return "msedge"
    if "firefox/" in ua:
        return "firefox"
    if "opr/" in ua:
        return "opera"
    if "vivaldi" in ua:
        return "vivaldi"
    if "chrome/" in ua:
        return "chrome"
    return "chrome"


def _compact_controlled_tabs(tabs: Any) -> Any:
    if not isinstance(tabs, list):
        return tabs
    keep_keys = ("tabId", "mcpId", "serviceName", "statusText", "mode", "url", "title", "openedByBridge", "updatedAt")
    return [{k: item[k] for k in keep_keys if k in item} for item in tabs if isinstance(item, dict)]


class BridgeHostRunner:
    """Bidirectional Native Messaging <-> Server Manager loopback SSE relay."""

    def __init__(self, stdin_stream: Any = None, stdout_stream: Any = None) -> None:
        self.stdin_stream = stdin_stream or sys.stdin.buffer
        self.stdout_stream = stdout_stream or sys.stdout.buffer
        self._write_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self._parent_exe = _detect_parent_browser_exe()
        self._session_id = ""
        self._browser = "chrome"
        self._hello_payload: dict[str, Any] = {}
        self._sse_thread: threading.Thread | None = None
        self._origin_lock = threading.Lock()
        self._request_origin: dict[str, str] = {}

    def _base_url_and_token(self) -> tuple[str, str]:
        auth = load_bridge_auth()
        port = int(auth.get("port") or DEFAULT_SERVER_MANAGER_PORT)
        token = str(auth.get("token") or "")
        return f"http://127.0.0.1:{port}", token

    def _post_json(
        self,
        path: str,
        body: dict[str, Any],
        timeout: float = 4.0,
        *,
        base_url_override: str | None = None,
    ) -> dict[str, Any] | None:
        base_url, token = self._base_url_and_token()
        if base_url_override:
            base_url = base_url_override
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            f"{base_url}{path}",
            data=json.dumps(body, separators=(",", ":")).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                parsed = json.loads(raw) if raw.strip() else {}
                return parsed if isinstance(parsed, dict) else {}
        except Exception as exc:
            _log_line(f"POST {path} failed: {exc}")
            return None

    def _send_to_extension(self, payload: dict[str, Any]) -> None:
        try:
            write_native_message(self.stdout_stream, payload, self._write_lock)
        except Exception as exc:
            _log_line(f"Failed writing to browser stdout: {exc}")
            self._stop_event.set()

    def _ensure_sse_thread(self) -> None:
        if self._sse_thread is not None and self._sse_thread.is_alive():
            return
        self._sse_thread = threading.Thread(target=self._sse_loop, daemon=True, name="twin-bridge-sse")
        self._sse_thread.start()

    def _sse_loop(self) -> None:
        while not self._stop_event.is_set():
            if not self._session_id:
                self._stop_event.wait(0.25)
                continue
            base_url, token = self._base_url_and_token()
            qs = urllib.parse.urlencode({"session_id": self._session_id})
            url = f"{base_url}/api/v1/twin-bridge/stream?{qs}"
            headers = {"Accept": "text/event-stream"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with self._opener.open(req, timeout=30.0) as resp:
                    event_name = "message"
                    data_lines: list[str] = []
                    while not self._stop_event.is_set():
                        raw_line = resp.readline()
                        if not raw_line:
                            break
                        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                        if not line:
                            if data_lines:
                                joined = "\n".join(data_lines)
                                self._handle_sse_event(event_name, joined, source_base_url=base_url)
                            event_name = "message"
                            data_lines = []
                            cur_base, _ = self._base_url_and_token()
                            if cur_base != base_url:
                                _log_line(f"Server Manager port changed ({base_url} -> {cur_base}); reconnecting SSE.")
                                if self._hello_payload:
                                    self._post_json(
                                        "/api/v1/twin-bridge/register",
                                        self._hello_payload,
                                        timeout=2.0,
                                        base_url_override=cur_base,
                                    )
                                break
                            continue
                        if line.startswith(":"):
                            cur_base, _ = self._base_url_and_token()
                            if cur_base != base_url:
                                _log_line(f"Server Manager port changed ({base_url} -> {cur_base}) on keepalive; reconnecting SSE.")
                                if self._hello_payload:
                                    self._post_json(
                                        "/api/v1/twin-bridge/register",
                                        self._hello_payload,
                                        timeout=2.0,
                                        base_url_override=cur_base,
                                    )
                                break
                            continue
                        if line.startswith("event:"):
                            event_name = line[6:].strip()
                        elif line.startswith("data:"):
                            data_lines.append(line[5:].lstrip())
            except Exception as exc:
                _log_line(f"SSE reconnect after error: {exc}")
                # Re-register in case Server Manager restarted while browser stayed open
                reg_payload = dict(self._hello_payload or {})
                if self._session_id:
                    reg_payload["session_id"] = self._session_id
                if reg_payload:
                    reg = self._post_json("/api/v1/twin-bridge/register", reg_payload, timeout=2.0)
                    if isinstance(reg, dict) and reg.get("session_id"):
                        self._session_id = str(reg["session_id"])
                        self._hello_payload["session_id"] = self._session_id
                self._stop_event.wait(0.8)

    def _handle_sse_event(self, event_name: str, data_str: str, *, source_base_url: str = "") -> None:
        if event_name != "command" and not data_str.strip().startswith("{"):
            return
        try:
            payload = json.loads(data_str)
        except Exception:
            return
        if not isinstance(payload, dict):
            return
        if payload.get("request_id") and payload.get("action"):
            req_id = str(payload["request_id"])
            if source_base_url:
                with self._origin_lock:
                    if len(self._request_origin) > 200:
                        self._request_origin.clear()
                    self._request_origin[req_id] = source_base_url
            self._send_to_extension(
                {
                    "type": "command",
                    "request_id": req_id,
                    "action": payload["action"],
                    "params": payload.get("params") or {},
                }
            )

    def _handle_inbound_from_extension(self, msg: dict[str, Any]) -> None:
        mtype = str(msg.get("type") or "").strip().lower()

        if mtype == "hello":
            self._session_id = str(msg.get("session_id") or "")
            self._browser = classify_browser(
                self._parent_exe,
                str(msg.get("browser_hint") or ""),
                str(msg.get("user_agent") or ""),
            )
            enriched = dict(msg)
            if "controlled_tabs" in enriched:
                enriched["controlled_tabs"] = _compact_controlled_tabs(enriched.get("controlled_tabs"))
            enriched["browser"] = self._browser
            enriched["host_pid"] = os.getpid()
            self._hello_payload = enriched

            reg = self._post_json("/api/v1/twin-bridge/register", enriched, timeout=3.0)
            if isinstance(reg, dict) and reg.get("session_id"):
                self._session_id = str(reg["session_id"])
                self._hello_payload["session_id"] = self._session_id
            welcome: dict[str, Any] = {
                "type": "welcome",
                "browser": self._browser,
                "server_manager_connected": bool(reg and reg.get("ok")),
                "server_manager_url": (reg or {}).get("server_manager_url") or "https://roshi.servers.local",
                "discovered_profiles": (reg or {}).get("discovered_profiles") or [],
                "recommended_profile": (reg or {}).get("recommended_profile"),
            }
            self._send_to_extension(welcome)
            self._ensure_sse_thread()
            return

        if mtype == "state_update":
            enriched = dict(msg)
            if "controlled_tabs" in enriched:
                enriched["controlled_tabs"] = _compact_controlled_tabs(enriched.get("controlled_tabs"))
            enriched["browser"] = self._browser or classify_browser(self._parent_exe, str(msg.get("browser_hint") or ""))
            if not enriched.get("session_id") and self._session_id:
                enriched["session_id"] = self._session_id
            for k, v in enriched.items():
                if v not in ("", None) or k not in self._hello_payload:
                    self._hello_payload[k] = v
            if self._session_id:
                self._hello_payload["session_id"] = self._session_id
            self._post_json("/api/v1/twin-bridge/heartbeat", enriched, timeout=3.0)
            self._ensure_sse_thread()
            return

        if mtype == "reply":
            req_id = str(msg.get("request_id") or "")
            with self._origin_lock:
                origin_base = self._request_origin.pop(req_id, None)
            result_val = msg.get("result")
            if isinstance(result_val, dict) and "controlled_tabs" in result_val:
                result_val = dict(result_val)
                result_val["controlled_tabs"] = _compact_controlled_tabs(result_val.get("controlled_tabs"))
            self._post_json(
                "/api/v1/twin-bridge/reply",
                {
                    "session_id": self._session_id,
                    "request_id": req_id,
                    "ok": bool(msg.get("ok", True)),
                    "result": result_val,
                    "error": msg.get("error"),
                    "error_code": msg.get("error_code"),
                },
                timeout=5.0,
                base_url_override=origin_base,
            )
            return

        if mtype == "ping":
            self._send_to_extension({"type": "pong", "ts": time.time(), "browser": self._browser})

    def run(self) -> int:
        try:
            while not self._stop_event.is_set():
                msg = read_native_message(self.stdin_stream)
                if msg is None:
                    break
                if msg:
                    self._handle_inbound_from_extension(msg)
        except EOFError:
            pass
        except Exception as exc:
            _log_line(f"Native host read loop error: {exc}")
        finally:
            self._stop_event.set()
            if self._session_id:
                self._post_json(
                    "/api/v1/twin-bridge/unregister",
                    {"session_id": self._session_id},
                    timeout=0.75,
                )
        return 0


def main() -> int:
    _configure_binary_stdio()
    runner = BridgeHostRunner()
    return runner.run()


if __name__ == "__main__":
    raise SystemExit(main())
