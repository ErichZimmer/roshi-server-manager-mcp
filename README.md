<!-- mcp-name: io.github.RIAEvangelist/roshi-server-manager-mcp -->

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-server-manager-mcp/"><img src="assets/roshi-server-manager-mcp-header.png" alt="Roshi's Server Manager MCP — Local Control Plane, Hostname Router &amp; Keisaku Guardian" width="100%"></a>
</p>

<h1 align="center">Roshi's Server Manager MCP</h1>

<p align="center">
  <strong>100% Local Cross-Platform Server &amp; Port Manager, <code>roshi.&lt;service&gt;.local</code> HTTPS Router &amp; Keisaku Security Guardian</strong><br>
  Hermes · Antigravity · Claude Code · OpenAI Codex · VS Code / Copilot · Open MCP 2.x Server · Standalone CLI · Local REST + SSE Control Plane
</p>

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-server-manager-mcp/"><strong>Documentation Site</strong></a> ·
  <a href="https://riaevangelist.github.io/roshi-server-manager-mcp/security.html">Security &amp; Keisaku</a> ·
  <a href="https://riaevangelist.github.io/roshi-server-manager-mcp/ecosystem.html">Ecosystem &amp; Install</a> ·
  <a href="https://github.com/RIAEvangelist/roshi-server-manager-mcp"><strong>GitHub Repository</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.2.4-d4a853?style=flat-square" alt="Version 0.2.4">
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-38bdf8?style=flat-square&logo=python&logoColor=white" alt="Python >=3.10">
  <img src="https://img.shields.io/badge/MCP-2.x%20stdio%20%2B%20HTTP-0ea5e9?style=flat-square" alt="MCP 2.x stdio + HTTP">
  <img src="https://img.shields.io/badge/hosts-Hermes%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20VS%20Code-1e293b?style=flat-square" alt="Hermes | Antigravity | Claude | Codex | VS Code">
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-334155?style=flat-square" alt="Windows | macOS | Linux">
  <img src="https://img.shields.io/badge/license-MIT-22c55e?style=flat-square" alt="MIT License">
</p>

<p align="center">
  <strong>Directories &amp; Registries:</strong>
  <a href="https://pypi.org/project/roshi-server-manager-mcp/">PyPI</a> &nbsp;&middot;&nbsp;
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-server-manager-mcp">Official MCP Registry</a> &nbsp;&middot;&nbsp;
  <a href="https://github.com/RIAEvangelist/roshi-server-manager-mcp/releases"><strong>GitHub Releases</strong></a> ·
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-server-manager-mcp"><strong>Glama Directory</strong></a>
</p>

<p align="center">
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-server-manager-mcp">
    <img width="380" height="200" src="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-server-manager-mcp/badge" alt="Roshi's Server Manager MCP on Glama" />
  </a>
</p>

> **100% Local-First Software:** Installed and run locally on **your own machine, device, or private server** — never a cloud SaaS. All data, vaults, and credentials remain on hardware you control (defaults to `local_only`; optional Bearer-authenticated Intranet/LAN hosting is opt-in).

---

**Cross-platform (Windows, macOS, Linux) local server & port manager, `roshi.<service>.local` hostname router, exposure scanner, live network traffic monitor, behavioral threat detector, and Roshi's Keisaku warning & remediation guardian.**

Built with **first-class support for Hermes, OpenClaw, goose, Cline, Continue, VS Code / GitHub Copilot, Ollama / local open-source AI stacks, Antigravity, Codex, and Claude Code** — exposing standard `stdio` MCP (`bootstrap_mcp.py`), a standalone CLI (`roshi-servers`), and a local HTTPS REST + SSE API (`https://roshi.servers.local`) with zero vendor lock-in. Serves as the central **Local-Only / Intranet (LAN) Hosting control plane** for all 11 canonical Roshi MCPs: **Speech** (`https://roshi.speech.local`), **Model Manager** (`https://roshi.models.local`), **Agent Board** (`https://roshi.board.local`), **Recorder** (`https://roshi.recorder.local`), **Signal** (`https://roshi.signal.local`), **Google Chat** (`https://roshi.chat.local`), **Google Messages** (`https://roshi.messages.local`), **Server Manager** (`https://roshi.servers.local`), **Transcription** (`https://roshi.transcription.local`), **One Legal** (`https://roshi.onelegal.local`), and **Environment Manager** (`https://roshi.env.local`).

## What It Does

1. **Server & Port Management**
   - Register servers with custom **avatars/images** (14 built-in SVG emblems, auto-matched service icons, uploaded images, or custom URLs) and **blurbs** describing what each server does.
   - Start, stop, restart, tail logs, run TCP/HTTP health checks, auto-restart crashed servers, prevent port conflicts, and auto-allocate free ports.
   - One-click **Adopt & Register** for discovered running servers on your system.

2. **Cross-Platform Port Discovery & Exposure Audit**
   - Continuously discovers listening TCP & UDP ports and classifies every server as:
     - **`local_only`** — bound to loopback (`127.0.0.1` / `::1`, this computer only)
     - **`intranet`** — bound to a LAN interface or wildcard (`0.0.0.0` / `::`), reachable on your local network
     - **`exposed_internet`** — directly bound to a public IP, forwarded through your router via **UPnP IGD**, or tunneled out via **`cloudflared` / `ngrok` / `tailscale funnel` / `ssh -R` / `frpc` / `bore`**
   - Cross-platform OS firewall inspection across **Windows Firewall (`netsh`)**, **macOS Application Firewall (`socketfilterfw`) + PF**, and **Linux (`ufw`, `firewalld`, `nft`, `iptables`)**.

3. **Live Network Traffic (Local vs Intranet vs Internet)**
   - Live dashboard page showing loopback vs network throughput rates, an animated connection history sparkline, per-server & per-process Local/Intranet/Internet connection splits, and live active connections with asynchronous reverse-DNS lookups.

4. **Security & Threat Watch + Roshi's Keisaku (警策)**
   - Continuously watches for:
     - **C2 Beaconing** — periodic, low-jitter outbound callbacks to external IPs
     - **Reverse Shells & LOLBins** — shells/scripts (`powershell`, `cmd`, `bash`, `sh`, `nc`, `mshta`, `rundll32`, `osascript`, etc.) holding active internet sockets
     - **Known C2 / Backdoor / RAT / Crypto-Miner Ports & Threat-Intel IOCs** — classic C2/miner ports + optional cached Abuse.ch Feodo Tracker C2 IP blocklist
     - **Suspicious Temp/Staging Binaries** — processes running out of `/tmp`, `/dev/shm`, `AppData\Local\Temp`, etc. making network connections or opening ports
     - **Surprise / Unauthorized Listeners & Exposure Mismatches** — unregistered new LAN/internet listeners or registered servers exceeding their allowed exposure
     - **Exfiltration / Scan Fan-Out Bursts** — non-browser processes contacting many distinct external IPs/ports rapidly
   - When a threat fires, Roshi throws up a **blatant, always-on-top desktop Keisaku warning popup** (plus live dashboard banner and optional Roshi Speech MCP spoken alert) giving you three immediate choices:
     - **Strike with the Keisaku** — captures a full JSON forensic snapshot to `~/RoshiServers/forensics/`, terminates the offending process tree, and optionally blocks it via your OS firewall (elevation-aware across Windows/macOS/Linux).
     - **Let It Pass** — snoozes the alert for 30 minutes (configurable) while continuing to watch.
     - **Not a Threat** — adds a structured allowlist rule (pinned to executable SHA-256 when available) so it stops alerting.

> **Honest security note:** Roshi's Server Manager is a user-space cross-platform server & network guardian using behavioral heuristics, socket/process telemetry, and threat-intel indicators. It complements—rather than replaces—a kernel-level antivirus/EDR.

---

## Roshi's Keisaku Threat Guardian

<p align="center">
  <img src="assets/roshi-keisaku-guardian.png" alt="Roshi deflecting incoming crimson threat beacons off a glowing golden sanctuary dome with his hardwood Keisaku staff while calm sky-cyan local server lanterns orbit safely inside" width="100%" />
</p>

## Quick Start

### Windows (PowerShell)
```powershell
.\setup.ps1
.\.venv\Scripts\roshi-servers.exe dashboard
```

### macOS / Linux
```bash
chmod +x setup.sh && ./setup.sh
.venv/bin/roshi-servers dashboard
```

### Automatic Shared Local HTTPS (`roshi.*.local` & `*.localhost`)
Installing `roshi-server-manager-mcp` (via `setup.ps1`, `setup.sh`, or zero-touch MCP `bootstrap_mcp.py` on first launch) automatically runs the one-time **Shared Roshi Local HTTPS + Hostname Setup**:
- Generates a single reusable **Roshi Local Ecosystem Root CA** (`~/.roshi-server-manager-mcp/certs/roshi-local-ca.crt`) and multi-SAN leaf cert covering every `roshi.<service>.local` and `roshi.<service>.localhost` domain.
- Trusts the Root CA in your OS trust store (Windows Root Store, macOS Keychain, or Linux system/NSS store) and syncs all canonical `roshi.<service>.local` entries to your OS `hosts` file in one step (with graceful zero-admin `https://roshi.<service>.localhost/` fallback if you decline elevation).
- Terminates HTTPS on port `443` and routes all 11 canonical Roshi MCPs by `Host` header:
  - `https://roshi.speech.local/` (port 8765)
  - `https://roshi.models.local/` (port 8780)
  - `https://roshi.board.local/` (port 8785)
  - `https://roshi.recorder.local/` (port 8786)
  - `https://roshi.signal.local/` (port 8787)
  - `https://roshi.chat.local/` (port 8788)
  - `https://roshi.messages.local/` (port 8789)
  - `https://roshi.servers.local/` (port 8790)
  - `https://roshi.transcription.local/` (port 8791)
  - `https://roshi.onelegal.local/` (port 8794)
  - `https://roshi.env.local/` (port 8795)
- Re-run anytime via `roshi-servers setup`, `manage_local_https(action="setup", dry_run=False)`, or **Settings & Forensics → 1-Click HTTPS + `.local` Setup**.
- Canonical HTTPS dashboard URL: **`https://roshi.servers.local/`** (zero-admin alias: **`https://roshi.servers.localhost/`**).

### Local-Only by Default & Opt-In Intranet (LAN) Control Plane
- Every Roshi MCP defaults strictly to **`local_only`** (`127.0.0.1`). Any non-loopback LAN request to a `local_only` route is blocked at the reverse proxy with **HTTP `403 Forbidden`**, and public internet clients are blocked unless explicitly configured.
- Toggle any server or sibling Roshi MCP between `local_only` and `intranet` from:
  - **Dashboard**: One-click **Enable Intranet / Local Only** button on every server card (with live **Intranet Access Info**, LAN URLs, Bearer Auth badge, and Copy buttons) plus the **Server Manager Hosting & Intranet Access** panel.
  - **MCP Tools**: `set_server_exposure(server_id, exposure="intranet"|"local_only", require_auth=True, dry_run=False)` and `manage_hosting(action="status"|"enable_intranet"|"disable_intranet"|"rotate_token"|"start"|"stop")`.
  - **CLI**: `roshi-servers exposure <server_id> <local_only|intranet>` and `roshi-servers hosting <status|enable-intranet|disable-intranet|rotate-token|start|stop>`.
  - **HTTP API**: `POST /api/v1/servers/{server_id}/exposure` and `GET/POST /api/v1/hosting`.
- Enabling Intranet mode automatically pushes `POST /api/v1/hosting` to sibling Roshi MCPs, enforces mandatory Bearer token auth (auto-generated and stored with `0600` permissions in `~/.roshi-server-manager-mcp/settings.json`), and advertises the machine's primary private LAN IPv4 over mDNS for intranet-enabled `.local` hostnames while keeping loopback queries on `127.0.0.1`.

### Enable Always-On Login Autostart
- Via Dashboard: **Settings & Forensics → Enable OS Login Autostart**
- Via CLI: `roshi-servers daemon install-autostart` (installs Windows Startup launcher, macOS LaunchAgent, or Linux `systemd --user` unit)
- Via MCP: `manage_daemon(action="install_autostart")`

## Private Data Locations
- State DB, logs, settings, cached threat intel: `~/.roshi-server-manager-mcp/`
- Uploaded server avatars & Keisaku forensic snapshots: `~/RoshiServers/`
