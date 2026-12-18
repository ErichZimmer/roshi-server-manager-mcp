"""Self-contained zero-Node localhost Web Dashboard for Roshi's Server Manager."""

from __future__ import annotations

from .desktop_app import APP_NAME, CANONICAL_URL, render_app_install_widget

_RAW_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Roshi's Server Manager — Live Dashboard & Keisaku Watch</title>
  <link rel="icon" type="image/png" href="/assets/logo.png" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <style>
    :root {
      --bg: #08101c;
      --bg-elev: #0c1627;
      --card: #0f1b2e;
      --card2: #16243a;
      --border: #253650;
      --gold: #d4a853;
      --gold-soft: rgba(212, 168, 83, 0.22);
      --text: #e6eef8;
      --muted: #93a4bc;
      --accent: #38bdf8;
      --ok: #34d399;
      --warn: #f59e0b;
      --danger: #f87171;
      --purple: #a78bfa;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      flex-wrap: wrap;
      padding: 12px 24px;
      border-bottom: 1px solid var(--border);
      background: rgba(10, 18, 32, 0.94);
      position: sticky;
      top: 0;
      z-index: 20;
      backdrop-filter: blur(10px);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
      font-weight: 700;
      font-size: 16px;
    }
    .brand img { width: 32px; height: 32px; border-radius: 8px; }
    .brand small { display: block; font-size: 11px; font-weight: 500; color: var(--muted); }
    .dot {
      width: 10px; height: 10px; border-radius: 50%;
      background: var(--ok); box-shadow: 0 0 10px var(--ok);
      flex: none;
    }
    .dot.offline { background: var(--danger); box-shadow: 0 0 10px var(--danger); }
    .dot.warn { background: var(--warn); box-shadow: 0 0 10px var(--warn); }
    .header-actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }

    button, .btn {
      background: var(--card2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 7px 13px;
      cursor: pointer;
      font-size: 13px;
      font-weight: 600;
      font-family: inherit;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: border-color 0.15s ease, background 0.15s ease;
    }
    button:hover { border-color: var(--accent); background: #1c2e4a; }
    button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    button.primary { background: linear-gradient(135deg, #1d4ed8, #0284c7); border-color: #38bdf8; color: #fff; }
    button.primary:hover { filter: brightness(1.1); }
    button.gold { background: rgba(212, 168, 83, 0.18); border-color: var(--gold); color: #f6d992; }
    button.danger { background: rgba(220, 38, 38, 0.22); border-color: rgba(248, 113, 113, 0.65); color: #fecaca; }
    button.danger:hover { background: rgba(220, 38, 38, 0.36); border-color: var(--danger); }
    button.ok { background: rgba(16, 185, 129, 0.18); border-color: rgba(52, 211, 153, 0.55); color: #a7f3d0; }
    button.sm { padding: 4px 9px; font-size: 12px; border-radius: 6px; }

    /* Urgent Roshi Threat Banner */
    #threat-banner {
      display: none;
      background: linear-gradient(90deg, rgba(185, 28, 28, 0.92), rgba(124, 45, 18, 0.92));
      border-bottom: 2px solid var(--gold);
      padding: 12px 24px;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }
    #threat-banner.visible { display: flex; }
    .banner-text { display: flex; align-items: center; gap: 12px; font-size: 14px; font-weight: 600; }

    /* Tabs following Modern Web Guidance: single row, non-color underline via ::after */
    .tab-bar-wrap {
      background: var(--bg-elev);
      border-bottom: 1px solid var(--border);
      padding: 0 24px;
    }
    .tablist {
      max-width: 1400px;
      margin: 0 auto;
      display: flex;
      gap: 4px;
      overflow-x: auto;
      scrollbar-width: none;
    }
    .tablist::-webkit-scrollbar { display: none; }
    .tablist [role="tab"] {
      flex: none;
      position: relative;
      background: transparent;
      border: 0;
      border-radius: 0;
      color: var(--muted);
      padding: 12px 16px;
      font-size: 13.5px;
      font-weight: 600;
    }
    .tablist [role="tab"]:hover { color: var(--text); background: rgba(56, 189, 248, 0.06); }
    .tablist [role="tab"][aria-selected="true"] { color: var(--gold); }
    .tablist [role="tab"][aria-selected="true"]::after {
      content: "";
      position: absolute;
      inset: auto 8px 0;
      border-block-end: 3px solid var(--gold);
    }
    .tab-badge {
      background: var(--card2);
      border: 1px solid var(--border);
      color: var(--text);
      font-family: var(--mono);
      font-size: 11px;
      padding: 1px 7px;
      border-radius: 999px;
    }
    .tab-badge.alert { background: rgba(239, 68, 68, 0.25); border-color: var(--danger); color: #fecaca; }

    main { max-width: 1400px; margin: 0 auto; }
    /* Tab panels carry no padding/border themselves so hidden="until-found" renders cleanly */
    .panel-inner { padding: 20px 24px 48px; display: grid; gap: 18px; }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 12px;
    }
    .kpi {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px 16px;
    }
    .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
    .kpi-val { font-size: 24px; font-weight: 700; font-family: var(--mono); margin-top: 4px; }
    .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }

    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }
    .card-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 14px;
    }
    .card h2 {
      margin: 0;
      font-size: 13px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }

    /* Server Cards Gallery */
    .server-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(330px, 1fr));
      gap: 16px;
    }
    .server-card {
      background: linear-gradient(180deg, #112036, #0d1829);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 12px;
      transition: border-color 0.15s ease, transform 0.15s ease;
    }
    .server-card:hover { border-color: rgba(212, 168, 83, 0.55); transform: translateY(-1px); }
    .server-top { display: flex; gap: 14px; align-items: flex-start; }
    .server-avatar {
      width: 60px; height: 60px; border-radius: 14px;
      object-fit: cover; flex: none;
      border: 1px solid var(--border);
      background: #0a1423;
    }
    .server-meta { flex: 1; min-width: 0; }
    .server-title-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .server-name { font-size: 16px; font-weight: 700; color: var(--text); }
    .server-blurb { font-size: 13px; color: #b7c6db; margin-top: 4px; }
    .server-pills { display: flex; gap: 6px; flex-wrap: wrap; }
    .server-actions { display: flex; gap: 6px; flex-wrap: wrap; margin-top: auto; padding-top: 6px; border-top: 1px solid rgba(37, 54, 80, 0.6); }
    .intranet-box {
      background: rgba(245, 158, 11, 0.08);
      border: 1px solid rgba(245, 158, 11, 0.38);
      border-radius: 10px;
      padding: 10px 12px;
      display: grid;
      gap: 6px;
      font-size: 12px;
    }
    .intranet-box-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
      font-weight: 700;
      color: #fde68a;
      font-size: 11.5px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    .intranet-url-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      background: rgba(8, 16, 28, 0.72);
      border: 1px solid rgba(37, 54, 80, 0.85);
      border-radius: 7px;
      padding: 5px 8px;
      font-family: var(--mono);
      font-size: 11.5px;
      word-break: break-all;
    }
    .intranet-url-row a { color: var(--accent); text-decoration: none; }
    .intranet-url-row a:hover { text-decoration: underline; }
    .hosting-panel {
      display: grid;
      gap: 10px;
      background: linear-gradient(135deg, rgba(16, 29, 50, 0.92), rgba(11, 20, 36, 0.96));
      border: 1px solid rgba(212, 168, 83, 0.35);
    }
    .hosting-meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 10px;
      font-size: 12.5px;
    }
    .hosting-meta-item {
      background: #0a1424;
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 9px 12px;
      display: grid;
      gap: 4px;
    }
    .hosting-meta-label {
      font-size: 10.5px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }

    .pill {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-family: var(--mono);
      background: var(--card2);
      border: 1px solid var(--border);
      color: var(--text);
      white-space: nowrap;
    }
    .pill.local { color: var(--ok); border-color: rgba(52, 211, 153, 0.45); background: rgba(16, 185, 129, 0.12); }
    .pill.intranet { color: var(--warn); border-color: rgba(245, 158, 11, 0.5); background: rgba(245, 158, 11, 0.12); }
    .pill.internet { color: var(--danger); border-color: rgba(248, 113, 113, 0.6); background: rgba(239, 68, 68, 0.16); }
    .pill.accent { color: var(--accent); border-color: rgba(56, 189, 248, 0.45); }
    .pill.gold { color: var(--gold); border-color: rgba(212, 168, 83, 0.5); }
    .pill.muted { color: var(--muted); }

    /* Responsive Tables (Modern Web Guidance: sticky headers + container-type) */
    .table-wrapper {
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(520px, 70vh);
      container-type: inline-size;
      border: 1px solid var(--border);
      border-radius: 10px;
    }
    table { width: 100%; border-collapse: separate; border-spacing: 0; font-size: 13px; }
    thead { position: sticky; inset-block-start: 0; z-index: 2; }
    th {
      background: #132238;
      color: var(--muted);
      font-weight: 600;
      font-size: 11.5px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }
    td {
      padding: 9px 12px;
      border-bottom: 1px solid rgba(37, 54, 80, 0.65);
      vertical-align: top;
    }
    tbody tr:hover td { background: rgba(56, 189, 248, 0.05); }
    .mono { font-family: var(--mono); font-size: 12px; }
    .muted { color: var(--muted); }

    /* Traffic Split Bar */
    .split-bar {
      display: flex;
      height: 16px;
      border-radius: 999px;
      overflow: hidden;
      background: #0a1322;
      border: 1px solid var(--border);
      margin: 10px 0;
    }
    .split-local { background: var(--ok); transition: width 0.35s ease; }
    .split-intranet { background: var(--warn); transition: width 0.35s ease; }
    .split-internet { background: var(--danger); transition: width 0.35s ease; }
    .spark-wrap {
      width: 100%;
      height: 110px;
      background: #0a1322;
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 8px;
    }

    /* Filter Toolbar */
    .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    input[type="text"], input[type="number"], input[type="url"], input[type="search"], select, textarea {
      background: #0a1424;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 11px;
      font-size: 13px;
      font-family: inherit;
    }
    textarea { resize: vertical; min-height: 66px; }
    input:focus, select:focus, textarea:focus { outline: 2px solid var(--accent); border-color: var(--accent); }
    .filter-btn.active { border-color: var(--gold); color: var(--gold); background: var(--gold-soft); }

    /* Threat Cards */
    .threat-card {
      background: linear-gradient(180deg, rgba(35, 16, 26, 0.9), rgba(15, 23, 42, 0.95));
      border: 1px solid rgba(248, 113, 113, 0.5);
      border-left: 4px solid var(--danger);
      border-radius: 12px;
      padding: 16px;
      display: grid;
      gap: 10px;
    }
    .threat-card.resolved {
      background: var(--card2);
      border-color: var(--border);
      border-left-color: var(--ok);
      opacity: 0.85;
    }
    .threat-card.snoozed {
      border-left-color: var(--warn);
      border-color: rgba(245, 158, 11, 0.45);
    }

    /* Native Modal <dialog> (Modern Web Guidance) */
    dialog:modal {
      overscroll-behavior: contain;
      background: var(--card);
      color: var(--text);
      border: 1px solid var(--gold);
      border-radius: 16px;
      padding: 0;
      width: min(680px, 94vw);
      max-height: 88vh;
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.65);
    }
    dialog::backdrop {
      overflow: hidden;
      overscroll-behavior: contain;
      background: rgba(3, 8, 18, 0.78);
      backdrop-filter: blur(4px);
    }
    .dlg-head {
      padding: 16px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }
    .dlg-head h1 { margin: 0; font-size: 17px; color: var(--gold); }
    .dlg-body { padding: 18px 20px; overflow-y: auto; max-height: calc(88vh - 125px); display: grid; gap: 14px; }
    .dlg-foot {
      padding: 14px 20px;
      border-top: 1px solid var(--border);
      display: flex;
      justify-content: flex-end;
      gap: 8px;
      flex-wrap: wrap;
    }
    .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
    .field { display: flex; flex-direction: column; gap: 5px; }
    .field label { font-size: 12px; font-weight: 600; color: var(--muted); }
    .avatar-picker {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(84px, 1fr));
      gap: 9px;
    }
    .avatar-opt {
      padding: 7px 5px 6px;
      border-radius: 12px;
      border: 2px solid var(--border);
      background: linear-gradient(180deg, #0d192b, #08101c);
      cursor: pointer;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 5px;
      text-align: center;
      transition: border-color 0.15s ease, transform 0.15s ease, box-shadow 0.15s ease;
    }
    .avatar-opt:hover {
      border-color: var(--accent);
      transform: translateY(-1px);
      box-shadow: 0 4px 16px rgba(56, 189, 248, 0.2);
    }
    .avatar-opt img {
      width: 56px;
      height: 56px;
      border-radius: 10px;
      object-fit: cover;
      border: 1px solid rgba(255, 255, 255, 0.08);
    }
    .avatar-opt span {
      font-size: 10.5px;
      line-height: 1.15;
      color: var(--muted);
      font-weight: 600;
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .avatar-opt.selected {
      border-color: var(--gold);
      background: linear-gradient(180deg, rgba(212, 168, 83, 0.2), rgba(14, 24, 42, 0.95));
      box-shadow: 0 0 18px rgba(212, 168, 83, 0.32);
    }
    .avatar-opt.selected span { color: #f6d992; }

    /* Custom Zen-Cyber File Chooser (replaces raw browser input) */
    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border: 0;
    }
    .custom-avatar-bar {
      display: flex;
      align-items: center;
      gap: 14px;
      flex-wrap: wrap;
      padding: 12px 14px;
      margin-top: 8px;
      border-radius: 12px;
      border: 1px dashed rgba(212, 168, 83, 0.45);
      background: linear-gradient(135deg, rgba(16, 29, 50, 0.9), rgba(10, 18, 32, 0.95));
      transition: border-color 0.15s ease, background 0.15s ease;
    }
    .custom-avatar-bar.dragover {
      border-color: var(--accent);
      background: rgba(56, 189, 248, 0.12);
    }
    .avatar-preview-lg {
      width: 64px;
      height: 64px;
      border-radius: 13px;
      object-fit: cover;
      border: 2px solid var(--gold);
      background: #08101c;
      flex: none;
      box-shadow: 0 0 14px rgba(212, 168, 83, 0.25);
    }
    .custom-avatar-controls {
      flex: 1;
      min-width: 220px;
      display: grid;
      gap: 8px;
    }
    .chooser-row {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .chooser-status {
      font-size: 12px;
      color: var(--muted);
      font-family: var(--mono);
    }

    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
    .empty { color: var(--muted); font-size: 13px; padding: 14px 4px; }
    pre.log-box {
      background: #060c16;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      font-family: var(--mono);
      font-size: 12px;
      max-height: 360px;
      overflow: auto;
      white-space: pre-wrap;
      margin: 0;
    }
    .bw-profile-card {
      background: linear-gradient(180deg, #101b30, #0c1424);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px;
      display: grid;
      gap: 12px;
    }
    .bw-profile-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }
    .bw-window-card {
      background: #091220;
      border: 1px solid rgba(148, 163, 184, 0.22);
      border-radius: 12px;
      padding: 12px;
      display: grid;
      gap: 10px;
    }
    .bw-window-card.zombie {
      border-color: rgba(245, 158, 11, 0.55);
      background: linear-gradient(180deg, rgba(245, 158, 11, 0.08), #091220);
    }
    .bw-window-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
    }
    .bw-pill-row {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }
    .bw-tab-url {
      max-width: 440px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--muted);
    }
    .bw-loader {
      display: none;
      align-items: center;
      gap: 12px;
      padding: 12px 16px;
      border-radius: 12px;
      border: 1px solid rgba(212, 168, 83, 0.35);
      background: rgba(15, 29, 52, 0.85);
      font-size: 13px;
      color: #f6d992;
    }
    .bw-loader.visible { display: flex; }
    .bw-mokugyo-wrap {
      position: relative;
      width: 34px;
      height: 30px;
      flex: none;
    }
    .bw-mokugyo-wrap img.drum { width: 28px; height: 28px; object-fit: contain; }
    .bw-mokugyo-wrap img.mallet {
      position: absolute;
      right: -2px;
      top: -2px;
      width: 18px;
      height: 18px;
      transform-origin: bottom right;
      animation: bw-tap 0.75s ease-in-out infinite;
    }
    @keyframes bw-tap {
      0%, 100% { transform: rotate(12deg); }
      50% { transform: rotate(-20deg); }
    }
    .bw-result-banner {
      display: none;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding: 10px 14px;
      border-radius: 10px;
      border: 1px solid rgba(56, 189, 248, 0.4);
      background: rgba(56, 189, 248, 0.1);
      font-size: 12.5px;
    }
    .bw-result-banner.visible { display: flex; }
    @media (max-width: 768px) {
      .bw-tab-url { max-width: 210px; }
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <img src="/assets/logo.png" alt="Roshi's Server Manager logo" />
      <div>
        <span>Roshi's Server Manager</span>
        <small id="host-subtitle">Connecting to local guardian...</small>
      </div>
      <span id="live-dot" class="dot" title="Live SSE telemetry"></span>
    </div>
    <div class="header-actions">
      <span id="hosting-mode-pill" class="pill local" title="Server Manager hosting mode">LOCAL ONLY</span>
      <span id="os-notif-pill" class="pill muted" title="OS Notification / Do Not Disturb status">OS Alerts: checking...</span>
      <button type="button" class="ok sm" id="btn-toggle-keisaku" title="Click to turn Roshi's Watch (Keisaku) security alerts on or off — server management keeps working normally">警策 Keisaku: ON</button>
      <button type="button" class="primary" id="btn-open-register">+ Register Server</button>
      <button type="button" id="btn-rescan">Scan Ports Now</button>
      <button type="button" class="gold" id="btn-test-keisaku" title="Trigger a safe simulated Keisaku standalone warning + OS toast">Test Keisaku Alert</button>
    </div>
  </header>

  <div id="desktop-warn-banner" style="display:none;background:rgba(245,158,11,0.16);border-bottom:1px solid rgba(245,158,11,0.55);padding:10px 24px;font-size:13px;color:#fde68a;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">
    <span id="desktop-warn-msg"></span>
    <span class="mono" style="font-size:11.5px;background:#0a1322;padding:4px 8px;border-radius:6px;border:1px solid var(--border);color:var(--text);">roshi-servers daemon restart</span>
  </div>

  <div id="threat-banner" role="alert">
    <div class="banner-text">
      <span>警策 ROSHI'S WATCH:</span>
      <span id="threat-banner-msg">Active security alert detected!</span>
    </div>
    <div class="toolbar">
      <button type="button" class="gold sm" id="btn-banner-inspect">Inspect &amp; Judge with Keisaku</button>
      <button type="button" class="sm" id="btn-banner-disable-keisaku" title="Turn off Keisaku security alerts completely">Turn Off Keisaku</button>
    </div>
  </div>

  <div class="tab-bar-wrap">
    <div class="tablist" role="tablist" aria-label="Server Manager Sections">
      <button type="button" role="tab" id="tab-servers" aria-selected="true" data-panel="panel-servers">
        Servers <span class="tab-badge" id="badge-servers">0</span>
      </button>
      <button type="button" role="tab" id="tab-ports" aria-selected="false" data-panel="panel-ports">
        Ports & Exposure <span class="tab-badge" id="badge-ports">0</span>
      </button>
      <button type="button" role="tab" id="tab-traffic" aria-selected="false" data-panel="panel-traffic">
        Network Traffic <span class="tab-badge" id="badge-traffic">0</span>
      </button>
      <button type="button" role="tab" id="tab-security" aria-selected="false" data-panel="panel-security">
        Roshi's Watch (Keisaku) <span class="tab-badge" id="badge-alerts">0</span>
      </button>
      <button type="button" role="tab" id="tab-browser" aria-selected="false" data-panel="panel-browser">
        Browser Windows &amp; Tabs <span class="tab-badge" id="badge-browser">0</span>
      </button>
      <button type="button" role="tab" id="tab-settings" aria-selected="false" data-panel="panel-settings">
        Settings & Forensics
      </button>
    </div>
  </div>

  <main>
    <!-- PANEL 1: SERVERS -->
    <section id="panel-servers" role="tabpanel" aria-labelledby="tab-servers">
      <div class="panel-inner">
        <div class="kpi-grid">
          <div class="kpi">
            <div class="kpi-label">Registered Servers</div>
            <div class="kpi-val" id="kpi-reg">0</div>
            <div class="kpi-sub" id="kpi-reg-sub">0 running</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Local Only Ports</div>
            <div class="kpi-val" style="color:var(--ok)" id="kpi-local">0</div>
            <div class="kpi-sub">Loopback (this computer only)</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Intranet (LAN) Ports</div>
            <div class="kpi-val" style="color:var(--warn)" id="kpi-intranet">0</div>
            <div class="kpi-sub">Reachable on local network</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Exposed to Internet</div>
            <div class="kpi-val" style="color:var(--danger)" id="kpi-internet">0</div>
            <div class="kpi-sub">Public IP / UPnP / Tunnel</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Open Keisaku Alerts</div>
            <div class="kpi-val" style="color:var(--gold)" id="kpi-alerts">0</div>
            <div class="kpi-sub" id="kpi-alerts-sub">Threats awaiting judgment</div>
          </div>
        </div>

        <div class="card hosting-panel" id="self-hosting-card">
          <div class="card-header" style="margin-bottom:4px;">
            <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
              <h2>Server Manager Hosting &amp; Intranet Access</h2>
              <span id="self-hosting-badge" class="pill local">LOCAL ONLY</span>
              <span id="self-auth-badge" class="pill muted">Bearer Auth: Standby</span>
            </div>
            <div class="toolbar">
              <button type="button" class="gold sm" id="btn-toggle-self-hosting">Enable Intranet</button>
              <button type="button" class="sm" id="btn-rotate-self-token" style="display:none;">Rotate Bearer Token</button>
              <a class="btn sm" href="/api/v1/tls/ca.crt" download="roshi-local-ca.crt" style="text-decoration:none;">Download Roshi CA</a>
            </div>
          </div>
          <div class="hosting-meta-grid">
            <div class="hosting-meta-item">
              <span class="hosting-meta-label">Canonical HTTPS URL</span>
              <div class="mono"><a href="https://roshi.servers.local/" target="_blank" rel="noopener" style="color:var(--gold);font-weight:700;text-decoration:none;">https://roshi.servers.local/</a></div>
            </div>
            <div class="hosting-meta-item">
              <span class="hosting-meta-label">Private LAN IP(s)</span>
              <div class="mono" id="self-hosting-lan-ips">Detecting...</div>
            </div>
            <div class="hosting-meta-item">
              <span class="hosting-meta-label">Auth &amp; Token File</span>
              <div class="mono" id="self-hosting-token-info">Local loopback (no LAN exposure)</div>
            </div>
          </div>
          <div id="self-hosting-intranet-box" class="intranet-box" style="display:none;"></div>
          <div id="self-hosting-note" class="muted" style="font-size:12px;"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Registered Servers</h2>
            <div class="toolbar">
              <input type="search" id="server-search" placeholder="Filter servers by name, blurb, port..." aria-label="Filter registered servers" />
            </div>
          </div>
          <div id="registered-servers-grid" class="server-grid">
            <div class="empty">No registered servers yet. Click "+ Register Server" or adopt a discovered server below!</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Discovered Running Servers (Unregistered)</h2>
            <span class="muted" style="font-size:12px;">Click "Adopt & Register" to give any discovered server a custom avatar, blurb, and exposure policy.</span>
          </div>
          <div id="discovered-servers-grid" class="server-grid">
            <div class="empty">Scanning running listeners...</div>
          </div>
        </div>
      </div>
    </section>

    <!-- PANEL 2: PORTS & EXPOSURE -->
    <section id="panel-ports" role="tabpanel" aria-labelledby="tab-ports" hidden="until-found">
      <div class="panel-inner">
        <div class="grid-2">
          <div class="card">
            <div class="card-header"><h2>Host Interfaces & Firewall Posture</h2></div>
            <div id="host-network-summary" class="mono muted">Loading...</div>
          </div>
          <div class="card">
            <div class="card-header"><h2>Active Internet Tunnels & Router UPnP Forwards</h2></div>
            <div id="tunnels-upnp-summary" class="mono muted">Loading...</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>All Listening Ports & Running Servers</h2>
            <div class="toolbar">
              <input type="search" id="port-search" placeholder="Search port, process, command..." aria-label="Search open ports" />
              <button type="button" class="sm filter-btn active" data-exp-filter="all">All</button>
              <button type="button" class="sm filter-btn" data-exp-filter="exposed_internet">Exposed Internet</button>
              <button type="button" class="sm filter-btn" data-exp-filter="intranet">Intranet</button>
              <button type="button" class="sm filter-btn" data-exp-filter="local_only">Local Only</button>
            </div>
          </div>
          <div tabindex="0" role="region" aria-label="Listening ports table" class="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Port</th>
                  <th>Server / Process</th>
                  <th>Exposure</th>
                  <th>Bind & Firewall</th>
                  <th>Reasons & Command</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody id="ports-tbody"></tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- PANEL 3: NETWORK TRAFFIC -->
    <section id="panel-traffic" role="tabpanel" aria-labelledby="tab-traffic" hidden="until-found">
      <div class="panel-inner">
        <div class="card">
          <div class="card-header">
            <h2>Local vs Intranet vs Internet Traffic Breakdown</h2>
            <div class="toolbar">
              <span class="pill local" id="tr-local-pill">Local: 0</span>
              <span class="pill intranet" id="tr-lan-pill">Intranet: 0</span>
              <span class="pill internet" id="tr-net-pill">Internet: 0</span>
            </div>
          </div>
          <div class="split-bar" aria-label="Traffic scope distribution">
            <div class="split-local" id="bar-local" style="width:33%"></div>
            <div class="split-intranet" id="bar-intranet" style="width:33%"></div>
            <div class="split-internet" id="bar-internet" style="width:34%"></div>
          </div>
          <div class="kpi-grid" style="margin-top:12px;">
            <div class="kpi">
              <div class="kpi-label">Loopback (Local) Rate</div>
              <div class="kpi-val" style="color:var(--ok);font-size:18px;" id="rate-loopback">0 B/s</div>
            </div>
            <div class="kpi">
              <div class="kpi-label">Network Outbound (TX)</div>
              <div class="kpi-val" style="color:var(--warn);font-size:18px;" id="rate-tx">0 B/s</div>
            </div>
            <div class="kpi">
              <div class="kpi-label">Network Inbound (RX)</div>
              <div class="kpi-val" style="color:var(--accent);font-size:18px;" id="rate-rx">0 B/s</div>
            </div>
          </div>
          <div class="spark-wrap" style="margin-top:12px;">
            <svg id="traffic-spark" viewBox="0 0 600 90" width="100%" height="90" preserveAspectRatio="none"></svg>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Servers & Processes Sending Local vs Internet Traffic</h2>
            <div class="toolbar">
              <input type="search" id="traffic-search" placeholder="Filter process, server, remote IP..." aria-label="Filter network talkers" />
              <button type="button" class="sm filter-btn active" data-tr-filter="all">All</button>
              <button type="button" class="sm filter-btn" data-tr-filter="internet">Internet</button>
              <button type="button" class="sm filter-btn" data-tr-filter="intranet">Intranet</button>
              <button type="button" class="sm filter-btn" data-tr-filter="local">Local Only</button>
            </div>
          </div>
          <div tabindex="0" role="region" aria-label="Per-process traffic table" class="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Server / Process</th>
                  <th>Profile</th>
                  <th>Local</th>
                  <th>Intranet</th>
                  <th>Internet</th>
                  <th>Top Remote Endpoints</th>
                </tr>
              </thead>
              <tbody id="talkers-tbody"></tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header"><h2>Live Active Connections</h2></div>
          <div tabindex="0" role="region" aria-label="Live connections table" class="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Scope</th>
                  <th>Server / Process</th>
                  <th>Local</th>
                  <th>Remote</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody id="conns-tbody"></tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- PANEL 4: SECURITY & KEISAKU -->
    <section id="panel-security" role="tabpanel" aria-labelledby="tab-security" hidden="until-found">
      <div class="panel-inner">
        <div class="card">
          <div class="card-header">
            <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
              <h2>Roshi's Watch — Active Threat &amp; Anomaly Alerts</h2>
              <span id="keisaku-status-pill" class="pill local">ON</span>
            </div>
            <div class="toolbar">
              <button type="button" class="sm" id="btn-toggle-keisaku-2">Turn Off Keisaku</button>
              <button type="button" class="gold sm" id="btn-test-keisaku-2">Test Keisaku Popup</button>
              <button type="button" class="sm" id="btn-refresh-intel">Refresh C2 Threat Intel (Abuse.ch)</button>
            </div>
          </div>
          <div id="keisaku-off-banner" style="display:none;background:rgba(148,163,184,0.1);border:1px solid var(--border);border-radius:10px;padding:12px 14px;margin-bottom:12px;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">
            <div style="font-size:13px;color:var(--text);">
              <strong>Roshi's Watch (Keisaku) is turned off.</strong>
              <span class="muted">Server &amp; port management, local HTTPS (<span class="mono">roshi.*.local</span>), and traffic stats continue working normally with zero security alerts or popups.</span>
            </div>
            <button type="button" class="ok sm" id="btn-keisaku-resume">Turn Keisaku Back On</button>
          </div>
          <p class="muted" style="margin:0 0 12px;font-size:13px;">
            Continuously watches for periodic C2 beaconing, reverse shells &amp; LOLBin external sockets, known C2/miner ports &amp; IP IOCs, temp-directory binaries, unauthorized newly exposed listeners, and scan/exfiltration fan-out bursts.
            <span id="intel-meta" class="mono"></span>
          </p>
          <div id="alerts-list" style="display:grid;gap:12px;">
            <div class="empty">All is calm on the cushion. No threats detected.</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header"><h2>Trusted Allowlist Rules ("Not a Threat")</h2></div>
          <div tabindex="0" role="region" aria-label="Allowlist rules table" class="table-wrapper">
            <table>
              <thead>
                <tr><th>Label</th><th>Match Type</th><th>Value</th><th>Category</th><th>Action</th></tr>
              </thead>
              <tbody id="allowlist-tbody"></tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- PANEL 5: SETTINGS & FORENSICS -->
    <section id="panel-settings" role="tabpanel" aria-labelledby="tab-settings" hidden="until-found">
      <div class="panel-inner">
        <div class="grid-2">
          <div class="card">
            <div class="card-header"><h2>Guardian, Desktop Popups &amp; Roshi Speech Settings</h2></div>
            <div id="notif-health-box" style="background:#0a1322;border:1px solid var(--border);border-radius:10px;padding:10px 12px;margin-bottom:12px;font-size:12.5px;display:grid;gap:6px;">
              <div><strong>OS Notifications:</strong> <span id="set-os-notif-detail" class="muted">Checking...</span></div>
              <div><strong>Standalone App Browser:</strong> <span id="set-app-browser" class="mono muted">Checking...</span></div>
              <div><strong>Roshi Speech MCP:</strong> <span id="set-speech-status" class="muted">Checking...</span></div>
            </div>
            <form id="settings-form" style="display:grid;gap:10px;">
              <div style="background:rgba(212,168,83,0.08);border:1px solid rgba(212,168,83,0.38);border-radius:10px;padding:10px 12px;display:grid;gap:4px;">
                <label style="font-weight:700;color:var(--gold);"><input type="checkbox" id="set-keisaku-enabled" /> Enable Roshi's Watch (Keisaku) security monitoring &amp; alerts</label>
                <span class="muted" style="font-size:12px;padding-left:22px;">Uncheck this for a calm, alerts-free experience — server management, port discovery, and local HTTPS (<span class="mono">roshi.*.local</span>) keep working normally.</span>
              </div>
              <label><input type="checkbox" id="set-popup" /> Launch blatant desktop Keisaku warning + OS Toast (works even when dashboard tab is closed)</label>
              <div class="field">
                <label for="set-popup-mode">Desktop Warning Window Style</label>
                <select id="set-popup-mode">
                  <option value="standalone_browser">Standalone Native Browser App Window (Arcane-style, recommended)</option>
                  <option value="tkinter">Native OS Tkinter Topmost Window</option>
                  <option value="both">Both (Standalone Browser App + Tkinter)</option>
                  <option value="dashboard_only">Dashboard Modal Only (no standalone desktop window)</option>
                </select>
              </div>
              <div style="border-top:1px solid var(--border);padding-top:10px;display:grid;gap:8px;">
                <label style="font-weight:600;color:var(--gold);"><input type="checkbox" id="set-speech" /> Enable Audio / Spoken Alerts via Roshi Speech MCP</label>
                <div class="form-grid">
                  <div class="field">
                    <label for="set-speech-profile">Speech Engine Profile</label>
                    <select id="set-speech-profile">
                      <option value="fast">Fast (Kokoro-82M Neural ONNX)</option>
                      <option value="quality">Quality (Qwen3-TTS GPU)</option>
                      <option value="instant">Instant (OS Built-in TTS)</option>
                    </select>
                  </div>
                  <div class="field">
                    <label for="set-speech-chime">Alert Chime</label>
                    <select id="set-speech-chime">
                      <option value="alert">Alert Chime</option>
                      <option value="warning">Warning Chime</option>
                      <option value="attention">Attention Chime</option>
                      <option value="none">No Chime (voice only)</option>
                    </select>
                  </div>
                  <div class="field">
                    <label for="set-speech-voice">Voice Profile (optional)</label>
                    <input type="text" id="set-speech-voice" placeholder="e.g., kit or narrator" />
                  </div>
                </div>
                <div class="toolbar">
                  <label style="font-size:12.5px;"><input type="checkbox" id="set-speech-chime-only" /> Chime only (skip spoken words)</label>
                  <button type="button" class="gold sm" id="btn-test-speech">Test Roshi Speech Alert</button>
                </div>
              </div>
              <div style="border-top:1px solid var(--border);padding-top:10px;display:grid;gap:8px;">
                <label><input type="checkbox" id="set-upnp" /> Check router UPnP port forwarding for internet exposure</label>
                <label><input type="checkbox" id="set-fw" /> Check OS firewall posture (Windows / macOS / Linux)</label>
                <label><input type="checkbox" id="set-new-intranet" /> Alert on brand-new unregistered intranet listeners</label>
                <label><input type="checkbox" id="set-new-internet" /> Alert on brand-new unregistered internet listeners</label>
              </div>
              <div class="form-grid">
                <div class="field">
                  <label for="set-interval">Scan interval (seconds)</label>
                  <input type="number" id="set-interval" min="2" max="60" step="1" value="4" />
                </div>
                <div class="field">
                  <label for="set-snooze">Default "Let It Pass" snooze (minutes)</label>
                  <input type="number" id="set-snooze" min="1" max="1440" value="30" />
                </div>
              </div>
              <div class="toolbar" style="margin-top:6px;">
                <button type="submit" class="primary">Save Settings</button>
                <button type="button" id="btn-install-autostart">Enable OS Login Autostart</button>
                <button type="button" id="btn-remove-autostart">Remove Autostart</button>
              </div>
            </form>
          </div>

          <div class="card">
            <div class="card-header">
              <h2>Local Hostnames &amp; Shared Roshi HTTPS (roshi.*.local)</h2>
              <div class="toolbar">
                <button type="button" class="gold sm" id="btn-install-setup">1-Click HTTPS + .local Setup</button>
                <button type="button" class="sm" id="btn-reconcile-certs">Hot-Reload Certs &amp; mDNS</button>
                <button type="button" class="sm" id="btn-trust-ca">Trust CA Only</button>
                <a class="btn sm" href="/api/v1/tls/ca.crt" download="roshi-local-ca.crt" style="text-decoration:none;">Download CA .crt</a>
                <button type="button" class="sm" id="btn-sync-hosts">Sync Hosts File</button>
                <a class="btn sm" href="https://roshi.certs.local/" target="_blank" rel="noopener" style="text-decoration:none;border-color:rgba(212,168,83,0.45);color:var(--gold);">Open Cert Manager ↗</a>
              </div>
            </div>
            <div id="tls-summary" class="mono muted" style="font-size:12px;margin-bottom:6px;"></div>
            <div id="hostnames-summary" class="mono muted" style="font-size:12px;margin-bottom:10px;"></div>
            <div tabindex="0" role="region" aria-label="Local hostnames table" class="table-wrapper" style="max-block-size:220px;">
              <table>
                <thead><tr><th>Local Hostname</th><th>Zero-Config Alias</th><th>Port</th></tr></thead>
                <tbody id="hostnames-tbody"></tbody>
              </table>
            </div>
          </div>

          <div class="card">
            <div class="card-header"><h2>Recent Guardian Events</h2></div>
            <div id="events-list" class="mono" style="max-height:320px;overflow:auto;font-size:12px;"></div>
          </div>
        </div>

        <div class="card">
          <div class="card-header"><h2>Captured Keisaku Forensic Snapshots</h2></div>
          <div tabindex="0" role="region" aria-label="Forensic snapshots table" class="table-wrapper">
            <table>
              <thead>
                <tr><th>Time</th><th>Process (PID)</th><th>Action</th><th>Alert</th><th>Snapshot File</th></tr>
              </thead>
              <tbody id="forensics-tbody"></tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- PANEL 6: BROWSER WINDOWS & TABS (TWIN'S BRIDGE) -->
    <section id="panel-browser" role="tabpanel" aria-labelledby="tab-browser" hidden="until-found">
      <div class="panel-inner">
        <div class="kpi-grid">
          <div class="kpi">
            <div class="kpi-label">Paired Bridge Profiles</div>
            <div class="kpi-val" id="kpi-bw-profiles">0</div>
            <div class="kpi-sub" id="kpi-bw-profiles-sub">0 streaming live</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Open Windows</div>
            <div class="kpi-val" id="kpi-bw-windows">0</div>
            <div class="kpi-sub">Normal &amp; popup windows</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Visible Tabs</div>
            <div class="kpi-val" id="kpi-bw-tabs">0</div>
            <div class="kpi-sub" id="kpi-bw-blocked-sub">Domain Blocklist enforced</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Duplicate Tabs</div>
            <div class="kpi-val" id="kpi-bw-dups" style="color:var(--warn);">0</div>
            <div class="kpi-sub">Extra matching URLs</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Zombie Windows</div>
            <div class="kpi-val" id="kpi-bw-zombies" style="color:var(--gold);">0</div>
            <div class="kpi-sub">Idle roshi.servers.local / blank</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Browser Window &amp; Tab Hygiene</h2>
            <span class="pill local">TWiN's Bridge Multi-Profile Control</span>
          </div>
          <div class="toolbar">
            <select id="bw-profile-select" aria-label="Filter by browser profile" style="min-width:210px;">
              <option value="all">All Connected Profiles</option>
            </select>
            <input type="search" id="bw-search" placeholder="Filter tabs by title, URL, service, or window ID..." style="flex:1;min-width:220px;" />
            <label style="display:inline-flex;align-items:center;gap:5px;font-size:12px;color:var(--muted);">
              <input type="checkbox" id="bw-opt-strip-hash" checked /> Strip #hash
            </label>
            <label style="display:inline-flex;align-items:center;gap:5px;font-size:12px;color:var(--muted);">
              <input type="checkbox" id="bw-opt-keep-pinned" checked /> Keep pinned
            </label>
            <label style="display:inline-flex;align-items:center;gap:5px;font-size:12px;color:var(--muted);">
              <input type="checkbox" id="bw-opt-keep-ctrl" checked /> Keep agent-controlled
            </label>
          </div>
          <div class="toolbar" style="margin-top:10px;">
            <button type="button" id="btn-bw-refresh">Refresh Windows &amp; Tabs</button>
            <button type="button" id="btn-bw-preview">Preview Cleanup (Dry Run)</button>
            <button type="button" class="ok" id="btn-bw-dedupe">Deduplicate Tabs</button>
            <button type="button" class="gold" id="btn-bw-zombies">Close Zombie Windows</button>
            <button type="button" class="primary" id="btn-bw-sweep">Full Hygiene Sweep</button>
          </div>
          <div id="bw-loader" class="bw-loader" style="margin-top:12px;" role="status" aria-live="polite">
            <div class="bw-mokugyo-wrap">
              <img src="/assets/mokugyo.png" alt="Mokugyo" class="drum" />
              <img src="/assets/mokugyo-mallet.png" alt="" class="mallet" />
            </div>
            <span id="bw-loader-msg">Inspecting open windows &amp; tabs across paired Bridge profiles...</span>
          </div>
          <div id="bw-action-result" class="bw-result-banner" style="margin-top:12px;">
            <span id="bw-action-result-msg"></span>
            <button type="button" class="sm" id="btn-bw-dismiss-result">Dismiss</button>
          </div>
        </div>

        <div id="bw-profiles-container" style="display:grid;gap:14px;">
          <div class="card"><div class="empty">Open this tab or click "Refresh Windows &amp; Tabs" to inspect paired TWiN's Bridge windows cleanly.</div></div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Offline / Idle Paired Browser Profiles</h2>
            <span class="pill muted" id="bw-disconnected-count">0</span>
          </div>
          <div id="bw-disconnected-container" class="empty">None detected.</div>
        </div>
      </div>
    </section>
  </main>

  <!-- NATIVE MODAL: REGISTER / EDIT SERVER -->
  <dialog id="dlg-register" aria-labelledby="dlg-reg-title" closedby="any">
    <div class="dlg-head">
      <h1 id="dlg-reg-title">Register Server</h1>
      <button type="button" class="sm" id="btn-close-reg" aria-label="Close dialog">✕</button>
    </div>
    <form id="register-form">
      <div class="dlg-body">
        <input type="hidden" id="f-server-id" />
        <div class="form-grid">
          <div class="field">
            <label for="f-name">Server Name *</label>
            <input type="text" id="f-name" required autofocus placeholder="e.g., Roshi Notes API" />
          </div>
          <div class="field">
            <label for="f-category">Category</label>
            <select id="f-category">
              <option value="web">Web App</option>
              <option value="api">API Gateway</option>
              <option value="ai">AI / Model</option>
              <option value="database">Database</option>
              <option value="cache">Cache / Queue</option>
              <option value="mcp">MCP Service</option>
              <option value="media">Media / Audio</option>
              <option value="network">Network / Tunnel</option>
              <option value="dev">Dev Tool</option>
              <option value="security">Security</option>
            </select>
          </div>
        </div>
        <div class="field">
          <label for="f-hostname">Local Hostname (e.g. roshi.speech.local — auto-generated if blank)</label>
          <input type="text" id="f-hostname" placeholder="roshi.myservice.local" />
        </div>
        <div class="field">
          <label for="f-blurb">Blurb (what does this server do?)</label>
          <textarea id="f-blurb" placeholder="Short human-friendly description shown on the server card..."></textarea>
        </div>
        <div class="form-grid">
          <div class="field">
            <label for="f-port">Primary Port</label>
            <div style="display:flex;gap:6px;">
              <input type="number" id="f-port" min="1" max="65535" placeholder="e.g., 8100" style="flex:1;" />
              <button type="button" class="sm" id="btn-pick-port">Auto Port</button>
            </div>
          </div>
          <div class="field">
            <label for="f-bind">Bind Host</label>
            <input type="text" id="f-bind" value="127.0.0.1" placeholder="127.0.0.1 or 0.0.0.0" />
          </div>
          <div class="field">
            <label for="f-exposure">Expected Exposure</label>
            <select id="f-exposure">
              <option value="local_only">Local Only (this computer)</option>
              <option value="intranet">Intranet (LAN)</option>
              <option value="exposed_internet">Exposed to Internet</option>
            </select>
          </div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label for="f-cmd">Launch Command (optional for external servers)</label>
            <input type="text" id="f-cmd" placeholder="e.g., python -m http.server 8100" />
          </div>
          <div class="field">
            <label for="f-cwd">Working Directory</label>
            <input type="text" id="f-cwd" placeholder="Optional path" />
          </div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label for="f-health">Health Check URL (optional)</label>
            <input type="url" id="f-health" placeholder="https://roshi.myservice.local/api/v1/health" />
          </div>
          <div class="field">
            <label for="f-tags">Tags (comma separated)</label>
            <input type="text" id="f-tags" placeholder="prod, local, python" />
          </div>
        </div>
        <div style="display:flex;gap:16px;flex-wrap:wrap;">
          <label><input type="checkbox" id="f-autostart" /> Auto-start with daemon</label>
          <label><input type="checkbox" id="f-autorestart" /> Auto-restart on crash</label>
        </div>
        <div class="field">
          <label>Zen-Cyber Server Avatar (choose a preset or upload / link your own)</label>
          <div id="avatar-picker" class="avatar-picker"></div>
          <div id="avatar-dropzone" class="custom-avatar-bar">
            <img id="f-avatar-preview" class="avatar-preview-lg" src="/api/v1/avatars/preset/zen-lantern.png" alt="Selected server avatar preview" />
            <div class="custom-avatar-controls">
              <div class="chooser-row">
                <input type="file" id="f-avatar-upload" class="sr-only" accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml" />
                <button type="button" class="gold sm" id="btn-choose-avatar-file">Choose Custom Image…</button>
                <span id="f-avatar-status" class="chooser-status">Preset: Zen Lantern (or drop an image here)</span>
              </div>
              <input type="url" id="f-avatar-url" placeholder="Or paste custom image URL (https://...)" aria-label="Custom image URL" />
            </div>
          </div>
          <input type="hidden" id="f-avatar-kind" value="preset" />
          <input type="hidden" id="f-avatar-value" value="zen-lantern" />
        </div>
      </div>
      <div class="dlg-foot">
        <button type="button" id="btn-cancel-reg">Cancel</button>
        <button type="submit" class="primary">Save Server</button>
      </div>
    </form>
  </dialog>

  <!-- NATIVE MODAL: ROSHI'S KEISAKU ALERT -->
  <dialog id="dlg-keisaku" aria-labelledby="dlg-kei-title">
    <div class="dlg-head" style="background:linear-gradient(90deg,rgba(185,28,28,0.35),rgba(124,45,18,0.28));">
      <div style="display:flex;align-items:center;gap:12px;">
        <img src="/assets/logo.png" alt="" style="width:42px;height:42px;border-radius:10px;border:1px solid var(--gold);" />
        <div>
          <div style="font-size:11px;font-weight:700;color:var(--gold);letter-spacing:0.08em;">警策 · ROSHI'S KEISAKU WARNING</div>
          <h1 id="dlg-kei-title" style="color:#fff;margin-top:2px;">Suspicious Activity Detected</h1>
        </div>
      </div>
      <button type="button" class="sm" id="btn-close-kei" aria-label="Close warning">✕</button>
    </div>
    <div class="dlg-body">
      <div id="dlg-kei-pills" class="toolbar"></div>
      <div id="dlg-kei-summary" style="font-size:14px;color:#e6eef8;background:#101c30;border:1px solid var(--border);border-radius:10px;padding:12px;"></div>
      <div id="dlg-kei-facts" class="mono muted" style="font-size:12px;background:#0a1322;border:1px solid var(--border);border-radius:10px;padding:10px;display:grid;gap:4px;"></div>
      <div style="color:var(--gold);font-style:italic;font-size:13px;">
        &ldquo;When a monk nods off on the cushion, the keisaku wakes them up. What is your judgment?&rdquo;
      </div>
      <label style="font-size:13px;color:var(--text);">
        <input type="checkbox" id="dlg-kei-fw" /> Also block offender via OS Firewall on Strike (Windows / macOS / Linux)
      </label>
    </div>
    <div class="dlg-foot" style="justify-content:space-between;flex-wrap:wrap;gap:8px;">
      <div class="toolbar">
        <button type="button" class="danger" id="btn-kei-strike">STRIKE WITH KEISAKU (Kill + Forensics)</button>
        <button type="button" class="sm" id="btn-kei-disable-all" title="Turn off Keisaku security alerts completely">Turn Off Keisaku</button>
      </div>
      <div class="toolbar">
        <button type="button" id="btn-kei-pass" autofocus>Let It Pass (Snooze)</button>
        <button type="button" class="ok" id="btn-kei-trust">Not a Threat (Allowlist)</button>
      </div>
    </div>
  </dialog>

  <!-- NATIVE MODAL: LOGS VIEWER -->
  <dialog id="dlg-logs" aria-labelledby="dlg-logs-title" closedby="any">
    <div class="dlg-head">
      <h1 id="dlg-logs-title">Server Logs</h1>
      <button type="button" class="sm" id="btn-close-logs" aria-label="Close logs">✕</button>
    </div>
    <div class="dlg-body">
      <div class="mono muted" id="dlg-logs-path"></div>
      <pre class="log-box" id="dlg-logs-content">Loading...</pre>
    </div>
    <div class="dlg-foot">
      <button type="button" id="btn-ok-logs" autofocus>Close</button>
    </div>
  </dialog>

  <script>
    const state = {
      data: null,
      presets: [],
      expFilter: 'all',
      trFilter: 'all',
      seenAlertIds: new Set(),
      activeKeisakuAlertId: null,
      browserWindows: null,
      bwProfileFilter: 'all',
      bwSearch: '',
      bwLoading: false,
      bwAutoLoadedOnce: false,
    };

    const $ = (id) => document.getElementById(id);
    const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const fmtBytes = (bps) => {
      const n = Number(bps || 0);
      if (n < 1024) return `${n.toFixed(0)} B/s`;
      if (n < 1048576) return `${(n / 1024).toFixed(1)} KB/s`;
      return `${(n / 1048576).toFixed(2)} MB/s`;
    };
    const fmtTime = (ts) => ts ? new Date(ts * 1000).toLocaleTimeString() : '-';

    function expPill(exp) {
      if (exp === 'exposed_internet') return `<span class="pill internet">EXPOSED INTERNET</span>`;
      if (exp === 'intranet') return `<span class="pill intranet">INTRANET (LAN)</span>`;
      if (exp === 'local_only') return `<span class="pill local">LOCAL ONLY</span>`;
      return `<span class="pill muted">${esc(exp || 'offline')}</span>`;
    }

    async function api(path, opts = {}) {
      const savedToken = sessionStorage.getItem('rsm_bearer_token') || '';
      const authHeaders = savedToken ? { Authorization: `Bearer ${savedToken}` } : {};
      const res = await fetch(path, {
        headers: { 'Content-Type': 'application/json', ...authHeaders, ...(opts.headers || {}) },
        ...opts,
      });
      const json = await res.json().catch(() => ({}));
      if (res.status === 401 && !opts._retriedAuth) {
        const entered = prompt('Roshi Server Manager Intranet Bearer Token required:');
        if (entered && entered.trim()) {
          sessionStorage.setItem('rsm_bearer_token', entered.trim());
          return api(path, { ...opts, _retriedAuth: true });
        }
      }
      if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
      return json;
    }

    function policyPill(exp) {
      if (exp === 'exposed_internet') return `<span class="pill internet" title="Configured exposure policy">Policy: Internet</span>`;
      if (exp === 'intranet') return `<span class="pill intranet" title="Configured exposure policy">Policy: Intranet (LAN)</span>`;
      return `<span class="pill local" title="Configured exposure policy">Policy: Local Only</span>`;
    }

    window.copyText = async (text, btn) => {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          const ta = document.createElement('textarea');
          ta.value = text;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand('copy');
          ta.remove();
        }
        if (btn) {
          const prev = btn.textContent;
          btn.textContent = 'Copied!';
          setTimeout(() => { btn.textContent = prev; }, 1400);
        }
      } catch (e) {
        alert(`Copy failed: ${e.message}`);
      }
    };

    // Tabs
    const tabs = [...document.querySelectorAll('[role="tab"]')];
    const panels = [...document.querySelectorAll('[role="tabpanel"]')];
    function selectTab(tab) {
      for (const t of tabs) {
        const active = t === tab;
        t.setAttribute('aria-selected', String(active));
        const p = $(t.dataset.panel);
        if (p) {
          if (active) p.removeAttribute('hidden');
          else p.setAttribute('hidden', 'until-found');
        }
      }
      if (tab && tab.id === 'tab-browser' && !state.bwLoading && !state.browserWindows) {
        void refreshBrowserWindows();
      }
    }
    tabs.forEach((t) => t.addEventListener('click', () => selectTab(t)));
    panels.forEach((p) => p.addEventListener('beforematch', () => {
      const t = tabs.find((x) => x.dataset.panel === p.id);
      if (t) selectTab(t);
    }));

    // Light dismiss fallback for browsers without closedby
    if (!('closedBy' in HTMLDialogElement.prototype)) {
      const outside = (e, d) => {
        const r = d.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      for (const d of document.querySelectorAll('dialog[closedby="any"]')) {
        let downOut = false;
        d.addEventListener('pointerdown', (e) => { downOut = outside(e, d); });
        d.addEventListener('pointerup', (e) => { if (downOut && outside(e, d)) d.close(); });
      }
    }

    // Load avatar presets
    async function loadPresets() {
      const res = await api('/api/v1/avatars/presets');
      state.presets = res.presets || [];
      renderAvatarPicker();
    }

    function updateAvatarPreview(customLabel = '') {
      const kind = $('f-avatar-kind').value || 'preset';
      const val = $('f-avatar-value').value || 'zen-lantern';
      const urlInput = $('f-avatar-url').value.trim();
      const preview = $('f-avatar-preview');
      const status = $('f-avatar-status');
      if (urlInput) {
        preview.src = urlInput;
        status.textContent = 'Custom URL image';
        return;
      }
      if (kind === 'file' && val) {
        preview.src = `/api/v1/avatars/file/${encodeURIComponent(val)}`;
        status.textContent = customLabel || `Uploaded: ${val}`;
        return;
      }
      const preset = state.presets.find((p) => p.preset_id === val) || state.presets[0];
      if (preset) {
        preview.src = preset.url;
        status.textContent = customLabel || `Preset: ${preset.label} (or drop an image here)`;
      }
    }

    function renderAvatarPicker() {
      const curKind = $('f-avatar-kind').value;
      const curVal = $('f-avatar-value').value;
      $('avatar-picker').innerHTML = state.presets.map((p) => `
        <button type="button" class="avatar-opt ${curKind === 'preset' && curVal === p.preset_id && !$('f-avatar-url').value.trim() ? 'selected' : ''}"
          data-preset="${esc(p.preset_id)}" title="${esc(p.label)}">
          <img src="${esc(p.url)}" alt="${esc(p.label)}" />
          <span>${esc(p.label)}</span>
        </button>
      `).join('');
      $('avatar-picker').querySelectorAll('.avatar-opt').forEach((btn) => {
        btn.addEventListener('click', () => {
          $('f-avatar-kind').value = 'preset';
          $('f-avatar-value').value = btn.dataset.preset;
          $('f-avatar-url').value = '';
          renderAvatarPicker();
          updateAvatarPreview();
        });
      });
      updateAvatarPreview();
    }

    // Render full state
    function renderAll(d) {
      state.data = d;
      const servers = d.servers || [];
      const scan = d.scan || {};
      const listeners = scan.listeners || [];
      const counts = scan.counts || {};
      const traffic = d.traffic || {};
      const alerts = d.alerts || [];
      const openAlerts = alerts.filter((a) => a.status === 'open');
      const cfg = d.config || {};
      const keisakuOn = cfg.keisaku_enabled !== false;

      $('host-subtitle').textContent = `${d.host || 'localhost'} · ${d.os || ''} · Firewall: ${(scan.firewall && scan.firewall.backend) || 'n/a'} · Updated ${fmtTime(scan.scanned_at)}`;
      $('badge-servers').textContent = servers.length;
      $('badge-ports').textContent = counts.total || 0;
      $('badge-traffic').textContent = traffic.total_connections || 0;
      const tb = d.twin_bridge || {};
      $('badge-browser').textContent = state.browserWindows
        ? (state.browserWindows.summary?.total_tabs ?? 0)
        : (tb.active_session_count || 0);
      $('badge-alerts').textContent = keisakuOn ? openAlerts.length : 'OFF';
      $('badge-alerts').classList.toggle('alert', keisakuOn && openAlerts.length > 0);

      $('kpi-reg').textContent = servers.length;
      const runningCount = servers.filter((s) => s.status === 'running' || s.status === 'running_external').length;
      $('kpi-reg-sub').textContent = `${runningCount} active`;
      $('kpi-local').textContent = counts.local_only || 0;
      $('kpi-intranet').textContent = counts.intranet || 0;
      $('kpi-internet').textContent = counts.exposed_internet || 0;
      $('kpi-alerts').textContent = keisakuOn ? openAlerts.length : 'OFF';
      $('kpi-alerts').style.color = keisakuOn ? 'var(--gold)' : 'var(--muted)';
      $('kpi-alerts-sub').textContent = keisakuOn ? 'Threats awaiting judgment' : 'Security watch turned off';

      // Header & Security tab 1-click Keisaku toggle buttons
      const hdrKeiBtn = $('btn-toggle-keisaku');
      hdrKeiBtn.textContent = keisakuOn ? '警策 Keisaku: ON' : 'Keisaku: OFF';
      hdrKeiBtn.className = keisakuOn ? 'ok sm' : 'sm';
      hdrKeiBtn.title = keisakuOn
        ? 'Roshi Watch (Keisaku) is ON — click to turn off security alerts & popups'
        : 'Roshi Watch (Keisaku) is OFF — click to turn security monitoring back on';

      const secKeiBtn = $('btn-toggle-keisaku-2');
      secKeiBtn.textContent = keisakuOn ? 'Turn Off Keisaku' : 'Turn On Keisaku';
      secKeiBtn.className = keisakuOn ? 'sm' : 'ok sm';

      const keiPill = $('keisaku-status-pill');
      keiPill.className = keisakuOn ? 'pill local' : 'pill muted';
      keiPill.textContent = keisakuOn ? 'ON' : 'OFF';

      $('keisaku-off-banner').style.display = keisakuOn ? 'none' : 'flex';
      $('btn-test-keisaku').style.display = keisakuOn ? '' : 'none';

      // Threat banner (hidden when Keisaku is turned off)
      const banner = $('threat-banner');
      if (keisakuOn && openAlerts.length > 0) {
        banner.classList.add('visible');
        $('threat-banner-msg').textContent = `${openAlerts.length} threat alert(s) awaiting judgment — latest: "${openAlerts[0].title}"`;
      } else {
        banner.classList.remove('visible');
      }

      // Isolated desktop session notice (e.g. when daemon was launched inside an agent sandbox desktop)
      const desk = d.desktop_session || {};
      const dw = $('desktop-warn-banner');
      if (desk.is_interactive_default === false && desk.warning) {
        dw.style.display = 'flex';
        $('desktop-warn-msg').textContent = `⚠ ${desk.warning}`;
      } else {
        dw.style.display = 'none';
      }

      // OS Notifications / DND status pill in header
      const osNotif = d.os_notifications || {};
      const nPill = $('os-notif-pill');
      if (osNotif.dnd_active || osNotif.toasts_enabled === false) {
        nPill.className = 'pill intranet';
        nPill.textContent = `OS Toasts: Muted / DND`;
        nPill.title = `${osNotif.detail || 'OS notifications suppressed'} — Standalone Keisaku window & Roshi Speech still alert you.`;
      } else {
        nPill.className = 'pill local';
        nPill.textContent = 'OS Toasts: Active';
        nPill.title = osNotif.detail || 'OS notifications enabled';
      }

      renderHostingPanel(d.hosting || {});
      renderServers(servers, listeners, d.hosting || {});
      renderPorts(scan);
      renderTraffic(traffic);
      renderSecurity(alerts, d.allowlist || [], d.intel || {});
      renderSettingsAndForensics(d.config || {}, d.forensics || [], d.events || [], osNotif, d.speech_status || {}, d.app_browser || {}, d.hostnames || {}, d.tls || {});
      if (state.browserWindows) renderBrowserWindows(state.browserWindows);
      else if (!state.bwAutoLoadedOnce && (d.twin_bridge?.active_session_count || 0) > 0) {
        state.bwAutoLoadedOnce = true;
        void refreshBrowserWindows();
      }
    }

    function renderHostingPanel(h) {
      const isIntranet = h.mode === 'intranet';
      const hdrPill = $('hosting-mode-pill');
      hdrPill.className = isIntranet ? 'pill intranet' : 'pill local';
      hdrPill.textContent = isIntranet ? 'INTRANET (LAN)' : 'LOCAL ONLY';

      const badge = $('self-hosting-badge');
      badge.className = isIntranet ? 'pill intranet' : 'pill local';
      badge.textContent = isIntranet ? 'INTRANET (LAN)' : 'LOCAL ONLY';

      const authBadge = $('self-auth-badge');
      if (isIntranet || h.auth_required) {
        authBadge.className = 'pill gold';
        authBadge.textContent = h.token_configured ? `Bearer Auth Required (${h.token_preview || 'configured'})` : 'Bearer Auth Required';
      } else {
        authBadge.className = 'pill muted';
        authBadge.textContent = 'Bearer Auth: Standby';
      }

      const toggleBtn = $('btn-toggle-self-hosting');
      toggleBtn.textContent = isIntranet ? 'Switch to Local Only' : 'Enable Intranet';
      toggleBtn.className = isIntranet ? 'ok sm' : 'gold sm';
      toggleBtn.dataset.targetMode = isIntranet ? 'local_only' : 'intranet';

      $('btn-rotate-self-token').style.display = (isIntranet || h.token_configured) ? 'inline-flex' : 'none';
      const lanIps = h.lan_ips || [];
      $('self-hosting-lan-ips').textContent = lanIps.length ? lanIps.join(', ') : 'No private LAN IPv4 detected';
      $('self-hosting-token-info').textContent = h.token_configured
        ? `Token ${h.token_preview || '***'} · saved (0600)`
        : 'Auto-generated (0600) when Intranet is enabled';

      const box = $('self-hosting-intranet-box');
      if (isIntranet) {
        const urls = (h.intranet_urls || []).filter((u) => !u.includes('127.0.0.1') && !u.includes('localhost'));
        box.style.display = 'grid';
        box.innerHTML = `
          <div class="intranet-box-head">
            <span>Intranet Access Info (Server Manager)</span>
            <span class="pill gold">Bearer Auth Mandatory</span>
          </div>
          ${urls.map((u) => `
            <div class="intranet-url-row">
              <a href="${esc(u)}" target="_blank" rel="noopener">${esc(u)}</a>
              <button type="button" class="sm" onclick="copyText('${esc(u)}', this)">Copy</button>
            </div>
          `).join('')}
        `;
      } else {
        box.style.display = 'none';
        box.innerHTML = '';
      }
      $('self-hosting-note').textContent = h.connect_instructions || '';
    }

    function renderServers(servers, listeners, hosting = {}) {
      const q = ($('server-search').value || '').trim().toLowerCase();
      const filtered = servers.filter((s) => !q || `${s.name} ${s.blurb} ${s.port} ${s.local_hostname || ''} ${(s.tags || []).join(' ')}`.toLowerCase().includes(q));
      const fallbackLanIp = hosting.primary_lan_ip || '';
      if (!filtered.length) {
        $('registered-servers-grid').innerHTML = `<div class="empty">No registered servers match. Click "+ Register Server" or adopt a discovered running server below.</div>`;
      } else {
        $('registered-servers-grid').innerHTML = filtered.map((s) => {
          const isRun = s.status === 'running' || s.status === 'running_external';
          const dotClass = isRun ? 'dot' : 'dot offline';
          const policy = s.expected_exposure || 'local_only';
          const isIntranet = policy === 'intranet';
          const nextExposure = isIntranet ? 'local_only' : 'intranet';
          const canonicalUrl = s.hostname_url || (s.local_hostname ? `https://${s.local_hostname}/` : '');
          const lanIp = s.primary_lan_ip || fallbackLanIp;
          const lanDirectUrl = lanIp ? (s.port ? `http://${lanIp}:${s.port}/` : `https://${lanIp}/`) : '';
          return `
            <article class="server-card">
              <div class="server-top">
                <img class="server-avatar" src="${esc(s.avatar_url)}" alt="${esc(s.name)} avatar" />
                <div class="server-meta">
                  <div class="server-title-row">
                    <span class="${dotClass}"></span>
                    <span class="server-name">${esc(s.name)}</span>
                  </div>
                  <div class="server-blurb">${esc(s.blurb || 'No blurb yet.')}</div>
                </div>
              </div>
              <div class="server-pills">
                ${s.port ? `<span class="pill accent">:${esc(s.port)}</span>` : ''}
                ${s.local_hostname ? `<a class="pill gold" href="${esc(canonicalUrl)}" target="_blank" rel="noopener" style="text-decoration:none;" title="Open ${esc(canonicalUrl)}">${esc(s.local_hostname)}</a>` : ''}
                ${policyPill(policy)}
                ${expPill(s.live_exposure)}
                <span class="pill muted">${esc(s.status)}</span>
                <span class="pill gold">${esc(s.category)}</span>
                ${(s.tags || []).map((t) => `<span class="pill muted">#${esc(t)}</span>`).join('')}
              </div>
              ${isIntranet ? `
                <div class="intranet-box">
                  <div class="intranet-box-head">
                    <span>Intranet Access Info</span>
                    <span class="pill gold">Bearer Auth</span>
                  </div>
                  ${canonicalUrl ? `
                    <div class="intranet-url-row">
                      <a href="${esc(canonicalUrl)}" target="_blank" rel="noopener">${esc(canonicalUrl)}</a>
                      <button type="button" class="sm" onclick="copyText('${esc(canonicalUrl)}', this)">Copy</button>
                    </div>
                  ` : ''}
                  ${lanDirectUrl ? `
                    <div class="intranet-url-row">
                      <a href="${esc(lanDirectUrl)}" target="_blank" rel="noopener">${esc(lanDirectUrl)}</a>
                      <button type="button" class="sm" onclick="copyText('${esc(lanDirectUrl)}', this)">Copy</button>
                    </div>
                  ` : ''}
                  <div class="muted" style="font-size:11px;">Reachable on private LAN via mDNS or LAN IP. Non-intranet services stay blocked (HTTP 403).</div>
                </div>
              ` : ''}
              <div class="server-actions">
                <button type="button" class="sm ${isIntranet ? 'ok' : 'gold'}" onclick="toggleServerExposure('${esc(s.server_id)}','${nextExposure}')">
                  ${isIntranet ? 'Local Only' : 'Enable Intranet'}
                </button>
                ${s.command ? (isRun
                  ? `<button type="button" class="sm danger" onclick="srvAction('${esc(s.server_id)}','stop')">Stop</button>
                     <button type="button" class="sm" onclick="srvAction('${esc(s.server_id)}','restart')">Restart</button>`
                  : `<button type="button" class="sm ok" onclick="srvAction('${esc(s.server_id)}','start')">Start</button>`) : ''}
                <button type="button" class="sm" onclick="viewLogs('${esc(s.server_id)}','${esc(s.name)}')">Logs</button>
                <button type="button" class="sm" onclick="editServer('${esc(s.server_id)}')">Edit</button>
                <button type="button" class="sm danger" onclick="deleteServer('${esc(s.server_id)}','${esc(s.name)}')">Remove</button>
              </div>
            </article>
          `;
        }).join('');
      }

      // Discovered unregistered listeners grouped by (pid, port)
      const unreg = listeners.filter((l) => !l.registered).slice(0, 18);
      if (!unreg.length) {
        $('discovered-servers-grid').innerHTML = `<div class="empty">All discovered listening ports are registered!</div>`;
      } else {
        $('discovered-servers-grid').innerHTML = unreg.map((l, idx) => `
          <article class="server-card">
            <div class="server-top">
              <img class="server-avatar" src="${esc(l.avatar_url)}" alt="" />
              <div class="server-meta">
                <div class="server-title-row">
                  <span class="server-name">${esc(l.service_hint || l.process_name)}</span>
                </div>
                <div class="server-blurb">${esc(l.service_blurb || l.cmdline || `Running process PID ${l.pid}`)}</div>
              </div>
            </div>
            <div class="server-pills">
              <span class="pill accent">${esc(l.protocol)} :${esc(l.port)}</span>
              ${expPill(l.exposure)}
              <span class="pill muted">PID ${esc(l.pid || '?')}</span>
            </div>
            <div class="server-actions">
              <button type="button" class="sm gold" onclick="adoptListener(${idx})">Adopt &amp; Register</button>
            </div>
          </article>
        `).join('');
        window._unregCache = unreg;
      }
    }

    function renderPorts(scan) {
      const ifaces = scan.host_interfaces || {};
      const fw = scan.firewall || {};
      $('host-network-summary').innerHTML = `
        <div><strong>Loopback:</strong> ${esc((ifaces.loopback_ips || []).join(', ') || '127.0.0.1')}</div>
        <div><strong>Intranet / LAN IPs:</strong> ${esc((ifaces.lan_ips || []).join(', ') || 'none')}</div>
        <div><strong>Direct Public IPs:</strong> ${esc((ifaces.public_ips || []).join(', ') || 'none (behind NAT)')}</div>
        <div><strong>OS Firewall:</strong> ${esc(fw.backend || 'unknown')} (${fw.enabled === true ? 'ENABLED' : fw.enabled === false ? 'DISABLED' : 'unknown'})</div>
      `;

      const tunnels = scan.tunnels || [];
      const upnp = scan.upnp || {};
      const maps = upnp.mappings || [];
      $('tunnels-upnp-summary').innerHTML = `
        <div><strong>Active Tunnels (${tunnels.length}):</strong> ${tunnels.length ? tunnels.map((t) => `${esc(t.tool)} -> ports [${esc((t.target_ports || []).join(','))}]`).join('; ') : 'None detected'}</div>
        <div style="margin-top:6px;"><strong>Router UPnP Forwards (${maps.length}):</strong> ${maps.length ? maps.map((m) => `Public :${m.external_port} -> ${esc(m.internal_client)}:${m.internal_port}`).join('; ') : (upnp.discovered ? 'Gateway found, 0 active port forwards' : 'No UPnP IGD forwards detected')}</div>
      `;

      const q = ($('port-search').value || '').trim().toLowerCase();
      const rows = (scan.listeners || []).filter((l) => {
        if (state.expFilter !== 'all' && l.exposure !== state.expFilter) return false;
        if (q && !`${l.port} ${l.process_name} ${l.server_name || ''} ${l.service_hint || ''} ${l.cmdline || ''}`.toLowerCase().includes(q)) return false;
        return true;
      });
      $('ports-tbody').innerHTML = rows.length ? rows.map((l) => `
        <tr>
          <td class="mono"><strong>${esc(l.port)}</strong>/${esc(l.protocol)}</td>
          <td>
            <div style="display:flex;align-items:center;gap:8px;">
              <img src="${esc(l.avatar_url)}" alt="" style="width:26px;height:26px;border-radius:6px;" />
              <div>
                <strong>${esc(l.server_name || l.service_hint || l.process_name)}</strong>
                <div class="mono muted">${esc(l.process_name)} (PID ${esc(l.pid || '?')})</div>
              </div>
            </div>
          </td>
          <td>${expPill(l.exposure)}</td>
          <td class="mono">${esc(l.bind_ip)}<div class="muted">${esc(l.firewall_status)}</div></td>
          <td style="max-width:360px;">
            <div>${esc((l.exposure_reasons || []).join(' · '))}</div>
            ${l.cmdline ? `<div class="mono muted" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:340px;" title="${esc(l.cmdline)}">${esc(l.cmdline)}</div>` : ''}
          </td>
          <td>
            ${l.registered ? `<span class="pill gold">Registered</span>` : `<button type="button" class="sm" onclick='openRegisterPrefill(${JSON.stringify({name: l.service_hint || l.process_name, port: l.port, bind_host: l.bind_ip, expected_exposure: l.exposure, blurb: l.service_blurb || "", avatar_value: l.guessed_avatar_preset, category: l.guessed_category}).replace(/'/g,"&#39;")})'>Register</button>`}
          </td>
        </tr>
      `).join('') : `<tr><td colspan="6" class="empty">No listening ports match current filter.</td></tr>`;
    }

    function renderTraffic(traffic) {
      const sc = traffic.scope_counts || { local: 0, intranet: 0, internet: 0 };
      const tot = Math.max(1, (sc.local || 0) + (sc.intranet || 0) + (sc.internet || 0));
      $('tr-local-pill').textContent = `Local: ${sc.local || 0}`;
      $('tr-lan-pill').textContent = `Intranet: ${sc.intranet || 0}`;
      $('tr-net-pill').textContent = `Internet: ${sc.internet || 0}`;
      $('bar-local').style.width = `${((sc.local || 0) / tot) * 100}%`;
      $('bar-intranet').style.width = `${((sc.intranet || 0) / tot) * 100}%`;
      $('bar-internet').style.width = `${((sc.internet || 0) / tot) * 100}%`;

      const rates = traffic.nic_rates || {};
      $('rate-loopback').textContent = fmtBytes((rates.loopback_tx_bps || 0) + (rates.loopback_rx_bps || 0));
      $('rate-tx').textContent = fmtBytes(rates.network_tx_bps || 0);
      $('rate-rx').textContent = fmtBytes(rates.network_rx_bps || 0);

      // Draw lightweight SVG sparkline for internet vs local connections
      const hist = traffic.history || [];
      if (hist.length > 1) {
        const maxC = Math.max(5, ...hist.map((h) => Math.max(h.internet_conns || 0, h.local_conns || 0, h.intranet_conns || 0)));
        const pts = (key) => hist.map((h, i) => {
          const x = (i / Math.max(1, hist.length - 1)) * 600;
          const y = 84 - ((h[key] || 0) / maxC) * 76;
          return `${x.toFixed(1)},${y.toFixed(1)}`;
        }).join(' ');
        $('traffic-spark').innerHTML = `
          <polyline fill="none" stroke="#34d399" stroke-width="2" points="${pts('local_conns')}" />
          <polyline fill="none" stroke="#f59e0b" stroke-width="2" points="${pts('intranet_conns')}" />
          <polyline fill="none" stroke="#f87171" stroke-width="2.5" points="${pts('internet_conns')}" />
        `;
      }

      const q = ($('traffic-search').value || '').trim().toLowerCase();
      const talkers = (traffic.talkers || []).filter((t) => {
        if (state.trFilter === 'internet' && !t.internet_conns) return false;
        if (state.trFilter === 'intranet' && !t.intranet_conns) return false;
        if (state.trFilter === 'local' && !t.local_conns) return false;
        if (q && !`${t.process_name} ${t.server_name || ''} ${JSON.stringify(t.remote_endpoints || [])}`.toLowerCase().includes(q)) return false;
        return true;
      });
      $('talkers-tbody').innerHTML = talkers.length ? talkers.map((t) => `
        <tr>
          <td>
            <strong>${esc(t.server_name || t.process_name)}</strong>
            ${t.is_server_process ? `<span class="pill gold" style="margin-left:6px;">SERVER</span>` : ''}
            <div class="mono muted">PID ${esc(t.pid)} ${t.listening_ports && t.listening_ports.length ? `· listening :${t.listening_ports.join(',:')}` : ''}</div>
          </td>
          <td>${t.traffic_profile === 'local_only' ? `<span class="pill local">Local Only</span>` : (t.traffic_profile === 'internet' || t.traffic_profile === 'mixed_local_and_internet' ? `<span class="pill internet">${esc(t.traffic_profile.replaceAll('_',' '))}</span>` : `<span class="pill intranet">Intranet</span>`)}</td>
          <td class="mono" style="color:var(--ok)">${t.local_conns}</td>
          <td class="mono" style="color:var(--warn)">${t.intranet_conns}</td>
          <td class="mono" style="color:var(--danger)"><strong>${t.internet_conns}</strong></td>
          <td class="mono" style="max-width:340px;">${(t.remote_endpoints || []).slice(0, 4).map((e) => `<span class="pill ${e.scope === 'internet' ? 'internet' : e.scope === 'intranet' ? 'intranet' : 'local'}" style="margin:2px;">${esc(e.endpoint)}</span>`).join('')}</td>
        </tr>
      `).join('') : `<tr><td colspan="6" class="empty">No matching network talkers.</td></tr>`;

      const conns = (traffic.connections || []).filter((c) => {
        if (state.trFilter !== 'all' && c.scope !== state.trFilter) return false;
        if (q && !`${c.process_name} ${c.server_name || ''} ${c.remote_ip} ${c.remote_hostname || ''}`.toLowerCase().includes(q)) return false;
        return true;
      }).slice(0, 80);
      $('conns-tbody').innerHTML = conns.length ? conns.map((c) => `
        <tr>
          <td><span class="pill ${c.scope === 'internet' ? 'internet' : c.scope === 'intranet' ? 'intranet' : 'local'}">${esc(c.scope.toUpperCase())}</span></td>
          <td><strong>${esc(c.server_name || c.process_name)}</strong> <span class="mono muted">(${esc(c.pid)})</span></td>
          <td class="mono">${esc(c.local_ip)}:${esc(c.local_port)}</td>
          <td class="mono">${esc(c.remote_hostname ? `${c.remote_hostname} (${c.remote_ip})` : c.remote_ip)}:${esc(c.remote_port)}</td>
          <td class="mono muted">${esc(c.protocol)} ${esc(c.status)}</td>
        </tr>
      `).join('') : `<tr><td colspan="5" class="empty">No active connections in this scope.</td></tr>`;
    }

    function renderSecurity(alerts, allowlist, intel) {
      $('intel-meta').textContent = ` · Cached C2 IPs: ${intel.cached_c2_ips || 0}`;
      if (!alerts.length) {
        $('alerts-list').innerHTML = `<div class="empty">All is calm on the cushion. No threats detected. Click "Test Keisaku Popup" to preview Roshi's warning window.</div>`;
      } else {
        $('alerts-list').innerHTML = alerts.map((a) => `
          <article class="threat-card ${esc(a.status)}">
            <div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;align-items:center;">
              <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <span class="pill ${a.severity === 'critical' || a.severity === 'high' ? 'internet' : 'intranet'}">${esc((a.severity || '').toUpperCase())}</span>
                <span class="pill gold">${esc(a.category)}</span>
                <span class="pill muted">${esc(a.status.toUpperCase())}</span>
                <strong>${esc(a.title)}</strong>
              </div>
              <span class="mono muted">${fmtTime(a.last_seen_at)}</span>
            </div>
            <div style="font-size:13.5px;color:#dbe7f7;">${esc(a.summary)}</div>
            <div class="mono muted" style="font-size:12px;display:grid;gap:3px;">
              <div>
                Process: <strong>${esc(a.process_name || 'unknown')}</strong> (PID ${esc(a.pid || '?')}) ·
                Exe: ${esc(a.exe_path || 'n/a')} ·
                Endpoint: ${esc(a.local_addr || '-')}:${esc(a.local_port || '-')} → ${esc(a.remote_addr || '-')}:${esc(a.remote_port || '-')}
              </div>
              ${(() => {
                const ev = a.evidence || {};
                const pc = ev.process_context || {};
                const chain = (pc.parent_chain || []).map((p) => `${p.name} (${p.pid})`).join(' → ');
                const cmd = pc.cmdline || ev.cmdline || '';
                const rel = [...new Set([...(pc.related_paths || []), ...(pc.open_files || [])])].slice(0, 4);
                let extra = '';
                if (chain) extra += `<div>Launched By: <span style="color:var(--accent);">${esc(chain)}</span>${pc.cwd ? ` · CWD: ${esc(pc.cwd)}` : ''}${pc.started_age ? ` · Started ${esc(pc.started_age)}` : ''}</div>`;
                if (cmd) extra += `<div style="color:#f6d992;word-break:break-all;">Cmd: ${esc(cmd)}</div>`;
                if (rel.length) extra += `<div>Related Files: ${esc(rel.join(' · '))}</div>`;
                return extra;
              })()}
            </div>
            ${a.status === 'open' ? `
              <div class="toolbar" style="margin-top:4px;">
                <label style="font-size:12px;color:var(--muted);"><input type="checkbox" id="fw-${esc(a.alert_id)}" /> Also block via OS Firewall</label>
                <button type="button" class="danger sm" onclick="judgeAlert('${esc(a.alert_id)}','strike')">STRIKE WITH KEISAKU (Kill + Forensics)</button>
                <button type="button" class="sm" onclick="judgeAlert('${esc(a.alert_id)}','pass')">Let It Pass (Snooze)</button>
                <button type="button" class="ok sm" onclick="judgeAlert('${esc(a.alert_id)}','not_a_threat')">Not a Threat (Allowlist)</button>
              </div>
            ` : `<div class="mono" style="color:var(--ok);font-size:12px;">Judgment: ${esc(a.decision)} — ${esc(a.decision_note)}${a.forensic_path ? ` · Forensics: ${esc(a.forensic_path)}` : ''}</div>`}
          </article>
        `).join('');
      }

      $('allowlist-tbody').innerHTML = allowlist.length ? allowlist.map((r) => `
        <tr>
          <td>${esc(r.label || '-')}</td>
          <td class="mono">${esc(r.match_type)}</td>
          <td class="mono" style="max-width:340px;word-break:break-all;">${esc(r.match_value)}</td>
          <td class="mono">${esc(r.category)}</td>
          <td><button type="button" class="sm danger" onclick="removeAllowlist('${esc(r.rule_id)}')">Remove</button></td>
        </tr>
      `).join('') : `<tr><td colspan="5" class="empty">No allowlist rules yet.</td></tr>`;
    }

    function renderSettingsAndForensics(cfg, forensics, events, osNotif = {}, speech = {}, appBrowser = {}, hostnames = {}, tls = {}) {
      $('set-os-notif-detail').textContent = osNotif.detail || 'Unknown';
      $('set-os-notif-detail').style.color = (osNotif.dnd_active || osNotif.toasts_enabled === false) ? 'var(--warn)' : 'var(--ok)';
      $('set-app-browser').textContent = appBrowser.available ? `${appBrowser.name} (--app standalone mode ready)` : 'No Chromium browser found (using Tkinter fallback)';
      $('set-speech-status').textContent = speech.detail || 'Checking...';
      $('set-speech-status').style.color = speech.daemon_online ? 'var(--ok)' : (speech.inbox_available ? 'var(--warn)' : 'var(--muted)');

      const httpsTxt = tls.port_443_active ? 'HTTPS :443 ACTIVE' : 'HTTPS :443 off';
      const trustTxt = tls.trusted ? 'Roshi Local CA: TRUSTED' : 'Roshi Local CA: not yet trusted';
      const leafDays = tls.leaf && tls.leaf.days_remaining != null ? ` · Leaf: ${Math.round(tls.leaf.days_remaining)}d left` : '';
      const sanCnt = tls.san_audit ? ` · SANs: ${tls.san_audit.active_dns_count || 0} DNS / ${tls.san_audit.active_ip_count || 0} IP (${tls.san_audit.in_sync ? 'IN SYNC' : 'DRIFT'})` : '';
      const liveTxt = tls.live && tls.live.live_hot_reload_enabled ? ` · SNI Hot-Reload: ON (${tls.live.reload_count || 0} reloads)` : '';
      $('tls-summary').textContent = `${httpsTxt} · ${trustTxt}${leafDays}${sanCnt}${liveTxt}`;
      $('tls-summary').style.color = (tls.port_443_active && tls.trusted && (!tls.san_audit || tls.san_audit.in_sync)) ? 'var(--ok)' : 'var(--gold)';

      const routes = hostnames.routes || [];
      const mdnsTxt = hostnames.mdns_active ? 'mDNS (.local): ACTIVE' : 'mDNS: inactive';
      const p80Txt = hostnames.port_80_active ? 'Port-80 Router: ACTIVE' : 'Port-80 Router: off';
      $('hostnames-summary').textContent = `${mdnsTxt} · ${p80Txt} · Hosts file: ${hostnames.synced ? 'synced' : `${(hostnames.missing_hostnames || []).length} pending`}`;
      $('hostnames-tbody').innerHTML = routes.map((r) => {
        const cleanUrl = r.url || (r.hostname ? `https://${r.hostname}/` : '');
        const cleanAlias = r.zero_config_url || (r.localhost_alias ? `https://${r.localhost_alias}/` : '');
        return `
        <tr>
          <td class="mono">${cleanUrl ? `<a href="${esc(cleanUrl)}" target="_blank" rel="noopener" style="color:var(--gold);font-weight:700;">${esc(cleanUrl)}</a>` : `<strong style="color:var(--gold)">${esc(r.hostname)}</strong>`}</td>
          <td class="mono">${cleanAlias ? `<a href="${esc(cleanAlias)}" target="_blank" rel="noopener" style="color:var(--accent);">${esc(r.localhost_alias)}</a>` : esc(r.localhost_alias)}</td>
          <td class="mono">${r.port ? `:${esc(r.port)}` : '-'}</td>
        </tr>
      `;
      }).join('');

      if (!document.activeElement || !document.activeElement.closest('#settings-form')) {
        $('set-keisaku-enabled').checked = cfg.keisaku_enabled !== false;
        $('set-popup').checked = !!cfg.popup_alerts_enabled;
        $('set-popup-mode').value = cfg.popup_mode || 'standalone_browser';
        $('set-speech').checked = !!cfg.speech_alerts_enabled;
        $('set-speech-profile').value = cfg.speech_profile || 'fast';
        $('set-speech-chime').value = cfg.speech_chime || 'alert';
        $('set-speech-voice').value = cfg.speech_voice_profile || '';
        $('set-speech-chime-only').checked = !!cfg.speech_chime_only;
        $('set-upnp').checked = !!cfg.check_upnp;
        $('set-fw').checked = !!cfg.check_firewall;
        $('set-new-intranet').checked = !!cfg.alert_on_new_intranet_listener;
        $('set-new-internet').checked = !!cfg.alert_on_new_internet_listener;
        $('set-interval').value = cfg.scan_interval_sec || 4;
        $('set-snooze').value = cfg.alert_snooze_minutes || 30;
      }

      $('events-list').innerHTML = (events || []).slice(0, 40).map((e) =>
        `<div style="padding:5px 0;border-bottom:1px dashed rgba(37,54,80,0.7);"><span class="muted">${fmtTime(e.created_at)}</span> [${esc(e.kind)}] ${esc(e.message)}</div>`
      ).join('') || '<div class="empty">No events yet.</div>';

      $('forensics-tbody').innerHTML = forensics.length ? forensics.map((f) => `
        <tr>
          <td class="mono">${fmtTime(f.created_at)}</td>
          <td class="mono">${esc(f.process_name)} (${esc(f.pid || '?')})</td>
          <td class="mono">${esc(f.action_taken)}</td>
          <td class="mono">${esc(f.alert_id)}</td>
          <td class="mono">${esc(f.file_path)}</td>
        </tr>
      `).join('') : `<tr><td colspan="5" class="empty">No forensic snapshots captured yet.</td></tr>`;
    }

    // Actions
    window.toggleServerExposure = async (id, targetExposure) => {
      try {
        const res = await api(`/api/v1/servers/${encodeURIComponent(id)}/exposure`, {
          method: 'POST',
          body: JSON.stringify({ exposure: targetExposure, require_auth: true, dry_run: false }),
        });
        await refreshNow();
        if (res.restart_required) {
          alert(`Exposure updated to ${res.exposure}. Restart this managed server to apply its new bind address.`);
        }
      } catch (e) { alert(e.message); }
    };
    window.srvAction = async (id, act) => {
      try {
        await api(`/api/v1/servers/${encodeURIComponent(id)}/${act}`, { method: 'POST', body: '{}' });
        await refreshNow();
      } catch (e) { alert(e.message); }
    };
    window.deleteServer = async (id, name) => {
      if (!confirm(`Unregister server "${name}"?`)) return;
      try {
        await api(`/api/v1/servers/${encodeURIComponent(id)}`, { method: 'DELETE' });
        await refreshNow();
      } catch (e) { alert(e.message); }
    };
    window.viewLogs = async (id, name) => {
      $('dlg-logs-title').textContent = `Logs — ${name}`;
      $('dlg-logs-content').textContent = 'Loading...';
      $('dlg-logs').showModal();
      try {
        const res = await api(`/api/v1/servers/${encodeURIComponent(id)}/logs`);
        $('dlg-logs-path').textContent = res.log_path || '';
        $('dlg-logs-content').textContent = (res.lines || []).join('\\n') || '(No log output yet)';
      } catch (e) { $('dlg-logs-content').textContent = e.message; }
    };
    window.editServer = (id) => {
      const s = (state.data?.servers || []).find((x) => x.server_id === id);
      if (!s) return;
      openRegisterPrefill(s, true);
    };
    window.adoptListener = (idx) => {
      const l = (window._unregCache || [])[idx];
      if (!l) return;
      openRegisterPrefill({
        name: l.service_hint || l.process_name,
        blurb: l.service_blurb || `Observed listener on port ${l.port} (${l.process_name})`,
        port: l.port,
        bind_host: l.bind_ip,
        expected_exposure: l.exposure,
        category: l.guessed_category,
        avatar_kind: 'preset',
        avatar_value: l.guessed_avatar_preset,
      }, false);
    };
    window.openRegisterPrefill = (p = {}, isEdit = false) => {
      $('dlg-reg-title').textContent = isEdit ? `Edit Server — ${p.name}` : 'Register Server';
      $('f-server-id').value = isEdit ? (p.server_id || '') : '';
      $('f-name').value = p.name || '';
      $('f-category').value = p.category || 'web';
      $('f-hostname').value = p.local_hostname || '';
      $('f-blurb').value = p.blurb || '';
      $('f-port').value = p.port || '';
      $('f-bind').value = p.bind_host || '127.0.0.1';
      $('f-exposure').value = p.expected_exposure || 'local_only';
      $('f-cmd').value = p.command ? [p.command, ...(p.args || [])].join(' ') : '';
      $('f-cwd').value = p.cwd || '';
      $('f-health').value = p.health_url || '';
      $('f-tags').value = Array.isArray(p.tags) ? p.tags.join(', ') : (p.tags || '');
      $('f-autostart').checked = !!p.auto_start;
      $('f-autorestart').checked = !!p.auto_restart;
      $('f-avatar-kind').value = p.avatar_kind || 'preset';
      $('f-avatar-value').value = p.avatar_value || 'zen-lantern';
      $('f-avatar-url').value = p.avatar_kind === 'url' ? (p.avatar_value || '') : '';
      $('f-avatar-upload').value = '';
      renderAvatarPicker();
      $('dlg-register').showModal();
    };
    window.judgeAlert = async (alertId, decision) => {
      const fwBox = $(`fw-${alertId}`);
      const blockFw = fwBox ? !!fwBox.checked : false;
      try {
        const res = await api(`/api/v1/alerts/${encodeURIComponent(alertId)}/resolve`, {
          method: 'POST',
          body: JSON.stringify({ decision, block_firewall: blockFw, dry_run: false }),
        });
        if (res.firewall_result && res.firewall_result.status === 'elevation_required') {
          alert(`Keisaku struck! To also apply the OS firewall rule, run elevated:\\n${(res.firewall_result.commands || []).join('\\n')}`);
        }
        await refreshNow();
      } catch (e) { alert(e.message); }
    };
    window.removeAllowlist = async (ruleId) => {
      await api(`/api/v1/allowlist/${encodeURIComponent(ruleId)}`, { method: 'DELETE' });
      await refreshNow();
    };

    // Wire UI controls
    $('btn-open-register').addEventListener('click', () => openRegisterPrefill({}, false));
    $('btn-close-reg').addEventListener('click', () => $('dlg-register').close());
    $('btn-cancel-reg').addEventListener('click', () => $('dlg-register').close());
    $('btn-close-logs').addEventListener('click', () => $('dlg-logs').close());
    $('btn-ok-logs').addEventListener('click', () => $('dlg-logs').close());
    $('dlg-register').addEventListener('close', () => { $('dlg-register').returnValue = ''; });
    $('dlg-logs').addEventListener('close', () => { $('dlg-logs').returnValue = ''; });

    $('btn-pick-port').addEventListener('click', async () => {
      const res = await api('/api/v1/ports/allocate', { method: 'POST', body: '{}' });
      if (res.port) $('f-port').value = res.port;
    });

    async function handleAvatarFile(file) {
      if (!file) return;
      $('f-avatar-status').textContent = `Uploading ${file.name}...`;
      const reader = new FileReader();
      reader.onload = async () => {
        try {
          const res = await api('/api/v1/avatars/upload', {
            method: 'POST',
            body: JSON.stringify({ filename: file.name, data_b64: reader.result }),
          });
          $('f-avatar-kind').value = res.avatar_kind;
          $('f-avatar-value').value = res.avatar_value;
          $('f-avatar-url').value = '';
          renderAvatarPicker();
          updateAvatarPreview(`Custom image: ${file.name}`);
        } catch (err) {
          $('f-avatar-status').textContent = `Upload failed: ${err.message}`;
          alert(err.message);
        }
      };
      reader.readAsDataURL(file);
    }

    $('btn-choose-avatar-file').addEventListener('click', () => $('f-avatar-upload').click());
    $('f-avatar-upload').addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) handleAvatarFile(file);
    });
    $('f-avatar-url').addEventListener('input', () => {
      renderAvatarPicker();
      updateAvatarPreview();
    });
    const dz = $('avatar-dropzone');
    dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      dz.classList.remove('dragover');
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (file) handleAvatarFile(file);
    });

    $('register-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const customUrl = $('f-avatar-url').value.trim();
      const payload = {
        server_id: $('f-server-id').value.trim() || undefined,
        name: $('f-name').value.trim(),
        category: $('f-category').value,
        local_hostname: $('f-hostname').value.trim(),
        blurb: $('f-blurb').value.trim(),
        port: $('f-port').value ? Number($('f-port').value) : null,
        bind_host: $('f-bind').value.trim() || '127.0.0.1',
        expected_exposure: $('f-exposure').value,
        command: $('f-cmd').value.trim(),
        cwd: $('f-cwd').value.trim(),
        health_url: $('f-health').value.trim(),
        tags: $('f-tags').value.trim(),
        auto_start: $('f-autostart').checked,
        auto_restart: $('f-autorestart').checked,
        avatar_kind: customUrl ? 'url' : $('f-avatar-kind').value,
        avatar_value: customUrl || $('f-avatar-value').value,
      };
      try {
        await api('/api/v1/servers', { method: 'POST', body: JSON.stringify(payload) });
        $('dlg-register').close();
        await refreshNow();
      } catch (err) { alert(err.message); }
    });

    $('btn-toggle-self-hosting').addEventListener('click', async (e) => {
      const targetMode = e.currentTarget.dataset.targetMode || 'intranet';
      try {
        await api('/api/v1/hosting', {
          method: 'POST',
          body: JSON.stringify({ mode: targetMode, require_auth: true }),
        });
        await refreshNow();
      } catch (err) { alert(err.message); }
    });
    $('btn-rotate-self-token').addEventListener('click', async () => {
      if (!confirm('Rotate Server Manager Bearer token? Existing LAN clients will need the new token from settings.json.')) return;
      try {
        const res = await api('/api/v1/hosting', {
          method: 'POST',
          body: JSON.stringify({ rotate_token: true }),
        });
        alert(`Bearer token rotated (${res.token_preview || 'updated'}) and saved with 0600 permissions.`);
        await refreshNow();
      } catch (err) { alert(err.message); }
    });

    $('btn-rescan').addEventListener('click', async () => {
      await api('/api/v1/scan', { method: 'POST', body: JSON.stringify({ force_refresh: true }) });
      await refreshNow();
    });

    function openKeisakuModal(a) {
      if (!a) return;
      state.activeKeisakuAlertId = a.alert_id;
      $('dlg-kei-title').textContent = a.title || 'Suspicious Activity Detected';
      $('dlg-kei-pills').innerHTML = `
        <span class="pill ${a.severity === 'critical' || a.severity === 'high' ? 'internet' : 'intranet'}">${esc((a.severity || '').toUpperCase())}</span>
        <span class="pill gold">${esc(a.category)}</span>
        <span class="pill muted">${esc(a.alert_id)}</span>
      `;
      $('dlg-kei-summary').textContent = a.summary || '';
      const ev = a.evidence || {};
      const pc = ev.process_context || {};
      const chain = (pc.parent_chain || []).map((p) => `${p.name} (PID ${p.pid})`).join(' → ');
      const cmd = pc.cmdline || ev.cmdline || '';
      const rel = [...new Set([...(pc.related_paths || []), ...(pc.open_files || [])])].slice(0, 6);
      $('dlg-kei-facts').innerHTML = `
        <div><strong>Process:</strong> ${esc(a.process_name || 'unknown')} (PID ${esc(a.pid || 'n/a')})${pc.username ? ` · <strong>User:</strong> ${esc(pc.username)}` : ''}${pc.started_age ? ` · <strong>Started:</strong> ${esc(pc.started_age)}` : ''}</div>
        ${chain ? `<div><strong>Launched By:</strong> <span style="color:var(--accent);">${esc(chain)}</span></div>` : ''}
        ${cmd ? `<div><strong>Command Line:</strong> <span style="color:#f6d992;word-break:break-all;">${esc(cmd)}</span></div>` : ''}
        ${pc.cwd ? `<div><strong>Working Dir:</strong> ${esc(pc.cwd)}</div>` : ''}
        ${rel.length ? `<div><strong>Related Files:</strong> ${esc(rel.join(' · '))}</div>` : ''}
        <div><strong>Executable:</strong> ${esc(a.exe_path || 'n/a')}</div>
        <div><strong>Endpoint:</strong> ${esc(a.local_addr || '-')}:${esc(a.local_port || '-')} → ${esc(a.remote_addr || '-')}:${esc(a.remote_port || '-')} (${esc(a.exposure || 'unknown')})</div>
      `;
      $('dlg-kei-fw').checked = false;
      if (!$('dlg-keisaku').open) $('dlg-keisaku').showModal();
    }

    $('btn-close-kei').addEventListener('click', () => $('dlg-keisaku').close());
    $('dlg-keisaku').addEventListener('close', () => { $('dlg-keisaku').returnValue = ''; });
    const submitKeiModal = async (decision) => {
      const aid = state.activeKeisakuAlertId;
      if (!aid) return;
      const blockFw = $('dlg-kei-fw').checked;
      $('dlg-keisaku').close();
      try {
        const res = await api(`/api/v1/alerts/${encodeURIComponent(aid)}/resolve`, {
          method: 'POST',
          body: JSON.stringify({ decision, block_firewall: blockFw, dry_run: false }),
        });
        if (res.firewall_result && res.firewall_result.status === 'elevation_required') {
          alert(`Keisaku struck! To also apply the OS firewall rule, run elevated:\\n${(res.firewall_result.commands || []).join('\\n')}`);
        }
        await refreshNow();
      } catch (e) { alert(e.message); }
    };
    $('btn-kei-strike').addEventListener('click', () => submitKeiModal('strike'));
    $('btn-kei-pass').addEventListener('click', () => submitKeiModal('pass'));
    $('btn-kei-trust').addEventListener('click', () => submitKeiModal('not_a_threat'));

    const setKeisakuEnabled = async (enabled, askConfirm = false) => {
      if (askConfirm && !enabled) {
        if (!confirm("Turn off Roshi's Watch (Keisaku) security monitoring & alerts?\\n\\nServer & port management will keep working normally, and you can turn Keisaku back on anytime.")) return;
      }
      try {
        await api('/api/v1/keisaku/toggle', {
          method: 'POST',
          body: JSON.stringify({ enabled: !!enabled }),
        });
        if (!enabled && $('dlg-keisaku').open) $('dlg-keisaku').close();
        await refreshNow();
      } catch (e) { alert(e.message); }
    };
    const toggleKeisaku = () => {
      const cur = (state.data?.config?.keisaku_enabled) !== false;
      setKeisakuEnabled(!cur, cur);
    };
    $('btn-toggle-keisaku').addEventListener('click', toggleKeisaku);
    $('btn-toggle-keisaku-2').addEventListener('click', toggleKeisaku);
    $('btn-keisaku-resume').addEventListener('click', () => setKeisakuEnabled(true, false));
    $('btn-banner-disable-keisaku').addEventListener('click', () => setKeisakuEnabled(false, true));
    $('btn-kei-disable-all').addEventListener('click', () => setKeisakuEnabled(false, true));

    const triggerTest = async () => {
      // Triggers the exact same native MCP/daemon alert pipeline as a real system threat (no browser-only fake modal)
      await api('/api/v1/alerts/test', { method: 'POST', body: '{}' });
      await refreshNow();
    };
    $('btn-test-keisaku').addEventListener('click', triggerTest);
    $('btn-test-keisaku-2').addEventListener('click', triggerTest);
    $('btn-banner-inspect').addEventListener('click', () => {
      const openA = (state.data?.alerts || []).find((a) => a.status === 'open');
      if (openA) openKeisakuModal(openA);
      else selectTab($('tab-security'));
    });

    $('btn-refresh-intel').addEventListener('click', async () => {
      try {
        const res = await api('/api/v1/threat-intel/refresh', { method: 'POST', body: '{}' });
        alert(`Loaded ${res.ip_count} C2 indicators from Abuse.ch Feodo Tracker.`);
        await refreshNow();
      } catch (e) { alert(e.message); }
    });

    $('settings-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      await api('/api/v1/settings', {
        method: 'POST',
        body: JSON.stringify({
          keisaku_enabled: $('set-keisaku-enabled').checked,
          popup_alerts_enabled: $('set-popup').checked,
          popup_mode: $('set-popup-mode').value,
          speech_alerts_enabled: $('set-speech').checked,
          speech_profile: $('set-speech-profile').value,
          speech_chime: $('set-speech-chime').value,
          speech_voice_profile: $('set-speech-voice').value.trim(),
          speech_chime_only: $('set-speech-chime-only').checked,
          check_upnp: $('set-upnp').checked,
          check_firewall: $('set-fw').checked,
          alert_on_new_intranet_listener: $('set-new-intranet').checked,
          alert_on_new_internet_listener: $('set-new-internet').checked,
          scan_interval_sec: Number($('set-interval').value),
          alert_snooze_minutes: Number($('set-snooze').value),
        }),
      });
      await refreshNow();
    });

    $('btn-test-speech').addEventListener('click', async () => {
      try {
        const res = await api('/api/v1/speech/test', { method: 'POST', body: '{}' });
        if (res.sent) {
          alert(`Sent spoken test alert via ${res.method}!`);
        } else {
          alert(res.error || 'Could not reach Roshi Speech MCP daemon.');
        }
      } catch (e) { alert(e.message); }
    });

    $('btn-install-setup').addEventListener('click', async () => {
      try {
        const res = await api('/api/v1/install/setup', { method: 'POST', body: JSON.stringify({ trust_ca: true, sync_hosts: true, allow_elevation: true, dry_run: false }) });
        const trusted = res.trust?.trusted ? 'Trusted ✅' : 'Pending';
        const synced = res.hostnames?.synced ? 'Synced ✅' : 'Pending';
        alert(`Roshi Local HTTPS + .local Setup: ${res.status}\\nCA Trust: ${trusted}\\nHosts (.local): ${synced}\\n\\nTry: https://roshi.servers.local/ or https://roshi.servers.localhost/`);
        await refreshNow();
      } catch (e) { alert(e.message); }
    });

    $('btn-reconcile-certs').addEventListener('click', async () => {
      try {
        const res = await api('/api/v1/certs/reconcile', { method: 'POST', body: JSON.stringify({ force: false, announce_mdns: true, reason: 'dashboard_reconcile' }) });
        alert(`Certificates Reconciled (${res.status})\\nHot-reloaded Port 443: ${res.hot_reloaded ? 'YES (zero restart)' : 'Already current'}\\nDNS SANs: ${(res.dns_sans || []).length} · IP SANs: ${(res.ip_sans || []).length}\\nmDNS packets announced: ${res.mdns_announced_packets || 0}`);
        await refreshNow();
      } catch (e) { alert(e.message); }
    });

    $('btn-trust-ca').addEventListener('click', async () => {
      try {
        const res = await api('/api/v1/tls/trust', { method: 'POST', body: JSON.stringify({ dry_run: false }) });
        alert(`Roshi Local CA: ${res.status}${res.system_command ? `\\n\\nSystem store command:\\n${res.system_command}` : ''}`);
        await refreshNow();
      } catch (e) { alert(e.message); }
    });

    $('btn-sync-hosts').addEventListener('click', async () => {
      try {
        const res = await api('/api/v1/hostnames/sync', { method: 'POST', body: JSON.stringify({ dry_run: false, allow_elevation: true }) });
        if (res.status === 'synced') {
          alert(`Synced all roshi.*.local hostnames to ${res.hosts_path}!`);
        } else {
          alert(`${res.message || res.status}\\n\\nHosts block:\\n${res.hosts_block || ''}`);
        }
        await refreshNow();
      } catch (e) { alert(e.message); }
    });

    $('btn-install-autostart').addEventListener('click', async () => {
      const res = await api('/api/v1/daemon/autostart', { method: 'POST', body: JSON.stringify({ action: 'install' }) });
      alert(`Autostart ${res.status}: ${res.target || ''}`);
    });
    $('btn-remove-autostart').addEventListener('click', async () => {
      const res = await api('/api/v1/daemon/autostart', { method: 'POST', body: JSON.stringify({ action: 'remove' }) });
      alert(`Autostart ${res.status}`);
    });

    // Filters
    document.querySelectorAll('[data-exp-filter]').forEach((b) => b.addEventListener('click', () => {
      document.querySelectorAll('[data-exp-filter]').forEach((x) => x.classList.remove('active'));
      b.classList.add('active');
      state.expFilter = b.dataset.expFilter;
      if (state.data) renderPorts(state.data.scan || {});
    }));
    document.querySelectorAll('[data-tr-filter]').forEach((b) => b.addEventListener('click', () => {
      document.querySelectorAll('[data-tr-filter]').forEach((x) => x.classList.remove('active'));
      b.classList.add('active');
      state.trFilter = b.dataset.trFilter;
      if (state.data) renderTraffic(state.data.traffic || {});
    }));
    $('server-search').addEventListener('input', () => state.data && renderServers(state.data.servers || [], state.data.scan?.listeners || [], state.data.hosting || {}));
    $('port-search').addEventListener('input', () => state.data && renderPorts(state.data.scan || {}));
    $('traffic-search').addEventListener('input', () => state.data && renderTraffic(state.data.traffic || {}));

    function setBwLoader(visible, msg = '') {
      state.bwLoading = Boolean(visible);
      const el = $('bw-loader');
      if (el) el.classList.toggle('visible', Boolean(visible));
      if (msg && $('bw-loader-msg')) $('bw-loader-msg').textContent = msg;
    }

    function showBwResult(msg) {
      if ($('bw-action-result-msg')) $('bw-action-result-msg').textContent = msg;
      if ($('bw-action-result')) $('bw-action-result').classList.toggle('visible', Boolean(msg));
    }

    async function refreshBrowserWindows(quiet = false) {
      setBwLoader(true, 'Inspecting open windows & tabs across paired Bridge profiles...');
      try {
        const res = await api('/api/v1/browser/windows');
        state.browserWindows = res;
        renderBrowserWindows(res);
        if (state.data) {
          $('badge-browser').textContent = res.summary?.total_tabs ?? 0;
        }
      } catch (e) {
        if (!quiet) showBwResult(`Error refreshing browser windows: ${e.message}`);
      } finally {
        setBwLoader(false);
      }
    }

    function renderBrowserWindows(data) {
      if (!data) return;
      const sum = data.summary || {};
      const profiles = data.profiles || [];
      const disc = data.disconnected_paired_profiles || [];

      $('kpi-bw-profiles').textContent = sum.paired_profiles_count ?? profiles.length;
      $('kpi-bw-profiles-sub').textContent = `${sum.connected_profiles_count ?? 0} live · ${sum.paused_profiles_count ?? 0} paused`;
      $('kpi-bw-windows').textContent = sum.total_windows ?? 0;
      $('kpi-bw-tabs').textContent = sum.total_tabs ?? 0;
      $('kpi-bw-blocked-sub').textContent = (sum.blocked_tabs_hidden || 0) > 0
        ? `${sum.blocked_tabs_hidden} blocklisted tab(s) hidden`
        : 'Domain Blocklist enforced';
      $('kpi-bw-dups').textContent = sum.duplicate_tabs ?? 0;
      $('kpi-bw-zombies').textContent = sum.zombie_windows ?? 0;
      $('badge-browser').textContent = sum.total_tabs ?? 0;

      const sel = $('bw-profile-select');
      const prevVal = state.bwProfileFilter || 'all';
      sel.innerHTML = `<option value="all">All Connected Profiles (${profiles.length})</option>` +
        profiles.map((p) => {
          const label = `${p.browser} · ${p.profile_display_name || p.profile_directory || 'Default'}${p.profile_email ? ' (' + p.profile_email + ')' : ''}`;
          return `<option value="${esc(p.session_id)}">${esc(label)}</option>`;
        }).join('');
      sel.value = [...sel.options].some((o) => o.value === prevVal) ? prevVal : 'all';
      state.bwProfileFilter = sel.value;

      const q = (state.bwSearch || '').trim().toLowerCase();
      const visibleProfiles = state.bwProfileFilter === 'all'
        ? profiles
        : profiles.filter((p) => p.session_id === state.bwProfileFilter);

      const container = $('bw-profiles-container');
      if (!visibleProfiles.length) {
        container.innerHTML = `<div class="card"><div class="empty">No active TWiN's Bridge browser sessions are connected yet. Open a paired Chrome/Edge/Firefox window to inspect and manage its windows &amp; tabs here.</div></div>`;
      } else {
        container.innerHTML = visibleProfiles.map((p) => {
          const profTitle = `${p.browser || 'browser'} — ${p.profile_display_name || p.profile_directory || 'Default'}`;
          const profMeta = [
            p.profile_directory ? `dir: ${p.profile_directory}` : '',
            p.profile_email ? p.profile_email : '',
            p.version ? `v${p.version}` : '',
            p.fallback_mode ? `compat: ${p.fallback_mode}` : '',
          ].filter(Boolean).join(' · ');

          if (!p.ok) {
            return `
              <div class="bw-profile-card">
                <div class="bw-profile-head">
                  <div>
                    <strong>${esc(profTitle)}</strong>
                    <div class="mono muted" style="font-size:11.5px;">${esc(profMeta)}</div>
                  </div>
                  <span class="pill ${p.paused ? 'intranet' : 'muted'}">${esc(p.error_code || 'OFFLINE')}</span>
                </div>
                <div class="empty" style="padding:4px 0;">${esc(p.error || 'Profile unavailable')}</div>
              </div>
            `;
          }

          const wins = p.windows || [];
          const filteredWins = wins.map((w) => {
            const wtabs = (w.tabs || []).filter((t) => {
              if (!q) return true;
              const hay = `${w.id} ${t.id} ${t.title || ''} ${t.url || ''} ${t.controlledService || ''}`.toLowerCase();
              return hay.includes(q);
            });
            if (q && wtabs.length === 0 && !String(w.id).includes(q)) return null;
            return { ...w, tabs: wtabs };
          }).filter(Boolean);

          return `
            <div class="bw-profile-card">
              <div class="bw-profile-head">
                <div>
                  <strong>${esc(profTitle)}</strong>
                  <div class="mono muted" style="font-size:11.5px;">${esc(profMeta)}</div>
                </div>
                <div class="toolbar">
                  <span class="pill local">${p.window_count} win · ${p.tab_count} tabs</span>
                  ${p.duplicate_tab_count > 0 ? `<span class="pill intranet">${p.duplicate_tab_count} dup(s)</span>` : ''}
                  ${p.zombie_window_count > 0 ? `<span class="pill alert">${p.zombie_window_count} zombie</span>` : ''}
                  <button type="button" class="sm ok" data-bw-action="dedupe-profile" data-session-id="${esc(p.session_id)}">Deduplicate Profile</button>
                  <button type="button" class="sm gold" data-bw-action="zombies-profile" data-session-id="${esc(p.session_id)}">Close Zombies</button>
                </div>
              </div>
              ${filteredWins.length ? filteredWins.map((w) => `
                <div class="bw-window-card ${w.isZombieCandidate ? 'zombie' : ''}">
                  <div class="bw-window-head">
                    <div class="bw-pill-row">
                      <span class="mono" style="font-weight:700;">Window #${esc(w.id)}</span>
                      <span class="pill muted">${esc(w.type || 'normal')} · ${esc(w.state || 'normal')}</span>
                      ${w.focused ? `<span class="pill local">FOCUSED</span>` : ''}
                      ${w.incognito ? `<span class="pill internet">INCOGNITO</span>` : ''}
                      ${w.isZombieCandidate ? `<span class="pill intranet" title="Single-tab roshi.servers.local or blank leftover window">ZOMBIE CANDIDATE</span>` : ''}
                      ${w.blockedTabCount > 0 ? `<span class="pill internet">${w.blockedTabCount} blocked tab(s) hidden</span>` : ''}
                    </div>
                    <div class="toolbar">
                      <button type="button" class="sm danger" data-bw-action="close-window" data-session-id="${esc(p.session_id)}" data-window-id="${esc(w.id)}"
                        ${w.blockedTabCount > 0 ? 'disabled title="Window contains Domain Blocklist tabs"' : ''}>Close Window</button>
                    </div>
                  </div>
                  <div tabindex="0" role="region" aria-label="Window ${esc(w.id)} tabs" class="table-wrapper" style="max-block-size:280px;">
                    <table>
                      <thead><tr><th>Tab</th><th>Title &amp; URL</th><th>Flags</th><th>Actions</th></tr></thead>
                      <tbody>
                        ${(w.tabs || []).map((t) => `
                          <tr>
                            <td class="mono">#${esc(t.id)}</td>
                            <td>
                              <div style="font-weight:600;">${esc(t.title || '(Untitled Tab)')}</div>
                              <div class="bw-tab-url" title="${esc(t.url)}">${esc(t.url)}</div>
                            </td>
                            <td>
                              <div class="bw-pill-row">
                                ${t.active ? `<span class="pill local">ACTIVE</span>` : ''}
                                ${t.pinned ? `<span class="pill gold">PINNED</span>` : ''}
                                ${t.isDuplicate ? `<span class="pill intranet">DUP</span>` : ''}
                                ${t.controlled ? `<span class="pill local">${esc(t.controlledService || 'Agent Active')}</span>` : ''}
                                ${!t.active && !t.pinned && !t.isDuplicate && !t.controlled ? `<span class="pill muted">${esc(t.status || 'idle')}</span>` : ''}
                              </div>
                            </td>
                            <td>
                              <div class="toolbar">
                                <button type="button" class="sm" data-bw-action="activate-tab" data-session-id="${esc(p.session_id)}" data-tab-id="${esc(t.id)}">Focus</button>
                                ${t.controlled ? `<button type="button" class="sm" data-bw-action="release-tab" data-session-id="${esc(p.session_id)}" data-tab-id="${esc(t.id)}">Release</button>` : ''}
                                <button type="button" class="sm danger" data-bw-action="close-tab" data-session-id="${esc(p.session_id)}" data-tab-id="${esc(t.id)}">Close</button>
                              </div>
                            </td>
                          </tr>
                        `).join('') || '<tr><td colspan="4" class="empty">No matching tabs in this window.</td></tr>'}
                      </tbody>
                    </table>
                  </div>
                </div>
              `).join('') : '<div class="empty">No windows match the current search filter.</div>'}
            </div>
          `;
        }).join('');
      }

      $('bw-disconnected-count').textContent = disc.length;
      if (!disc.length) {
        $('bw-disconnected-container').innerHTML = `<div class="empty">All discovered TWiN's Bridge profiles are connected above.</div>`;
      } else {
        $('bw-disconnected-container').innerHTML = `<div style="display:flex;gap:8px;flex-wrap:wrap;padding:6px 0;">` +
          disc.map((d) => `<span class="pill muted">${esc(d.browser)} · ${esc(d.profile_directory)} (${esc(String(d.extension_id || '').slice(0, 8))}…)</span>`).join('') +
          `</div>`;
      }
    }

    function getBwCleanupOpts(extra = {}) {
      const targetSid = state.bwProfileFilter && state.bwProfileFilter !== 'all' ? state.bwProfileFilter : '';
      return {
        session_id: targetSid || undefined,
        strip_hash: Boolean($('bw-opt-strip-hash')?.checked),
        preserve_pinned: Boolean($('bw-opt-keep-pinned')?.checked),
        preserve_controlled: Boolean($('bw-opt-keep-ctrl')?.checked),
        ...extra,
      };
    }

    $('bw-profile-select').addEventListener('change', (e) => {
      state.bwProfileFilter = e.target.value || 'all';
      if (state.browserWindows) renderBrowserWindows(state.browserWindows);
    });
    $('bw-search').addEventListener('input', (e) => {
      state.bwSearch = e.target.value || '';
      if (state.browserWindows) renderBrowserWindows(state.browserWindows);
    });
    $('btn-bw-dismiss-result').addEventListener('click', () => showBwResult(''));
    $('btn-bw-refresh').addEventListener('click', () => void refreshBrowserWindows());

    $('btn-bw-preview').addEventListener('click', async () => {
      setBwLoader(true, 'Previewing duplicate tabs & zombie windows (dry run)...');
      try {
        const res = await api('/api/v1/browser/tabs/cleanup', {
          method: 'POST',
          body: JSON.stringify(getBwCleanupOpts({ deduplicate: true, close_zombies: true, dry_run: true })),
        });
        const dupPlan = res.deduplicated_would_close_count || 0;
        const zomPlan = res.zombie_cleanup?.would_close_windows_count || 0;
        showBwResult(`Dry Run Preview: ${dupPlan} duplicate tab(s) and ${zomPlan} zombie window(s) would be closed (${res.skipped_count || 0} pinned/controlled skipped).`);
      } catch (e) { showBwResult(`Preview failed: ${e.message}`); }
      finally { setBwLoader(false); }
    });

    $('btn-bw-dedupe').addEventListener('click', async () => {
      setBwLoader(true, 'Deduplicating open browser tabs...');
      try {
        const res = await api('/api/v1/browser/tabs/cleanup', {
          method: 'POST',
          body: JSON.stringify(getBwCleanupOpts({ deduplicate: true, close_zombies: false, dry_run: false })),
        });
        showBwResult(`Closed ${res.deduplicated_closed_count || 0} duplicate tab(s) (${res.skipped_count || 0} pinned/controlled preserved).`);
        await refreshBrowserWindows(true);
      } catch (e) { showBwResult(`Deduplicate failed: ${e.message}`); setBwLoader(false); }
    });

    $('btn-bw-zombies').addEventListener('click', async () => {
      setBwLoader(true, 'Closing single-tab zombie windows...');
      try {
        const res = await api('/api/v1/browser/windows/close-zombies', {
          method: 'POST',
          body: JSON.stringify(getBwCleanupOpts({ dry_run: false })),
        });
        showBwResult(`Closed ${res.closed_windows_count || 0} zombie window(s) (${res.protected_last_windows_count || 0} final window(s) preserved).`);
        await refreshBrowserWindows(true);
      } catch (e) { showBwResult(`Zombie cleanup failed: ${e.message}`); setBwLoader(false); }
    });

    $('btn-bw-sweep').addEventListener('click', async () => {
      setBwLoader(true, 'Running full duplicate & zombie window hygiene sweep...');
      try {
        const res = await api('/api/v1/browser/tabs/cleanup', {
          method: 'POST',
          body: JSON.stringify(getBwCleanupOpts({ deduplicate: true, close_zombies: true, dry_run: false })),
        });
        const zClosed = res.zombie_cleanup?.closed_windows_count || 0;
        showBwResult(`Full Sweep complete: closed ${res.deduplicated_closed_count || 0} duplicate tab(s) and ${zClosed} zombie window(s).`);
        await refreshBrowserWindows(true);
      } catch (e) { showBwResult(`Sweep failed: ${e.message}`); setBwLoader(false); }
    });

    $('bw-profiles-container').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('button[data-bw-action]');
      if (!btn) return;
      const act = btn.dataset.bwAction;
      const sessionId = btn.dataset.sessionId || '';
      const windowId = Number(btn.dataset.windowId || 0);
      const tabId = Number(btn.dataset.tabId || 0);
      try {
        if (act === 'dedupe-profile') {
          setBwLoader(true, 'Deduplicating profile tabs...');
          const res = await api('/api/v1/browser/tabs/cleanup', {
            method: 'POST',
            body: JSON.stringify(getBwCleanupOpts({ session_id: sessionId, deduplicate: true, close_zombies: false, dry_run: false })),
          });
          showBwResult(`Profile deduplication closed ${res.deduplicated_closed_count || 0} tab(s).`);
          await refreshBrowserWindows(true);
        } else if (act === 'zombies-profile') {
          setBwLoader(true, 'Closing zombie windows on profile...');
          const res = await api('/api/v1/browser/windows/close-zombies', {
            method: 'POST',
            body: JSON.stringify({ session_id: sessionId, dry_run: false }),
          });
          showBwResult(`Closed ${res.closed_windows_count || 0} zombie window(s) on profile.`);
          await refreshBrowserWindows(true);
        } else if (act === 'close-window' && windowId > 0) {
          const res = await api('/api/v1/browser/windows/close', {
            method: 'POST',
            body: JSON.stringify({ session_id: sessionId, window_id: windowId, dry_run: false }),
          });
          const rp = res.result || {};
          if (rp.last_window_protected) {
            showBwResult(`Protected Window #${windowId}: cannot close a profile's very last remaining window.`);
          } else {
            showBwResult(`Window #${windowId} ${rp.closed ? 'closed' : (rp.reason || 'unchanged')}.`);
          }
          await refreshBrowserWindows(true);
        } else if (act === 'close-tab' && tabId > 0) {
          const res = await api('/api/v1/browser/tabs/close', {
            method: 'POST',
            body: JSON.stringify({ session_id: sessionId, tab_id: tabId }),
          });
          const rp = res.result || {};
          showBwResult(rp.navigated_safe
            ? `Tab #${tabId} is the profile's last remaining tab — navigated safely instead of exiting browser.`
            : `Tab #${tabId} ${rp.closed ? 'closed' : (rp.reason || 'unchanged')}.`);
          await refreshBrowserWindows(true);
        } else if (act === 'activate-tab' && tabId > 0) {
          await api('/api/v1/browser/tabs/activate', {
            method: 'POST',
            body: JSON.stringify({ session_id: sessionId, tab_id: tabId, focus_window: true }),
          });
          showBwResult(`Focused Tab #${tabId}.`);
          await refreshBrowserWindows(true);
        } else if (act === 'release-tab' && tabId > 0) {
          await api('/api/v1/browser/tabs/release', {
            method: 'POST',
            body: JSON.stringify({ session_id: sessionId, tab_id: tabId }),
          });
          showBwResult(`Released agent control badge on Tab #${tabId}.`);
          await refreshBrowserWindows(true);
        }
      } catch (e) {
        showBwResult(`Action failed: ${e.message}`);
        setBwLoader(false);
      }
    });

    async function refreshNow() {
      const d = await api('/api/v1/state');
      renderAll(d);
    }

    function connectSSE() {
      const es = new EventSource('/api/v1/events');
      es.onmessage = (ev) => {
        $('live-dot').className = 'dot';
        try { renderAll(JSON.parse(ev.data)); } catch (_) {}
      };
      es.onerror = () => {
        $('live-dot').className = 'dot offline';
      };
    }

    loadPresets().then(refreshNow).then(connectSSE);
  </script>
</body>
</html>
"""

DASHBOARD_HTML = _RAW_DASHBOARD_HTML.replace(
    "</body>",
    render_app_install_widget(APP_NAME, CANONICAL_URL) + "\n</body>",
    1,
)
