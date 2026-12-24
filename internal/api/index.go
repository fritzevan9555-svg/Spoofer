package api

// The dashboard is a single self-contained page: design tokens from the
// ui-ux-pro-max design system (slate OLED dark, "code dark + run green",
// JetBrains Mono / IBM Plex Sans), inline SVG icons, canvas streaming
// sparklines for live sensors, and a Spoofed/Real toggle that diffs every
// displayed field against the real hardware so a spoof can be verified at a
// glance. No external assets are required - Google Fonts are progressive
// enhancement only, so the page works fully offline on a locked-down box.
const indexHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Spoofer Dashboard</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  :root {
    --bg: #0F172A;
    --card: #1B2336;
    --card-hi: #212B42;
    --muted: #272F42;
    --border: #334155;
    --border-strong: #475569;
    --fg: #F8FAFC;
    --fg-dim: #CBD5E1;
    --muted-fg: #94A3B8;
    --accent: #22C55E;
    --accent-fg: #0F172A;
    --info: #38BDF8;
    --warn: #F59E0B;
    --crit: #EF4444;
    --sans: "IBM Plex Sans", -apple-system, "Segoe UI", Roboto, sans-serif;
    --mono: "JetBrains Mono", ui-monospace, "Cascadia Code", "SF Mono", Menlo, Consolas, monospace;
    --r: 10px;
    --t: 180ms cubic-bezier(.4, 0, .2, 1);
  }
  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; }
  @media (prefers-reduced-motion: reduce) {
    html { scroll-behavior: auto; }
    *, *::before, *::after { animation-duration: .01ms !important; transition-duration: .01ms !important; }
  }
  body {
    margin: 0;
    font-family: var(--sans);
    font-size: 15px;
    line-height: 1.5;
    color: var(--fg);
    background:
      radial-gradient(1100px 380px at 15% -10%, rgba(34,197,94,.07), transparent 60%),
      radial-gradient(900px 340px at 90% -12%, rgba(56,189,248,.05), transparent 60%),
      var(--bg);
    min-height: 100vh;
  }
  .skip {
    position: absolute; left: -9999px; top: 0; z-index: 60;
    background: var(--accent); color: var(--accent-fg);
    padding: 10px 16px; border-radius: 0 0 8px 0; font-weight: 600;
  }
  .skip:focus { left: 0; }
  :focus-visible { outline: 2px solid var(--info); outline-offset: 2px; border-radius: 4px; }

  /* Top bar */
  .topbar {
    position: sticky; top: 0; z-index: 50;
    display: flex; align-items: center; gap: 14px; flex-wrap: wrap;
    padding: 12px 20px;
    background: rgba(15,23,42,.88);
    -webkit-backdrop-filter: blur(10px); backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; font-family: var(--mono); font-weight: 600; letter-spacing: .14em; font-size: 15px; color: var(--fg); }
  .brand svg { color: var(--accent); filter: drop-shadow(0 0 8px rgba(34,197,94,.45)); }
  .brand .ver { color: var(--muted-fg); font-weight: 400; letter-spacing: 0; font-size: 12px; }
  .topbar .spacer { flex: 1; }

  /* Status pill */
  .pill {
    display: inline-flex; align-items: center; gap: 8px;
    font-family: var(--mono); font-size: 12.5px; font-weight: 500;
    padding: 6px 12px; border-radius: 999px; border: 1px solid var(--border-strong);
    color: var(--fg-dim); background: var(--muted);
    max-width: 100%;
  }
  .pill .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--muted-fg); flex: none; }
  .pill.spoofed { color: var(--accent); border-color: rgba(34,197,94,.55); background: rgba(34,197,94,.09); text-shadow: 0 0 10px rgba(34,197,94,.35); }
  .pill.spoofed .dot { background: var(--accent); box-shadow: 0 0 8px rgba(34,197,94,.8); animation: pulse 2.4s ease-in-out infinite; }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: .45; } }
  .diffnote { font-family: var(--mono); font-size: 12px; color: var(--warn); }

  /* Segmented control + buttons */
  .seg { display: inline-flex; border: 1px solid var(--border-strong); border-radius: 9px; overflow: hidden; }
  .seg button {
    appearance: none; border: 0; cursor: pointer;
    font-family: var(--mono); font-size: 12.5px; font-weight: 500;
    padding: 9px 14px; min-height: 36px;
    background: transparent; color: var(--muted-fg);
    transition: background var(--t), color var(--t);
  }
  .seg button + button { border-left: 1px solid var(--border-strong); }
  .seg button:hover { color: var(--fg); background: var(--muted); }
  .seg button[aria-pressed="true"] { background: var(--accent); color: var(--accent-fg); }
  .iconbtn {
    appearance: none; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center; gap: 8px;
    min-width: 44px; min-height: 44px; padding: 0 12px;
    border: 1px solid var(--border-strong); border-radius: 9px;
    background: var(--card); color: var(--fg-dim);
    font-family: var(--mono); font-size: 12.5px;
    transition: border-color var(--t), color var(--t), background var(--t);
  }
  .iconbtn:hover { border-color: var(--accent); color: var(--fg); }
  .iconbtn[aria-pressed="true"] { border-color: var(--warn); color: var(--warn); }
  .clock { font-family: var(--mono); font-size: 12px; color: var(--muted-fg); min-width: 70px; text-align: right; }

  /* Section nav */
  .sections {
    position: sticky; top: 61px; z-index: 40;
    display: flex; gap: 8px; padding: 10px 20px;
    overflow-x: auto; scrollbar-width: thin;
    background: rgba(15,23,42,.82);
    -webkit-backdrop-filter: blur(10px); backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
  }
  .chip {
    flex: none; cursor: pointer; text-decoration: none;
    font-family: var(--mono); font-size: 12.5px; font-weight: 500;
    color: var(--muted-fg); background: var(--card);
    border: 1px solid var(--border); border-radius: 999px;
    padding: 7px 14px; min-height: 34px;
    display: inline-flex; align-items: center; gap: 7px;
    transition: color var(--t), border-color var(--t), background var(--t);
  }
  .chip:hover { color: var(--fg); border-color: var(--border-strong); }
  .chip[aria-current="true"] { color: var(--accent); border-color: rgba(34,197,94,.55); background: rgba(34,197,94,.08); }

  /* Layout */
  main { max-width: 1240px; margin: 0 auto; padding: 22px 20px 60px; }
  section { margin-bottom: 34px; scroll-margin-top: 118px; }
  .sec-head { display: flex; align-items: baseline; gap: 12px; margin: 0 0 14px; }
  .sec-head h2 {
    font-size: 13px; font-weight: 600; letter-spacing: .16em; text-transform: uppercase;
    color: var(--muted-fg); margin: 0;
  }
  .sec-head .rule { flex: 1; height: 1px; background: var(--border); }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(330px, 1fr)); gap: 14px; }

  /* Cards */
  .card {
    background: linear-gradient(180deg, var(--card-hi), var(--card) 42px);
    border: 1px solid var(--border); border-radius: var(--r);
    padding: 14px 16px 10px;
    transition: border-color var(--t);
  }
  .card:hover { border-color: var(--border-strong); }
  .card h3 {
    display: flex; align-items: center; gap: 9px;
    margin: 0 0 10px; font-size: 12px; font-weight: 600;
    letter-spacing: .14em; text-transform: uppercase; color: var(--fg-dim);
  }
  .card h3 svg { color: var(--info); flex: none; }
  .rows { overflow-x: auto; }
  .row {
    display: flex; justify-content: space-between; align-items: baseline; gap: 14px;
    padding: 5px 0; font-size: 13px;
    border-bottom: 1px solid rgba(51,65,85,.45);
  }
  .row:last-child { border-bottom: 0; }
  .k { color: var(--muted-fg); flex: none; }
  .v {
    font-family: var(--mono); font-size: 12.5px; color: var(--fg);
    text-align: right; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 62%;
  }
  .row.diff .v { color: var(--warn); }
  .row.diff .k::after {
    content: ""; display: inline-block; width: 6px; height: 6px; border-radius: 50%;
    background: var(--warn); margin-left: 7px; vertical-align: 1px;
    box-shadow: 0 0 6px rgba(245,158,11,.7);
  }
  .empty { color: var(--muted-fg); font-size: 13px; padding: 6px 0; font-style: italic; }

  /* Sensor charts */
  .charts { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 14px; }
  .chart-card { background: var(--card); border: 1px solid var(--border); border-radius: var(--r); padding: 12px 14px; }
  .chart-top { display: flex; align-items: baseline; justify-content: space-between; gap: 10px; margin-bottom: 6px; }
  .chart-name { font-size: 12px; color: var(--muted-fg); letter-spacing: .04em; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .chart-val { font-family: var(--mono); font-size: 19px; font-weight: 600; }
  .chart-val .unit { font-size: 11px; color: var(--muted-fg); font-weight: 400; margin-left: 3px; }
  .chart-meta { display: flex; align-items: center; gap: 8px; font-family: var(--mono); font-size: 11px; }
  .status-tag { padding: 1px 7px; border-radius: 999px; border: 1px solid; font-size: 10.5px; letter-spacing: .06em; }
  .status-tag.ok { color: var(--accent); border-color: rgba(34,197,94,.5); background: rgba(34,197,94,.08); }
  .status-tag.high { color: var(--warn); border-color: rgba(245,158,11,.5); background: rgba(245,158,11,.08); }
  .status-tag.crit { color: var(--crit); border-color: rgba(239,68,68,.55); background: rgba(239,68,68,.1); }
  .trend { color: var(--muted-fg); }
  canvas.spark { display: block; width: 100%; height: 54px; }

  /* Health */
  .hsum { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }
  .hstat { background: var(--card); border: 1px solid var(--border); border-radius: var(--r); padding: 10px 16px; min-width: 130px; }
  .hstat .n { font-family: var(--mono); font-size: 20px; font-weight: 600; }
  .hstat .l { font-size: 11px; color: var(--muted-fg); letter-spacing: .08em; text-transform: uppercase; }
  .bar { height: 8px; border-radius: 999px; background: var(--muted); overflow: hidden; margin: 6px 0 2px; }
  .bar > span { display: block; height: 100%; border-radius: 999px; transition: width 600ms cubic-bezier(.4, 0, .2, 1); }
  .hrow-top { display: flex; justify-content: space-between; gap: 10px; font-size: 13px; }
  .hrow-top .pct { font-family: var(--mono); font-size: 12.5px; }

  /* Footer */
  footer {
    max-width: 1240px; margin: 0 auto; padding: 18px 20px 34px;
    border-top: 1px solid var(--border);
    font-family: var(--mono); font-size: 11.5px; color: var(--muted-fg);
    display: flex; gap: 18px; flex-wrap: wrap;
  }
  footer code { color: var(--fg-dim); }

  @media (max-width: 640px) {
    .topbar { padding: 10px 12px; gap: 8px; }
    .clock { display: none; }
    main { padding: 16px 12px 44px; }
    .grid, .charts { grid-template-columns: 1fr; }
    section { scroll-margin-top: 150px; }
  }
</style>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="topbar">
  <span class="brand">
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>
    SPOOFER <span class="ver">dashboard</span>
  </span>
  <span class="spacer"></span>
  <span class="pill" id="statusPill" role="status" aria-live="polite"><span class="dot" aria-hidden="true"></span><span id="statusText">loading…</span></span>
  <span class="diffnote" id="diffNote" hidden></span>
  <div class="seg" role="group" aria-label="Data source">
    <button type="button" id="btnSpoofed" aria-pressed="true">Spoofed</button>
    <button type="button" id="btnReal" aria-pressed="false">Real</button>
  </div>
  <button type="button" class="iconbtn" id="btnPause" aria-pressed="false" aria-label="Pause live updates">
    <svg id="pauseIcon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><line x1="9" y1="4" x2="9" y2="20"/><line x1="15" y1="4" x2="15" y2="20"/></svg>
    <span id="pauseLabel">Pause</span>
  </button>
  <span class="clock" id="clock" aria-hidden="true">--:--:--</span>
</header>
<nav class="sections" aria-label="Dashboard sections">
  <a class="chip" href="#computing" data-sec="computing">Computing</a>
  <a class="chip" href="#identity" data-sec="identity">Identity</a>
  <a class="chip" href="#devices" data-sec="devices">Devices</a>
  <a class="chip" href="#sensors" data-sec="sensors">Live sensors</a>
  <a class="chip" href="#health" data-sec="health">Health</a>
</nav>
<main id="main">
  <section id="computing" aria-labelledby="h-computing">
    <div class="sec-head"><h2 id="h-computing">Computing</h2><div class="rule"></div></div>
    <div class="grid" id="grid-computing"></div>
  </section>
  <section id="identity" aria-labelledby="h-identity">
    <div class="sec-head"><h2 id="h-identity">Identity</h2><div class="rule"></div></div>
    <div class="grid" id="grid-identity"></div>
  </section>
  <section id="devices" aria-labelledby="h-devices">
    <div class="sec-head"><h2 id="h-devices">Devices</h2><div class="rule"></div></div>
    <div class="grid" id="grid-devices"></div>
  </section>
  <section id="sensors" aria-labelledby="h-sensors">
    <div class="sec-head"><h2 id="h-sensors">Live sensors</h2><div class="rule"></div></div>
    <div class="charts" id="charts"></div>
    <div class="grid" id="grid-sensors" style="margin-top:14px"></div>
  </section>
  <section id="health" aria-labelledby="h-health">
    <div class="sec-head"><h2 id="h-health">Health</h2><div class="rule"></div></div>
    <div id="healthWrap"></div>
  </section>
</main>
<footer>
  <span>API: <code>/api/report</code> <code>/api/real</code> <code>/api/sensors</code> <code>/api/status</code></span>
  <span>localhost only — no data leaves this machine</span>
  <span id="footRefresh">auto-refresh 3s</span>
</footer>
<noscript><p style="max-width:1240px;margin:20px auto;padding:0 20px;color:#F59E0B">This dashboard needs JavaScript; the JSON API works without it.</p></noscript>
<script>
"use strict";
// ---- state ----------------------------------------------------------------
var viewMode = "spoofed";          // "spoofed" | "real"
var realReport = null;             // fetched once; powers the diff markers
var report = null;                 // active report for the current view
var sensors = null;
var paused = false;
var buffers = {};                  // sensor name -> [{t,v}] rolling window
var diffCount = 0;
var SENSOR_WINDOW = 40;            // ~2 minutes at the 3s poll interval

function $(id) { return document.getElementById(id); }
function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/\n/g, " ");
}
function num(v, d) { return (v == null || isNaN(v)) ? (d == null ? "?" : d) : v; }
function fix1(v) { return (v == null || isNaN(v)) ? "?" : Number(v).toFixed(1); }
// gb formats a disk capacity: one decimal, trailing ".0" stripped, so a real
// 465.9200019836426 GB drive reads "465.9" and a clean 2000 reads "2000".
function gb(v) {
  if (v == null || isNaN(v)) return "?";
  return (Math.round(Number(v) * 10) / 10).toFixed(1).replace(/\.0$/, "");
}

// ---- icons (inline SVG, Lucide-style; no emoji) ---------------------------
var ICON_PATHS = {
  cpu: '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M1 9h3M1 15h3M20 9h3M20 15h3"/>',
  gpu: '<rect x="2" y="7" width="20" height="11" rx="2"/><circle cx="16" cy="12.5" r="2.6"/><path d="M2 12h6M6 18v3M10 18v3"/>',
  ram: '<rect x="2" y="6" width="20" height="10" rx="1"/><path d="M6 16v3M10 16v3M14 16v3M18 16v3M6 9v4M10 9v4M14 9v4M18 9v4"/>',
  npu: '<circle cx="12" cy="12" r="3"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4M5 5l2.5 2.5M16.5 16.5L19 19M19 5l-2.5 2.5M7.5 16.5L5 19"/>',
  disk: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><circle cx="7" cy="7.5" r="1"/><circle cx="7" cy="16.5" r="1"/>',
  id: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="M5 16c.8-1.8 2.3-2.6 4-2.6s3.2.8 4 2.6M15 9h4M15 13h4"/>',
  board: '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="8" y="8" width="5" height="5"/><path d="M16 8h2M16 11h2M8 16h8"/>',
  bios: '<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M9.5 12l2 2 3.5-4"/>',
  tpm: '<rect x="5" y="9" width="14" height="10" rx="2"/><path d="M8 9V6a4 4 0 0 1 8 0v3M12 13v2.5"/>',
  net: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/>',
  display: '<rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
  audio: '<path d="M4 9v6h4l5 4V5L8 9H4z"/><path d="M16.5 8.5a5 5 0 0 1 0 7M19 6a8.5 8.5 0 0 1 0 12"/>',
  cam: '<rect x="2" y="6" width="14" height="12" rx="2"/><path d="M16 10.5l6-3.5v10l-6-3.5"/>',
  usb: '<circle cx="12" cy="20" r="2"/><path d="M12 18V6M8 8l4-4 4 4M6.5 12h11M8 12v-2.5M16 12v-2.5"/><circle cx="8" cy="9" r="1.2"/><rect x="14.8" y="7.8" width="2.4" height="2.4"/>',
  hid: '<rect x="6" y="3" width="12" height="18" rx="6"/><path d="M12 7v4"/>',
  psu: '<path d="M13 2L4.5 13.5H11L9.5 22 19 9.5h-6.5z"/>',
  fan: '<circle cx="12" cy="12" r="2"/><path d="M12 10c0-4 -1-6 2.5-6C17 4 17 8 12 10zM14 12c4 0 6-1 6 2.5 0 2.5-4 2.5-6-2.5zM12 14c0 4 1 6-2.5 6C7 20 7 16 12 14zM10 12c-4 0-6 1-6-2.5C4 7 8 7 10 12z"/>',
  batt: '<rect x="2" y="8" width="18" height="9" rx="2"/><path d="M22 11v3M6 11v3M9.5 11v3"/>',
  activity: '<path d="M3 12h4l3 8 4-16 3 8h4"/>',
  pulse: '<path d="M3 12h4l2 5 3-10 2 5h7"/>',
  gauge: '<path d="M12 21a9 9 0 1 1 9-9"/><path d="M12 12l5-3"/><circle cx="12" cy="12" r="1.6"/>',
  heart: '<path d="M12 21S4 14.5 4 9.5C4 6.5 6.5 4 9.5 4c1.8 0 3 .9 2.5 2 .5-1.1 1.7-2 3.5-2C18.5 4 21 6.5 21 9.5 21 14.5 12 21 12 21z"/>'
};
function icon(name, size) {
  var s = size || 15;
  return '<svg width="' + s + '" height="' + s + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (ICON_PATHS[name] || "") + "</svg>";
}
// ---- row / card builders ---------------------------------------------------
// row(label, value, realVal): in spoofed view, when realVal is provided and
// differs from value the row gets a diff marker (amber dot + tooltip), so a
// spoof can be verified at a glance. Color is never the only signal.
function row(label, value, realVal) {
  var v = value == null || value === "" ? "—" : value;
  var rv = realVal == null ? null : String(realVal);
  var isDiff = viewMode === "spoofed" && rv != null && String(v) !== "—" && String(v) !== rv;
  if (isDiff) diffCount++;
  var title = isDiff ? ' title="real hardware: ' + esc(rv) + '"' : "";
  return '<div class="row' + (isDiff ? " diff" : "") + '"' + title + '>' +
    '<span class="k">' + esc(label) + "</span>" +
    '<span class="v">' + esc(v) + "</span></div>";
}
function card(iconName, title, rowsHtml) {
  return '<div class="card"><h3>' + icon(iconName) + esc(title) + "</h3>" +
    '<div class="rows">' + (rowsHtml || '<div class="empty">no data</div>') + "</div></div>";
}
function rget(o) { // safe path getter for the optional report sections
  var out = o;
  for (var i = 1; i < arguments.length; i++) {
    if (out == null) return null;
    out = out[arguments[i]];
  }
  return out == null ? null : out;
}
// paired builds rows from the active report and (when available) the real
// report so every field can be diffed.
function paired(getVal) {
  var cur = report, real = (viewMode === "spoofed" && realReport) ? realReport : null;
  return getVal(cur, real);
}

// ---- Computing -------------------------------------------------------------
function renderComputing() {
  var g = $("grid-computing");
  var html = "";
  html += paired(function (c, r) {
    return card("cpu", "CPU",
      row("Model", rget(c, "cpu", "model"), rget(r, "cpu", "model")) +
      row("Vendor", rget(c, "cpu", "vendor"), rget(r, "cpu", "vendor")) +
      row("Cores / Threads", num(rget(c, "cpu", "coresPerSocket")) + "C / " + num(rget(c, "cpu", "logicalProcessors")) + "T",
        num(rget(r, "cpu", "coresPerSocket")) + "C / " + num(rget(r, "cpu", "logicalProcessors")) + "T") +
      row("Clock", fix1(rget(c, "cpu", "baseClockMHz")) + " / " + fix1(rget(c, "cpu", "boostClockMHz")) + " MHz",
        fix1(rget(r, "cpu", "baseClockMHz")) + " / " + fix1(rget(r, "cpu", "boostClockMHz")) + " MHz") +
      row("Codename", rget(c, "cpu", "codename"), rget(r, "cpu", "codename")) +
      row("Temp", fix1(rget(c, "cpu", "tempC")) + " °C", fix1(rget(r, "cpu", "tempC")) + " °C"));
  });
  html += paired(function (c, r) {
    return card("gpu", "GPU",
      row("Model", rget(c, "gpu", "name"), rget(r, "gpu", "name")) +
      row("Memory", num(rget(c, "gpu", "memoryMB")) + " MB " + (rget(c, "gpu", "memoryType") || ""),
        num(rget(r, "gpu", "memoryMB")) + " MB " + (rget(r, "gpu", "memoryType") || "")) +
      row("Driver", rget(c, "gpu", "driverVersion"), rget(r, "gpu", "driverVersion")) +
      row("Temp", fix1(rget(c, "gpu", "tempC")) + " °C", fix1(rget(r, "gpu", "tempC")) + " °C"));
  });
  html += paired(function (c, r) {
    var mods = rget(c, "ram", "modules") || [];
    var rmods = rget(r, "ram", "modules") || [];
    return card("ram", "RAM",
      row("Total", num(rget(c, "ram", "totalGB")) + " GB " + (rget(c, "ram", "type") || ""),
        num(rget(r, "ram", "totalGB")) + " GB " + (rget(r, "ram", "type") || "")) +
      row("Speed", num(rget(c, "ram", "speedMHz")) + " MHz", num(rget(r, "ram", "speedMHz")) + " MHz") +
      row("Modules", String(mods.length), String(rmods.length)) +
      (mods[0] ? row("Module 0", rget(mods[0], "partNumber") || rget(mods[0], "serial") || "installed",
        rget(rmods[0], "partNumber") || rget(rmods[0], "serial") || "installed") : ""));
  });
  html += paired(function (c, r) {
    return card("npu", "NPU",
      row("Model", rget(c, "npu", "present") ? rget(c, "npu", "name") : "None",
        rget(r, "npu", "present") ? rget(r, "npu", "name") : "None") +
      row("TOPS", num(rget(c, "npu", "tops")), num(rget(r, "npu", "tops"))));
  });
  html += paired(function (c, r) {
    var drives = rget(c, "storage", "drives") || [];
    var rdrives = rget(r, "storage", "drives") || [];
    var rows = "";
    for (var i = 0; i < drives.length; i++) {
      var d = drives[i], rd = rdrives[i] || {};
      rows += row(d.model || ("Drive " + i),
        gb(d.capacityGB) + " GB · " + (d.mediaType || "") + (d.serial ? " · SN " + d.serial : ""),
        gb(rd.capacityGB) + " GB · " + (rd.mediaType || "") + (rd.serial ? " · SN " + rd.serial : ""));
    }
    return card("disk", "Storage", rows);
  });
  g.innerHTML = html;
}

// ---- Identity --------------------------------------------------------------
function renderIdentity() {
  var g = $("grid-identity");
  var html = "";
  html += paired(function (c, r) {
    return card("id", "Machine identifiers",
      row("Machine GUID", rget(c, "identifiers", "machineGUID"), rget(r, "identifiers", "machineGUID")) +
      row("System UUID", rget(c, "identifiers", "computerSystemUUID"), rget(r, "identifiers", "computerSystemUUID")) +
      row("Product ID", rget(c, "identifiers", "productID"), rget(r, "identifiers", "productID")) +
      row("SKU", rget(c, "identifiers", "computerSystemSKU"), rget(r, "identifiers", "computerSystemSKU")) +
      row("OS build", rget(c, "identifiers", "osBuild"), rget(r, "identifiers", "osBuild")) +
      row("Installed", rget(c, "identifiers", "installationDate"), rget(r, "identifiers", "installationDate")) +
      row("Computer name", rget(c, "identifiers", "computerName"), rget(r, "identifiers", "computerName")));
  });
  html += paired(function (c, r) {
    return card("board", "Platform",
      row("OS", rget(c, "host", "os"), rget(r, "host", "os")) +
      row("Hostname", rget(c, "host", "hostname"), rget(r, "host", "hostname")) +
      row("Arch", rget(c, "host", "arch"), rget(r, "host", "arch")) +
      row("Domain", rget(c, "identifiers", "domain") || "—", rget(r, "identifiers", "domain") || "—") +
      row("Workgroup", rget(c, "identifiers", "workgroup"), rget(r, "identifiers", "workgroup")) +
      row("Primary DNS", rget(c, "identifiers", "primaryDNS"), rget(r, "identifiers", "primaryDNS")));
  });
  html += paired(function (c, r) {
    return card("board", "Motherboard",
      row("Board", (rget(c, "motherboard", "manufacturer") || "") + " " + (rget(c, "motherboard", "model") || ""),
        (rget(r, "motherboard", "manufacturer") || "") + " " + (rget(r, "motherboard", "model") || "")) +
      row("Version", rget(c, "motherboard", "version"), rget(r, "motherboard", "version")) +
      row("Serial", rget(c, "motherboard", "serial"), rget(r, "motherboard", "serial")));
  });
  html += paired(function (c, r) {
    return card("bios", "BIOS / UEFI",
      row("Vendor", rget(c, "bios", "vendor"), rget(r, "bios", "vendor")) +
      row("Version", rget(c, "bios", "version"), rget(r, "bios", "version")) +
      row("Date", rget(c, "bios", "date"), rget(r, "bios", "date")) +
      row("Firmware type", rget(c, "bios", "firmimeType"), rget(r, "bios", "firmimeType")) +
      row("Secure Boot", String(rget(c, "bios", "secureBoot")), String(rget(r, "bios", "secureBoot"))));
  });
  html += paired(function (c, r) {
    return card("tpm", "TPM",
      row("Present", String(rget(c, "tpm", "present")), String(rget(r, "tpm", "present"))) +
      row("Spec", rget(c, "tpm", "specVersion"), rget(r, "tpm", "specVersion")) +
      row("Manufacturer", rget(c, "tpm", "manufacturer"), rget(r, "tpm", "manufacturer")));
  });
  g.innerHTML = html;
}
// ---- Devices ---------------------------------------------------------------
function renderDevices() {
  var g = $("grid-devices");
  var html = "";
  html += paired(function (c, r) {
    var ads = rget(c, "network", "adapters") || [];
    var rads = rget(r, "network", "adapters") || [];
    var rows = "";
    for (var i = 0; i < ads.length; i++) {
      var a = ads[i], ra = rads[i] || {};
      rows += row(a.name || ("Adapter " + i),
        (a.adapterType || "") + " · " + (a.mac || "no MAC"),
        (ra.adapterType || "") + " · " + (ra.mac || "no MAC"));
    }
    return card("net", "Network adapters", rows);
  });
  html += paired(function (c, r) {
    var ds = rget(c, "displays") || [], rds = rget(r, "displays") || [];
    var rows = "";
    for (var i = 0; i < ds.length; i++) {
      var d = ds[i], rd = rds[i] || {};
      rows += row(d.name || ("Display " + i),
        num(d.resolution) + " @ " + num(d.refreshHz) + " Hz",
        num(rd.resolution) + " @ " + num(rd.refreshHz) + " Hz");
    }
    return card("display", "Displays", rows);
  });
  html += paired(function (c, r) {
    var as = rget(c, "audio") || [], ras = rget(r, "audio") || [];
    var rows = "";
    for (var i = 0; i < as.length; i++) {
      rows += row(as[i].name || ("Audio " + i), as[i].deviceType || "", rget(ras[i], "deviceType") || "");
    }
    return card("audio", "Audio", rows);
  });
  html += paired(function (c, r) {
    var ws = rget(c, "webcams") || [], rws = rget(r, "webcams") || [];
    var rows = "";
    for (var i = 0; i < ws.length; i++) {
      rows += row(ws[i].name || ("Webcam " + i), ws[i].resolution || "", rget(rws[i], "resolution") || "");
    }
    return card("cam", "Webcams", rows);
  });
  html += paired(function (c, r) {
    var us = rget(c, "usb") || [], rus = rget(r, "usb") || [];
    var rows = "";
    for (var i = 0; i < us.length; i++) {
      var u = us[i], ru = rus[i] || {};
      rows += row(u.name || ("USB " + i),
        (u.vendorId || "") + ":" + (u.productId || ""),
        (ru.vendorId || "") + ":" + (ru.productId || ""));
    }
    return card("usb", "USB devices", rows);
  });
  html += paired(function (c, r) {
    var ps = rget(c, "peripherals") || [], rps = rget(r, "peripherals") || [];
    var rows = "";
    for (var i = 0; i < ps.length; i++) {
      var p = ps[i], rp = rps[i] || {};
      rows += row(p.name || ("Peripheral " + i),
        (p.manufacturer || "") + (p.wireless ? " · wireless" : "") + (p.serial ? " · SN " + p.serial : ""),
        (rp.manufacturer || "") + (rp.wireless ? " · wireless" : "") + (rp.serial ? " · SN " + rp.serial : ""));
    }
    return card("hid", "Peripherals", rows);
  });
  html += paired(function (c, r) {
    return card("psu", "Power supply",
      row("PSU", (rget(c, "power", "psuVendor") || "") + " " + (rget(c, "power", "psuModel") || ""),
        (rget(r, "power", "psuVendor") || "") + " " + (rget(r, "power", "psuModel") || "")) +
      row("Wattage", num(rget(c, "power", "psuWattage")) + " W " + (rget(c, "power", "psuEfficiency") || ""),
        num(rget(r, "power", "psuWattage")) + " W " + (rget(r, "power", "psuEfficiency") || "")));
  });
  html += paired(function (c, r) {
    var fans = rget(c, "cooling", "fans") || [], rfans = rget(r, "cooling", "fans") || [];
    var rows = "";
    for (var i = 0; i < fans.length; i++) {
      var f = fans[i], rf = rfans[i] || {};
      rows += row(f.name || ("Fan " + i),
        num(f.rpm) + " RPM" + (f.type ? " · " + f.type : ""),
        num(rf.rpm) + " RPM" + (rf.type ? " · " + rf.type : ""));
    }
    return card("fan", "Cooling", rows);
  });
  html += paired(function (c, r) {
    var bs = rget(c, "batteries") || [], rbs = rget(r, "batteries") || [];
    var rows = "";
    for (var i = 0; i < bs.length; i++) {
      var b = bs[i], rb = rbs[i] || {};
      rows += row(b.name || ("Battery " + i),
        num(b.healthPercent) + "% health · " + num(b.cycleCount) + " cycles",
        num(rb.healthPercent) + "% health · " + num(rb.cycleCount) + " cycles");
    }
    return card("batt", "Batteries", rows);
  });
  g.innerHTML = html;
}

// ---- Sensors (static rows; charts are drawn separately) --------------------
function renderSensors() {
  var g = $("grid-sensors");
  if (!sensors) { g.innerHTML = '<div class="empty">sensors unavailable</div>'; return; }
  var html = "";
  function groupRows(list) {
    var rows = "";
    for (var i = 0; i < (list || []).length; i++) {
      var s = list[i];
      rows += row(s.name, fix1(s.value) + " " + (s.unit || ""), null);
    }
    return rows;
  }
  html += card("activity", "Clocks", groupRows(sensors.clockSpeeds));
  html += card("gauge", "Voltages", groupRows(sensors.voltages));
  g.innerHTML = html;
}

// ---- Health ----------------------------------------------------------------
function renderHealth() {
  var w = $("healthWrap");
  var h = rget(report, "health");
  if (!h) { w.innerHTML = '<div class="empty">no health data</div>'; return; }
  var html = '<div class="hsum">' +
    '<div class="hstat"><div class="n">' + esc(h.overall || "?") + '</div><div class="l">overall</div></div>' +
    '<div class="hstat"><div class="n">' + fix1(h.uptimeHours) + ' h</div><div class="l">uptime</div></div>' +
    '<div class="hstat"><div class="n">' + num(h.bootCount) + '</div><div class="l">boots</div></div>' +
    '<div class="hstat"><div class="n">' + num(h.criticalErrors) + '</div><div class="l">critical errors</div></div>' +
    "</div>";
  var comps = h.components || [];
  if (!comps.length) { w.innerHTML = html + '<div class="empty">no component data</div>'; return; }
  var cards = "";
  for (var i = 0; i < comps.length; i++) {
    var c = comps[i];
    var pct = Math.max(0, Math.min(100, Number(c.healthPercent) || 0));
    var st = (c.status || "unknown").toLowerCase();
    var color = st === "healthy" ? "var(--accent)" : st === "warning" ? "var(--warn)" : st === "failing" ? "var(--crit)" : "var(--muted-fg)";
    var title = "lifespan ~" + num(c.estLifespanDays) + " d · power-on " + num(c.powerOnHours) + " h · errors " + num(c.errorCount);
    cards += '<div class="card" title="' + esc(title) + '">' +
      '<div class="hrow-top"><span>' + esc(c.component) + '</span>' +
      '<span class="pct" style="color:' + color + '">' + fix1(c.healthPercent) + "% · " + esc(c.status || "Unknown") + "</span></div>" +
      '<div class="bar" role="img" aria-label="' + esc(c.component) + " health " + fix1(c.healthPercent) + " percent, " + esc(c.status || "unknown") + '">' +
      '<span style="width:' + pct + "%;background:" + color + '"></span></div>' +
      (c.notes ? '<div class="empty">' + esc(c.notes) + "</div>" : "") +
      "</div>";
  }
  w.innerHTML = html + '<div class="grid">' + cards + "</div>";
}
// ---- live sensor charts (canvas streaming sparklines) ----------------------
// Guidance: streaming area charts, current value + status text (never color
// alone), ~2 minute rolling buffer, pause control, reduced-motion friendly.
function pushSensorBuffers() {
  if (!sensors) return;
  var groups = ["temperatures", "powerDraws", "fanSpeeds"];
  var now = Date.now();
  for (var g = 0; g < groups.length; g++) {
    var list = sensors[groups[g]] || [];
    for (var i = 0; i < list.length; i++) {
      var s = list[i];
      var b = buffers[s.name] || (buffers[s.name] = []);
      b.push({ t: now, v: s.value });
      if (b.length > SENSOR_WINDOW) b.shift();
    }
  }
}
function sensorStatus(s) {
  if (s.critical && s.value >= s.critical) return "crit";
  if (s.high && s.value >= s.high) return "high";
  return "ok";
}
var STATUS_COLOR = { ok: "#22C55E", high: "#F59E0B", crit: "#EF4444" };
var STATUS_LABEL = { ok: "OK", high: "HIGH", crit: "CRIT" };
function drawChart(cv, s, buf) {
  var dpr = window.devicePixelRatio || 1;
  var w = cv.clientWidth || 260, h = 54;
  if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
    cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr);
  }
  var ctx = cv.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  if (!buf || buf.length < 2) {
    ctx.fillStyle = "#475569"; ctx.font = "11px monospace";
    ctx.fillText("collecting…", 6, h / 2 + 4);
    return;
  }
  var min = Infinity, max = -Infinity;
  for (var i = 0; i < buf.length; i++) {
    if (buf[i].v < min) min = buf[i].v;
    if (buf[i].v > max) max = buf[i].v;
  }
  if (max - min < 1e-9) { max = min + 1; }
  var pad = 4;
  var x = function (i) { return pad + (w - 2 * pad) * i / (buf.length - 1); };
  var y = function (v) { return h - pad - (h - 2 * pad) * (v - min) / (max - min); };
  var color = STATUS_COLOR[sensorStatus(s)];
  // area fill
  ctx.beginPath();
  ctx.moveTo(x(0), h);
  for (var i2 = 0; i2 < buf.length; i2++) ctx.lineTo(x(i2), y(buf[i2].v));
  ctx.lineTo(x(buf.length - 1), h);
  ctx.closePath();
  var grad = ctx.createLinearGradient(0, 0, 0, h);
  grad.addColorStop(0, color + "44"); grad.addColorStop(1, color + "05");
  ctx.fillStyle = grad; ctx.fill();
  // line
  ctx.beginPath();
  for (var i3 = 0; i3 < buf.length; i3++) {
    if (i3 === 0) ctx.moveTo(x(i3), y(buf[i3].v)); else ctx.lineTo(x(i3), y(buf[i3].v));
  }
  ctx.strokeStyle = color; ctx.lineWidth = 1.6; ctx.stroke();
  // current-value dot
  var lx = x(buf.length - 1), ly = y(buf[buf.length - 1].v);
  ctx.beginPath(); ctx.arc(lx, ly, 2.6, 0, Math.PI * 2);
  ctx.fillStyle = color; ctx.fill();
}
function renderCharts() {
  var wrap = $("charts");
  if (!sensors) { wrap.innerHTML = '<div class="empty">sensors unavailable</div>'; return; }
  var groups = [
    { key: "temperatures", label: "Temperatures" },
    { key: "powerDraws", label: "Power draw" },
    { key: "fanSpeeds", label: "Fan speeds" }
  ];
  var html = "";
  for (var g = 0; g < groups.length; g++) {
    var list = sensors[groups[g].key] || [];
    for (var i = 0; i < list.length; i++) {
      var s = list[i];
      var st = sensorStatus(s);
      var buf = buffers[s.name] || [];
      var delta = buf.length >= 2 ? buf[buf.length - 1].v - buf[buf.length - 2].v : 0;
      var arrow = delta > 0.05 ? "▲" : delta < -0.05 ? "▼" : "▬";
      var deltaTxt = (delta >= 0 ? "+" : "") + delta.toFixed(1);
      html += '<div class="chart-card">' +
        '<div class="chart-top"><span class="chart-name" title="' + esc(s.name) + '">' + esc(s.name) + "</span>" +
        '<span class="chart-val">' + fix1(s.value) + '<span class="unit">' + esc(s.unit || "") + "</span></span></div>" +
        '<canvas class="spark" id="spark-' + i + '" role="img" aria-label="' + esc(s.name) + " " + fix1(s.value) + " " + esc(s.unit || "") + ", status " + STATUS_LABEL[st] + ", trend " + deltaTxt + '"></canvas>' +
        '<div class="chart-meta"><span class="status-tag ' + st + '">' + STATUS_LABEL[st] + "</span>" +
        '<span class="trend" aria-hidden="true">' + arrow + " " + deltaTxt + "</span>" +
        (s.high ? '<span class="trend">high ' + fix1(s.high) + "</span>" : "") +
        (s.critical ? '<span class="trend">crit ' + fix1(s.critical) + "</span>" : "") +
        "</div></div>";
    }
  }
  wrap.innerHTML = html || '<div class="empty">no live sensors reported</div>';
  // draw after DOM insert
  var idx = 0;
  for (var g2 = 0; g2 < groups.length; g2++) {
    var list2 = sensors[groups[g2].key] || [];
    for (var i2 = 0; i2 < list2.length; i2++) {
      var cv = $("spark-" + idx);
      if (cv) drawChart(cv, list2[i2], buffers[list2[i2].name]);
      idx++;
    }
  }
}

// ---- status pill -------------------------------------------------------------
function renderStatus(st) {
  var pill = $("statusPill"), txt = $("statusText"), note = $("diffNote");
  pill.classList.remove("spoofed");
  if (st && st.applied) {
    pill.classList.add("spoofed");
    var at = (st.appliedAt || "").slice(0, 19).replace("T", " ");
    txt.textContent = "SPOOFED · " + (st.profile || "profile") + (at ? " · " + at + "Z" : "");
  } else {
    txt.textContent = "REAL HARDWARE";
  }
  if (viewMode === "spoofed" && realReport && diffCount > 0) {
    note.hidden = false;
    note.textContent = diffCount + (diffCount === 1 ? " field" : " fields") + " differ from real hardware";
  } else {
    note.hidden = true;
    note.textContent = "";
  }
}

// ---- loader -------------------------------------------------------------------
var spoofedReport = null;
function applyView() {
  report = viewMode === "spoofed" ? (spoofedReport || realReport) : (realReport || spoofedReport);
}
function renderAll(st) {
  diffCount = 0;
  applyView();
  renderComputing();
  renderIdentity();
  renderDevices();
  renderSensors();
  renderHealth();
  renderCharts();
  renderStatus(st);
}
function load() {
  var jobs = [
    fetch("/api/status").then(function (r) { return r.json(); }).catch(function () { return null; }),
    fetch("/api/report").then(function (r) { return r.json(); }).catch(function () { return null; }),
    fetch("/api/sensors").then(function (r) { return r.json(); }).catch(function () { return null; })
  ];
  Promise.all(jobs).then(function (res) {
    var st = res[0], rep = res[1], sen = res[2];
    if (rep) spoofedReport = rep;
    if (sen) { sensors = sen; pushSensorBuffers(); }
    lastStatus = st;
    $("clock").textContent = new Date().toTimeString().slice(0, 8);
    renderAll(st);
  });
}
function loadRealOnce() {
  fetch("/api/real").then(function (r) { return r.json(); }).then(function (rep) {
    realReport = rep;
    renderAll(lastStatus);
  }).catch(function () { /* diff markers stay off */ });
}

// ---- controls ------------------------------------------------------------------
function setView(mode) {
  if (viewMode === mode) return;
  viewMode = mode;
  $("btnSpoofed").setAttribute("aria-pressed", String(mode === "spoofed"));
  $("btnReal").setAttribute("aria-pressed", String(mode === "real"));
  renderAll(lastStatus);
}
var lastStatus = null;
function setPaused(p) {
  paused = p;
  var btn = $("btnPause");
  btn.setAttribute("aria-pressed", String(p));
  btn.setAttribute("aria-label", p ? "Resume live updates" : "Pause live updates");
  $("pauseLabel").textContent = p ? "Resume" : "Pause";
  $("pauseIcon").innerHTML = p
    ? '<polygon points="6 3 20 12 6 21 6 3" fill="currentColor" stroke="none"></polygon>'
    : '<line x1="9" y1="4" x2="9" y2="20"></line><line x1="15" y1="4" x2="15" y2="20"></line>';
  $("footRefresh").textContent = p ? "updates paused" : "auto-refresh 3s";
}

// ---- scroll spy ------------------------------------------------------------------
function initSpy() {
  if (!("IntersectionObserver" in window)) return;
  var chips = document.querySelectorAll(".chip");
  var obs = new IntersectionObserver(function (entries) {
    for (var i = 0; i < entries.length; i++) {
      if (!entries[i].isIntersecting) continue;
      var id = entries[i].target.id;
      for (var j = 0; j < chips.length; j++) {
        chips[j].setAttribute("aria-current", String(chips[j].getAttribute("data-sec") === id));
      }
    }
  }, { rootMargin: "-30% 0px -60% 0px" });
  var secs = document.querySelectorAll("main section");
  for (var i = 0; i < secs.length; i++) obs.observe(secs[i]);
}

// ---- init -------------------------------------------------------------------------
$("btnSpoofed").addEventListener("click", function () { setView("spoofed"); });
$("btnReal").addEventListener("click", function () { setView("real"); });
$("btnPause").addEventListener("click", function () { setPaused(!paused); });
var resizeTimer = null;
window.addEventListener("resize", function () {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(renderCharts, 150);
});
loadRealOnce();
load();
setInterval(function () { if (!paused) load(); }, 3000);
initSpy();
</script>
</body>
</html>`
