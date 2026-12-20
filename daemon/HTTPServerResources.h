/*
* Copyright (c) 2013-2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef HTTP_SERVER_RESOURCES_H__
#define HTTP_SERVER_RESOURCES_H__

namespace i2p
{
namespace http
{
	const std::string itoopieFavicon =
		"data:image/png;base64,"
		"iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAAXNSR0IArs4c6QAAAARnQU1BAACx"
		"jwv8YQUAAAAJcEhZcwAALiIAAC4iAari3ZIAAAAHdElNRQfgCQsUNSZrkhi1AAAAGXRFWHRTb2Z0"
		"d2FyZQBwYWludC5uZXQgNC4wLjEyQwRr7AAAAoJJREFUOE9jwAUqi4Q1oEwwcDTV1+5sETaBclGB"
		"vb09C5QJB6kWpvFQJoOCeLC5kmjEHCgXE2SlyETLi3h6QrkM4VL+ssWSCZUgtopITLKqaOotRTEn"
		"cbAkLqAkGtOqLBLVAWLXyWSVFkkmRiqLxuaqiWb/VBYJMAYrwgckJY25VEUzniqKhjU2y+RtCRSP"
		"6lUXy/1jIBV5tlYxZUaFVMq2NInwIi9hO8fSfOEAqDZUoCwal6MulvOvyS7gi69K4j9zxZT/m0ps"
		"/28ptvvvquXXryIa7QYMMdTwqi0WNtVi0GIDseXl7TnUxFKfnGlxAGp0+D8j2eH/8Ub7/9e7nf7X"
		"+Af/B7rwt6pI0h0l0WhQADOC9DBkhSirpImHNVZKp24ukkyoshGLnN8d5fA/y13t/44Kq/8hlnL/"
		"z7fZ/58f6vcxSNpbVUVFhV1RLNBVTsQzVYZPSwhsCAhkiIfpNMrkbO6TLf071Sfk/5ZSi/+7q6z/"
		"P5ns+v9mj/P/CpuI/20y+aeNGYxZoVoYGmsF3aFMBAAZlCwftnF9ke3//bU2//fXWP8/UGv731Am"
		"+V+DdNblSqnUYqhSTKAiYSOqJBrVqiaa+S3UNPr/gmyH/xuKXf63hnn/B8bIP0UxHfEyyeSNQKVM"
		"EB1AEB2twhcTLp+gIBJUoyKasEpVJHmqskh8qryovUG/ffCHHRU2q/Tk/YuB6eGPsbExa7ZkpLu1"
		"oLEcVDtuUCgV1w60rQzElpRUE1EVSX0BYidHiInXF4nagNhYQW60EF+ApH1ktni0A1SIITSUgVlZ"
		"JHYnlIsfzJjIp9xZKswL5YKBHL+coKJoRDaUSzoozxHVrygQU4JykQADAwAT5b1NHtwZugAAAABJ"
		"RU5ErkJggg==";

	// bundled modern offline stylesheet (supports dark/light/system themes, zero external resources)
	const std::string internalCSS =
R"CSS(
:root {
	--bg: #f4f6fb;
	--surface: #ffffff;
	--surface-alt: #eef2f8;
	--border: #d8e0ec;
	--text: #152033;
	--text-muted: #5a6a85;
	--accent: #7c3aed;
	--accent-hover: #6d28d9;
	--accent-soft: rgba(124, 58, 237, 0.12);
	--ok: #16a34a;
	--ok-soft: rgba(22, 163, 74, 0.13);
	--warn: #d97706;
	--warn-soft: rgba(217, 119, 6, 0.14);
	--err: #dc2626;
	--err-soft: rgba(220, 38, 38, 0.13);
	--info: #2563eb;
	--info-soft: rgba(37, 99, 235, 0.12);
	--shadow: 0 1px 3px rgba(15, 23, 42, 0.06), 0 4px 14px rgba(15, 23, 42, 0.04);
	--radius: 10px;
	--mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
	--sans: system-ui, -apple-system, "Segoe UI", Roboto, Ubuntu, Cantarell, sans-serif;
	--main-bg-color: var(--bg);
	--main-text-color: var(--text);
	--main-link-color: var(--accent);
	--main-link-hover-color: #ffffff;
}
@media (prefers-color-scheme: dark) {
	:root:not([data-theme="light"]):not([data-theme="white"]) {
		--bg: #0f141e;
		--surface: #171e2c;
		--surface-alt: #1f293b;
		--border: #2a374f;
		--text: #e6edf7;
		--text-muted: #8fa1bc;
		--accent: #a78bfa;
		--accent-hover: #c4b5fd;
		--accent-soft: rgba(167, 139, 250, 0.16);
		--ok: #22c55e;
		--ok-soft: rgba(34, 197, 94, 0.16);
		--warn: #f59e0b;
		--warn-soft: rgba(245, 158, 11, 0.16);
		--err: #ef4444;
		--err-soft: rgba(239, 68, 68, 0.16);
		--info: #60a5fa;
		--info-soft: rgba(96, 165, 250, 0.16);
		--shadow: 0 2px 6px rgba(0, 0, 0, 0.35);
	}
}
:root[data-theme="dark"], :root[data-theme="black"] {
	--bg: #0f141e;
	--surface: #171e2c;
	--surface-alt: #1f293b;
	--border: #2a374f;
	--text: #e6edf7;
	--text-muted: #8fa1bc;
	--accent: #a78bfa;
	--accent-hover: #c4b5fd;
	--accent-soft: rgba(167, 139, 250, 0.16);
	--ok: #22c55e;
	--ok-soft: rgba(34, 197, 94, 0.16);
	--warn: #f59e0b;
	--warn-soft: rgba(245, 158, 11, 0.16);
	--err: #ef4444;
	--err-soft: rgba(239, 68, 68, 0.16);
	--info: #60a5fa;
	--info-soft: rgba(96, 165, 250, 0.16);
	--shadow: 0 2px 6px rgba(0, 0, 0, 0.35);
}
:root[data-theme="black"] {
	--bg: #111111;
	--surface: #1a1a1a;
	--surface-alt: #242424;
	--border: #333333;
	--text: #22c55e;
	--accent: #c084fc;
}
* { box-sizing: border-box; }
body {
	font: 14px/1.55 var(--sans);
	margin: 0;
	padding: 0;
	background: var(--bg);
	color: var(--text);
	min-height: 100vh;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.topbar {
	background: var(--surface);
	border-bottom: 1px solid var(--border);
	padding: 12px 24px;
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 16px;
	position: sticky;
	top: 0;
	z-index: 20;
}
.brand {
	display: flex;
	align-items: center;
	gap: 10px;
	font-size: 18px;
	font-weight: 700;
	color: var(--text);
}
.brand a { color: inherit; text-decoration: none; }
.brand-badge {
	font-size: 11px;
	font-weight: 600;
	padding: 2px 8px;
	border-radius: 999px;
	background: var(--accent-soft);
	color: var(--accent);
	font-family: var(--mono);
}
.topbar-meta {
	display: flex;
	align-items: center;
	gap: 10px;
	flex-wrap: wrap;
	font-size: 12px;
	color: var(--text-muted);
}
.wrapper {
	max-width: 1280px;
	margin: 0 auto;
	padding: 20px 24px 40px;
	display: grid;
	grid-template-columns: 215px minmax(0, 1fr);
	gap: 22px;
	align-items: start;
}
.menu {
	background: var(--surface);
	border: 1px solid var(--border);
	border-radius: var(--radius);
	padding: 10px;
	box-shadow: var(--shadow);
	position: sticky;
	top: 72px;
	display: flex;
	flex-direction: column;
	gap: 2px;
}
.menu a {
	display: flex;
	align-items: center;
	justify-content: space-between;
	padding: 8px 12px;
	border-radius: 7px;
	color: var(--text);
	font-weight: 500;
	text-decoration: none;
	transition: background 0.12s ease, color 0.12s ease;
}
.menu a:hover { background: var(--surface-alt); color: var(--accent); text-decoration: none; }
.menu a.active { background: var(--accent-soft); color: var(--accent); font-weight: 600; }
.menu-sep { height: 1px; background: var(--border); margin: 6px 4px; }
.content { min-width: 0; }
.card {
	background: var(--surface);
	border: 1px solid var(--border);
	border-radius: var(--radius);
	padding: 16px 18px;
	box-shadow: var(--shadow);
	margin-bottom: 16px;
}
.card-title {
	font-size: 13px;
	font-weight: 700;
	text-transform: uppercase;
	letter-spacing: 0.04em;
	color: var(--text-muted);
	margin: 0 0 12px 0;
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 8px;
}
.health-banner {
	display: flex;
	flex-direction: column;
	gap: 12px;
	border-left: 4px solid var(--ok);
}
.health-banner.health-ok { border-left-color: var(--ok); }
.health-banner.health-starting { border-left-color: var(--info); }
.health-banner.health-degraded { border-left-color: var(--warn); }
.health-banner.health-error { border-left-color: var(--err); }
.health-head {
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 12px;
	flex-wrap: wrap;
}
.health-title {
	display: flex;
	align-items: center;
	gap: 10px;
	font-size: 17px;
	font-weight: 700;
}
.health-dot {
	width: 11px;
	height: 11px;
	border-radius: 50%;
	display: inline-block;
	flex-shrink: 0;
}
.health-ok .health-dot { background: var(--ok); box-shadow: 0 0 0 4px var(--ok-soft); }
.health-starting .health-dot { background: var(--info); box-shadow: 0 0 0 4px var(--info-soft); }
.health-degraded .health-dot { background: var(--warn); box-shadow: 0 0 0 4px var(--warn-soft); }
.health-error .health-dot { background: var(--err); box-shadow: 0 0 0 4px var(--err-soft); }
.health-checks {
	display: flex;
	flex-wrap: wrap;
	gap: 8px;
}
.pill {
	display: inline-flex;
	align-items: center;
	gap: 6px;
	font-size: 12px;
	font-weight: 600;
	padding: 4px 10px;
	border-radius: 999px;
	background: var(--surface-alt);
	color: var(--text);
	border: 1px solid var(--border);
}
.pill-ok { background: var(--ok-soft); color: var(--ok); border-color: transparent; }
.pill-warn { background: var(--warn-soft); color: var(--warn); border-color: transparent; }
.pill-err { background: var(--err-soft); color: var(--err); border-color: transparent; }
.pill-info { background: var(--info-soft); color: var(--info); border-color: transparent; }
.pill-muted { background: var(--surface-alt); color: var(--text-muted); border-color: var(--border); }
.kpi-grid {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
	gap: 14px;
	margin-bottom: 16px;
}
.kpi-card {
	background: var(--surface);
	border: 1px solid var(--border);
	border-radius: var(--radius);
	padding: 14px 16px;
	box-shadow: var(--shadow);
	display: flex;
	flex-direction: column;
	gap: 6px;
}
.kpi-label {
	font-size: 11px;
	font-weight: 700;
	text-transform: uppercase;
	letter-spacing: 0.05em;
	color: var(--text-muted);
}
.kpi-value {
	font-size: 22px;
	font-weight: 700;
	font-family: var(--mono);
	line-height: 1.2;
}
.kpi-sub {
	font-size: 12px;
	color: var(--text-muted);
}
.bar-wrap {
	width: 100%;
	height: 7px;
	background: var(--surface-alt);
	border-radius: 999px;
	overflow: hidden;
	margin-top: 4px;
}
.bar-svg { display: block; width: 100%; height: 100%; }
.bar-fill { fill: var(--accent); }
.bar-fill.ok { fill: var(--ok); }
.bar-fill.warn { fill: var(--warn); }
.bar-fill.err { fill: var(--err); }
.bar-fill.info { fill: var(--info); }
.chart-grid {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
	gap: 14px;
}
.chart-box {
	background: var(--surface-alt);
	border: 1px solid var(--border);
	border-radius: 8px;
	padding: 10px 12px;
}
.chart-head {
	display: flex;
	justify-content: space-between;
	align-items: baseline;
	font-size: 12px;
	margin-bottom: 6px;
}
.chart-head strong { font-size: 12px; color: var(--text); }
.chart-head span { font-family: var(--mono); color: var(--text-muted); font-size: 11px; }
.spark-svg { width: 100%; height: 68px; display: block; }
.two-col {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
	gap: 16px;
}
.kv-table { width: 100%; border-collapse: collapse; text-align: left; }
.kv-table td, .kv-table th { padding: 6px 8px; border-bottom: 1px solid var(--border); }
.kv-table tr:last-child td { border-bottom: none; }
.kv-table td:first-child { color: var(--text-muted); font-weight: 500; }
.kv-table td:last-child { text-align: right; font-family: var(--mono); }
.services-grid {
	display: flex;
	flex-wrap: wrap;
	gap: 8px;
}
.enabled { color: var(--ok); font-weight: 600; }
.disabled { color: var(--err); font-weight: 600; }
.tunnel.established { color: var(--ok); font-weight: 600; }
.tunnel.expiring { color: var(--warn); font-weight: 600; }
.tunnel.failed { color: var(--err); font-weight: 600; }
.tunnel.building { color: var(--text-muted); }
.listitem {
	display: block;
	font-family: var(--mono);
	font-size: 12.5px;
	padding: 3px 0;
	overflow-x: auto;
	white-space: nowrap;
}
.tableitem { font-family: var(--mono); font-size: 12.5px; white-space: nowrap; }
table { border-collapse: collapse; width: 100%; text-align: left; }
table th {
	padding: 8px 10px;
	border-bottom: 2px solid var(--border);
	color: var(--text-muted);
	font-size: 12px;
	text-transform: uppercase;
	letter-spacing: 0.03em;
}
table td { padding: 6px 10px; border-bottom: 1px solid var(--border); }
table.extaddr { width: auto; }
table.extaddr td { border-bottom: none; padding: 2px 10px 2px 0; font-family: var(--mono); font-size: 12.5px; }
caption { font-size: 14px; font-weight: 700; text-align: left; color: var(--text-muted); margin-bottom: 8px; }
.tcell_left { text-align: left; }
.tcell_center { text-align: center; }
.tcell_right { text-align: right; }
.slide label { cursor: pointer; color: var(--accent); font-weight: 600; display: inline-block; padding: 2px 0; }
.slide label:hover { text-decoration: underline; }
.slide div.slidecontent, .slide [type="checkbox"] { display: none; }
.slide [type="checkbox"]:checked ~ div.slidecontent { display: block; margin-top: 8px; }
textarea {
	width: 100%;
	background: var(--surface-alt);
	color: var(--text);
	border: 1px solid var(--border);
	border-radius: 6px;
	padding: 8px;
	font-family: var(--mono);
	font-size: 12px;
	word-break: break-all;
}
.streamdest { max-width: 240px; overflow: hidden; text-overflow: ellipsis; }
.btn, button, a.button {
	display: inline-flex;
	align-items: center;
	justify-content: center;
	gap: 6px;
	padding: 7px 13px;
	border-radius: 7px;
	border: 1px solid var(--border);
	background: var(--surface-alt);
	color: var(--text);
	font: 600 13px/1.2 var(--sans);
	cursor: pointer;
	text-decoration: none;
	transition: background 0.12s ease, border-color 0.12s ease;
}
.btn:hover, button:hover, a.button:hover {
	border-color: var(--accent);
	color: var(--accent);
	text-decoration: none;
}
.btn-primary, button.btn-primary {
	background: var(--accent);
	border-color: var(--accent);
	color: #ffffff;
}
.btn-primary:hover, button.btn-primary:hover {
	background: var(--accent-hover);
	border-color: var(--accent-hover);
	color: #ffffff;
}
.btn-danger, button.btn-danger {
	background: var(--err-soft);
	border-color: var(--err);
	color: var(--err);
}
.btn-danger:hover, button.btn-danger:hover {
	background: var(--err);
	color: #ffffff;
}
a.button.selected, .btn.selected {
	background: var(--accent);
	border-color: var(--accent);
	color: #ffffff;
}
.btn-sm { padding: 4px 9px; font-size: 12px; }
input[type="text"], input[type="search"], input[type="number"], input[type="url"], select {
	background: var(--surface-alt);
	color: var(--text);
	border: 1px solid var(--border);
	border-radius: 7px;
	padding: 7px 10px;
	font: 13px var(--sans);
}
input:focus, select:focus { outline: 2px solid var(--accent-soft); border-color: var(--accent); }
.form-grid {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
	gap: 14px;
}
.field {
	display: flex;
	flex-direction: column;
	gap: 5px;
}
.field label {
	font-size: 12px;
	font-weight: 600;
	color: var(--text-muted);
}
.field-hint { font-size: 11px; color: var(--text-muted); }
.actions-row {
	display: flex;
	flex-wrap: wrap;
	gap: 8px;
	align-items: center;
}
.inline-form { display: inline-flex; margin: 0; }
.notice {
	padding: 10px 14px;
	border-radius: 8px;
	margin-bottom: 14px;
	font-size: 13px;
	border: 1px solid var(--border);
	background: var(--surface-alt);
}
.notice-ok { background: var(--ok-soft); border-color: var(--ok); color: var(--ok); }
.notice-err { background: var(--err-soft); border-color: var(--err); color: var(--err); }
.log-box {
	background: var(--surface-alt);
	border: 1px solid var(--border);
	border-radius: 8px;
	max-height: 65vh;
	overflow: auto;
	font-family: var(--mono);
	font-size: 12px;
}
.log-row {
	display: grid;
	grid-template-columns: 74px 66px minmax(0, 1fr);
	gap: 8px;
	padding: 4px 10px;
	border-bottom: 1px solid var(--border);
	align-items: baseline;
}
.log-row:last-child { border-bottom: none; }
.log-ts { color: var(--text-muted); }
.log-lvl { font-weight: 700; text-transform: uppercase; font-size: 11px; }
.log-lvl-critical, .log-lvl-error { color: var(--err); }
.log-lvl-warn { color: var(--warn); }
.log-lvl-info { color: var(--info); }
.log-lvl-debug { color: var(--text-muted); }
.log-msg { word-break: break-word; }
.live-ctrl { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; }
@media screen and (max-width: 860px) {
	.topbar { padding: 10px 14px; }
	.wrapper { grid-template-columns: 1fr; padding: 12px; gap: 12px; }
	.menu {
		position: static;
		flex-direction: row;
		flex-wrap: wrap;
		gap: 4px;
	}
	.menu a { padding: 6px 10px; font-size: 13px; }
	.menu-sep { display: none; }
	.log-row { grid-template-columns: 64px 58px minmax(0, 1fr); font-size: 11px; }
}
[hidden] { display: none !important; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.unit-sm { font-size: 12px; font-weight: 500; }
.mono-sm { font-family: var(--mono); font-size: 11px; text-transform: none; }
.sub-section { margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border); }
.actions-sep { margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--border); }
.check-label { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; }
.grow-input { flex: 1; min-width: 160px; }
.empty-note { padding: 16px; color: var(--text-muted); }
.bwcap { color: gray; }
.mt-4 { margin-top: 4px; }
.mt-10 { margin-top: 10px; }
.mb-8 { margin-bottom: 8px; }
.mb-12 { margin-bottom: 12px; }
.mt-12 { margin-top: 12px; }
.btn[aria-disabled="true"], .btn:disabled { opacity: .4; pointer-events: none; }
.search-form { display: flex; gap: 6px; flex: 1; min-width: 200px; }
th.col-btn { width: 5px; }
th.col-id { width: 25px; }
.icon-btn { padding: 2px 8px; font-size: 12px; line-height: 1.4; }
@media (prefers-reduced-motion: reduce) {
	*, *::before, *::after { transition: none !important; animation: none !important; }
}
)CSS";

	// console behaviour, served as a same-origin file so the pages can run under a strict CSP
	// (no inline scripts or handlers, no HTML string sinks: compatible with Trusted Types)
	const std::string consoleJS =
R"JS((function () {
"use strict";
var SVGNS = "http://www.w3.org/2000/svg";
function $(id) { return document.getElementById(id); }
function setText(id, v) { var e = $(id); if (e) e.textContent = v; }
function cls(v) { v = String(v); return /^[a-z-]+$/.test(v) ? v : "muted"; }
function strong(v) { var b = document.createElement("strong"); b.textContent = String(v); return b; }
function clamp(v) { v = Number(v) || 0; return Math.min(100, Math.max(0, v)); }

// Torrents Web UI links: on direct access (non-standard console port) point to the RPC port,
// behind a reverse proxy (standard port) keep the relative path
function fixTorrentsLinks() {
	var links = document.querySelectorAll("a[data-torrents-port]");
	for (var i = 0; i < links.length; i++) {
		var a = links[i], port = parseInt(a.getAttribute("data-torrents-port"), 10), p = location.port;
		if (!p || p === "80" || p === "443" || !(port > 0 && port < 65536)) continue;
		try { var u = new URL(a.getAttribute("href"), location.href); u.port = String(port); a.href = u.href; } catch (e) {}
	}
}

// preset buttons: <button data-set-target="id" data-set-value="v">
document.addEventListener("click", function (ev) {
	var b = ev.target && ev.target.closest ? ev.target.closest("[data-set-target]") : null;
	if (!b) return;
	var t = $(b.getAttribute("data-set-target"));
	if (t) t.value = b.getAttribute("data-set-value");
});

// confirmations: <form data-confirm="question">
document.addEventListener("submit", function (ev) {
	var f = ev.target, msg = f && f.getAttribute ? f.getAttribute("data-confirm") : null;
	if (msg && !window.confirm(msg)) ev.preventDefault();
});

function initLogFilter() {
	var inp = $("log-search"), box = $("log-box");
	if (!inp || !box) return;
	inp.addEventListener("input", function () {
		var q = inp.value.toLowerCase(), rows = box.querySelectorAll(".log-row");
		for (var i = 0; i < rows.length; i++)
			rows[i].hidden = q !== "" && rows[i].textContent.toLowerCase().indexOf(q) < 0;
	});
}

function fmtBytes(b) {
	var k = b / 1024; if (k < 1024) return k.toFixed(2) + " KiB";
	if (k < 1048576) return (k / 1024).toFixed(2) + " MiB";
	return (k / 1048576).toFixed(2) + " GiB";
}

function spark(id, vals, color, fixedMax) {
	var box = $(id); if (!box) return;
	var w = 320, h = 68, p = 4, svg = document.createElementNS(SVGNS, "svg");
	svg.setAttribute("class", "spark-svg");
	svg.setAttribute("viewBox", "0 0 320 68");
	svg.setAttribute("preserveAspectRatio", "none");
	if (vals && vals.length) {
		var mx = fixedMax || 0, i;
		for (i = 0; i < vals.length; i++) if (vals[i] > mx) mx = vals[i];
		if (mx <= 0) mx = 1;
		var pts = [], area = ["0," + h];
		for (i = 0; i < vals.length; i++) {
			var x = vals.length === 1 ? w : (w * i / (vals.length - 1));
			var y = h - p - Math.min(1, Math.max(0, vals[i] / mx)) * (h - 2 * p);
			var pt = x.toFixed(1) + "," + y.toFixed(1); pts.push(pt); area.push(pt);
		}
		area.push(w + "," + h);
		var poly = document.createElementNS(SVGNS, "polygon");
		poly.setAttribute("points", area.join(" "));
		poly.setAttribute("fill", color);
		poly.setAttribute("fill-opacity", "0.16");
		var line = document.createElementNS(SVGNS, "polyline");
		line.setAttribute("points", pts.join(" "));
		line.setAttribute("fill", "none");
		line.setAttribute("stroke", color);
		line.setAttribute("stroke-width", "2");
		line.setAttribute("stroke-linejoin", "round");
		line.setAttribute("stroke-linecap", "round");
		svg.appendChild(poly); svg.appendChild(line);
	}
	box.replaceChildren(svg);
}

function bar(id, pct, level) {
	var r = $(id); if (!r) return;
	r.setAttribute("width", clamp(pct).toFixed(1));
	r.setAttribute("class", "bar-fill " + level);
}

function initDashboard() {
	var hb = $("health-banner");
	if (!hb || !hb.hasAttribute("data-api")) return;
	var apiUrl = hb.getAttribute("data-api");
	var intervalSec = parseInt(hb.getAttribute("data-refresh"), 10) || 0;
	var paused = intervalSec <= 0, timer = null;

	function update(d) {
		var h = d.health || {};
		hb.className = "card health-banner health-" + cls(h.overall);
		setText("st-health-headline", h.headline || "");
		setText("st-health-summary", h.summary || "");
		var tp = $("top-health-pill");
		if (tp) {
			tp.textContent = h.headline || "";
			tp.className = "pill " + (h.overall === "ok" ? "pill-ok" : h.overall === "starting" ? "pill-info" : h.overall === "degraded" ? "pill-warn" : "pill-err");
		}
		var hc = $("st-health-checks");
		if (hc && h.checks) {
			hc.replaceChildren.apply(hc, h.checks.map(function (c) {
				var s = document.createElement("span");
				s.className = "pill pill-" + cls(c.status);
				s.appendChild(strong(c.label + ":"));
				s.appendChild(document.createTextNode(" " + c.detail));
				return s;
			}));
		}
		setText("st-uptime", d.uptimeStr);
		if (d.net4) setText("st-net4", d.net4);
		if (d.net6) setText("st-net6", d.net6);
		setText("st-in", d.inKBps.toFixed(2));
		setText("st-out", d.outKBps.toFixed(2));
		setText("st-transit", d.transitKBps.toFixed(2));
		setText("st-tcsr", d.tcsr.toFixed(1) + "%");
		setText("st-tcsr-total", d.totalTcsr + "%");
		setText("st-ctun", d.clientTunnels);
		setText("st-ttun", d.transitTunnels);
		setText("st-peers", d.peers);
		setText("st-routers", d.routers);
		setText("st-ff", d.floodfills);
		setText("st-ls", d.leasesets);
		setText("st-tot-in", fmtBytes(d.totalIn));
		setText("st-tot-out", fmtBytes(d.totalOut));
		setText("st-tot-tr", fmtBytes(d.totalTransit));
		setText("st-queues", d.queue + " / " + d.tbmQueue + " (congestion " + d.congestion + "%)");
		if (d.rssKB > 0) setText("st-rss", (d.rssKB / 1024).toFixed(2) + " MiB" + (d.openFds >= 0 ? (" · " + d.openFds + " FDs") : ""));
		var ts = $("st-torrents"), t = d.torrents;
		if (ts && t && t.enabled) {
			ts.replaceChildren("Total: ", strong(t.total), " · Downloading: ", strong(t.downloading),
				" · Seeding: ", strong(t.seeding), " · Rate: ", strong((t.downBps / 1024).toFixed(2)),
				" ↓ / ", strong((t.upBps / 1024).toFixed(2)), " ↑ KiB/s");
		}
		bar("bar-tcsr", d.tcsr, d.tcsr >= 40 ? "ok" : d.tcsr >= 15 ? "warn" : "err");
		bar("bar-cong", d.congestion, d.congestion > 85 ? "err" : d.congestion > 60 ? "warn" : "ok");
		if (d.bwLimit > 0) {
			var pct = clamp((Math.max(d.inKBps, d.outKBps) / d.bwLimit) * 100);
			bar("bar-bw", pct, pct > 85 ? "warn" : "info");
		}
		if (d.history) {
			setText("st-samples", d.history.length + " samples");
			setText("ch-in-val", d.inKBps.toFixed(2) + " KiB/s");
			setText("ch-out-val", d.outKBps.toFixed(2) + " KiB/s");
			setText("ch-tr-val", d.transitKBps.toFixed(2) + " KiB/s");
			setText("ch-tcsr-val", d.tcsr.toFixed(1) + "%");
			spark("ch-in-svg", d.history.map(function (m) { return m.in; }), "#38bdf8", 0);
			spark("ch-out-svg", d.history.map(function (m) { return m.out; }), "#a78bfa", 0);
			spark("ch-tr-svg", d.history.map(function (m) { return m.tr; }), "#22c55e", 0);
			spark("ch-tcsr-svg", d.history.map(function (m) { return m.tcsr; }), "#f59e0b", 100);
		}
	}

	function poll() {
		if (paused || document.hidden) return;
		fetch(apiUrl, { credentials: "same-origin", cache: "no-store" })
			.then(function (r) { return r.ok ? r.json() : null; })
			.then(function (d) { if (d) update(d); })
			.catch(function () {});
	}
	function schedule() {
		if (timer) clearInterval(timer);
		timer = (!paused && intervalSec > 0) ? setInterval(poll, intervalSec * 1000) : null;
	}
	var bp = $("btn-pause");
	if (bp) bp.addEventListener("click", function () {
		if (intervalSec <= 0) intervalSec = 10;
		paused = !paused;
		bp.textContent = paused ? "Resume" : "Pause";
		setText("live-indicator", paused ? "Paused" : ("Live · " + intervalSec + "s"));
		if (!paused) poll();
		schedule();
	});
	schedule();
}

function init() { fixTorrentsLinks(); initLogFilter(); initDashboard(); }
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
else init();
})();
)JS";

	// for external style sheet
	std::string externalCSS;

} // http
} // i2p

#endif /* HTTP_SERVER_RESOURCES_H__ */
