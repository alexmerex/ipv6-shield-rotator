"""Local FastAPI Control Plane, WebSocket Telemetry & Precision Smooth Desktop UI.

Architecture Role:
- Serves the ultra-clean, 60fps-interpolated Desktop Dashboard (`GET /`) adhering strictly to
  `ui-ux` Flat Hairline tokens, `ui-ux-pro-max` GPU motion/touch guidelines, and WCAG 2.2 AA.
- Exposes REST control endpoints on `127.0.0.1:10809` (`/api/status`, `/api/rotate`,
  `/api/otp-lock`, `/api/system-proxy`, `/api/settings`, `/api/verify-egress`, `/api/elevate`,
  `/api/shutdown`), compatible out-of-the-box with Antidetect Browser "Change IP URL" hooks.
- Streams sub-second live telemetry over `/ws/live`.
- Enforces strict localhost security boundaries:
  1. DNS-Rebinding defense via `Host` header allowlist (`127.0.0.1` / `localhost`).
  2. Browser Cross-Site Request Forgery (CSRF) defense via `Sec-Fetch-Site` + `Origin` checks.
  3. Cross-Site WebSocket Hijacking (CSWSH) defense before `websocket.accept()` + credential redaction.
  4. Backend IP-literal validation (`sanitize_ip_response`) + strict frontend DOM escaping against XSS.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import ctypes
from dataclasses import asdict
import ipaddress
import sys
from typing import Any, Callable
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
import httpx
from pydantic import BaseModel, Field

from src.config import AppSettings, Ipv4FallbackMode, StateStore
from src.pool_rotator import Ipv6PoolRotator
from src.warp_manager import WarpManager
from src.win_sysproxy import SystemProxyManager


def default_is_admin() -> bool:
    """Return True when the current process holds an elevated Windows Administrator token."""
    if sys.platform != "win32":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def sanitize_ip_response(raw: str) -> str | None:
    """Validate that an external IP-check response is strictly a valid IPv4/IPv6 address."""
    token = (raw or "").strip()
    if not token or len(token) > 64:
        return None
    try:
        return ipaddress.ip_address(token).compressed
    except ValueError:
        return None


class OtpLockRequest(BaseModel):
    locked: bool


class SystemProxyRequest(BaseModel):
    enabled: bool


class UpdateSettingsRequest(BaseModel):
    rotate_interval_sec: int | None = Field(default=None, ge=2, le=86400)
    ipv4_mode: Ipv4FallbackMode | None = None
    kill_switch_enabled: bool | None = None
    proxy_auth_user: str | None = None
    proxy_auth_pass: str | None = None


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>IPv6 Shield Rotator</title>
  <style>
    /* ==========================================================================
       TOKENS (evondevKit ui-ux tokens.css + WCAG 2.2 AA Light & Dark Navy)
       Brand customization: change --primary (2 places) & --app-font (1 place).
       ========================================================================== */
    :root {
      color-scheme: light;
      --app-font: "Inter", "Segoe UI Variable Text", "Segoe UI", ui-sans-serif, system-ui, sans-serif;
      --mono-font: "JetBrains Mono", "Cascadia Mono", "Consolas", ui-monospace, monospace;

      --primary: #18181b;
      --primary-hover: #2e2e33;
      --primary-foreground: #ffffff;

      --background: #f4f4f6;
      --surface: #ffffff;
      --surface-overlay: #ffffff;
      --surface-inset: #f4f4f6;
      --surface-hover: #f8f8fa;
      --item-hover: #f4f4f6;
      --secondary: #e7e8ec;
      --secondary-hover: #dbdce2;
      --button-hover-surface: #f1f1f3;
      --button-hover-page: #e4e4e7;

      --foreground: #1f1f22;
      --muted: #6e6e77;
      --border: #f0f0f2;
      --border-strong: #e5e5e8;
      --ring-focus: rgba(24, 24, 27, 0.12);

      --danger: #c70036;
      --danger-bg: rgba(255, 32, 86, 0.10);
      --danger-bg-hover: rgba(255, 32, 86, 0.15);

      --error-bg: #fef2f2;
      --error-border: #ffc9c9;
      --error-strong: #c10007;

      --success-bg: #ecfdf5;
      --success: #007a55;
      --warning-bg: #fffbeb;
      --warning: #b44d00;
      --neutral-bg: #f4f4f5;
      --neutral: #52525c;

      --elevation-popover: 0 10px 15px -3px rgba(0, 0, 0, 0.08), 0 4px 6px -4px rgba(0, 0, 0, 0.06);
      --elevation-modal: 0 20px 25px -5px rgba(0, 0, 0, 0.12), 0 8px 10px -6px rgba(0, 0, 0, 0.08);
      --shadow-segment-track: inset 0 0 0 1px rgba(0, 0, 0, 0.05), inset 0 1px 2px rgba(0, 0, 0, 0.04);
      --shadow-segment-thumb: 0 0 0 1px rgba(0, 0, 0, 0.04), 0 1px 2px rgba(0, 0, 0, 0.06), 0 2px 6px -2px rgba(0, 0, 0, 0.08);

      --ease-out-quint: cubic-bezier(0.22, 1, 0.36, 1);
      --ease-spring: cubic-bezier(0.16, 1, 0.3, 1);
    }

    [data-theme="dark"] {
      color-scheme: dark;
      --primary: #f4f4f5;
      --primary-hover: #dcdce0;
      --primary-foreground: #111113;

      --background: #0c0d12;
      --surface: #14161e;
      --surface-overlay: #1b1e28;
      --surface-inset: #0f1117;
      --surface-hover: #1a1d27;
      --item-hover: rgba(255, 255, 255, 0.05);
      --secondary: #222532;
      --secondary-hover: #2b2f3f;
      --button-hover-surface: #1e212d;
      --button-hover-page: #1b1e28;

      --foreground: #f1f2f6;
      --muted: #8f96a8;
      --border: rgba(255, 255, 255, 0.07);
      --border-strong: rgba(255, 255, 255, 0.12);
      --ring-focus: rgba(244, 244, 245, 0.18);

      --danger: #fb7185;
      --danger-bg: rgba(251, 113, 133, 0.12);
      --danger-bg-hover: rgba(251, 113, 133, 0.18);

      --error-bg: rgba(239, 68, 68, 0.12);
      --error-border: rgba(239, 68, 68, 0.28);
      --error-strong: #fca5a5;

      --success-bg: rgba(16, 185, 129, 0.14);
      --success: #6ee7b7;
      --warning-bg: rgba(245, 158, 11, 0.14);
      --warning: #fcd34d;
      --neutral-bg: rgba(255, 255, 255, 0.07);
      --neutral: #cbd5e1;

      --elevation-popover: 0 12px 24px -4px rgba(0, 0, 0, 0.45), 0 0 0 1px rgba(255, 255, 255, 0.08);
      --elevation-modal: 0 24px 48px -12px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(255, 255, 255, 0.10);
      --shadow-segment-track: inset 0 0 0 1px rgba(255, 255, 255, 0.06);
      --shadow-segment-thumb: 0 1px 3px rgba(0, 0, 0, 0.4), 0 0 0 1px rgba(255, 255, 255, 0.08);
    }

    /* Autohiding 4px scrollbar (Law I18) */
    * { box-sizing: border-box; --scrollbar-thumb: transparent; }
    *:hover { --scrollbar-thumb: color-mix(in srgb, var(--foreground) 16%, transparent); }
    .is-scrolling { --scrollbar-thumb: color-mix(in srgb, var(--foreground) 28%, transparent); }
    ::-webkit-scrollbar { width: 4px; height: 4px; }
    ::-webkit-scrollbar-track { background: transparent; }
    ::-webkit-scrollbar-thumb { background: var(--scrollbar-thumb); border-radius: 9999px; }
    ::-webkit-scrollbar-thumb:hover { background: color-mix(in srgb, var(--foreground) 40%, transparent); }
    @supports not selector(::-webkit-scrollbar) {
      * { scrollbar-width: thin; scrollbar-color: transparent transparent; }
      *:hover { scrollbar-color: color-mix(in srgb, var(--foreground) 18%, transparent) transparent; }
    }

    body {
      margin: 0;
      padding: 0;
      background: var(--background);
      color: var(--foreground);
      font-family: var(--app-font);
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
      transition: background-color 0.2s var(--ease-out-quint), color 0.2s var(--ease-out-quint);
    }

    .page {
      max-width: 1060px;
      margin: 0 auto;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    @media (min-width: 640px) {
      .page { padding: 24px; }
    }

    /* Header row (p-0 on background, clean app topbar) */
    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 4px;
    }
    .title-group {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .app-mark {
      width: 32px;
      height: 32px;
      border-radius: 8px;
      background: var(--primary);
      color: var(--primary-foreground);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    h1 {
      margin: 0;
      font-size: 20px;
      font-weight: 600;
      letter-spacing: -0.01em;
      color: var(--foreground);
    }

    .header-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    /* Segmented theme switch (tokens.css --shadow-segment-*) */
    .segmented {
      display: inline-flex;
      padding: 2px;
      height: 36px;
      border-radius: 10px;
      background: var(--secondary);
      box-shadow: var(--shadow-segment-track);
      gap: 2px;
    }
    .seg-btn {
      height: 32px;
      padding: 0 10px;
      border: none;
      border-radius: 8px;
      background: transparent;
      color: var(--muted);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: color 0.16s var(--ease-out-quint), background-color 0.16s var(--ease-out-quint);
    }
    .seg-btn:hover { color: var(--foreground); }
    .seg-btn.active {
      background: var(--surface);
      color: var(--foreground);
      box-shadow: var(--shadow-segment-thumb);
    }

    /* Semantic Status Badges (M7) */
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      height: 24px;
      padding: 0 10px;
      border-radius: 9999px;
      font-size: 12px;
      font-weight: 500;
      white-space: nowrap;
      transition: background-color 0.18s var(--ease-out-quint), color 0.18s var(--ease-out-quint);
    }
    .badge-success { background: var(--success-bg); color: var(--success); }
    .badge-warning { background: var(--warning-bg); color: var(--warning); }
    .badge-error { background: var(--error-bg); color: var(--error-strong); }
    .badge-neutral { background: var(--neutral-bg); color: var(--neutral); }

    .dot {
      width: 6px;
      height: 6px;
      border-radius: 9999px;
      background: currentColor;
    }
    .dot-live {
      animation: livePulse 2.2s ease-in-out infinite;
    }
    @keyframes livePulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.38; }
    }

    /* Inline Alert Banner */
    .banner {
      display: none;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding: 12px 16px;
      border-radius: 16px;
      background: var(--error-bg);
      border: 1px solid var(--error-border);
      color: var(--error-strong);
      font-size: 14px;
    }
    .banner.visible { display: flex; }

    /* Flat Card (F1: rounded-2xl 16px, M15: zero shadow on cards, 1px hairline border) */
    .card {
      background: var(--surface);
      border: 1px solid var(--border-strong);
      border-radius: 16px;
      transition: background-color 0.2s var(--ease-out-quint), border-color 0.2s var(--ease-out-quint);
    }

    /* 4-Metric Divided Strip (app.md Layout A: 1 unified block divided by hairlines, uniform number color) */
    .metrics-strip {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .metric-cell {
      padding: 16px 20px;
      display: flex;
      flex-direction: column;
      gap: 4px;
      min-width: 0;
    }
    .metric-cell:nth-child(odd) { border-right: 1px solid var(--border); }
    .metric-cell:nth-child(1), .metric-cell:nth-child(2) { border-bottom: 1px solid var(--border); }
    @media (min-width: 768px) {
      .metrics-strip { grid-template-columns: repeat(4, minmax(0, 1fr)); }
      .metric-cell { border-bottom: none !important; border-right: 1px solid var(--border); }
      .metric-cell:last-child { border-right: none; }
    }
    .metric-label { font-size: 12px; font-weight: 500; color: var(--muted); }
    .metric-value {
      font-size: 24px;
      font-weight: 600;
      letter-spacing: -0.02em;
      color: var(--foreground);
      font-variant-numeric: tabular-nums;
      line-height: 1.25;
    }
    .metric-sub {
      font-size: 12px;
      color: var(--muted);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    /* GPU-Composited 60fps Progress Track (transform: scaleX, zero layout thrashing) */
    .progress-track {
      width: 100%;
      height: 4px;
      background: var(--secondary);
      border-radius: 9999px;
      overflow: hidden;
      margin-top: 4px;
    }
    .progress-fill {
      width: 100%;
      height: 100%;
      background: var(--primary);
      border-radius: 9999px;
      transform-origin: left center;
      transform: scaleX(1);
      will-change: transform;
    }

    /* Asymmetric 2-Column Grid (col-span-2 primary left, 1-col controls right, gap-3 = 12px) */
    .main-grid {
      display: grid;
      grid-template-columns: minmax(0, 1fr);
      gap: 12px;
      align-items: start;
    }
    @media (min-width: 860px) {
      .main-grid { grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); }
    }

    .card-body { padding: 20px; display: flex; flex-direction: column; gap: 16px; }
    .card-title { margin: 0; font-size: 16px; font-weight: 600; color: var(--foreground); }
    .section-divider { height: 1px; background: var(--border); margin: 0 -20px; }

    /* Active IPv6 Display Surface */
    .ip-box {
      background: var(--surface-inset);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 8px;
      transition: background-color 0.28s var(--ease-out-quint), border-color 0.28s var(--ease-out-quint);
    }
    .ip-box.swapped {
      background: var(--success-bg);
      border-color: color-mix(in srgb, var(--success) 25%, transparent);
    }
    .ip-label-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }
    .active-ip-btn {
      appearance: none;
      border: none;
      background: transparent;
      padding: 0;
      margin: 0;
      text-align: left;
      font-family: var(--mono-font);
      font-size: 16px;
      font-weight: 600;
      color: var(--foreground);
      cursor: pointer;
      overflow-wrap: anywhere;
      word-break: break-all;
      border-radius: 6px;
      transition: opacity 0.15s ease;
    }
    .active-ip-btn:hover { opacity: 0.78; }
    .active-ip-btn:focus-visible {
      outline: 2px solid var(--primary);
      outline-offset: 4px;
    }

    .endpoints-grid {
      display: grid;
      grid-template-columns: minmax(0, 1fr);
      gap: 8px;
    }
    @media (min-width: 560px) {
      .endpoints-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    .endpoint-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 10px 12px;
      border: 1px solid var(--border-strong);
      border-radius: 12px;
      background: var(--surface);
      min-width: 0;
    }
    .endpoint-meta { min-width: 0; }
    .endpoint-name { font-size: 12px; color: var(--muted); }
    .endpoint-val {
      font-family: var(--mono-font);
      font-size: 13px;
      font-weight: 500;
      color: var(--foreground);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .btn-row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }

    button, select, input {
      font-family: inherit;
      font-size: 14px;
    }

    /* Controls: h-11 (44px) on mobile for touch target, h-10 (40px) on desktop (budgets.md) */
    .btn {
      height: 44px;
      padding: 0 16px;
      border-radius: 12px;
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      border: 1px solid transparent;
      background: var(--surface);
      color: var(--foreground);
      white-space: nowrap;
      transition: background-color 0.15s var(--ease-out-quint), border-color 0.15s var(--ease-out-quint), color 0.15s var(--ease-out-quint), opacity 0.15s ease;
    }
    @media (min-width: 768px) {
      .btn { height: 40px; }
    }
    .btn:active:not(:disabled) { opacity: 0.88; }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .btn:focus-visible {
      outline: none;
      box-shadow: 0 0 0 2px var(--ring-focus);
      border-color: var(--primary);
    }

    .btn-primary {
      background: var(--primary);
      color: var(--primary-foreground);
    }
    .btn-primary:hover:not(:disabled) { background: var(--primary-hover); }

    .btn-outline {
      border-color: var(--border-strong);
      background: var(--surface);
    }
    .btn-outline:hover:not(:disabled) { background: var(--button-hover-surface); }
    .topbar .btn-outline:hover:not(:disabled) { background: var(--button-hover-page); }

    .btn-secondary {
      background: var(--secondary);
      color: var(--foreground);
    }
    .btn-secondary:hover:not(:disabled) { background: var(--secondary-hover); }

    /* Destructive standalone button (Law I4: rose-500/10 + rose-700, hover /15, never solid red) */
    .btn-danger {
      background: var(--danger-bg);
      color: var(--danger);
    }
    .btn-danger:hover:not(:disabled) { background: var(--danger-bg-hover); }

    /* Small button < 40px -> rounded-lg 8px (Law F1) */
    .btn-sm {
      height: 32px !important;
      padding: 0 10px;
      border-radius: 8px;
      font-size: 12px;
      gap: 5px;
    }

    .icon-svg {
      width: 16px;
      height: 16px;
      flex-shrink: 0;
      stroke-width: 1.75;
    }
    .btn-sm .icon-svg {
      width: 14px;
      height: 14px;
    }

    @keyframes spin {
      to { transform: rotate(360deg); }
    }
    .spinner {
      animation: spin 0.75s linear infinite;
    }

    .field { display: flex; flex-direction: column; gap: 6px; }
    .field-label { font-size: 13px; font-weight: 500; color: var(--foreground); }
    .field-hint { font-size: 12px; color: var(--muted); }

    .input, .select {
      height: 44px;
      width: 100%;
      padding: 0 12px;
      border-radius: 12px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--foreground);
      outline: none;
      transition: border-color 0.15s var(--ease-out-quint), box-shadow 0.15s var(--ease-out-quint);
    }
    @media (min-width: 768px) {
      .input, .select { height: 40px; }
    }
    .input:focus, .select:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 2px var(--ring-focus);
    }

    /* Smooth accessible switch */
    .switch-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .toggle {
      position: relative;
      width: 44px;
      height: 24px;
      flex-shrink: 0;
    }
    .toggle input {
      opacity: 0;
      width: 0;
      height: 0;
      position: absolute;
    }
    .slider {
      position: absolute;
      inset: 0;
      cursor: pointer;
      background: var(--secondary);
      border-radius: 9999px;
      transition: background-color 0.18s var(--ease-out-quint);
    }
    .slider::before {
      content: "";
      position: absolute;
      height: 18px;
      width: 18px;
      left: 3px;
      top: 3px;
      background: var(--surface);
      border-radius: 50%;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.14);
      transition: transform 0.2s var(--ease-spring);
    }
    .toggle input:checked + .slider { background: var(--primary); }
    .toggle input:checked + .slider::before {
      transform: translateX(20px);
      background: var(--primary-foreground);
    }
    .toggle input:focus-visible + .slider {
      box-shadow: 0 0 0 2px var(--ring-focus);
    }

    .preset-chips {
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
    }
    .chip {
      height: 32px;
      padding: 0 12px;
      border-radius: 8px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--foreground);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 0.15s var(--ease-out-quint), color 0.15s var(--ease-out-quint), border-color 0.15s var(--ease-out-quint);
    }
    .chip:hover { background: var(--button-hover-surface); }
    .chip.active {
      background: var(--primary);
      color: var(--primary-foreground);
      border-color: var(--primary);
    }

    /* Full-bleed table inside card (Law I10: hover uses --surface-hover) */
    .history-wrap {
      max-height: 264px;
      overflow-y: auto;
      margin: 0 -20px -8px -20px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
    }
    th {
      padding: 8px 20px;
      font-size: 12px;
      font-weight: 500;
      color: var(--muted);
      border-bottom: 1px solid var(--border);
      position: sticky;
      top: 0;
      background: var(--surface);
      z-index: 1;
    }
    td {
      padding: 10px 20px;
      font-size: 13px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
      transition: background-color 0.12s ease;
    }
    tr:last-child td { border-bottom: none; }
    tbody tr:hover td { background: var(--surface-hover); }

    .row-copy-btn {
      appearance: none;
      border: none;
      background: transparent;
      padding: 0;
      margin: 0;
      font-family: var(--mono-font);
      font-size: 12.5px;
      color: var(--foreground);
      cursor: pointer;
      text-align: left;
      overflow-wrap: anywhere;
      word-break: break-all;
      border-radius: 4px;
    }
    .row-copy-btn:hover { text-decoration: underline; text-underline-offset: 3px; }
    .row-copy-btn:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }

    .verify-box {
      display: none;
      padding: 12px 16px;
      border-radius: 12px;
      background: var(--surface-inset);
      border: 1px solid var(--border);
      font-size: 13px;
      gap: 4px;
      flex-direction: column;
    }
    .verify-box.visible { display: flex; }

    /* Native <dialog> Confirmation Modal (overlay.md + Modern Web @starting-style) */
    dialog.confirm-dialog {
      border: 1px solid var(--border-strong);
      border-radius: 16px;
      background: var(--surface);
      color: var(--foreground);
      padding: 24px;
      width: calc(100% - 32px);
      max-width: 440px;
      box-shadow: var(--elevation-modal);
      opacity: 0;
      transform: scale(0.97) translateY(4px);
      transition: opacity 0.18s var(--ease-out-quint), transform 0.18s var(--ease-spring),
                  display 0.18s allow-discrete, overlay 0.18s allow-discrete;
    }
    dialog.confirm-dialog[open] {
      opacity: 1;
      transform: scale(1) translateY(0);
    }
    @starting-style {
      dialog.confirm-dialog[open] {
        opacity: 0;
        transform: scale(0.97) translateY(4px);
      }
    }
    dialog.confirm-dialog::backdrop {
      background: rgba(0, 0, 0, 0.42);
      opacity: 0;
      transition: opacity 0.18s ease, display 0.18s allow-discrete, overlay 0.18s allow-discrete;
    }
    dialog.confirm-dialog[open]::backdrop {
      opacity: 1;
    }
    @starting-style {
      dialog.confirm-dialog[open]::backdrop {
        opacity: 0;
      }
    }
    .dialog-grid {
      display: grid;
      grid-template-columns: auto minmax(0, 1fr);
      align-items: center;
      column-gap: 16px;
    }
    .dialog-icon-circle {
      width: 40px;
      height: 40px;
      border-radius: 9999px;
      background: var(--danger-bg);
      color: var(--danger);
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .dialog-title {
      margin: 0;
      font-size: 18px;
      font-weight: 600;
      color: var(--foreground);
    }
    .dialog-desc {
      grid-column: 1 / -1;
      margin: 8px 0 0 0;
      font-size: 14px;
      line-height: 24px;
      color: var(--muted);
    }
    @media (min-width: 640px) {
      .dialog-desc {
        grid-column: 2 / 3;
        margin-top: 2px;
      }
    }
    .dialog-footer {
      margin-top: 24px;
      display: flex;
      flex-direction: column-reverse;
      gap: 8px;
    }
    @media (min-width: 640px) {
      .dialog-footer {
        flex-direction: row;
        justify-content: flex-end;
      }
    }

    /* Floating Popover Toast (M15 --elevation-popover) */
    .toast {
      position: fixed;
      bottom: 20px;
      right: 20px;
      background: var(--surface-overlay);
      color: var(--foreground);
      border: 1px solid var(--border-strong);
      box-shadow: var(--elevation-popover);
      padding: 10px 14px;
      border-radius: 12px;
      font-size: 13px;
      font-weight: 500;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      opacity: 0;
      transform: translateY(8px);
      pointer-events: none;
      transition: opacity 0.2s var(--ease-out-quint), transform 0.2s var(--ease-spring);
      z-index: 60;
    }
    .toast.show {
      opacity: 1;
      transform: translateY(0);
    }

    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        transition-duration: 0.01ms !important;
      }
    }
  </style>
</head>
<body>
  <main class="page">
    <header class="topbar">
      <div class="title-group">
        <div class="app-mark" aria-hidden="true">
          <svg class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>
        </div>
        <h1>IPv6 Shield Rotator</h1>
        <span id="netBadge" class="badge badge-neutral"><span class="dot"></span>Đang kiểm tra mạng...</span>
        <span id="adminBadge" class="badge badge-neutral">Quyền hệ thống</span>
      </div>

      <div class="header-actions">
        <div class="segmented" role="group" aria-label="Giao diện sáng tối">
          <button type="button" class="seg-btn active" data-set-theme="light" onclick="setTheme('light')">
            <svg class="icon-svg" style="width:14px;height:14px" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>
            Sáng
          </button>
          <button type="button" class="seg-btn" data-set-theme="dark" onclick="setTheme('dark')">
            <svg class="icon-svg" style="width:14px;height:14px" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>
            Tối
          </button>
        </div>

        <button id="btnVerify" type="button" class="btn btn-outline" onclick="verifyLiveEgress()">
          <svg id="icVerify" class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>
          <span>Kiểm tra IP thực tế</span>
        </button>
      </div>
    </header>

    <section id="alertBanner" class="banner" role="alert">
      <div id="alertText">Kill-Switch đang kích hoạt.</div>
      <button id="btnElevate" type="button" class="btn btn-primary btn-sm" style="display:none" onclick="requestElevation()">Cấp quyền Administrator (UAC)</button>
    </section>

    <section class="card metrics-strip" aria-label="Chỉ số vận hành">
      <div class="metric-cell">
        <span class="metric-label">Chu kỳ đổi IP kế tiếp</span>
        <span id="mCountdown" class="metric-value">--</span>
        <div class="progress-track"><div id="mProgress" class="progress-fill"></div></div>
      </div>
      <div class="metric-cell">
        <span class="metric-label">Tổng IP sạch đã xoay</span>
        <span id="mRotated" class="metric-value">0</span>
        <span id="mPoolSub" class="metric-sub">Hàng đợi tạo sẵn: 0 IP</span>
      </div>
      <div class="metric-cell">
        <span class="metric-label">Kết nối đang mở</span>
        <span id="mConns" class="metric-value">0</span>
        <span id="mDrainSub" class="metric-sub">Đang rút êm (Smart Drain): 0 IP</span>
      </div>
      <div class="metric-cell">
        <span class="metric-label">Sổ lọc chống trùng IP</span>
        <span id="mBurned" class="metric-value">0</span>
        <span class="metric-sub">Giới hạn vòng 50.000 IP gần nhất</span>
      </div>
    </section>

    <div class="main-grid">
      <section class="card">
        <div class="card-body">
          <div class="ip-label-row">
            <h2 class="card-title">Cổng Proxy & Địa chỉ IPv6 đang hoạt động</h2>
            <span id="lockBadge" class="badge badge-neutral">Tự động xoay</span>
          </div>

          <div id="ipHeroBox" class="ip-box">
            <div class="ip-label-row">
              <span class="metric-label">IPv6 Dân cư hiện tại</span>
              <button id="btnCopyIp" type="button" class="btn btn-outline btn-sm" onclick="copyWithFeedback(this, currentActiveIp, 'Đã chép địa chỉ IPv6')">
                <svg class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>
                <span>Chép IPv6</span>
              </button>
            </div>
            <button id="activeIpDisplay" type="button" class="active-ip-btn" onclick="copyText(currentActiveIp, 'Đã chép địa chỉ IPv6')">Đang khởi tạo...</button>
          </div>

          <div class="endpoints-grid">
            <div class="endpoint-item">
              <div class="endpoint-meta">
                <div class="endpoint-name">Proxy đơn cổng (HTTP / HTTPS / SOCKS5)</div>
                <div id="proxyEndpointVal" class="endpoint-val">127.0.0.1:10808</div>
              </div>
              <button type="button" class="btn btn-outline btn-sm" onclick="copyWithFeedback(this, document.getElementById('proxyEndpointVal').textContent, 'Đã chép cổng Proxy')">
                <svg class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>
                <span>Chép</span>
              </button>
            </div>
            <div class="endpoint-item">
              <div class="endpoint-meta">
                <div class="endpoint-name">Link API đổi IP (dán vào Antidetect)</div>
                <div id="apiRotateVal" class="endpoint-val">http://127.0.0.1:10809/api/rotate</div>
              </div>
              <button type="button" class="btn btn-outline btn-sm" onclick="copyWithFeedback(this, document.getElementById('apiRotateVal').textContent, 'Đã chép Link API xoay IP')">
                <svg class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>
                <span>Chép</span>
              </button>
            </div>
          </div>

          <div class="btn-row">
            <button id="btnRotateNow" type="button" class="btn btn-primary" onclick="rotateNow()">
              <svg id="icRotate" class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>
              <span>Xoay sang IP mới ngay</span>
            </button>
            <button id="btnOtpLock" type="button" class="btn btn-outline" onclick="toggleOtpLock()">
              <svg id="icLock" class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
              <span id="txtOtpLock">Khóa giữ IP (Nhập OTP/2FA)</span>
            </button>
          </div>

          <div id="verifyBox" class="verify-box" role="status" aria-live="polite"></div>

          <div class="section-divider"></div>

          <div class="ip-label-row">
            <h3 class="card-title" style="font-size:14px">Lịch sử xoay IP gần đây</h3>
            <span class="field-hint">Tự xóa khỏi card mạng ngay khi hết kết nối</span>
          </div>

          <div class="history-wrap">
            <table>
              <thead>
                <tr>
                  <th style="width:88px">Thời gian</th>
                  <th>Địa chỉ IPv6</th>
                  <th style="width:105px">Nguồn</th>
                  <th style="width:110px">Trạng thái</th>
                </tr>
              </thead>
              <tbody id="historyBody">
                <tr><td colspan="4" style="color:var(--muted);text-align:center;padding:24px">Chưa có lịch sử xoay IP trong phiên này.</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <aside class="card">
        <div class="card-body">
          <h2 class="card-title">Thiết lập & Bảo vệ</h2>

          <div class="switch-row">
            <div>
              <label class="field-label" for="chkSysProxy">Windows System Proxy</label>
              <div id="sysProxyHint" class="field-hint">Áp dụng cho toàn bộ trình duyệt trên máy</div>
            </div>
            <label class="toggle">
              <input type="checkbox" id="chkSysProxy" role="switch" onchange="toggleSysProxy(this.checked)" />
              <span class="slider"></span>
            </label>
          </div>

          <div class="section-divider"></div>

          <div class="field">
            <label class="field-label" for="inpInterval">Chu kỳ tự động đổi IP (giây)</label>
            <div class="preset-chips" role="group" aria-label="Chọn nhanh số giây">
              <button type="button" class="chip" data-sec="5" onclick="setIntervalPreset(5)">5s</button>
              <button type="button" class="chip" data-sec="10" onclick="setIntervalPreset(10)">10s</button>
              <button type="button" class="chip" data-sec="30" onclick="setIntervalPreset(30)">30s</button>
              <button type="button" class="chip" data-sec="60" onclick="setIntervalPreset(60)">60s</button>
            </div>
            <div style="display:flex;gap:8px;margin-top:4px">
              <input id="inpInterval" type="number" min="2" max="86400" class="input" value="5" />
              <button type="button" class="btn btn-secondary" onclick="saveSettings()">Lưu</button>
            </div>
          </div>

          <div class="field">
            <label class="field-label" for="selIpv4">Xử lý trang chỉ có IPv4</label>
            <select id="selIpv4" class="select" onchange="saveSettings()">
              <option value="warp">Ẩn IPv4 qua Cloudflare WARP</option>
              <option value="direct">Đi thẳng IPv4 Wi-Fi</option>
              <option value="block">Chặn cứng IPv4 (IPv6-only)</option>
            </select>
            <div id="warpStatusText" class="field-hint">Đang kiểm tra Cloudflare WARP...</div>
          </div>

          <div class="section-divider"></div>

          <div class="switch-row">
            <div>
              <label class="field-label" for="chkKillSwitch">Kill-Switch chống lộ IP gốc</label>
              <div class="field-hint">Tự chặn Proxy nếu Wi-Fi mất IPv6 /64</div>
            </div>
            <label class="toggle">
              <input type="checkbox" id="chkKillSwitch" role="switch" checked onchange="saveSettings()" />
              <span class="slider"></span>
            </label>
          </div>

          <div class="section-divider"></div>

          <button type="button" class="btn btn-danger" style="width:100%" onclick="openShutdownDialog()">
            Tắt Proxy & Dọn sạch IP tạm
          </button>
        </div>
      </aside>
    </div>
  </main>

  <!-- Smooth Accessible Confirmation Dialog (overlay.md specification) -->
  <dialog id="shutdownDialog" class="confirm-dialog" role="alertdialog" aria-labelledby="dlgTitle" aria-describedby="dlgDesc">
    <div class="dialog-grid">
      <div class="dialog-icon-circle" aria-hidden="true">
        <svg class="icon-svg" style="width:20px;height:20px" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" x2="12" y1="2" y2="12"/></svg>
      </div>
      <h2 id="dlgTitle" class="dialog-title">Tắt Proxy và dọn sạch IP tạm?</h2>
      <p id="dlgDesc" class="dialog-desc">
        Cổng Proxy <span style="font-weight:500;color:var(--foreground)">127.0.0.1:10808</span> sẽ dừng, Windows System Proxy được trả về mặc định và toàn bộ địa chỉ IPv6 tạm sẽ được gỡ khỏi card Wi-Fi.
      </p>
    </div>
    <div class="dialog-footer">
      <button id="btnCancelShutdown" type="button" class="btn btn-secondary" onclick="closeShutdownDialog()">Huỷ</button>
      <button type="button" class="btn btn-danger" onclick="confirmGracefulShutdown()">Tắt Proxy & dọn sạch</button>
    </div>
  </dialog>

  <div id="toast" class="toast" role="status" aria-live="polite"></div>

  <script>
    const SVG_COPY = `<svg class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>`;
    const SVG_CHECK = `<svg class="icon-svg" style="color:var(--success)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>`;
    const SVG_LOCK = `<svg id="icLock" class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;
    const SVG_UNLOCK = `<svg id="icLock" class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>`;

    let currentActiveIp = "";
    let lastRenderedIp = "";
    let currentOtpLocked = false;
    let userEditingInterval = false;

    /* 60fps Monotonic Countdown Interpolation State */
    let animBaseRemaining = 5.0;
    let animTotalInterval = 5.0;
    let animSyncedAt = performance.now();
    let animReady = false;

    const inpInterval = document.getElementById("inpInterval");
    inpInterval.addEventListener("focus", () => { userEditingInterval = true; });
    inpInterval.addEventListener("blur", () => { userEditingInterval = false; });

    function setTheme(theme) {
      if (theme === "dark") {
        document.documentElement.setAttribute("data-theme", "dark");
      } else {
        document.documentElement.removeAttribute("data-theme");
      }
      try { localStorage.setItem("ipv6shield_ui_mode", theme); } catch (_) {}
      document.querySelectorAll("[data-set-theme]").forEach(btn => {
        btn.classList.toggle("active", btn.dataset.setTheme === theme);
      });
    }
    try {
      const savedMode = localStorage.getItem("ipv6shield_ui_mode");
      if (savedMode === "dark" || savedMode === "light") setTheme(savedMode);
    } catch (_) {}

    function escapeHtml(str) {
      return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function showToast(msg) {
      const el = document.getElementById("toast");
      el.textContent = "";
      const iconWrap = document.createElement("span");
      iconWrap.innerHTML = SVG_CHECK;
      el.appendChild(iconWrap.firstChild);
      el.appendChild(document.createTextNode(msg));
      el.classList.add("show");
      clearTimeout(window.__toastTimer);
      window.__toastTimer = setTimeout(() => el.classList.remove("show"), 2000);
    }

    async function copyText(text, label) {
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        showToast(label || "Đã chép vào bộ nhớ tạm");
      } catch (_) {}
    }

    async function copyWithFeedback(btn, text, label) {
      if (!text) return;
      await copyText(text, label);
      const svg = btn.querySelector("svg");
      if (!svg) return;
      const temp = document.createElement("span");
      temp.innerHTML = SVG_CHECK;
      svg.replaceWith(temp.firstChild);
      clearTimeout(btn.__copyReset);
      btn.__copyReset = setTimeout(() => {
        const cur = btn.querySelector("svg");
        if (cur) {
          const restore = document.createElement("span");
          restore.innerHTML = SVG_COPY;
          cur.replaceWith(restore.firstChild);
        }
      }, 1300);
    }

    /* 60fps GPU-composited progress loop using transform: scaleX */
    (function startSmoothProgressLoop() {
      const elCount = document.getElementById("mCountdown");
      const elFill = document.getElementById("mProgress");

      function tick(now) {
        if (animReady) {
          if (currentOtpLocked) {
            elCount.textContent = "Đang khóa";
            elFill.style.transform = "scaleX(1)";
          } else {
            const elapsed = (now - animSyncedAt) / 1000;
            const rem = Math.max(0, animBaseRemaining - elapsed);
            elCount.textContent = `${rem.toFixed(1)}s`;
            const ratio = Math.max(0, Math.min(1, rem / Math.max(2, animTotalInterval)));
            elFill.style.transform = `scaleX(${ratio.toFixed(4)})`;
          }
        }
        requestAnimationFrame(tick);
      }
      requestAnimationFrame(tick);
    })();

    function renderStatus(data) {
      const rot = data.rotator;
      const cfg = data.settings;
      currentActiveIp = rot.active_ipv6 || "";
      currentOtpLocked = !!rot.otp_locked;

      animTotalInterval = Math.max(2, rot.rotate_interval_sec || 5);
      animBaseRemaining = Number(rot.countdown_sec || 0);
      animSyncedAt = performance.now();
      animReady = true;

      document.getElementById("proxyEndpointVal").textContent = `${cfg.proxy_host}:${cfg.proxy_port}`;
      document.getElementById("apiRotateVal").textContent = `http://127.0.0.1:${cfg.ui_port}/api/rotate`;

      // Badges
      const netBadge = document.getElementById("netBadge");
      netBadge.textContent = "";
      const dotSpan = document.createElement("span");
      if (rot.prefix_str && !rot.kill_switch_tripped) {
        dotSpan.className = "dot dot-live";
        netBadge.className = "badge badge-success";
        netBadge.appendChild(dotSpan);
        netBadge.appendChild(document.createTextNode(`${rot.if_name || "Wi-Fi"} · ${rot.prefix_str}`));
      } else {
        dotSpan.className = "dot";
        netBadge.className = "badge badge-error";
        netBadge.appendChild(dotSpan);
        netBadge.appendChild(document.createTextNode("Chưa sẵn sàng IPv6"));
      }

      const adminBadge = document.getElementById("adminBadge");
      if (data.is_admin) {
        adminBadge.className = "badge badge-success";
        adminBadge.textContent = "Admin UAC";
      } else {
        adminBadge.className = "badge badge-warning";
        adminBadge.textContent = "Chưa cấp Admin";
      }

      // Banner
      const banner = document.getElementById("alertBanner");
      const btnElevate = document.getElementById("btnElevate");
      if (!data.is_admin) {
        banner.classList.add("visible");
        document.getElementById("alertText").textContent =
          "Ứng dụng chưa chạy quyền Administrator nên Windows chặn lệnh tạo IPv6 mới trên card Wi-Fi. Bấm nút bên cạnh để mở lại với quyền Admin.";
        btnElevate.style.display = "inline-flex";
      } else if (rot.kill_switch_tripped) {
        banner.classList.add("visible");
        document.getElementById("alertText").textContent = rot.kill_switch_reason || "Kill-Switch đang chặn kết nối để bảo vệ IP thật.";
        btnElevate.style.display = "none";
      } else {
        banner.classList.remove("visible");
      }

      // Metrics
      document.getElementById("mRotated").textContent = rot.total_rotated;
      document.getElementById("mPoolSub").textContent = `Hàng đợi tạo sẵn: ${rot.ready_pool_count} IP`;
      document.getElementById("mConns").textContent = rot.active_connections;
      document.getElementById("mDrainSub").textContent = `Đang rút êm (Smart Drain): ${rot.draining_count} IP`;
      document.getElementById("mBurned").textContent = data.burned_count;

      // Active IP with subtle tactile tint transition on swap
      const ipDisplay = document.getElementById("activeIpDisplay");
      ipDisplay.textContent =
        rot.active_ipv6 || (data.is_admin ? "Đang cấp phát từ dải /64..." : "Cần cấp quyền Admin (UAC) để gắn IPv6");
      if (currentActiveIp && currentActiveIp !== lastRenderedIp) {
        const hadPrev = !!lastRenderedIp;
        lastRenderedIp = currentActiveIp;
        if (hadPrev) {
          const hero = document.getElementById("ipHeroBox");
          hero.classList.add("swapped");
          clearTimeout(window.__swapTint);
          window.__swapTint = setTimeout(() => hero.classList.remove("swapped"), 420);
        }
      }

      const lockBadge = document.getElementById("lockBadge");
      const btnLock = document.getElementById("btnOtpLock");
      const txtLock = document.getElementById("txtOtpLock");
      const curLockSvg = document.getElementById("icLock");
      if (rot.otp_locked) {
        lockBadge.className = "badge badge-warning";
        lockBadge.textContent = "Đang giữ cố định IP (OTP Lock)";
        txtLock.textContent = "Mở khóa — Tiếp tục xoay tự động";
        btnLock.className = "btn btn-secondary";
        if (curLockSvg) {
          const w = document.createElement("span");
          w.innerHTML = SVG_UNLOCK;
          curLockSvg.replaceWith(w.firstChild);
        }
      } else {
        lockBadge.className = "badge badge-success";
        lockBadge.textContent = `Tự xoay mỗi ${animTotalInterval}s`;
        txtLock.textContent = "Khóa giữ IP (Nhập OTP/2FA)";
        btnLock.className = "btn btn-outline";
        if (curLockSvg) {
          const w = document.createElement("span");
          w.innerHTML = SVG_LOCK;
          curLockSvg.replaceWith(w.firstChild);
        }
      }

      // Controls sync
      document.getElementById("chkSysProxy").checked = !!data.system_proxy_enabled;
      document.getElementById("sysProxyHint").textContent = data.system_proxy_enabled
        ? `Đang bật toàn máy (${cfg.proxy_host}:${cfg.proxy_port})`
        : "Đang tắt — chỉ áp dụng cho app/trình duyệt gắn cổng 10808";

      if (!userEditingInterval) {
        inpInterval.value = cfg.rotate_interval_sec;
      }
      document.querySelectorAll(".chip[data-sec]").forEach(btn => {
        btn.classList.toggle("active", Number(btn.dataset.sec) === cfg.rotate_interval_sec);
      });
      if (document.activeElement !== document.getElementById("selIpv4")) {
        document.getElementById("selIpv4").value = cfg.ipv4_mode;
      }
      document.getElementById("chkKillSwitch").checked = !!cfg.kill_switch_enabled;
      if (data.warp) {
        document.getElementById("warpStatusText").textContent = data.warp.message;
      }

      // History table (accessible <button> copy cells + XSS-hardened)
      const tbody = document.getElementById("historyBody");
      const items = rot.recent_history || [];
      if (!items.length) {
        tbody.innerHTML = `<tr><td colspan="4" style="color:var(--muted);text-align:center;padding:24px">Chưa có lịch sử xoay IP trong phiên này.</td></tr>`;
      } else {
        const triggerMap = { init: "Khởi tạo", timer: "Tự động", manual: "Thủ công" };
        tbody.innerHTML = items.slice(0, 15).map(row => {
          const isAct = row.status === "active";
          const bCls = isAct ? "badge-success" : "badge-neutral";
          const bTxt = isAct ? "Đang dùng" : "Đã thay thế";
          const safeIp = escapeHtml(row.ip);
          const safeTime = escapeHtml(row.time);
          const safeTrig = escapeHtml(triggerMap[row.trigger] || row.trigger);
          return `<tr>
            <td style="color:var(--muted);font-variant-numeric:tabular-nums">${safeTime}</td>
            <td><button type="button" class="row-copy-btn" data-ip="${safeIp}">${safeIp}</button></td>
            <td>${safeTrig}</td>
            <td><span class="badge ${bCls}">${bTxt}</span></td>
          </tr>`;
        }).join("");
        tbody.querySelectorAll("button[data-ip]").forEach(btn => {
          btn.onclick = () => copyText(btn.dataset.ip, `Đã chép ${btn.dataset.ip}`);
        });
      }
    }

    async function fetchStatus() {
      try {
        const r = await fetch("/api/status");
        if (r.ok) renderStatus(await r.json());
      } catch (_) {}
    }

    async function rotateNow() {
      const btn = document.getElementById("btnRotateNow");
      const ic = document.getElementById("icRotate");
      btn.disabled = true;
      if (ic) ic.classList.add("spinner");
      try {
        const r = await fetch("/api/rotate", { method: "POST" });
        const d = await r.json();
        if (d.ok) {
          showToast("Đã xoay sang IPv6 sạch mới");
        } else {
          showToast(d.error || "Không thể xoay IP (kiểm tra quyền Admin)");
        }
        await fetchStatus();
      } finally {
        if (ic) ic.classList.remove("spinner");
        btn.disabled = false;
      }
    }

    async function toggleOtpLock() {
      await fetch("/api/otp-lock", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ locked: !currentOtpLocked })
      });
      showToast(!currentOtpLocked ? "Đã khóa cố định IP để nhập OTP" : "Đã mở khóa tiếp tục xoay tự động");
      await fetchStatus();
    }

    async function toggleSysProxy(enabled) {
      await fetch("/api/system-proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled })
      });
      showToast(enabled ? "Đã bật Windows System Proxy" : "Đã tắt Windows System Proxy");
      await fetchStatus();
    }

    async function setIntervalPreset(sec) {
      inpInterval.value = sec;
      await saveSettings();
    }

    async function saveSettings() {
      const sec = Math.max(2, Number(inpInterval.value || 5));
      const ipv4_mode = document.getElementById("selIpv4").value;
      const kill_switch_enabled = document.getElementById("chkKillSwitch").checked;
      const r = await fetch("/api/settings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rotate_interval_sec: sec, ipv4_mode, kill_switch_enabled })
      });
      if (r.ok) {
        showToast("Đã cập nhật cấu hình");
        renderStatus(await r.json());
      }
    }

    async function verifyLiveEgress() {
      const btn = document.getElementById("btnVerify");
      const ic = document.getElementById("icVerify");
      const box = document.getElementById("verifyBox");
      btn.disabled = true;
      if (ic) ic.classList.add("spinner");
      box.classList.add("visible");
      box.textContent = "Đang kiểm tra kết nối thực tế qua cổng Proxy...";
      try {
        const r = await fetch("/api/verify-egress", { method: "POST" });
        const d = await r.json();
        box.textContent = "";
        const row6 = document.createElement("div");
        const b6 = document.createElement("strong");
        b6.textContent = "IPv6 đi ra Internet: ";
        const s6 = document.createElement("span");
        s6.style.fontFamily = "var(--mono-font)";
        s6.textContent = d.egress_ipv6 || d.ipv6_error || "Lỗi";
        row6.appendChild(b6);
        row6.appendChild(s6);

        const row4 = document.createElement("div");
        const b4 = document.createElement("strong");
        b4.textContent = "IPv4 Fallback đi ra Internet: ";
        const s4 = document.createElement("span");
        s4.style.fontFamily = "var(--mono-font)";
        s4.textContent = d.egress_ipv4 || d.ipv4_note || "Đang chặn";
        row4.appendChild(b4);
        row4.appendChild(s4);

        box.appendChild(row6);
        box.appendChild(row4);
      } catch (e) {
        box.textContent = "Không thể kiểm tra: " + e;
      } finally {
        if (ic) ic.classList.remove("spinner");
        btn.disabled = false;
      }
    }

    async function requestElevation() {
      const r = await fetch("/api/elevate", { method: "POST" });
      const d = await r.json();
      showToast(d.message || "Đang mở hộp thoại UAC...");
    }

    function openShutdownDialog() {
      const dlg = document.getElementById("shutdownDialog");
      if (dlg && typeof dlg.showModal === "function") {
        dlg.showModal();
        document.getElementById("btnCancelShutdown")?.focus();
      }
    }

    function closeShutdownDialog() {
      document.getElementById("shutdownDialog")?.close();
    }

    async function confirmGracefulShutdown() {
      closeShutdownDialog();
      await fetch("/api/shutdown", { method: "POST" });
      document.body.innerHTML = "<div style='padding:56px 24px;text-align:center;max-width:460px;margin:0 auto'><h2 style='font-size:18px;font-weight:600;margin:0 0 8px'>Đã tắt an toàn & dọn sạch IP tạm</h2><p style='color:var(--muted);margin:0'>Windows System Proxy đã trở về bình thường. Bạn có thể đóng cửa sổ này.</p></div>";
    }

    function connectWs() {
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      const ws = new WebSocket(`${proto}//${location.host}/ws/live`);
      ws.onmessage = (ev) => {
        try { renderStatus(JSON.parse(ev.data)); } catch (_) {}
      };
      ws.onclose = () => {
        setTimeout(connectWs, 1500);
      };
    }

    window.addEventListener("scroll", () => {
      document.documentElement.classList.add("is-scrolling");
      clearTimeout(window.__scrTimer);
      window.__scrTimer = setTimeout(() => document.documentElement.classList.remove("is-scrolling"), 700);
    }, { passive: true });

    fetchStatus();
    connectWs();
  </script>
</body>
</html>
"""


def create_control_app(
    settings: AppSettings,
    store: StateStore,
    rotator: Ipv6PoolRotator,
    sysproxy: SystemProxyManager,
    warp_manager: WarpManager,
    is_admin_fn: Callable[[], bool] = default_is_admin,
    on_shutdown_fn: Callable[[], None] | None = None,
    on_elevate_fn: Callable[[], bool] | None = None,
    manage_rotator_lifecycle: bool = False,
) -> FastAPI:
    """Construct the FastAPI control plane wired to the rotator, proxy, and OS bridges."""
    warp_cache: dict[str, Any] = {"status": None, "ts": 0.0}

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if manage_rotator_lifecycle:
            await rotator.start()
        try:
            yield
        finally:
            if manage_rotator_lifecycle:
                await rotator.stop_and_cleanup()

    app = FastAPI(title="IPv6 Shield Rotator Control Plane", lifespan=lifespan)

    allowed_hosts = {"127.0.0.1", "localhost", "testserver"}

    def _is_trusted_origin(origin: str) -> bool:
        if not origin:
            return True
        low = origin.lower()
        return low in {
            f"http://127.0.0.1:{settings.ui_port}",
            f"http://localhost:{settings.ui_port}",
            "http://testserver",
        }

    @app.middleware("http")
    async def localhost_csrf_and_rebinding_guard(request: Request, call_next):
        host_hdr = (request.headers.get("host") or "").split(":", 1)[0].lower()
        if not host_hdr or host_hdr not in allowed_hosts:
            return JSONResponse(status_code=403, content={"detail": "Blocked non-localhost Host header"})

        sec_fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
        if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
            return JSONResponse(status_code=403, content={"detail": "Blocked cross-site browser request"})

        origin = request.headers.get("origin") or ""
        if origin and not _is_trusted_origin(origin):
            return JSONResponse(status_code=403, content={"detail": "Blocked cross-origin request"})

        return await call_next(request)

    async def _build_status_payload() -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        now = loop.time()
        if warp_cache["status"] is None or (now - warp_cache["ts"]) > 5.0:
            warp_cache["status"] = await warp_manager.get_status(expected_port=settings.warp_port)
            warp_cache["ts"] = now

        snap = rotator.snapshot()
        safe_settings = settings.model_dump(exclude={"proxy_auth_pass"})
        safe_settings["has_proxy_auth"] = bool(settings.proxy_auth_user)
        return {
            "is_admin": is_admin_fn(),
            "system_proxy_enabled": sysproxy.is_enabled_for(settings.proxy_host, settings.proxy_port),
            "burned_count": len(store.state.burned_ips),
            "settings": safe_settings,
            "rotator": asdict(snap),
            "warp": asdict(warp_cache["status"]),
        }

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        return HTMLResponse(content=DASHBOARD_HTML)

    @app.get("/api/status")
    async def api_status() -> dict[str, Any]:
        return await _build_status_payload()

    @app.get("/api/rotate")
    @app.post("/api/rotate")
    async def api_rotate() -> dict[str, Any]:
        new_ip = await rotator.force_rotate()
        if not new_ip:
            return {
                "ok": False,
                "new_ip": None,
                "error": rotator.snapshot().kill_switch_reason or "Rotate failed",
            }
        return {"ok": True, "new_ip": new_ip}

    @app.post("/api/otp-lock")
    async def api_otp_lock(req: OtpLockRequest) -> dict[str, Any]:
        rotator.set_otp_lock(req.locked)
        return {"ok": True, "otp_locked": rotator.snapshot().otp_locked}

    @app.post("/api/system-proxy")
    async def api_system_proxy(req: SystemProxyRequest) -> dict[str, Any]:
        if req.enabled:
            sysproxy.enable(settings.proxy_host, settings.proxy_port)
        else:
            sysproxy.disable()
        return {
            "ok": True,
            "system_proxy_enabled": sysproxy.is_enabled_for(settings.proxy_host, settings.proxy_port),
        }

    @app.post("/api/settings")
    async def api_update_settings(req: UpdateSettingsRequest) -> dict[str, Any]:
        if req.rotate_interval_sec is not None:
            rotator.update_interval(req.rotate_interval_sec)
        if req.ipv4_mode is not None:
            settings.ipv4_mode = req.ipv4_mode
            if req.ipv4_mode == Ipv4FallbackMode.WARP:
                asyncio.create_task(warp_manager.ensure_local_proxy_ready(settings.warp_port))
        if req.kill_switch_enabled is not None:
            settings.kill_switch_enabled = req.kill_switch_enabled
        if req.proxy_auth_user is not None:
            settings.proxy_auth_user = req.proxy_auth_user.strip()
        if req.proxy_auth_pass is not None:
            settings.proxy_auth_pass = req.proxy_auth_pass
        store.update_settings(settings)
        warp_cache["ts"] = 0.0
        return await _build_status_payload()

    @app.post("/api/verify-egress")
    async def api_verify_egress() -> dict[str, Any]:
        proxy_url = f"http://{settings.proxy_host}:{settings.proxy_port}"
        if settings.proxy_auth_user:
            u_enc = quote(settings.proxy_auth_user, safe="")
            p_enc = quote(settings.proxy_auth_pass, safe="")
            proxy_url = f"http://{u_enc}:{p_enc}@{settings.proxy_host}:{settings.proxy_port}"

        out: dict[str, Any] = {}
        async with httpx.AsyncClient(proxy=proxy_url, timeout=8.0) as client:
            try:
                r6 = await client.get("https://api6.ipify.org")
                ip6 = sanitize_ip_response(r6.text) if r6.status_code == 200 else None
                if ip6:
                    out["egress_ipv6"] = ip6
                else:
                    out["ipv6_error"] = f"Phản hồi không hợp lệ (HTTP {r6.status_code})"
            except Exception as exc:
                out["ipv6_error"] = str(exc)

            try:
                r4 = await client.get("https://api.ipify.org")
                ip4 = sanitize_ip_response(r4.text) if r4.status_code == 200 else None
                if ip4:
                    out["egress_ipv4"] = ip4
                else:
                    out["ipv4_note"] = f"Phản hồi không hợp lệ (HTTP {r4.status_code})"
            except Exception as exc:
                out["ipv4_note"] = str(exc)
        return out

    @app.post("/api/elevate")
    async def api_elevate() -> dict[str, Any]:
        if is_admin_fn():
            return {"ok": True, "message": "Ứng dụng đã có quyền Administrator."}
        if on_elevate_fn is not None and on_elevate_fn():
            return {"ok": True, "message": "Đã yêu cầu mở phiên Administrator mới..."}
        raise HTTPException(status_code=500, detail="Không thể gọi hộp thoại UAC")

    @app.post("/api/shutdown")
    async def api_shutdown() -> dict[str, Any]:
        sysproxy.disable()
        if on_shutdown_fn is not None:
            on_shutdown_fn()
        return {"ok": True}

    @app.websocket("/ws/live")
    async def ws_live(websocket: WebSocket) -> None:
        host_hdr = (websocket.headers.get("host") or "").split(":", 1)[0].lower()
        origin = websocket.headers.get("origin") or ""
        if not host_hdr or host_hdr not in allowed_hosts or not _is_trusted_origin(origin):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        try:
            while True:
                payload = await _build_status_payload()
                await websocket.send_json(payload)
                await asyncio.sleep(0.35)
        except WebSocketDisconnect:
            return
        except Exception:
            return

    return app
