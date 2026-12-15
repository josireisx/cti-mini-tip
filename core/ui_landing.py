"""Josi Analyzer Malware Web — Refined Andes Design System (Impeccable Critique & Distill).

Surgical refinement:
- 100% rendered via st.html() — zero raw HTML inside Markdown blocks anywhere.
- Flat full-bleed Andes yellow top bar (no floating rounded banner, no generic 'JA' monogram box).
- Zero redundant pastel pills/badges; single discreet status dot + plain text indicator.
- Compact horizontal metadata strip with 1px vertical dividers (no stacked rounded cards).
- Flat solid Mercado Livre action blue (#3483FA, hover #2968C8) on primary buttons.
- Sleek compact (~56px) Mercado Livre delivery arrival strip + 4-stop animated van loader.
- Plus Jakarta Sans for UI + JetBrains Mono strictly for hashes, IOCs, Hex/ASCII, and code.
"""

from __future__ import annotations

import base64
import html
from pathlib import Path
from typing import Callable

import streamlit as st

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

# ---------------------------------------------------------------------------
# Consistent 1.75px-stroke inline SVGs
# ---------------------------------------------------------------------------
SVG_LINK_EXT = (
    "<svg width='13' height='13' viewBox='0 0 16 16' fill='none' "
    "stroke='currentColor' stroke-width='1.75' stroke-linecap='round' stroke-linejoin='round' "
    "style='vertical-align:-2px;margin-left:4px;flex-shrink:0;' aria-hidden='true'>"
    "<path d='M6 3h7v7'/><path d='M13 3L6 10'/></svg>"
)

SVG_SHIELD_LOCK = (
    "<svg width='15' height='15' viewBox='0 0 16 16' fill='none' "
    "stroke='currentColor' stroke-width='1.75' stroke-linecap='round' stroke-linejoin='round' "
    "style='margin-right:8px;flex-shrink:0;' aria-hidden='true'>"
    "<path d='M8 1.8L2.8 4v3.8c0 3.2 2.2 5.7 5.2 6.5 3-.8 5.2-3.3 5.2-6.5V4L8 1.8z'/>"
    "<path d='M6 8.2l1.4 1.4L10.3 6.6'/></svg>"
)

# Animated Yellow Mercado Livre Delivery Van SVG (driving state)
SVG_DELIVERY_VAN = (
    "<svg class='ml-van-svg' width='96' height='46' viewBox='0 0 108 54' fill='none' xmlns='http://www.w3.org/2000/svg' aria-hidden='true'>"
    "<line class='ml-slip-1' x1='2' y1='16' x2='14' y2='16' stroke='oklch(27.5% 0.092 268 / 0.35)' stroke-width='1.8' stroke-linecap='round'/>"
    "<line class='ml-slip-2' x1='6' y1='24' x2='15' y2='24' stroke='#3483FA' stroke-opacity='0.55' stroke-width='1.8' stroke-linecap='round'/>"
    "<line class='ml-slip-3' x1='1' y1='31' x2='12' y2='31' stroke='oklch(27.5% 0.092 268 / 0.25)' stroke-width='1.8' stroke-linecap='round'/>"
    "<g class='ml-van-body'>"
    "<rect x='18' y='7' width='50' height='31' rx='4' fill='oklch(92.2% 0.192 98.5)' stroke='oklch(27.5% 0.092 268)' stroke-width='2'/>"
    "<path d='M19 32H67V35C67 36.6569 65.6569 38 64 38H22C20.3431 38 19 36.6569 19 35V32Z' fill='oklch(27.5% 0.092 268)'/>"
    "<rect x='29' y='13' width='18' height='14' rx='2.2' fill='oklch(99.2% 0.004 95)' stroke='oklch(27.5% 0.092 268)' stroke-width='1.6'/>"
    "<path d='M29 18H47M38 13V27' stroke='#3483FA' stroke-width='1.6'/>"
    "<path d='M52 17H62M54 22H62' stroke='oklch(27.5% 0.092 268)' stroke-width='1.75' stroke-linecap='round'/>"
    "<path d='M68 14H83.2C85.1 14 86.8 15.1 87.6 16.8L93.5 27.6C93.9 28.4 94.1 29.2 94.1 30.1V35C94.1 36.6569 92.7569 38 91.1 38H68V14Z' fill='oklch(92.2% 0.192 98.5)' stroke='oklch(27.5% 0.092 268)' stroke-width='2' stroke-linejoin='round'/>"
    "<path d='M72 17.8H82.2L88 27.2H72V17.8Z' fill='oklch(95.2% 0.026 254)' stroke='oklch(27.5% 0.092 268)' stroke-width='1.6' stroke-linejoin='round'/>"
    "<circle cx='77.2' cy='22.1' r='2.1' fill='oklch(27.5% 0.092 268)'/>"
    "<path d='M74.2 27.2C74.5 25.4 75.8 24.6 77.2 24.6C78.7 24.6 79.9 25.4 80.2 27.2' fill='oklch(27.5% 0.092 268)'/>"
    "<rect x='90' y='30.5' width='4' height='3.2' rx='1' fill='oklch(99.2% 0.004 95)' stroke='oklch(27.5% 0.092 268)' stroke-width='1.2'/>"
    "<rect x='92' y='34.8' width='4.5' height='3.2' rx='1' fill='oklch(27.5% 0.092 268)'/>"
    "</g>"
    "<g class='ml-wheel-rear'>"
    "<circle cx='34' cy='41' r='7.5' fill='oklch(23.5% 0.026 265)' stroke='oklch(99.2% 0.004 95)' stroke-width='1.7'/>"
    "<circle cx='34' cy='41' r='2.7' fill='oklch(92.2% 0.192 98.5)'/>"
    "<line x1='34' y1='35' x2='34' y2='47' stroke='oklch(74% 0.02 260)' stroke-width='1.2'/>"
    "<line x1='28' y1='41' x2='40' y2='41' stroke='oklch(74% 0.02 260)' stroke-width='1.2'/>"
    "</g>"
    "<g class='ml-wheel-front'>"
    "<circle cx='80' cy='41' r='7.5' fill='oklch(23.5% 0.026 265)' stroke='oklch(99.2% 0.004 95)' stroke-width='1.7'/>"
    "<circle cx='80' cy='41' r='2.7' fill='oklch(92.2% 0.192 98.5)'/>"
    "<line x1='80' y1='35' x2='80' y2='47' stroke='oklch(74% 0.02 260)' stroke-width='1.2'/>"
    "<line x1='74' y1='41' x2='86' y2='41' stroke='oklch(74% 0.02 260)' stroke-width='1.2'/>"
    "</g>"
    "</svg>"
)

SVG_DESTINATION_PIN = (
    "<svg width='20' height='26' viewBox='0 0 24 32' fill='none' xmlns='http://www.w3.org/2000/svg' aria-hidden='true'>"
    "<path d='M12 2C6.8 2 2.6 6.2 2.6 11.4C2.6 18.4 12 30 12 30C12 30 21.4 18.4 21.4 11.4C21.4 6.2 17.2 2 12 2Z' fill='#3483FA' stroke='oklch(27.5% 0.092 268)' stroke-width='1.6'/>"
    "<circle cx='12' cy='11.4' r='3.8' fill='oklch(99.2% 0.004 95)'/>"
    "</svg>"
)

# Compact parked yellow van + delivered dossier icon for the 56px arrival strip
SVG_DELIVERED_VAN_COMPACT = (
    "<svg class='ml-arrival-svg' width='58' height='26' viewBox='0 0 116 52' fill='none' xmlns='http://www.w3.org/2000/svg' style='flex-shrink:0;' aria-hidden='true'>"
    "<g class='ml-van-parked'>"
    "<rect x='4' y='10' width='44' height='27' rx='4' fill='oklch(92.2% 0.192 98.5)' stroke='oklch(27.5% 0.092 268)' stroke-width='2.4'/>"
    "<path d='M48 16H61.5C63.1 16 64.6 17 65.3 18.4L70.4 28C70.7 28.6 70.9 29.4 70.9 30.1V34C70.9 35.7 69.5 37 67.9 37H48V16Z' fill='oklch(92.2% 0.192 98.5)' stroke='oklch(27.5% 0.092 268)' stroke-width='2.4' stroke-linejoin='round'/>"
    "<path d='M51.5 19.5H60.5L65.4 27.5H51.5V19.5Z' fill='oklch(95.2% 0.026 254)' stroke='oklch(27.5% 0.092 268)' stroke-width='1.8'/>"
    "<circle cx='18' cy='39' r='6.5' fill='oklch(23.5% 0.026 265)'/>"
    "<circle cx='18' cy='39' r='2.2' fill='oklch(92.2% 0.192 98.5)'/>"
    "<circle cx='58' cy='39' r='6.5' fill='oklch(23.5% 0.026 265)'/>"
    "<circle cx='58' cy='39' r='2.2' fill='oklch(92.2% 0.192 98.5)'/>"
    "</g>"
    "<g class='ml-dossier-drop'>"
    "<rect x='82' y='18' width='26' height='20' rx='3' fill='oklch(99.2% 0.004 95)' stroke='oklch(46.5% 0.152 152)' stroke-width='2.2'/>"
    "<path d='M82 24.5H108M95 18V38' stroke='oklch(46.5% 0.152 152 / 0.45)' stroke-width='1.6'/>"
    "<circle cx='104' cy='18' r='7' fill='oklch(46.5% 0.152 152)'/>"
    "<path d='M100.8 18.2L103 20.4L107.4 15.8' stroke='oklch(99.2% 0.004 95)' stroke-width='2.1' stroke-linecap='round' stroke-linejoin='round'/>"
    "</g>"
    "</svg>"
)

DELIVERY_ROUTE_STOPS = [
    ("Coletando IOC", 20),
    ("Consultando Comunidade", 46),
    ("Inspecionando Artefato", 72),
    ("Em rota de entrega", 94),
]


GLOBAL_DESIGN_CSS = """<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap');

:root {
    --ml-yellow: oklch(92.2% 0.192 98.5);
    --ml-yellow-rule: oklch(84.0% 0.150 96.5);
    --ml-blue: #3483FA;
    --ml-blue-hover: #2968C8;
    --ml-blue-tint: oklch(95.4% 0.024 254.0);
    --ml-navy: oklch(26.5% 0.088 268.0);
    --ml-ink-on-yellow: oklch(22.5% 0.062 268.0);
    --ml-sub-on-yellow: oklch(34.0% 0.055 268.0);

    --bg-canvas: oklch(96.4% 0.006 92.0);
    --bg-surface: oklch(99.2% 0.003 95.0);
    --bg-subtle: oklch(94.2% 0.008 92.0);
    --border-line: oklch(88.5% 0.010 90.0);
    --border-strong: oklch(80.0% 0.014 90.0);

    --ink-primary: oklch(22.5% 0.022 265.0);
    --ink-secondary: oklch(44.0% 0.018 262.0);
    --ink-muted: oklch(55.0% 0.014 260.0);

    --sem-green: oklch(47.0% 0.155 152.0);
    --sem-amber: oklch(52.0% 0.150 64.0);
    --sem-red: oklch(51.0% 0.198 24.0);

    --term-bg: oklch(17.5% 0.024 264.0);
    --term-border: oklch(27.0% 0.026 264.0);
    --term-ink: oklch(92.5% 0.008 95.0);

    --role-display: 2.2rem;
    --role-section: 1.32rem;
    --role-heading: 1.1rem;
    --role-body: 0.98rem;
    --role-meta: 0.875rem;
    --role-caption: 0.785rem;
}

::selection {
    background: var(--ml-yellow);
    color: var(--ink-primary);
}
* {
    caret-color: var(--ml-blue);
    scrollbar-color: var(--border-strong) var(--bg-canvas);
    scrollbar-width: thin;
}

html, body, [class*="css"] {
    font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
    -webkit-font-smoothing: antialiased;
    color: var(--ink-primary);
}

.stApp {
    background: var(--bg-canvas);
    color: var(--ink-primary);
}

header[data-testid="stHeader"] {
    background: var(--ml-yellow);
    border-bottom: 1px solid var(--ml-yellow-rule);
}
footer { visibility: hidden; }

section[data-testid="stSidebar"] {
    background: var(--bg-surface);
    border-right: 1px solid var(--border-line);
}
section[data-testid="stSidebar"] p,
section[data-testid="stSidebar"] label,
section[data-testid="stSidebar"] span {
    color: var(--ink-primary);
}

/* Flat Solid Mercado Livre Andes Buttons (no gradients, no decorative glow) */
.stButton > button,
.stDownloadButton > button {
    border-radius: 6px !important;
    font-family: 'Plus Jakarta Sans', sans-serif !important;
    font-weight: 600 !important;
    font-size: var(--role-meta) !important;
    padding: 0.52rem 1rem !important;
    border: 1px solid var(--border-strong) !important;
    background: var(--bg-surface) !important;
    background-image: none !important;
    color: var(--ml-blue) !important;
    box-shadow: none !important;
    transition: background-color 0.15s ease, border-color 0.15s ease !important;
}
.stButton > button:hover,
.stDownloadButton > button:hover {
    background: var(--ml-blue-tint) !important;
    border-color: var(--ml-blue) !important;
}
.stButton > button:focus-visible,
.stDownloadButton > button:focus-visible {
    outline: 2px solid var(--ml-blue) !important;
    outline-offset: 2px !important;
}
.stButton > button[kind="primary"],
.stDownloadButton > button[kind="primary"] {
    background: #3483FA !important;
    background-image: none !important;
    border: 1px solid #3483FA !important;
    color: oklch(99.2% 0.003 95.0) !important;
    box-shadow: none !important;
}
.stButton > button[kind="primary"]:hover,
.stDownloadButton > button[kind="primary"]:hover {
    background: #2968C8 !important;
    border-color: #2968C8 !important;
}

/* Search Input — Andes clean flat white input */
.stTextInput input {
    background: var(--bg-surface) !important;
    border: 1px solid var(--border-strong) !important;
    border-radius: 6px !important;
    color: var(--ink-primary) !important;
    font-family: 'Plus Jakarta Sans', sans-serif !important;
    font-size: 0.93rem !important;
    padding: 0.62rem 0.92rem !important;
    box-shadow: 0 1px 2px oklch(22.5% 0.022 265.0 / 0.06) !important;
}
.stTextInput input::placeholder {
    color: var(--ink-muted) !important;
}
.stTextInput input:focus {
    border-color: var(--ml-blue) !important;
    box-shadow: 0 0 0 2px oklch(57.5% 0.198 256.5 / 0.16) !important;
}

/* Navigation Tabs — Clean Underline (no floating pill container) */
.stTabs [data-baseweb="tab-list"] {
    gap: 0.35rem;
    background: transparent;
    border-bottom: 1px solid var(--border-line);
    padding: 0;
}
.stTabs [data-baseweb="tab"] {
    border-radius: 0;
    color: var(--ink-secondary);
    font-family: 'Plus Jakarta Sans', sans-serif;
    font-weight: 600;
    font-size: var(--role-meta);
    padding: 0.6rem 0.95rem;
    border-bottom: 2px solid transparent;
    background: transparent !important;
}
.stTabs [data-baseweb="tab"]:hover {
    color: var(--ml-navy);
}
.stTabs [aria-selected="true"] {
    background: transparent !important;
    color: var(--ml-blue) !important;
    border-bottom: 2px solid var(--ml-blue) !important;
}

/* Full-Bleed Flat Andes Yellow Top Bar (no rounded floating box, no 'JA' icon) */
.andes-topbar {
    background: var(--ml-yellow);
    border-bottom: 1px solid var(--ml-yellow-rule);
    border-radius: 0;
    margin: -1.1rem -3rem 1.35rem -3rem;
    padding: 0.95rem 3rem;
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 0.75rem;
}
.andes-topbar-left {
    display: flex;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 0.75rem;
}
.andes-site-title {
    font-size: 1.15rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--ml-ink-on-yellow);
}
.andes-site-desc {
    font-size: 0.84rem;
    font-weight: 500;
    color: var(--ml-sub-on-yellow);
}
.andes-topbar-right {
    font-size: 0.81rem;
    font-weight: 600;
    color: var(--ml-ink-on-yellow);
}
@media (max-width: 900px) {
    .andes-topbar { margin: -1rem -1rem 1.15rem -1rem; padding: 0.85rem 1rem; }
}

/* Discreet Inline Status Indicator (replaces pastel pills everywhere) */
.status-inline {
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    font-size: 0.84rem;
    font-weight: 600;
    color: var(--ink-primary);
    vertical-align: middle;
}
.status-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    display: inline-block;
    flex-shrink: 0;
}
.dot-ok    { background: var(--sem-green); }
.dot-warn  { background: var(--sem-amber); }
.dot-bad   { background: var(--sem-red); }
.dot-info  { background: var(--ml-blue); }
.dot-muted { background: var(--ink-muted); }

/* Compact Horizontal Metadata Strip (replaces 5 stacked cards, 1px vertical rules) */
.meta-strip {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    border-top: 1px solid var(--border-line);
    border-bottom: 1px solid var(--border-line);
    margin: 0.65rem 0 1.15rem 0;
    padding: 0.7rem 0;
    background: transparent;
}
.meta-cell {
    padding: 0.1rem 1rem;
    border-right: 1px solid var(--border-line);
}
.meta-cell:first-child { padding-left: 0; }
.meta-cell:last-child  { border-right: none; padding-right: 0; }
.meta-key {
    font-size: 0.76rem;
    font-weight: 500;
    color: var(--ink-muted);
    margin-bottom: 0.22rem;
}
.meta-val {
    font-size: 0.94rem;
    font-weight: 700;
    color: var(--ink-primary);
    font-variant-numeric: tabular-nums;
    word-break: break-word;
    line-height: 1.3;
}
@media (max-width: 900px) {
    .meta-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.75rem 0; }
    .meta-cell { border-right: none; padding: 0.15rem 0.5rem 0.15rem 0; }
}

/* Compact Arrival Bar (~56px max, left yellow van, center clean text, right elapsed time) */
.ml-delivered-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    min-height: 54px;
    max-height: 64px;
    padding: 0.55rem 1rem;
    margin: 0.55rem 0 0.35rem 0;
    background: var(--bg-surface);
    border: 1px solid var(--border-line);
    border-radius: 6px;
    animation: mlArrivalIn 0.35s cubic-bezier(0.16, 1, 0.3, 1) both;
}
@keyframes mlArrivalIn {
    from { opacity: 0; transform: translateY(-4px); }
    to   { opacity: 1; transform: translateY(0); }
}
.ml-van-parked {
    animation: mlVanRollIn 0.48s cubic-bezier(0.16, 1, 0.3, 1) both;
}
@keyframes mlVanRollIn {
    from { transform: translateX(-14px); opacity: 0.25; }
    to   { transform: translateX(0); opacity: 1; }
}
.ml-dossier-drop {
    transform-origin: 95px 28px;
    animation: mlDossierPop 0.45s cubic-bezier(0.16, 1, 0.3, 1) 0.12s both;
}
@keyframes mlDossierPop {
    0%   { opacity: 0; transform: translateY(-8px) scale(0.85); }
    100% { opacity: 1; transform: translateY(0) scale(1); }
}
.ml-delivered-center {
    flex: 1;
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.45rem;
    font-size: 0.88rem;
    font-weight: 500;
    color: var(--ink-primary);
    min-width: 0;
}
.ml-delivered-hash {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.82rem;
    font-weight: 600;
    color: var(--ml-navy);
}
.ml-delivered-sep {
    color: var(--border-strong);
}
.ml-delivered-time {
    font-size: 0.82rem;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    color: var(--ink-muted);
    white-space: nowrap;
}

/* Live 4-Stop Delivery Van Loader */
.ml-delivery-stage {
    background: var(--bg-surface);
    border: 1px solid var(--border-line);
    border-radius: 8px;
    padding: 1rem 1.25rem;
    margin: 0.75rem 0 1rem 0;
}
.ml-delivery-top {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 0.5rem;
    margin-bottom: 0.65rem;
}
.ml-delivery-headline {
    font-size: 0.96rem;
    font-weight: 700;
    color: var(--ml-navy);
}
.ml-delivery-ioc {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.80rem;
    color: var(--ink-secondary);
}
.ml-road-wrap {
    position: relative;
    height: 58px;
    background: linear-gradient(180deg, oklch(97.2% 0.022 98.0) 0%, oklch(97.2% 0.022 98.0) 76%, oklch(88.5% 0.012 260.0) 76%, oklch(88.5% 0.012 260.0) 100%);
    border: 1px solid var(--border-line);
    border-radius: 6px;
    overflow: hidden;
    margin-bottom: 0.7rem;
}
.ml-road-dashes {
    position: absolute;
    left: 0;
    right: -120px;
    bottom: 5px;
    height: 3px;
    background-image: repeating-linear-gradient(90deg, oklch(99.2% 0.003 95.0) 0px, oklch(99.2% 0.003 95.0) 16px, transparent 16px, transparent 32px);
    animation: mlRoadScroll 0.5s linear infinite;
}
@keyframes mlRoadScroll {
    from { transform: translateX(0); }
    to   { transform: translateX(-32px); }
}
.ml-dest-pin {
    position: absolute;
    right: 14px;
    bottom: 13px;
    z-index: 1;
}
.ml-truck-mover {
    position: absolute;
    bottom: 5px;
    left: 0;
    z-index: 2;
    transition: left 0.45s cubic-bezier(0.16, 1, 0.3, 1);
}
.ml-van-body { animation: mlVanBounce 0.44s ease-in-out infinite; }
@keyframes mlVanBounce { 0%, 100% { transform: translateY(0); } 50% { transform: translateY(-1.4px); } }
.ml-wheel-rear  { transform-origin: 34px 41px; animation: mlWheelSpin 0.44s linear infinite; }
.ml-wheel-front { transform-origin: 80px 41px; animation: mlWheelSpin 0.44s linear infinite; }
@keyframes mlWheelSpin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
.ml-slip-1, .ml-slip-2, .ml-slip-3 { animation: mlSlipPulse 0.54s ease-in-out infinite; }
.ml-slip-2 { animation-delay: 0.16s; }
.ml-slip-3 { animation-delay: 0.32s; }
@keyframes mlSlipPulse { 0%, 100% { opacity: 0.25; } 50% { opacity: 0.85; } }

.ml-route-stops {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 0.45rem;
    margin-bottom: 0.55rem;
}
.ml-stop {
    font-size: 0.78rem;
    font-weight: 500;
    color: var(--ink-muted);
    padding: 0.32rem 0.5rem;
    border-radius: 4px;
    border: 1px solid var(--border-line);
    background: var(--bg-canvas);
    text-align: center;
}
.ml-stop-done {
    color: var(--sem-green);
    border-color: oklch(82.0% 0.080 152.0);
    font-weight: 600;
}
.ml-stop-active {
    color: var(--ml-ink-on-yellow);
    background: var(--ml-yellow);
    border-color: var(--ml-yellow-rule);
    font-weight: 700;
}
.ml-delivery-track {
    height: 4px;
    background: var(--bg-subtle);
    border-radius: 999px;
    overflow: hidden;
    margin-bottom: 0.4rem;
}
.ml-delivery-fill {
    height: 100%;
    background: var(--ml-blue);
    border-radius: 999px;
    transition: width 0.4s cubic-bezier(0.16, 1, 0.3, 1);
}
.ml-delivery-step-text {
    font-size: 0.83rem;
    color: var(--ink-secondary);
    font-variant-numeric: tabular-nums;
}

@media (prefers-reduced-motion: reduce) {
    .ml-slide, .ml-cap, .ml-bar-fill,
    .ml-road-dashes, .ml-van-body, .ml-wheel-rear, .ml-wheel-front,
    .ml-slip-1, .ml-slip-2, .ml-slip-3,
    .ml-delivered-bar, .ml-van-parked, .ml-dossier-drop {
        animation: none !important;
        transition: none !important;
    }
    .ml-slide.s1, .ml-cap.c1 { opacity: 1 !important; }
}

/* Landing Typography & Photo Frame */
.ml-landing-h1 {
    font-size: var(--role-display);
    font-weight: 700;
    line-height: 1.15;
    letter-spacing: -0.03em;
    color: var(--ml-navy);
    margin: 0.2rem 0 0.85rem 0;
    max-width: 19ch;
    text-wrap: balance;
}
.ml-landing-copy {
    font-size: var(--role-body);
    line-height: 1.64;
    color: var(--ink-secondary);
    margin: 0 0 1.35rem 0;
    max-width: 58ch;
}
.ml-search-hint {
    font-size: var(--role-caption);
    color: var(--ink-muted);
    margin: 0.35rem 0 1.1rem 0;
}
.ml-showcase {
    position: relative;
    width: 100%;
    aspect-ratio: 16 / 10;
    border-radius: 8px;
    overflow: hidden;
    background: var(--term-bg);
    border: 1px solid var(--border-line);
}
.ml-slide {
    position: absolute;
    inset: 0;
    opacity: 0;
    animation: mlPhotoFade 18s infinite ease-in-out;
}
.ml-slide img { width: 100%; height: 100%; object-fit: cover; display: block; }
.ml-slide.s1 { animation-delay: 0s; }
.ml-slide.s2 { animation-delay: 6s; }
.ml-slide.s3 { animation-delay: 12s; }
@keyframes mlPhotoFade { 0% { opacity: 0; } 5% { opacity: 1; } 32% { opacity: 1; } 37% { opacity: 0; } 100% { opacity: 0; } }
.ml-showcase-scrim {
    position: absolute;
    inset: 0;
    background: linear-gradient(180deg, transparent 50%, oklch(17.5% 0.024 264.0 / 0.88) 100%);
    pointer-events: none;
    z-index: 2;
}
.ml-showcase-caption { position: absolute; left: 16px; right: 16px; bottom: 14px; z-index: 3; }
.ml-cap-stack { position: relative; min-height: 24px; margin-bottom: 0.5rem; }
.ml-cap {
    position: absolute; left: 0; right: 0; bottom: 0; opacity: 0;
    font-size: 0.88rem; font-weight: 600; color: oklch(97.0% 0.006 95.0);
    animation: mlCapFade 18s infinite ease-in-out;
}
.ml-cap.c1 { animation-delay: 0s; }
.ml-cap.c2 { animation-delay: 6s; }
.ml-cap.c3 { animation-delay: 12s; }
@keyframes mlCapFade { 0% { opacity: 0; } 5% { opacity: 1; } 32% { opacity: 1; } 37% { opacity: 0; } 100% { opacity: 0; } }
.ml-bars { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.45rem; }
.ml-bar-track { height: 3px; border-radius: 999px; background: oklch(97.0% 0.006 95.0 / 0.25); overflow: hidden; }
.ml-bar-fill { height: 100%; width: 0%; border-radius: 999px; background: var(--ml-yellow); animation: mlBarFill 18s infinite linear; }
.ml-bar-fill.b1 { animation-delay: 0s; }
.ml-bar-fill.b2 { animation-delay: 6s; }
.ml-bar-fill.b3 { animation-delay: 12s; }
@keyframes mlBarFill { 0% { width: 0%; opacity: 1; } 33.3% { width: 100%; opacity: 1; } 34% { width: 100%; opacity: 0.25; } 100% { width: 0%; opacity: 0; } }

/* Clean Workflow Index Table & Typography Roles */
.ml-divider-space { height: 1px; background: var(--border-line); margin: 2rem 0 1.75rem 0; }
.ml-section-h2 { font-size: var(--role-section); font-weight: 700; letter-spacing: -0.02em; color: var(--ml-navy); margin: 0 0 0.6rem 0; }
.ml-prose { font-size: 0.94rem; line-height: 1.65; color: var(--ink-secondary); max-width: 52ch; }
.ml-workflow-list { background: var(--bg-surface); border: 1px solid var(--border-line); border-radius: 6px; overflow: hidden; }
.ml-workflow-row { display: grid; grid-template-columns: 195px 1fr; gap: 1rem; padding: 0.88rem 1.15rem; border-bottom: 1px solid var(--border-line); align-items: baseline; }
.ml-workflow-row:last-child { border-bottom: none; }
.ml-wf-name { font-size: 0.90rem; font-weight: 700; color: var(--ml-navy); }
.ml-wf-desc { font-size: 0.87rem; line-height: 1.54; color: var(--ink-secondary); }
@media (max-width: 720px) { .ml-workflow-row { grid-template-columns: 1fr; gap: 0.2rem; } }

.ml-tab-heading {
    font-size: var(--role-heading);
    font-weight: 700;
    letter-spacing: -0.015em;
    color: var(--ml-navy);
    margin: 0.85rem 0 0.35rem 0;
}
.ml-tab-meta {
    font-size: 0.82rem;
    color: var(--ink-muted);
    margin: 0 0 1rem 0;
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.65rem;
}
.ml-prose-body {
    font-size: 0.91rem;
    line-height: 1.6;
    color: var(--ink-primary);
    max-width: 72ch;
}

/* Sidebar Structured Tables */
.sb-header {
    padding-bottom: 0.8rem;
    margin-bottom: 0.8rem;
    border-bottom: 1px solid var(--border-line);
}
.sb-title { font-size: 0.96rem; font-weight: 700; color: var(--ml-navy); line-height: 1.2; }
.sb-sub { font-size: 0.76rem; color: var(--ink-muted); }
.sb-group-title { font-size: 0.78rem; font-weight: 700; color: var(--ink-secondary); margin: 0.9rem 0 0.4rem 0; }
.sb-status-table { border: 1px solid var(--border-line); border-radius: 6px; overflow: hidden; background: var(--bg-surface); margin-bottom: 0.6rem; }
.sb-row { display: flex; justify-content: space-between; align-items: center; padding: 0.42rem 0.65rem; border-bottom: 1px solid var(--border-line); font-size: 0.80rem; }
.sb-row:last-child { border-bottom: none; }
.sb-key { font-weight: 500; color: var(--ink-primary); }
.sb-val-ok { font-size: 0.76rem; font-weight: 600; color: var(--sem-green); font-variant-numeric: tabular-nums; }
.sb-val-muted { font-size: 0.76rem; font-weight: 500; color: var(--ink-muted); font-variant-numeric: tabular-nums; }

/* Flat Content Surfaces (No nested cards, no pastel pill clutter) */
.soc-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-line);
    border-radius: 6px;
    padding: 0.95rem 1.15rem;
    margin-bottom: 0.8rem;
}
.soc-summary-box {
    background: var(--bg-surface);
    border: 1px solid var(--border-line);
    border-radius: 6px;
    padding: 0.95rem 1.15rem;
    margin-bottom: 0.9rem;
}
.security-line {
    display: flex;
    align-items: center;
    padding: 0.62rem 0.95rem;
    background: var(--bg-surface);
    border: 1px solid var(--border-line);
    border-radius: 6px;
    color: var(--sem-green);
    font-size: 0.84rem;
    font-weight: 600;
    margin-bottom: 0.85rem;
}

/* Technical Data & Code Surfaces (JetBrains Mono ONLY here) */
.defang-box {
    font-family: 'JetBrains Mono', monospace;
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: 6px;
    padding: 0.72rem 0.95rem;
    color: var(--ml-navy);
    font-size: 0.89rem;
    font-weight: 600;
    word-break: break-all;
}
.hex-viewer {
    background: var(--term-bg);
    border: 1px solid var(--term-border);
    border-radius: 6px;
    padding: 0.95rem 1.05rem;
    font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.79rem;
    line-height: 1.66;
    letter-spacing: 0.015em;
    overflow-x: auto;
    white-space: pre;
    color: var(--term-ink);
}
.hex-header { color: var(--ml-yellow); border-bottom: 1px solid var(--term-border); padding-bottom: 0.42rem; margin-bottom: 0.48rem; font-weight: 600; display: flex; gap: 1.4rem; }
.hex-row { display: flex; gap: 1.4rem; }
.hex-row:hover { background: oklch(99.0% 0.003 95.0 / 0.06); }
.hex-off { color: oklch(68.0% 0.016 260.0); min-width: 72px; user-select: none; }
.hex-bytes { min-width: 390px; }
.hex-ascii { color: var(--term-ink); border-left: 1px solid var(--term-border); padding-left: 0.9rem; letter-spacing: 0.04em; }

.tag-inline-list {
    font-size: 0.83rem;
    color: var(--ink-secondary);
    line-height: 1.6;
}
.tag-inline-item {
    display: inline-block;
    margin-right: 0.6rem;
    color: var(--ink-primary);
    font-weight: 500;
}
.ml-pivot-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 0.5rem; }
.ml-pivot-link {
    display: inline-flex;
    align-items: center;
    justify-content: space-between;
    background: var(--bg-surface);
    border: 1px solid var(--border-line);
    border-radius: 6px;
    padding: 0.54rem 0.78rem;
    color: var(--ml-blue) !important;
    font-weight: 600;
    font-size: 0.84rem;
    text-decoration: none !important;
    transition: background-color 0.15s ease, border-color 0.15s ease;
}
.ml-pivot-link:hover { background: var(--ml-blue-tint); border-color: var(--ml-blue); }

.ml-footer {
    margin-top: 2.1rem;
    padding-top: 1rem;
    border-top: 1px solid var(--border-line);
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.6rem;
    font-size: 0.80rem;
    color: var(--ink-muted);
}
</style>"""

LANDING_HIDE_SIDEBAR_CSS = """<style>
section[data-testid="stSidebar"],
button[data-testid="stSidebarCollapsedControl"] {
    display: none !important;
}
.block-container {
    max-width: 1180px !important;
    padding-top: 1.1rem !important;
    padding-bottom: 2.2rem !important;
}
</style>"""


@st.cache_data(show_spinner=False)
def _load_image_data_uri(filename: str) -> str:
    """Load an optimized WebP visual from assets/ as a base64 data URI."""
    path = ASSETS_DIR / filename
    if not path.exists():
        return ""
    encoded = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:image/webp;base64,{encoded}"


def status_dot_html(label: str, level: str = "neutral") -> str:
    """Render ONE discreet status indicator (colored dot + plain text, no pastel pills)."""
    dot_cls = {
        "success": "dot-ok",
        "warning": "dot-warn",
        "danger": "dot-bad",
        "info": "dot-info",
        "neutral": "dot-muted",
    }.get(level, "dot-muted")
    return f"<span class='status-inline'><span class='status-dot {dot_cls}'></span>{html.escape(label)}</span>"


def build_delivery_loader_html(active_stage: int, step_message: str, ioc_preview: str) -> str:
    """Render the Mercado Livre yellow delivery van driving truthfully across 4 real route stops."""
    idx = max(0, min(len(DELIVERY_ROUTE_STOPS) - 1, active_stage))
    pct = DELIVERY_ROUTE_STOPS[idx][1]
    truck_left = 3 + int((pct / 100.0) * 74)
    short_ioc = ioc_preview if len(ioc_preview) <= 44 else ioc_preview[:41] + "..."

    stops_html = "".join(
        f"<div class='{'ml-stop ml-stop-done' if i < idx else ('ml-stop ml-stop-active' if i == idx else 'ml-stop')}'>"
        f"{html.escape(stop_name)}</div>"
        for i, (stop_name, _) in enumerate(DELIVERY_ROUTE_STOPS)
    )

    return (
        "<div class='ml-delivery-stage' role='status' aria-live='polite'>"
        "<div class='ml-delivery-top'>"
        "<div class='ml-delivery-headline'>Entregando a análise do indicador</div>"
        f"<div class='ml-delivery-ioc'>{html.escape(short_ioc)}</div>"
        "</div>"
        "<div class='ml-road-wrap'>"
        "<div class='ml-road-dashes'></div>"
        f"<div class='ml-dest-pin'>{SVG_DESTINATION_PIN}</div>"
        f"<div class='ml-truck-mover' style='left:{truck_left}%;'>{SVG_DELIVERY_VAN}</div>"
        "</div>"
        f"<div class='ml-route-stops'>{stops_html}</div>"
        f"<div class='ml-delivery-track'><div class='ml-delivery-fill' style='width:{pct}%;'></div></div>"
        f"<div class='ml-delivery-step-text'>{pct}% — {html.escape(step_message)}</div>"
        "</div>"
    )


def build_delivery_complete_html(
    elapsed_seconds: float,
    ioc_defanged: str,
    consensus_status: str,
    badge_level: str = "success",
) -> str:
    """Render a compact (~56px) horizontal Mercado Livre arrival strip (left van, center text, right time)."""
    short_ioc = ioc_defanged if len(ioc_defanged) <= 22 else f"{ioc_defanged[:12]}...{ioc_defanged[-6:]}"
    short_status = "Validado" if "VALIDADO" in consensus_status.upper() and "NÃO" not in consensus_status.upper() else consensus_status
    dot_html = status_dot_html(short_status, badge_level)
    return (
        "<div class='ml-delivered-bar' role='status'>"
        f"{SVG_DELIVERED_VAN_COMPACT}"
        "<div class='ml-delivered-center'>"
        "<span>Dossiê entregue para</span>"
        f"<span class='ml-delivered-hash'>{html.escape(short_ioc)}</span>"
        "<span class='ml-delivered-sep'>—</span>"
        f"{dot_html}"
        "</div>"
        f"<div class='ml-delivered-time'>{elapsed_seconds:.1f}s</div>"
        "</div>"
    )


def build_animated_stage_html() -> str:
    """Return clean single-line HTML for the 3-photo calm editorial showcase."""
    img1 = _load_image_data_uri("editorial_1_desk.webp")
    img2 = _load_image_data_uri("editorial_2_infra.webp")
    img3 = _load_image_data_uri("editorial_3_silicon.webp")

    return (
        "<div class='ml-showcase'>"
        f"<div class='ml-slide s1'><img src='{img1}' alt='Estação de análise de ameaças' /></div>"
        f"<div class='ml-slide s2'><img src='{img2}' alt='Infraestrutura de correlação de fontes' /></div>"
        f"<div class='ml-slide s3'><img src='{img3}' alt='Inspeção estática em memória' /></div>"
        "<div class='ml-showcase-scrim'></div>"
        "<div class='ml-showcase-caption'>"
        "<div class='ml-cap-stack'>"
        "<div class='ml-cap c1'>Classificação automática de hashes, domínios e URLs com defang seguro</div>"
        "<div class='ml-cap c2'>Consenso entre fontes independentes e correlação com feeds públicos</div>"
        "<div class='ml-cap c3'>Visualização Hex/ASCII em memória RAM com exportação YARA e Splunk</div>"
        "</div>"
        "<div class='ml-bars'>"
        "<div class='ml-bar-track'><div class='ml-bar-fill b1'></div></div>"
        "<div class='ml-bar-track'><div class='ml-bar-fill b2'></div></div>"
        "<div class='ml-bar-track'><div class='ml-bar-fill b3'></div></div>"
        "</div>"
        "</div>"
        "</div>"
    )


def render_landing_page(
    on_enter_platform: Callable[[], None],
    on_enter_phexia_sample: Callable[[], None],
    on_search_ioc: Callable[[], None],
    on_quick_preset: Callable[[str], None],
) -> None:
    """Render the clean Andes-inspired landing page strictly via st.html()."""
    st.html(LANDING_HIDE_SIDEBAR_CSS)

    st.html(
        "<div class='andes-topbar'>"
        "<div class='andes-topbar-left'>"
        "<span class='andes-site-title'>Josi Analyzer Malware Web</span>"
        "<span class='andes-site-desc'>Análise de ameaças e engenharia de detecção</span>"
        "</div>"
        "<div class='andes-topbar-right'>Por Josi</div>"
        "</div>"
    )

    left_col, right_col = st.columns([1.05, 1.10], gap="large")

    with left_col:
        st.html(
            "<h1 class='ml-landing-h1'>Consulte um hash ou domínio e receba o dossiê pronto para o SOC.</h1>"
            "<p class='ml-landing-copy'>"
            "Normalização com defang seguro, validação por consenso entre fontes independentes, "
            "correlação de campanhas em feeds públicos, laboratório Hex/ASCII em memória RAM e "
            "regras prontas em YARA, Splunk SPL e JSON."
            "</p>"
        )

        s_in, s_btn = st.columns([3.3, 1.35])
        with s_in:
            st.text_input(
                "Buscar indicador",
                key="landing_search_ioc",
                placeholder="Cole um SHA-256, MD5, domínio ou URL...",
                label_visibility="collapsed",
                on_change=on_search_ioc,
            )
        with s_btn:
            st.button(
                "Analisar",
                type="primary",
                width="stretch",
                key="landing_search_btn",
                on_click=on_search_ioc,
            )

        st.html("<div class='ml-search-hint'>Pressione Enter para enviar o indicador ou abra um exemplo real abaixo.</div>")

        cta1, cta2 = st.columns([1, 1.35])
        with cta1:
            st.button(
                "Abrir plataforma",
                width="stretch",
                key="landing_enter_btn",
                on_click=on_enter_platform,
            )
        with cta2:
            st.button(
                "Investigar Phexia (macOS)",
                width="stretch",
                key="landing_demo_btn",
                on_click=on_enter_phexia_sample,
            )

    with right_col:
        st.html(build_animated_stage_html())

    st.html("<div class='ml-divider-space'></div>")
    desc_col, table_col = st.columns([0.85, 1.45], gap="large")

    with desc_col:
        st.html(
            "<h2 class='ml-section-h2'>Como a análise é entregue</h2>"
            "<p class='ml-prose'>"
            "Cada indicador percorre cinco etapas integradas sem gravação de binários em disco "
            "e sem execução de código. Com chaves de API configuradas, a consulta cobre histórico "
            "completo no VirusTotal, MalwareBazaar, ThreatFox e URLhaus; sem chaves, fontes públicas "
            "como urlscan.io, CIRCL NSRL, Team Cymru e feeds RSS continuam operando ao vivo."
            "</p>"
        )

    with table_col:
        st.html(
            "<div class='ml-workflow-list'>"
            "<div class='ml-workflow-row'><div class='ml-wf-name'>Triagem e Defang</div><div class='ml-wf-desc'>Identifica SHA-256, MD5, SHA-1, domínio, URL ou IPv4 via Regex, calcula entropia e gera representação segura para relatórios.</div></div>"
            "<div class='ml-workflow-row'><div class='ml-wf-name'>Consenso (≥ 3 fontes)</div><div class='ml-wf-desc'>Consulta fontes em paralelo e promove automaticamente para Validado quando três ou mais fontes independentes reportam o indicador.</div></div>"
            "<div class='ml-workflow-row'><div class='ml-wf-name'>Campanhas e RSS</div><div class='ml-wf-desc'>Cruza tags da comunidade com feeds públicos de BleepingComputer, The Hacker News, ESET e Censys para confirmar vínculos de campanha.</div></div>"
            "<div class='ml-workflow-row'><div class='ml-wf-name'>Lab Hex / ASCII em RAM</div><div class='ml-wf-desc'>Abre o .zip do MalwareBazaar (senha infected) ou arquivos enviados localmente apenas em memória, destacando C2s, URLs, comandos e persistência.</div></div>"
            "<div class='ml-workflow-row'><div class='ml-wf-name'>MITRE ATT&amp;CK e SOC</div><div class='ml-wf-desc'>Mapeia táticas ATT&amp;CK e contramedidas D3FEND, gerando downloads prontos em YARA (.yar), Splunk SPL (.spl) e JSON (.json).</div></div>"
            "</div>"
        )

    st.html(
        "<div class='ml-footer'>"
        "<div><strong>Josi Analyzer Malware Web</strong> · Inteligência de Ameaças e Detecção</div>"
        "<div>Análise estática em memória · YARA · Splunk SPL · JSON</div>"
        "</div>"
    )
