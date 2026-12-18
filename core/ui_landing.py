"""Josi Analyzer Malware Web — Official Mercado Malware Visuals + Impeccable Design System.

Integrates the two official PNG assets from assets/:
1. assets/mercado_malware_van.png          -> Interactive 3D Hero (WebLove parallax + float + multiply blend)
2. assets/entregador_mercado_malware.png   -> 5-stage Delivery Track (20%..100%) + Compact Arrival Strip

100% rendered via st.html() and st.components.v1.html() with Base64 PNG data URIs
so Streamlit Community Cloud renders seamlessly with zero broken paths or raw HTML tags.
"""

from __future__ import annotations

import base64
import html
import io
from pathlib import Path
from typing import Callable

from PIL import Image
import streamlit as st
import streamlit.components.v1 as components

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"
HERO_VAN_PATH = ASSETS_DIR / "mercado_malware_van.png"
COURIER_VAN_PATH = ASSETS_DIR / "entregador_mercado_malware.png"

# Consistent 1.75px-stroke utility icons (links & RAM security lock only)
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

# Exact 5 pipeline stops (20% -> 40% -> 60% -> 80% -> 100%)
DELIVERY_ROUTE_STOPS = [
    ("Triagem", 20, "Despachando Triagem..."),
    ("Consenso", 40, "Consultando Consenso..."),
    ("Campanha", 60, "Despachando Campanha..."),
    ("Lab RAM", 80, "Inspecionando Lab RAM..."),
    ("SOC", 100, "Entregando dossiê SOC..."),
]


GLOBAL_DESIGN_CSS = """<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Space+Grotesk:wght@500;600;700&display=swap');

:root {
    --ml-yellow: #FFE600;
    --ml-yellow-rule: oklch(84.0% 0.150 96.5);
    --ml-blue: #3483FA;
    --ml-blue-hover: #2968C8;
    --ml-blue-tint: oklch(95.4% 0.024 254.0);
    --ml-navy: #2D3277;
    --ml-ink-on-yellow: oklch(22.5% 0.062 268.0);

    --bg-canvas: #F5F4F0;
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

    --role-display: clamp(2.15rem, 3.6vw, 3.1rem);
    --role-section: 1.38rem;
    --role-heading: 1.12rem;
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
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    -webkit-font-smoothing: antialiased;
    color: var(--ink-primary);
}

.stApp {
    background: var(--bg-canvas);
    color: var(--ink-primary);
}

/* Remove Streamlit default chrome & sidebar globally */
#MainMenu,
footer,
header[data-testid="stHeader"],
section[data-testid="stSidebar"],
button[data-testid="stSidebarCollapsedControl"],
[data-testid="collapsedControl"],
[data-testid="stToolbar"],
[data-testid="stDecoration"],
[data-testid="stStatusWidget"] {
    display: none !important;
    visibility: hidden !important;
}

.block-container {
    max-width: 1180px !important;
    padding-top: 1.15rem !important;
    padding-bottom: 2.6rem !important;
}

/* Flat Solid Mercado Livre Andes Buttons */
.stButton > button,
.stDownloadButton > button {
    border-radius: 6px !important;
    font-family: 'Inter', sans-serif !important;
    font-weight: 600 !important;
    font-size: var(--role-meta) !important;
    padding: 0.56rem 1.05rem !important;
    border: 1px solid var(--border-strong) !important;
    background: var(--bg-surface) !important;
    background-image: none !important;
    color: var(--ml-blue) !important;
    box-shadow: none !important;
    transition: background-color 0.16s ease, border-color 0.16s ease, color 0.16s ease !important;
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

/* Discreet link-styled buttons (navbar + inline search shortcuts) */
.st-key-landing_nav_phexia button,
.st-key-ws_nav_home button {
    background: transparent !important;
    border: none !important;
    color: var(--ml-navy) !important;
    font-weight: 600 !important;
    font-size: 0.85rem !important;
    padding: 0.25rem 0.4rem !important;
    text-decoration: underline;
    text-underline-offset: 4px;
    text-decoration-color: var(--border-strong);
    white-space: nowrap !important;
}
.st-key-landing_nav_phexia button:hover,
.st-key-ws_nav_home button:hover {
    background: transparent !important;
    color: var(--ml-blue) !important;
    text-decoration-color: var(--ml-blue);
}

.st-key-quick_phexia button,
.st-key-quick_domain button,
.st-key-quick_url button,
.st-key-quick_eicar button {
    background: transparent !important;
    border: none !important;
    color: var(--ml-blue) !important;
    font-weight: 500 !important;
    font-size: 0.82rem !important;
    padding: 0.1rem 0.25rem !important;
    min-height: 0 !important;
    height: auto !important;
    white-space: nowrap !important;
}
.st-key-quick_phexia button:hover,
.st-key-quick_domain button:hover,
.st-key-quick_url button:hover,
.st-key-quick_eicar button:hover {
    background: transparent !important;
    color: var(--ml-blue-hover) !important;
    text-decoration: underline;
    text-underline-offset: 3px;
}
.quick-prefix {
    font-size: 0.82rem;
    color: var(--ink-muted);
    padding-top: 0.12rem;
    white-space: nowrap;
}

/* Search Input */
.stTextInput input {
    background: var(--bg-surface) !important;
    border: 1px solid var(--border-strong) !important;
    border-radius: 6px !important;
    color: var(--ink-primary) !important;
    font-family: 'Inter', sans-serif !important;
    font-size: 0.94rem !important;
    padding: 0.66rem 0.96rem !important;
    box-shadow: none !important;
}
.stTextInput input::placeholder { color: var(--ink-muted) !important; }
.stTextInput input:focus {
    border-color: var(--ml-blue) !important;
    box-shadow: 0 0 0 2px oklch(57.5% 0.198 256.5 / 0.16) !important;
}

/* Clean Underline Tabs */
.stTabs [data-baseweb="tab-list"] {
    gap: 0.35rem;
    background: transparent;
    border-bottom: 1px solid var(--border-line);
    padding: 0;
}
.stTabs [data-baseweb="tab"] {
    border-radius: 0;
    color: var(--ink-secondary);
    font-family: 'Inter', sans-serif;
    font-weight: 600;
    font-size: var(--role-meta);
    padding: 0.6rem 0.95rem;
    border-bottom: 2px solid transparent;
    background: transparent !important;
}
.stTabs [data-baseweb="tab"]:hover { color: var(--ml-navy); }
.stTabs [aria-selected="true"] {
    background: transparent !important;
    color: var(--ml-blue) !important;
    border-bottom: 2px solid var(--ml-blue) !important;
}

/* Staggered Editorial Entrance */
@keyframes editorialReveal {
    from { opacity: 0; transform: translateY(16px); }
    to   { opacity: 1; transform: translateY(0); }
}
.reveal-1 { animation: editorialReveal 0.58s cubic-bezier(0.16, 1, 0.3, 1) 0.04s both; }
.reveal-2 { animation: editorialReveal 0.64s cubic-bezier(0.16, 1, 0.3, 1) 0.12s both; }
.reveal-3 { animation: editorialReveal 0.68s cubic-bezier(0.16, 1, 0.3, 1) 0.20s both; }

/* Single Minimalist Navbar */
.landing-nav-title {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 1.08rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--ml-navy);
    display: inline-flex;
    align-items: center;
    gap: 0.55rem;
    padding-top: 0.25rem;
}
.landing-nav-accent {
    width: 9px;
    height: 9px;
    border-radius: 2px;
    background: var(--ml-yellow);
    border: 1px solid var(--ml-navy);
    display: inline-block;
}
.landing-nav-rule {
    height: 1px;
    background: var(--border-line);
    margin: 0.45rem 0 1.65rem 0;
}

/* Hero Typography */
.hero-h1 {
    font-family: 'Space Grotesk', sans-serif;
    font-size: var(--role-display);
    font-weight: 700;
    line-height: 1.07;
    letter-spacing: -0.035em;
    color: var(--ml-navy);
    margin: 0.5rem 0 1rem 0;
    max-width: 17ch;
    text-wrap: balance;
}
.hero-lead {
    font-family: 'Inter', sans-serif;
    font-size: 1.02rem;
    line-height: 1.65;
    color: var(--ink-secondary);
    margin: 0 0 1.55rem 0;
    max-width: 52ch;
}
.hero-hint {
    font-size: var(--role-caption);
    color: var(--ink-muted);
    margin: 0.45rem 0 1.2rem 0;
}

/* Discreet Inline Status Indicator */
.status-inline {
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    font-size: 0.84rem;
    font-weight: 600;
    color: var(--ink-primary);
    vertical-align: middle;
}
.status-dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; flex-shrink: 0; }
.dot-ok    { background: var(--sem-green); }
.dot-warn  { background: var(--sem-amber); }
.dot-bad   { background: var(--sem-red); }
.dot-info  { background: var(--ml-blue); }
.dot-muted { background: var(--ink-muted); }

/* Compact Horizontal Metadata Strip (1px vertical dividers) */
.meta-strip {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    border-top: 1px solid var(--border-line);
    border-bottom: 1px solid var(--border-line);
    margin: 0.65rem 0 1.15rem 0;
    padding: 0.7rem 0;
}
.meta-cell { padding: 0.1rem 1rem; border-right: 1px solid var(--border-line); }
.meta-cell:first-child { padding-left: 0; }
.meta-cell:last-child  { border-right: none; padding-right: 0; }
.meta-key { font-size: 0.76rem; font-weight: 500; color: var(--ink-muted); margin-bottom: 0.22rem; }
.meta-val { font-size: 0.93rem; font-weight: 700; color: var(--ink-primary); font-variant-numeric: tabular-nums; word-break: break-word; line-height: 1.3; }
@media (max-width: 900px) {
    .meta-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.75rem 0; }
    .meta-cell { border-right: none; padding: 0.15rem 0.5rem 0.15rem 0; }
}

/* -------------------------------------------------------------------
   Official Delivery Courier Track (assets/entregador_mercado_malware.png)
------------------------------------------------------------------- */
.ml-delivery-stage {
    background: var(--bg-surface);
    border: 1px solid var(--border-line);
    border-radius: 8px;
    padding: 1rem 1.25rem 1.1rem 1.25rem;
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
    font-family: 'Space Grotesk', sans-serif;
    font-size: 0.98rem;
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
    height: 108px;
    background: linear-gradient(
        180deg,
        oklch(97.8% 0.012 95.0) 0%,
        oklch(97.8% 0.012 95.0) 78%,
        oklch(88.5% 0.012 260.0) 78%,
        oklch(88.5% 0.012 260.0) 100%
    );
    border: 1px solid var(--border-line);
    border-radius: 6px;
    overflow: hidden;
    margin-bottom: 0.75rem;
}
.ml-road-dashes {
    position: absolute;
    left: 0;
    right: -120px;
    bottom: 9px;
    height: 3px;
    background-image: repeating-linear-gradient(
        90deg,
        oklch(99.2% 0.003 95.0) 0px,
        oklch(99.2% 0.003 95.0) 18px,
        transparent 18px,
        transparent 36px
    );
    animation: mlRoadScroll 0.48s linear infinite;
}
@keyframes mlRoadScroll {
    from { transform: translateX(0); }
    to   { transform: translateX(-36px); }
}
.ml-courier-mover {
    position: absolute;
    bottom: 10px;
    left: 0;
    z-index: 2;
    display: flex;
    flex-direction: column;
    align-items: center;
    transition: left 0.45s cubic-bezier(0.16, 1, 0.3, 1);
}
.ml-courier-bubble {
    background: var(--bg-surface);
    color: var(--ml-navy);
    border: 1px solid var(--border-strong);
    border-radius: 999px;
    padding: 0.16rem 0.62rem;
    font-size: 0.72rem;
    font-weight: 600;
    white-space: nowrap;
    margin-bottom: 2px;
    box-shadow: 0 2px 6px oklch(22.5% 0.022 265.0 / 0.08);
}
.ml-courier-img {
    height: 66px;
    width: auto;
    display: block;
    mix-blend-mode: multiply;
    animation: drive 0.38s ease-in-out infinite;
    user-select: none;
    pointer-events: none;
}
@keyframes drive {
    0%, 100% { transform: translateY(0px) rotate(0deg); }
    50%      { transform: translateY(-1.8px) rotate(-0.4deg); }
}

.ml-route-stops {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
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
    background: #FFE600;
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

/* Compact Arrival Bar (~56px) using official entregador_mercado_malware.png */
.ml-delivered-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.9rem;
    min-height: 54px;
    max-height: 64px;
    padding: 0.45rem 1rem;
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
.ml-delivered-van-img {
    height: 36px;
    width: auto;
    display: block;
    mix-blend-mode: multiply;
    flex-shrink: 0;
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
.ml-delivered-sep { color: var(--border-strong); }
.ml-delivered-time {
    font-size: 0.82rem;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    color: var(--ink-muted);
    white-space: nowrap;
}

@media (max-width: 720px) {
    .ml-route-stops { grid-template-columns: repeat(2, 1fr); }
}

@media (prefers-reduced-motion: reduce) {
    .reveal-1, .reveal-2, .reveal-3,
    .ml-road-dashes, .ml-courier-img, .ml-delivered-bar {
        animation: none !important;
        transition: none !important;
    }
}

/* Workflow Table & Workspace Surfaces */
.ml-divider-space { height: 1px; background: var(--border-line); margin: 2rem 0 1.75rem 0; }
.ml-section-h2 { font-family: 'Space Grotesk', sans-serif; font-size: var(--role-section); font-weight: 700; letter-spacing: -0.025em; color: var(--ml-navy); margin: 0 0 0.6rem 0; }
.ml-prose { font-size: 0.94rem; line-height: 1.65; color: var(--ink-secondary); max-width: 52ch; }
.ml-workflow-list { background: var(--bg-surface); border: 1px solid var(--border-line); border-radius: 6px; overflow: hidden; }
.ml-workflow-row { display: grid; grid-template-columns: 195px 1fr; gap: 1rem; padding: 0.88rem 1.15rem; border-bottom: 1px solid var(--border-line); align-items: baseline; }
.ml-workflow-row:last-child { border-bottom: none; }
.ml-wf-name { font-family: 'Space Grotesk', sans-serif; font-size: 0.92rem; font-weight: 700; color: var(--ml-navy); }
.ml-wf-desc { font-size: 0.87rem; line-height: 1.54; color: var(--ink-secondary); }
@media (max-width: 720px) { .ml-workflow-row { grid-template-columns: 1fr; gap: 0.2rem; } }

.ml-tab-heading { font-family: 'Space Grotesk', sans-serif; font-size: var(--role-heading); font-weight: 700; letter-spacing: -0.02em; color: var(--ml-navy); margin: 0.85rem 0 0.35rem 0; }
.ml-ai-text { font-size: 0.95rem; line-height: 1.6; color: var(--ink-primary); margin: 0.15rem 0 1rem 0; white-space: pre-wrap; max-width: 78ch; }
.ml-tab-meta { font-size: 0.82rem; color: var(--ink-muted); margin: 0 0 1rem 0; display: flex; align-items: center; flex-wrap: wrap; gap: 0.65rem; }
.ml-prose-body { font-size: 0.91rem; line-height: 1.6; color: var(--ink-primary); max-width: 72ch; }

.soc-card, .soc-summary-box {
    background: var(--bg-surface);
    border: 1px solid var(--border-line);
    border-radius: 6px;
    padding: 0.95rem 1.15rem;
    margin-bottom: 0.85rem;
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

.tag-inline-list { font-size: 0.83rem; color: var(--ink-secondary); line-height: 1.6; }
.tag-inline-item { display: inline-block; margin-right: 0.6rem; color: var(--ink-primary); font-weight: 500; }
.ml-pivot-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 0.5rem; }
.ml-pivot-link {
    display: inline-flex; align-items: center; justify-content: space-between;
    background: var(--bg-surface); border: 1px solid var(--border-line); border-radius: 6px;
    padding: 0.54rem 0.78rem; color: var(--ml-blue) !important; font-weight: 600;
    font-size: 0.84rem; text-decoration: none !important; transition: background-color 0.15s ease, border-color 0.15s ease;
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


@st.cache_data(show_spinner=False)
def _load_png_data_uri(filename: str, max_dim: int, trim_alpha: bool, mtime_ns: int = 0) -> str:
    """Read an official PNG from assets/, trim empty alpha margin in RAM, resize smoothly, and encode as Base64 PNG.

    Never modifies the original file on disk; keeps WebSocket payloads fast on Streamlit Community Cloud.
    """
    _ = mtime_ns
    path = ASSETS_DIR / filename
    if not path.exists():
        return ""
    with Image.open(path) as im:
        rgba = im.convert("RGBA")
        if trim_alpha:
            alpha = rgba.getchannel("A")
            bbox = alpha.point(lambda p: 255 if p > 18 else 0).getbbox()
            if bbox:
                pad = 16
                x0 = max(0, bbox[0] - pad)
                y0 = max(0, bbox[1] - pad)
                x1 = min(rgba.width, bbox[2] + pad)
                y1 = min(rgba.height, bbox[3] + pad)
                rgba = rgba.crop((x0, y0, x1, y1))
        rgba.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        rgba.save(buf, format="PNG", optimize=True)
        b64 = base64.b64encode(buf.getvalue()).decode("ascii")
        return f"data:image/png;base64,{b64}"


def get_hero_van_uri() -> str:
    mtime = HERO_VAN_PATH.stat().st_mtime_ns if HERO_VAN_PATH.exists() else 0
    return _load_png_data_uri("mercado_malware_van.png", max_dim=900, trim_alpha=True, mtime_ns=mtime)


def get_courier_van_uri(max_dim: int = 280) -> str:
    mtime = COURIER_VAN_PATH.stat().st_mtime_ns if COURIER_VAN_PATH.exists() else 0
    return _load_png_data_uri("entregador_mercado_malware.png", max_dim=max_dim, trim_alpha=True, mtime_ns=mtime)


def build_3d_van_hero_html() -> str:
    """Render interactive 3D WebLove Hero using official assets/mercado_malware_van.png.

    - Transparent body/container + mix-blend-mode: multiply (zero white box).
    - perspective: 1200px & transform-style: preserve-3d.
    - Continuous vertical @keyframes float + synchronized elliptical ground shadow.
    - Smooth requestAnimationFrame + lerp cursor tilt (rotateX/rotateY ~10 deg) + click micro-pulse.
    """
    van_uri = get_hero_van_uri()

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  html, body {{
    width: 100%;
    height: 100%;
    overflow: hidden;
    background: transparent;
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  }}
  .scene {{
    position: relative;
    width: 100%;
    height: 100%;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    perspective: 1200px;
    background: transparent;
    cursor: pointer;
    user-select: none;
    -webkit-tap-highlight-color: transparent;
  }}
  .float-wrap {{
    width: min(92%, 440px);
    transform-style: preserve-3d;
    animation: float 4.6s ease-in-out infinite;
    display: flex;
    align-items: center;
    justify-content: center;
  }}
  @keyframes float {{
    0%, 100% {{ transform: translateY(0px); }}
    50%      {{ transform: translateY(-10px); }}
  }}
  .van-rig {{
    position: relative;
    width: 100%;
    transform-style: preserve-3d;
    will-change: transform;
    display: flex;
    align-items: center;
    justify-content: center;
  }}
  .van-img {{
    width: 100%;
    height: auto;
    max-height: 350px;
    object-fit: contain;
    display: block;
    mix-blend-mode: multiply;
    pointer-events: none;
    transform: translateZ(20px);
  }}
  .ground-shadow {{
    width: min(62%, 275px);
    height: 22px;
    margin-top: 2px;
    border-radius: 50%;
    background: radial-gradient(
      ellipse at center,
      oklch(26.5% 0.088 268 / 0.18) 0%,
      oklch(26.5% 0.088 268 / 0.07) 48%,
      transparent 74%
    );
    filter: blur(4px);
    animation: shadowFloat 4.6s ease-in-out infinite;
    pointer-events: none;
  }}
  @keyframes shadowFloat {{
    0%, 100% {{ transform: scale(1); opacity: 0.92; }}
    50%      {{ transform: scale(0.86); opacity: 0.56; }}
  }}
  .subtle-hint {{
    position: absolute;
    bottom: 4px;
    left: 50%;
    transform: translateX(-50%);
    font-size: 11px;
    font-weight: 500;
    color: oklch(44% 0.018 262 / 0.45);
    letter-spacing: 0.01em;
    pointer-events: none;
    white-space: nowrap;
  }}
  @media (prefers-reduced-motion: reduce) {{
    .float-wrap, .ground-shadow {{ animation: none !important; }}
  }}
</style>
</head>
<body>
<div class="scene" id="scene">
  <div class="float-wrap">
    <div class="van-rig" id="rig">
      <img class="van-img" src="{van_uri}" alt="Van 3D Mercado Malware" draggable="false" />
    </div>
  </div>
  <div class="ground-shadow" id="shadow"></div>
  <div class="subtle-hint">Mova o cursor para interagir com o modelo 3D</div>
</div>
<script>
(function () {{
  var scene = document.getElementById('scene');
  var rig = document.getElementById('rig');
  var reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  var target = {{ rx: 0, ry: 0, tx: 0, ty: 0 }};
  var current = {{ rx: 0, ry: 0, tx: 0, ty: 0 }};
  var pulseStart = -1;
  var pulseDuration = 440;

  scene.addEventListener('pointermove', function (ev) {{
    if (reduced) return;
    var rect = scene.getBoundingClientRect();
    var nx = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
    var ny = ((ev.clientY - rect.top) / rect.height) * 2 - 1;
    target.ry = nx * 10.5;
    target.rx = -ny * 9.5;
    target.tx = nx * 7;
    target.ty = ny * 4;
  }});

  scene.addEventListener('pointerleave', function () {{
    target.rx = 0;
    target.ry = 0;
    target.tx = 0;
    target.ty = 0;
  }});

  scene.addEventListener('click', function () {{
    if (reduced) return;
    pulseStart = performance.now();
  }});

  function tick(now) {{
    requestAnimationFrame(tick);
    var ease = 0.075;
    current.rx += (target.rx - current.rx) * ease;
    current.ry += (target.ry - current.ry) * ease;
    current.tx += (target.tx - current.tx) * ease;
    current.ty += (target.ty - current.ty) * ease;

    var scale = 1;
    if (pulseStart > 0) {{
      var p = (now - pulseStart) / pulseDuration;
      if (p >= 1) {{
        pulseStart = -1;
      }} else {{
        scale = 1 + Math.sin(p * Math.PI) * 0.055;
      }}
    }}

    rig.style.transform =
      'translate3d(' + current.tx.toFixed(2) + 'px, ' + current.ty.toFixed(2) + 'px, 0) ' +
      'rotateX(' + current.rx.toFixed(2) + 'deg) ' +
      'rotateY(' + current.ry.toFixed(2) + 'deg) ' +
      'scale(' + scale.toFixed(4) + ')';
  }}

  requestAnimationFrame(tick);
}})();
</script>
</body>
</html>"""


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
    """Render the official entregador_mercado_malware.png driving across 20%..100% pipeline stops."""
    idx = max(0, min(len(DELIVERY_ROUTE_STOPS) - 1, active_stage))
    _, pct, bubble_text = DELIVERY_ROUTE_STOPS[idx]
    # Position van cleanly along the road from start (3%) to destination (76%)
    van_left = 3 + int(((pct - 20) / 80.0) * 73)
    short_ioc = ioc_preview if len(ioc_preview) <= 44 else ioc_preview[:41] + "..."
    courier_uri = get_courier_van_uri(max_dim=280)

    stops_html = "".join(
        f"<div class='{'ml-stop ml-stop-done' if i < idx else ('ml-stop ml-stop-active' if i == idx else 'ml-stop')}'>"
        f"{html.escape(stop_name)}</div>"
        for i, (stop_name, _, _) in enumerate(DELIVERY_ROUTE_STOPS)
    )

    return (
        "<div class='ml-delivery-stage' role='status' aria-live='polite'>"
        "<div class='ml-delivery-top'>"
        "<div class='ml-delivery-headline'>Entregando a análise do indicador</div>"
        f"<div class='ml-delivery-ioc'>{html.escape(short_ioc)}</div>"
        "</div>"
        "<div class='ml-road-wrap'>"
        "<div class='ml-road-dashes'></div>"
        f"<div class='ml-courier-mover' style='left:{van_left}%;'>"
        f"<div class='ml-courier-bubble'>{html.escape(bubble_text)}</div>"
        f"<img class='ml-courier-img' src='{courier_uri}' alt='Entregador Mercado Malware em rota' />"
        "</div>"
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
    """Render the compact (~56px) arrival strip using the official entregador_mercado_malware.png."""
    short_ioc = ioc_defanged if len(ioc_defanged) <= 22 else f"{ioc_defanged[:12]}...{ioc_defanged[-6:]}"
    short_status = (
        "Validado"
        if "VALIDADO" in consensus_status.upper() and "NÃO" not in consensus_status.upper()
        else consensus_status
    )
    dot_html = status_dot_html(short_status, badge_level)
    courier_mini_uri = get_courier_van_uri(max_dim=140)
    return (
        "<div class='ml-delivered-bar' role='status'>"
        f"<img class='ml-delivered-van-img' src='{courier_mini_uri}' alt='Entregador Mercado Malware' />"
        "<div class='ml-delivered-center'>"
        "<span>Dossiê entregue para</span>"
        f"<span class='ml-delivered-hash'>{html.escape(short_ioc)}</span>"
        "<span class='ml-delivered-sep'>—</span>"
        f"{dot_html}"
        "</div>"
        f"<div class='ml-delivered-time'>{elapsed_seconds:.1f}s</div>"
        "</div>"
    )


LANDING_SCENE_PATH = ASSETS_DIR / "landing_scene.html"

# Layout da landing: a cena 3D fica presa na tela enquanto .st-key-stage rola por trás dela.
LANDING_STAGE_CSS = """<style>
.stMain { overflow-x: hidden; }
.block-container { max-width: none !important; padding: 0 !important; }
.block-container > [data-testid="stVerticalBlock"] { gap: 0; }
.st-key-stage { position: relative; height: 640vh !important; min-height: 640vh; flex: none !important; gap: 0; display: block; }
.st-key-stage > [data-testid="stElementContainer"]:has(iframe) {
    position: sticky; top: 0; height: 100vh; width: 100% !important; z-index: 0;
}
.st-key-stage iframe { display: block; width: 100%; height: 100vh; border: 0; }
.st-key-hero_panel, .st-key-outro_panel {
    position: absolute; left: max(5vw, calc(50vw - 640px)); width: min(90vw, 1280px) !important; height: 100vh; z-index: 2;
}
.st-key-hero_panel { top: 0; padding-top: 1.15rem; }
.st-key-outro_panel { bottom: 0; justify-content: center; }
.st-key-hero_copy, .st-key-outro_copy { width: min(460px, 39vw) !important; }
.st-key-hero_copy [data-testid="stHorizontalBlock"] { flex-wrap: nowrap; }
.st-key-hero_copy [data-testid="stColumn"] { min-width: 0 !important; }
.st-key-landing_search_btn button { padding-inline: 0.5rem !important; }
.st-key-outro_panel.off button { pointer-events: none !important; }
.st-key-hero_copy { margin-top: auto; margin-bottom: 7vh; gap: 0.75rem; }
.st-key-hero_panel > [data-testid="stLayoutWrapper"]:last-child { margin-top: auto; }
.st-key-hero_copy .hero-h1 { font-size: clamp(2rem, 3.3vw, 3rem); margin: 0 0 0.75rem 0; max-width: 18ch; }
.st-key-hero_copy .hero-lead { margin: 0 0 0.4rem 0; max-width: 44ch; line-height: 1.55; }
.st-key-hero_copy .hero-hint { margin: 0; }
.outro-h2 {
    font-family: 'Space Grotesk', sans-serif; font-weight: 700; color: var(--ml-navy);
    font-size: clamp(2.1rem, 3.9vw, 3.5rem); line-height: 1.04; letter-spacing: -0.035em;
    margin: 0 0 0.9rem 0; text-wrap: balance;
}
.outro-p { color: var(--ink-secondary); line-height: 1.6; margin: 0 0 0.6rem 0; max-width: 40ch; }
.landing-foot { color: var(--ink-muted); font-size: var(--role-caption); margin-top: 1.4rem; }
/* janelas estreitas ou quase quadradas: texto em cima, van embaixo (mesmo limite de main.js) */
@media (max-aspect-ratio: 115/100) {
    .st-key-hero_panel, .st-key-outro_panel { left: 6vw; width: 88vw !important; }
    .st-key-hero_copy, .st-key-outro_copy { width: min(88vw, 560px) !important; }
    .st-key-hero_panel > [data-testid="stLayoutWrapper"]:last-child { margin-top: 0; }
    .st-key-hero_copy { margin: 0; gap: 0.6rem; }
    .st-key-hero_copy .hero-h1, .outro-h2 { font-size: clamp(1.75rem, 4.6vw, 2.5rem); }
    .st-key-hero_copy .hero-lead, .outro-p { font-size: 0.95rem; max-width: none; }
    .st-key-hero_copy .hero-hint, .st-key-landing_nav_phexia { display: none; }
    .st-key-outro_panel { justify-content: flex-start; padding-top: 7vh; }
}
</style>"""


@st.cache_data(show_spinner=False)
def _load_landing_scene(mtime_ns: int = 0) -> str:
    """Cena 3D já compilada (fonte em web/landing3d, `npm run build`). Sem CDN nem requisições externas."""
    _ = mtime_ns
    return LANDING_SCENE_PATH.read_text(encoding="utf-8")


def get_landing_scene_html() -> str:
    return _load_landing_scene(LANDING_SCENE_PATH.stat().st_mtime_ns)


def render_landing_page(
    on_enter_platform: Callable[[], None],
    on_enter_phexia_sample: Callable[[], None],
    on_search_ioc: Callable[[], None],
    on_quick_preset: Callable[[str], None],
) -> None:
    """Landing page: a van 3D se abre em cinco etapas conforme a rolagem."""
    st.html(LANDING_STAGE_CSS)

    with st.container(key="stage"):
        # components.v1.html está em fim de vida; st.iframe é o substituto nas versões novas do Streamlit
        if hasattr(st, "iframe"):
            st.iframe(get_landing_scene_html(), height=800)
        else:
            components.html(get_landing_scene_html(), height=800, scrolling=False)

        with st.container(key="hero_panel"):
            nav_l, nav_r = st.columns([4.2, 1.3], vertical_alignment="center")
            with nav_l:
                st.html(
                    "<div class='landing-nav-title reveal-1'>"
                    "<span class='landing-nav-accent'></span>"
                    "<span>Josi Analyzer Malware Web</span>"
                    "</div>"
                )
            with nav_r:
                st.button(
                    "Investigar Phexia",
                    key="landing_nav_phexia",
                    width="stretch",
                    on_click=on_enter_phexia_sample,
                )

            with st.container(key="hero_copy"):
                st.html(
                    "<h1 class='hero-h1 reveal-1'>Consulte um hash e receba o dossiê pronto para o SOC.</h1>"
                    "<p class='hero-lead reveal-2'>"
                    "Validação por consenso entre fontes independentes, inspeção em memória RAM e "
                    "regras prontas em YARA, Splunk SPL e JSON."
                    "</p>"
                )
                s_in, s_btn = st.columns([3.3, 1.35])
                with s_in:
                    st.text_input(
                        "Buscar indicador",
                        key="landing_search_ioc",
                        placeholder="SHA-256, MD5, domínio ou URL",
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
                st.html("<div class='hero-hint reveal-3'>Role a página para abrir a van e ver as cinco etapas.</div>")

        with st.container(key="outro_panel"):
            with st.container(key="outro_copy"):
                st.html(
                    "<h2 class='outro-h2'>Dossiê entregue, pronto para o SIEM.</h2>"
                    "<p class='outro-p'>Baixe a regra YARA, a busca Splunk e o relatório JSON da mesma análise. "
                    "Comece com o seu indicador ou com a amostra Phexia.</p>"
                )
                cta1, cta2 = st.columns([1.05, 1.35])
                with cta1:
                    st.button(
                        "Abrir plataforma",
                        type="primary",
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
                st.html("<div class='landing-foot'>Josi Analyzer Malware Web, por Josi</div>")
