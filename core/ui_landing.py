"""Josi Analyzer Malware Web — Interactive 3D Hero (Three.js + GSAP) & Andes Design System.

Engineered for a 'Sites That Move' first-screen experience:
- Removes default Streamlit header/menu/footer chrome and any duplicate yellow banners.
- Single minimalist top navbar (project name left + discreet 'Investigar Phexia' action right).
- Real interactive Three.js 3D sculpture: studio-lit Mercado Livre yellow (#FFE600) geometric
  dossier package with navy (#2D3277) straps and 3D orbital hash/data rings that smoothly
  follow cursor (lerp) and react on hover with a GSAP luminous pulse.
- Editorial typography: Space Grotesk (display) + Inter (reading) + JetBrains Mono (hashes/code).
- Staggered entrance choreography + 5-stop Mercado Livre yellow delivery truck animation
  (Triagem -> Consenso -> Campanha -> Lab RAM -> SOC) rendered 100% via st.html().
"""

from __future__ import annotations

import html
from typing import Callable

import streamlit as st
import streamlit.components.v1 as components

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

# Animated Yellow Mercado Livre Delivery Van SVG (5-stage loading track)
SVG_DELIVERY_VAN = (
    "<svg class='ml-van-svg' width='94' height='46' viewBox='0 0 108 54' fill='none' xmlns='http://www.w3.org/2000/svg' aria-hidden='true'>"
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

# Exact 5 real pipeline stops for the delivery truck
DELIVERY_ROUTE_STOPS = [
    ("Triagem", 16),
    ("Consenso", 38),
    ("Campanha", 60),
    ("Lab RAM", 80),
    ("SOC", 96),
]


GLOBAL_DESIGN_CSS = """<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Space+Grotesk:wght@500;600;700&display=swap');

:root {
    --ml-yellow: oklch(92.2% 0.192 98.5);
    --ml-yellow-rule: oklch(84.0% 0.150 96.5);
    --ml-blue: #3483FA;
    --ml-blue-hover: #2968C8;
    --ml-blue-tint: oklch(95.4% 0.024 254.0);
    --ml-navy: oklch(26.5% 0.088 268.0);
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

/* Remove Streamlit default chrome globally (clean web app feel) */
#MainMenu,
footer,
[data-testid="stToolbar"],
[data-testid="stDecoration"],
[data-testid="stStatusWidget"] {
    display: none !important;
    visibility: hidden !important;
}

header[data-testid="stHeader"] {
    background: transparent !important;
    border-bottom: none !important;
    height: 2.2rem;
}

section[data-testid="stSidebar"] {
    background: var(--bg-surface);
    border-right: 1px solid var(--border-line);
}
section[data-testid="stSidebar"] p,
section[data-testid="stSidebar"] label,
section[data-testid="stSidebar"] span {
    color: var(--ink-primary);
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

/* Discreet nav link button style (used in landing topbar right) */
.st-key-landing_nav_phexia button {
    background: transparent !important;
    border: none !important;
    color: var(--ml-navy) !important;
    font-weight: 600 !important;
    padding: 0.25rem 0.4rem !important;
    text-decoration: underline;
    text-underline-offset: 4px;
    text-decoration-color: var(--border-strong);
}
.st-key-landing_nav_phexia button:hover {
    background: transparent !important;
    color: var(--ml-blue) !important;
    text-decoration-color: var(--ml-blue);
}

/* Clean Flat Search Input */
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

/* Staggered Editorial Entrance Choreography */
@keyframes editorialReveal {
    from { opacity: 0; transform: translateY(18px); }
    to   { opacity: 1; transform: translateY(0); }
}
.reveal-1 { animation: editorialReveal 0.62s cubic-bezier(0.16, 1, 0.3, 1) 0.04s both; }
.reveal-2 { animation: editorialReveal 0.68s cubic-bezier(0.16, 1, 0.3, 1) 0.14s both; }
.reveal-3 { animation: editorialReveal 0.72s cubic-bezier(0.16, 1, 0.3, 1) 0.24s both; }

/* Single Minimalist Landing Navbar (clean canvas, thin bottom rule, no yellow box, no 'JA' icon) */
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
    margin: 0.45rem 0 1.8rem 0;
}

/* Editorial Hero Typography (Space Grotesk Display + Inter Reading) */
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

/* Single Flat Workspace Top Bar (no double yellow bar, no rounded floating banner) */
.ws-topbar {
    border-bottom: 1px solid var(--border-line);
    padding: 0.25rem 0 0.85rem 0;
    margin-bottom: 1.15rem;
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 0.75rem;
}
.ws-brand-name {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 1.24rem;
    font-weight: 700;
    letter-spacing: -0.025em;
    color: var(--ml-navy);
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
}
.ws-brand-sub {
    font-size: 0.84rem;
    color: var(--ink-secondary);
}
.ws-brand-owner {
    font-size: 0.81rem;
    font-weight: 600;
    color: var(--ink-muted);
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

/* Compact Horizontal Metadata Strip (1px vertical dividers, no stacked cards) */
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

/* Compact (~56px) Mercado Livre Arrival Strip */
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
@keyframes mlArrivalIn { from { opacity: 0; transform: translateY(-4px); } to { opacity: 1; transform: translateY(0); } }
.ml-van-parked { animation: mlVanRollIn 0.48s cubic-bezier(0.16, 1, 0.3, 1) both; }
@keyframes mlVanRollIn { from { transform: translateX(-14px); opacity: 0.25; } to { transform: translateX(0); opacity: 1; } }
.ml-dossier-drop { transform-origin: 95px 28px; animation: mlDossierPop 0.45s cubic-bezier(0.16, 1, 0.3, 1) 0.12s both; }
@keyframes mlDossierPop { 0% { opacity: 0; transform: translateY(-8px) scale(0.85); } 100% { opacity: 1; transform: translateY(0) scale(1); } }
.ml-delivered-center { flex: 1; display: flex; align-items: center; flex-wrap: wrap; gap: 0.45rem; font-size: 0.88rem; font-weight: 500; color: var(--ink-primary); min-width: 0; }
.ml-delivered-hash { font-family: 'JetBrains Mono', monospace; font-size: 0.82rem; font-weight: 600; color: var(--ml-navy); }
.ml-delivered-sep { color: var(--border-strong); }
.ml-delivered-time { font-size: 0.82rem; font-weight: 600; font-variant-numeric: tabular-nums; color: var(--ink-muted); white-space: nowrap; }

/* Live 5-Stop Mercado Livre Delivery Van Loader */
.ml-delivery-stage {
    background: var(--bg-surface);
    border: 1px solid var(--border-line);
    border-radius: 8px;
    padding: 1rem 1.25rem;
    margin: 0.75rem 0 1rem 0;
}
.ml-delivery-top { display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 0.65rem; }
.ml-delivery-headline { font-family: 'Space Grotesk', sans-serif; font-size: 0.98rem; font-weight: 700; color: var(--ml-navy); }
.ml-delivery-ioc { font-family: 'JetBrains Mono', monospace; font-size: 0.80rem; color: var(--ink-secondary); }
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
    position: absolute; left: 0; right: -120px; bottom: 5px; height: 3px;
    background-image: repeating-linear-gradient(90deg, oklch(99.2% 0.003 95.0) 0px, oklch(99.2% 0.003 95.0) 16px, transparent 16px, transparent 32px);
    animation: mlRoadScroll 0.5s linear infinite;
}
@keyframes mlRoadScroll { from { transform: translateX(0); } to { transform: translateX(-32px); } }
.ml-dest-pin { position: absolute; right: 14px; bottom: 13px; z-index: 1; }
.ml-truck-mover { position: absolute; bottom: 5px; left: 0; z-index: 2; transition: left 0.45s cubic-bezier(0.16, 1, 0.3, 1); }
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
    grid-template-columns: repeat(5, 1fr);
    gap: 0.4rem;
    margin-bottom: 0.55rem;
}
.ml-stop {
    font-size: 0.77rem;
    font-weight: 500;
    color: var(--ink-muted);
    padding: 0.30rem 0.45rem;
    border-radius: 4px;
    border: 1px solid var(--border-line);
    background: var(--bg-canvas);
    text-align: center;
}
.ml-stop-done { color: var(--sem-green); border-color: oklch(82.0% 0.080 152.0); font-weight: 600; }
.ml-stop-active { color: var(--ml-ink-on-yellow); background: var(--ml-yellow); border-color: var(--ml-yellow-rule); font-weight: 700; }
.ml-delivery-track { height: 4px; background: var(--bg-subtle); border-radius: 999px; overflow: hidden; margin-bottom: 0.4rem; }
.ml-delivery-fill { height: 100%; background: var(--ml-blue); border-radius: 999px; transition: width 0.4s cubic-bezier(0.16, 1, 0.3, 1); }
.ml-delivery-step-text { font-size: 0.83rem; color: var(--ink-secondary); font-variant-numeric: tabular-nums; }

@media (max-width: 720px) {
    .ml-route-stops { grid-template-columns: repeat(2, 1fr); }
}

@media (prefers-reduced-motion: reduce) {
    .reveal-1, .reveal-2, .reveal-3,
    .ml-road-dashes, .ml-van-body, .ml-wheel-rear, .ml-wheel-front,
    .ml-slip-1, .ml-slip-2, .ml-slip-3,
    .ml-delivered-bar, .ml-van-parked, .ml-dossier-drop {
        animation: none !important;
        transition: none !important;
    }
}

/* Editorial Workflow Table & Workspace Surfaces */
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
.ml-tab-meta { font-size: 0.82rem; color: var(--ink-muted); margin: 0 0 1rem 0; display: flex; align-items: center; flex-wrap: wrap; gap: 0.65rem; }
.ml-prose-body { font-size: 0.91rem; line-height: 1.6; color: var(--ink-primary); max-width: 72ch; }

.sb-header { padding-bottom: 0.8rem; margin-bottom: 0.8rem; border-bottom: 1px solid var(--border-line); }
.sb-title { font-family: 'Space Grotesk', sans-serif; font-size: 0.98rem; font-weight: 700; color: var(--ml-navy); line-height: 1.2; }
.sb-sub { font-size: 0.76rem; color: var(--ink-muted); }
.sb-group-title { font-size: 0.78rem; font-weight: 700; color: var(--ink-secondary); margin: 0.9rem 0 0.4rem 0; }
.sb-status-table { border: 1px solid var(--border-line); border-radius: 6px; overflow: hidden; background: var(--bg-surface); margin-bottom: 0.6rem; }
.sb-row { display: flex; justify-content: space-between; align-items: center; padding: 0.42rem 0.65rem; border-bottom: 1px solid var(--border-line); font-size: 0.80rem; }
.sb-row:last-child { border-bottom: none; }
.sb-key { font-weight: 500; color: var(--ink-primary); }
.sb-val-ok { font-size: 0.76rem; font-weight: 600; color: var(--sem-green); font-variant-numeric: tabular-nums; }
.sb-val-muted { font-size: 0.76rem; font-weight: 500; color: var(--ink-muted); font-variant-numeric: tabular-nums; }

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

LANDING_HIDE_CHROME_CSS = """<style>
header[data-testid="stHeader"],
section[data-testid="stSidebar"],
button[data-testid="stSidebarCollapsedControl"] {
    display: none !important;
}
.block-container {
    max-width: 1180px !important;
    padding-top: 1.15rem !important;
    padding-bottom: 2.4rem !important;
}
</style>"""


def build_threejs_hero_html() -> str:
    """Return a self-contained Three.js + GSAP interactive 3D hero scene (borderless, transparent canvas).

    Models a studio-lit Mercado Livre yellow (#FFE600) geometric CTI dossier package with
    navy (#2D3277) straps, surrounded by 3D orbital hash/data rings. Smooth cursor tracking
    (lerp) + GSAP luminous hover pulse + tactile click spin.
    """
    return """<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  html, body {
    width: 100%;
    height: 100%;
    overflow: hidden;
    background: #F5F4F0;
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  }
  #stage {
    position: relative;
    width: 100%;
    height: 100%;
    cursor: grab;
  }
  #stage:active { cursor: grabbing; }
  canvas {
    display: block;
    width: 100%;
    height: 100%;
  }
  .caption-hint {
    position: absolute;
    left: 50%;
    bottom: 8px;
    transform: translateX(-50%);
    font-size: 11.5px;
    font-weight: 500;
    color: #6B7280;
    letter-spacing: 0.01em;
    pointer-events: none;
    user-select: none;
    opacity: 0;
  }
</style>
<script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js"></script>
</head>
<body>
<div id="stage">
  <div class="caption-hint" id="hint">Mova o cursor para girar o artefato 3D · clique para inspecionar</div>
</div>
<script>
(function () {
  var container = document.getElementById('stage');
  var hint = document.getElementById('hint');
  var reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (typeof THREE === 'undefined') {
    hint.textContent = 'Cena 3D aguardando WebGL';
    hint.style.opacity = '0.75';
    return;
  }

  var width = container.clientWidth || 540;
  var height = container.clientHeight || 420;

  var scene = new THREE.Scene();
  var camera = new THREE.PerspectiveCamera(36, width / height, 0.1, 100);
  camera.position.set(0, 0.35, 6.2);

  var renderer;
  try {
    renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
  } catch (e) {
    return;
  }
  renderer.setSize(width, height);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.setClearColor(0x000000, 0);
  renderer.outputEncoding = THREE.sRGBEncoding;
  container.appendChild(renderer.domElement);

  // Studio 3-point lighting (warm key, cool fill, crisp rim)
  var hemiLight = new THREE.HemisphereLight(0xFFFDF5, 0x2D3277, 0.85);
  scene.add(hemiLight);

  var keyLight = new THREE.DirectionalLight(0xFFFBF0, 1.15);
  keyLight.position.set(4.5, 6.0, 5.5);
  scene.add(keyLight);

  var rimLight = new THREE.DirectionalLight(0x3483FA, 0.72);
  rimLight.position.set(-5.0, 2.5, -3.5);
  scene.add(rimLight);

  var pulseLight = new THREE.PointLight(0xFFE600, 0.0, 8.0);
  pulseLight.position.set(0, 0.2, 2.6);
  scene.add(pulseLight);

  // Root interactive assembly
  var root = new THREE.Group();
  scene.add(root);

  // 1. Central Geometric Package / Dossier Cube (Mercado Livre Yellow #FFE600)
  var pkgGroup = new THREE.Group();
  root.add(pkgGroup);

  var yellowMat = new THREE.MeshStandardMaterial({
    color: 0xFFE600,
    roughness: 0.28,
    metalness: 0.06,
    emissive: 0xFFE600,
    emissiveIntensity: 0.02
  });
  var boxGeo = new THREE.BoxGeometry(1.72, 1.48, 1.72);
  var boxMesh = new THREE.Mesh(boxGeo, yellowMat);
  pkgGroup.add(boxMesh);

  // Crisp architectural navy edge outline
  var edgeGeo = new THREE.EdgesGeometry(boxGeo);
  var edgeMat = new THREE.LineBasicMaterial({ color: 0x2D3277, transparent: true, opacity: 0.55 });
  pkgGroup.add(new THREE.LineSegments(edgeGeo, edgeMat));

  // Navy sealing straps wrapping cleanly around the package (#2D3277)
  var navyMat = new THREE.MeshStandardMaterial({
    color: 0x2D3277,
    roughness: 0.36,
    metalness: 0.18,
    emissive: 0x2D3277,
    emissiveIntensity: 0.03
  });
  var strapX = new THREE.Mesh(new THREE.BoxGeometry(1.76, 1.52, 0.24), navyMat);
  var strapZ = new THREE.Mesh(new THREE.BoxGeometry(0.24, 1.52, 1.76), navyMat);
  pkgGroup.add(strapX);
  pkgGroup.add(strapZ);

  // Blue verification seal plate on top (#3483FA)
  var blueSealMat = new THREE.MeshStandardMaterial({
    color: 0x3483FA,
    roughness: 0.22,
    metalness: 0.25,
    emissive: 0x3483FA,
    emissiveIntensity: 0.08
  });
  var sealTop = new THREE.Mesh(new THREE.BoxGeometry(0.46, 0.08, 0.46), blueSealMat);
  sealTop.position.set(0, 0.77, 0);
  pkgGroup.add(sealTop);

  // 2. Three 3D Orbital Hash / Telemetry Rings
  var ringsGroup = new THREE.Group();
  root.add(ringsGroup);

  function createOrbitRing(radius, tube, colorHex, rotX, rotY, rotZ, nodeCount) {
    var ringHolder = new THREE.Group();
    ringHolder.rotation.set(rotX, rotY, rotZ);

    var ringMat = new THREE.MeshStandardMaterial({
      color: colorHex,
      roughness: 0.32,
      metalness: 0.35,
      emissive: colorHex,
      emissiveIntensity: 0.04,
      transparent: true,
      opacity: 0.86
    });
    var ringMesh = new THREE.Mesh(new THREE.TorusGeometry(radius, tube, 16, 96), ringMat);
    ringHolder.add(ringMesh);

    // Miniature geometric hash/IOC nodes riding along the orbital ring
    var nodeGeo = new THREE.OctahedronGeometry(0.085, 0);
    for (var i = 0; i < nodeCount; i++) {
      var angle = (i / nodeCount) * Math.PI * 2;
      var nodeColor = (i % 2 === 0) ? 0x3483FA : 0xFFE600;
      var nodeMat = new THREE.MeshStandardMaterial({
        color: nodeColor,
        roughness: 0.25,
        metalness: 0.2,
        emissive: nodeColor,
        emissiveIntensity: 0.06
      });
      var node = new THREE.Mesh(nodeGeo, nodeMat);
      node.position.set(Math.cos(angle) * radius, Math.sin(angle) * radius, 0);
      ringHolder.add(node);
    }

    ringsGroup.add(ringHolder);
    return { holder: ringHolder, mat: ringMat };
  }

  var orbit1 = createOrbitRing(2.12, 0.022, 0x2D3277, Math.PI * 0.38, 0.18, 0.12, 4);
  var orbit2 = createOrbitRing(2.42, 0.017, 0x3483FA, -Math.PI * 0.32, 0.45, -0.22, 5);
  var orbit3 = createOrbitRing(1.88, 0.014, 0x6B7280, Math.PI * 0.54, -0.35, 0.42, 3);

  // Subtle floating ground shadow plane
  var shadowGeo = new THREE.CircleGeometry(1.75, 48);
  var shadowMat = new THREE.MeshBasicMaterial({ color: 0x2D3277, transparent: true, opacity: 0.07 });
  var shadowDisk = new THREE.Mesh(shadowGeo, shadowMat);
  shadowDisk.rotation.x = -Math.PI / 2;
  shadowDisk.position.y = -1.62;
  scene.add(shadowDisk);

  // GSAP choreographed entrance
  if (typeof gsap !== 'undefined' && !reducedMotion) {
    root.scale.set(0.84, 0.84, 0.84);
    root.rotation.y = -0.8;
    gsap.to(root.scale, { x: 1, y: 1, z: 1, duration: 1.05, ease: 'power3.out' });
    gsap.to(root.rotation, { y: 0.35, duration: 1.15, ease: 'power3.out' });
    gsap.to(hint, { opacity: 0.78, duration: 0.8, delay: 0.55, ease: 'power2.out' });
  } else {
    hint.style.opacity = '0.78';
  }

  // Interactive smooth mouse tracking (lerp) + hover luminous pulse
  var pointer = { x: 0, y: 0 };
  var smoothed = { x: 0, y: 0 };
  var isHovered = false;
  var orbitBoost = { val: 1.0 };

  container.addEventListener('pointermove', function (ev) {
    var rect = container.getBoundingClientRect();
    pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -(((ev.clientY - rect.top) / rect.height) * 2 - 1);
  });

  container.addEventListener('pointerenter', function () {
    isHovered = true;
    if (typeof gsap !== 'undefined' && !reducedMotion) {
      gsap.to(pkgGroup.scale, { x: 1.055, y: 1.055, z: 1.055, duration: 0.42, ease: 'power2.out' });
      gsap.to(pulseLight, { intensity: 1.45, duration: 0.42, ease: 'power2.out' });
      gsap.to(yellowMat, { emissiveIntensity: 0.16, duration: 0.42, ease: 'power2.out' });
      gsap.to(blueSealMat, { emissiveIntensity: 0.45, duration: 0.42, ease: 'power2.out' });
      gsap.to(orbit2.mat, { emissiveIntensity: 0.32, duration: 0.42, ease: 'power2.out' });
      gsap.to(orbitBoost, { val: 1.9, duration: 0.5, ease: 'power2.out' });
    }
  });

  container.addEventListener('pointerleave', function () {
    isHovered = false;
    pointer.x = 0;
    pointer.y = 0;
    if (typeof gsap !== 'undefined' && !reducedMotion) {
      gsap.to(pkgGroup.scale, { x: 1, y: 1, z: 1, duration: 0.55, ease: 'power3.out' });
      gsap.to(pulseLight, { intensity: 0.0, duration: 0.55, ease: 'power3.out' });
      gsap.to(yellowMat, { emissiveIntensity: 0.02, duration: 0.55, ease: 'power3.out' });
      gsap.to(blueSealMat, { emissiveIntensity: 0.08, duration: 0.55, ease: 'power3.out' });
      gsap.to(orbit2.mat, { emissiveIntensity: 0.04, duration: 0.55, ease: 'power3.out' });
      gsap.to(orbitBoost, { val: 1.0, duration: 0.65, ease: 'power2.out' });
    }
  });

  container.addEventListener('click', function () {
    if (typeof gsap !== 'undefined' && !reducedMotion) {
      gsap.to(pkgGroup.rotation, {
        y: pkgGroup.rotation.y + Math.PI,
        duration: 0.85,
        ease: 'power3.inOut'
      });
    }
  });

  window.addEventListener('resize', function () {
    var w = container.clientWidth || 540;
    var h = container.clientHeight || 420;
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h);
  });

  var clock = new THREE.Clock();
  function animate() {
    requestAnimationFrame(animate);
    var dt = Math.min(clock.getDelta(), 0.05);
    var elapsed = clock.getElapsedTime();

    // Smooth lerp toward cursor
    smoothed.x += (pointer.x - smoothed.x) * 0.065;
    smoothed.y += (pointer.y - smoothed.y) * 0.065;

    if (!reducedMotion) {
      var speed = orbitBoost.val;
      pkgGroup.position.y = Math.sin(elapsed * 1.45) * 0.085;
      pkgGroup.rotation.y += dt * 0.24 * speed;
      pkgGroup.rotation.x = 0.22 + (-smoothed.y * 0.34);
      pkgGroup.rotation.z = -smoothed.x * 0.22;

      root.rotation.y = smoothed.x * 0.42;
      root.rotation.x = -smoothed.y * 0.22;

      orbit1.holder.rotation.z += dt * 0.34 * speed;
      orbit2.holder.rotation.z -= dt * 0.26 * speed;
      orbit3.holder.rotation.z += dt * 0.20 * speed;

      var pulseShadow = 1.0 - Math.sin(elapsed * 1.45) * 0.04;
      shadowDisk.scale.set(pulseShadow, pulseShadow, 1);
    }

    renderer.render(scene, camera);
  }
  animate();
})();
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
    """Render the Mercado Livre yellow delivery van driving across the 5 real pipeline stops."""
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
    short_status = (
        "Validado"
        if "VALIDADO" in consensus_status.upper() and "NÃO" not in consensus_status.upper()
        else consensus_status
    )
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


def render_landing_page(
    on_enter_platform: Callable[[], None],
    on_enter_phexia_sample: Callable[[], None],
    on_search_ioc: Callable[[], None],
    on_quick_preset: Callable[[str], None],
) -> None:
    """Render the interactive 'Sites That Move' landing page (Three.js 3D + GSAP reveal)."""
    st.html(LANDING_HIDE_CHROME_CSS)

    # Single Minimalist Top Navbar (no Streamlit header, no yellow floating banner, no 'JA' icon)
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
    st.html("<div class='landing-nav-rule'></div>")

    # Split Hero: Staggered Editorial Copy + Search (Left) | Interactive Three.js 3D Package (Right)
    left_col, right_col = st.columns([1.05, 1.15], gap="large", vertical_alignment="center")

    with left_col:
        st.html(
            "<h1 class='hero-h1 reveal-1'>Consulte um hash e receba o dossiê pronto para o SOC.</h1>"
            "<p class='hero-lead reveal-2'>"
            "Normalização com defang seguro, validação por consenso entre fontes independentes, "
            "correlação de campanhas em feeds públicos, laboratório Hex/ASCII em memória RAM e "
            "exportação direta em YARA, Splunk SPL e JSON."
            "</p>"
        )

        st.html("<div class='reveal-3'></div>")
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

        st.html("<div class='hero-hint reveal-3'>Pressione Enter para despachar a análise ou abra a plataforma completa.</div>")

        cta1, cta2 = st.columns([1.05, 1.35])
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
        # Borderless interactive Three.js 3D sculpture directly on the canvas
        components.html(build_threejs_hero_html(), height=415, scrolling=False)

    # Clean Asymmetric Workflow Index (Zero repetitive card grids)
    st.html("<div class='ml-divider-space'></div>")
    desc_col, table_col = st.columns([0.85, 1.45], gap="large")

    with desc_col:
        st.html(
            "<h2 class='ml-section-h2'>Cinco etapas até a detecção</h2>"
            "<p class='ml-prose'>"
            "Cada indicador percorre triagem, consenso comunitário, correlação de campanhas, "
            "inspeção estática 100% em memória RAM e geração de regras acionáveis — sem gravar "
            "binários em disco e sem executar código."
            "</p>"
        )

    with table_col:
        st.html(
            "<div class='ml-workflow-list'>"
            "<div class='ml-workflow-row'><div class='ml-wf-name'>Triagem</div><div class='ml-wf-desc'>Classifica SHA-256, MD5, SHA-1, domínio, URL ou IPv4 via Regex, calcula entropia e aplica defang seguro.</div></div>"
            "<div class='ml-workflow-row'><div class='ml-wf-name'>Consenso</div><div class='ml-wf-desc'>Consulta fontes em paralelo e promove automaticamente para Validado quando 3 ou mais fontes reportam o indicador.</div></div>"
            "<div class='ml-workflow-row'><div class='ml-wf-name'>Campanha</div><div class='ml-wf-desc'>Cruza tags da comunidade com feeds públicos de BleepingComputer, The Hacker News, ESET e Censys.</div></div>"
            "<div class='ml-workflow-row'><div class='ml-wf-name'>Lab RAM</div><div class='ml-wf-desc'>Abre o .zip do MalwareBazaar (senha infected) ou uploads locais exclusivamente em memória com destaque de strings.</div></div>"
            "<div class='ml-workflow-row'><div class='ml-wf-name'>SOC</div><div class='ml-wf-desc'>Mapeia MITRE ATT&amp;CK e D3FEND e gera downloads imediatos em YARA (.yar), Splunk SPL (.spl) e JSON.</div></div>"
            "</div>"
        )

    st.html(
        "<div class='ml-footer'>"
        "<div><strong>Josi Analyzer Malware Web</strong> · Por Josi</div>"
        "<div>Análise em RAM · MITRE ATT&amp;CK · YARA · Splunk SPL · JSON</div>"
        "</div>"
    )
