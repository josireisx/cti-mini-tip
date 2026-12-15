"""Josi Analyzer Malware Web — Design System (Impeccable Audited + Mercado Livre Delivery Delight).

Applied directly from Impeccable (SKILL.md, craft-floor.md, typeset.md, animate.md, delight.md, polish.md):
- Color: 100% OKLCH; brand-tinted warm neutrals (zero pure black or pure white).
- Typeset: Single human product family (Figtree) with deliberate fixed role scale, 45-75ch prose
  measure, tabular numerals, and IBM Plex Mono strictly for hashes, hex dumps, and code.
- Animate & Delight: One authored focal motion sequence — the yellow Mercado Livre-inspired
  delivery van driving truthfully across 4 real pipeline checkpoints ("Coletando IOC" ->
  "Consultando Comunidade" -> "Inspecionando Artefato" -> "Em rota de entrega") and smoothly
  delivering the sealed analysis dossier upon arrival, with prefers-reduced-motion support.
- Polish: Zero AI bullets, zero pre-heading labels, zero one-sided accent bars, zero card-in-card nesting,
  zero emoji/unicode glyphs, consistent 1.75px SVGs, themed browser surfaces.
"""

from __future__ import annotations

import base64
import html
from pathlib import Path
from typing import Callable

import streamlit as st

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

# ---------------------------------------------------------------------------
# Consistent 1.75px-stroke inline SVGs (zero emojis / unicode icon glyphs)
# ---------------------------------------------------------------------------
SVG_LINK_EXT = (
    "<svg width='13' height='13' viewBox='0 0 16 16' fill='none' "
    "stroke='currentColor' stroke-width='1.75' stroke-linecap='round' stroke-linejoin='round' "
    "style='vertical-align:-2px;margin-left:4px;' aria-hidden='true'>"
    "<path d='M6 3h7v7'/><path d='M13 3L6 10'/></svg>"
)

SVG_SHIELD_LOCK = (
    "<svg width='16' height='16' viewBox='0 0 16 16' fill='none' "
    "stroke='currentColor' stroke-width='1.75' stroke-linecap='round' stroke-linejoin='round' "
    "style='margin-right:8px;flex-shrink:0;' aria-hidden='true'>"
    "<path d='M8 1.8L2.8 4v3.8c0 3.2 2.2 5.7 5.2 6.5 3-.8 5.2-3.3 5.2-6.5V4L8 1.8z'/>"
    "<path d='M6 8.2l1.4 1.4L10.3 6.6'/></svg>"
)

# Authored Mercado Livre-inspired Yellow Delivery Van SVG (clean geometric craft)
SVG_DELIVERY_VAN = """
<svg class="ml-van-svg" width="108" height="54" viewBox="0 0 108 54" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
    <!-- Subtle slipstream lines -->
    <line class="ml-slip-1" x1="2" y1="16" x2="14" y2="16" stroke="oklch(27.5% 0.092 268 / 0.38)" stroke-width="1.8" stroke-linecap="round"/>
    <line class="ml-slip-2" x1="6" y1="24" x2="15" y2="24" stroke="oklch(57.5% 0.198 256.5 / 0.50)" stroke-width="1.8" stroke-linecap="round"/>
    <line class="ml-slip-3" x1="1" y1="31" x2="12" y2="31" stroke="oklch(27.5% 0.092 268 / 0.28)" stroke-width="1.8" stroke-linecap="round"/>

    <g class="ml-van-body">
        <!-- Cargo compartment -->
        <rect x="18" y="7" width="50" height="31" rx="4" fill="oklch(92.2% 0.192 98.5)" stroke="oklch(27.5% 0.092 268)" stroke-width="2"/>
        <!-- Lower navy trim -->
        <path d="M19 32H67V35C67 36.6569 65.6569 38 64 38H22C20.3431 38 19 36.6569 19 35V32Z" fill="oklch(27.5% 0.092 268)"/>
        <!-- Sealed security dossier emblem on cargo side -->
        <rect x="29" y="13" width="18" height="14" rx="2.2" fill="oklch(99.2% 0.004 95)" stroke="oklch(27.5% 0.092 268)" stroke-width="1.6"/>
        <path d="M29 18H47M38 13V27" stroke="oklch(57.5% 0.198 256.5)" stroke-width="1.6"/>
        <!-- Speed accent lines -->
        <path d="M52 17H62M54 22H62" stroke="oklch(27.5% 0.092 268)" stroke-width="1.75" stroke-linecap="round"/>

        <!-- Cabin -->
        <path d="M68 14H83.2C85.1 14 86.8 15.1 87.6 16.8L93.5 27.6C93.9 28.4 94.1 29.2 94.1 30.1V35C94.1 36.6569 92.7569 38 91.1 38H68V14Z" fill="oklch(92.2% 0.192 98.5)" stroke="oklch(27.5% 0.092 268)" stroke-width="2" stroke-linejoin="round"/>
        <!-- Cabin window + courier silhouette -->
        <path d="M72 17.8H82.2L88 27.2H72V17.8Z" fill="oklch(95.2% 0.026 254)" stroke="oklch(27.5% 0.092 268)" stroke-width="1.6" stroke-linejoin="round"/>
        <circle cx="77.2" cy="22.1" r="2.1" fill="oklch(27.5% 0.092 268)"/>
        <path d="M74.2 27.2C74.5 25.4 75.8 24.6 77.2 24.6C78.7 24.6 79.9 25.4 80.2 27.2" fill="oklch(27.5% 0.092 268)"/>
        <!-- Headlight & bumper -->
        <rect x="90" y="30.5" width="4" height="3.2" rx="1" fill="oklch(99.2% 0.004 95)" stroke="oklch(27.5% 0.092 268)" stroke-width="1.2"/>
        <rect x="92" y="34.8" width="4.5" height="3.2" rx="1" fill="oklch(27.5% 0.092 268)"/>
    </g>

    <!-- Rear wheel -->
    <g class="ml-wheel-rear">
        <circle cx="34" cy="41" r="7.5" fill="oklch(23.5% 0.026 265)" stroke="oklch(99.2% 0.004 95)" stroke-width="1.7"/>
        <circle cx="34" cy="41" r="2.7" fill="oklch(92.2% 0.192 98.5)"/>
        <line x1="34" y1="35" x2="34" y2="47" stroke="oklch(74% 0.02 260)" stroke-width="1.2"/>
        <line x1="28" y1="41" x2="40" y2="41" stroke="oklch(74% 0.02 260)" stroke-width="1.2"/>
    </g>
    <!-- Front wheel -->
    <g class="ml-wheel-front">
        <circle cx="80" cy="41" r="7.5" fill="oklch(23.5% 0.026 265)" stroke="oklch(99.2% 0.004 95)" stroke-width="1.7"/>
        <circle cx="80" cy="41" r="2.7" fill="oklch(92.2% 0.192 98.5)"/>
        <line x1="80" y1="35" x2="80" y2="47" stroke="oklch(74% 0.02 260)" stroke-width="1.2"/>
        <line x1="74" y1="41" x2="86" y2="41" stroke="oklch(74% 0.02 260)" stroke-width="1.2"/>
    </g>
</svg>
"""

# Destination checkpoint + delivered dossier package SVG
SVG_DESTINATION_PIN = """
<svg width="24" height="32" viewBox="0 0 24 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
    <path d="M12 2C6.8 2 2.6 6.2 2.6 11.4C2.6 18.4 12 30 12 30C12 30 21.4 18.4 21.4 11.4C21.4 6.2 17.2 2 12 2Z" fill="oklch(57.5% 0.198 256.5)" stroke="oklch(27.5% 0.092 268)" stroke-width="1.6"/>
    <circle cx="12" cy="11.4" r="3.8" fill="oklch(99.2% 0.004 95)"/>
</svg>
"""

SVG_DELIVERED_SCENE = """
<svg class="ml-arrival-svg" width="76" height="34" viewBox="0 0 116 52" fill="none" xmlns="http://www.w3.org/2000/svg" style="flex-shrink:0;" aria-hidden="true">
    <!-- Parked yellow van -->
    <g class="ml-van-parked">
        <rect x="4" y="10" width="44" height="27" rx="4" fill="oklch(92.2% 0.192 98.5)" stroke="oklch(27.5% 0.092 268)" stroke-width="2.2"/>
        <path d="M48 16H61.5C63.1 16 64.6 17 65.3 18.4L70.4 28C70.7 28.6 70.9 29.4 70.9 30.1V34C70.9 35.7 69.5 37 67.9 37H48V16Z" fill="oklch(92.2% 0.192 98.5)" stroke="oklch(27.5% 0.092 268)" stroke-width="2.2" stroke-linejoin="round"/>
        <path d="M51.5 19.5H60.5L65.4 27.5H51.5V19.5Z" fill="oklch(95.2% 0.026 254)" stroke="oklch(27.5% 0.092 268)" stroke-width="1.6"/>
        <circle cx="18" cy="39" r="6.5" fill="oklch(23.5% 0.026 265)"/>
        <circle cx="18" cy="39" r="2.2" fill="oklch(92.2% 0.192 98.5)"/>
        <circle cx="58" cy="39" r="6.5" fill="oklch(23.5% 0.026 265)"/>
        <circle cx="58" cy="39" r="2.2" fill="oklch(92.2% 0.192 98.5)"/>
    </g>
    <!-- Delivered sealed dossier package dropping into place -->
    <g class="ml-dossier-drop">
        <rect x="81" y="17" width="28" height="22" rx="3.5" fill="oklch(99.2% 0.004 95)" stroke="oklch(48.5% 0.155 152)" stroke-width="2.2"/>
        <path d="M81 24H109M95 17V39" stroke="oklch(48.5% 0.155 152 / 0.45)" stroke-width="1.6"/>
        <circle cx="105" cy="18" r="7" fill="oklch(48.5% 0.155 152)"/>
        <path d="M101.8 18.2L104 20.4L108.4 15.8" stroke="oklch(99.2% 0.004 95)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    </g>
</svg>
"""

DELIVERY_ROUTE_STOPS = [
    ("Coletando IOC", 20),
    ("Consultando Comunidade", 46),
    ("Inspecionando Artefato", 72),
    ("Em rota de entrega", 94),
]


GLOBAL_DESIGN_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Figtree:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500;600&display=swap');

    :root {
        /* Mercado Livre / Andes OKLCH System (brand-tinted neutrals only) */
        --ml-yellow: oklch(92.2% 0.192 98.5);
        --ml-yellow-border: oklch(84.5% 0.155 96.5);
        --ml-blue: oklch(57.5% 0.198 256.5);
        --ml-blue-hover: oklch(51.5% 0.205 256.5);
        --ml-blue-tint: oklch(95.2% 0.026 254.0);
        --ml-blue-border: oklch(83.0% 0.070 254.0);
        --ml-navy: oklch(27.5% 0.092 268.0);
        --ml-navy-on-yellow: oklch(23.5% 0.070 268.0);
        --ml-sub-on-yellow: oklch(31.5% 0.062 268.0);

        /* Warm brand-tinted neutrals */
        --bg-canvas: oklch(96.0% 0.008 92.0);
        --bg-surface: oklch(99.2% 0.004 95.0);
        --bg-subtle: oklch(93.6% 0.010 92.0);
        --border-line: oklch(88.0% 0.012 90.0);
        --border-strong: oklch(78.5% 0.016 90.0);

        /* Text hierarchy */
        --ink-primary: oklch(23.5% 0.026 265.0);
        --ink-secondary: oklch(43.0% 0.020 262.0);
        --ink-muted: oklch(53.0% 0.016 260.0);

        /* Semantic colors */
        --sem-green: oklch(46.5% 0.152 152.0);
        --sem-green-bg: oklch(94.8% 0.036 152.0);
        --sem-green-border: oklch(81.5% 0.085 152.0);
        --sem-amber: oklch(49.5% 0.145 62.0);
        --sem-amber-bg: oklch(95.6% 0.044 82.0);
        --sem-amber-border: oklch(83.5% 0.095 78.0);
        --sem-red: oklch(50.5% 0.198 24.0);
        --sem-red-bg: oklch(95.2% 0.034 22.0);
        --sem-red-border: oklch(83.5% 0.085 22.0);

        /* Dedicated dark forensic surface (Hex/ASCII & Code only) */
        --term-bg: oklch(17.5% 0.024 264.0);
        --term-border: oklch(27.0% 0.026 264.0);
        --term-ink: oklch(92.5% 0.008 95.0);

        /* Deliberate Product Type Scale (typeset.md — fixed rem roles, ~1.2 ratio) */
        --role-display: 2.25rem;
        --role-section: 1.35rem;
        --role-heading: 1.125rem;
        --role-body: 1rem;
        --role-meta: 0.875rem;
        --role-caption: 0.785rem;
    }

    /* Browser surfaces themed from palette */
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
        font-family: 'Figtree', -apple-system, BlinkMacSystemFont, sans-serif;
        -webkit-font-smoothing: antialiased;
        color: var(--ink-primary);
    }

    .stApp {
        background: var(--bg-canvas);
        color: var(--ink-primary);
    }

    header[data-testid="stHeader"] {
        background: var(--ml-yellow);
        border-bottom: 1px solid var(--ml-yellow-border);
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

    /* Controls — clean Mercado Livre Andes proportions */
    .stButton > button,
    .stDownloadButton > button {
        border-radius: 6px !important;
        font-family: 'Figtree', sans-serif !important;
        font-weight: 600 !important;
        font-size: var(--role-meta) !important;
        padding: 0.54rem 1.05rem !important;
        border: 1px solid var(--border-strong) !important;
        background: var(--bg-surface) !important;
        color: var(--ml-blue) !important;
        box-shadow: 0 1px 2px oklch(23.5% 0.026 265.0 / 0.06) !important;
        transition: background-color 0.16s ease, border-color 0.16s ease, box-shadow 0.16s ease !important;
    }
    .stButton > button:hover,
    .stDownloadButton > button:hover {
        background: var(--ml-blue-tint) !important;
        border-color: var(--ml-blue) !important;
        box-shadow: 0 3px 10px oklch(27.5% 0.092 268.0 / 0.10) !important;
    }
    .stButton > button:focus-visible,
    .stDownloadButton > button:focus-visible {
        outline: 2px solid var(--ml-blue) !important;
        outline-offset: 2px !important;
    }
    .stButton > button[kind="primary"],
    .stDownloadButton > button[kind="primary"] {
        background: var(--ml-blue) !important;
        border: 1px solid var(--ml-blue) !important;
        color: var(--bg-surface) !important;
        box-shadow: 0 2px 6px oklch(57.5% 0.198 256.5 / 0.24) !important;
    }
    .stButton > button[kind="primary"]:hover,
    .stDownloadButton > button[kind="primary"]:hover {
        background: var(--ml-blue-hover) !important;
        border-color: var(--ml-blue-hover) !important;
    }

    /* Search-First Input */
    .stTextInput input {
        background: var(--bg-surface) !important;
        border: 1.5px solid var(--border-line) !important;
        border-radius: 6px !important;
        color: var(--ink-primary) !important;
        font-family: 'Figtree', sans-serif !important;
        font-size: 0.94rem !important;
        padding: 0.64rem 0.95rem !important;
        box-shadow: 0 1px 3px oklch(23.5% 0.026 265.0 / 0.08) !important;
        transition: border-color 0.16s ease, box-shadow 0.16s ease !important;
    }
    .stTextInput input::placeholder {
        color: var(--ink-muted) !important;
    }
    .stTextInput input:focus {
        border-color: var(--ml-blue) !important;
        box-shadow: 0 0 0 3px oklch(57.5% 0.198 256.5 / 0.16) !important;
    }

    /* Navigation Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.25rem;
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        padding: 0.26rem 0.45rem;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 5px;
        color: var(--ink-secondary);
        font-family: 'Figtree', sans-serif;
        font-weight: 600;
        font-size: var(--role-meta);
        padding: 0.56rem 0.95rem;
        border-bottom: 2px solid transparent;
    }
    .stTabs [data-baseweb="tab"]:hover {
        color: var(--ml-navy);
        background: var(--bg-subtle);
    }
    .stTabs [aria-selected="true"] {
        background: var(--ml-blue-tint) !important;
        color: var(--ml-navy) !important;
        border-bottom: 2px solid var(--ml-blue) !important;
    }

    /* Header Bar — Mercado Livre Yellow Surface */
    .ml-header-bar {
        background: var(--ml-yellow);
        border: 1px solid var(--ml-yellow-border);
        border-radius: 10px;
        padding: 1rem 1.4rem;
        margin-bottom: 1.5rem;
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.8rem;
    }
    .ml-brand-group {
        display: flex;
        align-items: center;
        gap: 0.78rem;
    }
    .ml-logo-badge {
        width: 38px;
        height: 38px;
        border-radius: 8px;
        background: var(--ml-navy);
        color: var(--ml-yellow);
        font-weight: 700;
        font-size: 0.95rem;
        letter-spacing: -0.02em;
        display: flex;
        align-items: center;
        justify-content: center;
    }
    .ml-site-name {
        font-size: 1.15rem;
        font-weight: 700;
        color: var(--ml-navy-on-yellow);
        letter-spacing: -0.02em;
        line-height: 1.15;
    }
    .ml-site-note {
        font-size: 0.82rem;
        font-weight: 500;
        color: var(--ml-sub-on-yellow);
    }
    .ml-header-right {
        font-size: 0.82rem;
        font-weight: 600;
        color: var(--ml-navy-on-yellow);
    }

    /* Typography Roles (Spacing: more space above heading than below) */
    .ml-landing-h1 {
        font-size: var(--role-display);
        font-weight: 700;
        line-height: 1.14;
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
        margin: 0 0 1.4rem 0;
        max-width: 58ch;
    }
    .ml-search-hint {
        font-size: var(--role-caption);
        color: var(--ink-muted);
        margin: 0.4rem 0 1.15rem 0;
    }
    .ml-tab-heading {
        font-size: var(--role-heading);
        font-weight: 700;
        letter-spacing: -0.015em;
        color: var(--ml-navy);
        margin: 0.85rem 0 0.45rem 0;
    }
    .ml-sub-label {
        font-size: var(--role-meta);
        font-weight: 700;
        color: var(--ml-navy);
        margin: 1rem 0 0.4rem 0;
    }
    .ml-prose-body {
        font-size: 0.92rem;
        line-height: 1.6;
        color: var(--ink-primary);
        max-width: 72ch;
    }

    /* Landing Photo Showcase (calm crossfade, no bouncy zoom — focal motion belongs to delivery van) */
    .ml-showcase {
        position: relative;
        width: 100%;
        aspect-ratio: 16 / 10;
        border-radius: 10px;
        overflow: hidden;
        background: var(--term-bg);
        border: 1px solid var(--border-line);
        box-shadow: 0 8px 24px oklch(23.5% 0.026 265.0 / 0.11);
    }
    .ml-slide {
        position: absolute;
        inset: 0;
        opacity: 0;
        animation: mlPhotoFade 18s infinite ease-in-out;
    }
    .ml-slide img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        display: block;
    }
    .ml-slide.s1 { animation-delay: 0s; }
    .ml-slide.s2 { animation-delay: 6s; }
    .ml-slide.s3 { animation-delay: 12s; }
    @keyframes mlPhotoFade {
        0%   { opacity: 0; }
        5%   { opacity: 1; }
        32%  { opacity: 1; }
        37%  { opacity: 0; }
        100% { opacity: 0; }
    }
    .ml-showcase-scrim {
        position: absolute;
        inset: 0;
        background: linear-gradient(180deg, transparent 48%, oklch(17.5% 0.024 264.0 / 0.88) 100%);
        pointer-events: none;
        z-index: 2;
    }
    .ml-showcase-caption {
        position: absolute;
        left: 18px;
        right: 18px;
        bottom: 14px;
        z-index: 3;
    }
    .ml-cap-stack {
        position: relative;
        min-height: 26px;
        margin-bottom: 0.55rem;
    }
    .ml-cap {
        position: absolute;
        left: 0;
        right: 0;
        bottom: 0;
        opacity: 0;
        font-size: 0.90rem;
        font-weight: 600;
        color: oklch(97.0% 0.006 95.0);
        animation: mlCapFade 18s infinite ease-in-out;
    }
    .ml-cap.c1 { animation-delay: 0s; }
    .ml-cap.c2 { animation-delay: 6s; }
    .ml-cap.c3 { animation-delay: 12s; }
    @keyframes mlCapFade {
        0%   { opacity: 0; }
        5%   { opacity: 1; }
        32%  { opacity: 1; }
        37%  { opacity: 0; }
        100% { opacity: 0; }
    }
    .ml-bars {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 0.45rem;
    }
    .ml-bar-track {
        height: 3px;
        border-radius: 999px;
        background: oklch(97.0% 0.006 95.0 / 0.25);
        overflow: hidden;
    }
    .ml-bar-fill {
        height: 100%;
        width: 0%;
        border-radius: 999px;
        background: var(--ml-yellow);
        animation: mlBarFill 18s infinite linear;
    }
    .ml-bar-fill.b1 { animation-delay: 0s; }
    .ml-bar-fill.b2 { animation-delay: 6s; }
    .ml-bar-fill.b3 { animation-delay: 12s; }
    @keyframes mlBarFill {
        0%    { width: 0%; opacity: 1; }
        33.3% { width: 100%; opacity: 1; }
        34%   { width: 100%; opacity: 0.25; }
        100%  { width: 0%; opacity: 0; }
    }

    /* Asymmetric Editorial Workflow Index */
    .ml-divider-space {
        height: 1px;
        background: var(--border-line);
        margin: 2.2rem 0 1.9rem 0;
    }
    .ml-section-h2 {
        font-size: var(--role-section);
        font-weight: 700;
        letter-spacing: -0.02em;
        color: var(--ml-navy);
        margin: 0 0 0.65rem 0;
    }
    .ml-prose {
        font-size: 0.95rem;
        line-height: 1.66;
        color: var(--ink-secondary);
        max-width: 52ch;
    }
    .ml-workflow-list {
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        overflow: hidden;
    }
    .ml-workflow-row {
        display: grid;
        grid-template-columns: 200px 1fr;
        gap: 1.1rem;
        padding: 0.95rem 1.2rem;
        border-bottom: 1px solid var(--border-line);
        align-items: baseline;
    }
    .ml-workflow-row:last-child { border-bottom: none; }
    .ml-wf-name {
        font-size: 0.92rem;
        font-weight: 700;
        color: var(--ml-navy);
    }
    .ml-wf-desc {
        font-size: 0.88rem;
        line-height: 1.56;
        color: var(--ink-secondary);
    }

    /* -------------------------------------------------------------------
       AUTHORED FOCAL MOTION: Mercado Livre Yellow Delivery Van & Dossier Drop
    ------------------------------------------------------------------- */
    .ml-delivery-stage {
        background: var(--bg-surface);
        border: 1px solid var(--ml-yellow-border);
        border-radius: 10px;
        padding: 1.15rem 1.35rem 1.25rem 1.35rem;
        margin: 0.9rem 0 1.25rem 0;
        box-shadow: 0 8px 22px oklch(27.5% 0.092 268.0 / 0.10);
        overflow: hidden;
    }
    .ml-delivery-top {
        display: flex;
        justify-content: space-between;
        align-items: baseline;
        flex-wrap: wrap;
        gap: 0.5rem;
        margin-bottom: 0.8rem;
    }
    .ml-delivery-headline {
        font-size: 1.04rem;
        font-weight: 700;
        color: var(--ml-navy);
    }
    .ml-delivery-ioc {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.80rem;
        color: var(--ink-secondary);
        background: var(--bg-subtle);
        padding: 0.18rem 0.58rem;
        border-radius: 4px;
    }
    .ml-road-wrap {
        position: relative;
        height: 68px;
        background: linear-gradient(
            180deg,
            oklch(97.0% 0.028 98.0) 0%,
            oklch(97.0% 0.028 98.0) 76%,
            oklch(88.0% 0.016 260.0) 76%,
            oklch(88.0% 0.016 260.0) 100%
        );
        border: 1px solid var(--border-line);
        border-radius: 8px;
        overflow: hidden;
        margin-bottom: 0.85rem;
    }
    .ml-road-dashes {
        position: absolute;
        left: 0;
        right: -120px;
        bottom: 6px;
        height: 3px;
        background-image: repeating-linear-gradient(
            90deg,
            oklch(99.2% 0.004 95.0) 0px,
            oklch(99.2% 0.004 95.0) 18px,
            transparent 18px,
            transparent 36px
        );
        animation: mlRoadScroll 0.52s linear infinite;
    }
    @keyframes mlRoadScroll {
        from { transform: translateX(0); }
        to   { transform: translateX(-36px); }
    }
    .ml-dest-pin {
        position: absolute;
        right: 16px;
        bottom: 15px;
        z-index: 1;
    }
    .ml-truck-mover {
        position: absolute;
        bottom: 6px;
        left: 0;
        z-index: 2;
        transition: left 0.5s cubic-bezier(0.16, 1, 0.3, 1);
    }
    .ml-van-body {
        animation: mlVanSuspension 0.44s ease-in-out infinite;
    }
    @keyframes mlVanSuspension {
        0%, 100% { transform: translateY(0px); }
        50%      { transform: translateY(-1.5px); }
    }
    .ml-wheel-rear {
        transform-origin: 34px 41px;
        animation: mlWheelSpin 0.44s linear infinite;
    }
    .ml-wheel-front {
        transform-origin: 80px 41px;
        animation: mlWheelSpin 0.44s linear infinite;
    }
    @keyframes mlWheelSpin {
        from { transform: rotate(0deg); }
        to   { transform: rotate(360deg); }
    }
    .ml-slip-1, .ml-slip-2, .ml-slip-3 {
        animation: mlSlipPulse 0.54s ease-in-out infinite;
    }
    .ml-slip-2 { animation-delay: 0.16s; }
    .ml-slip-3 { animation-delay: 0.32s; }
    @keyframes mlSlipPulse {
        0%, 100% { opacity: 0.25; transform: translateX(0); }
        50%      { opacity: 0.90; transform: translateX(-3px); }
    }

    /* Live 4-Stop Pipeline Route Bar */
    .ml-route-stops {
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 0.5rem;
        margin-bottom: 0.65rem;
    }
    .ml-stop {
        font-size: 0.79rem;
        font-weight: 500;
        color: var(--ink-muted);
        padding: 0.36rem 0.55rem;
        border-radius: 5px;
        background: var(--bg-subtle);
        border: 1px solid var(--border-line);
        text-align: center;
    }
    .ml-stop-done {
        color: var(--sem-green);
        background: var(--sem-green-bg);
        border-color: var(--sem-green-border);
        font-weight: 600;
    }
    .ml-stop-active {
        color: var(--ml-navy);
        background: var(--ml-yellow);
        border-color: var(--ml-yellow-border);
        font-weight: 700;
    }
    .ml-delivery-track {
        height: 5px;
        background: var(--bg-subtle);
        border-radius: 999px;
        overflow: hidden;
        margin-bottom: 0.45rem;
    }
    .ml-delivery-fill {
        height: 100%;
        background: var(--ml-blue);
        border-radius: 999px;
        transition: width 0.45s cubic-bezier(0.16, 1, 0.3, 1);
    }
    .ml-delivery-step-text {
        font-size: 0.85rem;
        font-weight: 500;
        color: var(--ink-secondary);
        font-variant-numeric: tabular-nums;
    }

    /* Arrival & Dossier Drop-Off Microinteraction (Delight moment on completion!) */
    .ml-delivered-bar {
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.75rem;
        background: var(--sem-green-bg);
        border: 1px solid var(--sem-green-border);
        border-radius: 8px;
        padding: 0.68rem 1.05rem;
        margin: 0.5rem 0 0.95rem 0;
        color: var(--sem-green);
        animation: mlArrivalReveal 0.45s cubic-bezier(0.16, 1, 0.3, 1) both;
    }
    @keyframes mlArrivalReveal {
        from { opacity: 0; transform: translateY(-6px); }
        to   { opacity: 1; transform: translateY(0); }
    }
    .ml-van-parked {
        animation: mlVanRollIn 0.55s cubic-bezier(0.16, 1, 0.3, 1) both;
    }
    @keyframes mlVanRollIn {
        from { transform: translateX(-16px); opacity: 0.2; }
        to   { transform: translateX(0); opacity: 1; }
    }
    .ml-dossier-drop {
        transform-origin: 95px 30px;
        animation: mlDossierPop 0.52s cubic-bezier(0.16, 1, 0.3, 1) 0.16s both;
    }
    @keyframes mlDossierPop {
        0%   { opacity: 0; transform: translateY(-10px) scale(0.82); }
        100% { opacity: 1; transform: translateY(0) scale(1); }
    }
    .ml-delivered-left {
        display: flex;
        align-items: center;
        gap: 0.75rem;
        font-size: 0.88rem;
        font-weight: 600;
    }
    .ml-delivered-code {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.82rem;
        background: var(--bg-surface);
        color: var(--ml-navy);
        padding: 0.12rem 0.45rem;
        border-radius: 4px;
        border: 1px solid var(--sem-green-border);
    }
    .ml-delivered-time {
        font-size: 0.82rem;
        font-variant-numeric: tabular-nums;
        font-weight: 600;
        color: oklch(35.0% 0.095 152.0);
    }

    /* Smooth handoff transition into the delivered analysis panel */
    .ml-results-reveal {
        animation: mlResultsIn 0.42s cubic-bezier(0.16, 1, 0.3, 1) both;
    }
    @keyframes mlResultsIn {
        from { opacity: 0; transform: translateY(6px); }
        to   { opacity: 1; transform: translateY(0); }
    }

    /* Respect OS reduced-motion preference (Impeccable animate.md & polish.md) */
    @media (prefers-reduced-motion: reduce) {
        .ml-slide, .ml-cap, .ml-bar-fill,
        .ml-road-dashes, .ml-van-body, .ml-wheel-rear, .ml-wheel-front,
        .ml-slip-1, .ml-slip-2, .ml-slip-3,
        .ml-delivered-bar, .ml-van-parked, .ml-dossier-drop, .ml-results-reveal {
            animation: none !important;
            transition: none !important;
        }
        .ml-slide.s1, .ml-cap.c1 { opacity: 1 !important; }
    }

    /* Workspace Structured Surfaces (Full borders, zero one-sided bars, zero nesting) */
    .sb-status-table {
        border: 1px solid var(--border-line);
        border-radius: 6px;
        overflow: hidden;
        background: var(--bg-surface);
        margin-bottom: 0.65rem;
    }
    .sb-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 0.44rem 0.65rem;
        border-bottom: 1px solid var(--border-line);
        font-size: 0.81rem;
    }
    .sb-row:last-child { border-bottom: none; }
    .sb-key { font-weight: 500; color: var(--ink-primary); }
    .sb-val-ok {
        font-size: 0.76rem;
        font-weight: 600;
        color: var(--sem-green);
        background: var(--sem-green-bg);
        padding: 0.10rem 0.48rem;
        border-radius: 4px;
        font-variant-numeric: tabular-nums;
    }
    .sb-val-muted {
        font-size: 0.76rem;
        font-weight: 500;
        color: var(--ink-secondary);
        background: var(--bg-subtle);
        padding: 0.10rem 0.48rem;
        border-radius: 4px;
        font-variant-numeric: tabular-nums;
    }
    .sb-group-title {
        font-size: 0.80rem;
        font-weight: 700;
        color: var(--ink-secondary);
        margin: 0.9rem 0 0.4rem 0;
    }

    .badge {
        display: inline-block;
        padding: 0.20rem 0.60rem;
        border-radius: 4px;
        font-family: 'Figtree', sans-serif;
        font-size: 0.77rem;
        font-weight: 600;
        margin-right: 0.35rem;
        margin-bottom: 0.22rem;
        vertical-align: middle;
    }
    .badge-success { background: var(--sem-green-bg); color: var(--sem-green); border: 1px solid var(--sem-green-border); }
    .badge-warning { background: var(--sem-amber-bg); color: var(--sem-amber); border: 1px solid var(--sem-amber-border); }
    .badge-danger  { background: var(--sem-red-bg);   color: var(--sem-red);   border: 1px solid var(--sem-red-border); }
    .badge-info    { background: var(--ml-blue-tint); color: var(--ml-navy);   border: 1px solid var(--ml-blue-border); }
    .badge-neutral { background: var(--bg-subtle);    color: var(--ink-secondary); border: 1px solid var(--border-line); }

    .soc-card {
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        padding: 1.05rem 1.2rem;
        margin-bottom: 0.85rem;
        box-shadow: 0 1px 2px oklch(23.5% 0.026 265.0 / 0.04);
    }
    .soc-card-highlight {
        background: var(--sem-green-bg);
        border: 1px solid var(--sem-green-border);
        border-radius: 8px;
        padding: 1.05rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .soc-card-warn {
        background: var(--sem-amber-bg);
        border: 1px solid var(--sem-amber-border);
        border-radius: 8px;
        padding: 1.05rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .security-banner {
        display: flex;
        align-items: center;
        background: var(--sem-green-bg);
        border: 1px solid var(--sem-green-border);
        border-radius: 6px;
        padding: 0.68rem 1rem;
        color: oklch(34.0% 0.095 152.0);
        font-size: 0.85rem;
        font-weight: 600;
        margin-bottom: 0.95rem;
    }

    .ml-summary-strip {
        display: grid;
        grid-template-columns: repeat(5, 1fr);
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        overflow: hidden;
        margin-bottom: 0.9rem;
        box-shadow: 0 1px 2px oklch(23.5% 0.026 265.0 / 0.05);
    }
    .ml-summary-cell {
        padding: 0.85rem 1rem;
        border-right: 1px solid var(--border-line);
    }
    .ml-summary-cell:last-child { border-right: none; }
    .ml-sum-lbl {
        font-size: 0.77rem;
        font-weight: 500;
        color: var(--ink-muted);
        margin-bottom: 0.25rem;
    }
    .ml-sum-val {
        font-size: 1.03rem;
        font-weight: 700;
        color: var(--ml-navy);
        font-variant-numeric: tabular-nums;
        margin-bottom: 0.28rem;
        word-break: break-word;
    }

    /* Data & Code Surfaces (Monospace strictly for IOCs, Hex, and Code) */
    .defang-box {
        font-family: 'IBM Plex Mono', monospace;
        background: var(--bg-subtle);
        border: 1px solid var(--border-strong);
        border-radius: 6px;
        padding: 0.74rem 0.95rem;
        color: var(--ml-navy);
        font-size: 0.90rem;
        font-weight: 600;
        word-break: break-all;
    }
    .hex-viewer {
        background: var(--term-bg);
        border: 1px solid var(--term-border);
        border-radius: 8px;
        padding: 1rem 1.1rem;
        font-family: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.80rem;
        line-height: 1.66;
        letter-spacing: 0.015em;
        overflow-x: auto;
        white-space: pre;
        color: var(--term-ink);
    }
    .hex-header {
        color: var(--ml-yellow);
        border-bottom: 1px solid var(--term-border);
        padding-bottom: 0.44rem;
        margin-bottom: 0.50rem;
        font-weight: 600;
        display: flex;
        gap: 1.4rem;
    }
    .hex-row { display: flex; gap: 1.4rem; }
    .hex-row:hover { background: oklch(99.0% 0.004 95.0 / 0.06); }
    .hex-off { color: oklch(68.0% 0.016 260.0); min-width: 72px; user-select: none; }
    .hex-bytes { min-width: 390px; }
    .hex-ascii { color: var(--term-ink); border-left: 1px solid var(--term-border); padding-left: 0.9rem; letter-spacing: 0.04em; }

    .tag-pill {
        display: inline-block;
        background: var(--bg-subtle);
        color: var(--ink-primary);
        border: 1px solid var(--border-line);
        border-radius: 4px;
        padding: 0.14rem 0.54rem;
        font-size: 0.79rem;
        font-weight: 500;
        margin: 0.12rem 0.28rem 0.12rem 0;
    }
    .ml-pivot-grid {
        display: grid;
        grid-template-columns: repeat(2, 1fr);
        gap: 0.5rem;
    }
    .ml-pivot-link {
        display: inline-flex;
        align-items: center;
        justify-content: space-between;
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 6px;
        padding: 0.56rem 0.80rem;
        color: var(--ml-blue) !important;
        font-weight: 600;
        font-size: 0.85rem;
        text-decoration: none !important;
        transition: background-color 0.15s ease, border-color 0.15s ease;
    }
    .ml-pivot-link:hover {
        background: var(--ml-blue-tint);
        border-color: var(--ml-blue);
    }

    .ml-footer {
        margin-top: 2.2rem;
        padding-top: 1.05rem;
        border-top: 1px solid var(--border-line);
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.6rem;
        font-size: 0.81rem;
        color: var(--ink-muted);
    }

    @media (max-width: 900px) {
        .ml-summary-strip { grid-template-columns: repeat(2, 1fr); }
        .ml-route-stops { grid-template-columns: repeat(2, 1fr); }
    }
    @media (max-width: 720px) {
        .ml-workflow-row { grid-template-columns: 1fr; gap: 0.25rem; }
        .ml-landing-h1 { font-size: 1.85rem; }
    }
</style>
"""

LANDING_HIDE_SIDEBAR_CSS = """
<style>
    section[data-testid="stSidebar"],
    button[data-testid="stSidebarCollapsedControl"] {
        display: none !important;
    }
    .block-container {
        max-width: 1180px !important;
        padding-top: 1.15rem !important;
        padding-bottom: 2.4rem !important;
    }
</style>
"""


@st.cache_data(show_spinner=False)
def _load_image_data_uri(filename: str) -> str:
    """Load an optimized WebP visual from assets/ as a base64 data URI."""
    path = ASSETS_DIR / filename
    if not path.exists():
        return ""
    encoded = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:image/webp;base64,{encoded}"


def build_delivery_loader_html(active_stage: int, step_message: str, ioc_preview: str) -> str:
    """Render the Mercado Livre yellow delivery van driving truthfully across 4 real route stops.

    active_stage: 0 ("Coletando IOC"), 1 ("Consultando Comunidade"),
                  2 ("Inspecionando Artefato"), 3 ("Em rota de entrega").
    """
    idx = max(0, min(len(DELIVERY_ROUTE_STOPS) - 1, active_stage))
    pct = DELIVERY_ROUTE_STOPS[idx][1]
    truck_left = 3 + int((pct / 100.0) * 73)
    short_ioc = ioc_preview if len(ioc_preview) <= 44 else ioc_preview[:41] + "..."

    stops_html_parts: list[str] = []
    for i, (stop_name, _) in enumerate(DELIVERY_ROUTE_STOPS):
        if i < idx:
            cls = "ml-stop ml-stop-done"
        elif i == idx:
            cls = "ml-stop ml-stop-active"
        else:
            cls = "ml-stop"
        stops_html_parts.append(f"<div class='{cls}'>{html.escape(stop_name)}</div>")

    return f"""
    <div class="ml-delivery-stage" role="status" aria-live="polite">
        <div class="ml-delivery-top">
            <div class="ml-delivery-headline">Entregando a análise do indicador</div>
            <div class="ml-delivery-ioc">{html.escape(short_ioc)}</div>
        </div>
        <div class="ml-road-wrap">
            <div class="ml-road-dashes"></div>
            <div class="ml-dest-pin">{SVG_DESTINATION_PIN}</div>
            <div class="ml-truck-mover" style="left: {truck_left}%;">
                {SVG_DELIVERY_VAN}
            </div>
        </div>
        <div class="ml-route-stops">{''.join(stops_html_parts)}</div>
        <div class="ml-delivery-track">
            <div class="ml-delivery-fill" style="width: {pct}%;"></div>
        </div>
        <div class="ml-delivery-step-text">{pct}% — {html.escape(step_message)}</div>
    </div>
    """


def build_delivery_complete_html(elapsed_seconds: float, ioc_defanged: str, consensus_status: str) -> str:
    """Render the arrival & sealed dossier drop-off transition right above the delivered results."""
    short_ioc = ioc_defanged if len(ioc_defanged) <= 46 else ioc_defanged[:43] + "..."
    return f"""
    <div class="ml-delivered-bar" role="status">
        <div class="ml-delivered-left">
            {SVG_DELIVERED_SCENE}
            <span>
                Dossiê entregue para <span class="ml-delivered-code">{html.escape(short_ioc)}</span>
                — {html.escape(consensus_status)}
            </span>
        </div>
        <div class="ml-delivered-time">Entregue em {elapsed_seconds:.1f}s</div>
    </div>
    """


def build_animated_stage_html() -> str:
    """Return HTML for the 3-photo calm editorial showcase on the landing page."""
    img1 = _load_image_data_uri("editorial_1_desk.webp")
    img2 = _load_image_data_uri("editorial_2_infra.webp")
    img3 = _load_image_data_uri("editorial_3_silicon.webp")

    return f"""
    <div class="ml-showcase">
        <div class="ml-slide s1">
            <img src="{img1}" alt="Estação de análise de ameaças" />
        </div>
        <div class="ml-slide s2">
            <img src="{img2}" alt="Infraestrutura de correlação de fontes" />
        </div>
        <div class="ml-slide s3">
            <img src="{img3}" alt="Inspeção estática em memória" />
        </div>
        <div class="ml-showcase-scrim"></div>
        <div class="ml-showcase-caption">
            <div class="ml-cap-stack">
                <div class="ml-cap c1">Classificação automática de hashes, domínios e URLs com defang seguro</div>
                <div class="ml-cap c2">Consenso entre fontes independentes e correlação com feeds públicos</div>
                <div class="ml-cap c3">Visualização Hex/ASCII em memória RAM com exportação YARA e Splunk</div>
            </div>
            <div class="ml-bars">
                <div class="ml-bar-track"><div class="ml-bar-fill b1"></div></div>
                <div class="ml-bar-track"><div class="ml-bar-fill b2"></div></div>
                <div class="ml-bar-track"><div class="ml-bar-fill b3"></div></div>
            </div>
        </div>
    </div>
    """


def render_landing_page(
    on_enter_platform: Callable[[], None],
    on_enter_phexia_sample: Callable[[], None],
    on_search_ioc: Callable[[], None],
    on_quick_preset: Callable[[str], None],
) -> None:
    """Render the Mercado Livre-inspired, Impeccable-audited landing page."""
    st.markdown(LANDING_HIDE_SIDEBAR_CSS, unsafe_allow_html=True)

    st.markdown(
        """
        <div class="ml-header-bar">
            <div class="ml-brand-group">
                <div class="ml-logo-badge">JA</div>
                <div>
                    <div class="ml-site-name">Josi Analyzer Malware Web</div>
                    <div class="ml-site-note">Análise de ameaças e engenharia de detecção</div>
                </div>
            </div>
            <div class="ml-header-right">Por Josi · Plataforma pública HTTPS</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    left_col, right_col = st.columns([1.05, 1.10], gap="large")

    with left_col:
        st.markdown(
            """
            <h1 class="ml-landing-h1">
                Consulte um hash ou domínio e receba o dossiê pronto para o SOC.
            </h1>
            <p class="ml-landing-copy">
                Normalização com defang seguro, validação por consenso entre fontes independentes,
                correlação de campanhas em feeds públicos, laboratório Hex/ASCII em memória RAM e
                regras prontas em YARA, Splunk SPL e JSON.
            </p>
            """,
            unsafe_allow_html=True,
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

        st.markdown(
            "<div class='ml-search-hint'>Pressione Enter para enviar o indicador ou abra um exemplo real abaixo.</div>",
            unsafe_allow_html=True,
        )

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
        st.markdown(build_animated_stage_html(), unsafe_allow_html=True)

    st.markdown("<div class='ml-divider-space'></div>", unsafe_allow_html=True)
    desc_col, table_col = st.columns([0.85, 1.45], gap="large")

    with desc_col:
        st.markdown(
            """
            <h2 class="ml-section-h2">Como a análise é entregue</h2>
            <p class="ml-prose">
                Cada indicador percorre cinco etapas integradas sem gravação de binários em disco
                e sem execução de código. Com chaves de API configuradas, a consulta cobre histórico
                completo no VirusTotal, MalwareBazaar, ThreatFox e URLhaus; sem chaves, fontes públicas
                como urlscan.io, CIRCL NSRL, Team Cymru e feeds RSS continuam operando ao vivo.
            </p>
            """,
            unsafe_allow_html=True,
        )

    with table_col:
        st.markdown(
            """
            <div class="ml-workflow-list">
                <div class="ml-workflow-row">
                    <div class="ml-wf-name">Triagem e Defang</div>
                    <div class="ml-wf-desc">Identifica SHA-256, MD5, SHA-1, domínio, URL ou IPv4 via Regex, calcula entropia e gera representação segura para relatórios.</div>
                </div>
                <div class="ml-workflow-row">
                    <div class="ml-wf-name">Consenso (≥ 3 fontes)</div>
                    <div class="ml-wf-desc">Consulta fontes em paralelo e promove automaticamente para Validado (Alta Confiança) quando três ou mais fontes independentes reportam o indicador.</div>
                </div>
                <div class="ml-workflow-row">
                    <div class="ml-wf-name">Campanhas e RSS</div>
                    <div class="ml-wf-desc">Cruza tags da comunidade com feeds públicos de BleepingComputer, The Hacker News, ESET e Censys para confirmar vínculos de campanha.</div>
                </div>
                <div class="ml-workflow-row">
                    <div class="ml-wf-name">Lab Hex / ASCII em RAM</div>
                    <div class="ml-wf-desc">Abre o .zip do MalwareBazaar (senha infected) ou arquivos enviados localmente apenas em memória, destacando C2s, URLs, comandos e persistência.</div>
                </div>
                <div class="ml-workflow-row">
                    <div class="ml-wf-name">MITRE ATT&amp;CK e SOC</div>
                    <div class="ml-wf-desc">Mapeia táticas ATT&amp;CK e contramedidas D3FEND, gerando downloads prontos em YARA (.yar), Splunk SPL (.spl) e JSON (.json).</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown(
        """
        <div class="ml-footer">
            <div><strong>Josi Analyzer Malware Web</strong> · Inteligência de Ameaças e Detecção</div>
            <div>Análise estática em memória · YARA · Splunk SPL · JSON</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
