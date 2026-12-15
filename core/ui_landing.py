"""Josi Analyzer Malware Web — Design System & Mercado Livre Delivery Animation.

Audited strictly against Impeccable (SKILL.md + reference/craft-floor.md + operate.md):
- OKLCH palette only; zero pure #000/#fff; neutrals tinted toward brand hue.
- Authentic single human product sans-serif (DM Sans) for all UI; monospace strictly for
  hashes, hex offsets, and code blocks (never as a decorative costume).
- Zero kickers/eyebrows above headings, zero one-sided accent bars on rounded boxes,
  zero identical icon+text card grids, zero card-in-card nesting, zero emoji/unicode glyphs.
- One authored signature motion moment: the Mercado Livre-inspired yellow delivery van
  delivering the hash/IOC analysis across live pipeline checkpoints.
- Styled browser surfaces (selection, caret, scrollbars, focus rings, tabular-nums).
"""

from __future__ import annotations

import base64
import html
from pathlib import Path
from typing import Callable

import streamlit as st

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

# ---------------------------------------------------------------------------
# Hand-authored, consistent 1.75px-stroke inline SVGs (no emojis/unicode icons)
# ---------------------------------------------------------------------------
SVG_LINK_EXT = (
    "<svg width='13' height='13' viewBox='0 0 16 16' fill='none' "
    "stroke='currentColor' stroke-width='1.75' stroke-linecap='round' stroke-linejoin='round' "
    "style='vertical-align:-2px;margin-left:4px;'>"
    "<path d='M6 3h7v7'/><path d='M13 3L6 10'/></svg>"
)

SVG_CHECK_SM = (
    "<svg width='14' height='14' viewBox='0 0 16 16' fill='none' "
    "stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round' "
    "style='vertical-align:-2px;margin-right:5px;'>"
    "<path d='M3 8.5l3.2 3.2L13 4.8'/></svg>"
)

SVG_SHIELD_LOCK = (
    "<svg width='15' height='15' viewBox='0 0 16 16' fill='none' "
    "stroke='currentColor' stroke-width='1.75' stroke-linecap='round' stroke-linejoin='round' "
    "style='vertical-align:-2px;margin-right:6px;flex-shrink:0;'>"
    "<path d='M8 1.8L2.8 4v3.8c0 3.2 2.2 5.7 5.2 6.5 3-.8 5.2-3.3 5.2-6.5V4L8 1.8z'/>"
    "<path d='M6 8.2l1.4 1.4L10.3 6.6'/></svg>"
)

# Signature Mercado Livre-inspired yellow delivery van SVG (driving state + parked badge)
SVG_DELIVERY_TRUCK = """
<svg class="ml-truck-svg" width="96" height="52" viewBox="0 0 96 52" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
    <!-- Speed lines behind cargo box -->
    <line class="ml-wind-1" x1="2" y1="16" x2="13" y2="16" stroke="oklch(28% 0.095 268 / 0.45)" stroke-width="2" stroke-linecap="round"/>
    <line class="ml-wind-2" x1="5" y1="24" x2="14" y2="24" stroke="oklch(59% 0.195 256 / 0.55)" stroke-width="2" stroke-linecap="round"/>
    <line class="ml-wind-3" x1="1" y1="31" x2="11" y2="31" stroke="oklch(28% 0.095 268 / 0.35)" stroke-width="2" stroke-linecap="round"/>

    <g class="ml-truck-chassis">
        <!-- Main cargo box (signature ML yellow) -->
        <rect x="16" y="8" width="46" height="29" rx="4" fill="oklch(92.2% 0.192 98.5)" stroke="oklch(28% 0.095 268)" stroke-width="2"/>
        <!-- Navy lower accent trim -->
        <path d="M17 31H61V34C61 35.6569 59.6569 37 58 37H20C18.3431 37 17 35.6569 17 34V31Z" fill="oklch(28% 0.095 268)"/>
        <!-- Package emblem on cargo side -->
        <rect x="27" y="14" width="16" height="12" rx="2" fill="oklch(99.1% 0.004 95)" stroke="oklch(28% 0.095 268)" stroke-width="1.6"/>
        <path d="M27 18.5H43M35 14V26" stroke="oklch(59% 0.195 256)" stroke-width="1.6"/>
        <!-- Fast stripe -->
        <path d="M47 17H56M49 22H56" stroke="oklch(28% 0.095 268)" stroke-width="1.8" stroke-linecap="round"/>

        <!-- Cab -->
        <path d="M62 15H76.5C78.3 15 79.9 16.0 80.7 17.6L86.4 27.2C86.8 27.9 87 28.7 87 29.5V34C87 35.6569 85.6569 37 84 37H62V15Z" fill="oklch(92.2% 0.192 98.5)" stroke="oklch(28% 0.095 268)" stroke-width="2" stroke-linejoin="round"/>
        <!-- Cab windshield -->
        <path d="M66 18.5H75.6L81.2 27H66V18.5Z" fill="oklch(94.5% 0.032 254)" stroke="oklch(28% 0.095 268)" stroke-width="1.6" stroke-linejoin="round"/>
        <!-- Headlight -->
        <rect x="83" y="30" width="4" height="3.2" rx="1" fill="oklch(99.1% 0.004 95)" stroke="oklch(28% 0.095 268)" stroke-width="1.2"/>
        <!-- Front bumper -->
        <rect x="85" y="34" width="4" height="3" rx="1" fill="oklch(28% 0.095 268)"/>
    </g>

    <!-- Rear wheel -->
    <g class="ml-wheel ml-wheel-rear">
        <circle cx="31" cy="39" r="7" fill="oklch(23.5% 0.028 265)" stroke="oklch(99.1% 0.004 95)" stroke-width="1.6"/>
        <circle cx="31" cy="39" r="2.6" fill="oklch(92.2% 0.192 98.5)"/>
        <line x1="31" y1="33.5" x2="31" y2="44.5" stroke="oklch(75% 0.02 260)" stroke-width="1.2"/>
        <line x1="25.5" y1="39" x2="36.5" y2="39" stroke="oklch(75% 0.02 260)" stroke-width="1.2"/>
    </g>
    <!-- Front wheel -->
    <g class="ml-wheel ml-wheel-front">
        <circle cx="73" cy="39" r="7" fill="oklch(23.5% 0.028 265)" stroke="oklch(99.1% 0.004 95)" stroke-width="1.6"/>
        <circle cx="73" cy="39" r="2.6" fill="oklch(92.2% 0.192 98.5)"/>
        <line x1="73" y1="33.5" x2="73" y2="44.5" stroke="oklch(75% 0.02 260)" stroke-width="1.2"/>
        <line x1="67.5" y1="39" x2="78.5" y2="39" stroke="oklch(75% 0.02 260)" stroke-width="1.2"/>
    </g>
</svg>
"""

SVG_DELIVERY_TRUCK_MINI = """
<svg width="34" height="20" viewBox="0 0 96 52" fill="none" xmlns="http://www.w3.org/2000/svg" style="flex-shrink:0;" aria-hidden="true">
    <rect x="16" y="8" width="46" height="29" rx="4" fill="oklch(92.2% 0.192 98.5)" stroke="oklch(28% 0.095 268)" stroke-width="3"/>
    <path d="M62 15H76.5C78.3 15 79.9 16 80.7 17.6L86.4 27.2C86.8 27.9 87 28.7 87 29.5V34C87 35.7 85.7 37 84 37H62V15Z" fill="oklch(92.2% 0.192 98.5)" stroke="oklch(28% 0.095 268)" stroke-width="3" stroke-linejoin="round"/>
    <path d="M66 19H75.2L80.6 27H66V19Z" fill="oklch(94.5% 0.032 254)" stroke="oklch(28% 0.095 268)" stroke-width="2"/>
    <circle cx="31" cy="39" r="7" fill="oklch(23.5% 0.028 265)"/>
    <circle cx="73" cy="39" r="7" fill="oklch(23.5% 0.028 265)"/>
</svg>
"""


GLOBAL_DESIGN_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:ital,opsz,wght@0,9..40,400;0,9..40,500;0,9..40,600;0,9..40,700;1,9..40,400&family=IBM+Plex+Mono:wght@400;500;600&display=swap');

    :root {
        /* Mercado Livre / Andes OKLCH System (no #000 or #fff) */
        --ml-yellow: oklch(92.2% 0.192 98.5);
        --ml-yellow-border: oklch(84.5% 0.155 96.5);
        --ml-blue: oklch(57.5% 0.198 256.5);
        --ml-blue-hover: oklch(51.5% 0.205 256.5);
        --ml-blue-tint: oklch(95.2% 0.026 254.0);
        --ml-navy: oklch(27.5% 0.092 268.0);
        --ml-navy-on-yellow: oklch(24.0% 0.068 268.0);

        /* Warm brand-tinted neutrals */
        --bg-canvas: oklch(96.0% 0.008 92.0);
        --bg-surface: oklch(99.2% 0.004 95.0);
        --bg-subtle: oklch(93.6% 0.010 92.0);
        --border-line: oklch(88.0% 0.012 90.0);
        --border-strong: oklch(78.5% 0.016 90.0);

        /* Text hierarchy */
        --ink-primary: oklch(23.5% 0.026 265.0);
        --ink-secondary: oklch(43.5% 0.020 262.0);
        --ink-muted: oklch(54.0% 0.016 260.0);

        /* Semantic states */
        --sem-green: oklch(48.5% 0.155 152.0);
        --sem-green-bg: oklch(94.8% 0.036 152.0);
        --sem-green-border: oklch(82.0% 0.085 152.0);
        --sem-amber: oklch(50.5% 0.145 62.0);
        --sem-amber-bg: oklch(95.6% 0.044 82.0);
        --sem-amber-border: oklch(84.0% 0.095 78.0);
        --sem-red: oklch(51.5% 0.200 24.0);
        --sem-red-bg: oklch(95.2% 0.034 22.0);
        --sem-red-border: oklch(84.0% 0.085 22.0);

        /* Dedicated dark forensic terminal (Hex/ASCII & Code only) */
        --term-bg: oklch(17.5% 0.024 264.0);
        --term-border: oklch(27.0% 0.026 264.0);
        --term-ink: oklch(92.0% 0.008 95.0);
    }

    /* Browser surfaces themed from palette (Impeccable craft-floor) */
    ::selection {
        background: oklch(92.2% 0.192 98.5);
        color: oklch(23.5% 0.026 265.0);
    }
    * {
        caret-color: var(--ml-blue);
        scrollbar-color: var(--border-strong) var(--bg-canvas);
        scrollbar-width: thin;
    }

    html, body, [class*="css"] {
        font-family: 'DM Sans', -apple-system, BlinkMacSystemFont, sans-serif;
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

    /* Buttons — crisp Mercado Livre Andes proportions */
    .stButton > button,
    .stDownloadButton > button {
        border-radius: 6px !important;
        font-family: 'DM Sans', sans-serif !important;
        font-weight: 600 !important;
        font-size: 0.875rem !important;
        padding: 0.52rem 1rem !important;
        border: 1px solid var(--border-strong) !important;
        background: var(--bg-surface) !important;
        color: var(--ml-blue) !important;
        box-shadow: 0 1px 2px oklch(23.5% 0.026 265.0 / 0.06) !important;
        transition: background-color 0.15s ease, border-color 0.15s ease, box-shadow 0.15s ease !important;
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

    /* Search-First Input — Real Mercado Livre Search Bar Feel */
    .stTextInput input {
        background: var(--bg-surface) !important;
        border: 1.5px solid var(--border-line) !important;
        border-radius: 6px !important;
        color: var(--ink-primary) !important;
        font-family: 'DM Sans', sans-serif !important;
        font-size: 0.92rem !important;
        padding: 0.62rem 0.95rem !important;
        box-shadow: 0 1px 3px oklch(23.5% 0.026 265.0 / 0.08) !important;
        transition: border-color 0.15s ease, box-shadow 0.15s ease !important;
    }
    .stTextInput input::placeholder {
        color: var(--ink-muted) !important;
    }
    .stTextInput input:focus {
        border-color: var(--ml-blue) !important;
        box-shadow: 0 0 0 3px oklch(57.5% 0.198 256.5 / 0.16) !important;
    }

    /* Navigation Tabs — clean underline, no box clutter */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.25rem;
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        padding: 0.25rem 0.45rem;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 5px;
        color: var(--ink-secondary);
        font-family: 'DM Sans', sans-serif;
        font-weight: 600;
        font-size: 0.875rem;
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

    /* -------------------------------------------------------------------
       Authentic Mercado Livre Top Bar (Clean: Brand + Action, zero chip clutter)
    ------------------------------------------------------------------- */
    .ml-header-bar {
        background: var(--ml-yellow);
        border: 1px solid var(--ml-yellow-border);
        border-radius: 10px;
        padding: 1.05rem 1.4rem;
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
        gap: 0.75rem;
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
        font-size: 0.80rem;
        font-weight: 500;
        color: oklch(30.0% 0.062 268.0);
    }
    .ml-header-right {
        font-size: 0.82rem;
        font-weight: 600;
        color: var(--ml-navy-on-yellow);
    }

    /* -------------------------------------------------------------------
       Landing Page — Clean Human Typography (No kickers, no 5-card AI grids)
    ------------------------------------------------------------------- */
    .ml-landing-h1 {
        font-size: 2.35rem;
        font-weight: 700;
        line-height: 1.14;
        letter-spacing: -0.03em;
        color: var(--ml-navy);
        margin: 0.25rem 0 0.85rem 0;
        max-width: 19ch;
    }
    .ml-landing-copy {
        font-size: 1rem;
        line-height: 1.62;
        color: var(--ink-secondary);
        margin: 0 0 1.35rem 0;
        max-width: 58ch;
    }
    .ml-search-hint {
        font-size: 0.80rem;
        color: var(--ink-muted);
        margin: 0.35rem 0 1.1rem 0;
    }

    /* Editorial Photo Showcase (clean full border, smooth crossfade) */
    .ml-showcase {
        position: relative;
        width: 100%;
        aspect-ratio: 16 / 10;
        border-radius: 10px;
        overflow: hidden;
        background: var(--term-bg);
        border: 1px solid var(--border-line);
        box-shadow: 0 8px 24px oklch(23.5% 0.026 265.0 / 0.12);
    }
    .ml-slide {
        position: absolute;
        inset: 0;
        opacity: 0;
        transform: scale(1.0);
        animation: mlPhotoFade 18s infinite ease-in-out;
        will-change: opacity, transform;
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
        0%   { opacity: 0; transform: scale(1.0); }
        6%   { opacity: 1; transform: scale(1.015); }
        31%  { opacity: 1; transform: scale(1.05); }
        38%  { opacity: 0; transform: scale(1.06); }
        100% { opacity: 0; transform: scale(1.0); }
    }
    .ml-showcase-scrim {
        position: absolute;
        inset: 0;
        background: linear-gradient(180deg, transparent 42%, oklch(17.5% 0.024 264.0 / 0.88) 100%);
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
        min-height: 28px;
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
        0%   { opacity: 0; transform: translateY(4px); }
        6%   { opacity: 1; transform: translateY(0); }
        31%  { opacity: 1; transform: translateY(0); }
        36%  { opacity: 0; }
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

    /* Authentic Asymmetric Workflow Index Table (Replaces AI Card Grids & Bullets!) */
    .ml-divider-space {
        height: 1px;
        background: var(--border-line);
        margin: 2.1rem 0 1.8rem 0;
    }
    .ml-section-h2 {
        font-size: 1.38rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: var(--ml-navy);
        margin: 0 0 0.55rem 0;
    }
    .ml-prose {
        font-size: 0.94rem;
        line-height: 1.65;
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
        grid-template-columns: 195px 1fr;
        gap: 1rem;
        padding: 0.92rem 1.15rem;
        border-bottom: 1px solid var(--border-line);
        align-items: baseline;
    }
    .ml-workflow-row:last-child { border-bottom: none; }
    .ml-wf-name {
        font-size: 0.90rem;
        font-weight: 700;
        color: var(--ml-navy);
    }
    .ml-wf-desc {
        font-size: 0.87rem;
        line-height: 1.52;
        color: var(--ink-secondary);
    }
    @media (max-width: 720px) {
        .ml-workflow-row { grid-template-columns: 1fr; gap: 0.25rem; }
    }

    /* -------------------------------------------------------------------
       ONE AUTHORED MOTION MOMENT: Mercado Livre Delivery Van Animation
    ------------------------------------------------------------------- */
    .ml-delivery-stage {
        background: var(--bg-surface);
        border: 1px solid var(--ml-yellow-border);
        border-radius: 10px;
        padding: 1.1rem 1.35rem 1.15rem 1.35rem;
        margin: 0.85rem 0 1.2rem 0;
        box-shadow: 0 6px 20px oklch(27.5% 0.092 268.0 / 0.09);
        overflow: hidden;
    }
    .ml-delivery-top {
        display: flex;
        justify-content: space-between;
        align-items: baseline;
        flex-wrap: wrap;
        gap: 0.5rem;
        margin-bottom: 0.75rem;
    }
    .ml-delivery-headline {
        font-size: 1rem;
        font-weight: 700;
        color: var(--ml-navy);
    }
    .ml-delivery-ioc {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.80rem;
        color: var(--ink-secondary);
        background: var(--bg-subtle);
        padding: 0.16rem 0.55rem;
        border-radius: 4px;
    }
    .ml-road-wrap {
        position: relative;
        height: 62px;
        background: linear-gradient(180deg, oklch(96.8% 0.030 98.0) 0%, oklch(96.8% 0.030 98.0) 76%, oklch(88.5% 0.015 260.0) 76%, oklch(88.5% 0.015 260.0) 100%);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        overflow: hidden;
        margin-bottom: 0.75rem;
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
        animation: mlRoadScroll 0.55s linear infinite;
    }
    @keyframes mlRoadScroll {
        from { transform: translateX(0); }
        to   { transform: translateX(-36px); }
    }
    .ml-truck-mover {
        position: absolute;
        bottom: 6px;
        left: 0;
        transition: left 0.55s cubic-bezier(0.22, 1, 0.36, 1);
    }
    .ml-truck-chassis {
        animation: mlTruckBounce 0.42s ease-in-out infinite;
        transform-origin: center;
    }
    @keyframes mlTruckBounce {
        0%, 100% { transform: translateY(0px); }
        50%      { transform: translateY(-1.6px); }
    }
    .ml-wheel-rear {
        transform-origin: 31px 39px;
        animation: mlWheelSpin 0.45s linear infinite;
    }
    .ml-wheel-front {
        transform-origin: 73px 39px;
        animation: mlWheelSpin 0.45s linear infinite;
    }
    @keyframes mlWheelSpin {
        from { transform: rotate(0deg); }
        to   { transform: rotate(360deg); }
    }
    .ml-wind-1, .ml-wind-2, .ml-wind-3 {
        animation: mlWindPulse 0.55s ease-in-out infinite;
    }
    .ml-wind-2 { animation-delay: 0.18s; }
    .ml-wind-3 { animation-delay: 0.34s; }
    @keyframes mlWindPulse {
        0%, 100% { opacity: 0.25; transform: translateX(0); }
        50%      { opacity: 0.9;  transform: translateX(-3px); }
    }
    .ml-delivery-track {
        height: 6px;
        background: var(--bg-subtle);
        border-radius: 999px;
        overflow: hidden;
        margin-bottom: 0.5rem;
    }
    .ml-delivery-fill {
        height: 100%;
        background: var(--ml-blue);
        border-radius: 999px;
        transition: width 0.45s cubic-bezier(0.22, 1, 0.36, 1);
    }
    .ml-delivery-step-text {
        font-size: 0.85rem;
        font-weight: 500;
        color: var(--ink-secondary);
        font-variant-numeric: tabular-nums;
    }

    /* Compact Arrival Confirmation Bar (after truck delivers the analysis!) */
    .ml-delivered-bar {
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.65rem;
        background: var(--sem-green-bg);
        border: 1px solid var(--sem-green-border);
        border-radius: 8px;
        padding: 0.60rem 1rem;
        margin: 0.45rem 0 0.95rem 0;
        font-size: 0.85rem;
        color: var(--sem-green);
    }
    .ml-delivered-left {
        display: flex;
        align-items: center;
        gap: 0.65rem;
        font-weight: 600;
    }
    .ml-delivered-time {
        font-variant-numeric: tabular-nums;
        font-weight: 600;
        color: oklch(36.0% 0.095 152.0);
    }

    /* -------------------------------------------------------------------
       Workspace Surfaces (Clean Full Borders, Zero Side Bars, Zero Nesting)
    ------------------------------------------------------------------- */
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
        padding: 0.42rem 0.65rem;
        border-bottom: 1px solid var(--border-line);
        font-size: 0.80rem;
    }
    .sb-row:last-child { border-bottom: none; }
    .sb-key {
        font-weight: 500;
        color: var(--ink-primary);
    }
    .sb-val-ok {
        font-size: 0.75rem;
        font-weight: 600;
        color: var(--sem-green);
        background: var(--sem-green-bg);
        padding: 0.10rem 0.48rem;
        border-radius: 4px;
        font-variant-numeric: tabular-nums;
    }
    .sb-val-muted {
        font-size: 0.75rem;
        font-weight: 500;
        color: var(--ink-secondary);
        background: var(--bg-subtle);
        padding: 0.10rem 0.48rem;
        border-radius: 4px;
        font-variant-numeric: tabular-nums;
    }
    .sb-group-title {
        font-size: 0.78rem;
        font-weight: 700;
        color: var(--ink-secondary);
        margin: 0.85rem 0 0.4rem 0;
    }

    /* Clean Badges (Human UI font, NOT monospace!) */
    .badge {
        display: inline-block;
        padding: 0.18rem 0.58rem;
        border-radius: 4px;
        font-family: 'DM Sans', sans-serif;
        font-size: 0.76rem;
        font-weight: 600;
        margin-right: 0.35rem;
        margin-bottom: 0.2rem;
        vertical-align: middle;
    }
    .badge-success {
        background: var(--sem-green-bg);
        color: var(--sem-green);
        border: 1px solid var(--sem-green-border);
    }
    .badge-warning {
        background: var(--sem-amber-bg);
        color: var(--sem-amber);
        border: 1px solid var(--sem-amber-border);
    }
    .badge-danger {
        background: var(--sem-red-bg);
        color: var(--sem-red);
        border: 1px solid var(--sem-red-border);
    }
    .badge-info {
        background: var(--ml-blue-tint);
        color: var(--ml-navy);
        border: 1px solid oklch(83.0% 0.070 254.0);
    }
    .badge-neutral {
        background: var(--bg-subtle);
        color: var(--ink-secondary);
        border: 1px solid var(--border-line);
    }

    /* Flat Single-Level Content Surfaces (Full border + subtle tint, ZERO one-sided bar) */
    .soc-card {
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.85rem;
        box-shadow: 0 1px 2px oklch(23.5% 0.026 265.0 / 0.04);
    }
    .soc-card-highlight {
        background: var(--sem-green-bg);
        border: 1px solid var(--sem-green-border);
        border-radius: 8px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .soc-card-warn {
        background: var(--sem-amber-bg);
        border: 1px solid var(--sem-amber-border);
        border-radius: 8px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .security-banner {
        display: flex;
        align-items: center;
        background: var(--sem-green-bg);
        border: 1px solid var(--sem-green-border);
        border-radius: 6px;
        padding: 0.65rem 1rem;
        color: oklch(34.0% 0.095 152.0);
        font-size: 0.84rem;
        font-weight: 600;
        margin-bottom: 0.95rem;
    }

    /* Unified Horizontal Summary Strip (Replaces 5 repetitive KPI boxes) */
    .ml-summary-strip {
        display: grid;
        grid-template-columns: repeat(5, 1fr);
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        overflow: hidden;
        margin-bottom: 0.85rem;
        box-shadow: 0 1px 2px oklch(23.5% 0.026 265.0 / 0.05);
    }
    .ml-summary-cell {
        padding: 0.82rem 0.95rem;
        border-right: 1px solid var(--border-line);
    }
    .ml-summary-cell:last-child { border-right: none; }
    .ml-sum-lbl {
        font-size: 0.76rem;
        font-weight: 500;
        color: var(--ink-muted);
        margin-bottom: 0.25rem;
    }
    .ml-sum-val {
        font-size: 1.02rem;
        font-weight: 700;
        color: var(--ml-navy);
        font-variant-numeric: tabular-nums;
        margin-bottom: 0.25rem;
        word-break: break-word;
    }
    @media (max-width: 900px) {
        .ml-summary-strip { grid-template-columns: repeat(2, 1fr); }
    }

    /* Data & Code Surfaces (Monospace used ONLY for real technical data) */
    .defang-box {
        font-family: 'IBM Plex Mono', monospace;
        background: var(--bg-subtle);
        border: 1px solid var(--border-strong);
        border-radius: 6px;
        padding: 0.72rem 0.95rem;
        color: var(--ml-navy);
        font-size: 0.90rem;
        font-weight: 600;
        word-break: break-all;
    }
    .hex-viewer {
        background: var(--term-bg);
        border: 1px solid var(--term-border);
        border-radius: 8px;
        padding: 0.95rem 1.05rem;
        font-family: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.79rem;
        line-height: 1.62;
        overflow-x: auto;
        white-space: pre;
        color: var(--term-ink);
    }
    .hex-header {
        color: var(--ml-yellow);
        border-bottom: 1px solid var(--term-border);
        padding-bottom: 0.42rem;
        margin-bottom: 0.48rem;
        font-weight: 600;
        display: flex;
        gap: 1.4rem;
    }
    .hex-row { display: flex; gap: 1.4rem; }
    .hex-row:hover { background: oklch(99.0% 0.004 95.0 / 0.06); }
    .hex-off { color: oklch(64.0% 0.016 260.0); min-width: 72px; user-select: none; }
    .hex-bytes { min-width: 390px; }
    .hex-ascii { color: var(--term-ink); border-left: 1px solid var(--term-border); padding-left: 0.9rem; letter-spacing: 0.04em; }

    .tag-pill {
        display: inline-block;
        background: var(--bg-subtle);
        color: var(--ink-primary);
        border: 1px solid var(--border-line);
        border-radius: 4px;
        padding: 0.14rem 0.52rem;
        font-size: 0.78rem;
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
        padding: 0.55rem 0.78rem;
        color: var(--ml-blue) !important;
        font-weight: 600;
        font-size: 0.84rem;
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
        font-size: 0.80rem;
        color: var(--ink-muted);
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


def build_delivery_loader_html(progress_pct: int, step_message: str, ioc_preview: str) -> str:
    """Render the signature Mercado Livre-style yellow delivery van driving across the track."""
    pct = max(6, min(92, progress_pct))
    # Map progress percentage to truck horizontal position along the road (4% to 78%)
    truck_left = 4 + int((pct / 100.0) * 74)
    short_ioc = ioc_preview if len(ioc_preview) <= 44 else ioc_preview[:41] + "..."
    return f"""
    <div class="ml-delivery-stage">
        <div class="ml-delivery-top">
            <div class="ml-delivery-headline">Entregando a análise do indicador...</div>
            <div class="ml-delivery-ioc">{html.escape(short_ioc)}</div>
        </div>
        <div class="ml-road-wrap">
            <div class="ml-road-dashes"></div>
            <div class="ml-truck-mover" style="left: {truck_left}%;">
                {SVG_DELIVERY_TRUCK}
            </div>
        </div>
        <div class="ml-delivery-track">
            <div class="ml-delivery-fill" style="width: {pct}%;"></div>
        </div>
        <div class="ml-delivery-step-text">{pct}% — {html.escape(step_message)}</div>
    </div>
    """


def build_delivery_complete_html(elapsed_seconds: float, ioc_defanged: str, consensus_status: str) -> str:
    """Render a subtle arrival confirmation strip after the delivery truck completes the triage."""
    short_ioc = ioc_defanged if len(ioc_defanged) <= 46 else ioc_defanged[:43] + "..."
    return f"""
    <div class="ml-delivered-bar">
        <div class="ml-delivered-left">
            {SVG_DELIVERY_TRUCK_MINI}
            <span>{SVG_CHECK_SM}Análise entregue para <code>{html.escape(short_ioc)}</code> — {html.escape(consensus_status)}</span>
        </div>
        <div class="ml-delivered-time">Entregue em {elapsed_seconds:.1f}s</div>
    </div>
    """


def build_animated_stage_html() -> str:
    """Return HTML for the 3-photo animated editorial showcase."""
    img1 = _load_image_data_uri("editorial_1_desk.webp")
    img2 = _load_image_data_uri("editorial_2_infra.webp")
    img3 = _load_image_data_uri("editorial_3_silicon.webp")

    return f"""
    <div class="ml-showcase">
        <div class="ml-slide s1">
            <img src="{img1}" alt="Estacao de analise de ameacas" />
        </div>
        <div class="ml-slide s2">
            <img src="{img2}" alt="Infraestrutura de correlacao de fontes" />
        </div>
        <div class="ml-slide s3">
            <img src="{img3}" alt="Inspecao estatica em memoria" />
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

    # Clean Top Yellow Bar — Brand left, simple ownership right (zero chip clutter)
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
            <div class="ml-header-right">Por Josi · Acesso público HTTPS</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Split Hero: Search-First Interaction (Left) | Clean Photo Showcase (Right)
    left_col, right_col = st.columns([1.05, 1.10], gap="large")

    with left_col:
        st.markdown(
            """
            <h1 class="ml-landing-h1">
                Consulte um hash ou domínio e receba a triagem pronta para o SOC.
            </h1>
            <p class="ml-landing-copy">
                Normalização com defang seguro, validação por consenso entre fontes independentes,
                correlação de campanhas em feeds públicos, laboratório Hex/ASCII em memória RAM e
                regras prontas em YARA, Splunk SPL e JSON.
            </p>
            """,
            unsafe_allow_html=True,
        )

        # Mercado Livre-style central search input right in the hero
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

    # Asymmetric Editorial Section — Replaces generic 5-card / 3-box AI grids
    st.markdown("<div class='ml-divider-space'></div>", unsafe_allow_html=True)
    desc_col, table_col = st.columns([0.85, 1.45], gap="large")

    with desc_col:
        st.markdown(
            """
            <h2 class="ml-section-h2">Como a análise é entregue</h2>
            <p class="ml-prose">
                Cada indicador percorre cinco etapas integradas sem gravação de binários em disco
                e sem execução de código. Quando chaves de API estão configuradas, a consulta alcança
                histórico completo no VirusTotal, MalwareBazaar, ThreatFox e URLhaus; sem chaves,
                fontes públicas como urlscan.io, CIRCL NSRL, Team Cymru e feeds RSS continuam operando ao vivo.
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
