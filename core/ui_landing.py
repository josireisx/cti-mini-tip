"""Josi Analyzer Malware Web — Design System (Impeccable OKLCH + Nuances Mercado Livre / Andes).

Regras aplicadas (Impeccable):
- Todas as cores em OKLCH com neutros tintados à paleta da marca (sem #000 nem #fff puros).
- Hierarquia clara inspirada na interatividade do Mercado Livre (faixa superior amarela,
  busca em destaque, azul de ação confiável, cards brancos alabastro de nível único).
- Zero emojis, zero listas de bullets padrão de IA, zero degradês neon roxo/ciano,
  zero aninhamento card-dentro-de-card.
- Animações fluidas de entrada (staggered fade-up), galeria fotográfica animada e microinterações táteis.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Callable

import streamlit as st

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

GLOBAL_DESIGN_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap');

    :root {
        /* Brand Palette in OKLCH — Mercado Livre / Andes Nuances */
        --ml-yellow: oklch(92.2% 0.192 98.5);
        --ml-yellow-soft: oklch(95.6% 0.115 98.5);
        --ml-blue: oklch(59.0% 0.195 256.0);
        --ml-blue-hover: oklch(53.0% 0.205 256.0);
        --ml-blue-tint: oklch(94.5% 0.032 254.0);
        --ml-navy: oklch(28.0% 0.095 268.0);

        /* Warm Brand-Tinted Neutrals (no pure #fff or #000) */
        --bg-canvas: oklch(96.2% 0.008 92.0);
        --bg-surface: oklch(99.1% 0.004 95.0);
        --bg-subtle: oklch(93.8% 0.010 92.0);
        --border-line: oklch(88.2% 0.012 90.0);
        --border-strong: oklch(79.5% 0.016 90.0);

        /* High-Contrast Ink */
        --ink-primary: oklch(23.5% 0.028 265.0);
        --ink-secondary: oklch(44.5% 0.022 262.0);
        --ink-muted: oklch(56.0% 0.018 260.0);

        /* Semantic Colors */
        --sem-green: oklch(54.0% 0.165 152.0);
        --sem-green-bg: oklch(94.8% 0.038 152.0);
        --sem-amber: oklch(56.0% 0.155 64.0);
        --sem-amber-bg: oklch(95.5% 0.048 82.0);
        --sem-red: oklch(53.5% 0.205 24.0);
        --sem-red-bg: oklch(95.0% 0.036 22.0);

        /* Forensic Terminal Surface (Hex/ASCII & Code only) */
        --term-bg: oklch(17.5% 0.024 264.0);
        --term-border: oklch(26.5% 0.026 264.0);
        --term-ink: oklch(92.0% 0.008 95.0);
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

    /* Streamlit top bar blended with ML yellow accent */
    header[data-testid="stHeader"] {
        background: var(--ml-yellow);
        border-bottom: 1px solid oklch(85.0% 0.165 96.0);
    }
    footer { visibility: hidden; }

    /* Sidebar — clean Andes light panel */
    section[data-testid="stSidebar"] {
        background: var(--bg-surface);
        border-right: 1px solid var(--border-line);
    }
    section[data-testid="stSidebar"] p,
    section[data-testid="stSidebar"] label,
    section[data-testid="stSidebar"] span {
        color: var(--ink-primary);
    }

    /* Smooth Entrance Keyframes */
    @keyframes mlFadeUp {
        from { opacity: 0; transform: translateY(14px); }
        to   { opacity: 1; transform: translateY(0); }
    }
    @keyframes mlProgressGrow {
        from { transform: scaleX(0); }
        to   { transform: scaleX(1); }
    }

    .anim-up-1 { animation: mlFadeUp 0.48s cubic-bezier(0.22, 1, 0.36, 1) both; }
    .anim-up-2 { animation: mlFadeUp 0.58s cubic-bezier(0.22, 1, 0.36, 1) 0.08s both; }
    .anim-up-3 { animation: mlFadeUp 0.66s cubic-bezier(0.22, 1, 0.36, 1) 0.16s both; }

    /* Andes-Style Buttons */
    .stButton > button,
    .stDownloadButton > button {
        border-radius: 6px !important;
        font-weight: 600 !important;
        font-size: 0.87rem !important;
        letter-spacing: -0.005em;
        padding: 0.52rem 1rem !important;
        border: 1px solid var(--border-strong) !important;
        background: var(--bg-surface) !important;
        color: var(--ml-blue) !important;
        box-shadow: 0 1px 2px oklch(23.5% 0.028 265.0 / 0.06) !important;
        transition: transform 0.16s ease, box-shadow 0.16s ease, background-color 0.16s ease !important;
    }
    .stButton > button:hover,
    .stDownloadButton > button:hover {
        background: var(--ml-blue-tint) !important;
        border-color: var(--ml-blue) !important;
        transform: translateY(-1px);
        box-shadow: 0 4px 12px oklch(28.0% 0.095 268.0 / 0.10) !important;
    }
    .stButton > button[kind="primary"],
    .stDownloadButton > button[kind="primary"] {
        background: var(--ml-blue) !important;
        border: 1px solid var(--ml-blue) !important;
        color: var(--bg-surface) !important;
        box-shadow: 0 2px 8px oklch(59.0% 0.195 256.0 / 0.25) !important;
    }
    .stButton > button[kind="primary"]:hover,
    .stDownloadButton > button[kind="primary"]:hover {
        background: var(--ml-blue-hover) !important;
        border-color: var(--ml-blue-hover) !important;
        box-shadow: 0 6px 16px oklch(53.0% 0.205 256.0 / 0.30) !important;
    }

    /* Search-First Input — Inspired by Mercado Livre's iconic search bar */
    .stTextInput input {
        background: var(--bg-surface) !important;
        border: 1.5px solid var(--border-line) !important;
        border-radius: 6px !important;
        color: var(--ink-primary) !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.88rem !important;
        padding: 0.62rem 0.9rem !important;
        box-shadow: 0 1px 3px oklch(23.5% 0.028 265.0 / 0.08) !important;
        transition: border-color 0.18s ease, box-shadow 0.18s ease !important;
    }
    .stTextInput input::placeholder {
        color: var(--ink-muted) !important;
        font-family: 'Plus Jakarta Sans', sans-serif !important;
    }
    .stTextInput input:focus {
        border-color: var(--ml-blue) !important;
        box-shadow: 0 0 0 3px oklch(59.0% 0.195 256.0 / 0.16) !important;
    }

    /* Andes Navigation Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.2rem;
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        padding: 0.28rem 0.45rem;
        box-shadow: 0 1px 2px oklch(23.5% 0.028 265.0 / 0.05);
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 6px;
        color: var(--ink-secondary);
        font-weight: 600;
        font-size: 0.85rem;
        padding: 0.58rem 0.95rem;
        border-bottom: 2px solid transparent;
        transition: color 0.16s ease, background-color 0.16s ease;
    }
    .stTabs [data-baseweb="tab"]:hover {
        color: var(--ml-navy);
        background: var(--bg-subtle);
    }
    .stTabs [aria-selected="true"] {
        background: var(--ml-blue-tint) !important;
        color: var(--ml-navy) !important;
        border-bottom: 2.5px solid var(--ml-blue) !important;
    }

    /* Signature Mercado Livre Yellow Header Band (Landing & Workspace) */
    .ml-top-band {
        background: linear-gradient(180deg, var(--ml-yellow) 0%, var(--ml-yellow) 72%, var(--bg-canvas) 100%);
        border-radius: 12px;
        padding: 1.2rem 1.5rem 1.65rem 1.5rem;
        margin-bottom: 1.5rem;
        border: 1px solid oklch(87.0% 0.145 96.5);
    }
    .ml-nav-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.85rem;
        padding-bottom: 1rem;
        margin-bottom: 1.4rem;
        border-bottom: 1px solid oklch(28.0% 0.095 268.0 / 0.14);
    }
    .ml-brand-lockup {
        display: flex;
        align-items: center;
        gap: 0.72rem;
    }
    .ml-monogram {
        width: 38px;
        height: 38px;
        border-radius: 8px;
        background: var(--ml-navy);
        color: var(--ml-yellow);
        font-weight: 800;
        font-size: 0.95rem;
        letter-spacing: -0.02em;
        display: flex;
        align-items: center;
        justify-content: center;
        box-shadow: 0 2px 6px oklch(28.0% 0.095 268.0 / 0.22);
    }
    .ml-brand-title {
        font-size: 1.12rem;
        font-weight: 800;
        color: var(--ml-navy);
        letter-spacing: -0.025em;
        line-height: 1.1;
    }
    .ml-brand-sub {
        font-size: 0.74rem;
        font-weight: 600;
        color: oklch(34.0% 0.065 266.0);
    }
    .ml-nav-tags {
        display: flex;
        align-items: center;
        gap: 0.5rem;
        flex-wrap: wrap;
    }
    .ml-nav-chip {
        background: var(--bg-surface);
        color: var(--ml-navy);
        border: 1px solid oklch(28.0% 0.095 268.0 / 0.14);
        border-radius: 999px;
        padding: 0.24rem 0.72rem;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.71rem;
        font-weight: 600;
    }
    .ml-nav-chip-ok {
        background: var(--sem-green-bg);
        color: var(--sem-green);
        border-color: oklch(54.0% 0.165 152.0 / 0.30);
    }

    /* Hero Typography on Warm Yellow Band */
    .ml-hero-kicker {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.73rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.07em;
        color: var(--ml-navy);
        margin-bottom: 0.65rem;
    }
    .ml-hero-h1 {
        font-size: clamp(2.0rem, 3.2vw, 2.85rem);
        font-weight: 800;
        line-height: 1.12;
        letter-spacing: -0.035em;
        color: var(--ml-navy);
        margin: 0 0 0.9rem 0;
    }
    .ml-hero-lead {
        font-size: 0.98rem;
        line-height: 1.62;
        color: oklch(28.0% 0.045 265.0);
        margin: 0 0 1.25rem 0;
        max-width: 540px;
    }

    /* Animated Editorial Showcase Card (Mercado Livre Banner Carousel feel) */
    .ml-carousel {
        position: relative;
        width: 100%;
        aspect-ratio: 16 / 10;
        border-radius: 10px;
        overflow: hidden;
        background: var(--term-bg);
        border: 1px solid oklch(28.0% 0.095 268.0 / 0.18);
        box-shadow: 0 14px 34px oklch(28.0% 0.095 268.0 / 0.16);
    }
    .ml-slide {
        position: absolute;
        inset: 0;
        opacity: 0;
        transform: scale(1.0);
        animation: mlCarouselFade 18s infinite ease-in-out;
        will-change: opacity, transform;
    }
    .ml-slide img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        display: block;
        filter: contrast(1.03) brightness(0.90);
    }
    .ml-slide.s1 { animation-delay: 0s; }
    .ml-slide.s2 { animation-delay: 6s; }
    .ml-slide.s3 { animation-delay: 12s; }

    @keyframes mlCarouselFade {
        0%   { opacity: 0; transform: scale(1.01); }
        6%   { opacity: 1; transform: scale(1.02); }
        31%  { opacity: 1; transform: scale(1.06); }
        38%  { opacity: 0; transform: scale(1.07); }
        100% { opacity: 0; transform: scale(1.01); }
    }

    .ml-carousel-scrim {
        position: absolute;
        inset: 0;
        background: linear-gradient(180deg, oklch(17.5% 0.024 264.0 / 0.08) 0%, oklch(17.5% 0.024 264.0 / 0.22) 50%, oklch(17.5% 0.024 264.0 / 0.92) 100%);
        pointer-events: none;
        z-index: 2;
    }
    .ml-carousel-overlay {
        position: absolute;
        left: 18px;
        right: 18px;
        bottom: 16px;
        z-index: 3;
    }
    .ml-cap-stack {
        position: relative;
        min-height: 48px;
        margin-bottom: 0.65rem;
    }
    .ml-cap {
        position: absolute;
        left: 0;
        right: 0;
        bottom: 0;
        opacity: 0;
        animation: mlCapAnim 18s infinite ease-in-out;
    }
    .ml-cap.c1 { animation-delay: 0s; }
    .ml-cap.c2 { animation-delay: 6s; }
    .ml-cap.c3 { animation-delay: 12s; }
    @keyframes mlCapAnim {
        0%   { opacity: 0; transform: translateY(5px); }
        6%   { opacity: 1; transform: translateY(0); }
        31%  { opacity: 1; transform: translateY(0); }
        36%  { opacity: 0; transform: translateY(-3px); }
        100% { opacity: 0; }
    }
    .ml-cap-step {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.70rem;
        font-weight: 600;
        color: var(--ml-yellow);
        letter-spacing: 0.06em;
        text-transform: uppercase;
    }
    .ml-cap-title {
        font-size: 0.96rem;
        font-weight: 700;
        color: oklch(97.0% 0.006 95.0);
        margin-top: 0.14rem;
    }
    .ml-bars {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 0.45rem;
    }
    .ml-bar-track {
        height: 3px;
        border-radius: 999px;
        background: oklch(97.0% 0.006 95.0 / 0.24);
        overflow: hidden;
    }
    .ml-bar-fill {
        height: 100%;
        width: 0%;
        border-radius: 999px;
        background: var(--ml-yellow);
        animation: mlBarRun 18s infinite linear;
    }
    .ml-bar-fill.b1 { animation-delay: 0s; }
    .ml-bar-fill.b2 { animation-delay: 6s; }
    .ml-bar-fill.b3 { animation-delay: 12s; }
    @keyframes mlBarRun {
        0%    { width: 0%; opacity: 1; }
        33.3% { width: 100%; opacity: 1; }
        34%   { width: 100%; opacity: 0.28; }
        100%  { width: 0%; opacity: 0; }
    }

    /* Quick-Access Andes Cards (Single-level, crisp hover lift, zero card-in-card) */
    .ml-section-title {
        font-size: 1.28rem;
        font-weight: 700;
        color: var(--ml-navy);
        letter-spacing: -0.02em;
        margin: 0.2rem 0 1rem 0;
    }
    .ml-module-card {
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-top: 3px solid var(--ml-yellow);
        border-radius: 8px;
        padding: 1.05rem 1rem;
        height: 100%;
        box-shadow: 0 1px 3px oklch(23.5% 0.028 265.0 / 0.06);
        transition: transform 0.2s ease, box-shadow 0.2s ease, border-top-color 0.2s ease;
    }
    .ml-module-card:hover {
        transform: translateY(-3px);
        border-top-color: var(--ml-blue);
        box-shadow: 0 8px 20px oklch(28.0% 0.095 268.0 / 0.10);
    }
    .ml-module-num {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.72rem;
        font-weight: 600;
        color: var(--ml-blue);
        margin-bottom: 0.42rem;
    }
    .ml-module-title {
        font-size: 0.94rem;
        font-weight: 700;
        color: var(--ml-navy);
        margin-bottom: 0.4rem;
    }
    .ml-module-desc {
        font-size: 0.82rem;
        line-height: 1.54;
        color: var(--ink-secondary);
    }

    /* Clean Horizontal Specification Strip (No AI Bullets!) */
    .ml-spec-band {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        overflow: hidden;
        margin-top: 1.35rem;
        box-shadow: 0 1px 3px oklch(23.5% 0.028 265.0 / 0.05);
    }
    .ml-spec-cell {
        padding: 1.15rem 1.25rem;
        border-right: 1px solid var(--border-line);
    }
    .ml-spec-cell:last-child { border-right: none; }
    .ml-spec-tag {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.70rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: var(--ml-blue);
        margin-bottom: 0.35rem;
    }
    .ml-spec-head {
        font-size: 0.96rem;
        font-weight: 700;
        color: var(--ml-navy);
        margin-bottom: 0.35rem;
    }
    .ml-spec-copy {
        font-size: 0.83rem;
        line-height: 1.55;
        color: var(--ink-secondary);
    }

    /* Workspace Header Band (Compact ML Yellow Header) */
    .ws-ml-header {
        background: var(--ml-yellow);
        border: 1px solid oklch(85.0% 0.165 96.0);
        border-radius: 8px;
        padding: 0.95rem 1.25rem;
        margin-bottom: 1rem;
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.6rem;
    }
    .ws-ml-title {
        font-size: 1.22rem;
        font-weight: 800;
        color: var(--ml-navy);
        letter-spacing: -0.025em;
        margin: 0;
    }
    .ws-ml-sub {
        font-size: 0.83rem;
        font-weight: 500;
        color: oklch(30.0% 0.055 266.0);
        margin: 0.15rem 0 0 0;
    }

    /* Sidebar Structured Status Table (Zero Bullets!) */
    .sb-status-table {
        border: 1px solid var(--border-line);
        border-radius: 6px;
        overflow: hidden;
        background: var(--bg-canvas);
        margin-bottom: 0.65rem;
    }
    .sb-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 0.42rem 0.65rem;
        border-bottom: 1px solid var(--border-line);
        font-size: 0.78rem;
    }
    .sb-row:last-child { border-bottom: none; }
    .sb-key {
        font-weight: 600;
        color: var(--ink-primary);
    }
    .sb-val-ok {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.70rem;
        font-weight: 600;
        color: var(--sem-green);
        background: var(--sem-green-bg);
        padding: 0.12rem 0.45rem;
        border-radius: 4px;
    }
    .sb-val-muted {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.70rem;
        font-weight: 600;
        color: var(--ink-secondary);
        background: var(--bg-subtle);
        padding: 0.12rem 0.45rem;
        border-radius: 4px;
    }

    /* Semantic Badges (OKLCH high contrast on light surfaces) */
    .badge {
        display: inline-block;
        padding: 0.20rem 0.60rem;
        border-radius: 4px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.71rem;
        font-weight: 600;
        letter-spacing: 0.02em;
        margin-right: 0.35rem;
        margin-bottom: 0.2rem;
        vertical-align: middle;
    }
    .badge-success {
        background: var(--sem-green-bg);
        color: var(--sem-green);
        border: 1px solid oklch(54.0% 0.165 152.0 / 0.30);
    }
    .badge-warning {
        background: var(--sem-amber-bg);
        color: var(--sem-amber);
        border: 1px solid oklch(56.0% 0.155 64.0 / 0.30);
    }
    .badge-danger {
        background: var(--sem-red-bg);
        color: var(--sem-red);
        border: 1px solid oklch(53.5% 0.205 24.0 / 0.30);
    }
    .badge-info {
        background: var(--ml-blue-tint);
        color: var(--ml-navy);
        border: 1px solid oklch(59.0% 0.195 256.0 / 0.30);
    }
    .badge-neutral {
        background: var(--bg-subtle);
        color: var(--ink-secondary);
        border: 1px solid var(--border-line);
    }

    /* Flat Andes Content Cards */
    .soc-card {
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.85rem;
        box-shadow: 0 1px 2px oklch(23.5% 0.028 265.0 / 0.05);
        transition: box-shadow 0.18s ease;
    }
    .soc-card:hover {
        box-shadow: 0 4px 12px oklch(28.0% 0.095 268.0 / 0.08);
    }
    .soc-card-highlight {
        background: var(--bg-surface);
        border: 1px solid oklch(54.0% 0.165 152.0 / 0.40);
        border-left: 4px solid var(--sem-green);
        border-radius: 8px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
        box-shadow: 0 1px 3px oklch(23.5% 0.028 265.0 / 0.06);
    }
    .soc-card-warn {
        background: var(--bg-surface);
        border: 1px solid oklch(56.0% 0.155 64.0 / 0.38);
        border-left: 4px solid var(--sem-amber);
        border-radius: 8px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
        box-shadow: 0 1px 3px oklch(23.5% 0.028 265.0 / 0.06);
    }
    .security-banner {
        background: var(--sem-green-bg);
        border: 1px solid oklch(54.0% 0.165 152.0 / 0.35);
        border-left: 4px solid var(--sem-green);
        border-radius: 6px;
        padding: 0.68rem 1rem;
        color: oklch(34.0% 0.105 152.0);
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.79rem;
        font-weight: 600;
        margin-bottom: 0.95rem;
    }
    .kpi-card {
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 8px;
        padding: 0.85rem 1rem;
        height: 100%;
        box-shadow: 0 1px 2px oklch(23.5% 0.028 265.0 / 0.05);
        animation: mlFadeUp 0.42s ease both;
    }
    .kpi-label {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.69rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: var(--ink-muted);
        margin-bottom: 0.3rem;
    }
    .kpi-val {
        font-size: 1.06rem;
        font-weight: 700;
        color: var(--ml-navy);
        word-break: break-word;
        margin-bottom: 0.3rem;
    }
    .defang-box {
        font-family: 'JetBrains Mono', monospace;
        background: var(--bg-subtle);
        border: 1px solid var(--border-strong);
        border-radius: 6px;
        padding: 0.72rem 0.95rem;
        color: var(--ml-navy);
        font-size: 0.92rem;
        font-weight: 600;
        word-break: break-all;
    }

    /* Dedicated Dark Forensic Hex / ASCII Viewer inside Light Page */
    .hex-viewer {
        background: var(--term-bg);
        border: 1px solid var(--term-border);
        border-radius: 8px;
        padding: 0.95rem 1.05rem;
        font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.79rem;
        line-height: 1.62;
        overflow-x: auto;
        white-space: pre;
        color: var(--term-ink);
        box-shadow: 0 4px 16px oklch(17.5% 0.024 264.0 / 0.16);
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
    .hex-row {
        display: flex;
        gap: 1.4rem;
    }
    .hex-row:hover {
        background: oklch(99.0% 0.004 95.0 / 0.06);
    }
    .hex-off {
        color: oklch(64.0% 0.018 260.0);
        min-width: 72px;
        user-select: none;
    }
    .hex-bytes {
        min-width: 390px;
    }
    .hex-ascii {
        color: var(--term-ink);
        border-left: 1px solid var(--term-border);
        padding-left: 0.9rem;
        letter-spacing: 0.04em;
    }

    .tag-pill {
        display: inline-block;
        background: var(--ml-blue-tint);
        color: var(--ml-navy);
        border: 1px solid oklch(59.0% 0.195 256.0 / 0.25);
        border-radius: 4px;
        padding: 0.12rem 0.5rem;
        font-size: 0.74rem;
        font-weight: 500;
        margin: 0.12rem 0.25rem 0.12rem 0;
        font-family: 'JetBrains Mono', monospace;
    }

    .ml-pivot-grid {
        display: grid;
        grid-template-columns: repeat(2, 1fr);
        gap: 0.5rem;
    }
    .ml-pivot-link {
        display: block;
        background: var(--bg-surface);
        border: 1px solid var(--border-line);
        border-radius: 6px;
        padding: 0.55rem 0.75rem;
        color: var(--ml-blue) !important;
        font-weight: 600;
        font-size: 0.83rem;
        text-decoration: none !important;
        transition: background-color 0.15s ease, border-color 0.15s ease;
    }
    .ml-pivot-link:hover {
        background: var(--ml-blue-tint);
        border-color: var(--ml-blue);
    }

    .ml-footer {
        margin-top: 2.2rem;
        padding-top: 1.1rem;
        border-top: 1px solid var(--border-line);
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.6rem;
        font-size: 0.78rem;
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
        max-width: 1220px !important;
        padding-top: 1.2rem !important;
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


def build_animated_stage_html() -> str:
    """Return HTML for the 3-photo animated Mercado Livre-styled showcase carousel."""
    img1 = _load_image_data_uri("editorial_1_desk.webp")
    img2 = _load_image_data_uri("editorial_2_infra.webp")
    img3 = _load_image_data_uri("editorial_3_silicon.webp")

    return f"""
    <div class="ml-carousel anim-up-2">
        <div class="ml-slide s1">
            <img src="{img1}" alt="Estacao de triagem de ameacas" />
        </div>
        <div class="ml-slide s2">
            <img src="{img2}" alt="Correlacao de infraestrutura e feeds de inteligencia" />
        </div>
        <div class="ml-slide s3">
            <img src="{img3}" alt="Inspecao estatica de artefatos em memoria" />
        </div>
        <div class="ml-carousel-scrim"></div>

        <div class="ml-carousel-overlay">
            <div class="ml-cap-stack">
                <div class="ml-cap c1">
                    <div class="ml-cap-step">01 / 03 · Triagem &amp; Defang</div>
                    <div class="ml-cap-title">Identificação imediata de hashes, domínios, URLs e IPs</div>
                </div>
                <div class="ml-cap c2">
                    <div class="ml-cap-step">02 / 03 · Consenso &amp; Campanhas</div>
                    <div class="ml-cap-title">Validação em paralelo com regra de consenso (≥ 3 fontes)</div>
                </div>
                <div class="ml-cap c3">
                    <div class="ml-cap-step">03 / 03 · Lab RAM &amp; Entrega SOC</div>
                    <div class="ml-cap-title">Visualização Hex/ASCII isolada, MITRE ATT&amp;CK e YARA/Splunk</div>
                </div>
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
) -> None:
    """Render the Mercado Livre-inspired interactive landing page for Josi Analyzer Malware Web."""
    st.markdown(LANDING_HIDE_SIDEBAR_CSS, unsafe_allow_html=True)

    # Signature Yellow Top Band + Brand Header
    st.markdown(
        """
        <div class="ml-top-band anim-up-1">
            <div class="ml-nav-row">
                <div class="ml-brand-lockup">
                    <div class="ml-monogram">JA</div>
                    <div>
                        <div class="ml-brand-title">Josi Analyzer Malware Web</div>
                        <div class="ml-brand-sub">Inteligência de Ameaças &amp; Engenharia de Detecção</div>
                    </div>
                </div>
                <div class="ml-nav-tags">
                    <span class="ml-nav-chip ml-nav-chip-ok">Pipeline online</span>
                    <span class="ml-nav-chip">MITRE ATT&amp;CK</span>
                    <span class="ml-nav-chip">YARA · Splunk SPL · JSON</span>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Split Hero: Search-First Entry & CTAs (Left) | Animated Editorial Carousel (Right)
    left_col, right_col = st.columns([1.05, 1.12], gap="large")

    with left_col:
        st.markdown(
            """
            <div class="anim-up-1">
                <div class="ml-hero-kicker">Análise CTI ponta a ponta · por Josi</div>
                <h1 class="ml-hero-h1">
                    Investigue indicadores e gere detecções prontas para o SOC.
                </h1>
                <p class="ml-hero-lead">
                    Cole um hash SHA-256, MD5, domínio ou URL para normalizar com defang seguro,
                    validar consenso entre fontes independentes, cruzar campanhas em feeds públicos,
                    inspecionar binários em Hex/ASCII na memória RAM e exportar YARA, Splunk SPL e JSON.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Mercado Livre-style Search-First Interactive Bar right on the landing page
        s_in, s_btn = st.columns([3.3, 1.35])
        with s_in:
            st.text_input(
                "Pesquisar IOC diretamente",
                key="landing_search_ioc",
                placeholder="Cole um SHA-256, MD5, domínio ou URL e pressione Enter...",
                label_visibility="collapsed",
                on_change=on_search_ioc,
            )
        with s_btn:
            st.button(
                "Analisar agora",
                type="primary",
                width="stretch",
                key="landing_search_btn",
                on_click=on_search_ioc,
            )

        st.markdown("<div style='height:0.35rem;'></div>", unsafe_allow_html=True)
        cta1, cta2 = st.columns([1, 1.3])
        with cta1:
            st.button(
                "Abrir plataforma",
                width="stretch",
                key="landing_enter_btn",
                on_click=on_enter_platform,
            )
        with cta2:
            st.button(
                "Investigar amostra Phexia (macOS)",
                width="stretch",
                key="landing_demo_btn",
                on_click=on_enter_phexia_sample,
            )

    with right_col:
        st.markdown(build_animated_stage_html(), unsafe_allow_html=True)

    # Interactive 5-Stage Quick-Access Cards (Andes Horizontal Shelf)
    st.markdown("<div style='height:1.85rem;'></div>", unsafe_allow_html=True)
    st.markdown(
        "<div class='ml-section-title anim-up-2'>Módulos integrados da investigação</div>",
        unsafe_allow_html=True,
    )

    modules = [
        ("01", "Triagem & Defang", "Classifica SHA-256, MD5, SHA-1, domínio, URL e IPv4 por Regex, calcula entropia e gera versão defanged segura."),
        ("02", "Consenso (≥ 3)", "Consulta em paralelo VirusTotal, ThreatFox, URLhaus, OTX, urlscan.io, Team Cymru MHR e baseline CIRCL/NSRL."),
        ("03", "Campanhas & RSS", "Cruza tags da comunidade com feeds públicos de CTI (BleepingComputer, The Hacker News, ESET e Censys)."),
        ("04", "Lab Hex / ASCII", "Abre amostras do MalwareBazaar ou uploads locais .zip (senha infected) exclusivamente em memória RAM."),
        ("05", "MITRE & SOC", "Mapeia táticas MITRE ATT&CK e contramedidas D3FEND, gerando arquivos prontos em YARA, Splunk SPL e JSON."),
    ]
    mod_cols = st.columns(5, gap="medium")
    for col, (num, title, desc) in zip(mod_cols, modules):
        with col:
            st.markdown(
                f"""
                <div class="ml-module-card anim-up-3">
                    <div class="ml-module-num">ETAPA {num}</div>
                    <div class="ml-module-title">{title}</div>
                    <div class="ml-module-desc">{desc}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Single unified specification band (zero card-in-card nesting, zero AI bullets)
    st.markdown(
        """
        <div class="ml-spec-band anim-up-3">
            <div class="ml-spec-cell">
                <div class="ml-spec-tag">Segurança operacional</div>
                <div class="ml-spec-head">Inspeção estática 100% em memória</div>
                <div class="ml-spec-copy">
                    Todo artefato baixado do MalwareBazaar ou enviado via upload é lido em io.BytesIO com limite de 8 MB — sem gravar no disco e sem executar código.
                </div>
            </div>
            <div class="ml-spec-cell">
                <div class="ml-spec-tag">Cobertura de fontes</div>
                <div class="ml-spec-head">Telemetria ao vivo com ou sem chaves</div>
                <div class="ml-spec-copy">
                    Opera com chaves VirusTotal, abuse.ch e OTX (via Secrets ou sessão temporária) e mantém consultas ao vivo sem chave via urlscan.io, CIRCL NSRL, Cymru e DoH.
                </div>
            </div>
            <div class="ml-spec-cell">
                <div class="ml-spec-tag">Saída acionável</div>
                <div class="ml-spec-head">Pronto para compartilhar e aplicar</div>
                <div class="ml-spec-copy">
                    Cada investigação produz regras YARA, queries de correlação Splunk SPL e relatório JSON estruturado disponíveis para cópia imediata ou download.
                </div>
            </div>
        </div>
        <div class="ml-footer">
            <div><b>Josi Analyzer Malware Web</b> · Plataforma de Inteligência de Ameaças e Detecção</div>
            <div>Análise em RAM · MITRE ATT&amp;CK · YARA · Splunk SPL · JSON</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
