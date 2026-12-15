"""AegisTIP Design System & Animated Hero Landing Page (before entering the CTI platform)."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Callable

import streamlit as st

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

GLOBAL_DESIGN_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Space+Grotesk:wght@500;600;700&display=swap');

    :root {
        --bg-obsidian: #060A13;
        --bg-surface: rgba(13, 20, 36, 0.78);
        --bg-surface-strong: rgba(16, 25, 44, 0.94);
        --border-subtle: rgba(148, 163, 184, 0.16);
        --border-cyan: rgba(0, 212, 255, 0.34);
        --cyan: #00D4FF;
        --violet: #8B5CF6;
        --emerald: #10B981;
        --text-main: #F1F5F9;
        --text-muted: #94A3B8;
    }

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }

    .stApp {
        background-color: #060A13;
        background-image:
            radial-gradient(ellipse 80% 50% at 82% -10%, rgba(0, 212, 255, 0.14), transparent 60%),
            radial-gradient(ellipse 65% 45% at 12% 10%, rgba(139, 92, 246, 0.13), transparent 58%),
            radial-gradient(rgba(148, 163, 184, 0.08) 1px, transparent 1px);
        background-size: 100% 100%, 100% 100%, 28px 28px;
        color: var(--text-main);
    }

    /* Cleaner top chrome while keeping sidebar toggle accessible */
    header[data-testid="stHeader"] {
        background: rgba(6, 10, 19, 0.55);
        backdrop-filter: blur(10px);
    }
    footer { visibility: hidden; }

    /* Sidebar glass polish */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, rgba(10, 16, 30, 0.97) 0%, rgba(7, 11, 22, 0.98) 100%);
        border-right: 1px solid rgba(148, 163, 184, 0.14);
    }

    /* Buttons upgrade */
    .stButton > button {
        border-radius: 10px !important;
        font-weight: 600 !important;
        letter-spacing: 0.01em;
        transition: all 0.22s ease !important;
        border: 1px solid rgba(148, 163, 184, 0.24) !important;
        background: rgba(15, 23, 42, 0.85) !important;
        color: #E2E8F0 !important;
    }
    .stButton > button:hover {
        border-color: rgba(0, 212, 255, 0.55) !important;
        box-shadow: 0 0 18px rgba(0, 212, 255, 0.18) !important;
        transform: translateY(-1px);
    }
    .stButton > button[kind="primary"] {
        background: linear-gradient(135deg, #00B4D8 0%, #2563EB 55%, #7C3AED 100%) !important;
        border: 1px solid rgba(56, 189, 248, 0.55) !important;
        color: #FFFFFF !important;
        box-shadow: 0 6px 24px rgba(0, 180, 216, 0.28) !important;
    }
    .stButton > button[kind="primary"]:hover {
        box-shadow: 0 8px 30px rgba(0, 212, 255, 0.44) !important;
        filter: brightness(1.08);
    }

    /* Text input dark glass */
    .stTextInput input {
        background: rgba(9, 14, 26, 0.92) !important;
        border: 1px solid rgba(148, 163, 184, 0.24) !important;
        border-radius: 10px !important;
        color: #F8FAFC !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.9rem !important;
    }
    .stTextInput input:focus {
        border-color: #00D4FF !important;
        box-shadow: 0 0 0 1px rgba(0, 212, 255, 0.45) !important;
    }

    /* Tabs styling */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.45rem;
        background: rgba(11, 17, 30, 0.72);
        border: 1px solid var(--border-subtle);
        border-radius: 12px;
        padding: 0.35rem;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 8px;
        color: #94A3B8;
        font-weight: 600;
        font-size: 0.86rem;
        padding: 0.5rem 0.9rem;
    }
    .stTabs [aria-selected="true"] {
        background: linear-gradient(135deg, rgba(0, 212, 255, 0.18), rgba(124, 58, 237, 0.18)) !important;
        color: #F8FAFC !important;
        border: 1px solid rgba(0, 212, 255, 0.38) !important;
    }

    /* Landing Navbar */
    .aegis-nav {
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.8rem;
        padding: 0.85rem 1.35rem;
        margin-bottom: 1.8rem;
        background: rgba(11, 18, 34, 0.78);
        backdrop-filter: blur(16px);
        border: 1px solid rgba(148, 163, 184, 0.16);
        border-radius: 14px;
        box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
    }
    .aegis-brand {
        display: flex;
        align-items: center;
        gap: 0.7rem;
    }
    .aegis-logo-mark {
        width: 36px;
        height: 36px;
        border-radius: 10px;
        background: linear-gradient(135deg, #00D4FF 0%, #6366F1 60%, #7C3AED 100%);
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 1.1rem;
        box-shadow: 0 0 20px rgba(0, 212, 255, 0.38);
    }
    .aegis-brand-name {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 1.25rem;
        font-weight: 700;
        color: #F8FAFC;
        letter-spacing: -0.02em;
        line-height: 1.1;
    }
    .aegis-brand-sub {
        font-size: 0.72rem;
        color: #94A3B8;
        letter-spacing: 0.06em;
        text-transform: uppercase;
    }
    .nav-pills {
        display: flex;
        align-items: center;
        gap: 0.5rem;
        flex-wrap: wrap;
    }
    .nav-pill {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.73rem;
        color: #CBD5E1;
        background: rgba(15, 23, 42, 0.85);
        border: 1px solid rgba(148, 163, 184, 0.22);
        border-radius: 999px;
        padding: 0.25rem 0.7rem;
    }
    .nav-pill-live {
        color: #34D399;
        border-color: rgba(16, 185, 129, 0.4);
        background: rgba(16, 185, 129, 0.12);
    }

    /* Landing Hero Typography */
    .hero-eyebrow {
        display: inline-flex;
        align-items: center;
        gap: 0.45rem;
        padding: 0.32rem 0.85rem;
        border-radius: 999px;
        background: rgba(0, 212, 255, 0.10);
        border: 1px solid rgba(0, 212, 255, 0.34);
        color: #38BDF8;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.74rem;
        font-weight: 600;
        letter-spacing: 0.06em;
        margin-bottom: 1.1rem;
    }
    .hero-headline {
        font-family: 'Space Grotesk', sans-serif;
        font-size: clamp(2.05rem, 3.3vw, 3.05rem);
        font-weight: 700;
        line-height: 1.12;
        letter-spacing: -0.03em;
        color: #F8FAFC;
        margin: 0 0 1.05rem 0;
    }
    .hero-gradient {
        background: linear-gradient(95deg, #00D4FF 0%, #60A5FA 48%, #A78BFA 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .hero-desc {
        font-size: 1.02rem;
        line-height: 1.65;
        color: #94A3B8;
        margin-bottom: 1.5rem;
        max-width: 560px;
    }
    .hero-metrics {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 0.8rem;
        margin-top: 1.4rem;
        padding-top: 1.25rem;
        border-top: 1px solid rgba(148, 163, 184, 0.14);
    }
    .hero-metric-num {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 1.35rem;
        font-weight: 700;
        color: #F8FAFC;
    }
    .hero-metric-lbl {
        font-size: 0.76rem;
        color: #94A3B8;
        margin-top: 0.1rem;
    }

    /* Cinematic Animated 3-Image Showcase Stage */
    .stage-frame {
        position: relative;
        width: 100%;
        aspect-ratio: 16 / 10;
        border-radius: 18px;
        overflow: hidden;
        border: 1px solid rgba(0, 212, 255, 0.34);
        background: #050811;
        box-shadow:
            0 24px 60px rgba(0, 0, 0, 0.65),
            0 0 42px rgba(0, 212, 255, 0.14),
            inset 0 1px 0 rgba(255, 255, 255, 0.08);
    }
    .stage-slide {
        position: absolute;
        inset: 0;
        opacity: 0;
        transform: scale(1.0);
        animation: aegisCrossfade 15s infinite ease-in-out;
        will-change: opacity, transform;
    }
    .stage-slide img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        display: block;
    }
    .stage-slide.s1 { animation-delay: 0s; }
    .stage-slide.s2 { animation-delay: 5s; }
    .stage-slide.s3 { animation-delay: 10s; }

    @keyframes aegisCrossfade {
        0%   { opacity: 0; transform: scale(1.02); }
        6%   { opacity: 1; transform: scale(1.03); }
        31%  { opacity: 1; transform: scale(1.08); }
        38%  { opacity: 0; transform: scale(1.10); }
        100% { opacity: 0; transform: scale(1.02); }
    }

    /* Subtle dark gradient vignette over image for crisp HUD legibility */
    .stage-vignette {
        position: absolute;
        inset: 0;
        background:
            linear-gradient(180deg, rgba(6, 10, 19, 0.45) 0%, rgba(6, 10, 19, 0.05) 35%, rgba(6, 10, 19, 0.88) 100%);
        pointer-events: none;
        z-index: 2;
    }

    /* Animated scanline accent */
    .stage-scanline {
        position: absolute;
        left: 0;
        right: 0;
        height: 2px;
        background: linear-gradient(90deg, transparent, rgba(0, 212, 255, 0.65), rgba(139, 92, 246, 0.65), transparent);
        opacity: 0.55;
        z-index: 3;
        animation: aegisScan 6s linear infinite;
        pointer-events: none;
    }
    @keyframes aegisScan {
        0% { top: -2%; opacity: 0; }
        12% { opacity: 0.6; }
        88% { opacity: 0.6; }
        100% { top: 102%; opacity: 0; }
    }

    .stage-hud-top {
        position: absolute;
        top: 14px;
        left: 16px;
        right: 16px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        z-index: 4;
    }
    .hud-chip {
        display: inline-flex;
        align-items: center;
        gap: 0.42rem;
        padding: 0.28rem 0.72rem;
        border-radius: 999px;
        background: rgba(6, 10, 19, 0.72);
        backdrop-filter: blur(10px);
        border: 1px solid rgba(148, 163, 184, 0.25);
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.70rem;
        color: #E2E8F0;
    }
    .pulse-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: #10B981;
        box-shadow: 0 0 8px #10B981;
        animation: pulseGlow 1.8s infinite;
    }
    @keyframes pulseGlow {
        0%, 100% { opacity: 1; transform: scale(1); }
        50% { opacity: 0.45; transform: scale(0.8); }
    }

    /* Synchronized animated slide captions */
    .stage-hud-bottom {
        position: absolute;
        left: 16px;
        right: 16px;
        bottom: 14px;
        z-index: 4;
    }
    .stage-caption-wrap {
        position: relative;
        min-height: 54px;
        margin-bottom: 0.6rem;
    }
    .stage-caption {
        position: absolute;
        left: 0;
        right: 0;
        bottom: 0;
        opacity: 0;
        animation: aegisCaptionFade 15s infinite ease-in-out;
    }
    .stage-caption.c1 { animation-delay: 0s; }
    .stage-caption.c2 { animation-delay: 5s; }
    .stage-caption.c3 { animation-delay: 10s; }

    @keyframes aegisCaptionFade {
        0%   { opacity: 0; transform: translateY(6px); }
        6%   { opacity: 1; transform: translateY(0); }
        31%  { opacity: 1; transform: translateY(0); }
        36%  { opacity: 0; transform: translateY(-4px); }
        100% { opacity: 0; }
    }
    .cap-kicker {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.71rem;
        color: #38BDF8;
        letter-spacing: 0.06em;
        text-transform: uppercase;
    }
    .cap-title {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 1.05rem;
        font-weight: 700;
        color: #F8FAFC;
        margin-top: 0.1rem;
    }
    .cap-sub {
        font-size: 0.80rem;
        color: #CBD5E1;
    }

    /* Animated 3-segment progress bar */
    .stage-bars {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 0.45rem;
    }
    .stage-bar-track {
        height: 3px;
        border-radius: 999px;
        background: rgba(148, 163, 184, 0.25);
        overflow: hidden;
    }
    .stage-bar-fill {
        height: 100%;
        width: 0%;
        border-radius: 999px;
        background: linear-gradient(90deg, #00D4FF, #8B5CF6);
        animation: aegisBarFill 15s infinite linear;
    }
    .stage-bar-fill.b1 { animation-delay: 0s; }
    .stage-bar-fill.b2 { animation-delay: 5s; }
    .stage-bar-fill.b3 { animation-delay: 10s; }
    @keyframes aegisBarFill {
        0%   { width: 0%; opacity: 1; }
        33.3% { width: 100%; opacity: 1; }
        34%  { width: 100%; opacity: 0.25; }
        100% { width: 0%; opacity: 0; }
    }

    /* Feature & Pipeline Glass Cards */
    .section-kicker {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.74rem;
        color: #38BDF8;
        letter-spacing: 0.1em;
        text-transform: uppercase;
        margin-bottom: 0.35rem;
    }
    .section-title {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 1.55rem;
        font-weight: 700;
        color: #F8FAFC;
        margin: 0 0 1.1rem 0;
        letter-spacing: -0.02em;
    }
    .step-card {
        background: var(--bg-surface);
        backdrop-filter: blur(12px);
        border: 1px solid var(--border-subtle);
        border-top: 2px solid rgba(0, 212, 255, 0.45);
        border-radius: 14px;
        padding: 1.05rem 1rem;
        height: 100%;
        transition: border-color 0.25s ease, transform 0.25s ease;
    }
    .step-card:hover {
        border-color: rgba(0, 212, 255, 0.5);
        transform: translateY(-3px);
    }
    .step-num {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.72rem;
        font-weight: 700;
        color: #38BDF8;
        letter-spacing: 0.08em;
        margin-bottom: 0.4rem;
    }
    .step-title {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 0.98rem;
        font-weight: 700;
        color: #F8FAFC;
        margin-bottom: 0.4rem;
    }
    .step-desc {
        font-size: 0.82rem;
        line-height: 1.5;
        color: #94A3B8;
    }

    .pillar-card {
        background: linear-gradient(145deg, rgba(15, 23, 42, 0.82), rgba(9, 14, 28, 0.9));
        border: 1px solid rgba(148, 163, 184, 0.16);
        border-radius: 14px;
        padding: 1.15rem 1.2rem;
        height: 100%;
    }
    .pillar-title {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 1rem;
        font-weight: 700;
        color: #F8FAFC;
        margin-bottom: 0.35rem;
    }
    .pillar-text {
        font-size: 0.84rem;
        color: #94A3B8;
        line-height: 1.55;
    }

    /* Workspace Components (reused in main platform) */
    .hero-box {
        background: linear-gradient(135deg, rgba(15, 24, 43, 0.92), rgba(9, 15, 29, 0.95));
        backdrop-filter: blur(14px);
        border: 1px solid rgba(0, 212, 255, 0.26);
        border-left: 4px solid #00D4FF;
        border-radius: 14px;
        padding: 1.05rem 1.35rem;
        margin-bottom: 1rem;
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
    }
    .hero-title {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 1.48rem;
        font-weight: 700;
        color: #F8FAFC;
        margin: 0 0 0.25rem 0;
        letter-spacing: -0.02em;
    }
    .hero-sub {
        color: #94A3B8;
        font-size: 0.90rem;
        margin: 0;
    }
    .badge {
        display: inline-block;
        padding: 0.22rem 0.65rem;
        border-radius: 999px;
        font-size: 0.74rem;
        font-weight: 700;
        letter-spacing: 0.03em;
        margin-right: 0.4rem;
        margin-bottom: 0.25rem;
        vertical-align: middle;
    }
    .badge-success {
        background: rgba(16, 185, 129, 0.18);
        color: #34D399;
        border: 1px solid rgba(52, 211, 153, 0.45);
    }
    .badge-warning {
        background: rgba(245, 158, 11, 0.18);
        color: #FBBF24;
        border: 1px solid rgba(251, 191, 36, 0.45);
    }
    .badge-danger {
        background: rgba(244, 63, 94, 0.18);
        color: #FB7185;
        border: 1px solid rgba(251, 113, 133, 0.45);
    }
    .badge-info {
        background: rgba(0, 212, 255, 0.15);
        color: #38BDF8;
        border: 1px solid rgba(56, 189, 248, 0.45);
    }
    .badge-neutral {
        background: rgba(148, 163, 184, 0.16);
        color: #CBD5E1;
        border: 1px solid rgba(148, 163, 184, 0.35);
    }
    .soc-card {
        background: rgba(13, 21, 38, 0.84);
        backdrop-filter: blur(10px);
        border: 1px solid rgba(148, 163, 184, 0.16);
        border-radius: 12px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.85rem;
    }
    .soc-card-highlight {
        background: rgba(16, 185, 129, 0.08);
        border: 1px solid rgba(52, 211, 153, 0.45);
        border-radius: 12px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .soc-card-warn {
        background: rgba(245, 158, 11, 0.08);
        border: 1px solid rgba(251, 191, 36, 0.45);
        border-radius: 12px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .security-banner {
        background: linear-gradient(90deg, rgba(16, 185, 129, 0.15), rgba(0, 212, 255, 0.12));
        border: 1px solid rgba(52, 211, 153, 0.4);
        border-radius: 10px;
        padding: 0.72rem 1rem;
        color: #A7F3D0;
        font-size: 0.88rem;
        font-weight: 600;
        margin-bottom: 1rem;
    }
    .kpi-card {
        background: rgba(13, 21, 38, 0.88);
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 12px;
        padding: 0.9rem 1rem;
        height: 100%;
    }
    .kpi-label {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.70rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #94A3B8;
        margin-bottom: 0.3rem;
    }
    .kpi-val {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 1.15rem;
        font-weight: 700;
        color: #F8FAFC;
        word-break: break-word;
        margin-bottom: 0.25rem;
    }
    .defang-box {
        font-family: 'JetBrains Mono', monospace;
        background: #050912;
        border: 1px solid rgba(0, 212, 255, 0.35);
        border-radius: 10px;
        padding: 0.7rem 0.95rem;
        color: #38BDF8;
        font-size: 0.94rem;
        word-break: break-all;
    }
    .hex-viewer {
        background: #050811;
        border: 1px solid rgba(56, 189, 248, 0.32);
        border-radius: 12px;
        padding: 0.9rem 1rem;
        font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.79rem;
        line-height: 1.58;
        overflow-x: auto;
        white-space: pre;
        box-shadow: inset 0 2px 14px rgba(0, 0, 0, 0.65);
    }
    .hex-header {
        color: #38BDF8;
        border-bottom: 1px solid rgba(148, 163, 184, 0.22);
        padding-bottom: 0.42rem;
        margin-bottom: 0.48rem;
        font-weight: 700;
        display: flex;
        gap: 1.4rem;
    }
    .hex-row {
        display: flex;
        gap: 1.4rem;
    }
    .hex-row:hover {
        background: rgba(56, 189, 248, 0.07);
    }
    .hex-off {
        color: #64748B;
        min-width: 72px;
        user-select: none;
    }
    .hex-bytes {
        min-width: 390px;
    }
    .hex-ascii {
        color: #E2E8F0;
        border-left: 1px solid rgba(148, 163, 184, 0.2);
        padding-left: 0.9rem;
        letter-spacing: 0.04em;
    }
    .tag-pill {
        display: inline-block;
        background: rgba(56, 189, 248, 0.12);
        color: #7DD3FC;
        border: 1px solid rgba(56, 189, 248, 0.3);
        border-radius: 6px;
        padding: 0.14rem 0.52rem;
        font-size: 0.75rem;
        margin: 0.12rem 0.25rem 0.12rem 0;
        font-family: 'JetBrains Mono', monospace;
    }
    .aegis-footer {
        margin-top: 2.2rem;
        padding-top: 1.1rem;
        border-top: 1px solid rgba(148, 163, 184, 0.14);
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.6rem;
        font-size: 0.78rem;
        color: #64748B;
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
        max-width: 1240px !important;
        padding-top: 1.6rem !important;
        padding-bottom: 2.5rem !important;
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
    """Return HTML for the 3-image animated dark-glassmorphic showcase stage."""
    img1 = _load_image_data_uri("hero_1_threat_mesh.webp")
    img2 = _load_image_data_uri("hero_2_consensus_core.webp")
    img3 = _load_image_data_uri("hero_3_memory_vault.webp")

    return f"""
    <div class="stage-frame">
        <div class="stage-slide s1">
            <img src="{img1}" alt="Threat Intelligence Telemetry Mesh" />
        </div>
        <div class="stage-slide s2">
            <img src="{img2}" alt="Multi-Source Consensus Core" />
        </div>
        <div class="stage-slide s3">
            <img src="{img3}" alt="Isolated In-Memory Forensic Vault" />
        </div>
        <div class="stage-vignette"></div>
        <div class="stage-scanline"></div>

        <div class="stage-hud-top">
            <span class="hud-chip"><span class="pulse-dot"></span> ENGINE ONLINE · HTTPS</span>
            <span class="hud-chip">ZERO DISK WRITE · RAM ONLY</span>
        </div>

        <div class="stage-hud-bottom">
            <div class="stage-caption-wrap">
                <div class="stage-caption c1">
                    <div class="cap-kicker">01 / 03 · INGESTÃO &amp; TELEMETRIA GLOBAL</div>
                    <div class="cap-title">Normalização Automática &amp; Defang Seguro</div>
                    <div class="cap-sub">Classificação instantânea de SHA-256, MD5, Domínios, URLs e IPs com feeds CTI ao vivo.</div>
                </div>
                <div class="stage-caption c2">
                    <div class="cap-kicker">02 / 03 · MOTOR DE CONSENSO MULTI-FONTE</div>
                    <div class="cap-title">Validação por Consenso Comunitário (≥ 3)</div>
                    <div class="cap-sub">Cruzamento paralelo em VirusTotal, ThreatFox, URLhaus, OTX, urlscan.io e baseline NSRL.</div>
                </div>
                <div class="stage-caption c3">
                    <div class="cap-kicker">03 / 03 · ANÁLISE ESTÁTICA ISOLADA</div>
                    <div class="cap-title">Lab Hex/ASCII em RAM &amp; Detecção SOC</div>
                    <div class="cap-sub">Descompactação segura em memória, destaque de C2/persistência e exportação YARA · SPL · JSON.</div>
                </div>
            </div>
            <div class="stage-bars">
                <div class="stage-bar-track"><div class="stage-bar-fill b1"></div></div>
                <div class="stage-bar-track"><div class="stage-bar-fill b2"></div></div>
                <div class="stage-bar-track"><div class="stage-bar-fill b3"></div></div>
            </div>
        </div>
    </div>
    """


def render_landing_page(
    on_enter_platform: Callable[[], None],
    on_enter_phexia_case: Callable[[], None],
) -> None:
    """Render the full executive animated landing page before entering the CTI workbench."""
    st.markdown(LANDING_HIDE_SIDEBAR_CSS, unsafe_allow_html=True)

    # Top Glassmorphic Navbar
    st.markdown(
        """
        <div class="aegis-nav">
            <div class="aegis-brand">
                <div class="aegis-logo-mark">🛡️</div>
                <div>
                    <div class="aegis-brand-name">AegisTIP</div>
                    <div class="aegis-brand-sub">Threat Intelligence &amp; Detection Platform</div>
                </div>
            </div>
            <div class="nav-pills">
                <span class="nav-pill nav-pill-live">● LIVE CTI PIPELINE</span>
                <span class="nav-pill">MITRE ATT&amp;CK + D3FEND</span>
                <span class="nav-pill">YARA · SPL · JSON</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Split Hero: Value Prop + CTAs (Left) | 3-Image Animated Visual Stage (Right)
    left_col, right_col = st.columns([1.05, 1.15], gap="large")

    with left_col:
        st.markdown(
            """
            <div class="hero-eyebrow">⚡ NEXT-GEN CTI TRIAGE WORKBENCH</div>
            <h1 class="hero-headline">
                Transforme IOCs brutos em
                <span class="hero-gradient">detecção acionável</span>
                em segundos.
            </h1>
            <p class="hero-desc">
                Plataforma completa de triagem de <b>Cyber Threat Intelligence</b>: normalize indicadores
                com defang seguro, valide veracidade por consenso multi-fonte, correlacione campanhas
                em feeds RSS públicos, inspecione artefatos em <b>Hex/ASCII 100% em RAM</b> e exporte
                regras prontas para o SOC.
            </p>
            """,
            unsafe_allow_html=True,
        )

        cta1, cta2 = st.columns([1.05, 1.15])
        with cta1:
            st.button(
                "🚀 Acessar Plataforma →",
                type="primary",
                width="stretch",
                key="landing_enter_btn",
                on_click=on_enter_platform,
            )
        with cta2:
            st.button(
                "🧪 Explorar Case Real (Phexia)",
                width="stretch",
                key="landing_demo_btn",
                on_click=on_enter_phexia_case,
            )

        st.markdown(
            """
            <div class="hero-metrics">
                <div>
                    <div class="hero-metric-num">9+ Fontes</div>
                    <div class="hero-metric-lbl">APIs CTI + Zero-Key Live</div>
                </div>
                <div>
                    <div class="hero-metric-num">100% RAM</div>
                    <div class="hero-metric-lbl">Zero escrita · Zero execução</div>
                </div>
                <div>
                    <div class="hero-metric-num">5 Estágios</div>
                    <div class="hero-metric-lbl">Do IOC ao YARA / Splunk</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with right_col:
        st.markdown(build_animated_stage_html(), unsafe_allow_html=True)

    # Pipeline Architecture Section
    st.markdown("<div style='height:2.2rem;'></div>", unsafe_allow_html=True)
    st.markdown(
        """
        <div class="section-kicker">ARQUITETURA DO WORKFLOW</div>
        <h2 class="section-title">Do indicador suspeito à regra de detecção em 5 etapas integradas</h2>
        """,
        unsafe_allow_html=True,
    )

    stages = [
        ("ESTÁGIO 01", "Ingestão & Defang", "Detecção automática via Regex para SHA-256, MD5, SHA-1, Domínio, URL e IPv4, com entropia e defang seguro."),
        ("ESTÁGIO 02", "Consenso (≥ 3)", "Consultas paralelas em VirusTotal, ThreatFox, URLhaus, OTX, urlscan.io, Cymru MHR e baseline NSRL/CIRCL."),
        ("ESTÁGIO 03", "Campanha & RSS", "Correlação automática entre tags da comunidade e feeds públicos (BleepingComputer, THN, ESET e Censys)."),
        ("ESTÁGIO 04", "Lab Hex/ASCII", "Download do MalwareBazaar ou upload de .zip/binários lidos 100% em RAM com destaque de C2s, URLs e shell."),
        ("ESTÁGIO 05", "MITRE & SOC", "Mapeamento automático para MITRE ATT&CK e D3FEND com download imediato de YARA (.yar), Splunk (.spl) e JSON."),
    ]
    stage_cols = st.columns(5, gap="medium")
    for col, (num, title, desc) in zip(stage_cols, stages):
        with col:
            st.markdown(
                f"""
                <div class="step-card">
                    <div class="step-num">{num}</div>
                    <div class="step-title">{title}</div>
                    <div class="step-desc">{desc}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Security & Engineering Pillars
    st.markdown("<div style='height:1.8rem;'></div>", unsafe_allow_html=True)
    p1, p2, p3 = st.columns(3, gap="medium")
    pillars = [
        (
            "🔒 Segurança por Design (RAM-Only)",
            "Amostras do MalwareBazaar ou arquivos enviados no Lab são descriptografados exclusivamente em memória via io.BytesIO com limite rígido de 8 MB — nunca gravados em disco e nunca executados.",
        ),
        (
            "⚡ Funciona Ao Vivo Com ou Sem Chaves",
            "Suporta chaves VirusTotal, abuse.ch e OTX (via Secrets ou sessão efêmera na barra lateral), mas já entrega telemetria ao vivo sem chave via urlscan.io, CIRCL NSRL, Cymru MHR, DoH e RSS públicos.",
        ),
        (
            "📦 Pronto para Compartilhar & Operar",
            "Construído para analistas de CTI, Threat Hunters e engenheiros de detecção exportarem artefatos padronizados (YARA, Splunk SPL e JSON estruturado) de qualquer navegador via HTTPS.",
        ),
    ]
    for col, (ptitle, ptext) in zip((p1, p2, p3), pillars):
        with col:
            st.markdown(
                f"""
                <div class="pillar-card">
                    <div class="pillar-title">{ptitle}</div>
                    <div class="pillar-text">{ptext}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown(
        """
        <div class="aegis-footer">
            <div>🛡️ <b>AegisTIP v2.0</b> · Threat Intelligence &amp; Detection Engineering Platform</div>
            <div>Static RAM Isolation · MITRE ATT&amp;CK · YARA · Splunk SPL · Open JSON</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
