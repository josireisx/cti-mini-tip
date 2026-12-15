"""Aegis Editorial Design System & Animated Visual Landing Page.

Restrained Swiss-editorial aesthetic: matte charcoal surfaces, hairline rules,
authentic architectural/hardware photography, clean typography, zero neon/AI clichés.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Callable

import streamlit as st

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

GLOBAL_DESIGN_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=Inter:wght@400;500;600;700&display=swap');

    :root {
        --bg-canvas: #0B0D10;
        --bg-surface: #12151B;
        --bg-elevated: #171B23;
        --border-hairline: #232833;
        --border-strong: #323948;
        --ink-primary: #F3F4F6;
        --ink-secondary: #9CA3AF;
        --ink-muted: #6B7280;
        --accent-solid: #F3F4F6;
        --accent-ink: #0B0D10;
        --sem-ok: #22C55E;
        --sem-warn: #EAB308;
        --sem-danger: #EF4444;
        --sem-info: #93C5FD;
    }

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Helvetica Neue', sans-serif;
        -webkit-font-smoothing: antialiased;
    }

    .stApp {
        background: var(--bg-canvas);
        color: var(--ink-primary);
    }

    header[data-testid="stHeader"] {
        background: rgba(11, 13, 16, 0.85);
        border-bottom: 1px solid #1B1F27;
    }
    footer { visibility: hidden; }

    section[data-testid="stSidebar"] {
        background: #0E1116;
        border-right: 1px solid var(--border-hairline);
    }

    /* Editorial Buttons — crisp monochrome contrast, zero glow */
    .stButton > button {
        border-radius: 6px !important;
        font-weight: 500 !important;
        font-size: 0.88rem !important;
        letter-spacing: -0.005em;
        transition: background-color 0.16s ease, border-color 0.16s ease, color 0.16s ease !important;
        border: 1px solid var(--border-strong) !important;
        background: var(--bg-surface) !important;
        color: var(--ink-primary) !important;
        padding: 0.48rem 0.95rem !important;
    }
    .stButton > button:hover {
        background: #1C212B !important;
        border-color: #4B5563 !important;
    }
    .stButton > button[kind="primary"] {
        background: var(--accent-solid) !important;
        border: 1px solid var(--accent-solid) !important;
        color: var(--accent-ink) !important;
        font-weight: 600 !important;
    }
    .stButton > button[kind="primary"]:hover {
        background: #E2E5EA !important;
        border-color: #E2E5EA !important;
    }

    /* Inputs */
    .stTextInput input {
        background: #0F1218 !important;
        border: 1px solid var(--border-strong) !important;
        border-radius: 6px !important;
        color: var(--ink-primary) !important;
        font-family: 'IBM Plex Mono', monospace !important;
        font-size: 0.88rem !important;
    }
    .stTextInput input:focus {
        border-color: #D1D5DB !important;
        box-shadow: none !important;
    }

    /* Tabs — clean underline editorial tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.25rem;
        border-bottom: 1px solid var(--border-hairline);
        background: transparent;
        padding: 0;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 0;
        color: var(--ink-secondary);
        font-weight: 500;
        font-size: 0.85rem;
        padding: 0.65rem 1rem;
        border-bottom: 2px solid transparent;
    }
    .stTabs [aria-selected="true"] {
        background: transparent !important;
        color: var(--ink-primary) !important;
        border-bottom: 2px solid #F3F4F6 !important;
        font-weight: 600 !important;
    }

    /* Editorial Top Navigation Bar */
    .ed-nav {
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 1rem;
        padding-bottom: 1.15rem;
        margin-bottom: 2.4rem;
        border-bottom: 1px solid var(--border-hairline);
    }
    .ed-wordmark {
        display: flex;
        align-items: baseline;
        gap: 0.65rem;
    }
    .ed-brand {
        font-size: 1.05rem;
        font-weight: 700;
        letter-spacing: 0.14em;
        text-transform: uppercase;
        color: var(--ink-primary);
    }
    .ed-divider {
        color: #374151;
        font-weight: 400;
    }
    .ed-tagline {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.74rem;
        color: var(--ink-muted);
        letter-spacing: 0.03em;
    }
    .ed-nav-meta {
        display: flex;
        align-items: center;
        gap: 1.25rem;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.74rem;
        color: var(--ink-secondary);
    }
    .ed-status-dot {
        display: inline-block;
        width: 6px;
        height: 6px;
        border-radius: 50%;
        background: var(--sem-ok);
        margin-right: 0.4rem;
        vertical-align: middle;
    }

    /* Landing Hero Typography — Swiss clarity */
    .ed-kicker {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.75rem;
        color: var(--ink-muted);
        letter-spacing: 0.08em;
        text-transform: uppercase;
        margin-bottom: 1rem;
    }
    .ed-headline {
        font-size: clamp(2.15rem, 3.5vw, 3.15rem);
        font-weight: 600;
        line-height: 1.1;
        letter-spacing: -0.035em;
        color: var(--ink-primary);
        margin: 0 0 1.2rem 0;
    }
    .ed-lead {
        font-size: 1.02rem;
        line-height: 1.65;
        color: var(--ink-secondary);
        margin: 0 0 1.8rem 0;
        max-width: 520px;
    }
    .ed-facts {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 1rem;
        margin-top: 2rem;
        padding-top: 1.35rem;
        border-top: 1px solid var(--border-hairline);
    }
    .ed-fact-val {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 1.08rem;
        font-weight: 600;
        color: var(--ink-primary);
    }
    .ed-fact-lbl {
        font-size: 0.78rem;
        color: var(--ink-muted);
        margin-top: 0.2rem;
    }

    /* Editorial Animated Photography Frame (smooth subtle crossfade + slow pan, no neon) */
    .ed-gallery {
        position: relative;
        width: 100%;
        aspect-ratio: 16 / 10;
        border-radius: 8px;
        overflow: hidden;
        border: 1px solid var(--border-hairline);
        background: #0D1015;
    }
    .ed-slide {
        position: absolute;
        inset: 0;
        opacity: 0;
        transform: scale(1.0);
        animation: edCrossfade 18s infinite ease-in-out;
        will-change: opacity, transform;
    }
    .ed-slide img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        display: block;
        filter: contrast(1.04) brightness(0.92);
    }
    .ed-slide.s1 { animation-delay: 0s; }
    .ed-slide.s2 { animation-delay: 6s; }
    .ed-slide.s3 { animation-delay: 12s; }

    @keyframes edCrossfade {
        0%   { opacity: 0; transform: scale(1.01); }
        6%   { opacity: 1; transform: scale(1.02); }
        31%  { opacity: 1; transform: scale(1.06); }
        38%  { opacity: 0; transform: scale(1.07); }
        100% { opacity: 0; transform: scale(1.01); }
    }

    .ed-photo-scrim {
        position: absolute;
        inset: 0;
        background: linear-gradient(180deg, rgba(11, 13, 16, 0.10) 0%, rgba(11, 13, 16, 0.18) 52%, rgba(11, 13, 16, 0.90) 100%);
        pointer-events: none;
        z-index: 2;
    }

    .ed-caption-bar {
        position: absolute;
        left: 20px;
        right: 20px;
        bottom: 16px;
        z-index: 3;
    }
    .ed-caption-stack {
        position: relative;
        min-height: 46px;
        margin-bottom: 0.7rem;
    }
    .ed-caption {
        position: absolute;
        left: 0;
        right: 0;
        bottom: 0;
        opacity: 0;
        animation: edCapFade 18s infinite ease-in-out;
    }
    .ed-caption.c1 { animation-delay: 0s; }
    .ed-caption.c2 { animation-delay: 6s; }
    .ed-caption.c3 { animation-delay: 12s; }

    @keyframes edCapFade {
        0%   { opacity: 0; transform: translateY(4px); }
        6%   { opacity: 1; transform: translateY(0); }
        31%  { opacity: 1; transform: translateY(0); }
        36%  { opacity: 0; transform: translateY(-2px); }
        100% { opacity: 0; }
    }
    .ed-cap-idx {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.70rem;
        color: #9CA3AF;
        letter-spacing: 0.08em;
        text-transform: uppercase;
    }
    .ed-cap-title {
        font-size: 0.95rem;
        font-weight: 600;
        color: #F3F4F6;
        margin-top: 0.15rem;
    }

    /* Restrained 1px monochrome progress hairlines */
    .ed-progress-grid {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 0.5rem;
    }
    .ed-track {
        height: 2px;
        background: rgba(255, 255, 255, 0.16);
        overflow: hidden;
    }
    .ed-fill {
        height: 100%;
        width: 0%;
        background: #F3F4F6;
        animation: edTrackFill 18s infinite linear;
    }
    .ed-fill.b1 { animation-delay: 0s; }
    .ed-fill.b2 { animation-delay: 6s; }
    .ed-fill.b3 { animation-delay: 12s; }
    @keyframes edTrackFill {
        0%    { width: 0%; opacity: 1; }
        33.3% { width: 100%; opacity: 1; }
        34%   { width: 100%; opacity: 0.25; }
        100%  { width: 0%; opacity: 0; }
    }

    /* Editorial Sections */
    .ed-section-head {
        display: flex;
        justify-content: space-between;
        align-items: flex-end;
        flex-wrap: wrap;
        gap: 0.8rem;
        padding-top: 2.2rem;
        margin-top: 2.2rem;
        margin-bottom: 1.4rem;
        border-top: 1px solid var(--border-hairline);
    }
    .ed-section-title {
        font-size: 1.35rem;
        font-weight: 600;
        letter-spacing: -0.02em;
        color: var(--ink-primary);
        margin: 0.25rem 0 0 0;
    }
    .ed-stage-card {
        background: var(--bg-surface);
        border: 1px solid var(--border-hairline);
        border-radius: 6px;
        padding: 1.15rem 1.05rem;
        height: 100%;
    }
    .ed-stage-num {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.72rem;
        color: var(--ink-muted);
        margin-bottom: 0.55rem;
    }
    .ed-stage-title {
        font-size: 0.94rem;
        font-weight: 600;
        color: var(--ink-primary);
        margin-bottom: 0.45rem;
    }
    .ed-stage-desc {
        font-size: 0.82rem;
        line-height: 1.55;
        color: var(--ink-secondary);
    }

    .ed-spec-row {
        background: var(--bg-surface);
        border: 1px solid var(--border-hairline);
        border-radius: 6px;
        padding: 1.15rem 1.25rem;
        height: 100%;
    }
    .ed-spec-label {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.72rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: var(--ink-muted);
        margin-bottom: 0.45rem;
    }
    .ed-spec-title {
        font-size: 0.98rem;
        font-weight: 600;
        color: var(--ink-primary);
        margin-bottom: 0.4rem;
    }
    .ed-spec-body {
        font-size: 0.84rem;
        line-height: 1.58;
        color: var(--ink-secondary);
    }

    /* Workspace Components — Editorial Matte Surfaces */
    .ws-header {
        padding-bottom: 0.95rem;
        margin-bottom: 1.15rem;
        border-bottom: 1px solid var(--border-hairline);
    }
    .ws-title {
        font-size: 1.38rem;
        font-weight: 600;
        letter-spacing: -0.025em;
        color: var(--ink-primary);
        margin: 0 0 0.25rem 0;
    }
    .ws-sub {
        font-size: 0.88rem;
        color: var(--ink-secondary);
        margin: 0;
    }

    .badge {
        display: inline-block;
        padding: 0.18rem 0.58rem;
        border-radius: 4px;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.71rem;
        font-weight: 500;
        letter-spacing: 0.02em;
        margin-right: 0.35rem;
        margin-bottom: 0.2rem;
        vertical-align: middle;
    }
    .badge-success {
        background: rgba(34, 197, 94, 0.12);
        color: #86EFAC;
        border: 1px solid rgba(34, 197, 94, 0.32);
    }
    .badge-warning {
        background: rgba(234, 179, 8, 0.12);
        color: #FDE047;
        border: 1px solid rgba(234, 179, 8, 0.32);
    }
    .badge-danger {
        background: rgba(239, 68, 68, 0.12);
        color: #FCA5A5;
        border: 1px solid rgba(239, 68, 68, 0.35);
    }
    .badge-info {
        background: rgba(147, 197, 253, 0.10);
        color: #BFDBFE;
        border: 1px solid rgba(147, 197, 253, 0.28);
    }
    .badge-neutral {
        background: rgba(156, 163, 175, 0.10);
        color: #D1D5DB;
        border: 1px solid #2D3340;
    }

    .soc-card {
        background: var(--bg-surface);
        border: 1px solid var(--border-hairline);
        border-radius: 6px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.85rem;
    }
    .soc-card-highlight {
        background: #111815;
        border: 1px solid rgba(34, 197, 94, 0.36);
        border-radius: 6px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .soc-card-warn {
        background: #171510;
        border: 1px solid rgba(234, 179, 8, 0.34);
        border-radius: 6px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .security-banner {
        background: #101614;
        border: 1px solid #243830;
        border-left: 3px solid #22C55E;
        border-radius: 4px;
        padding: 0.68rem 1rem;
        color: #D1FAE5;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.80rem;
        margin-bottom: 1rem;
    }
    .kpi-card {
        background: var(--bg-surface);
        border: 1px solid var(--border-hairline);
        border-radius: 6px;
        padding: 0.85rem 1rem;
        height: 100%;
    }
    .kpi-label {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.69rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: var(--ink-muted);
        margin-bottom: 0.35rem;
    }
    .kpi-val {
        font-size: 1.08rem;
        font-weight: 600;
        color: var(--ink-primary);
        word-break: break-word;
        margin-bottom: 0.3rem;
    }
    .defang-box {
        font-family: 'IBM Plex Mono', monospace;
        background: #0D1016;
        border: 1px solid var(--border-strong);
        border-radius: 6px;
        padding: 0.72rem 0.95rem;
        color: #E5E7EB;
        font-size: 0.92rem;
        word-break: break-all;
    }
    .hex-viewer {
        background: #090B0E;
        border: 1px solid var(--border-hairline);
        border-radius: 6px;
        padding: 0.9rem 1rem;
        font-family: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.79rem;
        line-height: 1.6;
        overflow-x: auto;
        white-space: pre;
    }
    .hex-header {
        color: #9CA3AF;
        border-bottom: 1px solid var(--border-hairline);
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
        background: rgba(255, 255, 255, 0.04);
    }
    .hex-off {
        color: #6B7280;
        min-width: 72px;
        user-select: none;
    }
    .hex-bytes {
        min-width: 390px;
    }
    .hex-ascii {
        color: #D1D5DB;
        border-left: 1px solid var(--border-hairline);
        padding-left: 0.9rem;
        letter-spacing: 0.04em;
    }
    .tag-pill {
        display: inline-block;
        background: #171B23;
        color: #D1D5DB;
        border: 1px solid #2A303C;
        border-radius: 4px;
        padding: 0.12rem 0.48rem;
        font-size: 0.74rem;
        margin: 0.12rem 0.25rem 0.12rem 0;
        font-family: 'IBM Plex Mono', monospace;
    }
    .ed-footer {
        margin-top: 2.6rem;
        padding-top: 1.15rem;
        border-top: 1px solid var(--border-hairline);
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.6rem;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.73rem;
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
        padding-top: 1.5rem !important;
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
    """Return HTML for the 3-photo restrained editorial animated gallery."""
    img1 = _load_image_data_uri("editorial_1_desk.webp")
    img2 = _load_image_data_uri("editorial_2_infra.webp")
    img3 = _load_image_data_uri("editorial_3_silicon.webp")

    return f"""
    <div class="ed-gallery">
        <div class="ed-slide s1">
            <img src="{img1}" alt="Estacao de analise de ameacas" />
        </div>
        <div class="ed-slide s2">
            <img src="{img2}" alt="Infraestrutura de correlacao e redes" />
        </div>
        <div class="ed-slide s3">
            <img src="{img3}" alt="Inspecao estatica de baixo nivel em memoria" />
        </div>
        <div class="ed-photo-scrim"></div>

        <div class="ed-caption-bar">
            <div class="ed-caption-stack">
                <div class="ed-caption c1">
                    <div class="ed-cap-idx">01 / 03 — Ingestão e Normalização</div>
                    <div class="ed-cap-title">Classificação automática de IOCs e defang seguro para relatórios</div>
                </div>
                <div class="ed-caption c2">
                    <div class="ed-cap-idx">02 / 03 — Consenso e Campanhas</div>
                    <div class="ed-cap-title">Validação cruzada em múltiplas fontes e feeds públicos de CTI</div>
                </div>
                <div class="ed-caption c3">
                    <div class="ed-cap-idx">03 / 03 — Engenharia de Detecção</div>
                    <div class="ed-cap-title">Leitura Hex/ASCII em memória RAM, MITRE ATT&amp;CK e regras YARA/SPL</div>
                </div>
            </div>
            <div class="ed-progress-grid">
                <div class="ed-track"><div class="ed-fill b1"></div></div>
                <div class="ed-track"><div class="ed-fill b2"></div></div>
                <div class="ed-track"><div class="ed-fill b3"></div></div>
            </div>
        </div>
    </div>
    """


def render_landing_page(
    on_enter_platform: Callable[[], None],
    on_enter_phexia_case: Callable[[], None],
) -> None:
    """Render the editorial animated landing page before entering the CTI workbench."""
    st.markdown(LANDING_HIDE_SIDEBAR_CSS, unsafe_allow_html=True)

    # Editorial Top Navigation
    st.markdown(
        """
        <div class="ed-nav">
            <div class="ed-wordmark">
                <span class="ed-brand">AEGIS</span>
                <span class="ed-divider">/</span>
                <span class="ed-tagline">Threat Intelligence &amp; Detection Workbench</span>
            </div>
            <div class="ed-nav-meta">
                <span><span class="ed-status-dot"></span>Pipeline ativo</span>
                <span>MITRE ATT&amp;CK</span>
                <span>YARA · SPL · JSON</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Split Hero: Clean Swiss Typography (Left) | Editorial Photo Sequence (Right)
    left_col, right_col = st.columns([1.02, 1.18], gap="large")

    with left_col:
        st.markdown(
            """
            <div class="ed-kicker">Plataforma de Triagem CTI</div>
            <h1 class="ed-headline">
                Triagem de ameaças e geração de detecção em um único fluxo.
            </h1>
            <p class="ed-lead">
                Normalização segura de indicadores, validação por consenso entre fontes independentes,
                correlação com feeds públicos de CTI, visualização Hex/ASCII exclusivamente em memória
                e exportação direta de artefatos para o SOC.
            </p>
            """,
            unsafe_allow_html=True,
        )

        cta1, cta2 = st.columns([1, 1.2])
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
                "Estudo de caso: Phexia macOS",
                width="stretch",
                key="landing_demo_btn",
                on_click=on_enter_phexia_case,
            )

        st.markdown(
            """
            <div class="ed-facts">
                <div>
                    <div class="ed-fact-val">9+ fontes</div>
                    <div class="ed-fact-lbl">APIs CTI e consultas sem chave</div>
                </div>
                <div>
                    <div class="ed-fact-val">RAM-only</div>
                    <div class="ed-fact-lbl">Sem gravação em disco ou execução</div>
                </div>
                <div>
                    <div class="ed-fact-val">5 etapas</div>
                    <div class="ed-fact-lbl">Do IOC bruto ao YARA e Splunk</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with right_col:
        st.markdown(build_animated_stage_html(), unsafe_allow_html=True)

    # Workflow Architecture (5 Columns)
    st.markdown(
        """
        <div class="ed-section-head">
            <div>
                <div class="ed-kicker" style="margin-bottom:0;">Fluxo operacional</div>
                <h2 class="ed-section-title">Cinco estágios da ingestão à regra de detecção</h2>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    stages = [
        ("01", "Ingestão e Defang", "Detecção automática via Regex para SHA-256, MD5, SHA-1, Domínio, URL e IPv4, com entropia e defang seguro."),
        ("02", "Consenso (≥ 3)", "Consultas paralelas em VirusTotal, ThreatFox, URLhaus, OTX, urlscan.io, Team Cymru MHR e baseline CIRCL/NSRL."),
        ("03", "Campanha e RSS", "Cruzamento entre tags da comunidade e feeds públicos de CTI (BleepingComputer, THN, ESET e Censys)."),
        ("04", "Lab Hex / ASCII", "Download do MalwareBazaar ou upload de .zip/binários lidos apenas em RAM, com destaque de URLs, C2s e comandos."),
        ("05", "MITRE e SOC", "Mapeamento para MITRE ATT&CK e D3FEND com download imediato de regra YARA (.yar), Splunk (.spl) e JSON."),
    ]
    stage_cols = st.columns(5, gap="medium")
    for col, (num, title, desc) in zip(stage_cols, stages):
        with col:
            st.markdown(
                f"""
                <div class="ed-stage-card">
                    <div class="ed-stage-num">{num}</div>
                    <div class="ed-stage-title">{title}</div>
                    <div class="ed-stage-desc">{desc}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Technical Specifications (3 Columns)
    st.markdown("<div style='height:1.4rem;'></div>", unsafe_allow_html=True)
    p1, p2, p3 = st.columns(3, gap="medium")
    specs = [
        (
            "Isolamento",
            "Análise estática restrita à memória",
            "Arquivos do MalwareBazaar ou enviados no Lab são descompactados exclusivamente via io.BytesIO com limite rígido de 8 MB — sem tocar o disco e sem qualquer execução.",
        ),
        (
            "Telemetria",
            "Operação híbrida com e sem chaves",
            "Integra chaves VirusTotal, abuse.ch e OTX (via Secrets ou sessão temporária), mantendo consultas ao vivo sem chave via urlscan.io, CIRCL NSRL, Cymru MHR, DoH e RSS.",
        ),
        (
            "Entrega SOC",
            "Artefatos padronizados e portáteis",
            "Cada investigação gera insumos prontos para revisão e implantação: assinaturas YARA, queries de correlação Splunk SPL e relatório estruturado em JSON.",
        ),
    ]
    for col, (lbl, title, body) in zip((p1, p2, p3), specs):
        with col:
            st.markdown(
                f"""
                <div class="ed-spec-row">
                    <div class="ed-spec-label">{lbl}</div>
                    <div class="ed-spec-title">{title}</div>
                    <div class="ed-spec-body">{body}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown(
        """
        <div class="ed-footer">
            <div>AEGIS · Threat Intelligence &amp; Detection Workbench</div>
            <div>RAM-Only Analysis · MITRE ATT&amp;CK · YARA · Splunk SPL · JSON</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
