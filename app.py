"""CTI Mini-TIP — Pipeline Interativo de Triagem de CTI (Cases 1 a 5).

Aplicação web pronta para deploy em HTTPS público (Streamlit Community Cloud / Render),
sem dependência de localhost, com suporte a APIs reais + Modo Demonstração à prova de falhas.
"""

from __future__ import annotations

import html
import streamlit as st

from core.case1_ioc import IOCProfile, classify_and_normalize_ioc
from core.case2_consensus import CONSENSUS_THRESHOLD, ConsensusResult, evaluate_consensus
from core.case3_campaign import CampaignCorrelationResult, correlate_campaigns
from core.case4_hex_lab import (
    CATEGORY_COLORS,
    ArtifactLabResult,
    fetch_recent_malwarebazaar_samples,
    inspect_artifact_in_memory,
    inspect_uploaded_bytes_in_memory,
    render_hex_ascii_html,
)
from core.case5_soc_outputs import SOCArtifactsResult, generate_soc_artifacts
from core.config import AppSecrets, load_secrets
from core.demo_data import (
    PHEXIA_DOMAIN,
    PHEXIA_MD5,
    PHEXIA_SHA256,
    PHEXIA_TELEGRAM_URL,
)

# ---------------------------------------------------------------------------
# Page Config & Custom Dark SOC/CTI CSS
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="CTI Mini-TIP | Pipeline de Triagem em 5 Cases",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
    /* Global SOC dark polish */
    .stApp {
        background: radial-gradient(circle at top right, #111D35 0%, #0B111E 45%, #080C16 100%);
    }
    .hero-box {
        background: linear-gradient(135deg, rgba(19, 28, 46, 0.96), rgba(11, 20, 38, 0.96));
        border: 1px solid rgba(0, 212, 255, 0.25);
        border-left: 4px solid #00D4FF;
        border-radius: 12px;
        padding: 1.1rem 1.4rem;
        margin-bottom: 1rem;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
    }
    .hero-title {
        font-size: 1.55rem;
        font-weight: 700;
        color: #F1F5F9;
        margin: 0 0 0.25rem 0;
        letter-spacing: -0.01em;
    }
    .hero-sub {
        color: #94A3B8;
        font-size: 0.92rem;
        margin: 0;
    }
    .badge {
        display: inline-block;
        padding: 0.22rem 0.65rem;
        border-radius: 999px;
        font-size: 0.76rem;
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
        background: rgba(19, 28, 46, 0.85);
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 10px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.85rem;
    }
    .soc-card-highlight {
        background: rgba(16, 185, 129, 0.08);
        border: 1px solid rgba(52, 211, 153, 0.45);
        border-radius: 10px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .soc-card-warn {
        background: rgba(245, 158, 11, 0.08);
        border: 1px solid rgba(251, 191, 36, 0.45);
        border-radius: 10px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .security-banner {
        background: linear-gradient(90deg, rgba(16, 185, 129, 0.15), rgba(0, 212, 255, 0.12));
        border: 1px solid rgba(52, 211, 153, 0.4);
        border-radius: 8px;
        padding: 0.7rem 1rem;
        color: #A7F3D0;
        font-size: 0.88rem;
        font-weight: 600;
        margin-bottom: 1rem;
    }
    .kpi-card {
        background: rgba(19, 28, 46, 0.9);
        border: 1px solid rgba(148, 163, 184, 0.2);
        border-radius: 10px;
        padding: 0.85rem 1rem;
        height: 100%;
    }
    .kpi-label {
        font-size: 0.74rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #94A3B8;
        margin-bottom: 0.3rem;
    }
    .kpi-val {
        font-size: 1.15rem;
        font-weight: 700;
        color: #F8FAFC;
        word-break: break-word;
    }
    .defang-box {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        background: #070B14;
        border: 1px solid rgba(0, 212, 255, 0.35);
        border-radius: 8px;
        padding: 0.65rem 0.9rem;
        color: #38BDF8;
        font-size: 0.95rem;
        word-break: break-all;
    }
    /* Hex / ASCII Viewer */
    .hex-viewer {
        background: #060A12;
        border: 1px solid rgba(56, 189, 248, 0.3);
        border-radius: 10px;
        padding: 0.85rem 1rem;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Courier New", monospace;
        font-size: 0.80rem;
        line-height: 1.55;
        overflow-x: auto;
        white-space: pre;
    }
    .hex-header {
        color: #38BDF8;
        border-bottom: 1px solid rgba(148, 163, 184, 0.22);
        padding-bottom: 0.4rem;
        margin-bottom: 0.45rem;
        font-weight: 700;
        display: flex;
        gap: 1.4rem;
    }
    .hex-row {
        display: flex;
        gap: 1.4rem;
    }
    .hex-row:hover {
        background: rgba(56, 189, 248, 0.06);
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
        padding: 0.12rem 0.5rem;
        font-size: 0.76rem;
        margin: 0.12rem 0.25rem 0.12rem 0;
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _mode_badge_html(mode_text: str) -> str:
    upper = mode_text.upper()
    if "AO VIVO" in upper and "DEMO" not in upper and "HÍBRIDO" not in upper:
        return f"<span class='badge badge-success'>🟢 {html.escape(mode_text)}</span>"
    if "HÍBRIDO" in upper:
        return f"<span class='badge badge-info'>🔵 {html.escape(mode_text)}</span>"
    if "DEMO" in upper or "FALLBACK" in upper:
        return f"<span class='badge badge-warning'>🟡 {html.escape(mode_text)}</span>"
    return f"<span class='badge badge-neutral'>⚪ {html.escape(mode_text)}</span>"


def _run_full_pipeline(raw_ioc: str, force_demo: bool, secrets: AppSecrets) -> dict:
    """Execute Cases 1 through 5 sequentially and return the structured triage state."""
    ioc: IOCProfile = classify_and_normalize_ioc(raw_ioc)
    if not ioc.is_valid:
        return {"valid": False, "ioc": ioc}

    consensus: ConsensusResult = evaluate_consensus(ioc, secrets, force_demo=force_demo)
    lab: ArtifactLabResult = inspect_artifact_in_memory(ioc, secrets, force_demo=force_demo)

    # Pass Case 4 extracted strings to Case 3 to boost RSS/campaign correlation!
    extracted_tokens = [h.value for h in lab.suspicious_strings[:15]]
    campaign: CampaignCorrelationResult = correlate_campaigns(
        ioc=ioc,
        consensus=consensus,
        timeout=secrets.http_timeout,
        force_demo=force_demo,
        extra_strings=extracted_tokens,
    )
    soc: SOCArtifactsResult = generate_soc_artifacts(ioc, consensus, campaign, lab)

    return {
        "valid": True,
        "ioc": ioc,
        "consensus": consensus,
        "campaign": campaign,
        "lab": lab,
        "soc": soc,
        "force_demo": force_demo,
    }


def _init_session_state() -> None:
    if "ioc_input" not in st.session_state:
        st.session_state["ioc_input"] = ""
    if "pipeline_result" not in st.session_state:
        st.session_state["pipeline_result"] = None
    if "hex_offset" not in st.session_state:
        st.session_state["hex_offset"] = 0
    if "pending_run_ioc" not in st.session_state:
        st.session_state["pending_run_ioc"] = None
    if "session_vt_key" not in st.session_state:
        st.session_state["session_vt_key"] = ""
    if "session_abusech_key" not in st.session_state:
        st.session_state["session_abusech_key"] = ""
    if "session_otx_key" not in st.session_state:
        st.session_state["session_otx_key"] = ""


def _queue_preset_ioc(value: str) -> None:
    """Callback executed before widgets instantiate, avoiding session_state mutation errors."""
    st.session_state["ioc_input"] = value
    st.session_state["hex_offset"] = 0
    st.session_state["pending_run_ioc"] = value


def _queue_enter_submit() -> None:
    """Run pipeline automatically when user pastes an IOC and presses Enter."""
    val = st.session_state.get("ioc_input", "").strip()
    if val:
        st.session_state["hex_offset"] = 0
        st.session_state["pending_run_ioc"] = val


_init_session_state()
secrets = load_secrets(
    vt_override=st.session_state["session_vt_key"],
    abusech_override=st.session_state["session_abusech_key"],
    otx_override=st.session_state["session_otx_key"],
)


# ---------------------------------------------------------------------------
# Sidebar — Controls, API Status, Quick Presets & Stepper
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("### 🛡️ Painel de Controle CTI")
    mode_choice = st.radio(
        "Modo de Execução",
        options=[
            "Híbrido (Ao Vivo + Fallback Auto)",
            "Demonstração (Offline / Sem APIs)",
        ],
        index=0,
        help=(
            "No modo Híbrido, a ferramenta consulta APIs reais e feeds RSS ao vivo. "
            "Se alguma chave não estiver configurada ou a API falhar, ativa o fallback "
            "de demonstração automaticamente."
        ),
    )
    force_demo = mode_choice.startswith("Demonstração")

    st.markdown("---")
    st.markdown("#### 🔑 Status das Integrações")
    st.markdown(
        f"- **VirusTotal v3:** {'🟢 Ativa' if secrets.has_vt else '🟡 Sem chave'}\n"
        f"- **abuse.ch (API Completa):** {'🟢 Ativa' if secrets.has_abusech else '🟡 Feeds Recentes (48h)'}\n"
        f"- **AlienVault OTX:** {'🟢 Chave ativa' if secrets.has_otx else '🟢 Pública (Sem chave)'}\n"
        f"- **urlscan · CIRCL · Cymru · DoH:** {'🟡 Pausado (Demo)' if force_demo else '🟢 Ao Vivo (Sem chave)'}\n"
        f"- **Feeds RSS CTI:** {'🟡 Pausado (Demo)' if force_demo else '🟢 Públicos (Sem chave)'}"
    )

    with st.expander("🔐 Inserir Chaves na Sessão (Opcional)", expanded=False):
        st.caption(
            "Opcional: cole suas chaves gratuitas para consultas históricas em **qualquer hash/IOC**. "
            "Ficam apenas na memória desta sessão."
        )
        st.text_input("VT_API_KEY (VirusTotal)", key="session_vt_key", type="password", placeholder="Chave VirusTotal v3")
        st.text_input("ABUSECH_AUTH_KEY (auth.abuse.ch)", key="session_abusech_key", type="password", placeholder="ThreatFox / URLhaus / MalwareBazaar")
        st.text_input("OTX_API_KEY (AlienVault OTX)", key="session_otx_key", type="password", placeholder="Chave OTX (opcional)")
        secrets = load_secrets(
            vt_override=st.session_state["session_vt_key"],
            abusech_override=st.session_state["session_abusech_key"],
            otx_override=st.session_state["session_otx_key"],
        )

    st.markdown("---")
    st.markdown("#### ⚡ Atalhos de Teste (IOCs Reais)")
    st.button(
        "🚀 Carregar Case Real (Phexia macOS)",
        width="stretch",
        type="primary",
        on_click=_queue_preset_ioc,
        args=(PHEXIA_SHA256,),
    )

    col_p1, col_p2 = st.columns(2)
    with col_p1:
        st.button("MD5 Phexia", width="stretch", on_click=_queue_preset_ioc, args=(PHEXIA_MD5,))
    with col_p2:
        st.button("Domínio C2", width="stretch", on_click=_queue_preset_ioc, args=(PHEXIA_DOMAIN,))

    col_p3, col_p4 = st.columns(2)
    with col_p3:
        st.button(
            "URL Dead Drop",
            width="stretch",
            on_click=_queue_preset_ioc,
            args=(PHEXIA_TELEGRAM_URL,),
        )
    with col_p4:
        st.button(
            "Hash EICAR (Teste)",
            width="stretch",
            on_click=_queue_preset_ioc,
            args=("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",),
        )

    if secrets.has_abusech and not force_demo:
        with st.expander("📡 Amostras Reais Recentes (MalwareBazaar Ao Vivo)", expanded=False):
            if st.button("🔄 Buscar hashes reais de hoje", width="stretch"):
                with st.spinner("Consultando amostras recentes no MalwareBazaar..."):
                    st.session_state["mb_recent_samples"] = fetch_recent_malwarebazaar_samples(secrets, limit=6)
            recent_list = st.session_state.get("mb_recent_samples") or []
            if recent_list:
                for item in recent_list:
                    label = f"{item['signature']} ({item['file_type']}) · {item['sha256'][:10]}..."
                    st.button(
                        label,
                        key=f"mb_pick_{item['sha256']}",
                        width="stretch",
                        on_click=_queue_preset_ioc,
                        args=(item["sha256"],),
                    )
            else:
                st.caption("Clique acima para listar hashes reais submetidos hoje no MalwareBazaar e testar todos os 5 Cases ao vivo.")

    # Pipeline Checklist
    res_sidebar = st.session_state.get("pipeline_result")
    st.markdown("---")
    st.markdown("#### 📋 Progresso do Pipeline")
    if res_sidebar and res_sidebar.get("valid"):
        c2: ConsensusResult = res_sidebar["consensus"]
        c3: CampaignCorrelationResult = res_sidebar["campaign"]
        c4: ArtifactLabResult = res_sidebar["lab"]
        c5: SOCArtifactsResult = res_sidebar["soc"]
        st.markdown(
            f"✅ **Case 1:** {res_sidebar['ioc'].ioc_type} normalizado\n\n"
            f"{'✅' if c2.confirmed_sources >= CONSENSUS_THRESHOLD else '⚠️'} **Case 2:** {c2.confirmed_sources}/{c2.total_sources_checked} fontes\n\n"
            f"{'✅' if c3.correlated else '⚠️'} **Case 3:** {len(c3.campaigns)} campanha(s)\n\n"
            f"{'✅' if c4.available else 'ℹ️'} **Case 4:** {len(c4.suspicious_strings)} string(s) em RAM\n\n"
            f"✅ **Case 5:** {len(c5.techniques)} TTPs + YARA/SPL/JSON"
        )
    else:
        st.caption("Aguardando ingestão de um IOC para iniciar os 5 Cases.")


# ---------------------------------------------------------------------------
# Hero Header & IOC Input Bar
# ---------------------------------------------------------------------------
st.markdown(
    """
    <div class="hero-box">
        <div class="hero-title">🛡️ CTI Mini-TIP — Pipeline de Triagem & Engenharia de Detecção</div>
        <p class="hero-sub">
            Fluxo ponta a ponta em 5 Cases: <b>Ingestão/Defang</b> → <b>Consenso da Comunidade (≥ 3)</b> →
            <b>Correlação de Campanha (RSS + Comunidade)</b> → <b>Lab Seguro Hex/ASCII em Memória</b> →
            <b>MITRE ATT&amp;CK &amp; Insumos SOC (YARA / Splunk SPL / JSON)</b>.
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

in_col, btn_run_col, btn_demo_col = st.columns([4.6, 1.7, 2.2])
with in_col:
    user_ioc = st.text_input(
        "Cole um IOC (SHA-256, MD5, Domínio ou URL — defanged ou normal):",
        key="ioc_input",
        placeholder="Cole qualquer SHA-256, MD5, Domínio ou URL e aperte Enter (ex.: kys[.]li)",
        label_visibility="collapsed",
        on_change=_queue_enter_submit,
    )
with btn_run_col:
    run_clicked = st.button("🔍 Analisar IOC", width="stretch", type="primary")
with btn_demo_col:
    st.button(
        "🧪 Carregar Case Real (Phexia macOS)",
        width="stretch",
        on_click=_queue_preset_ioc,
        args=(PHEXIA_SHA256,),
    )

pending_ioc = st.session_state.pop("pending_run_ioc", None)
if pending_ioc:
    with st.spinner("Executando pipeline completo (Cases 1–5)..."):
        st.session_state["pipeline_result"] = _run_full_pipeline(pending_ioc, force_demo, secrets)
elif run_clicked:
    st.session_state["hex_offset"] = 0
    with st.spinner("Consultando fontes em paralelo, feeds RSS e executando análise estática em memória..."):
        st.session_state["pipeline_result"] = _run_full_pipeline(user_ioc, force_demo, secrets)


# ---------------------------------------------------------------------------
# Empty State (Welcome Guide)
# ---------------------------------------------------------------------------
result = st.session_state.get("pipeline_result")

if result is None:
    st.info(
        "👆 Cole qualquer **SHA-256, MD5, Domínio ou URL** acima ou clique em "
        "**🧪 Carregar Case Real (Phexia macOS)** para percorrer os 5 Cases imediatamente."
    )
    c1, c2, c3, c4, c5 = st.columns(5)
    cards = [
        ("Case 1", "Ingestão & Defang", "Classificação automática por Regex (SHA-256, MD5, Domínio, URL) com defang seguro."),
        ("Case 2", "Consenso ≥ 3", "Consulta paralela VT, ThreatFox, URLhaus e OTX. Regra ≥ 3 ativa selo VALIDADO."),
        ("Case 3", "Campanha + RSS", "Lê BleepingComputer, THN, ESET e Censys via feedparser e cruza com tags."),
        ("Case 4", "Lab Hex/ASCII", "MalwareBazaar .zip (infected) aberto só em RAM, com destaque de strings suspeitas."),
        ("Case 5", "MITRE & SOC", "Mapeamento ATT&CK automático + geração e download de YARA, Splunk SPL e JSON."),
    ]
    for col, (tag, title, desc) in zip((c1, c2, c3, c4, c5), cards):
        with col:
            st.markdown(
                f"<div class='soc-card'><span class='badge badge-info'>{tag}</span>"
                f"<div style='font-weight:700;color:#F1F5F9;margin:0.35rem 0;'>{title}</div>"
                f"<div style='font-size:0.83rem;color:#94A3B8;'>{desc}</div></div>",
                unsafe_allow_html=True,
            )
    st.stop()

if not result.get("valid"):
    bad_ioc: IOCProfile = result["ioc"]
    st.error(f"**Case 1 — Entrada inválida:** {bad_ioc.validation_message}")
    st.stop()


# ---------------------------------------------------------------------------
# Executive Summary KPI Strip
# ---------------------------------------------------------------------------
ioc: IOCProfile = result["ioc"]
consensus: ConsensusResult = result["consensus"]
campaign: CampaignCorrelationResult = result["campaign"]
lab: ArtifactLabResult = result["lab"]
soc: SOCArtifactsResult = result["soc"]

consensus_badge_cls = {
    "success": "badge-success",
    "warning": "badge-warning",
    "info": "badge-info",
    "neutral": "badge-neutral",
}.get(consensus.badge_level, "badge-neutral")

k1, k2, k3, k4, k5 = st.columns(5)
with k1:
    st.markdown(
        f"<div class='kpi-card'><div class='kpi-label'>Case 1 · Tipo de IOC</div>"
        f"<div class='kpi-val'>{html.escape(ioc.ioc_type)}</div>"
        f"<span class='badge badge-info'>{html.escape(ioc.tlp)}</span></div>",
        unsafe_allow_html=True,
    )
with k2:
    st.markdown(
        f"<div class='kpi-card'><div class='kpi-label'>Case 2 · Consenso (≥ {consensus.threshold})</div>"
        f"<div class='kpi-val'>{consensus.confirmed_sources} / {consensus.total_sources_checked} fontes</div>"
        f"<span class='badge {consensus_badge_cls}'>{html.escape(consensus.status)}</span></div>",
        unsafe_allow_html=True,
    )
with k3:
    camp_short = campaign.primary_campaign if len(campaign.primary_campaign) <= 34 else campaign.primary_campaign[:31] + "..."
    st.markdown(
        f"<div class='kpi-card'><div class='kpi-label'>Case 3 · Campanha</div>"
        f"<div class='kpi-val' style='font-size:0.98rem;'>{html.escape(camp_short)}</div>"
        f"{_mode_badge_html(campaign.data_mode)}</div>",
        unsafe_allow_html=True,
    )
with k4:
    st.markdown(
        f"<div class='kpi-card'><div class='kpi-label'>Case 4 · Lab em Memória</div>"
        f"<div class='kpi-val'>{len(lab.suspicious_strings)} strings suspeitas</div>"
        f"<span class='badge badge-success'>🔒 RAM ONLY</span></div>",
        unsafe_allow_html=True,
    )
with k5:
    st.markdown(
        f"<div class='kpi-card'><div class='kpi-label'>Case 5 · MITRE ATT&amp;CK</div>"
        f"<div class='kpi-val'>{len(soc.techniques)} técnicas</div>"
        f"<span class='badge badge-info'>YARA · SPL · JSON</span></div>",
        unsafe_allow_html=True,
    )

st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# 5-Case Tabbed Pipeline Navigation
# ---------------------------------------------------------------------------
tab1, tab2, tab3, tab4, tab5 = st.tabs(
    [
        "1️⃣ Case 1 · IOC & Defang",
        "2️⃣ Case 2 · Consenso (≥ 3)",
        "3️⃣ Case 3 · Campanha & RSS",
        "4️⃣ Case 4 · Lab Hex/ASCII",
        "5️⃣ Case 5 · MITRE & Insumos SOC",
    ]
)


# ===========================================================================
# TAB 1 — CASE 1: Identificação e Normalização de IOC
# ===========================================================================
with tab1:
    st.markdown("### Case 1 — Identificação, Normalização e Defang Seguro de IOC")
    st.markdown(
        f"<span class='badge badge-success'>✅ {html.escape(ioc.ioc_type)} DETECTADO VIA REGEX</span>"
        f"<span class='badge badge-info'>{html.escape(ioc.tlp)}</span>"
        f"<span class='badge badge-neutral'>⏱ {html.escape(ioc.ingested_at_utc)}</span>",
        unsafe_allow_html=True,
    )

    col_a, col_b = st.columns([3, 2])
    with col_a:
        st.markdown("#### Versão Defanged Segura (Pronta para Relatórios / Tickets)")
        st.markdown(f"<div class='defang-box'>{html.escape(ioc.defanged)}</div>", unsafe_allow_html=True)
        st.caption("Representação segura contra cliques acidentais (ex.: `kys[.]li`, `hxxps://...`).")

        st.markdown("#### Ficha Normalizada")
        meta_rows = [
            {"Campo": "Tipo Classificado", "Valor": ioc.ioc_type},
            {"Campo": "Entrada Original", "Valor": ioc.raw_input},
            {"Campo": "Valor Normalizado (Defanged)", "Valor": ioc.defanged},
            {"Campo": "Comprimento", "Valor": f"{ioc.char_length} caracteres"},
            {"Campo": "Entropia de Shannon", "Valor": f"{ioc.shannon_entropy} bits/char"},
        ]
        for k, v in ioc.metadata.items():
            meta_rows.append({"Campo": k, "Valor": str(v)})
        st.dataframe(meta_rows, width="stretch", hide_index=True)

    with col_b:
        st.markdown("#### 🔗 Pivoting Externo Rápido")
        st.markdown("<div class='soc-card'>", unsafe_allow_html=True)
        for label, link in ioc.pivot_links.items():
            st.markdown(f"- [{label}]({link})")
        st.markdown("</div>", unsafe_allow_html=True)

        st.markdown("#### Copiar IOC Defanged")
        st.code(ioc.defanged, language="text")


# ===========================================================================
# TAB 2 — CASE 2: Validação por Consenso da Comunidade (Regra >= 3)
# ===========================================================================
with tab2:
    st.markdown("### Case 2 — Validação por Consenso da Comunidade (Regra ≥ 3 Fontes)")

    banner_cls = "soc-card-highlight" if consensus.badge_level == "success" else "soc-card-warn"
    st.markdown(
        f"<div class='{banner_cls}'>"
        f"<div style='display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;'>"
        f"<div>"
        f"<span class='badge {consensus_badge_cls}' style='font-size:0.88rem;'>{html.escape(consensus.status)}</span>"
        f"{_mode_badge_html(consensus.overall_data_mode)}"
        f"</div>"
        f"<div style='color:#E2E8F0;font-weight:700;'>"
        f"Fontes Independentes: {consensus.confirmed_sources} / {consensus.total_sources_checked} "
        f"&nbsp;|&nbsp; Relatos/Detecções Somados: {consensus.total_community_reports}"
        f"</div></div>"
        f"<div style='color:#CBD5E1;font-size:0.88rem;margin-top:0.55rem;'>"
        f"<b>Regra de Negócio Aplicada:</b> Se <b>≥ {consensus.threshold}</b> fontes independentes reportarem o mesmo IOC, "
        f"o indicador recebe automaticamente o selo <b>VALIDADO (Alta Confiança)</b>."
        f"</div></div>",
        unsafe_allow_html=True,
    )

    progress_val = min(1.0, consensus.confirmed_sources / max(1, consensus.total_sources_checked))
    st.progress(progress_val, text=f"Consenso atingido: {consensus.confirmed_sources} de {consensus.total_sources_checked} fontes independentes (limiar mínimo: {consensus.threshold})")

    if consensus.aggregated_tags:
        tags_html = "".join(f"<span class='tag-pill'>#{html.escape(t)}</span>" for t in consensus.aggregated_tags[:18])
        st.markdown(f"**Tags da Comunidade Agregadas:**<br>{tags_html}", unsafe_allow_html=True)
        st.markdown("<div style='height:0.5rem;'></div>", unsafe_allow_html=True)

    # Render 2x2 grid of independent community sources
    for row_start in range(0, len(consensus.sources), 2):
        cols = st.columns(2)
        for idx, col in enumerate(cols):
            if row_start + idx >= len(consensus.sources):
                continue
            src = consensus.sources[row_start + idx]
            with col:
                if src.is_benign_baseline:
                    verdict_badge = "<span class='badge badge-info'>ℹ️ BASELINE / ENRIQUECIMENTO</span>"
                elif src.reported:
                    verdict_badge = "<span class='badge badge-danger'>🚨 REPORTADO</span>"
                else:
                    verdict_badge = "<span class='badge badge-neutral'>⚪ SEM RELATO</span>"
                ref_link = (
                    f"<a href='{html.escape(src.reference_url)}' target='_blank' style='color:#38BDF8;text-decoration:none;'>Abrir na fonte ↗</a>"
                    if src.reference_url
                    else ""
                )
                st.markdown(
                    f"<div class='soc-card'>"
                    f"<div style='display:flex;justify-content:space-between;align-items:center;'>"
                    f"<span style='font-weight:700;font-size:1.02rem;color:#F8FAFC;'>{html.escape(src.source)}</span>"
                    f"<div>{verdict_badge}{_mode_badge_html(src.data_mode)}</div>"
                    f"</div>"
                    f"<div style='font-size:0.84rem;color:#94A3B8;margin:0.45rem 0;'>"
                    f"<b>Família:</b> {html.escape(src.malware_family)} &nbsp;·&nbsp; "
                    f"<b>Confiança:</b> {html.escape(src.confidence_label)} &nbsp;·&nbsp; "
                    f"<b>1ª Obs.:</b> {html.escape(src.first_seen)}"
                    f"</div>"
                    f"<div style='font-size:0.87rem;color:#E2E8F0;margin-bottom:0.45rem;'>{html.escape(src.summary)}</div>"
                    f"<div style='display:flex;justify-content:space-between;align-items:center;font-size:0.78rem;color:#64748B;'>"
                    f"<span>{html.escape(src.note)}</span>{ref_link}"
                    f"</div></div>",
                    unsafe_allow_html=True,
                )


# ===========================================================================
# TAB 3 — CASE 3: Identificação e Correlação de Campanha (RSS + Comunidade)
# ===========================================================================
with tab3:
    st.markdown("### Case 3 — Correlação de Campanha (Feeds RSS Públicos + Comunidade)")
    st.markdown(
        f"{_mode_badge_html(campaign.data_mode)}"
        f"<span class='badge badge-info'>📡 Feeds RSS Online: {campaign.feeds_online}/{campaign.feeds_total}</span>"
        f"<span class='badge {'badge-success' if campaign.correlated else 'badge-neutral'}'>"
        f"{'🎯 CAMPANHA CONFIRMADA' if campaign.correlated else '⚪ SEM VÍNCULO CONFIRMADO'}</span>",
        unsafe_allow_html=True,
    )

    # Feed status pills
    feed_cols = st.columns(len(campaign.feed_statuses))
    for col, (fname, fstatus) in zip(feed_cols, campaign.feed_statuses.items()):
        with col:
            is_live = "AO VIVO" in fstatus
            b_cls = "badge-success" if is_live else "badge-warning"
            st.markdown(
                f"<div class='soc-card' style='padding:0.6rem 0.8rem;'>"
                f"<div style='font-weight:700;font-size:0.85rem;color:#E2E8F0;'>{html.escape(fname)}</div>"
                f"<span class='badge {b_cls}' style='margin-top:0.25rem;'>{html.escape(fstatus)}</span>"
                f"</div>",
                unsafe_allow_html=True,
            )

    if campaign.campaigns:
        st.markdown("#### 🎯 Campanhas Correlacionadas")
        for camp in campaign.campaigns:
            kws_html = "".join(f"<span class='tag-pill'>{html.escape(k)}</span>" for k in camp.matched_keywords[:12])
            st.markdown(
                f"<div class='soc-card-highlight'>"
                f"<div style='display:flex;justify-content:space-between;flex-wrap:wrap;gap:0.4rem;'>"
                f"<span style='font-size:1.08rem;font-weight:700;color:#F8FAFC;'>{html.escape(camp.campaign_name)}</span>"
                f"<div><span class='badge badge-danger'>Severidade: {html.escape(camp.severity)}</span>"
                f"<span class='badge badge-info'>{html.escape(camp.confidence)}</span>"
                f"{_mode_badge_html(camp.source_type)}</div></div>"
                f"<div style='font-size:0.85rem;color:#94A3B8;margin:0.35rem 0;'><b>Ecossistema / Ator:</b> {html.escape(camp.threat_actor_ecosystem)}</div>"
                f"<div style='font-size:0.90rem;color:#E2E8F0;margin:0.45rem 0;'>{html.escape(camp.summary)}</div>"
                f"<div style='margin-top:0.4rem;'><b style='font-size:0.82rem;color:#94A3B8;'>Palavras-chave / Tags cruzadas:</b><br>{kws_html}</div>"
                f"</div>",
                unsafe_allow_html=True,
            )
            with st.expander(f"📚 Referências Oficiais & Relatórios — {camp.campaign_name}", expanded=True):
                for ref in camp.references:
                    st.markdown(
                        f"- **{ref['source']}** ({ref.get('published', 'N/D')}): "
                        f"[{ref['title']}]({ref['url']})"
                    )
    else:
        st.warning("Nenhuma campanha pública conhecida foi correlacionada automaticamente com as tags atuais.")

    if campaign.matched_rss_articles:
        st.markdown("#### 📰 Artigos RSS Ao Vivo com Match Direto")
        for art in campaign.matched_rss_articles:
            terms = ", ".join(art.matched_terms)
            st.markdown(
                f"- **[{art.feed_name}]** [{art.title}]({art.link}) *(match: `{terms}` — {art.published})*"
            )

    if campaign.recent_rss_articles:
        with st.expander(f"📡 Monitor de Feeds RSS CTI Ao Vivo ({len(campaign.recent_rss_articles)} artigos recentes)", expanded=False):
            for art in campaign.recent_rss_articles:
                badge = "🎯 MATCH" if art.is_match else "📰"
                st.markdown(f"- {badge} **[{art.feed_name}]** [{art.title}]({art.link}) — *{art.published}*")


# ===========================================================================
# TAB 4 — CASE 4: Lab Seguro de Visualização de Artefato (MalwareBazaar + Hex/ASCII)
# ===========================================================================
with tab4:
    st.markdown("### Case 4 — Lab Seguro de Visualização de Artefato (MalwareBazaar + Hex/ASCII)")
    st.markdown(f"<div class='security-banner'>🔒 {html.escape(lab.security_banner)}</div>", unsafe_allow_html=True)
    st.markdown(_mode_badge_html(lab.data_mode), unsafe_allow_html=True)

    if lab.available and lab.buffer_size > 0:
        if lab.note:
            st.caption(lab.note)
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Arquivo / Assinatura", str(lab.metadata.get("file_name", "N/D")), str(lab.metadata.get("signature", "")))
        m2.metric("Tamanho em Memória", f"{lab.buffer_size:,} bytes")
        m3.metric("Strings ASCII Extraídas", f"{lab.all_ascii_strings_count}")
        m4.metric("Strings Suspeitas Destacadas", f"{len(lab.suspicious_strings)}")

        st.markdown(
            f"<div class='soc-card' style='padding:0.65rem 1rem;font-size:0.86rem;'>"
            f"<b>Formato Detectado (Magic Bytes):</b> <span style='color:#38BDF8;'>{html.escape(lab.binary_magic)}</span>"
            + (
                f" &nbsp;|&nbsp; <b>Code Signature:</b> {html.escape(str(lab.metadata.get('code_signature')))}"
                if lab.metadata.get("code_signature")
                else ""
            )
            + (
                f" &nbsp;|&nbsp; <a href='{html.escape(str(lab.metadata.get('reference_url')))}' target='_blank' style='color:#38BDF8;'>MalwareBazaar ↗</a>"
                if lab.metadata.get("reference_url")
                else ""
            )
            + "</div>",
            unsafe_allow_html=True,
        )

        # Category color legend
        legend_items = []
        for cat, colors in CATEGORY_COLORS.items():
            legend_items.append(
                f"<span style='display:inline-block;background:{colors['bg']};color:{colors['text']};"
                f"border:1px solid {colors['border']};border-radius:6px;padding:0.15rem 0.55rem;"
                f"font-size:0.77rem;margin:0 0.35rem 0.35rem 0;font-weight:600;'>● {html.escape(cat)}</span>"
            )
        st.markdown("".join(legend_items), unsafe_allow_html=True)

        # Navigation controls: Jump to suspicious string OR manual offset slider
        ctrl1, ctrl2, ctrl3 = st.columns([3.2, 2.2, 1.4])
        with ctrl1:
            if lab.suspicious_strings:
                jump_options = ["— Início do Arquivo (0x00000000) —"] + [
                    f"0x{h.offset:06X} · [{h.category}] {h.defanged_value[:56]}"
                    for h in lab.suspicious_strings
                ]
                selected_jump = st.selectbox(
                    "🎯 Saltar direto para string suspeita no Hex/ASCII:",
                    options=jump_options,
                    index=0,
                )
                if selected_jump != jump_options[0]:
                    chosen_idx = jump_options.index(selected_jump) - 1
                    st.session_state["hex_offset"] = (lab.suspicious_strings[chosen_idx].offset // 16) * 16
                else:
                    st.session_state["hex_offset"] = 0
        with ctrl3:
            window_bytes = st.selectbox("Janela (bytes)", options=[256, 512, 1024], index=1)
        with ctrl2:
            max_off = max(0, ((lab.buffer_size - 1) // 16) * 16)
            if max_off > 0:
                current_off = min(st.session_state.get("hex_offset", 0), max_off)
                chosen_off = st.slider(
                    "Offset (bytes)",
                    min_value=0,
                    max_value=max_off,
                    value=current_off,
                    step=16,
                )
            else:
                chosen_off = 0

        hex_html = render_hex_ascii_html(
            data=lab.raw_bytes,
            hits=lab.suspicious_strings,
            start_offset=chosen_off,
            num_bytes=window_bytes,
        )
        st.markdown(hex_html, unsafe_allow_html=True)

        st.markdown("<div style='height:0.8rem;'></div>", unsafe_allow_html=True)
        st.markdown("#### 🔎 Strings Suspeitas Extraídas Automaticamente (Defanged)")
        if lab.suspicious_strings:
            all_cats = sorted({h.category for h in lab.suspicious_strings})
            chosen_cats = st.multiselect("Filtrar por categoria:", options=all_cats, default=all_cats)
            filtered_rows = [
                {
                    "Offset (Hex)": f"0x{h.offset:08X}",
                    "Categoria": h.category,
                    "String Detectada (Defanged)": h.defanged_value,
                    "Tamanho": f"{h.length} B",
                }
                for h in lab.suspicious_strings
                if h.category in chosen_cats
            ]
            st.dataframe(filtered_rows, width="stretch", hide_index=True)

        with st.expander("📄 Metadados Completos da Amostra (MalwareBazaar)", expanded=False):
            st.json(lab.metadata)
    else:
        st.warning(lab.note or "Nenhum artefato binário carregado para visualização Hex/ASCII.")

    st.markdown("---")
    with st.expander("📤 Analisar Qualquer Arquivo ou .zip (senha infected) em Memória RAM", expanded=not lab.available):
        st.caption(
            "Suba qualquer artefato suspeito ou `.zip` baixado do MalwareBazaar (até 8 MB). "
            "Os bytes são lidos **100% em memória** (nunca gravados em disco e nunca executados) "
            "para inspeção Hex/ASCII e geração automática de regras YARA / Splunk / MITRE ATT&CK."
        )
        up_col1, up_col2 = st.columns([3, 1])
        with up_col1:
            uploaded_sample = st.file_uploader(
                "Selecione um arquivo ou .zip protegido por senha:",
                key="case4_memory_uploader",
                label_visibility="collapsed",
            )
        with up_col2:
            zip_pwd = st.text_input("Senha do .zip", value="infected", type="password", key="case4_zip_pwd")

        if uploaded_sample is not None:
            if st.button("🔬 Inspecionar Arquivo em Memória (Atualizar Cases 4 e 5)", type="primary"):
                uploaded_lab = inspect_uploaded_bytes_in_memory(
                    filename=uploaded_sample.name,
                    uploaded_bytes=uploaded_sample.getvalue(),
                    zip_password=zip_pwd,
                )
                updated_soc = generate_soc_artifacts(ioc, consensus, campaign, uploaded_lab)
                st.session_state["pipeline_result"]["lab"] = uploaded_lab
                st.session_state["pipeline_result"]["soc"] = updated_soc
                st.session_state["hex_offset"] = 0
                st.rerun()


# ===========================================================================
# TAB 5 — CASE 5: Mapeamento MITRE ATT&CK & Insumos Acionáveis para o SOC
# ===========================================================================
with tab5:
    st.markdown("### Case 5 — Mapeamento MITRE ATT&CK e Insumos Acionáveis para o SOC")

    if soc.techniques:
        st.markdown("#### 🧭 Matriz de Táticas & Técnicas MITRE ATT&CK Mapeadas Automaticamente")
        mitre_rows = [
            {
                "ID ATT&CK": t.technique_id,
                "Tática": t.tactic,
                "Técnica": t.name,
                "Confiança": t.confidence,
                "Evidências Observadas (Case 4 / Comunidade)": " | ".join(t.evidence),
                "Contramedida MITRE D3FEND": t.d3fend_countermeasure,
            }
            for t in soc.techniques
        ]
        st.dataframe(mitre_rows, width="stretch", hide_index=True)

        # Quick clickable badges to MITRE ATT&CK official pages
        links_md = " &nbsp;•&nbsp; ".join(f"[**{t.technique_id}** ({t.tactic})]({t.mitre_url})" for t in soc.techniques)
        st.markdown(f"🔗 **Links Oficiais MITRE ATT&CK:** {links_md}")
    else:
        st.info("Nenhuma técnica comportamental específica mapeada para este indicador.")

    st.markdown("---")
    st.markdown("#### 📦 Insumos Prontos para o SOC (Copiar & Baixar)")
    st.caption("Cada bloco abaixo possui botão de **cópia em 1 clique** (canto superior direito do código) e botão de **download** do arquivo pronto.")

    sub_yara, sub_spl, sub_json = st.tabs(
        [
            f"🧬 Regra YARA ({soc.yara_filename})",
            f"📊 Query Splunk SPL ({soc.splunk_filename})",
            f"🧾 Relatório / IOCs JSON ({soc.json_filename})",
        ]
    )

    with sub_yara:
        st.download_button(
            label=f"⬇️ Baixar Regra YARA (.yar) — {soc.yara_filename}",
            data=soc.yara_rule.encode("utf-8"),
            file_name=soc.yara_filename,
            mime="text/plain",
            type="primary",
        )
        st.code(soc.yara_rule, language="c")

    with sub_spl:
        st.download_button(
            label=f"⬇️ Baixar Query Splunk (.spl) — {soc.splunk_filename}",
            data=soc.splunk_spl.encode("utf-8"),
            file_name=soc.splunk_filename,
            mime="text/plain",
            type="primary",
        )
        st.code(soc.splunk_spl, language="sql")

    with sub_json:
        st.download_button(
            label=f"⬇️ Baixar Relatório JSON (.json) — {soc.json_filename}",
            data=soc.json_report.encode("utf-8"),
            file_name=soc.json_filename,
            mime="application/json",
            type="primary",
        )
        st.code(soc.json_report, language="json")
