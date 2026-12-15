"""AEGIS — Threat Intelligence & Detection Workbench.

Plataforma web de triagem CTI em 5 estágios com apresentação editorial animada,
validação por consenso (>= 3), correlação RSS, visualizador Hex/ASCII 100% em RAM
e exportação de artefatos para o SOC (YARA, Splunk SPL e JSON).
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
from core.ui_landing import GLOBAL_DESIGN_CSS, render_landing_page

# ---------------------------------------------------------------------------
# Page Config & Editorial Design System
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="AEGIS | Threat Intelligence & Detection Workbench",
    page_icon="▪",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(GLOBAL_DESIGN_CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _mode_badge_html(mode_text: str) -> str:
    upper = mode_text.upper()
    if "AO VIVO" in upper and "DEMO" not in upper and "HÍBRIDO" not in upper:
        return f"<span class='badge badge-success'>● {html.escape(mode_text)}</span>"
    if "HÍBRIDO" in upper:
        return f"<span class='badge badge-info'>● {html.escape(mode_text)}</span>"
    if "DEMO" in upper or "FALLBACK" in upper:
        return f"<span class='badge badge-warning'>● {html.escape(mode_text)}</span>"
    return f"<span class='badge badge-neutral'>○ {html.escape(mode_text)}</span>"


def _run_full_pipeline(raw_ioc: str, force_demo: bool, secrets: AppSecrets) -> dict:
    """Execute Cases 1 through 5 sequentially and return the structured triage state."""
    ioc: IOCProfile = classify_and_normalize_ioc(raw_ioc)
    if not ioc.is_valid:
        return {"valid": False, "ioc": ioc}

    consensus: ConsensusResult = evaluate_consensus(ioc, secrets, force_demo=force_demo)
    lab: ArtifactLabResult = inspect_artifact_in_memory(ioc, secrets, force_demo=force_demo)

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
    if "app_view" not in st.session_state:
        st.session_state["app_view"] = "landing"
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


def _enter_platform() -> None:
    st.session_state["app_view"] = "workspace"


def _enter_platform_with_phexia() -> None:
    st.session_state["app_view"] = "workspace"
    st.session_state["ioc_input"] = PHEXIA_SHA256
    st.session_state["hex_offset"] = 0
    st.session_state["pending_run_ioc"] = PHEXIA_SHA256


def _back_to_landing() -> None:
    st.session_state["app_view"] = "landing"


def _queue_preset_ioc(value: str) -> None:
    """Callback executed before widgets instantiate, avoiding session_state mutation errors."""
    st.session_state["app_view"] = "workspace"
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

# Show editorial animated landing page before entering the platform
if st.session_state["app_view"] == "landing":
    render_landing_page(
        on_enter_platform=_enter_platform,
        on_enter_phexia_case=_enter_platform_with_phexia,
    )
    st.stop()

secrets = load_secrets(
    vt_override=st.session_state["session_vt_key"],
    abusech_override=st.session_state["session_abusech_key"],
    otx_override=st.session_state["session_otx_key"],
)


# ---------------------------------------------------------------------------
# Sidebar — Controls, Integrations, Presets & Stepper
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown(
        """
        <div style="padding-bottom:0.75rem;margin-bottom:0.75rem;border-bottom:1px solid #232833;">
            <div style="font-size:1.0rem;font-weight:700;letter-spacing:0.14em;color:#F3F4F6;">AEGIS</div>
            <div style="font-family:'IBM Plex Mono',monospace;font-size:0.68rem;color:#6B7280;margin-top:0.15rem;">
                CTI &amp; Detection Workbench
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.button("← Voltar à apresentação", width="stretch", on_click=_back_to_landing)

    st.markdown("---")
    mode_choice = st.radio(
        "Modo de operação",
        options=[
            "Híbrido (Ao Vivo + Fallback Auto)",
            "Demonstração (Offline / Sem APIs)",
        ],
        index=0,
        help=(
            "No modo Híbrido, a ferramenta consulta APIs reais e feeds RSS ao vivo. "
            "Se alguma chave não estiver configurada ou a API falhar, ativa o fallback automaticamente."
        ),
    )
    force_demo = mode_choice.startswith("Demonstração")

    st.markdown("---")
    st.markdown("##### Integrações")
    st.markdown(
        f"- **VirusTotal v3:** {'Ativa' if secrets.has_vt else 'Sem chave'}\n"
        f"- **abuse.ch (API):** {'Ativa' if secrets.has_abusech else 'Feeds 48h'}\n"
        f"- **AlienVault OTX:** {'Chave ativa' if secrets.has_otx else 'Pública'}\n"
        f"- **urlscan · CIRCL · Cymru · DoH:** {'Pausado' if force_demo else 'Ao vivo'}\n"
        f"- **Feeds RSS CTI:** {'Pausado' if force_demo else 'Ao vivo'}"
    )

    with st.expander("Chaves de API na sessão (opcional)", expanded=False):
        st.caption(
            "Cole chaves gratuitas para consultas históricas em qualquer IOC. "
            "Armazenadas apenas na memória desta sessão."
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
    st.markdown("##### Indicadores de referência")
    st.button(
        "Case Real: Phexia macOS",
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
            "Hash EICAR",
            width="stretch",
            on_click=_queue_preset_ioc,
            args=("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",),
        )

    if secrets.has_abusech and not force_demo:
        with st.expander("Amostras recentes (MalwareBazaar)", expanded=False):
            if st.button("Buscar hashes de hoje", width="stretch"):
                with st.spinner("Consultando amostras recentes no MalwareBazaar..."):
                    st.session_state["mb_recent_samples"] = fetch_recent_malwarebazaar_samples(secrets, limit=6)
            recent_list = st.session_state.get("mb_recent_samples") or []
            if recent_list:
                for item in recent_list:
                    label = f"{item['signature']} ({item['file_type']}) · {item['sha256'][:10]}"
                    st.button(
                        label,
                        key=f"mb_pick_{item['sha256']}",
                        width="stretch",
                        on_click=_queue_preset_ioc,
                        args=(item["sha256"],),
                    )
            else:
                st.caption("Liste hashes submetidos hoje no MalwareBazaar para testar o pipeline ao vivo.")

    # Pipeline Status Summary
    res_sidebar = st.session_state.get("pipeline_result")
    st.markdown("---")
    st.markdown("##### Estado do pipeline")
    if res_sidebar and res_sidebar.get("valid"):
        c2: ConsensusResult = res_sidebar["consensus"]
        c3: CampaignCorrelationResult = res_sidebar["campaign"]
        c4: ArtifactLabResult = res_sidebar["lab"]
        c5: SOCArtifactsResult = res_sidebar["soc"]
        st.markdown(
            f"**01 · IOC:** {res_sidebar['ioc'].ioc_type}\n\n"
            f"**02 · Consenso:** {c2.confirmed_sources}/{c2.total_sources_checked} fontes\n\n"
            f"**03 · Campanhas:** {len(c3.campaigns)} encontrada(s)\n\n"
            f"**04 · Lab RAM:** {len(c4.suspicious_strings)} string(s)\n\n"
            f"**05 · SOC:** {len(c5.techniques)} TTPs + YARA/SPL/JSON"
        )
    else:
        st.caption("Aguardando ingestão de um IOC.")


# ---------------------------------------------------------------------------
# Workspace Header & IOC Input Bar
# ---------------------------------------------------------------------------
st.markdown(
    """
    <div class="ws-header">
        <div class="ws-title">Triagem de Indicadores &amp; Engenharia de Detecção</div>
        <p class="ws-sub">
            Fluxo integrado: Ingestão e Defang · Consenso multi-fonte (≥ 3) · Correlação RSS ·
            Inspeção Hex/ASCII em memória · MITRE ATT&amp;CK e exportação SOC.
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

in_col, btn_run_col, btn_demo_col = st.columns([4.6, 1.5, 2.3])
with in_col:
    user_ioc = st.text_input(
        "Cole um IOC (SHA-256, MD5, Domínio ou URL — defanged ou normal):",
        key="ioc_input",
        placeholder="Cole SHA-256, MD5, Domínio ou URL e pressione Enter (ex.: kys[.]li)",
        label_visibility="collapsed",
        on_change=_queue_enter_submit,
    )
with btn_run_col:
    run_clicked = st.button("Analisar IOC", width="stretch", type="primary")
with btn_demo_col:
    st.button(
        "Carregar Case Real (Phexia macOS)",
        width="stretch",
        on_click=_queue_preset_ioc,
        args=(PHEXIA_SHA256,),
    )

pending_ioc = st.session_state.pop("pending_run_ioc", None)
if pending_ioc:
    with st.spinner("Executando pipeline completo (01 a 05)..."):
        st.session_state["pipeline_result"] = _run_full_pipeline(pending_ioc, force_demo, secrets)
elif run_clicked:
    st.session_state["hex_offset"] = 0
    with st.spinner("Consultando fontes em paralelo, feeds RSS e análise estática em memória..."):
        st.session_state["pipeline_result"] = _run_full_pipeline(user_ioc, force_demo, secrets)


# ---------------------------------------------------------------------------
# Empty State
# ---------------------------------------------------------------------------
result = st.session_state.get("pipeline_result")

if result is None:
    st.info(
        "Insira um **SHA-256, MD5, Domínio ou URL** acima ou clique em "
        "**Carregar Case Real (Phexia macOS)** para iniciar a análise completa."
    )
    c1, c2, c3, c4, c5 = st.columns(5)
    cards = [
        ("01", "Ingestão e Defang", "Classificação por Regex (SHA-256, MD5, Domínio, URL) com defang seguro."),
        ("02", "Consenso ≥ 3", "Consulta paralela em APIs CTI e fontes sem chave. Regra ≥ 3 valida o IOC."),
        ("03", "Campanha e RSS", "Leitura de BleepingComputer, THN, ESET e Censys cruzada com tags."),
        ("04", "Lab Hex / ASCII", "MalwareBazaar .zip (infected) ou upload aberto apenas em memória RAM."),
        ("05", "MITRE e SOC", "Mapeamento ATT&CK / D3FEND com download de YARA, Splunk SPL e JSON."),
    ]
    for col, (tag, title, desc) in zip((c1, c2, c3, c4, c5), cards):
        with col:
            st.markdown(
                f"<div class='ed-stage-card'><div class='ed-stage-num'>{tag}</div>"
                f"<div class='ed-stage-title'>{title}</div>"
                f"<div class='ed-stage-desc'>{desc}</div></div>",
                unsafe_allow_html=True,
            )
    st.stop()

if not result.get("valid"):
    bad_ioc: IOCProfile = result["ioc"]
    st.error(f"**Estágio 01 — Entrada inválida:** {bad_ioc.validation_message}")
    st.stop()


# ---------------------------------------------------------------------------
# Executive KPI Strip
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
        f"<div class='kpi-card'><div class='kpi-label'>01 · Tipo de IOC</div>"
        f"<div class='kpi-val'>{html.escape(ioc.ioc_type)}</div>"
        f"<span class='badge badge-neutral'>{html.escape(ioc.tlp)}</span></div>",
        unsafe_allow_html=True,
    )
with k2:
    st.markdown(
        f"<div class='kpi-card'><div class='kpi-label'>02 · Consenso (≥ {consensus.threshold})</div>"
        f"<div class='kpi-val'>{consensus.confirmed_sources} / {consensus.total_sources_checked} fontes</div>"
        f"<span class='badge {consensus_badge_cls}'>{html.escape(consensus.status)}</span></div>",
        unsafe_allow_html=True,
    )
with k3:
    camp_short = campaign.primary_campaign if len(campaign.primary_campaign) <= 34 else campaign.primary_campaign[:31] + "..."
    st.markdown(
        f"<div class='kpi-card'><div class='kpi-label'>03 · Campanha</div>"
        f"<div class='kpi-val' style='font-size:0.95rem;'>{html.escape(camp_short)}</div>"
        f"{_mode_badge_html(campaign.data_mode)}</div>",
        unsafe_allow_html=True,
    )
with k4:
    st.markdown(
        f"<div class='kpi-card'><div class='kpi-label'>04 · Lab em Memória</div>"
        f"<div class='kpi-val'>{len(lab.suspicious_strings)} strings destacadas</div>"
        f"<span class='badge badge-success'>RAM ONLY</span></div>",
        unsafe_allow_html=True,
    )
with k5:
    st.markdown(
        f"<div class='kpi-card'><div class='kpi-label'>05 · MITRE ATT&amp;CK</div>"
        f"<div class='kpi-val'>{len(soc.techniques)} técnicas</div>"
        f"<span class='badge badge-neutral'>YARA · SPL · JSON</span></div>",
        unsafe_allow_html=True,
    )

st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# 5-Stage Tabbed Navigation
# ---------------------------------------------------------------------------
tab1, tab2, tab3, tab4, tab5 = st.tabs(
    [
        "01 · IOC & Defang",
        "02 · Consenso (≥ 3)",
        "03 · Campanha & RSS",
        "04 · Lab Hex / ASCII",
        "05 · MITRE & SOC",
    ]
)


# ===========================================================================
# TAB 1 — Estágio 01: Identificação e Normalização de IOC
# ===========================================================================
with tab1:
    st.markdown("#### 01 · Identificação, Normalização e Defang Seguro")
    st.markdown(
        f"<span class='badge badge-success'>{html.escape(ioc.ioc_type)} DETECTADO</span>"
        f"<span class='badge badge-neutral'>{html.escape(ioc.tlp)}</span>"
        f"<span class='badge badge-neutral'>{html.escape(ioc.ingested_at_utc)}</span>",
        unsafe_allow_html=True,
    )

    col_a, col_b = st.columns([3, 2])
    with col_a:
        st.markdown("**Versão Defanged (segura para tickets e relatórios)**")
        st.markdown(f"<div class='defang-box'>{html.escape(ioc.defanged)}</div>", unsafe_allow_html=True)
        st.caption("Neutralizada contra cliques acidentais (ex.: `kys[.]li`, `hxxps://...`).")

        st.markdown("**Ficha normalizada**")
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
        st.markdown("**Pivoting externo**")
        st.markdown("<div class='soc-card'>", unsafe_allow_html=True)
        for label, link in ioc.pivot_links.items():
            st.markdown(f"- [{label} ↗]({link})")
        st.markdown("</div>", unsafe_allow_html=True)

        st.markdown("**Copiar IOC Defanged**")
        st.code(ioc.defanged, language="text")


# ===========================================================================
# TAB 2 — Estágio 02: Validação por Consenso da Comunidade (Regra >= 3)
# ===========================================================================
with tab2:
    st.markdown("#### 02 · Validação por Consenso da Comunidade (Regra ≥ 3 Fontes)")

    banner_cls = "soc-card-highlight" if consensus.badge_level == "success" else "soc-card-warn"
    st.markdown(
        f"<div class='{banner_cls}'>"
        f"<div style='display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;'>"
        f"<div>"
        f"<span class='badge {consensus_badge_cls}' style='font-size:0.82rem;'>{html.escape(consensus.status)}</span>"
        f"{_mode_badge_html(consensus.overall_data_mode)}"
        f"</div>"
        f"<div style='color:#E5E7EB;font-weight:600;font-size:0.88rem;'>"
        f"Fontes independentes: {consensus.confirmed_sources} / {consensus.total_sources_checked} "
        f"&nbsp;·&nbsp; Relatos somados: {consensus.total_community_reports}"
        f"</div></div>"
        f"<div style='color:#D1D5DB;font-size:0.85rem;margin-top:0.55rem;'>"
        f"<b>Regra de negócio:</b> quando <b>≥ {consensus.threshold}</b> fontes independentes reportam o mesmo indicador, "
        f"o status muda automaticamente para <b>VALIDADO (Alta Confiança)</b>."
        f"</div></div>",
        unsafe_allow_html=True,
    )

    progress_val = min(1.0, consensus.confirmed_sources / max(1, consensus.total_sources_checked))
    st.progress(
        progress_val,
        text=f"Consenso: {consensus.confirmed_sources} de {consensus.total_sources_checked} fontes independentes (limiar mínimo: {consensus.threshold})",
    )

    if consensus.aggregated_tags:
        tags_html = "".join(f"<span class='tag-pill'>#{html.escape(t)}</span>" for t in consensus.aggregated_tags[:18])
        st.markdown(f"**Tags agregadas da comunidade**<br>{tags_html}", unsafe_allow_html=True)
        st.markdown("<div style='height:0.5rem;'></div>", unsafe_allow_html=True)

    for row_start in range(0, len(consensus.sources), 2):
        cols = st.columns(2)
        for idx, col in enumerate(cols):
            if row_start + idx >= len(consensus.sources):
                continue
            src = consensus.sources[row_start + idx]
            with col:
                if src.is_benign_baseline:
                    verdict_badge = "<span class='badge badge-info'>BASELINE / ENRIQUECIMENTO</span>"
                elif src.reported:
                    verdict_badge = "<span class='badge badge-danger'>REPORTADO</span>"
                else:
                    verdict_badge = "<span class='badge badge-neutral'>SEM RELATO</span>"
                ref_link = (
                    f"<a href='{html.escape(src.reference_url)}' target='_blank' style='color:#D1D5DB;text-decoration:underline;'>Abrir fonte ↗</a>"
                    if src.reference_url
                    else ""
                )
                st.markdown(
                    f"<div class='soc-card'>"
                    f"<div style='display:flex;justify-content:space-between;align-items:center;gap:0.4rem;flex-wrap:wrap;'>"
                    f"<span style='font-weight:600;font-size:0.96rem;color:#F3F4F6;'>{html.escape(src.source)}</span>"
                    f"<div>{verdict_badge}{_mode_badge_html(src.data_mode)}</div>"
                    f"</div>"
                    f"<div style='font-size:0.81rem;color:#9CA3AF;margin:0.45rem 0;'>"
                    f"<b>Família:</b> {html.escape(src.malware_family)} &nbsp;·&nbsp; "
                    f"<b>Confiança:</b> {html.escape(src.confidence_label)} &nbsp;·&nbsp; "
                    f"<b>1ª obs.:</b> {html.escape(src.first_seen)}"
                    f"</div>"
                    f"<div style='font-size:0.85rem;color:#E5E7EB;margin-bottom:0.45rem;line-height:1.5;'>{html.escape(src.summary)}</div>"
                    f"<div style='display:flex;justify-content:space-between;align-items:center;font-size:0.76rem;color:#6B7280;'>"
                    f"<span>{html.escape(src.note)}</span>{ref_link}"
                    f"</div></div>",
                    unsafe_allow_html=True,
                )


# ===========================================================================
# TAB 3 — Estágio 03: Identificação e Correlação de Campanha (RSS + Comunidade)
# ===========================================================================
with tab3:
    st.markdown("#### 03 · Correlação de Campanha (Feeds RSS Públicos + Comunidade)")
    st.markdown(
        f"{_mode_badge_html(campaign.data_mode)}"
        f"<span class='badge badge-neutral'>Feeds RSS online: {campaign.feeds_online}/{campaign.feeds_total}</span>"
        f"<span class='badge {'badge-success' if campaign.correlated else 'badge-neutral'}'>"
        f"{'CAMPANHA CONFIRMADA' if campaign.correlated else 'SEM VÍNCULO CONFIRMADO'}</span>",
        unsafe_allow_html=True,
    )

    feed_cols = st.columns(len(campaign.feed_statuses))
    for col, (fname, fstatus) in zip(feed_cols, campaign.feed_statuses.items()):
        with col:
            is_live = "AO VIVO" in fstatus
            b_cls = "badge-success" if is_live else "badge-warning"
            st.markdown(
                f"<div class='soc-card' style='padding:0.65rem 0.85rem;'>"
                f"<div style='font-weight:600;font-size:0.84rem;color:#E5E7EB;'>{html.escape(fname)}</div>"
                f"<span class='badge {b_cls}' style='margin-top:0.3rem;'>{html.escape(fstatus)}</span>"
                f"</div>",
                unsafe_allow_html=True,
            )

    if campaign.campaigns:
        st.markdown("**Campanhas correlacionadas**")
        for camp in campaign.campaigns:
            kws_html = "".join(f"<span class='tag-pill'>{html.escape(k)}</span>" for k in camp.matched_keywords[:12])
            st.markdown(
                f"<div class='soc-card-highlight'>"
                f"<div style='display:flex;justify-content:space-between;flex-wrap:wrap;gap:0.4rem;'>"
                f"<span style='font-size:1.04rem;font-weight:600;color:#F3F4F6;'>{html.escape(camp.campaign_name)}</span>"
                f"<div><span class='badge badge-danger'>Severidade: {html.escape(camp.severity)}</span>"
                f"<span class='badge badge-neutral'>{html.escape(camp.confidence)}</span>"
                f"{_mode_badge_html(camp.source_type)}</div></div>"
                f"<div style='font-size:0.83rem;color:#9CA3AF;margin:0.4rem 0;'><b>Ecossistema / Ator:</b> {html.escape(camp.threat_actor_ecosystem)}</div>"
                f"<div style='font-size:0.88rem;color:#E5E7EB;margin:0.45rem 0;line-height:1.55;'>{html.escape(camp.summary)}</div>"
                f"<div style='margin-top:0.45rem;'><span style='font-size:0.78rem;color:#9CA3AF;'>Termos e tags cruzados:</span><br>{kws_html}</div>"
                f"</div>",
                unsafe_allow_html=True,
            )
            with st.expander(f"Referências oficiais — {camp.campaign_name}", expanded=True):
                for ref in camp.references:
                    st.markdown(
                        f"- **{ref['source']}** ({ref.get('published', 'N/D')}): "
                        f"[{ref['title']}]({ref['url']})"
                    )
    else:
        st.warning("Nenhuma campanha pública conhecida foi correlacionada automaticamente com as tags atuais.")

    if campaign.matched_rss_articles:
        st.markdown("**Artigos RSS ao vivo com match direto**")
        for art in campaign.matched_rss_articles:
            terms = ", ".join(art.matched_terms)
            st.markdown(
                f"- **[{art.feed_name}]** [{art.title}]({art.link}) *(match: `{terms}` — {art.published})*"
            )

    if campaign.recent_rss_articles:
        with st.expander(f"Monitor de feeds RSS ao vivo ({len(campaign.recent_rss_articles)} artigos recentes)", expanded=False):
            for art in campaign.recent_rss_articles:
                prefix = "[MATCH]" if art.is_match else "—"
                st.markdown(f"- {prefix} **[{art.feed_name}]** [{art.title}]({art.link}) — *{art.published}*")


# ===========================================================================
# TAB 4 — Estágio 04: Lab Seguro de Visualização de Artefato (Hex/ASCII em RAM)
# ===========================================================================
with tab4:
    st.markdown("#### 04 · Lab Seguro de Visualização de Artefato (MalwareBazaar + Hex / ASCII)")
    st.markdown(f"<div class='security-banner'>{html.escape(lab.security_banner)}</div>", unsafe_allow_html=True)
    st.markdown(_mode_badge_html(lab.data_mode), unsafe_allow_html=True)

    if lab.available and lab.buffer_size > 0:
        if lab.note:
            st.caption(lab.note)
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Arquivo / Assinatura", str(lab.metadata.get("file_name", "N/D")), str(lab.metadata.get("signature", "")))
        m2.metric("Tamanho em Memória", f"{lab.buffer_size:,} bytes")
        m3.metric("Strings ASCII Extraídas", f"{lab.all_ascii_strings_count}")
        m4.metric("Strings Suspeitas", f"{len(lab.suspicious_strings)}")

        st.markdown(
            f"<div class='soc-card' style='padding:0.65rem 1rem;font-size:0.84rem;'>"
            f"<b>Formato (Magic Bytes):</b> <span style='color:#F3F4F6;font-family:IBM Plex Mono,monospace;'>{html.escape(lab.binary_magic)}</span>"
            + (
                f" &nbsp;·&nbsp; <b>Assinatura:</b> {html.escape(str(lab.metadata.get('code_signature')))}"
                if lab.metadata.get("code_signature")
                else ""
            )
            + (
                f" &nbsp;·&nbsp; <a href='{html.escape(str(lab.metadata.get('reference_url')))}' target='_blank' style='color:#D1D5DB;text-decoration:underline;'>MalwareBazaar ↗</a>"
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
                f"border:1px solid {colors['border']};border-radius:4px;padding:0.14rem 0.52rem;"
                f"font-size:0.74rem;margin:0 0.35rem 0.35rem 0;font-family:IBM Plex Mono,monospace;'>{html.escape(cat)}</span>"
            )
        st.markdown("".join(legend_items), unsafe_allow_html=True)

        ctrl1, ctrl2, ctrl3 = st.columns([3.2, 2.2, 1.4])
        with ctrl1:
            if lab.suspicious_strings:
                jump_options = ["— Início do arquivo (0x00000000) —"] + [
                    f"0x{h.offset:06X} · [{h.category}] {h.defanged_value[:56]}"
                    for h in lab.suspicious_strings
                ]
                selected_jump = st.selectbox(
                    "Ir para string suspeita no Hex/ASCII:",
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
        st.markdown("**Strings suspeitas extraídas (defanged)**")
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

        with st.expander("Metadados completos da amostra", expanded=False):
            st.json(lab.metadata)
    else:
        st.warning(lab.note or "Nenhum artefato binário carregado para visualização Hex/ASCII.")

    st.markdown("---")
    with st.expander("Analisar arquivo local ou .zip (senha infected) em memória RAM", expanded=not lab.available):
        st.caption(
            "Envie qualquer artefato suspeito ou .zip baixado do MalwareBazaar (até 8 MB). "
            "Os bytes são lidos exclusivamente em memória (sem escrita em disco e sem execução) "
            "para visualização Hex/ASCII e atualização automática do estágio 05."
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
            if st.button("Inspecionar arquivo em memória", type="primary"):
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
# TAB 5 — Estágio 05: Mapeamento MITRE ATT&CK & Insumos para o SOC
# ===========================================================================
with tab5:
    st.markdown("#### 05 · Mapeamento MITRE ATT&CK e Insumos para o SOC")

    if soc.techniques:
        st.markdown("**Táticas e técnicas mapeadas automaticamente**")
        mitre_rows = [
            {
                "ID ATT&CK": t.technique_id,
                "Tática": t.tactic,
                "Técnica": t.name,
                "Confiança": t.confidence,
                "Evidências Observadas": " | ".join(t.evidence),
                "Contramedida MITRE D3FEND": t.d3fend_countermeasure,
            }
            for t in soc.techniques
        ]
        st.dataframe(mitre_rows, width="stretch", hide_index=True)

        links_md = " &nbsp;·&nbsp; ".join(f"[**{t.technique_id}** ({t.tactic})]({t.mitre_url})" for t in soc.techniques)
        st.markdown(f"**Referências MITRE ATT&CK:** {links_md}")
    else:
        st.info("Nenhuma técnica comportamental específica mapeada para este indicador.")

    st.markdown("---")
    st.markdown("**Insumos prontos para o SOC (copiar e baixar)**")
    st.caption("Use o ícone de cópia no canto superior direito de cada bloco ou faça download do arquivo pronto.")

    sub_yara, sub_spl, sub_json = st.tabs(
        [
            f"Regra YARA ({soc.yara_filename})",
            f"Query Splunk ({soc.splunk_filename})",
            f"Relatório JSON ({soc.json_filename})",
        ]
    )

    with sub_yara:
        st.download_button(
            label=f"Baixar {soc.yara_filename}",
            data=soc.yara_rule.encode("utf-8"),
            file_name=soc.yara_filename,
            mime="text/plain",
            type="primary",
        )
        st.code(soc.yara_rule, language="c")

    with sub_spl:
        st.download_button(
            label=f"Baixar {soc.splunk_filename}",
            data=soc.splunk_spl.encode("utf-8"),
            file_name=soc.splunk_filename,
            mime="text/plain",
            type="primary",
        )
        st.code(soc.splunk_spl, language="sql")

    with sub_json:
        st.download_button(
            label=f"Baixar {soc.json_filename}",
            data=soc.json_report.encode("utf-8"),
            file_name=soc.json_filename,
            mime="application/json",
            type="primary",
        )
        st.code(soc.json_report, language="json")
