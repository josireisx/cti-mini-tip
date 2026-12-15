"""Josi Analyzer Malware Web — Plataforma de Inteligência de Ameaças e Detecção.

Refatoração cirúrgica via Impeccable (critique + distill):
- 100% st.html() para HTML e SVG (zero risco de HTML quebrado pelo parser Markdown).
- Barra de topo plana estilo Andes Design System (sem banner arredondado nem monograma 'JA').
- Sem pílulas pastel redundantes; apenas indicador discreto de ponto + texto.
- Faixa compacta horizontal de metadados (divisores 1px) e faixa de entrega (~56px).
- Botão primário sólido plano (#3483FA, hover #2968C8), Plus Jakarta Sans + JetBrains Mono.
"""

from __future__ import annotations

import html
import time
import streamlit as st

from core.case1_ioc import IOCProfile, classify_and_normalize_ioc
from core.case2_consensus import ConsensusResult, evaluate_consensus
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
from core.ui_landing import (
    GLOBAL_DESIGN_CSS,
    SVG_LINK_EXT,
    SVG_SHIELD_LOCK,
    build_delivery_complete_html,
    build_delivery_loader_html,
    render_landing_page,
    status_dot_html,
)

# ---------------------------------------------------------------------------
# Page Config & Design System (via st.html)
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="Josi Analyzer Malware Web",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.html(GLOBAL_DESIGN_CSS)


# ---------------------------------------------------------------------------
# Pipeline Execution with Live Yellow Delivery Van
# ---------------------------------------------------------------------------
def _run_full_pipeline_with_delivery(
    raw_ioc: str,
    force_demo: bool,
    secrets: AppSecrets,
    loader_slot,
) -> dict:
    """Execute all 5 stages truthfully while advancing the yellow delivery van across 5 real stops:
    Triagem -> Consenso -> Campanha -> Lab RAM -> SOC.
    """
    t0 = time.perf_counter()
    preview = raw_ioc.strip() or "Indicador"

    # Stop 0: Triagem
    loader_slot.html(
        build_delivery_loader_html(
            0,
            "Triagem — classificando indicador por Regex e aplicando defang seguro",
            preview,
        )
    )
    ioc: IOCProfile = classify_and_normalize_ioc(raw_ioc)
    if not ioc.is_valid:
        loader_slot.empty()
        return {"valid": False, "ioc": ioc}

    # Stop 1: Consenso
    loader_slot.html(
        build_delivery_loader_html(
            1,
            "Consenso — consultando fontes independentes em paralelo (regra ≥ 3)",
            ioc.defanged,
        )
    )
    consensus: ConsensusResult = evaluate_consensus(ioc, secrets, force_demo=force_demo)

    # Stop 2: Campanha
    loader_slot.html(
        build_delivery_loader_html(
            2,
            "Campanha — cruzando tags da comunidade com feeds públicos RSS de CTI",
            ioc.defanged,
        )
    )
    campaign: CampaignCorrelationResult = correlate_campaigns(
        ioc=ioc,
        consensus=consensus,
        timeout=secrets.http_timeout,
        force_demo=force_demo,
    )

    # Stop 3: Lab RAM
    loader_slot.html(
        build_delivery_loader_html(
            3,
            "Lab RAM — inspecionando amostra em memória e destacando strings suspeitas",
            ioc.defanged,
        )
    )
    lab: ArtifactLabResult = inspect_artifact_in_memory(ioc, secrets, force_demo=force_demo)

    # Stop 4: SOC
    loader_slot.html(
        build_delivery_loader_html(
            4,
            "SOC — mapeando MITRE ATT&CK e montando o dossiê YARA, Splunk SPL e JSON",
            ioc.defanged,
        )
    )
    soc: SOCArtifactsResult = generate_soc_artifacts(ioc, consensus, campaign, lab)

    elapsed = max(0.1, time.perf_counter() - t0)
    loader_slot.empty()
    return {
        "valid": True,
        "ioc": ioc,
        "consensus": consensus,
        "campaign": campaign,
        "lab": lab,
        "soc": soc,
        "force_demo": force_demo,
        "elapsed_seconds": elapsed,
    }


def _init_session_state() -> None:
    defaults = {
        "app_view": "landing",
        "ioc_input": "",
        "landing_search_ioc": "",
        "pipeline_result": None,
        "hex_offset": 0,
        "pending_run_ioc": None,
        "session_vt_key": "",
        "session_abusech_key": "",
        "session_otx_key": "",
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


def _enter_platform() -> None:
    st.session_state["app_view"] = "workspace"


def _enter_platform_with_phexia() -> None:
    st.session_state["app_view"] = "workspace"
    st.session_state["ioc_input"] = PHEXIA_SHA256
    st.session_state["hex_offset"] = 0
    st.session_state["pending_run_ioc"] = PHEXIA_SHA256


def _enter_from_landing_search() -> None:
    query = st.session_state.get("landing_search_ioc", "").strip()
    st.session_state["app_view"] = "workspace"
    if query:
        st.session_state["ioc_input"] = query
        st.session_state["hex_offset"] = 0
        st.session_state["pending_run_ioc"] = query


def _back_to_landing() -> None:
    st.session_state["app_view"] = "landing"


def _queue_preset_ioc(value: str) -> None:
    st.session_state["app_view"] = "workspace"
    st.session_state["ioc_input"] = value
    st.session_state["hex_offset"] = 0
    st.session_state["pending_run_ioc"] = value


def _queue_enter_submit() -> None:
    val = st.session_state.get("ioc_input", "").strip()
    if val:
        st.session_state["hex_offset"] = 0
        st.session_state["pending_run_ioc"] = val


_init_session_state()

if st.session_state["app_view"] == "landing":
    render_landing_page(
        on_enter_platform=_enter_platform,
        on_enter_phexia_sample=_enter_platform_with_phexia,
        on_search_ioc=_enter_from_landing_search,
        on_quick_preset=_queue_preset_ioc,
    )
    st.stop()

secrets = load_secrets(
    vt_override=st.session_state["session_vt_key"],
    abusech_override=st.session_state["session_abusech_key"],
    otx_override=st.session_state["session_otx_key"],
)


# ---------------------------------------------------------------------------
# Sidebar — Clean Structured Controls (no 'JA' icon box, no bullets)
# ---------------------------------------------------------------------------
with st.sidebar:
    st.html(
        "<div class='sb-header'>"
        "<div class='sb-title'>Josi Analyzer</div>"
        "<div class='sb-sub'>Malware Web</div>"
        "</div>"
    )
    st.button("Voltar à página inicial", width="stretch", on_click=_back_to_landing)

    st.html("<div style='height:0.5rem;'></div>")
    mode_choice = st.radio(
        "Modo de consulta",
        options=[
            "Híbrido (Ao Vivo + Fallback Auto)",
            "Demonstração (Offline / Sem APIs)",
        ],
        index=0,
        help=(
            "No modo Híbrido, consulta APIs reais e feeds RSS ao vivo. "
            "Se alguma chave estiver ausente ou indisponível, ativa fallback automático."
        ),
    )
    force_demo = mode_choice.startswith("Demonstração")

    st.html("<div class='sb-group-title'>Integrações</div>")
    vt_cls, vt_txt = ("sb-val-ok", "Ativa") if secrets.has_vt else ("sb-val-muted", "Sem chave")
    ab_cls, ab_txt = ("sb-val-ok", "API completa") if secrets.has_abusech else ("sb-val-muted", "Feeds 48h")
    otx_cls, otx_txt = ("sb-val-ok", "Chave ativa") if secrets.has_otx else ("sb-val-ok", "Pública")
    zk_cls, zk_txt = ("sb-val-muted", "Pausado") if force_demo else ("sb-val-ok", "Ao vivo")

    st.html(
        "<div class='sb-status-table'>"
        f"<div class='sb-row'><span class='sb-key'>VirusTotal v3</span><span class='{vt_cls}'>{vt_txt}</span></div>"
        f"<div class='sb-row'><span class='sb-key'>abuse.ch</span><span class='{ab_cls}'>{ab_txt}</span></div>"
        f"<div class='sb-row'><span class='sb-key'>AlienVault OTX</span><span class='{otx_cls}'>{otx_txt}</span></div>"
        f"<div class='sb-row'><span class='sb-key'>urlscan, CIRCL e DoH</span><span class='{zk_cls}'>{zk_txt}</span></div>"
        f"<div class='sb-row'><span class='sb-key'>Feeds RSS CTI</span><span class='{zk_cls}'>{zk_txt}</span></div>"
        "</div>"
    )

    with st.expander("Chaves de API na sessão", expanded=False):
        st.caption("Opcional: insira chaves gratuitas válidas apenas nesta sessão do navegador.")
        st.text_input("VT_API_KEY (VirusTotal)", key="session_vt_key", type="password", placeholder="Chave VirusTotal v3")
        st.text_input("ABUSECH_AUTH_KEY (auth.abuse.ch)", key="session_abusech_key", type="password", placeholder="ThreatFox / URLhaus / MalwareBazaar")
        st.text_input("OTX_API_KEY (AlienVault OTX)", key="session_otx_key", type="password", placeholder="Chave OTX (opcional)")
        secrets = load_secrets(
            vt_override=st.session_state["session_vt_key"],
            abusech_override=st.session_state["session_abusech_key"],
            otx_override=st.session_state["session_otx_key"],
        )

    st.html("<div class='sb-group-title'>Indicadores de referência</div>")
    st.button(
        "Amostra Real: Phexia (macOS)",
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
        st.button("URL Dead Drop", width="stretch", on_click=_queue_preset_ioc, args=(PHEXIA_TELEGRAM_URL,))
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
                st.session_state["mb_recent_samples"] = fetch_recent_malwarebazaar_samples(secrets, limit=6)
            recent_list = st.session_state.get("mb_recent_samples") or []
            if recent_list:
                for item in recent_list:
                    label = f"{item['signature']} ({item['file_type']}) - {item['sha256'][:10]}"
                    st.button(
                        label,
                        key=f"mb_pick_{item['sha256']}",
                        width="stretch",
                        on_click=_queue_preset_ioc,
                        args=(item["sha256"],),
                    )
            else:
                st.caption("Liste hashes submetidos hoje no MalwareBazaar para testar todas as etapas ao vivo.")

    res_sidebar = st.session_state.get("pipeline_result")
    if res_sidebar and res_sidebar.get("valid"):
        c2: ConsensusResult = res_sidebar["consensus"]
        c3: CampaignCorrelationResult = res_sidebar["campaign"]
        c4: ArtifactLabResult = res_sidebar["lab"]
        c5: SOCArtifactsResult = res_sidebar["soc"]
        st.html("<div class='sb-group-title'>Resumo da entrega</div>")
        st.html(
            "<div class='sb-status-table'>"
            f"<div class='sb-row'><span class='sb-key'>Triagem</span><span class='sb-val-ok'>{html.escape(res_sidebar['ioc'].ioc_type)}</span></div>"
            f"<div class='sb-row'><span class='sb-key'>Consenso</span><span class='sb-val-ok'>{c2.confirmed_sources}/{c2.total_sources_checked}</span></div>"
            f"<div class='sb-row'><span class='sb-key'>Campanhas</span><span class='sb-val-ok'>{len(c3.campaigns)}</span></div>"
            f"<div class='sb-row'><span class='sb-key'>Strings em RAM</span><span class='sb-val-ok'>{len(c4.suspicious_strings)}</span></div>"
            f"<div class='sb-row'><span class='sb-key'>Técnicas MITRE</span><span class='sb-val-ok'>{len(c5.techniques)}</span></div>"
            "</div>"
        )


# ---------------------------------------------------------------------------
# Single Clean Minimalist Workspace Top Bar (No double yellow bar)
# ---------------------------------------------------------------------------
st.html(
    "<div class='ws-topbar'>"
    "<div>"
    "<span class='ws-brand-name'><span class='landing-nav-accent'></span>Josi Analyzer Malware Web</span>"
    "<div class='ws-brand-sub'>Triagem de indicadores, consenso multi-fonte, laboratório em RAM e exportação SOC</div>"
    "</div>"
    "<div class='ws-brand-owner'>Por Josi</div>"
    "</div>"
)

in_col, btn_run_col, btn_demo_col = st.columns([4.6, 1.4, 2.35])
with in_col:
    user_ioc = st.text_input(
        "Indicador de Comprometimento",
        key="ioc_input",
        placeholder="Cole um SHA-256, MD5, domínio ou URL e pressione Enter...",
        label_visibility="collapsed",
        on_change=_queue_enter_submit,
    )
with btn_run_col:
    run_clicked = st.button("Analisar IOC", width="stretch", type="primary")
with btn_demo_col:
    st.button(
        "Investigar Phexia (macOS)",
        width="stretch",
        on_click=_queue_preset_ioc,
        args=(PHEXIA_SHA256,),
    )

# Live delivery truck slot rendered via .html()
delivery_slot = st.empty()

pending_ioc = st.session_state.pop("pending_run_ioc", None)
if pending_ioc:
    st.session_state["pipeline_result"] = _run_full_pipeline_with_delivery(
        pending_ioc, force_demo, secrets, delivery_slot
    )
elif run_clicked:
    st.session_state["hex_offset"] = 0
    st.session_state["pipeline_result"] = _run_full_pipeline_with_delivery(
        user_ioc, force_demo, secrets, delivery_slot
    )


# ---------------------------------------------------------------------------
# Empty State
# ---------------------------------------------------------------------------
result = st.session_state.get("pipeline_result")

if result is None:
    st.info(
        "Cole qualquer **SHA-256, MD5, domínio ou URL** na barra de busca acima ou clique em "
        "**Investigar Phexia (macOS)** para despachar a análise."
    )
    st.html(
        "<div class='ml-workflow-list' style='margin-top:0.75rem;'>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>1. Triagem e Defang</div><div class='ml-wf-desc'>Classifica SHA-256, MD5, SHA-1, domínio, URL e IPv4 por Regex com defang seguro e cálculo de entropia.</div></div>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>2. Consenso (≥ 3 fontes)</div><div class='ml-wf-desc'>Consulta VirusTotal, ThreatFox, URLhaus, OTX, urlscan.io, CIRCL NSRL e Team Cymru em paralelo.</div></div>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>3. Campanhas e RSS</div><div class='ml-wf-desc'>Correlaciona tags da comunidade com BleepingComputer, The Hacker News, ESET e Censys ao vivo.</div></div>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>4. Lab Hex / ASCII</div><div class='ml-wf-desc'>Inspeciona amostras do MalwareBazaar ou arquivos locais .zip (senha infected) 100% em memória RAM.</div></div>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>5. MITRE e SOC</div><div class='ml-wf-desc'>Mapeia técnicas ATT&amp;CK e D3FEND e gera downloads em YARA (.yar), Splunk SPL (.spl) e JSON.</div></div>"
        "</div>"
    )
    st.stop()

if not result.get("valid"):
    bad_ioc: IOCProfile = result["ioc"]
    st.error(f"Triagem de IOC — Entrada inválida: {bad_ioc.validation_message}")
    st.stop()


# ---------------------------------------------------------------------------
# Compact (~56px) Delivery Arrival Strip + Flat Horizontal Metadata Strip
# ---------------------------------------------------------------------------
ioc: IOCProfile = result["ioc"]
consensus: ConsensusResult = result["consensus"]
campaign: CampaignCorrelationResult = result["campaign"]
lab: ArtifactLabResult = result["lab"]
soc: SOCArtifactsResult = result["soc"]
elapsed_sec: float = float(result.get("elapsed_seconds") or 0.8)

st.html(
    build_delivery_complete_html(
        elapsed_sec,
        ioc.defanged,
        consensus.status,
        badge_level=consensus.badge_level,
    )
)

camp_short = campaign.primary_campaign if len(campaign.primary_campaign) <= 32 else campaign.primary_campaign[:29] + "..."
consensus_short = f"{consensus.confirmed_sources}/{consensus.total_sources_checked} fontes"

st.html(
    "<div class='meta-strip'>"
    f"<div class='meta-cell'><div class='meta-key'>Indicador</div><div class='meta-val'>{html.escape(ioc.ioc_type)} · {html.escape(ioc.tlp)}</div></div>"
    f"<div class='meta-cell'><div class='meta-key'>Consenso (≥ {consensus.threshold})</div><div class='meta-val'>{status_dot_html(consensus_short, consensus.badge_level)}</div></div>"
    f"<div class='meta-cell'><div class='meta-key'>Campanha</div><div class='meta-val'>{html.escape(camp_short)}</div></div>"
    f"<div class='meta-cell'><div class='meta-key'>Lab em RAM</div><div class='meta-val'>{len(lab.suspicious_strings)} strings suspeitas</div></div>"
    f"<div class='meta-cell'><div class='meta-key'>MITRE ATT&amp;CK</div><div class='meta-val'>{len(soc.techniques)} técnicas · YARA/SPL/JSON</div></div>"
    "</div>"
)

# ---------------------------------------------------------------------------
# 5-Stage Navigation Tabs
# ---------------------------------------------------------------------------
tab1, tab2, tab3, tab4, tab5 = st.tabs(
    [
        "1. Triagem e Defang",
        "2. Consenso (≥ 3)",
        "3. Campanhas e RSS",
        "4. Lab Hex / ASCII",
        "5. MITRE e SOC",
    ]
)


# ===========================================================================
# TAB 1 — Triagem e Defang (Zero redundant pills underneath title!)
# ===========================================================================
with tab1:
    st.html(
        "<div class='ml-tab-heading'>Triagem, Normalização e Defang Seguro</div>"
        f"<div class='ml-tab-meta'><span>{html.escape(ioc.ioc_type)}</span><span>·</span>"
        f"<span>{html.escape(ioc.tlp)}</span><span>·</span><span>{html.escape(ioc.ingested_at_utc)}</span></div>"
    )

    col_a, col_b = st.columns([3, 2], gap="large")
    with col_a:
        st.markdown("**Versão Defanged (segura para relatórios e chamados)**")
        st.html(f"<div class='defang-box'>{html.escape(ioc.defanged)}</div>")
        st.caption("Neutralizada contra cliques acidentais (ex.: `kys[.]li`, `hxxps://...`).")

        st.markdown("**Ficha normalizada do indicador**")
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
        st.markdown("**Pivoting externo rápido**")
        pivot_links_html = "".join(
            f"<a class='ml-pivot-link' href='{html.escape(link)}' target='_blank'>"
            f"<span>{html.escape(label)}</span>{SVG_LINK_EXT}</a>"
            for label, link in ioc.pivot_links.items()
        )
        st.html(f"<div class='ml-pivot-grid'>{pivot_links_html}</div>")

        st.html("<div style='height:0.8rem;'></div>")
        st.markdown("**Copiar IOC Defanged**")
        st.code(ioc.defanged, language="text")


# ===========================================================================
# TAB 2 — Consenso Multi-Fonte (Regra >= 3)
# ===========================================================================
with tab2:
    st.html(
        "<div class='ml-tab-heading'>Validação por Consenso da Comunidade (Regra ≥ 3 Fontes)</div>"
        f"<div class='ml-tab-meta'>{status_dot_html(consensus.status, consensus.badge_level)}"
        f"<span>·</span><span>{html.escape(consensus.overall_data_mode)}</span>"
        f"<span>·</span><span>{consensus.confirmed_sources} de {consensus.total_sources_checked} fontes independentes ({consensus.total_community_reports} relatos)</span></div>"
    )

    progress_val = min(1.0, consensus.confirmed_sources / max(1, consensus.total_sources_checked))
    st.progress(
        progress_val,
        text=f"Regra de consenso: {consensus.confirmed_sources} de {consensus.total_sources_checked} fontes independentes (mínimo: {consensus.threshold} para Validado)",
    )

    if consensus.aggregated_tags:
        tags_text = "".join(
            f"<span class='tag-inline-item'>#{html.escape(t)}</span>"
            for t in consensus.aggregated_tags[:18]
        )
        st.html(
            "<div class='tag-inline-list' style='margin:0.5rem 0 0.85rem 0;'>"
            f"<strong style='color:var(--ink-primary);margin-right:0.5rem;'>Tags da comunidade:</strong>{tags_text}"
            "</div>"
        )

    for row_start in range(0, len(consensus.sources), 2):
        cols = st.columns(2, gap="medium")
        for idx, col in enumerate(cols):
            if row_start + idx >= len(consensus.sources):
                continue
            src = consensus.sources[row_start + idx]
            with col:
                if src.is_benign_baseline:
                    verdict_html = status_dot_html("Baseline", "info")
                elif src.reported:
                    verdict_html = status_dot_html("Reportado", "danger")
                else:
                    verdict_html = status_dot_html("Sem relato", "neutral")

                ref_link = (
                    f"<a href='{html.escape(src.reference_url)}' target='_blank' "
                    f"style='color:var(--ml-blue);font-weight:600;text-decoration:none;'>Abrir fonte{SVG_LINK_EXT}</a>"
                    if src.reference_url
                    else ""
                )
                st.html(
                    "<div class='soc-card'>"
                    "<div style='display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;'>"
                    f"<span style='font-weight:700;font-size:0.95rem;color:var(--ml-navy);'>{html.escape(src.source)}</span>"
                    f"<div>{verdict_html} <span style='font-size:0.78rem;color:var(--ink-muted);margin-left:0.45rem;'>{html.escape(src.data_mode)}</span></div>"
                    "</div>"
                    "<div style='font-size:0.81rem;color:var(--ink-muted);margin:0.42rem 0;'>"
                    f"Família: <strong style='color:var(--ink-primary);'>{html.escape(src.malware_family)}</strong> · "
                    f"Confiança: <strong style='color:var(--ink-primary);'>{html.escape(src.confidence_label)}</strong> · "
                    f"1ª obs.: {html.escape(src.first_seen)}"
                    "</div>"
                    f"<div class='ml-prose-body' style='margin-bottom:0.45rem;'>{html.escape(src.summary)}</div>"
                    "<div style='display:flex;justify-content:space-between;align-items:center;font-size:0.78rem;color:var(--ink-muted);'>"
                    f"<span>{html.escape(src.note)}</span>{ref_link}"
                    "</div>"
                    "</div>"
                )


# ===========================================================================
# TAB 3 — Campanhas e Feeds RSS Públicos
# ===========================================================================
with tab3:
    camp_dot = status_dot_html(
        "Campanha confirmada" if campaign.correlated else "Sem vínculo confirmado",
        "success" if campaign.correlated else "neutral",
    )
    st.html(
        "<div class='ml-tab-heading'>Correlação de Campanha (Feeds RSS Públicos + Comunidade)</div>"
        f"<div class='ml-tab-meta'>{camp_dot}<span>·</span>"
        f"<span>{html.escape(campaign.data_mode)}</span><span>·</span>"
        f"<span>Feeds RSS online: {campaign.feeds_online}/{campaign.feeds_total}</span></div>"
    )

    feed_rows_status = [
        {"Feed CTI": fname, "Status": fstatus}
        for fname, fstatus in campaign.feed_statuses.items()
    ]
    st.dataframe(feed_rows_status, width="stretch", hide_index=True)

    if campaign.campaigns:
        st.markdown("**Campanhas correlacionadas**")
        for camp in campaign.campaigns:
            kws_text = ", ".join(camp.matched_keywords[:12])
            st.html(
                "<div class='soc-summary-box'>"
                "<div style='display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:0.5rem;'>"
                f"<span style='font-size:1.02rem;font-weight:700;color:var(--ml-navy);'>{html.escape(camp.campaign_name)}</span>"
                f"<span style='font-size:0.81rem;color:var(--ink-secondary);'>Severidade: <strong>{html.escape(camp.severity)}</strong> · {html.escape(camp.confidence)} · {html.escape(camp.source_type)}</span>"
                "</div>"
                f"<div style='font-size:0.83rem;color:var(--ink-muted);margin:0.35rem 0;'>Ecossistema / Ator: {html.escape(camp.threat_actor_ecosystem)}</div>"
                f"<div class='ml-prose-body' style='margin:0.45rem 0;'>{html.escape(camp.summary)}</div>"
                f"<div style='font-size:0.80rem;color:var(--ink-muted);margin-top:0.45rem;'>Termos cruzados: <span style='color:var(--ink-primary);'>{html.escape(kws_text)}</span></div>"
                "</div>"
            )
            with st.expander(f"Referências oficiais — {camp.campaign_name}", expanded=True):
                ref_rows = [
                    {
                        "Fonte": ref["source"],
                        "Publicado": ref.get("published", "N/D"),
                        "Publicação": ref["title"],
                        "Link": ref["url"],
                    }
                    for ref in camp.references
                ]
                st.dataframe(
                    ref_rows,
                    width="stretch",
                    hide_index=True,
                    column_config={"Link": st.column_config.LinkColumn("Referência", display_text="Abrir")},
                )
    else:
        st.warning("Nenhuma campanha pública conhecida foi correlacionada automaticamente com as tags atuais.")

    if campaign.matched_rss_articles:
        st.markdown("**Artigos RSS ao vivo com correspondência direta**")
        matched_rows = [
            {
                "Feed": art.feed_name,
                "Artigo": art.title,
                "Termos": ", ".join(art.matched_terms),
                "Link": art.link,
            }
            for art in campaign.matched_rss_articles
        ]
        st.dataframe(
            matched_rows,
            width="stretch",
            hide_index=True,
            column_config={"Link": st.column_config.LinkColumn("Abrir", display_text="Ler")},
        )

    if campaign.recent_rss_articles:
        with st.expander(f"Monitor de feeds RSS CTI ao vivo ({len(campaign.recent_rss_articles)} artigos recentes)", expanded=False):
            rss_rows = [
                {
                    "Match": "Sim" if art.is_match else "Não",
                    "Feed": art.feed_name,
                    "Título": art.title,
                    "Link": art.link,
                }
                for art in campaign.recent_rss_articles
            ]
            st.dataframe(
                rss_rows,
                width="stretch",
                hide_index=True,
                column_config={"Link": st.column_config.LinkColumn("Abrir", display_text="Ler")},
            )


# ===========================================================================
# TAB 4 — Laboratório Seguro de Visualização (Hex / ASCII em RAM)
# ===========================================================================
with tab4:
    lab_level = "success" if lab.available else ("warning" if "METADADOS" in lab.data_mode else "neutral")
    st.html(
        "<div class='ml-tab-heading'>Laboratório Seguro de Visualização (MalwareBazaar + Hex / ASCII)</div>"
        f"<div class='ml-tab-meta'>{status_dot_html(lab.data_mode, lab_level)}</div>"
        f"<div class='security-line'>{SVG_SHIELD_LOCK}<span>{html.escape(lab.security_banner)}</span></div>"
    )

    if lab.available and lab.buffer_size > 0:
        if lab.note:
            st.caption(lab.note)
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Arquivo / Assinatura", str(lab.metadata.get("file_name", "N/D")), str(lab.metadata.get("signature", "")))
        m2.metric("Tamanho em Memória", f"{lab.buffer_size:,} bytes")
        m3.metric("Strings ASCII Extraídas", f"{lab.all_ascii_strings_count}")
        m4.metric("Strings Suspeitas", f"{len(lab.suspicious_strings)}")

        sig_part = (
            f" · <strong>Assinatura:</strong> {html.escape(str(lab.metadata.get('code_signature')))}"
            if lab.metadata.get("code_signature")
            else ""
        )
        ref_part = (
            f" · <a href='{html.escape(str(lab.metadata.get('reference_url')))}' target='_blank' "
            f"style='color:var(--ml-blue);font-weight:600;text-decoration:none;'>MalwareBazaar{SVG_LINK_EXT}</a>"
            if lab.metadata.get("reference_url")
            else ""
        )
        st.html(
            "<div class='soc-card' style='padding:0.65rem 1rem;font-size:0.84rem;'>"
            f"<strong>Formato (Magic Bytes):</strong> <span style='color:var(--ml-navy);font-family:JetBrains Mono,monospace;font-weight:600;'>{html.escape(lab.binary_magic)}</span>"
            f"{sig_part}{ref_part}</div>"
        )

        legend_html = "".join(
            f"<span style='display:inline-block;background:var(--term-bg);color:{colors['text']};"
            f"border:1px solid {colors['border']};border-radius:4px;padding:0.14rem 0.52rem;"
            f"font-size:0.74rem;margin:0 0.35rem 0.4rem 0;'>{html.escape(cat)}</span>"
            for cat, colors in CATEGORY_COLORS.items()
        )
        st.html(f"<div>{legend_html}</div>")

        ctrl1, ctrl2, ctrl3 = st.columns([3.2, 2.2, 1.4])
        with ctrl1:
            if lab.suspicious_strings:
                jump_options = ["Início do arquivo (0x00000000)"] + [
                    f"0x{h.offset:06X} - [{h.category}] {h.defanged_value[:56]}"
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
        st.html(hex_html)

        st.html("<div style='height:0.8rem;'></div>")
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
        if lab.metadata and lab.metadata.get("sha256_hash"):
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Arquivo", str(lab.metadata.get("file_name", "N/D")))
            m2.metric("Assinatura", str(lab.metadata.get("signature", "N/D")))
            m3.metric("Tamanho", f"{int(lab.metadata.get('file_size') or 0):,} bytes")
            m4.metric("Tipo", str(lab.metadata.get("file_type", "N/D")))
            if lab.metadata.get("reference_url"):
                st.html(
                    f"<a class='ml-pivot-link' style='display:inline-flex;margin-bottom:0.65rem;' "
                    f"href='{html.escape(str(lab.metadata['reference_url']))}' target='_blank'>"
                    f"<span>Abrir amostra no MalwareBazaar (baixar .zip)</span>{SVG_LINK_EXT}</a>"
                )
            with st.expander("Metadados obtidos ao vivo no MalwareBazaar", expanded=True):
                st.json(lab.metadata)

    st.markdown("---")
    with st.expander("Analisar arquivo local ou .zip (senha infected) em memória RAM", expanded=not lab.available):
        st.caption(
            "Envie qualquer artefato suspeito ou .zip baixado do MalwareBazaar (até 8 MB). "
            "Os bytes são lidos exclusivamente em memória (sem escrita em disco e sem execução) "
            "para visualização Hex/ASCII e atualização automática da etapa MITRE e SOC."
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
# TAB 5 — MITRE ATT&CK e Insumos para o SOC
# ===========================================================================
with tab5:
    st.html("<div class='ml-tab-heading'>Mapeamento MITRE ATT&amp;CK e Insumos para o SOC</div>")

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
                "Documentação": t.mitre_url,
            }
            for t in soc.techniques
        ]
        st.dataframe(
            mitre_rows,
            width="stretch",
            hide_index=True,
            column_config={"Documentação": st.column_config.LinkColumn("MITRE", display_text="Abrir")},
        )
    else:
        st.info("Nenhuma técnica comportamental específica mapeada para este indicador.")

    st.markdown("---")
    st.markdown("**Insumos prontos para o SOC (copiar e baixar)**")
    st.caption("Use o botão de cópia no canto superior direito de cada bloco ou faça o download do arquivo pronto.")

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
