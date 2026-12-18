"""Josi Analyzer Malware Web — Plataforma de Inteligência de Ameaças e Detecção.

Interface destilada (/impeccable distill):
- Sem sidebar, sem seletores técnicos expostos e sem chrome padrão do Streamlit.
- Modo Híbrido (Ao Vivo + Fallback automático) fixo nos bastidores via st.secrets / env.
- Navbar minimalista única com "Voltar ao início" discreto, barra de busca central e
  atalhos sutis em linha.
- 100% st.html() para HTML/SVG + caminhão amarelo do Mercado Livre em 5 etapas reais.
"""

from __future__ import annotations

import html
from datetime import datetime
import json
import sys
import time
import streamlit as st

# O Streamlit Cloud troca os arquivos com o processo ligado e pode manter módulos antigos em memória.
# Se o ui_lab carregado for de uma versão anterior, descarta os módulos do projeto para importar os atuais.
if "core.ui_lab" in sys.modules and not hasattr(sys.modules["core.ui_lab"], "render_pre_exec_report"):
    for _name in [m for m in sys.modules if m == "core" or m.startswith("core.")]:
        del sys.modules[_name]

from core.case1_ioc import IOCProfile, classify_and_normalize_ioc
from core.case2_consensus import ConsensusResult, evaluate_consensus
from core.case3_campaign import CampaignCorrelationResult, correlate_campaigns
from core.case4_hex_lab import (
    ArtifactLabResult,
    fetch_recent_malwarebazaar_samples,
    inspect_artifact_in_memory,
    inspect_uploaded_bytes_in_memory,
)
from core.case5_soc_outputs import SOCArtifactsResult, generate_soc_artifacts
from core.ai_triage import TriageOutcome, load_triage_config, password_ok, run_triage, supported
from core.config import AppSecrets, load_secrets
from core.demo_data import (
    PHEXIA_DOMAIN,
    PHEXIA_SHA256,
    PHEXIA_TELEGRAM_URL,
)
from core.pre_exec_inspector import (
    PreExecutionReport,
    analyze_url_passive,
    evaluate_bytes_pre_execution,
    fetch_and_inspect_url_in_memory,
)
from core.ui_lab import render_lab_explorer, render_pre_exec_report, render_verdict
from core.ui_landing import (
    GLOBAL_DESIGN_CSS,
    SVG_LINK_EXT,
    SVG_SHIELD_LOCK,
    build_delivery_loader_html,
    render_landing_page,
    status_dot_html,
)

# ---------------------------------------------------------------------------
# Page Config — Sidebar collapsed & hidden globally via CSS
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="Josi Analyzer Malware Web",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.html(GLOBAL_DESIGN_CSS)


# ---------------------------------------------------------------------------
# Automatic Behind-the-Scenes Hybrid Pipeline (Live APIs + Graceful Fallback)
# ---------------------------------------------------------------------------
def _run_full_pipeline_with_delivery(
    raw_ioc: str,
    secrets: AppSecrets,
    loader_slot,
) -> dict:
    """Execute all 5 stages in Hybrid mode (Live + auto fallback) with 5-stop ML delivery van."""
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
    consensus: ConsensusResult = evaluate_consensus(ioc, secrets, force_demo=False)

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
        force_demo=False,
    )

    # Stop 3: Lab RAM
    loader_slot.html(
        build_delivery_loader_html(
            3,
            "Lab RAM — inspecionando amostra em memória e destacando strings suspeitas",
            ioc.defanged,
        )
    )
    lab: ArtifactLabResult = inspect_artifact_in_memory(ioc, secrets, force_demo=False)

    # Stop 4: SOC
    loader_slot.html(
        build_delivery_loader_html(
            4,
            "SOC — mapeando MITRE ATT&CK e montando o dossiê YARA, Splunk SPL e JSON",
            ioc.defanged,
        )
    )
    soc: SOCArtifactsResult = generate_soc_artifacts(ioc, consensus, campaign, lab)
    pre_exec: PreExecutionReport | None = (
        analyze_url_passive(ioc.normalized) if ioc.ioc_type == "URL" else None
    )

    elapsed = max(0.1, time.perf_counter() - t0)
    loader_slot.empty()
    return {
        "valid": True,
        "ioc": ioc,
        "consensus": consensus,
        "campaign": campaign,
        "lab": lab,
        "soc": soc,
        "pre_exec": pre_exec,
        "elapsed_seconds": elapsed,
    }


def _run_file_pre_exec_pipeline(
    filename: str,
    file_bytes: bytes,
    zip_password: str,
    secrets: AppSecrets,
    loader_slot,
) -> dict:
    """Evaluate a downloaded file BEFORE execution across all 5 CTI stages strictly in RAM."""
    t0 = time.perf_counter()

    # Stop 0: Triagem em RAM
    loader_slot.html(
        build_delivery_loader_html(
            0,
            "Pré-execução — calculando SHA-256, Magic Bytes e entropia 100% em RAM",
            filename,
        )
    )
    pre_exec, lab = evaluate_bytes_pre_execution(
        filename=filename,
        payload=file_bytes,
        zip_password=zip_password,
    )
    ioc: IOCProfile = classify_and_normalize_ioc(pre_exec.payload_sha256)

    # Stop 1: Consenso pelo SHA-256 real do arquivo
    loader_slot.html(
        build_delivery_loader_html(
            1,
            "Consenso — verificando o SHA-256 do download em fontes independentes (regra ≥ 3)",
            ioc.defanged,
        )
    )
    consensus: ConsensusResult = evaluate_consensus(ioc, secrets, force_demo=False)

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
        force_demo=False,
    )

    # Stop 3: Lab RAM
    loader_slot.html(
        build_delivery_loader_html(
            3,
            "Lab RAM — indexando strings ASCII e UTF-16LE para visualização Hex segura",
            filename,
        )
    )

    # Stop 4: SOC
    loader_slot.html(
        build_delivery_loader_html(
            4,
            "SOC — mapeando MITRE ATT&CK e gerando YARA, Splunk SPL e JSON do download",
            filename,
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
        "pre_exec": pre_exec,
        "elapsed_seconds": elapsed,
    }


def _inspect_url_active_and_update(
    current_result: dict,
    secrets: AppSecrets,
) -> dict:
    """Safely fetch URL content in RAM (SSRF-guarded) and enrich Consensus, Lab, Campaign & SOC."""
    ioc: IOCProfile = current_result["ioc"]
    consensus: ConsensusResult = current_result["consensus"]
    campaign: CampaignCorrelationResult = current_result["campaign"]
    lab: ArtifactLabResult = current_result["lab"]

    report, fetched_lab = fetch_and_inspect_url_in_memory(
        ioc.normalized,
        timeout=max(secrets.http_timeout, 12.0),
    )
    updated = dict(current_result)
    updated["pre_exec"] = report

    if fetched_lab is not None:
        updated["lab"] = fetched_lab
        # Also evaluate Consensus for the downloaded file's SHA-256
        if report.payload_sha256:
            hash_ioc = classify_and_normalize_ioc(report.payload_sha256)
            if hash_ioc.is_valid:
                hash_consensus = evaluate_consensus(hash_ioc, secrets, force_demo=False)
                if hash_consensus.confirmed_sources > consensus.confirmed_sources:
                    consensus = hash_consensus
                    updated["consensus"] = hash_consensus
                    campaign = correlate_campaigns(
                        ioc=hash_ioc,
                        consensus=hash_consensus,
                        timeout=secrets.http_timeout,
                        force_demo=False,
                    )
                    updated["campaign"] = campaign
        updated["soc"] = generate_soc_artifacts(ioc, consensus, campaign, fetched_lab)
    else:
        updated["lab"] = lab
    return updated


def _init_session_state() -> None:
    defaults = {
        "app_view": "landing",
        "ioc_input": "",
        "landing_search_ioc": "",
        "pipeline_result": None,
        "pending_run_ioc": None,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


def _enter_platform() -> None:
    st.session_state["app_view"] = "workspace"


def _enter_platform_with_phexia() -> None:
    st.session_state["app_view"] = "workspace"
    st.session_state["ioc_input"] = PHEXIA_SHA256
    st.session_state["pending_run_ioc"] = PHEXIA_SHA256


def _enter_from_landing_search() -> None:
    query = st.session_state.get("landing_search_ioc", "").strip()
    st.session_state["app_view"] = "workspace"
    if query:
        st.session_state["ioc_input"] = query
        st.session_state["pending_run_ioc"] = query


def _back_to_landing() -> None:
    st.session_state["app_view"] = "landing"


def _queue_preset_ioc(value: str) -> None:
    st.session_state["app_view"] = "workspace"
    st.session_state["ioc_input"] = value
    st.session_state["pending_run_ioc"] = value


def _queue_enter_submit() -> None:
    val = st.session_state.get("ioc_input", "").strip()
    if val:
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

# Ao sair da página inicial, o Streamlit mantém os elementos antigos esmaecidos até a análise terminar.
# Esconde esses restos da página inicial para não aparecerem por cima da plataforma.
st.html(
    "<style>:is(.st-key-stage, .st-key-hero_panel, .st-key-hero_copy, .st-key-outro_panel, .st-key-outro_copy)"
    " [data-stale='true'] { display: none !important; }</style>"
)

# Secrets read exclusively behind the scenes from st.secrets / env
secrets = load_secrets()


# ---------------------------------------------------------------------------
# Single Minimalist Workspace Top Navbar (with discreet "Voltar ao início")
# ---------------------------------------------------------------------------
nav_l, nav_r = st.columns([4.4, 1.2], vertical_alignment="center")
with nav_l:
    st.html(
        "<div class='landing-nav-title'>"
        "<span class='landing-nav-accent'></span>"
        "<span>Josi Analyzer Malware Web</span>"
        "</div>"
    )
with nav_r:
    st.button(
        "Voltar ao início",
        key="ws_nav_home",
        width="stretch",
        on_click=_back_to_landing,
    )
st.html("<div class='landing-nav-rule' style='margin-bottom:1.15rem;'></div>")


# ---------------------------------------------------------------------------
# Central Search Bar + Subtle Inline Shortcuts Underneath (Zero Big Buttons)
# ---------------------------------------------------------------------------
in_col, btn_run_col = st.columns([5.2, 1.2])
with in_col:
    user_ioc = st.text_input(
        "Indicador de Comprometimento",
        key="ioc_input",
        placeholder="Cole um SHA-256, MD5, domínio ou URL e pressione Enter...",
        label_visibility="collapsed",
        on_change=_queue_enter_submit,
    )
with btn_run_col:
    run_clicked = st.button("Analisar", width="stretch", type="primary")

# Subtle inline text-link shortcuts (no large boxes, no clipped labels)
q_lbl, q1, q2, q3, q4, _q_spacer = st.columns([0.85, 1.15, 1.15, 1.05, 0.9, 2.9], vertical_alignment="center")
with q_lbl:
    st.html("<div class='quick-prefix'>Testar com:</div>")
with q1:
    st.button("Phexia (macOS)", key="quick_phexia", on_click=_queue_preset_ioc, args=(PHEXIA_SHA256,))
with q2:
    st.button("Domínio C2", key="quick_domain", on_click=_queue_preset_ioc, args=(PHEXIA_DOMAIN,))
with q3:
    st.button("URL Dead Drop", key="quick_url", on_click=_queue_preset_ioc, args=(PHEXIA_TELEGRAM_URL,))
with q4:
    st.button(
        "Hash EICAR",
        key="quick_eicar",
        on_click=_queue_preset_ioc,
        args=("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",),
    )

# Discreet Pre-Execution File Check (for downloads before opening/running)
with st.expander("Avaliar download / arquivo antes de executar (100% em memória RAM)", expanded=False):
    st.caption(
        "Recebeu ou baixou um arquivo (.exe, .dmg, .zip, .pdf, .ps1, .sh, .docm — até 8 MB)? "
        "Envie aqui antes de abrir: o sistema calcula o SHA-256 em RAM, consulta o Consenso (≥ 3), "
        "abre o Hex/ASCII e gera YARA/SPL/JSON sem nunca gravar em disco nem executar."
    )
    pf_c1, pf_c2, pf_c3 = st.columns([3.0, 1.1, 1.3], vertical_alignment="bottom")
    with pf_c1:
        top_uploaded = st.file_uploader(
            "Selecione o arquivo baixado para inspecionar antes de executar:",
            key="top_pre_exec_uploader",
            label_visibility="collapsed",
        )
    with pf_c2:
        top_zip_pwd = st.text_input("Senha .zip", value="infected", type="password", key="top_pre_exec_pwd")
    with pf_c3:
        run_file_pre_exec = st.button(
            "Avaliar antes de abrir",
            key="top_pre_exec_btn",
            type="primary",
            width="stretch",
            disabled=top_uploaded is None,
        )

# Live 5-stop Mercado Livre yellow delivery truck slot
delivery_slot = st.empty()

pending_ioc = st.session_state.pop("pending_run_ioc", None)
if run_file_pre_exec and top_uploaded is not None:
    st.session_state["pipeline_result"] = _run_file_pre_exec_pipeline(
        filename=top_uploaded.name,
        file_bytes=top_uploaded.getvalue(),
        zip_password=top_zip_pwd,
        secrets=secrets,
        loader_slot=delivery_slot,
    )
elif pending_ioc:
    st.session_state["pipeline_result"] = _run_full_pipeline_with_delivery(
        pending_ioc, secrets, delivery_slot
    )
elif run_clicked:
    st.session_state["pipeline_result"] = _run_full_pipeline_with_delivery(
        user_ioc, secrets, delivery_slot
    )


# ---------------------------------------------------------------------------
# Empty State
# ---------------------------------------------------------------------------
result = st.session_state.get("pipeline_result")

if result is None:
    st.html(
        "<div class='ml-workflow-list' style='margin-top:0.85rem;'>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>1. Triagem e Defang</div><div class='ml-wf-desc'>Classifica SHA-256, MD5, SHA-1, domínio, URL e IPv4 por Regex com defang seguro e cálculo de entropia.</div></div>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>2. Consenso (≥ 3 fontes)</div><div class='ml-wf-desc'>Consulta VirusTotal, ThreatFox, URLhaus, OTX, urlscan.io, CIRCL NSRL e Team Cymru em paralelo.</div></div>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>3. Campanhas e RSS</div><div class='ml-wf-desc'>Correlaciona tags da comunidade com BleepingComputer, The Hacker News, ESET e Censys ao vivo.</div></div>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>4. Lab Hex / ASCII</div><div class='ml-wf-desc'>Inspeciona amostras do MalwareBazaar ou arquivos locais .zip (senha infected) 100% em memória RAM.</div></div>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>5. MITRE e SOC</div><div class='ml-wf-desc'>Mapeia técnicas ATT&amp;CK e D3FEND e gera downloads em YARA (.yar), Splunk SPL (.spl) e JSON.</div></div>"
        "<div class='ml-workflow-row'><div class='ml-wf-name'>6. Triagem com IA (API)</div><div class='ml-wf-desc'>Envia o indicador à API do desafio, que filtra o ruído da sandbox e usa LangGraph com Gemini para atribuir a família.</div></div>"
        "</div>"
    )
    st.stop()

if not result.get("valid"):
    bad_ioc: IOCProfile = result["ioc"]
    st.error(f"Triagem de IOC — Entrada inválida: {bad_ioc.validation_message}")
    st.stop()


# ---------------------------------------------------------------------------
# Faixa do veredito: família, consenso e downloads para o SOC
# ---------------------------------------------------------------------------
ioc: IOCProfile = result["ioc"]
consensus: ConsensusResult = result["consensus"]
campaign: CampaignCorrelationResult = result["campaign"]
lab: ArtifactLabResult = result["lab"]
soc: SOCArtifactsResult = result["soc"]
pre_exec: PreExecutionReport | None = result.get("pre_exec")
elapsed_sec: float = float(result.get("elapsed_seconds") or 0.8)

render_verdict(ioc, consensus, campaign, lab, soc, elapsed_sec, pre_exec=pre_exec)

# ---------------------------------------------------------------------------
# 5-Stage Navigation Tabs
# ---------------------------------------------------------------------------
tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs(
    [
        "1. Triagem e Defang",
        "2. Consenso (≥ 3)",
        "3. Campanhas e RSS",
        "4. Lab Hex / ASCII",
        "5. MITRE e SOC",
        "6. Triagem com IA (API)",
    ]
)


# ===========================================================================
# TAB 1 — Triagem e Defang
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

    if pre_exec is not None or ioc.ioc_type == "URL":
        active_pre_exec = pre_exec or analyze_url_passive(ioc.normalized)
        render_pre_exec_report(active_pre_exec)
        if ioc.ioc_type == "URL" and not active_pre_exec.active_fetched:
            st.caption(
                "Inspeção ativa sob demanda: baixa os bytes da URL 100% em RAM com proteção SSRF "
                "(sem gravar em disco, sem executar JS/binário, limite 8 MB), verifica cadeia de redirects, "
                "MIME falsificado, SHA-256 no Consenso e abre direto no Lab Hex/ASCII."
            )
            if st.button(
                "Baixar e inspecionar conteúdo da URL em RAM (sem executar)",
                key="tab1_active_url_inspect_btn",
                type="primary",
            ):
                with st.spinner("Inspecionando URL/download em memória RAM com proteção SSRF..."):
                    st.session_state["pipeline_result"] = _inspect_url_active_and_update(result, secrets)
                st.rerun()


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

    # quem reportou vem primeiro; depois a baseline legítima; por fim quem não tem relato
    ordered_sources = sorted(consensus.sources, key=lambda x: (not x.reported, not x.is_benign_baseline))
    for row_start in range(0, len(ordered_sources), 2):
        cols = st.columns(2, gap="medium")
        for idx, col in enumerate(cols):
            if row_start + idx >= len(ordered_sources):
                continue
            src = ordered_sources[row_start + idx]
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

    with st.expander(f"Status dos feeds ({campaign.feeds_online} de {campaign.feeds_total} online)", expanded=False):
        feed_rows_status = [
            {"Feed CTI": fname, "Status": fstatus}
            for fname, fstatus in campaign.feed_statuses.items()
        ]
        st.dataframe(feed_rows_status, width="stretch", hide_index=True)


# ===========================================================================
# TAB 4 — Laboratório Seguro de Visualização (Hex / ASCII em RAM)
# ===========================================================================
with tab4:
    lab_level = "success" if lab.available else ("warning" if "METADADOS" in lab.data_mode else "neutral")
    st.html(
        "<div class='ml-tab-heading'>Laboratório Seguro de Visualização (MalwareBazaar + Hex / ASCII)</div>"
        f"<div class='ml-tab-meta'>{status_dot_html(lab.data_mode, lab_level)}</div>"
    )

    if lab.available and lab.buffer_size > 0:
        if pre_exec is not None and pre_exec.active_fetched:
            render_pre_exec_report(pre_exec)
        render_lab_explorer(lab)
        if lab.note:
            st.caption(lab.note)

        if lab.suspicious_strings:
            with st.expander("Tabela dos achados suspeitos (para copiar ou exportar)", expanded=False):
                st.dataframe(
                    [
                        {
                            "Offset (Hex)": f"0x{h.offset:08X}",
                            "Categoria": h.category,
                            "Codificação": h.encoding,
                            "String (defanged)": h.defanged_value,
                            "Tamanho": f"{h.length} B",
                        }
                        for h in lab.suspicious_strings
                    ],
                    width="stretch",
                    hide_index=True,
                )

        if lab.extracted_strings:
            with st.expander(
                f"Todas as strings ASCII / UTF-16LE extraídas ({len(lab.extracted_strings)} exibidas de {lab.all_ascii_strings_count})",
                expanded=False,
            ):
                st.dataframe(
                    [
                        {
                            "Offset (Hex)": f"0x{s.offset:08X}",
                            "Codificação": s.encoding,
                            "String (defanged)": s.defanged_value,
                            "Tamanho": f"{s.length} B",
                        }
                        for s in lab.extracted_strings
                    ],
                    width="stretch",
                    hide_index=True,
                )

        with st.expander("Metadados completos da amostra", expanded=False):
            st.json(lab.metadata)
    else:
        st.warning(lab.note or "Nenhum artefato binário carregado para visualização Hex/ASCII.")
        if ioc.ioc_type == "URL":
            st.caption(
                "Esta entrada é uma URL. Você pode baixar e inspecionar o conteúdo/arquivo dela "
                "100% em memória RAM (com proteção SSRF e sem executar) para abrir direto no explorador Hex/ASCII."
            )
            if st.button(
                "Baixar e inspecionar conteúdo da URL em RAM (sem executar)",
                key="tab4_active_url_inspect_btn",
                type="primary",
            ):
                with st.spinner("Baixando conteúdo da URL em memória RAM com proteção SSRF..."):
                    st.session_state["pipeline_result"] = _inspect_url_active_and_update(result, secrets)
                st.rerun()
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

    st.html(f"<div class='security-line'>{SVG_SHIELD_LOCK}<span>{html.escape(lab.security_banner)}</span></div>")
    st.markdown("---")
    if secrets.has_abusech:
        with st.expander("Testar com amostra real recente do MalwareBazaar (1 clique)", expanded=False):
            st.caption(
                "Carrega hashes recém-submetidos ao MalwareBazaar (Windows PE, Linux ELF, scripts, etc.) "
                "para inspecionar ao vivo em memória RAM no explorador Hex/ASCII."
            )
            if st.button("Carregar amostras recentes do MalwareBazaar", key="lab_fetch_recent_btn"):
                st.session_state["mb_recent_samples"] = fetch_recent_malwarebazaar_samples(secrets, limit=6)
            recent_samples = st.session_state.get("mb_recent_samples") or []
            if recent_samples:
                for row_start in range(0, len(recent_samples), 2):
                    cols = st.columns(2)
                    for idx, item in enumerate(recent_samples[row_start : row_start + 2]):
                        label = f"{item['signature']} · {item['file_type']} ({item['sha256'][:10]}…)"
                        cols[idx].button(
                            label,
                            key=f"lab_recent_{item['sha256'][:12]}",
                            width="stretch",
                            on_click=_queue_preset_ioc,
                            args=(item["sha256"],),
                        )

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
                uploaded_pre_exec, uploaded_lab = evaluate_bytes_pre_execution(
                    filename=uploaded_sample.name,
                    payload=uploaded_sample.getvalue(),
                    zip_password=zip_pwd,
                )
                updated_soc = generate_soc_artifacts(ioc, consensus, campaign, uploaded_lab)
                st.session_state["pipeline_result"]["lab"] = uploaded_lab
                st.session_state["pipeline_result"]["soc"] = updated_soc
                st.session_state["pipeline_result"]["pre_exec"] = uploaded_pre_exec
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


# ===========================================================================
# TAB 6 — Triagem com IA pela API (meli-cti-challenge: LangGraph + Gemini)
# ===========================================================================
_PT = {
    "malicious": "Malicioso", "suspicious": "Suspeito", "benign": "Benigno", "inconclusive": "Inconclusivo",
    "critical": "Crítica", "high": "Alta", "medium": "Média", "low": "Baixa", "info": "Informativa",
}
_AI_MAX_TRIES = 5


def _txt(value: object) -> None:
    """Texto vindo do modelo é exibido sem interpretar Markdown nem HTML."""
    st.html(f"<div class='ml-ai-text'>{html.escape(str(value or ''))}</div>")


def _render_ai_outcome(outcome: TriageOutcome) -> None:
    if not outcome.ok:
        if outcome.status_code == 401:
            st.error(f"A API recusou o pedido: {outcome.error}")
        else:
            st.error(outcome.error)
        return

    data = outcome.data
    rep = data.get("triage_report") or {}
    meta = "resultado do cache da API (SQLite)" if data.get("cached") else "análise nova, gravada no SQLite da API"
    when = str(data.get("analyzed_at") or "")
    try:
        when = datetime.fromisoformat(when.replace("Z", "+00:00")).strftime("%d/%m/%Y %H:%M UTC")
    except ValueError:
        when = when or "—"
    st.caption(f"Analisado em {when} · {meta}")

    if outcome.kind == "hash":
        attr = rep.get("malware_attribution") or {}
        c1, c2, c3 = st.columns(3)
        c1.metric("Veredito", _PT.get(rep.get("verdict"), rep.get("verdict", "—")))
        c2.metric("Severidade", _PT.get(rep.get("severity"), rep.get("severity", "—")))
        c3.metric("Risco", f"{rep.get('risk_score', '—')}/100")
        st.markdown("**Família atribuída**")
        _txt(f"{attr.get('family_name') or '—'} · confiança {_PT.get(attr.get('confidence'), attr.get('confidence', '—'))}")
        st.markdown("**Justificativa**")
        _txt(attr.get("reasoning"))
        st.markdown("**Resumo executivo**")
        _txt(rep.get("executive_summary"))

        ttps = [
            {"ID ATT&CK": t.get("technique_id"), "Tática": t.get("tactic"), "Técnica": t.get("technique_name"), "Evidência": t.get("evidence")}
            for t in rep.get("ttps") or []
        ]
        if ttps:
            st.markdown("**TTPs mapeadas pelo agente**")
            st.dataframe(ttps, width="stretch", hide_index=True)

        iocs = rep.get("iocs") or {}
        rows = [{"Tipo": k.upper(), "Valor": iocs.get(k)} for k in ("sha256", "sha1", "md5") if iocs.get(k)]
        labels = {"domains": "Domínio", "ips": "IP", "urls": "URL", "file_paths": "Arquivo", "commands": "Comando", "registry_keys": "Registro", "mutexes": "Mutex"}
        for k, label in labels.items():
            rows += [{"Tipo": label, "Valor": v} for v in iocs.get(k) or []]
        if rows:
            st.markdown("**IoCs extraídos**")
            st.dataframe(rows, width="stretch", hide_index=True)
        noise = rep.get("filtered_noise") or []
        if noise:
            st.caption(f"{len(noise)} itens de ruído da sandbox foram descartados antes da IA e não entram como IoC.")
    else:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Veredito", str(rep.get("verdict", "—")).replace("_", " "))
        c2.metric("Severidade", _PT.get(rep.get("severity"), rep.get("severity", "—")))
        c3.metric("Risco", f"{rep.get('risk_score', '—')}/100")
        c4.metric("Confiança", _PT.get(rep.get("confidence"), rep.get("confidence", "—")))
        st.markdown("**Papel na infraestrutura**")
        _txt(rep.get("infrastructure_role"))
        st.markdown("**Resumo executivo**")
        _txt(rep.get("executive_summary"))
        fams = rep.get("probable_malware_families") or []
        if fams:
            st.markdown("**Famílias prováveis**")
            _txt(", ".join(map(str, fams)))
        leads = rep.get("pivoting_leads") or []
        if leads:
            st.markdown("**Pistas para pivoting**")
            st.dataframe([{"Pista": x} for x in leads], width="stretch", hide_index=True)

    d3 = [
        {"D3FEND": m.get("d3fend_id"), "Tática": m.get("tactic"), "Técnica": m.get("technique_name"), "Recomendação": m.get("recommendation")}
        for m in rep.get("d3fend_mitigations") or []
    ]
    if d3:
        st.markdown("**Mitigações MITRE D3FEND**")
        st.dataframe(d3, width="stretch", hide_index=True)
    recs = rep.get("analyst_recommendations") or []
    if recs:
        st.markdown("**Próximos passos**")
        st.dataframe([{"Recomendação": r} for r in recs], width="stretch", hide_index=True)

    b1, b2 = st.columns(2)
    if outcome.report_url:
        b1.link_button("Abrir relatório HTML da API", outcome.report_url, width="stretch")
    b2.download_button(
        "Baixar JSON da API",
        data=json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"),
        file_name=f"api_triagem_{outcome.kind}.json",
        mime="application/json",
        width="stretch",
    )


with tab6:
    st.html(
        "<div class='ml-tab-heading'>Triagem com IA pela API do desafio</div>"
        "<div class='ml-tab-meta'><span>FastAPI + LangGraph + Gemini</span><span>·</span><span>VirusTotal v3</span><span>·</span><span>SQLite</span></div>"
    )
    st.caption(
        "As abas 1 a 5 decidem por consenso de fontes, sem IA. Esta aba envia o indicador à API do desafio, "
        "que filtra o ruído da sandbox, usa um agente LangGraph com Gemini para atribuir a família e grava o resultado."
    )
    ai_cfg = load_triage_config()
    if not ai_cfg.configured:
        st.info("A integração com a API não está configurada neste ambiente (TRIAGE_API_URL e TRIAGE_API_KEY nos segredos).")
    elif not supported(ioc.ioc_type):
        st.info(f"A API analisa SHA-256, domínio, IPv4 ou URL. Este indicador é {ioc.ioc_type}.")
    elif ai_cfg.needs_password and not st.session_state.get("ai_unlocked"):
        tries = int(st.session_state.get("ai_tries", 0))
        if tries >= _AI_MAX_TRIES:
            st.error("Muitas tentativas. Recarregue a página para tentar de novo.")
        else:
            with st.form("ai_unlock_form"):
                typed = st.text_input(
                    "Senha da triagem com IA",
                    type="password",
                    help="Protege a cota do VirusTotal e do Gemini, pagas pela autora. Solicite a senha a ela.",
                )
                if st.form_submit_button("Liberar"):
                    if password_ok(ai_cfg, typed):
                        st.session_state["ai_unlocked"] = True
                        st.rerun()
                    st.session_state["ai_tries"] = tries + 1
                    st.error("Senha incorreta.")
    else:
        force_ai = st.checkbox("Ignorar o cache da API e reprocessar", value=False)
        ai_key = f"ai::{ioc.ioc_type}::{ioc.normalized}"
        if st.button("Executar triagem com IA", type="primary"):
            with st.spinner("Consultando o VirusTotal e executando o agente LangGraph com Gemini. A primeira chamada pode levar até 1 minuto."):
                st.session_state[ai_key] = run_triage(ai_cfg, ioc.ioc_type, ioc.normalized, ioc.extracted_domain, force_ai)
        ai_outcome = st.session_state.get(ai_key)
        if ai_outcome is not None:
            _render_ai_outcome(ai_outcome)
