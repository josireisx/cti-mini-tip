"""Tela de análise: faixa do veredito e explorador Hex/ASCII (lista de strings ao lado dos bytes)."""

from __future__ import annotations

import base64
import html
import json
from pathlib import Path

import streamlit as st

from core.case1_ioc import IOCProfile
from core.case2_consensus import ConsensusResult
from core.case3_campaign import CampaignCorrelationResult
from core.case4_hex_lab import CATEGORY_COLORS, ArtifactLabResult, ExtractedString, SuspiciousStringHit
from core.case5_soc_outputs import SOCArtifactsResult
from core.pre_exec_inspector import PreExecutionReport
from core.ui_landing import status_dot_html

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"
LAB_TEMPLATE = ASSETS_DIR / "lab_hex.html"
LAB_VAN = ASSETS_DIR / "van_laboratorio.webp"

FULL_VIEW_BYTES = 32 * 1024  # até aqui o arquivo inteiro vai para a tela
CONTEXT_BYTES = 256  # contexto em volta de cada achado nos arquivos grandes
MAX_VIEW_BYTES = 128 * 1024

VERDICT_CSS = """<style>
.st-key-verdict { background: var(--ml-navy); border-radius: 10px; padding: 1.5rem 1.7rem 1.4rem; margin: 0.7rem 0 0.9rem; overflow: hidden; }
.verdict-h { font-family: 'Space Grotesk', sans-serif; font-weight: 700; font-size: clamp(1.7rem, 3.2vw, 2.7rem); line-height: 1.06; letter-spacing: -0.035em; color: oklch(99.2% 0.003 95); overflow-wrap: anywhere; text-wrap: balance; }
.verdict-h.long { font-size: clamp(1.35rem, 2.2vw, 1.85rem); }
.verdict-sub { display: flex; flex-wrap: wrap; align-items: center; gap: 0.3rem 1.1rem; margin-top: 0.6rem; color: oklch(93% 0.012 275); font-size: 0.95rem; }
.verdict-badge { font-weight: 600; padding: 0.12rem 0.6rem; border-radius: 5px; background: var(--ml-yellow); color: var(--ml-ink-on-yellow); }
.verdict-badge.neutral { background: oklch(40% 0.09 272); color: oklch(97% 0.006 95); }
.verdict-badge.demo { background: transparent; color: oklch(97% 0.006 95); box-shadow: inset 0 0 0 1px oklch(75% 0.06 275); font-weight: 500; }
.verdict-facts { display: flex; flex-wrap: wrap; gap: 0.35rem 1.4rem; margin-top: 0.2rem; font-size: 0.86rem; color: oklch(86% 0.03 275); }
.verdict-facts b { font-weight: 600; color: oklch(98% 0.004 95); overflow-wrap: anywhere; }
.verdict-facts .mono { font-family: 'JetBrains Mono', monospace; font-size: 0.8rem; }
.verdict-van { display: block; width: 100%; max-width: 330px; margin-left: auto; }
.st-key-verdict .stDownloadButton > button { background: transparent !important; border-color: oklch(64% 0.07 275) !important; color: oklch(98% 0.004 95) !important; white-space: nowrap; }
.st-key-verdict .stDownloadButton > button:hover { background: oklch(38% 0.10 272) !important; border-color: oklch(98% 0.004 95) !important; }
.st-key-verdict .stDownloadButton > button:focus-visible { outline-color: var(--ml-yellow) !important; }
.st-key-verdict .st-key-top_yara button { background: var(--ml-yellow) !important; border-color: var(--ml-yellow) !important; color: var(--ml-ink-on-yellow) !important; }
.st-key-verdict .st-key-top_yara button:hover { background: oklch(95% 0.17 101) !important; }
.lab-line { display: flex; flex-wrap: wrap; gap: 0.3rem 1.2rem; font-size: 0.9rem; color: var(--ink-secondary); margin: 0.15rem 0 0.35rem; }
.lab-line strong { color: var(--ink-primary); }
@media (max-width: 640px) { .st-key-verdict { padding: 1.2rem; } .verdict-van { display: none; } }
</style>"""


@st.cache_data(show_spinner=False)
def _asset_text(path: str, mtime_ns: int) -> str:
    _ = mtime_ns
    return Path(path).read_text(encoding="utf-8")


@st.cache_data(show_spinner=False)
def _asset_b64(path: str, mtime_ns: int) -> str:
    _ = mtime_ns
    return base64.b64encode(Path(path).read_bytes()).decode("ascii")


def visible_ranges(
    size: int,
    hits: list[SuspiciousStringHit],
    goto: int | None = None,
    extra_strings: list[ExtractedString] | None = None,
) -> list[tuple[int, int]]:
    """Trechos do arquivo enviados à tela: tudo se for pequeno; senão o começo e o entorno dos achados/strings."""
    if size <= FULL_VIEW_BYTES:
        return [(0, size)] if size else []
    wanted = [(0, 1024)]
    if goto is not None:
        wanted.insert(0, (goto, goto + 4096))
    wanted += [(h.offset - CONTEXT_BYTES, h.offset + h.length + CONTEXT_BYTES) for h in hits]
    if extra_strings:
        # When suspicious hits are sparse, include context around general ASCII/UTF-16 strings too
        cap = 80 if len(hits) < 10 else 25
        wanted += [(s.offset - 128, s.offset + s.length + 128) for s in extra_strings[:cap]]
    picked: list[tuple[int, int]] = []
    budget = MAX_VIEW_BYTES
    for start, end in wanted:
        start, end = max(0, start) // 16 * 16, min(size, (end + 15) // 16 * 16)
        if end <= start or end - start > budget:
            continue
        picked.append((start, end))
        budget -= end - start
    merged: list[tuple[int, int]] = []
    for start, end in sorted(picked):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def build_lab_explorer_html(lab: ArtifactLabResult, goto: int | None = None) -> str:
    """Monta o explorador. Os bytes e strings são hostis: vão como JSON com < > & escapados."""
    ranges = visible_ranges(lab.buffer_size, lab.suspicious_strings, goto, lab.extracted_strings)
    payload = {
        "size": lab.buffer_size,
        "goto": goto,
        "categories": CATEGORY_COLORS,
        "ranges": [{"start": a, "b64": base64.b64encode(lab.raw_bytes[a:b]).decode("ascii")} for a, b in ranges],
        "hits": [
            {
                "cat": h.category,
                "text": h.defanged_value,
                "offset": h.offset,
                "length": h.length,
                "enc": h.encoding,
            }
            for h in lab.suspicious_strings
        ],
        "strings": [
            {
                "cat": "String ASCII" if s.encoding == "ASCII" else "String UTF-16LE",
                "text": s.defanged_value,
                "offset": s.offset,
                "length": s.length,
                "enc": s.encoding,
            }
            for s in lab.extracted_strings
        ],
    }
    data = json.dumps(payload, ensure_ascii=True)
    data = data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return _asset_text(str(LAB_TEMPLATE), LAB_TEMPLATE.stat().st_mtime_ns).replace("__DATA__", data)


def _family_name(campaign: CampaignCorrelationResult, lab: ArtifactLabResult) -> str:
    signature = str((lab.metadata or {}).get("signature") or "").strip()
    if (
        signature
        and signature.upper() not in {"N/D", "NONE", "NULL", "NÃO CLASSIFICADO"}
        and not signature.startswith("Upload Local")
        and not signature.startswith("Inspeção Pré-Execução")
    ):
        return signature
    return campaign.primary_campaign if campaign.correlated else "Nenhuma família identificada"


def render_verdict(
    ioc: IOCProfile,
    consensus: ConsensusResult,
    campaign: CampaignCorrelationResult,
    lab: ArtifactLabResult,
    soc: SOCArtifactsResult,
    elapsed_seconds: float,
    pre_exec: PreExecutionReport | None = None,
) -> None:
    """Faixa do topo: o que é, o quanto confiar e os três arquivos para o SOC."""
    st.html(VERDICT_CSS)
    family = _family_name(campaign, lab)
    is_demo = "DEMO" in consensus.overall_data_mode.upper()
    demo = "<span class='verdict-badge demo'>Dados de demonstração</span>" if is_demo else ""
    confirmed = consensus.confirmed_sources >= consensus.threshold
    short_ioc = ioc.defanged if len(ioc.defanged) <= 44 else f"{ioc.defanged[:20]}…{ioc.defanged[-12:]}"
    facts = [f"<span>{html.escape(ioc.ioc_type)} <b class='mono' title='{html.escape(ioc.defanged)}'>{html.escape(short_ioc)}</b></span>"]
    if lab.available and lab.buffer_size > 0:
        size = f"{lab.buffer_size:,}".replace(",", ".")
        facts.append(f"<span>Arquivo <b>{html.escape(str(lab.metadata.get('file_name') or 'sem nome'))}</b></span>")
        facts.append(f"<span>Em memória <b>{size} bytes</b></span>")
    if pre_exec is not None:
        facts.append(f"<span>Pré-execução <b>{html.escape(pre_exec.verdict)}</b></span>")
    facts.append(f"<span>MITRE <b>{len(soc.techniques)} técnicas</b></span>")
    facts.append(f"<span>Analisado em <b>{elapsed_seconds:.1f}".replace(".", ",") + " s</b></span>")

    with st.container(key="verdict"):
        text_col, van_col = st.columns([2.3, 1], vertical_alignment="center", gap="medium")
        with text_col:
            st.html(
                f"<div class='verdict-h{' long' if len(family) > 28 else ''}'>{html.escape(family)}</div>"
                "<div class='verdict-sub'>"
                f"<span class='verdict-badge{'' if confirmed else ' neutral'}'>{html.escape(consensus.status)}</span>"
                f"<span>{consensus.confirmed_sources} de {consensus.total_sources_checked} fontes reportaram</span>"
                f"<span>{html.escape(ioc.tlp)}</span>{demo}</div>"
            )
            files = [
                ("top_yara", "Baixar YARA", soc.yara_rule, soc.yara_filename, "text/plain"),
                ("top_spl", "Baixar SPL", soc.splunk_spl, soc.splunk_filename, "text/plain"),
                ("top_json", "Baixar JSON", soc.json_report, soc.json_filename, "application/json"),
            ]
            for col, (key, label, body, name, mime) in zip(st.columns(3), files):
                col.download_button(
                    label, data=body.encode("utf-8"), file_name=name, mime=mime, key=key, width="stretch", on_click="ignore"
                )
            st.html(f"<div class='verdict-facts'>{''.join(facts)}</div>")
        with van_col:
            src = _asset_b64(str(LAB_VAN), LAB_VAN.stat().st_mtime_ns)
            st.html(f"<img class='verdict-van' src='data:image/webp;base64,{src}' alt='Van Mercado Malware com um laboratório de análise dentro' />")


def render_lab_explorer(lab: ArtifactLabResult) -> None:
    """Linha de fatos do arquivo e explorador de strings + Hex."""
    n = len(lab.suspicious_strings)
    line = [f"<span><strong>{html.escape(lab.binary_magic)}</strong></span>"]
    if lab.metadata.get("code_signature"):
        line.append(f"<span>Assinatura: <strong>{html.escape(str(lab.metadata['code_signature']))}</strong></span>")
    if lab.metadata.get("reference_url"):
        line.append(
            f"<span><a href='{html.escape(str(lab.metadata['reference_url']))}' target='_blank' "
            "style='color:var(--ml-blue);font-weight:600;'>Ver no MalwareBazaar</a></span>"
        )
    utf16_part = (
        f" (incluindo {lab.utf16_strings_count} UTF-16LE)"
        if lab.utf16_strings_count > 0
        else ""
    )
    st.html(
        f"<div class='lab-line'>{''.join(line)}</div>"
        f"<div class='lab-line'><span><strong>{n} {'achado suspeito' if n == 1 else 'achados suspeitos'}</strong> em "
        f"{lab.all_ascii_strings_count} {'string extraída' if lab.all_ascii_strings_count == 1 else 'strings extraídas'}{utf16_part}. "
        "Use a busca ou alterne entre Suspeitas e Todas as strings no painel abaixo.</span></div>"
    )

    goto = None
    if lab.buffer_size > FULL_VIEW_BYTES:
        box, _ = st.columns([1, 2.4])
        typed = box.text_input(
            "Ir para o offset (hex)", key="lab_goto", placeholder="Ex.: 0x1A40",
            help="Em arquivos grandes a tela mostra o começo e o entorno de cada achado. Digite um offset para abrir outro trecho.",
        ).strip()
        if typed:
            try:
                goto = int(typed, 16)
            except ValueError:
                box.error("Use só números hexadecimais, como 0x1A40.")
            else:
                if not 0 <= goto < lab.buffer_size:
                    box.error(f"O arquivo termina em 0x{lab.buffer_size - 1:X}.")
                    goto = None

    page = build_lab_explorer_html(lab, goto)
    if hasattr(st, "iframe"):
        st.iframe(page, height=620)
    else:
        import streamlit.components.v1 as components

        components.html(page, height=620, scrolling=False)


def render_pre_exec_report(pre_exec: PreExecutionReport) -> None:
    """Renderiza o parecer de segurança pré-execução (URL / download em RAM)."""
    facts_bits: list[str] = [
        f"<span>{status_dot_html(pre_exec.verdict, pre_exec.badge_level)}</span>",
        f"<span>Modo: <strong>{html.escape(pre_exec.mode)}</strong></span>",
    ]
    if pre_exec.http_status is not None:
        facts_bits.append(f"<span>HTTP <strong>{pre_exec.http_status}</strong></span>")
    if pre_exec.content_type and pre_exec.content_type != "N/D":
        facts_bits.append(f"<span>Content-Type: <strong>{html.escape(pre_exec.content_type)}</strong></span>")
    if pre_exec.payload_size > 0:
        size_fmt = f"{pre_exec.payload_size:,}".replace(",", ".")
        facts_bits.append(
            f"<span>Bytes em RAM: <strong>{size_fmt} B</strong> (entropia {pre_exec.payload_entropy:.2f}/8.0)</span>"
        )
    if pre_exec.mime_mismatch:
        facts_bits.append("<span><strong style='color:var(--sem-red);'>MIME falsificado detectado</strong></span>")

    sha_line = ""
    if pre_exec.payload_sha256:
        sha_line = (
            "<div class='lab-line' style='margin-top:0.2rem;'>"
            f"<span>SHA-256 do conteúdo: <code style='font-family:JetBrains Mono,monospace;font-size:0.8rem;'>"
            f"{html.escape(pre_exec.payload_sha256)}</code></span></div>"
        )

    st.html(
        "<div class='soc-card' style='margin-top:0.8rem;'>"
        "<div style='font-weight:600;color:var(--ml-navy);margin-bottom:0.35rem;'>"
        "Avaliação Pré-Execução (URL / Download em RAM)</div>"
        f"<div class='lab-line'>{''.join(facts_bits)}</div>"
        f"{sha_line}"
        "</div>"
    )

    if pre_exec.fetch_error:
        st.warning(pre_exec.fetch_error)

    if pre_exec.signals:
        sev_label = {"high": "Alto", "medium": "Atenção", "info": "Info"}
        st.dataframe(
            [
                {
                    "Risco": sev_label.get(s.severity, "Info"),
                    "Indicador Pré-Execução": s.title,
                    "Detalhes": s.detail,
                }
                for s in pre_exec.signals
            ],
            width="stretch",
            hide_index=True,
        )
    else:
        st.caption("Nenhum sinal lexical ou estrutural crítico identificado até o momento.")

    if pre_exec.redirect_chain:
        st.markdown("**Cadeia de redirecionamentos HTTP observada (defanged)**")
        st.dataframe(pre_exec.redirect_chain, width="stretch", hide_index=True)
