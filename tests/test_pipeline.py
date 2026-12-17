"""End-to-end unit tests for the 5-Case CTI Mini-TIP pipeline (offline & deterministic)."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pyzipper
import pytest

# Ensure mini-tip/ is on sys.path when running pytest from workspace root or mini-tip/
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.case1_ioc import classify_and_normalize_ioc
from core.case2_consensus import CONSENSUS_THRESHOLD, evaluate_consensus
from core.case3_campaign import correlate_campaigns
from core.case4_hex_lab import (
    inspect_artifact_in_memory,
    inspect_uploaded_bytes_in_memory,
    render_hex_ascii_html,
    unzip_in_memory_readonly,
)
from core.case5_soc_outputs import generate_soc_artifacts
from core.config import AppSecrets, load_secrets
from core.demo_data import PHEXIA_DOMAIN, PHEXIA_MD5, PHEXIA_SHA256, PHEXIA_TELEGRAM_URL


EMPTY_SECRETS = AppSecrets(vt_api_key="", abusech_auth_key="", otx_api_key="", http_timeout=5.0)


# ---------------------------------------------------------------------------
# Case 1 — Regex Classification & Defang
# ---------------------------------------------------------------------------
def test_case1_sha256_classification():
    prof = classify_and_normalize_ioc(PHEXIA_SHA256.upper())
    assert prof.is_valid is True
    assert prof.ioc_type == "SHA-256"
    assert prof.normalized == PHEXIA_SHA256
    assert prof.defanged == PHEXIA_SHA256


def test_case1_md5_classification():
    prof = classify_and_normalize_ioc(PHEXIA_MD5)
    assert prof.is_valid is True
    assert prof.ioc_type == "MD5"
    assert prof.normalized == PHEXIA_MD5


def test_case1_domain_classification_and_defang():
    prof = classify_and_normalize_ioc("kys.li")
    assert prof.is_valid is True
    assert prof.ioc_type == "Domínio"
    assert prof.defanged == "kys[.]li"

    # Also accepts already-defanged input seamlessly
    prof_defanged = classify_and_normalize_ioc("kys[.]li")
    assert prof_defanged.is_valid is True
    assert prof_defanged.ioc_type == "Domínio"
    assert prof_defanged.normalized == "kys.li"
    assert prof_defanged.defanged == "kys[.]li"


def test_case1_url_classification_and_defang():
    prof = classify_and_normalize_ioc("https://t.me/phefuckxiabot")
    assert prof.is_valid is True
    assert prof.ioc_type == "URL"
    assert prof.defanged == "hxxps://t[.]me/phefuckxiabot"
    assert prof.extracted_domain == "t.me"

    prof_hxxp = classify_and_normalize_ioc("hxxp://kys[.]li/api.php?check=1")
    assert prof_hxxp.is_valid is True
    assert prof_hxxp.ioc_type == "URL"
    assert prof_hxxp.normalized == "http://kys.li/api.php?check=1"
    assert prof_hxxp.defanged == "hxxp://kys[.]li/api.php?check=1"


def test_case1_invalid_input():
    prof = classify_and_normalize_ioc("not an ioc !!!")
    assert prof.is_valid is False
    assert prof.ioc_type == "Desconhecido"


# ---------------------------------------------------------------------------
# Case 2 — Consensus Rule (>= 3 Independent Sources)
# ---------------------------------------------------------------------------
def test_case2_phexia_demo_consensus_validated():
    ioc = classify_and_normalize_ioc(PHEXIA_SHA256)
    res = evaluate_consensus(ioc, EMPTY_SECRETS, force_demo=True)
    assert res.confirmed_sources >= CONSENSUS_THRESHOLD
    assert res.status == "VALIDADO (Alta Confiança)"
    assert res.badge_level == "success"
    assert res.overall_data_mode == "DEMO / FALLBACK"
    assert len(res.sources) == 4


def test_case2_unknown_ioc_offline_no_consensus():
    ioc = classify_and_normalize_ioc("example-benign-test-domain.org")
    res = evaluate_consensus(ioc, EMPTY_SECRETS, force_demo=True)
    assert res.confirmed_sources == 0
    assert res.status == "NÃO VALIDADO (Sem Consenso)"


# ---------------------------------------------------------------------------
# Case 3 — Campaign Correlation
# ---------------------------------------------------------------------------
def test_case3_phexia_campaign_correlation():
    ioc = classify_and_normalize_ioc(PHEXIA_SHA256)
    c2 = evaluate_consensus(ioc, EMPTY_SECRETS, force_demo=True)
    c3 = correlate_campaigns(ioc, c2, force_demo=True)
    assert c3.correlated is True
    assert "Phexia" in c3.primary_campaign
    assert any("ClickFix" in c.campaign_name or "EtherHiding" in c.campaign_name for c in c3.campaigns)
    assert len(c3.campaigns[0].references) >= 3


# ---------------------------------------------------------------------------
# Case 4 — In-Memory ZIP + Hex/ASCII Viewer + Suspicious Strings
# ---------------------------------------------------------------------------
def test_case4_in_memory_aes_zip_decryption():
    # Create an AES-256 encrypted ZIP purely in RAM (like MalwareBazaar)
    buf = io.BytesIO()
    sample_content = b"\xca\xfe\xba\xbeTEST_PAYLOAD https://t.me/phefuckxiabot killall Terminal"
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.writestr("sample.bin", sample_content)

    name, extracted = unzip_in_memory_readonly(buf.getvalue(), password=b"infected")
    assert name == "sample.bin"
    assert extracted == sample_content


def test_case4_phexia_demo_hex_and_strings():
    ioc = classify_and_normalize_ioc(PHEXIA_SHA256)
    lab = inspect_artifact_in_memory(ioc, EMPTY_SECRETS, force_demo=True)
    assert lab.available is True
    assert "Mach-O" in lab.binary_magic
    assert lab.buffer_size > 0
    assert len(lab.suspicious_strings) >= 8

    categories = {h.category for h in lab.suspicious_strings}
    assert "Dead Drop / URL" in categories
    assert "Domínio / Endpoint C2" in categories
    assert "Shell / AppleScript / Evasão" in categories
    assert "Persistência / Caminho Crítico" in categories

    html_dump = render_hex_ascii_html(lab.raw_bytes, lab.suspicious_strings, start_offset=0, num_bytes=512)
    assert "CA" in html_dump and "FE" in html_dump and "BA" in html_dump and "BE" in html_dump
    assert "hex-viewer" in html_dump


# ---------------------------------------------------------------------------
# Case 5 — MITRE ATT&CK & Actionable SOC Deliverables
# ---------------------------------------------------------------------------
def test_case5_mitre_and_soc_outputs_full_pipeline():
    ioc = classify_and_normalize_ioc(PHEXIA_SHA256)
    c2 = evaluate_consensus(ioc, EMPTY_SECRETS, force_demo=True)
    c4 = inspect_artifact_in_memory(ioc, EMPTY_SECRETS, force_demo=True)
    c3 = correlate_campaigns(ioc, c2, force_demo=True, extra_strings=[h.value for h in c4.suspicious_strings])
    c5 = generate_soc_artifacts(ioc, c2, c3, c4)

    tech_ids = {t.technique_id for t in c5.techniques}
    assert {"T1543.001", "T1102.001", "T1059.002", "T1105"}.issubset(tech_ids)

    # YARA check
    assert "rule " in c5.yara_rule
    assert "CA FE BA BE" in c5.yara_rule
    assert c5.yara_filename.endswith(".yar")

    # Splunk SPL check
    assert "index=main" in c5.splunk_spl
    assert "LaunchAgents" in c5.splunk_spl
    assert "osascript" in c5.splunk_spl
    assert c5.splunk_filename.endswith(".spl")

    # JSON report check
    parsed = json.loads(c5.json_report)
    assert parsed["case_1_ioc_profile"]["ioc_type"] == "SHA-256"
    assert parsed["case_2_community_consensus"]["status"] == "VALIDADO (Alta Confiança)"
    assert parsed["case_3_campaign_correlation"]["correlated"] is True
    assert len(parsed["case_5_mitre_and_soc"]["mitre_attack_techniques"]) >= 4
    assert c5.json_filename.endswith(".json")


@pytest.mark.parametrize("indicator", [PHEXIA_SHA256, PHEXIA_MD5, PHEXIA_DOMAIN, PHEXIA_TELEGRAM_URL])
def test_all_four_phexia_ioc_types_end_to_end(indicator: str):
    ioc = classify_and_normalize_ioc(indicator)
    assert ioc.is_valid is True
    c2 = evaluate_consensus(ioc, EMPTY_SECRETS, force_demo=True)
    c4 = inspect_artifact_in_memory(ioc, EMPTY_SECRETS, force_demo=True)
    c3 = correlate_campaigns(ioc, c2, force_demo=True)
    c5 = generate_soc_artifacts(ioc, c2, c3, c4)
    assert c2.confirmed_sources >= 3
    assert c3.correlated is True
    assert len(c5.techniques) >= 4


def test_streamlit_ui_smoke_and_demo_buttons():
    from streamlit.testing.v1 import AppTest

    # Verify zero st.sidebar usage in app.py
    app_src = (ROOT / "app.py").read_text(encoding="utf-8")
    assert "st.sidebar" not in app_src
    assert 'initial_sidebar_state="collapsed"' in app_src

    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=25)
    at.run()
    assert not at.exception
    assert at.session_state["app_view"] == "landing"
    assert len(at.sidebar) == 0

    # Click "Abrir plataforma" to enter the clean sidebar-free workspace
    enter_btn = [b for b in at.button if "Abrir plataforma" in b.label][0]
    enter_btn.click().run()
    assert not at.exception
    assert at.session_state["app_view"] == "workspace"
    assert len(at.sidebar) == 0

    # Click inline subtle shortcut "Phexia (macOS)"
    phexia_btn = [b for b in at.button if "Phexia (macOS)" in b.label][0]
    phexia_btn.click().run()
    assert not at.exception
    assert at.session_state["ioc_input"] == PHEXIA_SHA256
    assert at.session_state["pipeline_result"]["valid"] is True

    # Confirm zero raw HTML tags leaked into markdown blocks
    for md in at.markdown:
        assert "<span" not in md.value
        assert "<div" not in md.value
        assert "<svg" not in md.value
    assert len(at.get("html")) >= 10

    # Click inline subtle shortcut "Domínio C2"
    dom_btn = [b for b in at.button if b.label == "Domínio C2"][0]
    dom_btn.click().run()
    assert not at.exception
    assert at.session_state["ioc_input"] == PHEXIA_DOMAIN
    assert at.session_state["pipeline_result"]["ioc"].defanged == "kys[.]li"

    # Click inline subtle shortcut "Hash EICAR"
    eicar_btn = [b for b in at.button if b.label == "Hash EICAR"][0]
    eicar_btn.click().run()
    assert not at.exception
    assert at.session_state["pipeline_result"]["valid"] is True
    assert "EICAR" in at.session_state["pipeline_result"]["campaign"].primary_campaign

    # Click topbar discreet "Voltar ao início" button
    back_btn = [b for b in at.button if "Voltar ao início" in b.label][0]
    back_btn.click().run()
    assert not at.exception
    assert at.session_state["app_view"] == "landing"


def test_animated_hero_assets_embedded():
    from core.ui_landing import (
        GLOBAL_DESIGN_CSS,
        build_3d_van_hero_html,
        build_delivery_complete_html,
        build_delivery_loader_html,
    )

    # Zero unsafe_allow_html anywhere in app.py or core/ui_landing.py
    assert "unsafe_allow_html" not in (ROOT / "app.py").read_text(encoding="utf-8")
    assert "unsafe_allow_html" not in (ROOT / "core" / "ui_landing.py").read_text(encoding="utf-8")

    # Both official PNG files must exist in assets/
    assert (ROOT / "assets" / "mercado_malware_van.png").exists()
    assert (ROOT / "assets" / "entregador_mercado_malware.png").exists()

    # Verify Base64 Hero 3D van (mercado_malware_van.png)
    van_html = build_3d_van_hero_html()
    assert "data:image/png;base64," in van_html
    assert "background: transparent" in van_html
    assert "mix-blend-mode: multiply" in van_html
    assert "perspective: 1200px" in van_html
    assert "transform-style: preserve-3d" in van_html
    assert "@keyframes float" in van_html
    assert "requestAnimationFrame" in van_html
    assert "ground-shadow" in van_html
    assert "rotateX" in van_html and "rotateY" in van_html
    assert "Mova o cursor para interagir com o modelo 3D" in van_html

    # Verify CSS rules + engine drive animation + flat primary blue + reduced motion
    assert "Space Grotesk" in GLOBAL_DESIGN_CSS
    assert "JetBrains Mono" in GLOBAL_DESIGN_CSS
    assert "@keyframes drive" in GLOBAL_DESIGN_CSS
    assert "#3483FA" in GLOBAL_DESIGN_CSS
    assert "#2968C8" in GLOBAL_DESIGN_CSS
    assert "prefers-reduced-motion" in GLOBAL_DESIGN_CSS
    assert "#000000" not in GLOBAL_DESIGN_CSS
    assert "#ffffff" not in GLOBAL_DESIGN_CSS.lower()
    assert "border-left: 4px" not in GLOBAL_DESIGN_CSS

    # Verify 5-stop official courier PNG loader (20%..100%) + compact arrival strip
    for idx, (stop_name, pct) in enumerate([
        ("Triagem", 20), ("Consenso", 40), ("Campanha", 60), ("Lab RAM", 80), ("SOC", 100)
    ]):
        loader_html = build_delivery_loader_html(idx, f"Etapa {stop_name}", "kys[.]li")
        assert "data:image/png;base64," in loader_html
        assert "ml-courier-img" in loader_html
        assert "ml-courier-bubble" in loader_html
        assert f"{pct}%" in loader_html
        assert stop_name in loader_html

    done_html = build_delivery_complete_html(1.2, "kys[.]li", "VALIDADO (Alta Confiança)")
    assert "data:image/png;base64," in done_html
    assert "Dossiê entregue" in done_html
    assert "1.2s" in done_html


def test_case4_in_memory_upload_plain_and_zip():
    buf = io.BytesIO()
    raw = b"\x4d\x5aMOCK_PE powershell -enc AAA https://evil-c2.xyz/api.php?check=1"
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.writestr("dropper.exe", raw)

    res = inspect_uploaded_bytes_in_memory("sample.zip", buf.getvalue(), zip_password="infected")
    assert res.available is True
    assert res.metadata["file_name"] == "dropper.exe"
    assert "Windows PE" in res.binary_magic
    assert len(res.suspicious_strings) >= 2
    assert len(res.metadata["sha256_hash"]) == 64


def test_session_key_override():
    sec = load_secrets(vt_override="test_vt", abusech_override="test_ab", otx_override="test_otx")
    assert sec.vt_api_key == "test_vt"
    assert sec.abusech_auth_key == "test_ab"
    assert sec.otx_api_key == "test_otx"


def test_landing_scene_is_self_contained():
    from core.ui_landing import LANDING_STAGE_CSS, get_landing_scene_html

    scene = get_landing_scene_html()
    assert "/*__BUNDLE__*/" not in scene
    # Sem CDN: nenhum script, fonte ou folha de estilo vem de fora
    assert "<script src" not in scene and "@import" not in scene and "<link" not in scene
    for etapa in ("Triagem", "Consenso", "Campanha", "Lab RAM", "SOC"):
        assert f"<h3>{etapa}</h3>" in scene
    assert "prefers-reduced-motion" in scene
    assert ".st-key-stage" in LANDING_STAGE_CSS


def test_lab_explorer_escapes_hostile_bytes_and_bounds_large_files():
    from core.case4_hex_lab import inspect_uploaded_bytes_in_memory
    from core.ui_lab import MAX_VIEW_BYTES, build_lab_explorer_html, visible_ranges

    hostile = b"MZ" + b"\x00" * 30 + b"http://evil.top/</script><script>alert(1)</script>" + b"\x00" * 20
    lab = inspect_uploaded_bytes_in_memory("x.bin", hostile, "infected")
    page = build_lab_explorer_html(lab)
    assert "__DATA__" not in page
    assert "alert(1)</script>" not in page
    assert page.count("</script>") == 2

    big = b"\x00" * 300_000 + b"https://kys.li/get.php?oid=1" + b"\x00" * 300_000
    lab = inspect_uploaded_bytes_in_memory("big.bin", big, "infected")
    ranges = visible_ranges(lab.buffer_size, lab.suspicious_strings)
    assert sum(b - a for a, b in ranges) <= MAX_VIEW_BYTES
    assert all(any(a <= h.offset and h.offset + h.length <= b for a, b in ranges) for h in lab.suspicious_strings)
    assert visible_ranges(600_000, [], goto=0x40000)[-1][0] == 0x40000


def test_universal_windows_pe_utf16_strings_and_mitre_mapping():
    from core.case1_ioc import classify_and_normalize_ioc
    from core.case2_consensus import evaluate_consensus
    from core.case3_campaign import correlate_campaigns
    from core.case4_hex_lab import inspect_uploaded_bytes_in_memory
    from core.case5_soc_outputs import generate_soc_artifacts
    from core.config import AppSecrets
    from core.ui_lab import build_lab_explorer_html

    utf16_c2 = "https://185.220.101.45:8443/gate.php".encode("utf-16le")
    utf16_stealer = "Chrome\\User Data\\Default\\Login Data".encode("utf-16le")
    pe_payload = (
        b"MZ"
        + b"\x00" * 14
        + b"This program cannot be run in DOS mode\x00"
        + b"0.0.0.0\x001.0.0.0\x00127.0.0.1\x00"
        + b"VirtualAllocEx\x00WriteProcessMemory\x00CreateRemoteThread\x00"
        + b"powershell.exe -EncodedCommand ZQBjAGgAbwA=\x00"
        + b"schtasks /create /tn Updater\x00"
        + b"\x00\x00"
        + utf16_c2
        + b"\x00\x00"
        + utf16_stealer
        + b"\x00\x00"
    )
    lab = inspect_uploaded_bytes_in_memory("lumma_sample.exe", pe_payload, "infected")
    assert lab.available is True
    assert lab.utf16_strings_count >= 2
    assert len(lab.extracted_strings) >= 5
    # UTF-16LE hits detected with exact byte length (2 bytes per char) and defanged
    utf16_hits = [h for h in lab.suspicious_strings if h.encoding == "UTF-16LE"]
    assert any("185[.]220[.]101[.]45" in h.defanged_value and h.length == len(utf16_c2) for h in utf16_hits)
    assert any("Login Data" in h.value for h in utf16_hits)
    # Version / loopback IPs filtered out
    assert not any(h.value in {"0.0.0.0", "1.0.0.0", "127.0.0.1"} for h in lab.suspicious_strings)

    ioc = classify_and_normalize_ioc(lab.metadata["sha256_hash"])
    secrets = AppSecrets(vt_api_key="", abusech_auth_key="", otx_api_key="")
    consensus = evaluate_consensus(ioc, secrets, force_demo=True)
    campaign = correlate_campaigns(ioc, consensus, secrets, force_demo=True)
    soc = generate_soc_artifacts(ioc, consensus, campaign, lab)
    mitre_ids = {t.technique_id for t in soc.techniques}
    assert {"T1055", "T1059.001", "T1053.005", "T1555.003"}.issubset(mitre_ids)
    assert "ascii wide nocase" in soc.yara_rule

    page = build_lab_explorer_html(lab)
    assert '"strings": [' in page
    assert '"enc": "UTF-16LE"' in page


def test_binary_with_zero_suspicious_hits_still_lists_extracted_strings():
    from core.case4_hex_lab import inspect_uploaded_bytes_in_memory
    from core.ui_lab import build_lab_explorer_html

    plain_bin = b"\x7fELF" + b"\x00" * 16 + b"custom_telemetry_worker\x00heartbeat_interval_ms\x00"
    lab = inspect_uploaded_bytes_in_memory("worker.elf", plain_bin, "infected")
    assert lab.available is True
    assert len(lab.suspicious_strings) == 0
    assert len(lab.extracted_strings) >= 2
    page = build_lab_explorer_html(lab)
    assert "custom_telemetry_worker" in page
    assert "heartbeat_interval_ms" in page


def test_pre_exec_ssrf_guard_blocks_internal_targets():
    from core.pre_exec_inspector import validate_public_url

    blocked = [
        "http://127.0.0.1/payload.exe",
        "http://localhost:8501/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal.bin",
        "http://192.168.1.10/setup.exe",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
        "ftp://example.com/file.zip",
    ]
    for url in blocked:
        ok, reason = validate_public_url(url)
        assert ok is False, f"Expected SSRF block for {url}"
        assert reason


def test_pre_exec_passive_url_and_mime_mismatch_detection():
    from core.pre_exec_inspector import analyze_url_passive, evaluate_bytes_pre_execution
    from core.ui_lab import build_lab_explorer_html

    # Double extension + direct IP + HTTP
    rep = analyze_url_passive("http://185.220.101.45:8080/fatura.pdf.exe")
    assert rep.badge_level == "danger"
    assert "ALTO RISCO" in rep.verdict
    titles = " | ".join(s.title for s in rep.signals)
    assert "Dupla extensão" in titles
    assert "IP" in titles

    # MIME mismatch: server claims image/png, bytes are Windows PE with C2 URL
    pe_bytes = b"MZ" + b"\x00" * 32 + b"https://evil-dropper.top/api.php?check=1\x00VirtualAllocEx\x00"
    pre, lab = evaluate_bytes_pre_execution(
        filename="comprovante.png",
        payload=pe_bytes,
        content_type="image/png",
        source_url="https://cdn-fake.top/comprovante.png",
        http_status=200,
    )
    assert pre.mime_mismatch is True
    assert pre.badge_level == "danger"
    assert len(pre.payload_sha256) == 64
    assert lab.available is True
    assert len(lab.suspicious_strings) >= 2
    assert "evil-dropper[.]top" in build_lab_explorer_html(lab)

    # ClickFix HTML detection
    clickfix_html = b"<!DOCTYPE html><html><body><script>navigator.clipboard.writeText('powershell -enc AAA')</script></body></html>"
    cf_pre, cf_lab = evaluate_bytes_pre_execution(
        filename="verify.html",
        payload=clickfix_html,
        content_type="text/html; charset=utf-8",
        source_url="https://captcha-check.top/verify",
        http_status=200,
    )
    assert cf_pre.badge_level == "danger"
    assert any("ClickFix" in s.title for s in cf_pre.signals)
    assert cf_lab.available is True


class _Servidor:
    """Servidor local que faz o papel de host hostil ou interno."""

    def __init__(self, responder):
        import http.server
        import threading

        self.hits = hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                try:
                    responder(self)
                except OSError:
                    pass

            def log_message(self, *_args):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.srv.daemon_threads = True
        self.port = self.srv.server_port
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


def _ok(body, **headers):
    def responder(h):
        h.send_response(200)
        for k, v in headers.items():
            h.send_header(k.replace("_", "-"), v)
        h.end_headers()
        h.wfile.write(body)

    return responder


def _fetch_local(monkeypatch, responder, path="/"):
    """Libera o 127.0.0.1 só neste teste para exercitar o download de verdade."""
    from core import pre_exec_inspector as pei
    from core import safe_fetch

    srv = _Servidor(responder)
    monkeypatch.setattr(pei, "validate_public_url", lambda _u: (True, ""))
    monkeypatch.setattr(safe_fetch, "is_ip_public", lambda _ip: True)
    return pei.fetch_and_inspect_url_in_memory(f"http://127.0.0.1:{srv.port}{path}", timeout=3)


def test_dns_rebinding_never_reaches_internal_host(monkeypatch):
    import socket

    from core.pre_exec_inspector import fetch_and_inspect_url_in_memory

    srv = _Servidor(_ok(b"SEGREDO-INTERNO"))
    real, calls = socket.getaddrinfo, []

    def rebind(host, port, *a, **k):
        if host != "rebind.example":
            return real(host, port, *a, **k)
        calls.append(host)
        ip = "8.8.8.8" if len(calls) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", rebind)
    report, lab = fetch_and_inspect_url_in_memory(f"http://rebind.example:{srv.port}/", timeout=3)
    assert len(calls) == 2 and srv.hits == [] and lab is None
    assert "durante a conexão" in report.fetch_error


def test_redirect_to_internal_host_is_blocked(monkeypatch):
    from core import pre_exec_inspector as pei
    from core import safe_fetch

    real = pei.validate_public_url

    def redirect(h):
        h.send_response(302)
        h.send_header("Location", "http://169.254.169.254/latest/meta-data/")
        h.end_headers()

    srv = _Servidor(redirect)
    first = f"http://127.0.0.1:{srv.port}/"
    monkeypatch.setattr(pei, "validate_public_url", lambda u: (True, "") if u == first else real(u))
    monkeypatch.setattr(safe_fetch, "is_ip_public", lambda _ip: True)
    report, lab = pei.fetch_and_inspect_url_in_memory(first, timeout=3)
    assert lab is None and "SSRF" in report.fetch_error and len(report.redirect_chain) == 1


def test_download_and_gzip_bomb_respect_the_cap(monkeypatch):
    import gzip

    report, lab = _fetch_local(monkeypatch, _ok(b"#!/bin/sh\necho oi\n"), "/a.sh")
    assert lab is not None and lab.raw_bytes.startswith(b"#!/bin/sh") and report.http_status == 200

    bomb = gzip.compress(b"\0" * (64 * 1024 * 1024))
    report, lab = _fetch_local(monkeypatch, _ok(bomb, Content_Encoding="gzip"))
    assert lab.buffer_size == 8 * 1024 * 1024
    assert any("limitado" in s.title for s in report.signals)


def test_slow_server_hits_total_deadline(monkeypatch):
    import time

    from core import pre_exec_inspector as pei

    def drip(h):
        h.send_response(200)
        h.end_headers()
        for _ in range(100):
            h.wfile.write(b"x")
            h.wfile.flush()
            time.sleep(0.1)

    monkeypatch.setattr(pei, "TOTAL_DEADLINE", 1.0)
    t0 = time.monotonic()
    report, lab = _fetch_local(monkeypatch, drip)
    assert time.monotonic() - t0 < 3 and lab is None and "demorou" in report.fetch_error


def test_fetch_rate_limit_and_malformed_urls(monkeypatch):
    from core import pre_exec_inspector as pei
    from core.safe_fetch import RateLimiter

    for url in ("http://example.com:99999/a", "http://[::1/a"):
        assert classify_and_normalize_ioc(url).is_valid is False
        assert pei.analyze_url_passive(url).badge_level == "warning"
        assert pei.fetch_and_inspect_url_in_memory(url)[1] is None

    monkeypatch.setattr(pei, "_FETCH_LIMITER", RateLimiter(max_calls=0, window=60))
    report, lab = _fetch_local(monkeypatch, _ok(b"x"))
    assert lab is None and "Aguarde" in report.fetch_error
