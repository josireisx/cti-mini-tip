"""Testes da integração do site com a API de triagem com IA (sem rede)."""

from __future__ import annotations

import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.ai_triage import TriageApiConfig, _valid_base_url, load_triage_config, password_ok, run_triage
from core.demo_data import PHEXIA_SHA256

CFG = TriageApiConfig(base_url="https://api.exemplo.com", api_key="k-123", ui_password="senha")


class FakeResp:
    def __init__(self, status: int, body):
        self.status_code = status
        self._body = body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class FakeSession:
    def __init__(self, resp=None, exc=None):
        self.resp, self.exc, self.calls = resp, exc, []

    def post(self, url, **kw):
        self.calls.append((url, kw))
        if self.exc:
            raise self.exc
        return self.resp


def test_config_vem_de_variaveis_e_rejeita_url_insegura(monkeypatch):
    monkeypatch.setenv("TRIAGE_API_URL", "https://minha-api.onrender.com/")
    monkeypatch.setenv("TRIAGE_API_KEY", "abc")
    monkeypatch.setenv("TRIAGE_UI_PASSWORD", "")
    cfg = load_triage_config()
    assert cfg.base_url == "https://minha-api.onrender.com" and cfg.configured and not cfg.needs_password
    assert _valid_base_url("http://minha-api.onrender.com") == ""
    assert _valid_base_url("http://localhost:8000") == "http://localhost:8000"
    assert _valid_base_url("ftp://x") == ""


def test_senha_da_aba():
    assert password_ok(CFG, "senha")
    assert not password_ok(CFG, "errada")
    assert not password_ok(CFG, "")
    assert password_ok(TriageApiConfig("https://a.b", "k"), "")


def test_hash_envia_chave_e_monta_link_do_relatorio():
    body = {"sha256": PHEXIA_SHA256, "triage_report": {"verdict": "malicious"}, "report_url": f"/report/{PHEXIA_SHA256}"}
    s = FakeSession(FakeResp(200, body))
    out = run_triage(CFG, "SHA-256", PHEXIA_SHA256.upper(), session=s)
    url, kw = s.calls[0]
    assert out.ok and out.kind == "hash"
    assert url == "https://api.exemplo.com/analyze/hash"
    assert kw["headers"] == {"X-API-Key": "k-123"}
    assert kw["json"] == {"hash": PHEXIA_SHA256, "force_refresh": False}
    assert kw["allow_redirects"] is False
    assert out.report_url == f"https://api.exemplo.com/report/{PHEXIA_SHA256}"


def test_url_vira_dominio_para_o_c2():
    s = FakeSession(FakeResp(200, {"triage_report": {}, "report_url": "/report/c2/kys.li"}))
    out = run_triage(CFG, "URL", "https://kys.li/api.php?check=1", extracted_domain="kys.li", session=s)
    assert out.ok and out.kind == "c2"
    assert s.calls[0][0].endswith("/analyze/c2") and s.calls[0][1]["json"]["indicator"] == "kys.li"


def test_erros_viram_mensagem_clara():
    assert "acordando" in run_triage(CFG, "SHA-256", PHEXIA_SHA256, session=FakeSession(exc=requests.Timeout())).error
    out = run_triage(CFG, "SHA-256", PHEXIA_SHA256, session=FakeSession(FakeResp(401, {"detail": "Chave inválida"})))
    assert not out.ok and out.status_code == 401 and out.error == "Chave inválida"
    assert "formato" in run_triage(CFG, "SHA-256", PHEXIA_SHA256, session=FakeSession(FakeResp(200, ValueError()))).error
    assert "MD5" in run_triage(CFG, "MD5", "a" * 32, session=FakeSession()).error
    assert "configurada" in run_triage(TriageApiConfig(), "SHA-256", PHEXIA_SHA256).error


def test_link_externo_nao_vira_link_do_relatorio():
    s = FakeSession(FakeResp(200, {"triage_report": {}, "report_url": "https://evil.example/x"}))
    assert run_triage(CFG, "SHA-256", PHEXIA_SHA256, session=s).report_url == ""


def test_password_ignores_spaces_and_accent_form():
    import unicodedata
    from core.ai_triage import TriageApiConfig, password_ok
    cfg = TriageApiConfig(base_url="https://x.example", api_key="k", ui_password="Seção1")
    assert password_ok(cfg, "  Seção1 ")
    assert password_ok(cfg, unicodedata.normalize("NFD", "Seção1"))
    assert not password_ok(cfg, "secao1")
