"""Cliente da API de triagem com IA (cti-mini-tip-api: FastAPI + LangGraph + Gemini).

O site faz a triagem por consenso de fontes. Para a atribuição de família com IA, ele chama
a API publicada, que guarda as chaves do VirusTotal e do Gemini. O endereço, a chave da API e a
senha da aba vêm só de st.secrets ou de variáveis de ambiente, nunca do visitante.
"""

from __future__ import annotations

import hmac
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlparse

import requests

from core.config import _read_secret

# Plano gratuito do Render "dorme": a primeira chamada pode levar perto de 1 minuto.
CONNECT_TIMEOUT = 15.0
READ_TIMEOUT = 150.0

HASH_TYPES = {"SHA-256"}
C2_TYPES = {"Domínio", "IPv4", "URL"}


@dataclass(frozen=True)
class TriageApiConfig:
    base_url: str = ""
    api_key: str = ""
    ui_password: str = ""

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.api_key)

    @property
    def needs_password(self) -> bool:
        return bool(self.ui_password)


@dataclass
class TriageOutcome:
    ok: bool
    kind: str = ""  # "hash" ou "c2"
    data: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    status_code: int | None = None
    report_url: str = ""


def _valid_base_url(url: str) -> str:
    """Aceita https, ou http só para a própria máquina (testes locais)."""
    url = url.strip().rstrip("/")
    if not url:
        return ""
    parsed = urlparse(url)
    if parsed.scheme == "https" and parsed.hostname:
        return url
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}:
        return url
    return ""


def load_triage_config() -> TriageApiConfig:
    return TriageApiConfig(
        base_url=_valid_base_url(_read_secret("TRIAGE_API_URL")),
        api_key=_read_secret("TRIAGE_API_KEY"),
        ui_password=_read_secret("TRIAGE_UI_PASSWORD"),
    )


def password_ok(cfg: TriageApiConfig, typed: str) -> bool:
    """Sem senha configurada a aba fica liberada; com senha, a comparação é em tempo constante."""
    if not cfg.needs_password:
        return True
    # Ignora espaços nas pontas e diferenças de acentuação (Mac e Windows codificam acentos de formas diferentes)
    norm = lambda v: unicodedata.normalize("NFC", (v or "").strip()).encode()
    return hmac.compare_digest(norm(typed), norm(cfg.ui_password))


def supported(ioc_type: str) -> bool:
    return ioc_type in HASH_TYPES or ioc_type in C2_TYPES


def _target(ioc_type: str, normalized: str, extracted_domain: str | None) -> tuple[str, str, dict[str, Any]]:
    if ioc_type in HASH_TYPES:
        return "hash", "/analyze/hash", {"hash": normalized.lower()}
    indicator = extracted_domain if ioc_type == "URL" and extracted_domain else normalized
    return "c2", "/analyze/c2", {"indicator": indicator}


def _error_detail(resp: requests.Response) -> str:
    try:
        detail = resp.json().get("detail")
    except ValueError:
        detail = None
    return str(detail) if detail else f"HTTP {resp.status_code}"


def run_triage(
    cfg: TriageApiConfig,
    ioc_type: str,
    normalized: str,
    extracted_domain: str | None = None,
    force_refresh: bool = False,
    session: Any = None,
) -> TriageOutcome:
    if not cfg.configured:
        return TriageOutcome(ok=False, error="A integração com a API não está configurada neste site.")
    if not supported(ioc_type):
        return TriageOutcome(
            ok=False,
            error=f"A API analisa SHA-256, domínio, IPv4 ou URL. Tipo recebido: {ioc_type}.",
        )

    kind, path, payload = _target(ioc_type, normalized, extracted_domain)
    payload["force_refresh"] = bool(force_refresh)
    http = session or requests
    try:
        resp = http.post(
            cfg.base_url + path,
            json=payload,
            headers={"X-API-Key": cfg.api_key},
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
            allow_redirects=False,
        )
    except requests.Timeout:
        return TriageOutcome(
            ok=False,
            kind=kind,
            error="A API demorou para responder. No plano gratuito ela pode estar acordando: aguarde 1 minuto e tente de novo.",
        )
    except requests.RequestException as exc:
        return TriageOutcome(ok=False, kind=kind, error=f"Não foi possível conectar à API: {type(exc).__name__}.")

    if resp.status_code != 200:
        return TriageOutcome(ok=False, kind=kind, status_code=resp.status_code, error=_error_detail(resp))
    try:
        data = resp.json()
    except ValueError:
        return TriageOutcome(ok=False, kind=kind, status_code=200, error="A API respondeu em um formato inesperado.")
    if not isinstance(data, dict) or "triage_report" not in data:
        return TriageOutcome(ok=False, kind=kind, status_code=200, error="A resposta da API não traz a triagem.")

    rel = str(data.get("report_url") or "")
    report_url = cfg.base_url + quote(rel, safe="/:") if rel.startswith("/report/") else ""
    return TriageOutcome(ok=True, kind=kind, data=data, status_code=200, report_url=report_url)
