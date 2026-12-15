"""Case 2 — Community Consensus Validation (Rule >= 3 Independent Sources).

Queries public/free CTI APIs in parallel for ANY SHA-256, MD5, SHA-1, Domain, URL, or IPv4:
- Keyed APIs (when configured in Secrets or Session):
  1. VirusTotal v3
  2. ThreatFox (abuse.ch) — falls back to public no-key recent feed if Auth-Key absent
  3. URLhaus (abuse.ch) — falls back to public no-key recent feed if Auth-Key absent
  4. AlienVault OTX (attempts live query with or without key)
  5. MalwareBazaar (abuse.ch) — metadata lookup for hashes (+ public recent list fallback)
- Zero-Key Live Public CTI Sources (work out-of-the-box without ANY API key!):
  6. urlscan.io Public Search API (hashes, domains, URLs)
  7. CIRCL hashlookup (NSRL / known-good baseline for SHA-256 & MD5)
  8. Team Cymru Malware Hash Registry via Cloudflare DoH (MD5 & SHA-1)
  9. Cloudflare DNS-over-HTTPS (live DNS enrichment for domains/URLs)

Business rule:
If >= 3 independent threat-intel sources report the IOC as malicious/suspicious,
status automatically transitions to "VALIDADO (Alta Confiança)".
"""

from __future__ import annotations

import base64
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

import requests

from core.case1_ioc import IOCProfile
from core.config import AppSecrets
from core.demo_data import get_phexia_consensus_fallback, is_phexia_indicator

USER_AGENT = "CTI-Mini-TIP/1.1 (Threat-Triage-Pipeline)"
CONSENSUS_THRESHOLD = 3

# Simple in-memory TTL cache (15 min) for abuse.ch public no-key recent feeds
_FEED_CACHE: dict[str, tuple[float, Any]] = {}
_FEED_LOCK = threading.Lock()
_FEED_TTL_SECONDS = 900.0


@dataclass
class SourceReport:
    source: str
    reported: bool
    data_mode: str  # "AO VIVO", "AO VIVO (SEM CHAVE)", "DEMO", "INDISPONÍVEL"
    confidence_label: str
    detections: int
    total_engines: int | None
    community_reports: int
    malware_family: str
    tags: list[str] = field(default_factory=list)
    first_seen: str = "N/D"
    summary: str = ""
    reference_url: str = ""
    note: str = ""
    is_benign_baseline: bool = False  # True for CIRCL known-good / DNS enrichment

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ConsensusResult:
    status: str
    badge_level: str  # "success" | "warning" | "info" | "neutral"
    confirmed_sources: int
    total_sources_checked: int
    threshold: int
    total_community_reports: int
    overall_data_mode: str
    aggregated_tags: list[str]
    aggregated_families: list[str]
    sources: list[SourceReport]
    known_benign: bool = False
    benign_product: str = ""

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "badge_level": self.badge_level,
            "confirmed_sources": self.confirmed_sources,
            "total_sources_checked": self.total_sources_checked,
            "threshold": self.threshold,
            "total_community_reports": self.total_community_reports,
            "overall_data_mode": self.overall_data_mode,
            "aggregated_tags": self.aggregated_tags,
            "aggregated_families": self.aggregated_families,
            "known_benign": self.known_benign,
            "benign_product": self.benign_product,
            "sources": [s.to_dict() for s in self.sources],
        }


def _get_cached_public_text(cache_key: str, url: str, timeout: float) -> str | None:
    now = time.time()
    with _FEED_LOCK:
        cached = _FEED_CACHE.get(cache_key)
        if cached and (now - cached[0]) < _FEED_TTL_SECONDS:
            return cached[1]
    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=min(timeout, 8.0))
        if resp.status_code == 200 and resp.text:
            with _FEED_LOCK:
                _FEED_CACHE[cache_key] = (now, resp.text)
            return resp.text
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# 1. VirusTotal v3 (Keyed)
# ---------------------------------------------------------------------------
def _query_virustotal(ioc: IOCProfile, secrets: AppSecrets) -> tuple[SourceReport | None, str]:
    if not secrets.has_vt:
        return None, "Chave VT_API_KEY não configurada (adicione em Secrets ou na barra lateral)."

    headers = {"x-apikey": secrets.vt_api_key, "User-Agent": USER_AGENT}
    if ioc.ioc_type in {"SHA-256", "MD5", "SHA-1"}:
        url = f"https://www.virustotal.com/api/v3/files/{ioc.normalized}"
        ref = f"https://www.virustotal.com/gui/file/{ioc.normalized}"
    elif ioc.ioc_type == "Domínio":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc.normalized}"
        ref = f"https://www.virustotal.com/gui/domain/{ioc.normalized}"
    elif ioc.ioc_type == "URL":
        url_id = base64.urlsafe_b64encode(ioc.normalized.encode("utf-8")).decode("ascii").rstrip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        ref = f"https://www.virustotal.com/gui/url/{url_id}"
    elif ioc.ioc_type == "IPv4":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc.normalized}"
        ref = f"https://www.virustotal.com/gui/ip-address/{ioc.normalized}"
    else:
        return None, "Tipo de IOC não suportado no VirusTotal."

    try:
        resp = requests.get(url, headers=headers, timeout=secrets.http_timeout)
        if resp.status_code == 404:
            return (
                SourceReport(
                    source="VirusTotal v3",
                    reported=False,
                    data_mode="AO VIVO",
                    confidence_label="Não encontrado (0 detecções)",
                    detections=0,
                    total_engines=0,
                    community_reports=0,
                    malware_family="N/D",
                    tags=[],
                    summary="Indicador não localizado na base pública do VirusTotal.",
                    reference_url=ref,
                ),
                "",
            )
        if resp.status_code in {401, 403}:
            return None, f"VirusTotal recusou a chave (HTTP {resp.status_code}). Verifique VT_API_KEY."
        if resp.status_code == 429:
            return None, "VirusTotal atingiu o limite gratuito (HTTP 429 — 4 req/min). Aguarde 15s."
        if resp.status_code != 200:
            return None, f"VirusTotal retornou HTTP {resp.status_code}."

        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values() if isinstance(v, (int, float)))
        hits = malicious + suspicious

        tags = [str(t) for t in attrs.get("tags", [])][:12]
        ptc = attrs.get("popular_threat_classification") or {}
        family = ptc.get("suggested_threat_label") or "N/D"
        if family == "N/D":
            for fam_item in ptc.get("popular_threat_name", []):
                if fam_item.get("value"):
                    family = str(fam_item["value"])
                    break

        first_seen_ts = attrs.get("first_submission_date") or attrs.get("creation_date")
        first_seen = "N/D"
        if isinstance(first_seen_ts, (int, float)):
            first_seen = datetime.fromtimestamp(first_seen_ts, tz=timezone.utc).strftime("%Y-%m-%d UTC")

        reported = hits >= 1
        summary = (
            f"{malicious} detecções maliciosas e {suspicious} suspeitas de {total} motores analisados."
            if reported
            else f"0 detecções maliciosas/suspeitas em {total} motores."
        )
        return (
            SourceReport(
                source="VirusTotal v3",
                reported=reported,
                data_mode="AO VIVO",
                confidence_label=f"{hits}/{total} motores" if total else "Sem detecções",
                detections=hits,
                total_engines=total or None,
                community_reports=hits,
                malware_family=family,
                tags=tags,
                first_seen=first_seen,
                summary=summary,
                reference_url=ref,
            ),
            "",
        )
    except Exception as exc:
        return None, f"Erro de rede ao consultar VirusTotal: {type(exc).__name__}."


# ---------------------------------------------------------------------------
# 2. ThreatFox (abuse.ch) — API (with key) + Recent Public Feed (no key)
# ---------------------------------------------------------------------------
def _query_threatfox(ioc: IOCProfile, secrets: AppSecrets) -> tuple[SourceReport | None, str]:
    ref = f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{ioc.extracted_domain or ioc.normalized}"

    if secrets.has_abusech:
        headers = {
            "User-Agent": USER_AGENT,
            "Content-Type": "application/json",
            "Auth-Key": secrets.abusech_auth_key,
        }
        if ioc.ioc_type in {"SHA-256", "MD5"}:
            payload = {"query": "search_hash", "hash": ioc.normalized}
        else:
            payload = {"query": "search_ioc", "search_term": ioc.extracted_domain or ioc.normalized}

        try:
            resp = requests.post(
                "https://threatfox-api.abuse.ch/api/v1/",
                json=payload,
                headers=headers,
                timeout=secrets.http_timeout,
            )
            if resp.status_code == 200:
                body = resp.json()
                qstatus = body.get("query_status", "")
                if qstatus in {"no_result", "no_results"}:
                    return (
                        SourceReport(
                            source="ThreatFox (abuse.ch)",
                            reported=False,
                            data_mode="AO VIVO",
                            confidence_label="Sem registros",
                            detections=0,
                            total_engines=None,
                            community_reports=0,
                            malware_family="N/D",
                            tags=[],
                            summary="Nenhum IOC correspondente reportado na base completa do ThreatFox.",
                            reference_url=ref,
                        ),
                        "",
                    )
                if qstatus == "ok" and isinstance(body.get("data"), list):
                    items = body["data"]
                    tags_set: list[str] = []
                    families: list[str] = []
                    first_seen = "N/D"
                    max_conf = 0
                    for item in items[:15]:
                        if item.get("malware_printable") and item["malware_printable"] not in families:
                            families.append(str(item["malware_printable"]))
                        for tag in item.get("tags") or []:
                            if tag and str(tag) not in tags_set:
                                tags_set.append(str(tag))
                        max_conf = max(max_conf, int(item.get("confidence_level") or 0))
                        if first_seen == "N/D" and item.get("first_seen"):
                            first_seen = str(item["first_seen"])
                    return (
                        SourceReport(
                            source="ThreatFox (abuse.ch)",
                            reported=len(items) > 0,
                            data_mode="AO VIVO",
                            confidence_label=f"Confiança {max_conf}% ({len(items)} registros)",
                            detections=len(items),
                            total_engines=None,
                            community_reports=len(items),
                            malware_family=", ".join(families[:3]) if families else "N/D",
                            tags=tags_set[:12],
                            first_seen=first_seen,
                            summary=f"{len(items)} registro(s) no ThreatFox ({', '.join(families[:2]) or 'ameaça reportada'}).",
                            reference_url=ref,
                        ),
                        "",
                    )
        except Exception:
            pass

    # Zero-key fallback: scan ThreatFox public recent CSV feed (last 48h, no Auth-Key needed)
    csv_text = _get_cached_public_text(
        "threatfox_recent_csv",
        "https://threatfox.abuse.ch/export/csv/recent/",
        secrets.http_timeout,
    )
    if csv_text is not None:
        needle = (ioc.extracted_domain or ioc.normalized).lower()
        matches = [
            line for line in csv_text.splitlines()
            if not line.startswith("#") and needle in line.lower()
        ]
        if matches:
            parts = [p.strip().strip('"') for p in matches[0].split(",")]
            family = parts[5] if len(parts) > 5 else "Ameaça ThreatFox"
            first_seen = parts[0] if parts else "Recente"
            return (
                SourceReport(
                    source="ThreatFox (abuse.ch)",
                    reported=True,
                    data_mode="AO VIVO (SEM CHAVE)",
                    confidence_label=f"{len(matches)} registro(s) no feed recente",
                    detections=len(matches),
                    total_engines=None,
                    community_reports=len(matches),
                    malware_family=family,
                    tags=["threatfox", family.lower().replace(" ", "-")],
                    first_seen=first_seen,
                    summary=f"Encontrado no feed público recente do ThreatFox ({len(matches)} ocorrência(s) — {family}).",
                    reference_url=ref,
                    note="Feed público recente (configure ABUSECH_AUTH_KEY gratuita para busca histórica completa).",
                ),
                "",
            )
        return (
            SourceReport(
                source="ThreatFox (abuse.ch)",
                reported=False,
                data_mode="AO VIVO (SEM CHAVE)",
                confidence_label="Ausente no feed recente (48h)",
                detections=0,
                total_engines=None,
                community_reports=0,
                malware_family="N/D",
                tags=[],
                summary="Não encontrado no feed público das últimas 48h do ThreatFox.",
                reference_url=ref,
                note="Para consulta histórica completa, adicione ABUSECH_AUTH_KEY gratuita (auth.abuse.ch).",
            ),
            "",
        )

    return None, "abuse.ch exige ABUSECH_AUTH_KEY gratuita (auth.abuse.ch) para busca histórica."


# ---------------------------------------------------------------------------
# 3. URLhaus (abuse.ch) — API (with key) + Recent Public Feed (no key)
# ---------------------------------------------------------------------------
def _query_urlhaus(ioc: IOCProfile, secrets: AppSecrets) -> tuple[SourceReport | None, str]:
    ref = (
        f"https://urlhaus.abuse.ch/host/{ioc.extracted_domain or ioc.normalized}/"
        if ioc.ioc_type in {"Domínio", "URL"}
        else f"https://urlhaus.abuse.ch/browse.php?search={ioc.normalized}"
    )

    if secrets.has_abusech:
        headers = {"User-Agent": USER_AGENT, "Auth-Key": secrets.abusech_auth_key}
        endpoint = ""
        data: dict[str, str] = {}
        if ioc.ioc_type == "SHA-256":
            endpoint = "https://urlhaus-api.abuse.ch/v1/payload/"
            data = {"sha256_hash": ioc.normalized}
        elif ioc.ioc_type == "MD5":
            endpoint = "https://urlhaus-api.abuse.ch/v1/payload/"
            data = {"md5_hash": ioc.normalized}
        elif ioc.ioc_type == "Domínio":
            endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
            data = {"host": ioc.normalized}
        elif ioc.ioc_type == "URL":
            endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
            data = {"url": ioc.normalized}

        if endpoint:
            try:
                resp = requests.post(endpoint, data=data, headers=headers, timeout=secrets.http_timeout)
                if resp.status_code == 200:
                    body = resp.json()
                    qstatus = body.get("query_status", "")
                    if qstatus == "no_results":
                        return (
                            SourceReport(
                                source="URLhaus (abuse.ch)",
                                reported=False,
                                data_mode="AO VIVO",
                                confidence_label="Sem registros",
                                detections=0,
                                total_engines=None,
                                community_reports=0,
                                malware_family="N/D",
                                tags=[],
                                summary="Indicador sem ocorrências registradas na base completa do URLhaus.",
                                reference_url=ref,
                            ),
                            "",
                        )
                    if qstatus == "ok":
                        urls_list = body.get("urls") or []
                        url_count = int(body.get("url_count") or len(urls_list) or 1)
                        sig = str(body.get("signature") or body.get("threat") or "Malware Delivery")
                        tags = [str(t) for t in (body.get("tags") or []) if t]
                        for u in urls_list[:10]:
                            for t in u.get("tags") or []:
                                if t and str(t) not in tags:
                                    tags.append(str(t))
                        return (
                            SourceReport(
                                source="URLhaus (abuse.ch)",
                                reported=True,
                                data_mode="AO VIVO",
                                confidence_label=f"Confirmado ({url_count} URLs/payloads)",
                                detections=url_count,
                                total_engines=None,
                                community_reports=url_count,
                                malware_family=sig,
                                tags=tags[:12],
                                first_seen=str(body.get("firstseen") or body.get("date_added") or "N/D"),
                                summary=f"URLhaus confirmou {url_count} ocorrência(s) maliciosa(s) ({sig}).",
                                reference_url=body.get("urlhaus_reference") or ref,
                            ),
                            "",
                        )
            except Exception:
                pass

    # Zero-key fallback for Domains/URLs: public URLhaus recent CSV
    if ioc.ioc_type in {"Domínio", "URL", "IPv4"}:
        csv_text = _get_cached_public_text(
            "urlhaus_recent_csv",
            "https://urlhaus.abuse.ch/downloads/csv_recent/",
            secrets.http_timeout,
        )
        if csv_text is not None:
            needle = (ioc.extracted_domain or ioc.normalized).lower()
            matches = [
                line for line in csv_text.splitlines()
                if not line.startswith("#") and needle in line.lower()
            ]
            if matches:
                return (
                    SourceReport(
                        source="URLhaus (abuse.ch)",
                        reported=True,
                        data_mode="AO VIVO (SEM CHAVE)",
                        confidence_label=f"{len(matches)} URL(s) ativa(s)/recente(s)",
                        detections=len(matches),
                        total_engines=None,
                        community_reports=len(matches),
                        malware_family="Malware Distribution",
                        tags=["urlhaus", "malware-delivery"],
                        first_seen="Recente",
                        summary=f"Encontrado no feed público recente do URLhaus ({len(matches)} URL(s) maliciosa(s)).",
                        reference_url=ref,
                    ),
                    "",
                )
            return (
                SourceReport(
                    source="URLhaus (abuse.ch)",
                    reported=False,
                    data_mode="AO VIVO (SEM CHAVE)",
                    confidence_label="Ausente no feed recente",
                    detections=0,
                    total_engines=None,
                    community_reports=0,
                    malware_family="N/D",
                    tags=[],
                    summary="Não listado no feed público recente do URLhaus.",
                    reference_url=ref,
                    note="Configure ABUSECH_AUTH_KEY gratuita para busca histórica completa.",
                ),
                "",
            )

    return None, "URLhaus API de payloads exige ABUSECH_AUTH_KEY gratuita (auth.abuse.ch)."


# ---------------------------------------------------------------------------
# 4. AlienVault OTX (Works with or without key)
# ---------------------------------------------------------------------------
def _query_otx(ioc: IOCProfile, secrets: AppSecrets) -> tuple[SourceReport | None, str]:
    headers = {"User-Agent": USER_AGENT}
    if secrets.has_otx:
        headers["X-OTX-API-KEY"] = secrets.otx_api_key

    if ioc.ioc_type in {"SHA-256", "MD5", "SHA-1"}:
        section = "file"
        target = ioc.normalized
    elif ioc.ioc_type == "Domínio":
        section = "domain"
        target = ioc.normalized
    elif ioc.ioc_type == "URL":
        section = "domain"
        target = ioc.extracted_domain or ioc.normalized
    elif ioc.ioc_type == "IPv4":
        section = "IPv4"
        target = ioc.normalized
    else:
        return None, "Tipo não suportado no OTX."

    url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{target}/general"
    ref = f"https://otx.alienvault.com/indicator/{section}/{target}"
    try:
        resp = requests.get(url, headers=headers, timeout=secrets.http_timeout)
        if resp.status_code in {401, 403}:
            return None, f"OTX exigiu chave (HTTP {resp.status_code}). Configure OTX_API_KEY gratuita."
        if resp.status_code != 200:
            return None, f"AlienVault OTX retornou HTTP {resp.status_code}."
        body = resp.json()
        pulse_info = body.get("pulse_info") or {}
        pulse_count = int(pulse_info.get("count") or 0)
        pulses = pulse_info.get("pulses") or []

        tags: list[str] = []
        families: list[str] = []
        first_seen = "N/D"
        for p in pulses[:10]:
            for t in p.get("tags") or []:
                if t and str(t) not in tags:
                    tags.append(str(t))
            for mf in p.get("malware_families") or []:
                val = mf.get("display_name") if isinstance(mf, dict) else str(mf)
                if val and val not in families:
                    families.append(val)
            if first_seen == "N/D" and p.get("created"):
                first_seen = str(p["created"])[:10] + " UTC"

        reported = pulse_count > 0
        summary = (
            f"Correlacionado em {pulse_count} pulse(s) públicos da comunidade AlienVault OTX."
            if reported
            else "Nenhum pulse público associado encontrado no AlienVault OTX."
        )
        return (
            SourceReport(
                source="AlienVault OTX",
                reported=reported,
                data_mode="AO VIVO" if secrets.has_otx else "AO VIVO (SEM CHAVE)",
                confidence_label=f"{pulse_count} Pulses" if reported else "0 Pulses",
                detections=pulse_count,
                total_engines=None,
                community_reports=pulse_count,
                malware_family=", ".join(families[:3]) if families else "N/D",
                tags=tags[:12],
                first_seen=first_seen,
                summary=summary,
                reference_url=ref,
            ),
            "",
        )
    except Exception as exc:
        return None, f"Erro ao consultar AlienVault OTX: {type(exc).__name__}."


# ---------------------------------------------------------------------------
# 5. MalwareBazaar (abuse.ch) — Hashes (API with key + Recent list without key)
# ---------------------------------------------------------------------------
def _query_malwarebazaar_source(ioc: IOCProfile, secrets: AppSecrets) -> tuple[SourceReport | None, str]:
    if ioc.ioc_type not in {"SHA-256", "MD5", "SHA-1"}:
        return None, ""

    ref = f"https://bazaar.abuse.ch/sample/{ioc.normalized}/"

    if secrets.has_abusech:
        try:
            resp = requests.post(
                "https://mb-api.abuse.ch/api/v1/",
                data={"query": "get_info", "hash": ioc.normalized},
                headers={"User-Agent": USER_AGENT, "Auth-Key": secrets.abusech_auth_key},
                timeout=secrets.http_timeout,
            )
            if resp.status_code == 200:
                body = resp.json()
                qstatus = body.get("query_status", "")
                if qstatus == "hash_not_found":
                    return (
                        SourceReport(
                            source="MalwareBazaar (abuse.ch)",
                            reported=False,
                            data_mode="AO VIVO",
                            confidence_label="Não catalogado",
                            detections=0,
                            total_engines=None,
                            community_reports=0,
                            malware_family="N/D",
                            tags=[],
                            summary="Hash não localizado no repositório de amostras MalwareBazaar.",
                            reference_url=ref,
                        ),
                        "",
                    )
                if qstatus == "ok" and body.get("data"):
                    item = body["data"][0]
                    sig = str(item.get("signature") or "Amostra Maliciosa")
                    tags = [str(t) for t in (item.get("tags") or []) if t]
                    fname = item.get("file_name") or "N/D"
                    ftype = item.get("file_type") or "N/D"
                    return (
                        SourceReport(
                            source="MalwareBazaar (abuse.ch)",
                            reported=True,
                            data_mode="AO VIVO",
                            confidence_label=f"Amostra Confirmada ({ftype})",
                            detections=1,
                            total_engines=None,
                            community_reports=1,
                            malware_family=sig,
                            tags=tags[:12],
                            first_seen=str(item.get("first_seen") or "N/D"),
                            summary=f"Amostra catalogada no MalwareBazaar como '{fname}' ({ftype}) — assinatura: {sig}.",
                            reference_url=f"https://bazaar.abuse.ch/sample/{item.get('sha256_hash', ioc.normalized)}/",
                        ),
                        "",
                    )
        except Exception:
            pass

    # Zero-key check: public MalwareBazaar recent hashes list
    if ioc.ioc_type in {"SHA-256", "MD5"}:
        feed_url = (
            "https://bazaar.abuse.ch/export/txt/sha256/recent/"
            if ioc.ioc_type == "SHA-256"
            else "https://bazaar.abuse.ch/export/txt/md5/recent/"
        )
        txt = _get_cached_public_text(f"mb_recent_{ioc.ioc_type}", feed_url, secrets.http_timeout)
        if txt is not None:
            hashes_set = {
                line.strip().lower()
                for line in txt.splitlines()
                if line.strip() and not line.startswith("#")
            }
            if ioc.normalized in hashes_set:
                return (
                    SourceReport(
                        source="MalwareBazaar (abuse.ch)",
                        reported=True,
                        data_mode="AO VIVO (SEM CHAVE)",
                        confidence_label="Confirmado (Feed Recente)",
                        detections=1,
                        total_engines=None,
                        community_reports=1,
                        malware_family="Amostra Recente MalwareBazaar",
                        tags=["malwarebazaar", "recent-sample"],
                        first_seen="Recente (48h)",
                        summary="Hash confirmado no feed público de amostras recentes do MalwareBazaar!",
                        reference_url=ref,
                    ),
                    "",
                )
            return (
                SourceReport(
                    source="MalwareBazaar (abuse.ch)",
                    reported=False,
                    data_mode="AO VIVO (SEM CHAVE)",
                    confidence_label="Ausente no feed recente (48h)",
                    detections=0,
                    total_engines=None,
                    community_reports=0,
                    malware_family="N/D",
                    tags=[],
                    summary="Não consta no feed das últimas 48h do MalwareBazaar.",
                    reference_url=ref,
                    note="Configure ABUSECH_AUTH_KEY gratuita (auth.abuse.ch) para consulta histórica + download em RAM.",
                ),
                "",
            )

    return None, "MalwareBazaar exige ABUSECH_AUTH_KEY gratuita (auth.abuse.ch)."


# ---------------------------------------------------------------------------
# 6. urlscan.io Public Search API — ZERO API KEY REQUIRED (SHA-256, Domain, URL)
# ---------------------------------------------------------------------------
def _query_urlscan_public(ioc: IOCProfile, secrets: AppSecrets) -> tuple[SourceReport | None, str]:
    if ioc.ioc_type == "SHA-256":
        q = f"hash:{ioc.normalized}"
    elif ioc.ioc_type == "Domínio":
        q = f"domain:{ioc.normalized}"
    elif ioc.ioc_type == "URL":
        q = f'domain:{ioc.extracted_domain or ioc.normalized}'
    elif ioc.ioc_type == "IPv4":
        q = f"ip:{ioc.normalized}"
    else:
        return None, ""

    ref = f"https://urlscan.io/search/#{q}"
    try:
        resp = requests.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": q, "size": 15},
            headers={"User-Agent": USER_AGENT},
            timeout=secrets.http_timeout,
        )
        if resp.status_code != 200:
            return None, f"urlscan.io retornou HTTP {resp.status_code}."
        data = resp.json()
        results = data.get("results") or []
        total = int(data.get("total") or len(results))
        if total == 0:
            return (
                SourceReport(
                    source="urlscan.io (Público)",
                    reported=False,
                    data_mode="AO VIVO (SEM CHAVE)",
                    confidence_label="0 scans públicos",
                    detections=0,
                    total_engines=None,
                    community_reports=0,
                    malware_family="N/D",
                    tags=[],
                    summary="Nenhuma captura pública encontrada no urlscan.io para este indicador.",
                    reference_url=ref,
                ),
                "",
            )

        malicious_scans = 0
        tags: list[str] = []
        ips: list[str] = []
        first_seen = "N/D"
        for item in results:
            verdicts = (item.get("verdicts") or {}).get("overall") or {}
            score = int(verdicts.get("score") or 0)
            if verdicts.get("malicious") or score >= 50:
                malicious_scans += 1
            for t in verdicts.get("tags") or []:
                if t and str(t) not in tags:
                    tags.append(str(t))
            page = item.get("page") or {}
            if page.get("ip") and page["ip"] not in ips:
                ips.append(str(page["ip"]))
            task_time = (item.get("task") or {}).get("time")
            if task_time and first_seen == "N/D":
                first_seen = str(task_time)[:10] + " UTC"

        reported = malicious_scans > 0
        summary = (
            f"{total} captura(s) pública(s) encontrada(s); {malicious_scans} sinalizada(s) como maliciosa(s)."
            + (f" IPs observados: {', '.join(ips[:3])}." if ips else "")
        )
        return (
            SourceReport(
                source="urlscan.io (Público)",
                reported=reported,
                data_mode="AO VIVO (SEM CHAVE)",
                confidence_label=f"{malicious_scans}/{len(results)} scans maliciosos" if reported else f"{total} scans (sem alerta)",
                detections=malicious_scans,
                total_engines=len(results),
                community_reports=malicious_scans,
                malware_family=", ".join(tags[:2]) if tags else "N/D",
                tags=tags[:10],
                first_seen=first_seen,
                summary=summary,
                reference_url=ref,
            ),
            "",
        )
    except Exception as exc:
        return None, f"Erro ao consultar urlscan.io: {type(exc).__name__}."


# ---------------------------------------------------------------------------
# 7. CIRCL hashlookup — ZERO API KEY REQUIRED (SHA-256 / MD5 Known-Good NSRL)
# ---------------------------------------------------------------------------
def _query_circl_hashlookup(ioc: IOCProfile, secrets: AppSecrets) -> tuple[SourceReport | None, str]:
    if ioc.ioc_type not in {"SHA-256", "MD5", "SHA-1"}:
        return None, ""

    algo = ioc.ioc_type.lower().replace("-", "")
    url = f"https://hashlookup.circl.lu/lookup/{algo}/{ioc.normalized}"
    ref = f"https://hashlookup.circl.lu/lookup/{algo}/{ioc.normalized}"
    try:
        resp = requests.get(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=secrets.http_timeout,
        )
        if resp.status_code == 404:
            return (
                SourceReport(
                    source="CIRCL hashlookup (NSRL)",
                    reported=False,
                    data_mode="AO VIVO (SEM CHAVE)",
                    confidence_label="Ausente na baseline legítima",
                    detections=0,
                    total_engines=None,
                    community_reports=0,
                    malware_family="N/D",
                    tags=[],
                    summary="Hash NÃO pertence à base de arquivos legítimos conhecidos (NSRL/OS/CIRCL).",
                    reference_url=ref,
                    note="Consulta gratuita sem chave — útil para descartar falsos positivos.",
                    is_benign_baseline=True,
                ),
                "",
            )
        if resp.status_code != 200:
            return None, ""
        body = resp.json()
        fname = body.get("FileName") or "Arquivo conhecido"
        prod = (body.get("ProductCode") or {}).get("ProductName") if isinstance(body.get("ProductCode"), dict) else body.get("source", "NSRL")
        trust = body.get("hashlookup:trust", "N/D")
        return (
            SourceReport(
                source="CIRCL hashlookup (NSRL)",
                reported=False,
                data_mode="AO VIVO (SEM CHAVE)",
                confidence_label=f"Legítimo Conhecido (Trust {trust})",
                detections=0,
                total_engines=None,
                community_reports=0,
                malware_family=f"Legítimo: {prod}",
                tags=["nsrl", "known-good"],
                summary=f"Arquivo catalogado na baseline legítima CIRCL/NSRL: '{fname}' ({prod}). Baixo risco de ser malware.",
                reference_url=ref,
                note="Baseline positiva (não conta como relato malicioso).",
                is_benign_baseline=True,
            ),
            "",
        )
    except Exception:
        return None, ""


# ---------------------------------------------------------------------------
# 8. Team Cymru Malware Hash Registry (via Cloudflare DoH) — ZERO KEY (MD5/SHA-1)
# ---------------------------------------------------------------------------
def _query_cymru_mhr(ioc: IOCProfile, secrets: AppSecrets) -> tuple[SourceReport | None, str]:
    if ioc.ioc_type not in {"MD5", "SHA-1"}:
        return None, ""

    qname = f"{ioc.normalized}.malware.hash.cymru.com"
    try:
        resp = requests.get(
            "https://cloudflare-dns.com/dns-query",
            params={"name": qname, "type": "TXT"},
            headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT},
            timeout=secrets.http_timeout,
        )
        if resp.status_code != 200:
            return None, ""
        body = resp.json()
        answers = body.get("Answer") or []
        if not answers:
            return (
                SourceReport(
                    source="Team Cymru MHR (DoH)",
                    reported=False,
                    data_mode="AO VIVO (SEM CHAVE)",
                    confidence_label="Não listado",
                    detections=0,
                    total_engines=None,
                    community_reports=0,
                    malware_family="N/D",
                    tags=[],
                    summary="Hash não listado no Team Cymru Malware Hash Registry.",
                    reference_url="https://www.team-cymru.com/mhr",
                ),
                "",
            )
        txt = str(answers[0].get("data", "")).strip('"')
        parts = txt.split()
        last_seen = "N/D"
        pct = 0
        if len(parts) >= 2:
            try:
                last_seen = datetime.fromtimestamp(int(parts[0]), tz=timezone.utc).strftime("%Y-%m-%d UTC")
                pct = int(parts[1])
            except ValueError:
                pass
        return (
            SourceReport(
                source="Team Cymru MHR (DoH)",
                reported=pct > 0,
                data_mode="AO VIVO (SEM CHAVE)",
                confidence_label=f"Detecção AV: {pct}%",
                detections=pct,
                total_engines=100,
                community_reports=max(1, pct // 10),
                malware_family="Confirmado MHR",
                tags=["cymru-mhr", "malware"],
                first_seen=last_seen,
                summary=f"Team Cymru MHR confirmou malware com taxa média de detecção de {pct}% (visto em {last_seen}).",
                reference_url="https://www.team-cymru.com/mhr",
            ),
            "",
        )
    except Exception:
        return None, ""


# ---------------------------------------------------------------------------
# 9. Cloudflare DNS-over-HTTPS (Live DNS Enrichment for Domains / URLs)
# ---------------------------------------------------------------------------
def _query_dns_doh(ioc: IOCProfile, secrets: AppSecrets) -> tuple[SourceReport | None, str]:
    if ioc.ioc_type not in {"Domínio", "URL"} or not ioc.extracted_domain:
        return None, ""

    dom = ioc.extracted_domain
    try:
        resp = requests.get(
            "https://cloudflare-dns.com/dns-query",
            params={"name": dom, "type": "A"},
            headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT},
            timeout=secrets.http_timeout,
        )
        if resp.status_code != 200:
            return None, ""
        body = resp.json()
        status_code = body.get("Status", -1)
        ips = [str(a.get("data")) for a in (body.get("Answer") or []) if a.get("type") == 1]
        summary = (
            f"Resolução DNS ativa (A): {', '.join(ips[:5])}."
            if ips
            else f"Sem registros A ativos (DNS Status={status_code} — domínio possivelmente sinkholed/offline)."
        )
        return (
            SourceReport(
                source="DNS-over-HTTPS (Cloudflare)",
                reported=False,
                data_mode="AO VIVO (SEM CHAVE)",
                confidence_label=f"{len(ips)} IP(s) ativo(s)" if ips else "Offline / NXDOMAIN",
                detections=0,
                total_engines=None,
                community_reports=0,
                malware_family="Enriquecimento DNS",
                tags=["dns-live"] + ([f"ip:{ips[0]}"] if ips else ["offline"]),
                summary=summary,
                reference_url=f"https://dns.google/query?name={dom}",
                note="Enriquecimento técnico ao vivo (não conta como relato malicioso).",
                is_benign_baseline=True,
            ),
            "",
        )
    except Exception:
        return None, ""


def _build_unavailable_report(source_name: str, reason: str, ref_url: str = "") -> SourceReport:
    return SourceReport(
        source=source_name,
        reported=False,
        data_mode="INDISPONÍVEL",
        confidence_label="Sem chave / indisponível",
        detections=0,
        total_engines=None,
        community_reports=0,
        malware_family="N/D",
        tags=[],
        summary=reason,
        reference_url=ref_url,
        note="Adicione a chave gratuita na barra lateral ou em Secrets do Streamlit Cloud.",
    )


def evaluate_consensus(
    ioc: IOCProfile,
    secrets: AppSecrets,
    force_demo: bool = False,
) -> ConsensusResult:
    """Query community CTI sources in parallel and apply the Consensus >= 3 rule."""
    is_phexia = is_phexia_indicator(ioc.normalized)
    fallback_map = {
        item["source"]: SourceReport(**item)
        for item in get_phexia_consensus_fallback(ioc.normalized, ioc.ioc_type)
    }

    primary_sources = [
        "VirusTotal v3",
        "ThreatFox (abuse.ch)",
        "URLhaus (abuse.ch)",
        "AlienVault OTX",
    ]
    extra_sources_order: list[str] = []
    if ioc.ioc_type in {"SHA-256", "MD5", "SHA-1"}:
        extra_sources_order.extend(["MalwareBazaar (abuse.ch)", "urlscan.io (Público)", "CIRCL hashlookup (NSRL)"])
        if ioc.ioc_type in {"MD5", "SHA-1"}:
            extra_sources_order.append("Team Cymru MHR (DoH)")
    elif ioc.ioc_type in {"Domínio", "URL"}:
        extra_sources_order.extend(["urlscan.io (Público)", "DNS-over-HTTPS (Cloudflare)"])
    elif ioc.ioc_type == "IPv4":
        extra_sources_order.append("urlscan.io (Público)")

    results_by_name: dict[str, SourceReport] = {}
    reasons_by_name: dict[str, str] = {}

    if force_demo and is_phexia:
        results_by_name = dict(fallback_map)
        final_order = list(primary_sources)
    else:
        query_fns: dict[str, Any] = {
            "VirusTotal v3": _query_virustotal,
            "ThreatFox (abuse.ch)": _query_threatfox,
            "URLhaus (abuse.ch)": _query_urlhaus,
            "AlienVault OTX": _query_otx,
        }
        if "MalwareBazaar (abuse.ch)" in extra_sources_order:
            query_fns["MalwareBazaar (abuse.ch)"] = _query_malwarebazaar_source
        if "urlscan.io (Público)" in extra_sources_order:
            query_fns["urlscan.io (Público)"] = _query_urlscan_public
        if "CIRCL hashlookup (NSRL)" in extra_sources_order:
            query_fns["CIRCL hashlookup (NSRL)"] = _query_circl_hashlookup
        if "Team Cymru MHR (DoH)" in extra_sources_order:
            query_fns["Team Cymru MHR (DoH)"] = _query_cymru_mhr
        if "DNS-over-HTTPS (Cloudflare)" in extra_sources_order:
            query_fns["DNS-over-HTTPS (Cloudflare)"] = _query_dns_doh

        if not force_demo:
            with ThreadPoolExecutor(max_workers=len(query_fns)) as executor:
                future_map = {
                    executor.submit(fn, ioc, secrets): name for name, fn in query_fns.items()
                }
                for fut in as_completed(future_map):
                    name = future_map[fut]
                    try:
                        res, reason = fut.result()
                    except Exception:
                        res, reason = None, "Falha inesperada na consulta."
                    if res is not None:
                        results_by_name[name] = res
                    elif reason:
                        reasons_by_name[name] = reason

        # Fill missing primary sources with Phexia fallback (only if Phexia IOC) or diagnostic message
        for name in primary_sources:
            if name not in results_by_name:
                if is_phexia:
                    results_by_name[name] = fallback_map[name]
                else:
                    reason = (
                        "Modo demonstração ativo (troque para 'Híbrido' na barra lateral para consultar APIs reais)."
                        if force_demo
                        else reasons_by_name.get(
                            name,
                            "Chave de API não configurada, rate limit atingido ou serviço indisponível.",
                        )
                    )
                    ref = ioc.pivot_links.get(name.split(" ")[0], "")
                    results_by_name[name] = _build_unavailable_report(name, reason, ref)

        final_order = list(primary_sources) + [s for s in extra_sources_order if s in results_by_name]

    ordered_reports = [results_by_name[name] for name in final_order if name in results_by_name]

    # Only threat-intel sources (excluding benign baseline / DNS enrichment) count toward malicious consensus
    threat_sources = [r for r in ordered_reports if not r.is_benign_baseline]
    confirmed_sources = sum(1 for r in threat_sources if r.reported)
    total_community_reports = sum(r.community_reports for r in threat_sources if r.reported)

    # Check if CIRCL NSRL positively identified the hash as a known legitimate binary
    circl_report = results_by_name.get("CIRCL hashlookup (NSRL)")
    known_benign = bool(
        circl_report
        and "Legítimo Conhecido" in circl_report.confidence_label
        and confirmed_sources == 0
    )
    benign_product = circl_report.malware_family if (known_benign and circl_report) else ""

    # Core business rule: >= 3 independent sources -> VALIDADO (Alta Confiança)
    if confirmed_sources >= CONSENSUS_THRESHOLD:
        status = "VALIDADO (Alta Confiança)"
        badge_level = "success"
    elif confirmed_sources >= 1:
        status = "EM ANÁLISE (Confiança Moderada)"
        badge_level = "warning"
    elif known_benign:
        status = "LEGÍTIMO CONHECIDO (NSRL / CIRCL)"
        badge_level = "info"
    else:
        status = "NÃO VALIDADO (Sem Consenso)"
        badge_level = "neutral"

    modes = {r.data_mode for r in ordered_reports}
    live_modes = {m for m in modes if "AO VIVO" in m}
    if live_modes and "DEMO" not in modes and "INDISPONÍVEL" not in modes:
        overall_mode = "AO VIVO (APIs)"
    elif live_modes:
        overall_mode = "HÍBRIDO (AO VIVO + DEMO)" if "DEMO" in modes else "AO VIVO (PARCIAL / SEM CHAVE)"
    else:
        overall_mode = "DEMO / FALLBACK"

    agg_tags: list[str] = []
    agg_families: list[str] = []
    for r in ordered_reports:
        for t in r.tags:
            tl = t.strip()
            if tl and tl.lower() not in {x.lower() for x in agg_tags}:
                agg_tags.append(tl)
        if (
            r.malware_family
            and r.malware_family != "N/D"
            and not r.is_benign_baseline
            and r.malware_family not in agg_families
        ):
            agg_families.append(r.malware_family)

    return ConsensusResult(
        status=status,
        badge_level=badge_level,
        confirmed_sources=confirmed_sources,
        total_sources_checked=len(threat_sources),
        threshold=CONSENSUS_THRESHOLD,
        total_community_reports=total_community_reports,
        overall_data_mode=overall_mode,
        aggregated_tags=agg_tags,
        aggregated_families=agg_families,
        sources=ordered_reports,
        known_benign=known_benign,
        benign_product=benign_product,
    )
