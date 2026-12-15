"""Case 2 — Community Consensus Validation (Rule >= 3 Independent Sources).

Queries up to 4 public/free CTI APIs in parallel:
1. VirusTotal v3
2. ThreatFox (abuse.ch)
3. URLhaus (abuse.ch)
4. AlienVault OTX

Business rule:
If >= 3 independent sources report the IOC as malicious/suspicious, the status
automatically transitions to "VALIDADO (Alta Confiança)".
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from typing import Any

import requests

from core.case1_ioc import IOCProfile
from core.config import AppSecrets
from core.demo_data import get_phexia_consensus_fallback, is_phexia_indicator

USER_AGENT = "CTI-Mini-TIP/1.0 (Threat-Triage-Pipeline)"
CONSENSUS_THRESHOLD = 3


@dataclass
class SourceReport:
    source: str
    reported: bool
    data_mode: str  # "AO VIVO", "DEMO", "INDISPONÍVEL"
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

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ConsensusResult:
    status: str  # "VALIDADO (Alta Confiança)" | "EM ANÁLISE (Confiança Moderada)" | "NÃO VALIDADO (Sem Consenso)"
    badge_level: str  # "success" | "warning" | "neutral"
    confirmed_sources: int
    total_sources_checked: int
    threshold: int
    total_community_reports: int
    overall_data_mode: str  # "AO VIVO" | "HÍBRIDO (API + DEMO)" | "DEMO / FALLBACK"
    aggregated_tags: list[str]
    aggregated_families: list[str]
    sources: list[SourceReport]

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
            "sources": [s.to_dict() for s in self.sources],
        }


def _query_virustotal(ioc: IOCProfile, secrets: AppSecrets) -> SourceReport | None:
    if not secrets.has_vt:
        return None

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
        return None

    try:
        resp = requests.get(url, headers=headers, timeout=secrets.http_timeout)
        if resp.status_code == 404:
            return SourceReport(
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
            )
        if resp.status_code != 200:
            return None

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
            from datetime import datetime, timezone

            first_seen = datetime.fromtimestamp(first_seen_ts, tz=timezone.utc).strftime("%Y-%m-%d UTC")

        reported = hits >= 1
        summary = (
            f"{malicious} detecções maliciosas e {suspicious} suspeitas de {total} motores analisados."
            if reported
            else f"0 detecções maliciosas/suspeitas em {total} motores."
        )
        return SourceReport(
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
        )
    except Exception:
        return None


def _query_threatfox(ioc: IOCProfile, secrets: AppSecrets) -> SourceReport | None:
    headers = {"User-Agent": USER_AGENT, "Content-Type": "application/json"}
    if secrets.has_abusech:
        headers["Auth-Key"] = secrets.abusech_auth_key

    if ioc.ioc_type in {"SHA-256", "MD5"}:
        payload = {"query": "search_hash", "hash": ioc.normalized}
    else:
        search_term = ioc.extracted_domain or ioc.normalized
        payload = {"query": "search_ioc", "search_term": search_term}

    ref = f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{ioc.extracted_domain or ioc.normalized}"
    try:
        resp = requests.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json=payload,
            headers=headers,
            timeout=secrets.http_timeout,
        )
        if resp.status_code != 200:
            return None
        body = resp.json()
        qstatus = body.get("query_status", "")
        if qstatus in {"no_result", "no_results"}:
            return SourceReport(
                source="ThreatFox (abuse.ch)",
                reported=False,
                data_mode="AO VIVO",
                confidence_label="Sem registros",
                detections=0,
                total_engines=None,
                community_reports=0,
                malware_family="N/D",
                tags=[],
                summary="Nenhum IOC correspondente reportado no ThreatFox.",
                reference_url=ref,
            )
        if qstatus != "ok" or not isinstance(body.get("data"), list):
            return None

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
            conf = int(item.get("confidence_level") or 0)
            max_conf = max(max_conf, conf)
            if first_seen == "N/D" and item.get("first_seen"):
                first_seen = str(item["first_seen"])

        return SourceReport(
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
            summary=f"{len(items)} registro(s) comunitário(s) no ThreatFox associados a {', '.join(families[:2]) or 'ameaça reportada'}.",
            reference_url=ref,
        )
    except Exception:
        return None


def _query_urlhaus(ioc: IOCProfile, secrets: AppSecrets) -> SourceReport | None:
    headers = {"User-Agent": USER_AGENT}
    if secrets.has_abusech:
        headers["Auth-Key"] = secrets.abusech_auth_key

    if ioc.ioc_type == "SHA-256":
        endpoint = "https://urlhaus-api.abuse.ch/v1/payload/"
        data = {"sha256_hash": ioc.normalized}
        ref = f"https://urlhaus.abuse.ch/browse.php?search={ioc.normalized}"
    elif ioc.ioc_type == "MD5":
        endpoint = "https://urlhaus-api.abuse.ch/v1/payload/"
        data = {"md5_hash": ioc.normalized}
        ref = f"https://urlhaus.abuse.ch/browse.php?search={ioc.normalized}"
    elif ioc.ioc_type == "Domínio":
        endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
        data = {"host": ioc.normalized}
        ref = f"https://urlhaus.abuse.ch/host/{ioc.normalized}/"
    elif ioc.ioc_type == "URL":
        endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
        data = {"url": ioc.normalized}
        ref = f"https://urlhaus.abuse.ch/host/{ioc.extracted_domain or ''}/"
    else:
        return None

    try:
        resp = requests.post(endpoint, data=data, headers=headers, timeout=secrets.http_timeout)
        if resp.status_code != 200:
            return None
        body = resp.json()
        qstatus = body.get("query_status", "")
        if qstatus == "no_results":
            return SourceReport(
                source="URLhaus (abuse.ch)",
                reported=False,
                data_mode="AO VIVO",
                confidence_label="Sem registros",
                detections=0,
                total_engines=None,
                community_reports=0,
                malware_family="N/D",
                tags=[],
                summary="Indicador sem ocorrências ativas/históricas registradas no URLhaus.",
                reference_url=ref,
            )
        if qstatus != "ok":
            return None

        urls_list = body.get("urls") or []
        url_count = int(body.get("url_count") or len(urls_list) or 1)
        sig = str(body.get("signature") or body.get("threat") or "Malware Delivery")
        tags = [str(t) for t in (body.get("tags") or []) if t]
        for u in urls_list[:10]:
            for t in u.get("tags") or []:
                if t and str(t) not in tags:
                    tags.append(str(t))
        first_seen = str(body.get("firstseen") or body.get("date_added") or "N/D")

        return SourceReport(
            source="URLhaus (abuse.ch)",
            reported=True,
            data_mode="AO VIVO",
            confidence_label=f"Confirmado ({url_count} URL/payloads)",
            detections=url_count,
            total_engines=None,
            community_reports=url_count,
            malware_family=sig,
            tags=tags[:12],
            first_seen=first_seen,
            summary=f"URLhaus confirmou {url_count} ocorrência(s) maliciosa(s) associada(s) ({sig}).",
            reference_url=body.get("urlhaus_reference") or ref,
        )
    except Exception:
        return None


def _query_otx(ioc: IOCProfile, secrets: AppSecrets) -> SourceReport | None:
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
        return None

    url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{target}/general"
    ref = f"https://otx.alienvault.com/indicator/{section}/{target}"
    try:
        resp = requests.get(url, headers=headers, timeout=secrets.http_timeout)
        if resp.status_code != 200:
            return None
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
        return SourceReport(
            source="AlienVault OTX",
            reported=reported,
            data_mode="AO VIVO",
            confidence_label=f"{pulse_count} Pulses" if reported else "0 Pulses",
            detections=pulse_count,
            total_engines=None,
            community_reports=pulse_count,
            malware_family=", ".join(families[:3]) if families else "N/D",
            tags=tags[:12],
            first_seen=first_seen,
            summary=summary,
            reference_url=ref,
        )
    except Exception:
        return None


def _build_unavailable_report(source_name: str, reason: str, ref_url: str = "") -> SourceReport:
    return SourceReport(
        source=source_name,
        reported=False,
        data_mode="INDISPONÍVEL",
        confidence_label="API indisponível / sem chave",
        detections=0,
        total_engines=None,
        community_reports=0,
        malware_family="N/D",
        tags=[],
        summary=reason,
        reference_url=ref_url,
        note="Configure a chave correspondente em .streamlit/secrets.toml ou ative o Case Phexia (Demo).",
    )


def evaluate_consensus(
    ioc: IOCProfile,
    secrets: AppSecrets,
    force_demo: bool = False,
) -> ConsensusResult:
    """Query all 4 community sources in parallel and apply the Consensus >= 3 rule."""
    is_phexia = is_phexia_indicator(ioc.normalized)
    fallback_map = {
        item["source"]: SourceReport(**item)
        for item in get_phexia_consensus_fallback(ioc.normalized, ioc.ioc_type)
    }

    source_order = [
        "VirusTotal v3",
        "ThreatFox (abuse.ch)",
        "URLhaus (abuse.ch)",
        "AlienVault OTX",
    ]

    results_by_name: dict[str, SourceReport] = {}

    if force_demo and is_phexia:
        results_by_name = fallback_map
    else:
        query_fns: dict[str, Any] = {
            "VirusTotal v3": _query_virustotal,
            "ThreatFox (abuse.ch)": _query_threatfox,
            "URLhaus (abuse.ch)": _query_urlhaus,
            "AlienVault OTX": _query_otx,
        }

        if not force_demo:
            with ThreadPoolExecutor(max_workers=4) as executor:
                future_map = {
                    executor.submit(fn, ioc, secrets): name for name, fn in query_fns.items()
                }
                for fut in as_completed(future_map):
                    name = future_map[fut]
                    try:
                        res = fut.result()
                    except Exception:
                        res = None
                    if res is not None:
                        results_by_name[name] = res

        # Fill any missing/failed source with Phexia fallback (if Phexia IOC) or clear unavailable message
        for name in source_order:
            if name not in results_by_name:
                if is_phexia:
                    results_by_name[name] = fallback_map[name]
                else:
                    reason = (
                        "Modo demonstração ativo (sem chamada externa para IOC arbitrário)."
                        if force_demo
                        else "Chave de API não configurada, rate limit atingido ou serviço indisponível."
                    )
                    ref = ioc.pivot_links.get(name.split(" ")[0], "")
                    results_by_name[name] = _build_unavailable_report(name, reason, ref)

    ordered_reports = [results_by_name[name] for name in source_order]

    confirmed_sources = sum(1 for r in ordered_reports if r.reported)
    total_community_reports = sum(r.community_reports for r in ordered_reports if r.reported)

    # Core business rule: >= 3 independent sources -> VALIDADO (Alta Confiança)
    if confirmed_sources >= CONSENSUS_THRESHOLD:
        status = "VALIDADO (Alta Confiança)"
        badge_level = "success"
    elif confirmed_sources >= 1:
        status = "EM ANÁLISE (Confiança Moderada)"
        badge_level = "warning"
    else:
        status = "NÃO VALIDADO (Sem Consenso)"
        badge_level = "neutral"

    modes = {r.data_mode for r in ordered_reports}
    if modes == {"AO VIVO"}:
        overall_mode = "AO VIVO (APIs)"
    elif "AO VIVO" in modes:
        overall_mode = "HÍBRIDO (AO VIVO + DEMO)"
    else:
        overall_mode = "DEMO / FALLBACK"

    agg_tags: list[str] = []
    agg_families: list[str] = []
    for r in ordered_reports:
        for t in r.tags:
            tl = t.strip()
            if tl and tl.lower() not in {x.lower() for x in agg_tags}:
                agg_tags.append(tl)
        if r.malware_family and r.malware_family != "N/D":
            if r.malware_family not in agg_families:
                agg_families.append(r.malware_family)

    return ConsensusResult(
        status=status,
        badge_level=badge_level,
        confirmed_sources=confirmed_sources,
        total_sources_checked=len(ordered_reports),
        threshold=CONSENSUS_THRESHOLD,
        total_community_reports=total_community_reports,
        overall_data_mode=overall_mode,
        aggregated_tags=agg_tags,
        aggregated_families=agg_families,
        sources=ordered_reports,
    )
