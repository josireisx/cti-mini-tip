"""Case 1 — IOC Ingestion, Regex Classification, Safe Defang, and Normalization."""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$"
)
URL_RE = re.compile(
    r"^https?://[^\s/$.?#].[^\s]*$",
    re.IGNORECASE,
)
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


@dataclass
class IOCProfile:
    raw_input: str
    normalized: str
    defanged: str
    ioc_type: str  # SHA-256, MD5, URL, Domínio, SHA-1, IPv4, Desconhecido
    is_valid: bool
    ingested_at_utc: str
    char_length: int
    shannon_entropy: float
    tlp: str = "TLP:AMBER"
    extracted_domain: str | None = None
    metadata: dict = field(default_factory=dict)
    pivot_links: dict[str, str] = field(default_factory=dict)
    validation_message: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def refang_ioc(raw: str) -> str:
    """Convert common defanged forms back to canonical form for internal classification."""
    text = raw.strip().strip('"').strip("'").strip("`")
    # Remove surrounding angle brackets or whitespace inside protocols
    text = text.strip("<>")
    text = re.sub(r"(?i)^hxxps(\[:\]|:)//", "https://", text)
    text = re.sub(r"(?i)^hxxp(\[:\]|:)//", "http://", text)
    text = text.replace("[:]", ":")
    text = text.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    text = text.replace("[dot]", ".").replace("(dot)", ".")
    return text.strip()


def _url_is_well_formed(value: str) -> bool:
    """Porta fora da faixa e colchete aberto fazem o urlparse lançar ValueError."""
    try:
        urlparse(value).port
    except ValueError:
        return False
    return True


def defang_ioc(value: str, ioc_type: str) -> str:
    """Safely defang URLs, Domains, and IPs so they cannot be clicked accidentally."""
    if ioc_type == "URL":
        if not _url_is_well_formed(value):
            return value.replace("http", "hxxp").replace(".", "[.]")
        parsed = urlparse(value)
        scheme = parsed.scheme.lower()
        safe_scheme = scheme.replace("http", "hxxp")
        safe_host = (parsed.hostname or "").replace(".", "[.]")
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path or ""
        query = f"?{parsed.query}" if parsed.query else ""
        fragment = f"#{parsed.fragment}" if parsed.fragment else ""
        return f"{safe_scheme}://{safe_host}{port}{path}{query}{fragment}"
    if ioc_type in {"Domínio", "IPv4"}:
        return value.replace(".", "[.]")
    return value


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for an indicator string."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in freq.values())
    return round(entropy, 3)


def _build_pivot_links(normalized: str, ioc_type: str, extracted_domain: str | None) -> dict[str, str]:
    """Generate reference lookup URLs for CTI analyst pivoting."""
    if ioc_type in {"SHA-256", "MD5", "SHA-1"}:
        return {
            "VirusTotal": f"https://www.virustotal.com/gui/file/{normalized}",
            "MalwareBazaar": f"https://bazaar.abuse.ch/sample/{normalized}/",
            "ThreatFox": f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{normalized}",
            "AlienVault OTX": f"https://otx.alienvault.com/indicator/file/{normalized}",
        }
    if ioc_type == "Domínio":
        return {
            "VirusTotal": f"https://www.virustotal.com/gui/domain/{normalized}",
            "URLhaus": f"https://urlhaus.abuse.ch/host/{normalized}/",
            "ThreatFox": f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{normalized}",
            "AlienVault OTX": f"https://otx.alienvault.com/indicator/domain/{normalized}",
        }
    if ioc_type == "URL":
        domain = extracted_domain or normalized
        return {
            "VirusTotal": f"https://www.virustotal.com/gui/search/{domain}",
            "URLhaus": f"https://urlhaus.abuse.ch/host/{domain}/",
            "ThreatFox": f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{domain}",
            "AlienVault OTX": f"https://otx.alienvault.com/indicator/domain/{domain}",
        }
    if ioc_type == "IPv4":
        return {
            "VirusTotal": f"https://www.virustotal.com/gui/ip-address/{normalized}",
            "ThreatFox": f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{normalized}",
            "AlienVault OTX": f"https://otx.alienvault.com/indicator/ip/{normalized}",
        }
    return {}


def classify_and_normalize_ioc(raw_input: str) -> IOCProfile:
    """Classify an IOC via Regex (SHA-256, MD5, URL, Domain), normalize, and defang it."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cleaned = refang_ioc(raw_input)

    if not cleaned:
        return IOCProfile(
            raw_input=raw_input,
            normalized="",
            defanged="",
            ioc_type="Desconhecido",
            is_valid=False,
            ingested_at_utc=now_utc,
            char_length=0,
            shannon_entropy=0.0,
            validation_message="Cole um IOC válido (SHA-256, MD5, Domínio ou URL).",
        )

    ioc_type = "Desconhecido"
    normalized = cleaned
    extracted_domain: str | None = None
    metadata: dict = {}

    if SHA256_RE.match(cleaned):
        ioc_type = "SHA-256"
        normalized = cleaned.lower()
        metadata = {
            "Algoritmo": "SHA-256 (256 bits / 64 hex chars)",
            "Categoria": "Hash Criptográfico de Artefato",
            "Suporte Lab Hex/ASCII": "Sim (Download direto via MalwareBazaar)",
        }
    elif MD5_RE.match(cleaned):
        ioc_type = "MD5"
        normalized = cleaned.lower()
        metadata = {
            "Algoritmo": "MD5 (128 bits / 32 hex chars)",
            "Categoria": "Hash Criptográfico de Artefato",
            "Suporte Lab Hex/ASCII": "Sim (Resolução para SHA-256 via MalwareBazaar)",
        }
    elif SHA1_RE.match(cleaned):
        ioc_type = "SHA-1"
        normalized = cleaned.lower()
        metadata = {
            "Algoritmo": "SHA-1 (160 bits / 40 hex chars)",
            "Categoria": "Hash Criptográfico de Artefato",
            "Suporte Lab Hex/ASCII": "Sim (Resolução via MalwareBazaar)",
        }
    elif URL_RE.match(cleaned) and _url_is_well_formed(cleaned):
        ioc_type = "URL"
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        extracted_domain = host or None
        scheme = parsed.scheme.lower()
        port = f":{parsed.port}" if parsed.port else ""
        normalized = f"{scheme}://{host}{port}{parsed.path or ''}"
        if parsed.query:
            normalized += f"?{parsed.query}"
        query_keys = list(parse_qs(parsed.query).keys())
        metadata = {
            "Protocolo": scheme.upper(),
            "Host Extraído (Defanged)": host.replace(".", "[.]") if host else "N/D",
            "Caminho (Path)": parsed.path or "/",
            "Parâmetros Query": ", ".join(query_keys) if query_keys else "Nenhum",
            "Categoria": "Indicador de Rede / Entrega / Dead Drop",
        }
    elif IPV4_RE.match(cleaned):
        ioc_type = "IPv4"
        normalized = cleaned
        metadata = {
            "Protocolo": "IPv4",
            "Categoria": "Endereço de Rede / Infraestrutura C2",
        }
    elif DOMAIN_RE.match(cleaned.rstrip(".")):
        ioc_type = "Domínio"
        normalized = cleaned.lower().rstrip(".")
        extracted_domain = normalized
        labels = normalized.split(".")
        metadata = {
            "TLD": f".{labels[-1]}",
            "Níveis de Subdomínio": max(0, len(labels) - 2),
            "Categoria": "Infraestrutura de Rede / C2 / DNS",
        }
    else:
        # Handle bare URLs without scheme such as "t.me/phefuckxiabot" or "kys.li/api.php?check=1"
        if "/" in cleaned and not cleaned.startswith("/") and "." in cleaned.split("/", 1)[0]:
            candidate_host = cleaned.split("/", 1)[0].lower()
            if DOMAIN_RE.match(candidate_host):
                return classify_and_normalize_ioc(f"https://{cleaned}")

        return IOCProfile(
            raw_input=raw_input,
            normalized=cleaned,
            defanged=cleaned.replace(".", "[.]"),
            ioc_type="Desconhecido",
            is_valid=False,
            ingested_at_utc=now_utc,
            char_length=len(cleaned),
            shannon_entropy=shannon_entropy(cleaned),
            validation_message=(
                "Formato não reconhecido. Insira um hash SHA-256 (64 hex), MD5 (32 hex), "
                "Domínio válido (ex.: kys.li) ou URL (ex.: https://t.me/phefuckxiabot)."
            ),
        )

    defanged = defang_ioc(normalized, ioc_type)
    pivot_links = _build_pivot_links(normalized, ioc_type, extracted_domain)

    return IOCProfile(
        raw_input=raw_input,
        normalized=normalized,
        defanged=defanged,
        ioc_type=ioc_type,
        is_valid=True,
        ingested_at_utc=now_utc,
        char_length=len(normalized),
        shannon_entropy=shannon_entropy(normalized),
        extracted_domain=extracted_domain,
        metadata=metadata,
        pivot_links=pivot_links,
        validation_message=f"IOC classificado automaticamente como {ioc_type} e normalizado com defang seguro.",
    )
