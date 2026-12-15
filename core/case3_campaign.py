"""Case 3 — Campaign Correlation (Public CTI RSS Feeds + Community Intelligence)."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field

import feedparser
import requests

from core.case1_ioc import IOCProfile
from core.case2_consensus import ConsensusResult
from core.demo_data import PHEXIA_CAMPAIGN_ADVISORIES, is_phexia_indicator

USER_AGENT = "CTI-Mini-TIP/1.0 (RSS-Campaign-Correlator)"

PUBLIC_CTI_RSS_FEEDS: list[dict[str, str]] = [
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/"},
    {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"name": "ESET WeLiveSecurity", "url": "https://www.welivesecurity.com/en/rss/feed/"},
    {"name": "Censys Blog", "url": "https://censys.com/feed/"},
]

GENERIC_CAMPAIGN_KB: list[dict] = [
    {
        "campaign_name": "Atomic Stealer (AMOS) / macOS MaaS Infostealers",
        "threat_actor_ecosystem": "Afiliados MaaS de infostealers focados em macOS",
        "severity": "ALTA",
        "confidence": "Moderada-Alta",
        "summary": (
            "Ecossistema MaaS voltado a macOS que emprega falsos instaladores DMG/ClickFix e "
            "AppleScript (osascript) para capturar senhas do Keychain, cookies de browsers e carteiras cripto."
        ),
        "keywords": ["atomicstealer", "amos", "osascript", "keychain", "macos-stealer", "macho"],
        "references": [
            {
                "source": "MalwareBazaar / ThreatFox",
                "title": "Tag AtomicStealer / AMOS — macOS Infostealer Tracker",
                "url": "https://bazaar.abuse.ch/browse/tag/AtomicStealer/",
                "published": "2025-2026",
            }
        ],
    },
    {
        "campaign_name": "LummaC2 / Stealer-as-a-Service",
        "threat_actor_ecosystem": "Afiliados Lumma Stealer (entrega frequente via ClickFix)",
        "severity": "ALTA",
        "confidence": "Alta",
        "summary": (
            "Infostealer amplamente distribuído via páginas ClickFix/Fake CAPTCHA e malvertising, "
            "exfiltrando credenciais, cookies de sessão e carteiras de criptomoedas."
        ),
        "keywords": ["lumma", "lummac2", "lummastealer"],
        "references": [
            {
                "source": "The Hacker News",
                "title": "Lumma Stealer & ClickFix Distribution Campaigns",
                "url": "https://thehackernews.com/",
                "published": "2025-2026",
            }
        ],
    },
    {
        "campaign_name": "RedLine / Vidar / Raccoon Infostealer MaaS",
        "threat_actor_ecosystem": "Ecossistema MaaS focado em roubo de credenciais e sessões Windows",
        "severity": "ALTA",
        "confidence": "Alta",
        "summary": (
            "Infostealers comerciais entregues por malvertising, cracks falsos e phishing, "
            "visando navegadores Chromium/Firefox, carteiras cripto e clientes VPN/FTP."
        ),
        "keywords": ["redline", "vidar", "raccoon", "stealc", "acrstealer"],
        "references": [
            {
                "source": "MalwareBazaar / ThreatFox",
                "title": "Rastreamento comunitário de famílias Infostealer MaaS",
                "url": "https://threatfox.abuse.ch/browse/",
                "published": "2025-2026",
            }
        ],
    },
    {
        "campaign_name": "AsyncRAT / Remcos / AgentTesla (Phishing & RAT Campaigns)",
        "threat_actor_ecosystem": "Campanhas financeiras e de espionagem via anexos maliciosos e loaders .NET",
        "severity": "ALTA",
        "confidence": "Alta",
        "summary": (
            "Trojans de acesso remoto (RAT) e keyloggers distribuídos via e-mails de phishing "
            "(faturas, cotações, PDFs/scripts ofuscados) com persistência em Registry Run e tarefas agendadas."
        ),
        "keywords": ["asyncrat", "remcos", "agenttesla", "njrat", "xworm", "dcrat", "venomrat"],
        "references": [
            {
                "source": "BleepingComputer / ESET",
                "title": "Campanhas ativas de RATs comerciais e loaders .NET",
                "url": "https://www.welivesecurity.com/",
                "published": "2025-2026",
            }
        ],
    },
    {
        "campaign_name": "Mirai / Botnet IoT & Linux DDoS",
        "threat_actor_ecosystem": "Operadores de botnets DDoS mirando dispositivos Linux/ARM/MIPS",
        "severity": "ALTA",
        "confidence": "Alta",
        "summary": (
            "Botnet ELF que explora credenciais padrão e CVEs em roteadores/dispositivos IoT "
            "para recrutamento em ataques DDoS e proxy residencial malicioso."
        ),
        "keywords": ["mirai", "gafgyt", "mozi", "hajime", "elf", "botnet"],
        "references": [
            {
                "source": "URLhaus / abuse.ch",
                "title": "Rastreamento de cargas ELF Mirai / Botnets IoT",
                "url": "https://urlhaus.abuse.ch/browse/tag/Mirai/",
                "published": "2025-2026",
            }
        ],
    },
    {
        "campaign_name": "Cobalt Strike / Sliver Post-Exploitation Frameworks",
        "threat_actor_ecosystem": "Operadores de ransomware e grupos de intrusão (C2 pós-exploração)",
        "severity": "CRÍTICA",
        "confidence": "Alta",
        "summary": (
            "Beacons de comando e controle frequentemente associados a movimentos laterais, "
            "roubo de credenciais em memória e pré-implantação de ransomware."
        ),
        "keywords": ["cobaltstrike", "cobalt strike", "cobalt_strike", "sliver", "metasploit", "beacon"],
        "references": [
            {
                "source": "Censys / ThreatFox",
                "title": "Rastreamento de infraestrutura C2 Cobalt Strike & Sliver",
                "url": "https://censys.com/blog/",
                "published": "2025-2026",
            }
        ],
    },
    {
        "campaign_name": "EICAR Standard Anti-Virus Test File (Amostra de Teste Inofensiva)",
        "threat_actor_ecosystem": "Arquivo padrão internacional da indústria para testar pipelines AV/EDR/TIP",
        "severity": "INFORMATIVA (TESTE)",
        "confidence": "Confirmada (Padrão EICAR)",
        "summary": (
            "Arquivo de teste padronizado pelo European Institute for Computer Antivirus Research "
            "(68 bytes). Não é malware real — é usado para validar pipelines de detecção, SIEM e TIP."
        ),
        "keywords": [
            "eicar",
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "44d88612fea8a8f36de82e1278abb02f",
        ],
        "references": [
            {
                "source": "EICAR Official",
                "title": "Download Anti Malware Testfile — Padrão Internacional EICAR",
                "url": "https://www.eicar.org/download-anti-malware-testfile/",
                "published": "Padrão Oficial",
            }
        ],
    },
]

_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(text: str) -> str:
    clean = _HTML_TAG_RE.sub(" ", text or "")
    return re.sub(r"\s+", " ", clean).strip()


@dataclass
class RSSArticle:
    feed_name: str
    title: str
    link: str
    published: str
    summary: str
    matched_terms: list[str] = field(default_factory=list)
    is_match: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CampaignMatch:
    campaign_name: str
    threat_actor_ecosystem: str
    severity: str
    confidence: str
    summary: str
    matched_keywords: list[str]
    source_type: str  # "RSS AO VIVO + COMUNIDADE" | "BASE CTI + COMUNIDADE (DEMO/FALLBACK)"
    references: list[dict[str, str]]

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CampaignCorrelationResult:
    correlated: bool
    primary_campaign: str
    data_mode: str  # "AO VIVO (RSS + API)" | "HÍBRIDO (RSS AO VIVO + BASE CTI)" | "DEMO / FALLBACK"
    feeds_online: int
    feeds_total: int
    feed_statuses: dict[str, str]
    search_tokens: list[str]
    campaigns: list[CampaignMatch]
    matched_rss_articles: list[RSSArticle]
    recent_rss_articles: list[RSSArticle]

    def to_dict(self) -> dict:
        return {
            "correlated": self.correlated,
            "primary_campaign": self.primary_campaign,
            "data_mode": self.data_mode,
            "feeds_online": self.feeds_online,
            "feeds_total": self.feeds_total,
            "feed_statuses": self.feed_statuses,
            "search_tokens": self.search_tokens,
            "campaigns": [c.to_dict() for c in self.campaigns],
            "matched_rss_articles": [a.to_dict() for a in self.matched_rss_articles],
            "recent_rss_articles": [a.to_dict() for a in self.recent_rss_articles[:12]],
        }


def _fetch_single_feed(feed_cfg: dict[str, str], timeout: float) -> tuple[str, bool, list[RSSArticle]]:
    name = feed_cfg["name"]
    url = feed_cfg["url"]
    try:
        resp = requests.get(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "application/rss+xml, application/xml, text/xml"},
            timeout=timeout,
        )
        if resp.status_code != 200:
            return name, False, []
        parsed = feedparser.parse(resp.content)
        entries = getattr(parsed, "entries", []) or []
        articles: list[RSSArticle] = []
        for entry in entries[:10]:
            title = _strip_html(str(entry.get("title", "")))
            link = str(entry.get("link", ""))
            published = str(entry.get("published") or entry.get("updated") or "Recente")
            summary = _strip_html(str(entry.get("summary") or entry.get("description") or ""))
            if len(summary) > 260:
                summary = summary[:257].rstrip() + "..."
            if title and link:
                articles.append(
                    RSSArticle(
                        feed_name=name,
                        title=title,
                        link=link,
                        published=published,
                        summary=summary,
                    )
                )
        return name, len(articles) > 0, articles
    except Exception:
        return name, False, []


def _extract_search_tokens(
    ioc: IOCProfile,
    consensus: ConsensusResult,
    extra_strings: list[str] | None = None,
) -> list[str]:
    """Build normalized correlation tokens from IOC, Case 2 tags/families, and strings."""
    tokens: list[str] = []

    def _add(tok: str) -> None:
        clean = tok.strip().lower()
        if len(clean) >= 3 and clean not in tokens:
            tokens.append(clean)

    _add(ioc.normalized)
    if ioc.extracted_domain:
        _add(ioc.extracted_domain)

    for tag in consensus.aggregated_tags:
        _add(tag)

    for fam in consensus.aggregated_families:
        for part in re.split(r"[\s/(),]+", fam):
            if len(part) >= 4 and part.lower() not in {"trojan", "stealer", "malware", "agent", "loader", "macos"}:
                _add(part)

    for s in extra_strings or []:
        _add(s)

    if is_phexia_indicator(ioc.normalized):
        for kw in ("phexia", "phefuckxiabot", "clickfix", "etherhiding", "kys.li", "launchagent"):
            _add(kw)

    return tokens[:25]


def correlate_campaigns(
    ioc: IOCProfile,
    consensus: ConsensusResult,
    timeout: float = 8.0,
    force_demo: bool = False,
    extra_strings: list[str] | None = None,
) -> CampaignCorrelationResult:
    """Fetch public CTI RSS feeds and cross-reference with community tags/IOCs."""
    search_tokens = _extract_search_tokens(ioc, consensus, extra_strings=extra_strings)
    feed_statuses: dict[str, str] = {}
    all_articles: list[RSSArticle] = []
    feeds_online = 0

    if force_demo:
        for cfg in PUBLIC_CTI_RSS_FEEDS:
            feed_statuses[cfg["name"]] = "MODO DEMO (OFFLINE)"
    else:
        with ThreadPoolExecutor(max_workers=len(PUBLIC_CTI_RSS_FEEDS)) as executor:
            futures = {
                executor.submit(_fetch_single_feed, cfg, min(timeout, 8.0)): cfg["name"]
                for cfg in PUBLIC_CTI_RSS_FEEDS
            }
            for fut in as_completed(futures):
                name = futures[fut]
                try:
                    fname, ok, items = fut.result()
                except Exception:
                    fname, ok, items = name, False, []
                if ok:
                    feeds_online += 1
                    feed_statuses[fname] = f"AO VIVO ({len(items)} artigos)"
                    all_articles.extend(items)
                else:
                    feed_statuses[fname] = "INDISPONÍVEL / TIMEOUT"

    # Match live RSS articles against extracted tokens
    # Ignore ultra-generic tokens when scanning broad news articles
    rss_match_tokens = [
        t for t in search_tokens
        if t not in {"macho", "macos", "stealer", "trojan", "loader", "https", "http"}
    ]
    matched_articles: list[RSSArticle] = []
    for art in all_articles:
        haystack = f"{art.title} {art.summary}".lower()
        hits = [tok for tok in rss_match_tokens if tok in haystack]
        if hits:
            art.is_match = True
            art.matched_terms = hits
            matched_articles.append(art)

    # Correlate against curated CTI advisories (Phexia + general campaigns)
    campaigns: list[CampaignMatch] = []
    kb_entries = list(PHEXIA_CAMPAIGN_ADVISORIES) + list(GENERIC_CAMPAIGN_KB)
    token_blob = " ".join(search_tokens).lower()

    for adv in kb_entries:
        matched_kws = [
            kw for kw in adv["keywords"]
            if kw.lower() in token_blob or kw.lower() in ioc.normalized.lower()
        ]
        high_specificity = {
            "phexia", "phebot", "phefuckxiabot", "lumma", "lummac2", "lummastealer",
            "redline", "vidar", "raccoon", "stealc", "asyncrat", "remcos", "agenttesla",
            "njrat", "xworm", "mirai", "cobaltstrike", "cobalt strike", "sliver",
            "eicar", "atomicstealer",
        }
        has_specific_hit = any(
            kw.lower() in high_specificity or len(kw) >= 32 for kw in matched_kws
        )
        min_required = 1 if (has_specific_hit or (adv in PHEXIA_CAMPAIGN_ADVISORIES and is_phexia_indicator(ioc.normalized))) else 2
        if len(matched_kws) >= min_required:
            refs = list(adv["references"])
            # Enrich with any live RSS articles that matched this campaign
            live_refs_added = 0
            for art in matched_articles:
                if any(kw.lower() in f"{art.title} {art.summary}".lower() for kw in adv["keywords"]):
                    refs.insert(
                        0,
                        {
                            "source": f"RSS AO VIVO — {art.feed_name}",
                            "title": art.title,
                            "url": art.link,
                            "published": art.published,
                        },
                    )
                    live_refs_added += 1

            src_type = (
                "RSS AO VIVO + COMUNIDADE"
                if live_refs_added > 0
                else ("RSS AO VIVO + BASE CTI" if feeds_online > 0 else "BASE CTI + COMUNIDADE (DEMO/FALLBACK)")
            )
            campaigns.append(
                CampaignMatch(
                    campaign_name=adv["campaign_name"],
                    threat_actor_ecosystem=adv["threat_actor_ecosystem"],
                    severity=adv["severity"],
                    confidence=adv["confidence"],
                    summary=adv["summary"],
                    matched_keywords=matched_kws,
                    source_type=src_type,
                    references=refs,
                )
            )

    # If live RSS matched articles even without a pre-indexed KB campaign, create a live RSS campaign match
    if not campaigns and matched_articles:
        top_terms = sorted({t for a in matched_articles for t in a.matched_terms})
        campaigns.append(
            CampaignMatch(
                campaign_name=f"Correlação RSS Pública ({', '.join(top_terms[:3])})",
                threat_actor_ecosystem="Reportado em feeds públicos de CTI",
                severity="ALTA",
                confidence="Moderada (Correlação RSS)",
                summary=(
                    f"Foram encontrados {len(matched_articles)} artigo(s) recentes nos feeds públicos de CTI "
                    f"mencionando os termos/tags {', '.join(top_terms[:5])}."
                ),
                matched_keywords=top_terms,
                source_type="RSS AO VIVO",
                references=[
                    {
                        "source": f"RSS AO VIVO — {a.feed_name}",
                        "title": a.title,
                        "url": a.link,
                        "published": a.published,
                    }
                    for a in matched_articles[:5]
                ],
            )
        )

    correlated = len(campaigns) > 0
    primary_campaign = campaigns[0].campaign_name if campaigns else "Nenhuma campanha pública correlacionada"

    if feeds_online > 0 and matched_articles:
        data_mode = "AO VIVO (RSS + COMUNIDADE)"
    elif feeds_online > 0:
        data_mode = "HÍBRIDO (RSS AO VIVO + BASE CTI)"
    else:
        data_mode = "DEMO / FALLBACK"

    return CampaignCorrelationResult(
        correlated=correlated,
        primary_campaign=primary_campaign,
        data_mode=data_mode,
        feeds_online=feeds_online,
        feeds_total=len(PUBLIC_CTI_RSS_FEEDS),
        feed_statuses=feed_statuses,
        search_tokens=search_tokens,
        campaigns=campaigns,
        matched_rss_articles=matched_articles,
        recent_rss_articles=all_articles[:16],
    )
