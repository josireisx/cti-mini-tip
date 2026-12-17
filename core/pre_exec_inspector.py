"""Pre-Execution URL & Download Inspector (100% In-Memory RAM, SSRF-Protected, Zero Execution).

Allows CTI analysts to evaluate:
1. Passive lexical risk signals of any URL before contacting the remote host.
2. Active safe in-memory download inspection (on-demand):
   - Strict SSRF guard on initial host AND every HTTP redirect hop (blocks loopback,
     RFC1918 private networks, link-local / cloud metadata 169.254.169.254, IPv6 local).
   - Streams up to 8 MB strictly into io.BytesIO (never writes to disk, never executes JS/code).
   - Computes SHA-256 / SHA-1 / MD5, Shannon entropy, magic bytes, MIME vs. magic mismatch,
     and feeds bytes directly into the universal Hex/ASCII + UTF-16LE Lab and SOC pipeline.
3. Pre-execution risk assessment of any local downloaded file strictly in RAM.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
import socket
import urllib.parse
from collections import Counter
from dataclasses import asdict, dataclass, field

import requests
from urllib3.exceptions import HTTPError

from core.case1_ioc import defang_ioc
from core.case4_hex_lab import (
    MAX_DECOMPRESSED_BYTES,
    ArtifactLabResult,
    detect_binary_magic,
    extract_strings_and_suspicious,
    unzip_in_memory_readonly,
)
from core.safe_fetch import BlockedAddressError, Deadline, RateLimiter, is_ip_public, public_session, read_capped

MAX_REDIRECTS = 5
MAX_DOWNLOAD_BYTES = MAX_DECOMPRESSED_BYTES  # 8 MB hard cap in RAM
DEFAULT_TIMEOUT = 12.0
TOTAL_DEADLINE = 25.0  # segundos para a inspeção inteira, redirects incluídos
_FETCH_LIMITER = RateLimiter(max_calls=10, window=60.0)

_DANGEROUS_EXTENSIONS = {
    ".exe", ".msi", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".hta", ".wsf", ".lnk", ".iso", ".img", ".vhd", ".cab",
    ".dmg", ".pkg", ".app", ".command", ".sh", ".elf", ".bin", ".run",
    ".apk", ".jar", ".docm", ".xlsm", ".pptm", ".zip", ".rar", ".7z", ".gz",
}

_ARCHIVE_OR_EXECUTABLE_MAGIC_PREFIXES = (
    "Windows PE",
    "Mach-O",
    "Universal Fat Binary Mach-O",
    "Linux ELF",
    "Script Executável",
)

_SHORTENERS_AND_DEADDROPS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
    "ow.ly", "buff.ly", "rebrand.ly", "t.me", "telegram.me", "pastebin.com",
    "raw.githubusercontent.com", "discord.com", "discordapp.com",
}

_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


@dataclass
class PreExecSignal:
    severity: str  # "high" | "medium" | "info"
    title: str
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PreExecutionReport:
    mode: str  # "PASSIVO (LEXICAL)" | "ATIVO EM RAM (URL)" | "PRÉ-EXECUÇÃO (ARQUIVO EM RAM)"
    verdict: str  # "ALTO RISCO — NÃO EXECUTAR" | "ATENÇÃO — INSPECIONAR ANTES DE ABRIR" | "SEM SINAIS CRÍTICOS ÓBVIOS"
    badge_level: str  # "danger" | "warning" | "success"
    signals: list[PreExecSignal] = field(default_factory=list)
    active_fetched: bool = False
    fetch_error: str = ""
    redirect_chain: list[dict] = field(default_factory=list)
    final_url_defanged: str = ""
    http_status: int | None = None
    content_type: str = ""
    detected_filename: str = ""
    mime_mismatch: bool = False
    payload_sha256: str = ""
    payload_md5: str = ""
    payload_size: int = 0
    payload_entropy: float = 0.0
    binary_magic: str = ""

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "verdict": self.verdict,
            "badge_level": self.badge_level,
            "signals": [s.to_dict() for s in self.signals],
            "active_fetched": self.active_fetched,
            "fetch_error": self.fetch_error,
            "redirect_chain": self.redirect_chain,
            "final_url_defanged": self.final_url_defanged,
            "http_status": self.http_status,
            "content_type": self.content_type,
            "detected_filename": self.detected_filename,
            "mime_mismatch": self.mime_mismatch,
            "payload_sha256": self.payload_sha256,
            "payload_md5": self.payload_md5,
            "payload_size": self.payload_size,
            "payload_entropy": self.payload_entropy,
            "binary_magic": self.binary_magic,
        }


def compute_bytes_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 .. 8.0) of a byte buffer in memory."""
    if not data:
        return 0.0
    sample = data[:262_144]  # fast cap at 256 KB
    counts = Counter(sample)
    total = len(sample)
    ent = -sum((c / total) * math.log2(c / total) for c in counts.values())
    return round(ent, 3)


def _parse_url(url: str) -> tuple[urllib.parse.ParseResult, int | None] | None:
    """urlparse que devolve None para URL malformada (porta inválida, colchete aberto) em vez de exceção."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
        return parsed, parsed.port
    except ValueError:
        return None


def validate_public_url(url: str) -> tuple[bool, str]:
    """Strict SSRF guard: allow only http(s) URLs resolving exclusively to public global IPs."""
    split = _parse_url(url)
    if split is None:
        return False, "URL malformada."
    parsed, explicit_port = split
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, "Apenas URLs http:// ou https:// são permitidas."

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "URL sem hostname válido."

    if host in {"localhost", "ip6-localhost", "metadata.google.internal"} or any(
        host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES
    ):
        return False, f"Bloqueado pela proteção SSRF: host interno/local ({host})."

    # Direct IP literal check before DNS
    try:
        ipaddress.ip_address(host)
        if not is_ip_public(host):
            return False, f"Bloqueado pela proteção SSRF: endereço IP não-público ({host})."
        return True, ""
    except ValueError:
        pass

    # Resolve DNS and verify EVERY returned address is public
    port = explicit_port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False, f"Não foi possível resolver DNS para '{host}'."

    resolved_ips = {info[4][0] for info in infos if info and info[4]}
    if not resolved_ips:
        return False, f"DNS não retornou endereços válidos para '{host}'."

    for ip_str in resolved_ips:
        if not is_ip_public(ip_str):
            return False, f"Bloqueado pela proteção SSRF: '{host}' resolve para IP privado/local."

    return True, ""


def _extract_filename_from_headers_or_url(url: str, headers: dict) -> str:
    cd = headers.get("Content-Disposition") or headers.get("content-disposition") or ""
    m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)"?', cd, flags=re.IGNORECASE)
    if m:
        raw_name = urllib.parse.unquote(m.group(1)).strip()
        clean = re.sub(r"[^A-Za-z0-9._-]", "_", raw_name)
        if clean:
            return clean[:120]

    parsed = urllib.parse.urlparse(url)
    leaf = urllib.parse.unquote(parsed.path.rsplit("/", 1)[-1]).strip()
    if leaf:
        return re.sub(r"[^A-Za-z0-9._-]", "_", leaf)[:120]
    return "payload_url.bin"


def _summarize_verdict(signals: list[PreExecSignal]) -> tuple[str, str]:
    highs = sum(1 for s in signals if s.severity == "high")
    meds = sum(1 for s in signals if s.severity == "medium")
    if highs >= 1:
        return "ALTO RISCO — NÃO EXECUTAR", "danger"
    if meds >= 1:
        return "ATENÇÃO — INSPECIONAR ANTES DE ABRIR", "warning"
    return "SEM SINAIS CRÍTICOS ÓBVIOS", "success"


def analyze_url_passive(url: str) -> PreExecutionReport:
    """Perform 100% passive lexical pre-execution analysis on a URL (zero network contact)."""
    split = _parse_url(url)
    if split is None:
        return PreExecutionReport(
            mode="PASSIVO (LEXICAL — SEM CONTATO COM O HOST)",
            verdict="ATENÇÃO — INSPECIONAR ANTES DE ABRIR",
            badge_level="warning",
            signals=[PreExecSignal("medium", "URL malformada", "Porta ou endereço inválido; não é possível analisar o destino.")],
            final_url_defanged=defang_ioc(url, "URL"),
        )
    parsed, explicit_port = split
    host = (parsed.hostname or "").lower().rstrip(".")
    path = urllib.parse.unquote(parsed.path or "")
    signals: list[PreExecSignal] = []

    if parsed.username or parsed.password or "@" in parsed.netloc:
        signals.append(
            PreExecSignal(
                severity="high",
                title="Autoridade com '@' (phishing/mascaramento)",
                detail="URLs com usuário antes de '@' são usadas para enganar o usuário quanto ao domínio real.",
            )
        )

    if "xn--" in host:
        signals.append(
            PreExecSignal(
                severity="high",
                title="Domínio Punycode / IDN (homograph)",
                detail=f"O host '{host}' usa codificação Punycode, técnica comum em phishing visual.",
            )
        )

    if _IPV4_RE.match(host):
        signals.append(
            PreExecSignal(
                severity="high",
                title="URL aponta diretamente para IP (sem domínio)",
                detail="Downloads hospedados diretamente em endereço IP são fortemente associados a loaders e C2.",
            )
        )

    leaf = path.rsplit("/", 1)[-1].lower()
    if leaf:
        parts = leaf.split(".")
        if len(parts) >= 3:
            last_ext = f".{parts[-1]}"
            prev_ext = f".{parts[-2]}"
            if last_ext in _DANGEROUS_EXTENSIONS and prev_ext in {
                ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".mp4"
            }:
                signals.append(
                    PreExecSignal(
                        severity="high",
                        title=f"Dupla extensão suspeita ({prev_ext}{last_ext})",
                        detail="Técnica clássica para disfarçar executáveis ou scripts como documentos comuns.",
                    )
                )
        for ext in _DANGEROUS_EXTENSIONS:
            if leaf.endswith(ext):
                sev = "high" if ext in {
                    ".exe", ".msi", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs",
                    ".hta", ".dmg", ".pkg", ".sh", ".elf", ".lnk", ".iso", ".apk",
                } else "medium"
                signals.append(
                    PreExecSignal(
                        severity=sev,
                        title=f"Link direto para arquivo {ext}",
                        detail=f"O caminho aponta para '{leaf}'. Inspecione os bytes em RAM antes de abrir ou executar.",
                    )
                )
                break

    if host in _SHORTENERS_AND_DEADDROPS or any(host.endswith("." + d) for d in _SHORTENERS_AND_DEADDROPS):
        signals.append(
            PreExecSignal(
                severity="medium",
                title="Encurtador ou serviço usado como Dead Drop",
                detail=f"'{host}' pode ocultar o destino final real ou atuar como resolvedor de C2 (MITRE T1102.001).",
            )
        )

    if parsed.scheme.lower() == "http":
        signals.append(
            PreExecSignal(
                severity="medium",
                title="Conexão HTTP sem criptografia (TLS)",
                detail="Links de download em HTTP puro não validam identidade do servidor e facilitam adulteração.",
            )
        )

    if explicit_port and explicit_port not in {80, 443}:
        signals.append(
            PreExecSignal(
                severity="medium",
                title=f"Porta não-padrão ({explicit_port})",
                detail="Serviços maliciosos e C2 frequentemente hospedam payloads em portas alternativas.",
            )
        )

    verdict, badge = _summarize_verdict(signals)
    return PreExecutionReport(
        mode="PASSIVO (LEXICAL — SEM CONTATO COM O HOST)",
        verdict=verdict,
        badge_level=badge,
        signals=signals,
        active_fetched=False,
        final_url_defanged=defang_ioc(url, "URL"),
        detected_filename=leaf or "",
    )


def evaluate_bytes_pre_execution(
    filename: str,
    payload: bytes,
    content_type: str = "",
    base_signals: list[PreExecSignal] | None = None,
    mode: str = "PRÉ-EXECUÇÃO (ARQUIVO EM RAM)",
    source_url: str = "",
    redirect_chain: list[dict] | None = None,
    http_status: int | None = None,
    zip_password: str = "infected",
) -> tuple[PreExecutionReport, ArtifactLabResult]:
    """Inspect raw bytes strictly in RAM, compute hashes/entropy/strings, and emit pre-exec verdict."""
    signals: list[PreExecSignal] = list(base_signals or [])
    effective_name = filename or "arquivo.bin"
    effective_bytes = payload[:MAX_DOWNLOAD_BYTES]
    unzip_note = ""

    # If ZIP archive, safely unpack first member in RAM (supports passwordless or 'infected')
    if effective_bytes.startswith(b"PK\x03\x04") or effective_name.lower().endswith(".zip"):
        unpacked = False
        for pwd in (b"", zip_password.encode("utf-8") if zip_password else b"infected", b"infected"):
            try:
                inner_name, inner_bytes = unzip_in_memory_readonly(payload, password=pwd)
                effective_name = inner_name
                effective_bytes = inner_bytes
                unzip_note = f"Conteúdo interno '{inner_name}' extraído exclusivamente em RAM."
                unpacked = True
                break
            except Exception:
                continue
        if not unpacked:
            unzip_note = "Arquivo .zip protegido por senha desconhecida; inspecionando cabeçalho bruto em RAM."

    sha256_h = hashlib.sha256(effective_bytes).hexdigest()
    sha1_h = hashlib.sha1(effective_bytes).hexdigest()
    md5_h = hashlib.md5(effective_bytes).hexdigest()
    entropy = compute_bytes_entropy(effective_bytes)
    magic = detect_binary_magic(effective_bytes)
    hits, extracted, total_ascii, total_utf16 = extract_strings_and_suspicious(effective_bytes)

    # Check executable / script payload
    is_exec_magic = any(magic.startswith(pref) for pref in _ARCHIVE_OR_EXECUTABLE_MAGIC_PREFIXES)
    if is_exec_magic:
        signals.append(
            PreExecSignal(
                severity="high",
                title=f"Binário/Script executável detectado ({magic.split('(')[0].strip()})",
                detail="Este download contém código executável nativo ou script. Nunca execute fora de sandbox isolada.",
            )
        )

    # Check MIME vs Magic mismatch (classic dropper evasion)
    mime_low = (content_type or "").split(";")[0].strip().lower()
    mime_mismatch = False
    if mime_low and is_exec_magic:
        if any(mime_low.startswith(p) for p in ("image/", "text/plain", "text/html", "application/pdf", "audio/", "video/")):
            mime_mismatch = True
            signals.append(
                PreExecSignal(
                    severity="high",
                    title=f"MIME falsificado ({mime_low} → {magic.split('(')[0].strip()})",
                    detail="O servidor anunciou conteúdo inofensivo no cabeçalho HTTP, mas os magic bytes são de um executável.",
                )
            )

    # High entropy check (packing / encryption)
    if len(effective_bytes) >= 1024 and entropy >= 7.2:
        signals.append(
            PreExecSignal(
                severity="medium",
                title=f"Entropia muito alta ({entropy:.2f} / 8.0)",
                detail="Indício forte de empacotamento (packer), criptografia ou payload ofuscado.",
            )
        )

    # Suspicious strings count check
    high_cats = [h for h in hits if h.category != "Assinatura / Cabeçalho Binário"]
    if high_cats:
        cats_preview = ", ".join(sorted({h.category for h in high_cats})[:3])
        signals.append(
            PreExecSignal(
                severity="high" if len(high_cats) >= 2 else "medium",
                title=f"{len(high_cats)} string(s) comportamentais suspeitas encontradas",
                detail=f"Categorias detectadas em RAM: {cats_preview}. Inspecione os offsets na aba Lab Hex / ASCII.",
            )
        )

    # HTML phishing/script signals if web page
    if mime_low == "text/html" or effective_bytes[:256].lstrip().lower().startswith((b"<!doctype html", b"<html")):
        head_text = effective_bytes[:65536].decode("utf-8", errors="ignore").lower()
        if "<input" in head_text and ("type=\"password\"" in head_text or "type='password'" in head_text):
            signals.append(
                PreExecSignal(
                    severity="medium",
                    title="Página HTML contém formulário de senha",
                    detail="Verifique cuidadosamente a legitimidade do domínio antes de inserir qualquer credencial.",
                )
            )
        if any(tok in head_text for tok in ("navigator.clipboard.writetext", "powershell", "mshta", "osascript", "cmd /c")):
            signals.append(
                PreExecSignal(
                    severity="high",
                    title="Possível página ClickFix / injeção via clipboard",
                    detail="A página HTML contém referências a cópia de comando para área de transferência ou interpretadores de shell.",
                )
            )

    verdict, badge = _summarize_verdict(signals)
    final_defanged = defang_ioc(source_url, "URL") if source_url else ""
    report = PreExecutionReport(
        mode=mode,
        verdict=verdict,
        badge_level=badge,
        signals=signals,
        active_fetched=bool(source_url),
        redirect_chain=redirect_chain or [],
        final_url_defanged=final_defanged,
        http_status=http_status,
        content_type=mime_low or "N/D",
        detected_filename=effective_name,
        mime_mismatch=mime_mismatch,
        payload_sha256=sha256_h,
        payload_md5=md5_h,
        payload_size=len(effective_bytes),
        payload_entropy=entropy,
        binary_magic=magic,
    )

    banner = (
        "ISOLAMENTO PRÉ-EXECUÇÃO ATIVO: Conteúdo baixado/lido 100% em memória RAM (io.BytesIO) • "
        "Proteção SSRF ativa • Nenhum arquivo gravado em disco • Zero execução de código ou JavaScript."
    )
    meta = {
        "file_name": effective_name,
        "file_size": len(effective_bytes),
        "sha256_hash": sha256_h,
        "sha1_hash": sha1_h,
        "md5_hash": md5_h,
        "file_type": magic,
        "content_type": mime_low or "N/D",
        "entropy": entropy,
        "signature": "Inspeção Pré-Execução em RAM",
        "reference_url": f"https://www.virustotal.com/gui/file/{sha256_h}",
    }
    if final_defanged:
        meta["source_url_defanged"] = final_defanged
    if http_status is not None:
        meta["http_status"] = http_status

    note_parts = [f"Bytes inspecionados antes de qualquer execução (entropia {entropy:.2f}/8.0)."]
    if unzip_note:
        note_parts.append(unzip_note)

    lab = ArtifactLabResult(
        available=True,
        data_mode="PRÉ-EXECUÇÃO EM RAM (URL)" if source_url else "PRÉ-EXECUÇÃO EM RAM (ARQUIVO)",
        security_banner=banner,
        metadata=meta,
        binary_magic=magic,
        buffer_size=len(effective_bytes),
        raw_bytes=effective_bytes,
        suspicious_strings=hits,
        all_ascii_strings_count=total_ascii + total_utf16,
        note=" ".join(note_parts),
        extracted_strings=extracted,
        utf16_strings_count=total_utf16,
    )
    return report, lab


def fetch_and_inspect_url_in_memory(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> tuple[PreExecutionReport, ArtifactLabResult | None]:
    """Safely fetch a remote URL/download strictly into RAM with SSRF guard on every redirect hop."""
    passive = analyze_url_passive(url)
    signals = list(passive.signals)
    redirect_chain: list[dict] = []
    current_url = url.strip()
    ok, reason = validate_public_url(current_url)
    if ok and not _FETCH_LIMITER.allow():
        ok, reason = False, "Muitas inspeções neste momento. Aguarde um minuto e tente de novo."
    if not ok:
        passive.fetch_error = reason
        return passive, None
    with Deadline(TOTAL_DEADLINE) as deadline:
        return _fetch(current_url, timeout, max_bytes, passive, signals, redirect_chain, deadline)


def _fetch(
    current_url: str,
    timeout: float,
    max_bytes: int,
    passive: PreExecutionReport,
    signals: list[PreExecSignal],
    redirect_chain: list[dict],
    deadline: Deadline,
) -> tuple[PreExecutionReport, ArtifactLabResult | None]:
    initial_host = (urllib.parse.urlparse(current_url).hostname or "").lower()
    session = public_session(deadline)
    resp: requests.Response | None = None
    try:
        for hop in range(MAX_REDIRECTS + 1):
            # O primeiro endereço já foi validado; a conexão confere o IP de novo em todos os saltos
            ok, reason = validate_public_url(current_url) if hop else (True, "")
            if not ok:
                passive.fetch_error = reason
                passive.redirect_chain = redirect_chain
                return passive, None

            resp = session.get(current_url, timeout=timeout, stream=True, allow_redirects=False)
            status = resp.status_code
            location = resp.headers.get("Location")

            if status in {301, 302, 303, 307, 308} and location:
                next_url = urllib.parse.urljoin(current_url, location)
                redirect_chain.append(
                    {
                        "Salto": hop + 1,
                        "HTTP": status,
                        "Origem": defang_ioc(current_url, "URL"),
                        "Destino": defang_ioc(next_url, "URL"),
                    }
                )
                resp.close()
                if hop == MAX_REDIRECTS:
                    passive.fetch_error = f"Limite de redirecionamentos excedido (> {MAX_REDIRECTS} saltos)."
                    passive.redirect_chain = redirect_chain
                    return passive, None
                current_url = next_url
                continue
            break

        assert resp is not None
        final_host = (urllib.parse.urlparse(current_url).hostname or "").lower()
        if redirect_chain and final_host and initial_host and final_host != initial_host:
            signals.append(
                PreExecSignal(
                    severity="medium",
                    title=f"Redirecionamento cross-domain ({len(redirect_chain)} salto(s))",
                    detail=f"O link redirecionou para outro domínio ({defang_ioc(final_host, 'Domínio')}).",
                )
            )

        # Stream strictly into RAM with hard byte cap
        payload, truncated = read_capped(resp, max_bytes)
        if deadline.expired:
            raise requests.Timeout
        if truncated:
            signals.append(
                PreExecSignal(
                    severity="info",
                    title=f"Download limitado em {max_bytes // (1024 * 1024)} MB (proteção RAM)",
                    detail="Apenas os primeiros 8 MB foram lidos em memória para evitar exaustão de recursos.",
                )
            )

        content_type = resp.headers.get("Content-Type", "")
        filename = _extract_filename_from_headers_or_url(current_url, dict(resp.headers))
        report, lab = evaluate_bytes_pre_execution(
            filename=filename,
            payload=payload,
            content_type=content_type,
            base_signals=signals,
            mode="ATIVO EM RAM (URL / DOWNLOAD PRÉ-EXECUÇÃO)",
            source_url=current_url,
            redirect_chain=redirect_chain,
            http_status=resp.status_code,
        )
        return report, lab
    except (requests.RequestException, HTTPError, ValueError, OSError) as exc:
        if deadline.expired:
            passive.fetch_error = f"O servidor demorou mais de {TOTAL_DEADLINE:.0f} s e a inspeção foi encerrada."
        elif BlockedAddressError.__name__ in repr(exc) or "não-público" in str(exc):
            passive.fetch_error = "Bloqueado pela proteção SSRF: o host mudou para um endereço não-público durante a conexão."
        else:
            passive.fetch_error = f"Não foi possível baixar o conteúdo da URL em RAM ({type(exc).__name__})."
        passive.redirect_chain = redirect_chain
        return passive, None
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
        session.close()
