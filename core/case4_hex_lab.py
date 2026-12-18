"""Case 4 — Safe In-Memory Artifact Visualization Lab (MalwareBazaar + Hex/ASCII).

CRITICAL SECURITY INVARIANTS:
1. Sample archives (.zip with password "infected") are downloaded STRICTLY into RAM (io.BytesIO).
2. Decompression happens STRICTLY in memory using pyzipper/zipfile — NEVER written to disk.
3. The binary payload is NEVER executed or passed to any shell/subprocess.
4. Memory cap (MAX_DECOMPRESSED_BYTES) prevents zip-bomb / OOM exhaustion on cloud tiers.
"""

from __future__ import annotations

import hashlib
import html
import io
import re
import threading
import time
import zipfile
from dataclasses import asdict, dataclass, field

import pyzipper
import requests

from core.case1_ioc import IOCProfile
from core.config import AppSecrets
from core.demo_data import (
    PHEXIA_SHA256,
    build_phexia_demo_buffer,
    get_phexia_malwarebazaar_metadata,
    is_phexia_indicator,
)

USER_AGENT = "Josi-Analyzer-Malware-Web/2.0 (Safe-InMemory-HexLab)"
MALWAREBAZAAR_API = "https://mb-api.abuse.ch/api/v1/"
MB_CONNECT_TIMEOUT = 6.0
MB_READ_TIMEOUT = 25.0
MAX_DECOMPRESSED_BYTES = 8 * 1024 * 1024  # 8 MB hard cap in memory
ZIP_PASSWORD = b"infected"

# In-memory cache (RAM only, max 10 entries, 30 min TTL) to prevent HTTP 429 on repeated lookups
_MB_CACHE: dict[str, tuple[float, dict, bytes]] = {}
_MB_CACHE_LOCK = threading.Lock()
_MB_CACHE_TTL = 1800.0
_MB_CACHE_MAX = 10

CATEGORY_COLORS: dict[str, dict[str, str]] = {
    "Dead Drop / URL": {
        "bg": "oklch(62% 0.20 18 / 0.24)",
        "border": "oklch(68% 0.21 18)",
        "text": "oklch(82% 0.14 18)",
    },
    "Domínio / Endpoint C2": {
        "bg": "oklch(70% 0.17 55 / 0.24)",
        "border": "oklch(74% 0.17 55)",
        "text": "oklch(86% 0.12 58)",
    },
    "Shell / AppleScript / Evasão": {
        "bg": "oklch(68% 0.17 295 / 0.24)",
        "border": "oklch(74% 0.17 295)",
        "text": "oklch(86% 0.11 295)",
    },
    "Persistência / Caminho Crítico": {
        "bg": "oklch(86% 0.16 95 / 0.22)",
        "border": "oklch(88% 0.17 95)",
        "text": "oklch(92% 0.13 96)",
    },
    "Assinatura / Cabeçalho Binário": {
        "bg": "oklch(72% 0.14 235 / 0.22)",
        "border": "oklch(76% 0.14 235)",
        "text": "oklch(86% 0.10 235)",
    },
}

# Ordered multi-OS regex rules (macOS, Windows PE/.NET, Linux ELF, Scripts, C2)
_SUSPICIOUS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "Dead Drop / URL",
        re.compile(
            r"(?:(?:https?|ftp|wss?)://[^\s'\"<>\\]{4,180}"
            r"|t\.me/[A-Za-z0-9_]{3,64}"
            r"|steamcommunity\.com/id/[A-Za-z0-9_-]{3,64}"
            r"|api\.telegram\.org[^\s'\"<>]{0,120}"
            r"|discord(?:app)?\.com/api/webhooks/[^\s'\"<>]{8,140}"
            r"|pastebin\.com/(?:raw/)?[A-Za-z0-9]{4,32}"
            r"|raw\.githubusercontent\.com/[^\s'\"<>]{6,140})",
            re.IGNORECASE,
        ),
    ),
    (
        "Domínio / Endpoint C2",
        re.compile(
            r"(?:kys\.li[^\s'\"<>]*"
            r"|/(?:api|get|gate|panel|bot|upload|download|check)\.php(?:\?[^\s'\"<>]{1,80})?"
            r"|BuildTXD(?:=[A-Fa-f0-9]+)?"
            r"|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:li|ru|su|top|xyz|tk|onion|cc|pw|shop|live|club|online|site|buzz|cfd|icu|vip|sbs|click|duckdns\.org|trycloudflare\.com|ngrok\.io)\b"
            r"|\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "Shell / AppleScript / Evasão",
        re.compile(
            r"(?:killall\s+Terminal"
            r"|curl\s+[^\x00]{1,120}?osascript"
            r"|osascript\b[^\x00]{0,100}"
            r"|launchctl\s+(?:load|bootstrap)\b[^\x00]{0,80}"
            r"|xattr\s+-d\s+com\.apple\.quarantine[^\x00]{0,80}"
            r"|security\s+find-generic-password"
            r"|sh\s+-c\s+[^\x00]{1,120}"
            r"|/bin/(?:ba)?sh\b[^\x00]{0,80}"
            r"|chmod\s+\+x\s+[^\x00]{1,80}"
            r"|(?:curl|wget)\s+(?:-[A-Za-z]+\s+){0,4}https?://[^\s'\"<>]{4,120}"
            r"|powershell(?:\.exe)?\s+[^\x00]{1,140}"
            r"|cmd(?:\.exe)?\s+/[ck]\s+[^\x00]{1,140}"
            r"|\b(?:mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|schtasks|vssadmin|bcdedit|wmic|netsh)(?:\.exe)?\b[^\x00]{0,90}"
            r"|\b(?:Invoke-Expression|FromBase64String|DownloadString|DownloadFile|-EncodedCommand)\b"
            r"|\b(?:VirtualAllocEx?|VirtualProtect|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC|SetWindowsHookEx[AW]?|URLDownloadToFile[AW]?|WinExec|ShellExecute[AW]?|IsDebuggerPresent|CheckRemoteDebuggerPresent|CryptUnprotectData|InternetOpen(?:Url)?[AW]?|HttpSendRequest[AW]?|WSAStartup)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "Persistência / Caminho Crítico",
        re.compile(
            r"(?:~?/Library/LaunchAgents/[^\s'\"]+"
            r"|/Library/LaunchDaemons/[^\s'\"]+"
            r"|/Users/[^\s'\"]+/Library/[^\s'\"]+"
            r"|com\.test\.simple|gfskjsnghdjsvuxj"
            r"|CurrentVersion\\Run(?:Once)?"
            r"|(?:HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\\[^\s'\"<>]{4,120}"
            r"|(?:%APPDATA%|%LOCALAPPDATA%|%TEMP%|%PROGRAMDATA%|AppData\\(?:Roaming|Local)|\\Microsoft\\Windows\\Start Menu\\Programs\\Startup)[^\s'\"<>]{0,100}"
            r"|(?:Chrome\\User Data|Edge\\User Data|BraveSoftware|Firefox\\Profiles|Login Data|Local State|Web Data|Telegram Desktop\\tdata|Discord\\Local Storage|MetaMask|wallet\.dat|Electrum|Exodus)"
            r"|(?:/etc/(?:cron(?:\.d|tab)?|systemd/system|init\.d|rc\.local)|/tmp/\.[A-Za-z0-9_.-]+))",
            re.IGNORECASE,
        ),
    ),
    (
        "Assinatura / Cabeçalho Binário",
        re.compile(
            r"(?:[a-f0-9]{32}UBF-[a-f0-9]+"
            r"|__TEXT|__cstring|__LINKEDIT"
            r"|This program cannot be run in DOS mode"
            r"|EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
            r"|\bUPX[01!]\b"
            r"|[A-Za-z]:\\[^\s'\"<>]{3,140}\.pdb\b"
            r"|\b(?:mscoree|kernel32|ntdll|advapi32|ws2_32|wininet|winhttp|crypt32|user32|shell32|amsi)\.dll\b"
            r"|/lib(?:64)?/ld-linux[^\s'\"<>]{0,40})",
            re.IGNORECASE,
        ),
    ),
]

_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
_PRINTABLE_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
_IPV4_EXACT_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d{2,5})?$")
_MAX_SUSPICIOUS_HITS = 250
_MAX_EXTRACTED_STRINGS = 350


@dataclass
class ExtractedString:
    value: str
    defanged_value: str
    offset: int
    length: int
    encoding: str = "ASCII"  # "ASCII" | "UTF-16LE"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SuspiciousStringHit:
    category: str
    value: str
    defanged_value: str
    offset: int
    length: int
    encoding: str = "ASCII"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ArtifactLabResult:
    available: bool
    data_mode: str  # "AO VIVO (MALWAREBAZAAR EM MEMÓRIA)" | "DEMO (BUFFER SINTÉTICO SEGURO EM MEMÓRIA)" | "INDISPONÍVEL"
    security_banner: str
    metadata: dict
    binary_magic: str
    buffer_size: int
    raw_bytes: bytes = field(repr=False)
    suspicious_strings: list[SuspiciousStringHit] = field(default_factory=list)
    all_ascii_strings_count: int = 0
    note: str = ""
    extracted_strings: list[ExtractedString] = field(default_factory=list)
    utf16_strings_count: int = 0

    def to_summary_dict(self) -> dict:
        """Return JSON-safe summary (never serializing raw binary bytes)."""
        return {
            "available": self.available,
            "data_mode": self.data_mode,
            "security_banner": self.security_banner,
            "metadata": self.metadata,
            "binary_magic": self.binary_magic,
            "buffer_size": self.buffer_size,
            "all_ascii_strings_count": self.all_ascii_strings_count,
            "utf16_strings_count": self.utf16_strings_count,
            "suspicious_strings": [s.to_dict() for s in self.suspicious_strings],
            "note": self.note,
        }


def detect_binary_magic(data: bytes) -> str:
    """Identify binary file format from header magic bytes (read-only)."""
    if len(data) < 4:
        return "Desconhecido / Buffer curto"
    head4 = data[:4]
    if head4 in {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}:
        return "Universal Fat Binary Mach-O (CA FE BA BE — macOS x86_64/arm64)"
    if head4 in {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"}:
        return "Mach-O 64-bit Executable (CF FA ED FE — macOS)"
    if head4[:2] == b"MZ":
        return "Windows PE / MZ Executable (4D 5A)"
    if head4 == b"\x7fELF":
        return "Linux ELF Executable (7F 45 4C 46)"
    if head4 == b"PK\x03\x04":
        return "ZIP / Archive Container (50 4B 03 04)"
    if data[:2] == b"#!":
        return "Script Executável (Shebang #!)"
    return f"Dados binários / texto (Header: {head4.hex(' ').upper()})"


def _is_non_routable_or_version_ip(candidate: str) -> bool:
    """Filter out common PE version numbers (e.g. 0.0.0.0, 1.0.0.0, 6.0.0.0) and loopback/LAN noise."""
    m = _IPV4_EXACT_RE.match(candidate)
    if not m:
        return False
    a, b, c, d = (int(m.group(i)) for i in range(1, 5))
    if a in {0, 1, 2, 3, 4, 5, 6, 7, 10, 127} or a >= 224:
        return True
    if a == 169 and b == 254:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if c == 0 and d == 0:
        return True
    return False


def _defang_string_display(text: str, category: str = "") -> str:
    """Defang URLs/domains/IPs in extracted string summaries so they are never clickable."""
    safe = re.sub(r"(?i)https://", "hxxps://", text)
    safe = re.sub(r"(?i)http://", "hxxp://", safe)
    safe = re.sub(r"(?i)ftp://", "fxp://", safe)
    safe = re.sub(r"(?i)wss://", "wxss://", safe)
    safe = re.sub(r"(?i)ws://", "wxs://", safe)

    # Defang host inside hxxp(s)://host/...
    safe = re.sub(
        r"(hxxps?://|fxp://|wxss?://)([A-Za-z0-9.-]+)",
        lambda m: m.group(1) + m.group(2).replace(".", "[.]"),
        safe,
    )
    for dom in ("kys.li", "t.me", "steamcommunity.com", "api.telegram.org", "discord.com", "pastebin.com"):
        safe = re.sub(re.escape(dom), dom.replace(".", "[.]"), safe, flags=re.IGNORECASE)

    if category == "Domínio / Endpoint C2" and "[.]" not in safe:
        if _IPV4_EXACT_RE.match(safe) or re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", safe, re.IGNORECASE):
            safe = safe.replace(".", "[.]")
    return safe


def _is_readable_general_string(text: str) -> bool:
    """Keep informative printable strings while skipping noisy binary padding (e.g. 'AAAAA', '$$$$$')."""
    s = text.strip()
    if len(s) < 5:
        return False
    if len(set(s)) < 3:
        return False
    alnum = sum(1 for ch in s if ch.isalnum())
    return alnum >= max(3, int(len(s) * 0.45))


def extract_strings_and_suspicious(
    data: bytes,
) -> tuple[list[SuspiciousStringHit], list[ExtractedString], int, int]:
    """Scan an in-memory byte buffer for ASCII + UTF-16LE strings and highlight suspicious patterns."""
    hits: list[SuspiciousStringHit] = []
    extracted: list[ExtractedString] = []
    seen_spans: set[tuple[int, int]] = set()
    seen_general_values: set[str] = set()
    total_ascii = 0
    total_utf16 = 0

    def _scan_string(raw_str: str, base_offset: int, stride: int, encoding: str) -> None:
        if len(extracted) < _MAX_EXTRACTED_STRINGS and _is_readable_general_string(raw_str):
            trimmed = raw_str.strip()
            if trimmed not in seen_general_values:
                seen_general_values.add(trimmed)
                lead = len(raw_str) - len(raw_str.lstrip())
                clean_slice = trimmed[:180]
                extracted.append(
                    ExtractedString(
                        value=clean_slice,
                        defanged_value=_defang_string_display(clean_slice),
                        offset=base_offset + lead * stride,
                        length=len(clean_slice) * stride,
                        encoding=encoding,
                    )
                )

        if len(hits) >= _MAX_SUSPICIOUS_HITS:
            return

        for category, pattern in _SUSPICIOUS_PATTERNS:
            for sub in pattern.finditer(raw_str):
                val = sub.group(0).strip()
                if len(val) < 4:
                    continue
                if category == "Domínio / Endpoint C2" and _is_non_routable_or_version_ip(val):
                    continue
                abs_off = base_offset + sub.start() * stride
                abs_len = len(val) * stride
                span_key = (abs_off, abs_len)
                if span_key in seen_spans:
                    continue
                seen_spans.add(span_key)
                hits.append(
                    SuspiciousStringHit(
                        category=category,
                        value=val,
                        defanged_value=_defang_string_display(val, category=category),
                        offset=abs_off,
                        length=abs_len,
                        encoding=encoding,
                    )
                )
                if len(hits) >= _MAX_SUSPICIOUS_HITS:
                    return

    for match in _PRINTABLE_ASCII_RE.finditer(data):
        total_ascii += 1
        raw_str = match.group(0).decode("ascii", errors="ignore")
        _scan_string(raw_str, match.start(), 1, "ASCII")

    for match in _PRINTABLE_UTF16LE_RE.finditer(data):
        total_utf16 += 1
        raw_str = match.group(0).decode("utf-16le", errors="ignore")
        _scan_string(raw_str, match.start(), 2, "UTF-16LE")

    hits.sort(key=lambda h: h.offset)
    extracted.sort(key=lambda s: s.offset)
    return hits, extracted, total_ascii, total_utf16


def extract_suspicious_strings(data: bytes) -> tuple[list[SuspiciousStringHit], int]:
    """Backwards-compatible wrapper returning (suspicious_hits, total_ascii_and_utf16_count)."""
    hits, _, total_ascii, total_utf16 = extract_strings_and_suspicious(data)
    return hits, total_ascii + total_utf16


def unzip_in_memory_readonly(zip_bytes: bytes, password: bytes = ZIP_PASSWORD) -> tuple[str, bytes]:
    """Safely decrypt and read the first file inside a MalwareBazaar ZIP strictly in memory.

    NEVER writes to disk. Enforces MAX_DECOMPRESSED_BYTES cap.
    """
    stream = io.BytesIO(zip_bytes)

    # First try pyzipper (supports AES-256 encrypted ZIPs used by MalwareBazaar)
    try:
        with pyzipper.AESZipFile(stream, "r") as zf:
            names = [n for n in zf.namelist() if not n.endswith("/")]
            if not names:
                raise ValueError("Arquivo ZIP vazio.")
            member = names[0]
            info = zf.getinfo(member)
            if info.file_size > MAX_DECOMPRESSED_BYTES:
                raise ValueError(
                    f"Artefato excede limite seguro em memória ({info.file_size} > {MAX_DECOMPRESSED_BYTES} bytes)."
                )
            with zf.open(member, mode="r", pwd=password) as fh:
                payload = fh.read(MAX_DECOMPRESSED_BYTES + 1)
                if len(payload) > MAX_DECOMPRESSED_BYTES:
                    payload = payload[:MAX_DECOMPRESSED_BYTES]
            return member, payload
    except Exception:
        # Fallback to stdlib zipfile for standard ZipCrypto archives
        stream.seek(0)
        with zipfile.ZipFile(stream, "r") as zf:
            names = [n for n in zf.namelist() if not n.endswith("/")]
            if not names:
                raise ValueError("Arquivo ZIP vazio.")
            member = names[0]
            with zf.open(member, mode="r", pwd=password) as fh:
                payload = fh.read(MAX_DECOMPRESSED_BYTES)
            return member, payload


def _fetch_malwarebazaar_live(
    hash_value: str,
    secrets: AppSecrets,
) -> tuple[dict | None, bytes | None, str]:
    """Query MalwareBazaar get_info and get_file strictly in RAM with in-memory cache."""
    cache_key = hash_value.lower()
    now = time.time()
    with _MB_CACHE_LOCK:
        cached = _MB_CACHE.get(cache_key)
        if cached and (now - cached[0]) < _MB_CACHE_TTL:
            return cached[1], cached[2], "Amostra servida do cache em memória RAM (zero disco)."

    headers = {"User-Agent": USER_AGENT}
    if secrets.has_abusech:
        headers["Auth-Key"] = secrets.abusech_auth_key

    try:
        # abuse.ch costuma ficar lento: conexão curta, leitura longa e 1 nova tentativa em timeout
        info_resp = None
        for attempt in range(2):
            try:
                info_resp = requests.post(
                    MALWAREBAZAAR_API,
                    data={"query": "get_info", "hash": hash_value},
                    headers=headers,
                    timeout=(MB_CONNECT_TIMEOUT, max(secrets.http_timeout, MB_READ_TIMEOUT)),
                )
                break
            except requests.Timeout:
                if attempt == 1:
                    raise
                time.sleep(1.0)
        if info_resp.status_code != 200:
            return None, None, f"MalwareBazaar retornou HTTP {info_resp.status_code}."
        info_json = info_resp.json()
        if info_json.get("query_status") != "ok" or not info_json.get("data"):
            return None, None, f"MalwareBazaar: {info_json.get('query_status', 'sem resultados')}."

        raw_meta = info_json["data"][0]
        sha256 = raw_meta.get("sha256_hash") or hash_value
        metadata = {
            "sha256_hash": sha256,
            "sha1_hash": raw_meta.get("sha1_hash", "N/D"),
            "md5_hash": raw_meta.get("md5_hash", "N/D"),
            "file_name": raw_meta.get("file_name", "N/D"),
            "file_size": raw_meta.get("file_size", 0),
            "file_type": raw_meta.get("file_type", "N/D"),
            "file_type_mime": raw_meta.get("file_type_mime", "N/D"),
            "signature": raw_meta.get("signature") or "Não classificado",
            "reporter": raw_meta.get("reporter", "N/D"),
            "first_seen": raw_meta.get("first_seen", "N/D"),
            "delivery_method": raw_meta.get("delivery_method") or "N/D",
            "tags": raw_meta.get("tags") or [],
            "reference_url": f"https://bazaar.abuse.ch/sample/{sha256}/",
        }

        # Download encrypted ZIP strictly into RAM (1 quick retry on transient HTTP 429)
        dl_resp = None
        for attempt in range(2):
            dl_resp = requests.post(
                MALWAREBAZAAR_API,
                data={"query": "get_file", "sha256_hash": sha256},
                headers=headers,
                timeout=(MB_CONNECT_TIMEOUT, max(secrets.http_timeout, MB_READ_TIMEOUT)),
            )
            if dl_resp.status_code != 429:
                break
            if attempt == 0:
                time.sleep(1.5)

        if dl_resp is None or dl_resp.status_code != 200:
            code = dl_resp.status_code if dl_resp is not None else "N/A"
            if code == 429:
                return (
                    metadata,
                    None,
                    "Metadados obtidos ao vivo no MalwareBazaar, mas o download automático do .zip atingiu "
                    "limite temporário da API (HTTP 429 — comum em IPs compartilhados de nuvem). "
                    "Aguarde alguns segundos ou baixe o .zip pelo link do MalwareBazaar e envie no uploader seguro em RAM abaixo.",
                )
            return metadata, None, f"Metadados obtidos, mas download retornou HTTP {code}."

        # Check if response is actually a ZIP (PK\x03\x04) rather than JSON error
        if not dl_resp.content.startswith(b"PK"):
            return metadata, None, "MalwareBazaar não retornou arquivo ZIP (verifique Auth-Key)."

        _, sample_bytes = unzip_in_memory_readonly(dl_resp.content, password=ZIP_PASSWORD)
        with _MB_CACHE_LOCK:
            if len(_MB_CACHE) >= _MB_CACHE_MAX:
                oldest_key = min(_MB_CACHE, key=lambda k: _MB_CACHE[k][0])
                _MB_CACHE.pop(oldest_key, None)
            _MB_CACHE[cache_key] = (time.time(), metadata, sample_bytes)
            _MB_CACHE[sha256.lower()] = (time.time(), metadata, sample_bytes)

        return metadata, sample_bytes, "Amostra baixada e aberta exclusivamente em memória (RAM)."
    except requests.Timeout:
        return (
            None,
            None,
            "O MalwareBazaar (abuse.ch) está lento e não respondeu a tempo, mesmo após nova tentativa. "
            "Tente de novo em alguns minutos ou envie o .zip (senha infected) no upload seguro em memória abaixo.",
        )
    except requests.ConnectionError:
        return (
            None,
            None,
            "Não foi possível conectar ao MalwareBazaar (abuse.ch) agora. "
            "Tente de novo em alguns minutos ou envie o .zip (senha infected) no upload seguro em memória abaixo.",
        )
    except Exception as exc:
        return None, None, f"Falha na consulta ao MalwareBazaar: {exc}"


def render_hex_ascii_html(
    data: bytes,
    hits: list[SuspiciousStringHit],
    start_offset: int = 0,
    num_bytes: int = 512,
    bytes_per_row: int = 16,
) -> str:
    """Render a safe, color-highlighted Hex + ASCII HTML view for a byte slice."""
    total_len = len(data)
    if total_len == 0:
        return "<div class='hex-empty'>Buffer vazio.</div>"

    # Align start_offset to row boundary
    aligned_start = max(0, (start_offset // bytes_per_row) * bytes_per_row)
    end_offset = min(total_len, aligned_start + num_bytes)

    # Map each byte index in the visible slice to its suspicious category (if any)
    byte_category: dict[int, str] = {}
    for h in hits:
        h_start = h.offset
        h_end = h.offset + h.length
        if h_end <= aligned_start or h_start >= end_offset:
            continue
        for idx in range(max(aligned_start, h_start), min(end_offset, h_end)):
            byte_category.setdefault(idx, h.category)

    rows_html: list[str] = []
    for row_off in range(aligned_start, end_offset, bytes_per_row):
        chunk = data[row_off : min(row_off + bytes_per_row, end_offset)]
        hex_cells: list[str] = []
        ascii_cells: list[str] = []

        for i in range(bytes_per_row):
            if i < len(chunk):
                b = chunk[i]
                abs_idx = row_off + i
                cat = byte_category.get(abs_idx)
                hex_str = f"{b:02X}"
                ch = chr(b) if 32 <= b <= 126 else "."
                ch_escaped = html.escape(ch)

                if cat and cat in CATEGORY_COLORS:
                    style = CATEGORY_COLORS[cat]
                    title = html.escape(cat)
                    hex_cells.append(
                        f"<span title='{title}' style='background:{style['bg']};"
                        f"color:{style['text']};border-bottom:1px solid {style['border']};"
                        f"border-radius:2px;'>{hex_str}</span>"
                    )
                    ascii_cells.append(
                        f"<span title='{title}' style='background:{style['bg']};"
                        f"color:{style['text']};border-bottom:1px solid {style['border']};"
                        f"border-radius:2px;'>{ch_escaped}</span>"
                    )
                else:
                    dim = "color:oklch(52% 0.02 260);" if b == 0 else "color:oklch(88% 0.01 255);"
                    hex_cells.append(f"<span style='{dim}'>{hex_str}</span>")
                    ascii_cells.append(f"<span style='{dim}'>{ch_escaped}</span>")
            else:
                hex_cells.append("<span style='opacity:0;'>00</span>")
                ascii_cells.append(" ")

            if i == 7:
                hex_cells.append("<span style='display:inline-block;width:8px;'></span>")

        offset_label = f"{row_off:08X}"
        rows_html.append(
            "<div class='hex-row'>"
            f"<span class='hex-off'>{offset_label}</span>"
            f"<span class='hex-bytes'>{' '.join(hex_cells)}</span>"
            f"<span class='hex-ascii'>{''.join(ascii_cells)}</span>"
            "</div>"
        )

    header_hex = " ".join(f"{i:02X}" for i in range(8)) + "   " + " ".join(f"{i:02X}" for i in range(8, 16))
    return (
        "<div class='hex-viewer'>"
        "<div class='hex-header'>"
        "<span class='hex-off'>OFFSET  </span>"
        f"<span class='hex-bytes'>{header_hex}</span>"
        "<span class='hex-ascii'>ASCII</span>"
        "</div>"
        + "".join(rows_html)
        + "</div>"
    )


def inspect_artifact_in_memory(
    ioc: IOCProfile,
    secrets: AppSecrets,
    force_demo: bool = False,
) -> ArtifactLabResult:
    """Fetch artifact via MalwareBazaar strictly in RAM, or use safe Phexia demo buffer."""
    is_phexia = is_phexia_indicator(ioc.normalized)
    is_hash = ioc.ioc_type in {"SHA-256", "MD5", "SHA-1"}

    security_banner = (
        "ISOLAMENTO ATIVO: Leitura estática 100% em memória (io.BytesIO) • "
        "Nenhum binário gravado em disco • Zero execução de código."
    )

    # Attempt live MalwareBazaar fetch for hash IOCs when not forcing demo
    live_msg = ""
    if is_hash and not force_demo:
        meta, sample_bytes, live_msg = _fetch_malwarebazaar_live(ioc.normalized, secrets)
        if meta is not None and sample_bytes is not None:
            hits, extracted, total_ascii, total_utf16 = extract_strings_and_suspicious(sample_bytes)
            return ArtifactLabResult(
                available=True,
                data_mode="AO VIVO (MALWAREBAZAAR EM MEMÓRIA)",
                security_banner=security_banner,
                metadata=meta,
                binary_magic=detect_binary_magic(sample_bytes),
                buffer_size=len(sample_bytes),
                raw_bytes=sample_bytes,
                suspicious_strings=hits,
                all_ascii_strings_count=total_ascii + total_utf16,
                note=live_msg,
                extracted_strings=extracted,
                utf16_strings_count=total_utf16,
            )

        # For Phexia showcase, if live get_file hit HTTP 429, keep live metadata + safe synthetic buffer
        if meta is not None and sample_bytes is None and is_phexia:
            demo_bytes = build_phexia_demo_buffer()
            hits, extracted, total_ascii, total_utf16 = extract_strings_and_suspicious(demo_bytes)
            merged_meta = {**get_phexia_malwarebazaar_metadata(), **meta}
            return ArtifactLabResult(
                available=True,
                data_mode="HÍBRIDO (METADADOS AO VIVO + BUFFER SEGURO EM RAM)",
                security_banner=security_banner,
                metadata=merged_meta,
                binary_magic=detect_binary_magic(demo_bytes),
                buffer_size=len(demo_bytes),
                raw_bytes=demo_bytes,
                suspicious_strings=hits,
                all_ascii_strings_count=total_ascii + total_utf16,
                note=(
                    f"{live_msg} Para garantir continuidade na análise Phexia, o visualizador Hex/ASCII "
                    "foi carregado com o buffer estático sintético seguro em memória."
                ),
                extracted_strings=extracted,
                utf16_strings_count=total_utf16,
            )

        # Keep non-Phexia live metadata even if get_file failed (e.g., HTTP 429 rate limit)
        if meta is not None and sample_bytes is None:
            return ArtifactLabResult(
                available=False,
                data_mode="AO VIVO (METADADOS MALWAREBAZAAR)",
                security_banner=security_banner,
                metadata=meta,
                binary_magic=str(meta.get("file_type_mime") or meta.get("file_type") or "N/D"),
                buffer_size=int(meta.get("file_size") or 0),
                raw_bytes=b"",
                suspicious_strings=[],
                all_ascii_strings_count=0,
                note=live_msg,
            )

    # Fallback to safe synthetic in-memory buffer for Phexia showcase
    if is_phexia:
        demo_bytes = build_phexia_demo_buffer()
        hits, extracted, total_ascii, total_utf16 = extract_strings_and_suspicious(demo_bytes)
        meta = get_phexia_malwarebazaar_metadata()
        note = (
            "Modo Demonstração ativo: exibindo buffer estático sintético em memória contendo os "
            "cabeçalhos Mach-O e strings documentadas da amostra Phexia (7a8fc48c... — sem código executável)."
            if is_hash
            else (
                f"Indicador de rede vinculado à campanha Phexia: correlacionado automaticamente "
                f"ao loader Mach-O primário ({PHEXIA_SHA256[:16]}...) em buffer estático sintético seguro."
            )
        )
        return ArtifactLabResult(
            available=True,
            data_mode="DEMO (BUFFER SINTÉTICO SEGURO EM MEMÓRIA)",
            security_banner=security_banner,
            metadata=meta,
            binary_magic=detect_binary_magic(demo_bytes),
            buffer_size=len(demo_bytes),
            raw_bytes=demo_bytes,
            suspicious_strings=hits,
            all_ascii_strings_count=total_ascii + total_utf16,
            note=note,
            extracted_strings=extracted,
            utf16_strings_count=total_utf16,
        )

    # Non-Phexia non-hash or unavailable MalwareBazaar sample: inspect IOC string safely in memory
    if not is_hash:
        synthetic = ioc.normalized.encode("utf-8", errors="ignore")
        hits, extracted, total_ascii, total_utf16 = extract_strings_and_suspicious(synthetic)
        return ArtifactLabResult(
            available=False,
            data_mode="INDISPONÍVEL (IOC DE REDE)",
            security_banner=security_banner,
            metadata={"indicador": ioc.defanged, "tipo": ioc.ioc_type},
            binary_magic="N/A — Indicador de Rede (forneça SHA-256 ou MD5 para baixar amostra no MalwareBazaar)",
            buffer_size=len(synthetic),
            raw_bytes=synthetic,
            suspicious_strings=hits,
            all_ascii_strings_count=total_ascii + total_utf16,
            note="Para inspeção Hex/ASCII de artefato binário, informe um hash SHA-256/MD5, escolha uma amostra recente do MalwareBazaar ou faça upload em memória abaixo.",
            extracted_strings=extracted,
            utf16_strings_count=total_utf16,
        )

    if "hash_not_found" in live_msg:
        detailed_note = (
            "Consulta ao vivo realizada no MalwareBazaar (`hash_not_found`): este hash específico não está "
            "hospedado no repositório MalwareBazaar (ex.: arquivos de teste como EICAR, binários legítimos ou "
            "amostras privadas). Selecione uma amostra real recente do MalwareBazaar abaixo ou faça upload seguro em memória."
        )
        mode_label = "AO VIVO (NÃO CATALOGADO NO MALWAREBAZAAR)"
    elif not secrets.has_abusech:
        detailed_note = (
            "ABUSECH_AUTH_KEY não configurada nos Secrets da aplicação. "
            "Configure a chave gratuita (auth.abuse.ch) ou faça upload seguro em memória do arquivo/.zip (senha infected) abaixo."
        )
        mode_label = "INDISPONÍVEL (SEM CHAVE)"
    else:
        detailed_note = (
            f"{live_msg or 'Não foi possível obter a amostra no MalwareBazaar.'} "
            "Você também pode fazer upload seguro em memória do arquivo/.zip (senha infected) abaixo."
        )
        mode_label = "INDISPONÍVEL"

    return ArtifactLabResult(
        available=False,
        data_mode=mode_label,
        security_banner=security_banner,
        metadata={"hash": ioc.normalized, "tipo": ioc.ioc_type},
        binary_magic="Amostra não disponível no MalwareBazaar",
        buffer_size=0,
        raw_bytes=b"",
        suspicious_strings=[],
        all_ascii_strings_count=0,
        note=detailed_note,
    )


def fetch_recent_malwarebazaar_samples(secrets: AppSecrets, limit: int = 8) -> list[dict]:
    """Fetch a short list of real recent malware samples from MalwareBazaar for 1-click live testing."""
    if not secrets.has_abusech:
        return []
    try:
        resp = requests.post(
            MALWAREBAZAAR_API,
            data={"query": "get_recent", "selector": "time"},
            headers={"User-Agent": USER_AGENT, "Auth-Key": secrets.abusech_auth_key},
            timeout=min(secrets.http_timeout, 10.0),
        )
        if resp.status_code != 200:
            return []
        body = resp.json()
        if body.get("query_status") != "ok":
            return []
        out: list[dict] = []
        for item in (body.get("data") or [])[:25]:
            sha256 = item.get("sha256_hash")
            size = int(item.get("file_size") or 0)
            if sha256 and 0 < size <= 4 * 1024 * 1024:
                out.append(
                    {
                        "sha256": sha256,
                        "signature": item.get("signature") or "Sem assinatura",
                        "file_type": item.get("file_type") or "bin",
                        "file_name": item.get("file_name") or sha256[:12],
                        "file_size": size,
                    }
                )
            if len(out) >= limit:
                break
        return out
    except Exception:
        return []


def inspect_uploaded_bytes_in_memory(
    filename: str,
    uploaded_bytes: bytes,
    zip_password: str = "infected",
) -> ArtifactLabResult:
    """Inspect ANY user-uploaded file or password-protected .zip strictly in RAM (zero disk write)."""
    security_banner = (
        "ISOLAMENTO ATIVO (UPLOAD EM MEMÓRIA): Bytes lidos exclusivamente em RAM (io.BytesIO) • "
        "Nenhum arquivo gravado em disco • Zero execução de código."
    )
    payload = uploaded_bytes[:MAX_DECOMPRESSED_BYTES]
    inner_name = filename
    note = "Arquivo analisado exclusivamente em memória RAM (somente leitura)."

    if payload.startswith(b"PK\x03\x04") or filename.lower().endswith(".zip"):
        try:
            inner_name, payload = unzip_in_memory_readonly(
                uploaded_bytes,
                password=zip_password.encode("utf-8") if zip_password else ZIP_PASSWORD,
            )
            note = f"Arquivo .zip aberto exclusivamente em RAM (conteúdo interno: '{inner_name}')."
        except Exception as exc:
            note = f"Não foi possível descompactar o .zip com a senha informada ({exc}); exibindo bytes brutos do container."

    sha256_h = hashlib.sha256(payload).hexdigest()
    sha1_h = hashlib.sha1(payload).hexdigest()
    md5_h = hashlib.md5(payload).hexdigest()

    hits, extracted, total_ascii, total_utf16 = extract_strings_and_suspicious(payload)
    meta = {
        "file_name": inner_name,
        "file_size": len(payload),
        "sha256_hash": sha256_h,
        "sha1_hash": sha1_h,
        "md5_hash": md5_h,
        "file_type": detect_binary_magic(payload),
        "signature": "Upload Local (Análise Estática em Memória)",
        "reference_url": f"https://www.virustotal.com/gui/file/{sha256_h}",
    }
    return ArtifactLabResult(
        available=True,
        data_mode="UPLOAD SEGURO EM MEMÓRIA (RAM)",
        security_banner=security_banner,
        metadata=meta,
        binary_magic=detect_binary_magic(payload),
        buffer_size=len(payload),
        raw_bytes=payload,
        suspicious_strings=hits,
        all_ascii_strings_count=total_ascii + total_utf16,
        note=note,
        extracted_strings=extracted,
        utf16_strings_count=total_utf16,
    )
