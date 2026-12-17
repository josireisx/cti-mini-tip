"""Case 5 — MITRE ATT&CK Auto-Mapping & Actionable SOC Deliverables (YARA, Splunk SPL, JSON)."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from core.case1_ioc import IOCProfile
from core.case2_consensus import ConsensusResult
from core.case3_campaign import CampaignCorrelationResult
from core.case4_hex_lab import ArtifactLabResult


@dataclass
class MitreTechnique:
    technique_id: str
    name: str
    tactic: str
    confidence: str
    evidence: list[str]
    mitre_url: str
    d3fend_countermeasure: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SOCArtifactsResult:
    techniques: list[MitreTechnique]
    yara_rule: str
    yara_filename: str
    splunk_spl: str
    splunk_filename: str
    json_report: str
    json_filename: str


# Mapping rules evaluated against extracted strings, tags, and metadata
_MITRE_RULES: list[dict] = [
    {
        "id": "T1543.001",
        "name": "Create or Modify System Process: Launch Agent",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1543/001/",
        "d3fend": "D3-FIM (File Integrity Monitoring) / D3-FEV (File Eviction) — Monitorar ~/Library/LaunchAgents/*.plist e launchctl load",
        "patterns": ["launchagents", "launchctl", "com.test.simple", ".plist", "gfskjsnghdjsvuxj"],
    },
    {
        "id": "T1102.001",
        "name": "Web Service: Dead Drop Resolver",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1102/001/",
        "d3fend": "D3-DNSDL (DNS Denylisting) / D3-OTF — Alertar processos não-browser acessando t.me/* e steamcommunity.com/id/*",
        "patterns": ["t.me/", "phefuckxiabot", "steamcommunity.com/id/", "phefuckxia", "dead-drop", "etherhiding"],
    },
    {
        "id": "T1059.002",
        "name": "Command and Scripting Interpreter: AppleScript",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/002/",
        "d3fend": "D3-PSA (Process Spawn Analysis) — Detectar curl | osascript e osascript invocando shell/Keychain",
        "patterns": ["osascript", "do shell script"],
    },
    {
        "id": "T1059.004",
        "name": "Command and Scripting Interpreter: Unix Shell",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/004/",
        "d3fend": "D3-PSA (Process Spawn Analysis) — Alertar sh -c killall Terminal e cadeias shell anômalas",
        "patterns": ["sh -c", "killall terminal", "chmod +x", "/bin/sh", "/bin/zsh"],
    },
    {
        "id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1105/",
        "d3fend": "D3-OTF (Outbound Traffic Filtering) — Bloquear downloads fileless via curl para endpoints /get.php?oid=",
        "patterns": ["curl ", "/get.php", "wget ", "buildtxd"],
    },
    {
        "id": "T1071.001",
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/001/",
        "d3fend": "D3-OTF / D3-DNSDL — Bloquear domínio C2 e inspecionar URIs /api.php?check=1",
        "patterns": ["api.php?check=1", "kys.li", "https://", "http://"],
    },
    {
        "id": "T1553.001",
        "name": "Subvert Trust Controls: Gatekeeper Bypass",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1553/001/",
        "d3fend": "D3-EAL (Executable Allowlisting) — Bloquear execução de binários Mach-O ad-hoc (TeamIdentifier: not set) e alertar xattr -d quarantine",
        "patterns": ["com.apple.quarantine", "xattr", "ad-hoc", "ubf-"],
    },
    {
        "id": "T1555.001",
        "name": "Credentials from Password Stores: Keychain",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1555/001/",
        "d3fend": "D3-CH (Credential Hardening) / D3-PSA — Alertas em security find-generic-password",
        "patterns": ["find-generic-password", "keychain", "stealer"],
    },
    {
        "id": "T1204.002",
        "name": "User Execution: Malicious File / ClickFix",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1204/002/",
        "d3fend": "Conscientização anti-ClickFix + restrição de Terminal/MDM para colaboradores não técnicos",
        "patterns": ["clickfix", "captcha", "killall terminal"],
    },
    {
        "id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/001/",
        "d3fend": "D3-PSA — Script Block Logging e Constrained Language Mode",
        "patterns": ["powershell", "invoke-expression", "iex(", "-encodedcommand", "downloadstring", "frombase64string"],
    },
    {
        "id": "T1059.003",
        "name": "Command and Scripting Interpreter: Windows Command Shell",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/003/",
        "d3fend": "D3-PSA — Monitoramento de linha de comando (Sysmon Event ID 1) para cmd.exe /c anômalo",
        "patterns": ["cmd.exe /c", "cmd /c", "winexec", "shellexecute"],
    },
    {
        "id": "T1547.001",
        "name": "Boot or Logon Autostart Execution: Registry Run Keys / Startup",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1547/001/",
        "d3fend": "D3-USICA (User Session Init Config Analysis) — Monitoramento de chaves Run/RunOnce no Windows Registry e pasta Startup",
        "patterns": ["currentversion\\run", "reg add", "\\programs\\startup", "hkcu\\software\\microsoft\\windows"],
    },
    {
        "id": "T1055",
        "name": "Process Injection",
        "tactic": "Defense Evasion / Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1055/",
        "d3fend": "D3-PCSV (Process Code Segment Verification) — Detectar cadeias VirtualAllocEx + WriteProcessMemory + CreateRemoteThread",
        "patterns": ["virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "queueuserapc"],
    },
    {
        "id": "T1218",
        "name": "System Binary Proxy Execution (LOLBins)",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1218/",
        "d3fend": "D3-EAL — Restringir execução de mshta, rundll32, regsvr32 e certutil com URLs externas",
        "patterns": ["mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "wscript", "cscript"],
    },
    {
        "id": "T1053.005",
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence / Execution",
        "url": "https://attack.mitre.org/techniques/T1053/005/",
        "d3fend": "D3-SJA (Scheduled Job Analysis) — Auditar criação de tarefas via schtasks (Event ID 4698)",
        "patterns": ["schtasks"],
    },
    {
        "id": "T1053.003",
        "name": "Scheduled Task/Job: Cron",
        "tactic": "Persistence / Execution",
        "url": "https://attack.mitre.org/techniques/T1053/003/",
        "d3fend": "D3-FIM — Monitorar alterações em /etc/cron*, crontab e /etc/systemd/system",
        "patterns": ["/etc/cron", "crontab", "/etc/systemd/system", "/etc/init.d"],
    },
    {
        "id": "T1555.003",
        "name": "Credentials from Password Stores: Credentials from Web Browsers",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1555/003/",
        "d3fend": "D3-PSA (Process Spawn Analysis) — Monitorar processos não-browser acessando Login Data, Local State e CryptUnprotectData",
        "patterns": ["login data", "local state", "chrome\\user data", "edge\\user data", "firefox\\profiles", "cryptunprotectdata", "wallet.dat", "metamask"],
    },
    {
        "id": "T1027.002",
        "name": "Obfuscated Files or Information: Software Packing",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1027/002/",
        "d3fend": "D3-DA (Dynamic Analysis) — Desempacotamento estático/sandboxing de binários com seções UPX ou alta entropia",
        "patterns": ["upx0", "upx1", "upx!"],
    },
    {
        "id": "T1497.001",
        "name": "Virtualization/Sandbox Evasion: System Checks / Anti-Debug",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1497/001/",
        "d3fend": "D3-PSA — Correlacionar chamadas anti-debug (IsDebuggerPresent) com telemetria de EDR",
        "patterns": ["isdebuggerpresent", "checkremotedebuggerpresent"],
    },
    {
        "id": "T1490",
        "name": "Inhibit System Recovery",
        "tactic": "Impact",
        "url": "https://attack.mitre.org/techniques/T1490/",
        "d3fend": "D3-PSA (Process Spawn Analysis) — Bloquear remoção de Shadow Copies (vssadmin / bcdedit) via EDR",
        "patterns": ["vssadmin", "bcdedit", "wbadmin"],
    },
]


def _sanitize_identifier(text: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]+", "_", text).strip("_")
    if not clean or clean[0].isdigit():
        clean = f"IOC_{clean}"
    return clean[:48]


def _escape_yara_string(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")


def map_mitre_attack(
    ioc: IOCProfile,
    consensus: ConsensusResult,
    campaign: CampaignCorrelationResult,
    lab: ArtifactLabResult,
) -> list[MitreTechnique]:
    """Automatically map Case 4 strings and Cases 1–3 context to MITRE ATT&CK techniques."""
    corpus_items: list[str] = [ioc.normalized]
    corpus_items.extend(consensus.aggregated_tags)
    corpus_items.extend(consensus.aggregated_families)
    corpus_items.extend(campaign.search_tokens)
    for hit in lab.suspicious_strings:
        corpus_items.append(hit.value)
    for item in (lab.extracted_strings or [])[:120]:
        corpus_items.append(item.value)
    if lab.metadata:
        for k in ("signature", "code_signature", "delivery_method", "architecture"):
            val = lab.metadata.get(k)
            if val:
                corpus_items.append(str(val))

    techniques: list[MitreTechnique] = []
    for rule in _MITRE_RULES:
        matched_evidence: list[str] = []
        for pat in rule["patterns"]:
            pat_low = pat.lower()
            for item in corpus_items:
                if pat_low in item.lower():
                    display = item if len(item) <= 72 else item[:69] + "..."
                    # Defang URLs/domains in evidence display
                    display = display.replace("https://", "hxxps://").replace("http://", "hxxp://")
                    display = display.replace("kys.li", "kys[.]li").replace("t.me/", "t[.]me/")
                    if display not in matched_evidence:
                        matched_evidence.append(display)
                    break

        if matched_evidence:
            conf = "Alta" if len(matched_evidence) >= 2 else "Moderada"
            techniques.append(
                MitreTechnique(
                    technique_id=rule["id"],
                    name=rule["name"],
                    tactic=rule["tactic"],
                    confidence=conf,
                    evidence=matched_evidence[:4],
                    mitre_url=rule["url"],
                    d3fend_countermeasure=rule["d3fend"],
                )
            )

    return techniques


def generate_yara_rule(
    ioc: IOCProfile,
    consensus: ConsensusResult,
    campaign: CampaignCorrelationResult,
    lab: ArtifactLabResult,
    techniques: list[MitreTechnique],
) -> tuple[str, str]:
    """Generate a valid, ready-to-deploy YARA rule tailored to the triaged IOC & Case 4 strings."""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    fam_slug = (
        consensus.aggregated_families[0].split(" ")[0]
        if consensus.aggregated_families
        else ioc.ioc_type
    )
    rule_name = f"CTI_{_sanitize_identifier(fam_slug)}_{_sanitize_identifier(ioc.normalized[:10])}"
    mitre_csv = ", ".join(t.technique_id for t in techniques) or "N/A"
    sha256_ref = (
        lab.metadata.get("sha256_hash")
        if lab.metadata and lab.metadata.get("sha256_hash")
        else ioc.normalized
    )

    string_lines: list[str] = []
    magic_vars: list[str] = []

    if "Mach-O" in lab.binary_magic:
        string_lines.append("        $macho_fat = { CA FE BA BE }")
        string_lines.append("        $macho_64  = { CF FA ED FE }")
        magic_vars = ["$macho_fat at 0", "$macho_64 at 0"]
    elif "Windows PE" in lab.binary_magic:
        string_lines.append("        $mz_hdr    = { 4D 5A }")
        magic_vars = ["$mz_hdr at 0"]
    elif "Linux ELF" in lab.binary_magic:
        string_lines.append("        $elf_hdr   = { 7F 45 4C 46 }")
        magic_vars = ["$elf_hdr at 0"]

    # Pick unique high-signal strings from Case 4 (preferring suspicious hits, then general strings)
    selected_strings: list[str] = []
    for hit in lab.suspicious_strings:
        val = hit.value.strip()
        if 5 <= len(val) <= 90 and val not in selected_strings:
            selected_strings.append(val)
        if len(selected_strings) >= 10:
            break

    if not selected_strings and lab.extracted_strings:
        for ext in lab.extracted_strings:
            val = ext.value.strip()
            if 6 <= len(val) <= 80 and val not in selected_strings:
                selected_strings.append(val)
            if len(selected_strings) >= 6:
                break

    if not selected_strings:
        selected_strings.append(ioc.normalized)
        if ioc.extracted_domain and ioc.extracted_domain != ioc.normalized:
            selected_strings.append(ioc.extracted_domain)

    str_vars: list[str] = []
    for idx, sval in enumerate(selected_strings, start=1):
        var_name = f"$s{idx}"
        str_vars.append(var_name)
        string_lines.append(f'        {var_name} = "{_escape_yara_string(sval)}" ascii wide nocase')

    min_hits = min(3, max(1, len(str_vars)))
    str_condition = f"{min_hits} of ($s*)" if len(str_vars) >= 2 else "$s1"

    if magic_vars:
        magic_expr = " or ".join(magic_vars)
        condition_expr = f"({magic_expr}) and ({str_condition})"
    else:
        condition_expr = str_condition

    yara = f'''rule {rule_name} {{
    meta:
        description = "Regra YARA gerada automaticamente pelo Josi Analyzer Malware Web — Campanha: {_escape_yara_string(campaign.primary_campaign)}"
        author = "Josi Analyzer Malware Web"
        date = "{today}"
        tlp = "{ioc.tlp}"
        consensus_status = "{consensus.status}"
        reference_ioc = "{_escape_yara_string(sha256_ref)}"
        mitre_attack = "{mitre_csv}"

    strings:
{chr(10).join(string_lines)}

    condition:
        {condition_expr}
}}
'''
    return yara, f"{rule_name.lower()}.yar"


def generate_splunk_spl(
    ioc: IOCProfile,
    consensus: ConsensusResult,
    campaign: CampaignCorrelationResult,
    lab: ArtifactLabResult,
) -> tuple[str, str]:
    """Generate an actionable Splunk SPL correlation / risk-based hunting query."""
    domains: list[str] = []
    uris: list[str] = []
    hashes: list[str] = []

    if ioc.ioc_type in {"SHA-256", "MD5", "SHA-1"}:
        hashes.append(ioc.normalized)
    if ioc.extracted_domain:
        domains.append(ioc.extracted_domain)

    if lab.metadata:
        for hk in ("sha256_hash", "md5_hash"):
            hv = lab.metadata.get(hk)
            if hv and hv != "N/D" and hv not in hashes:
                hashes.append(str(hv))

    for hit in lab.suspicious_strings:
        v = hit.value
        for d in ("kys.li", "t.me", "steamcommunity.com", "api.telegram.org"):
            if d in v.lower() and d not in domains:
                domains.append(d)
        if "/api.php" in v.lower() and "/api.php?check=1" not in uris:
            uris.append("/api.php?check=1")
        if "/get.php" in v.lower() and "/get.php?oid=" not in uris:
            uris.append("/get.php?oid=")

    hash_clause = (
        " OR ".join(f'file_hash="{h}"' for h in hashes)
        if hashes
        else 'file_hash="N/A"'
    )
    domain_list = ", ".join(f'"{d}"' for d in (domains or [ioc.extracted_domain or "kys.li"]))

    uri_checks = ""
    if uris:
        uri_expr = " OR ".join(f'like(url, "%{u}%")' for u in uris)
        uri_checks = f"    ({uri_expr}), 50,\n"

    is_macos = "Mach-O" in lab.binary_magic or any(
        t.lower() in {"macos", "macho", "phexia", "launchagent"} for t in consensus.aggregated_tags
    )

    if is_macos:
        spl = f'''`comment("Splunk SPL gerado automaticamente pelo Josi Analyzer Malware Web — Campanha: {campaign.primary_campaign}")`
`comment("Status de Consenso: {consensus.status} ({consensus.confirmed_sources}/{consensus.total_sources_checked} fontes)")`

index=main sourcetype IN ("macos:edr:process", "macos:edr:file", "network:proxy:http", "network:firewall", "dns")
  NOT (as_owner="APPLE-ENGINEERING" OR dest_domain="*.apple.map.fastly.net" OR cidrmatch("17.0.0.0/8", dest_ip))
| eval risk_points=case(
    {hash_clause}, 80,
{uri_checks}    dest_domain IN ({domain_list}) AND NOT process_name IN ("Safari", "Google Chrome", "firefox", "Steam", "Telegram"), 50,
    like(file_path, "%/Library/LaunchAgents/%") OR like(command_line, "%launchctl load%"), 35,
    process_name="killall" AND like(command_line, "%Terminal%"), 25,
    process_name="xattr" AND like(command_line, "%quarantine%"), 25,
    process_name="osascript" AND (like(command_line, "%curl%") OR like(command_line, "%password%")), 45,
    process_name="security" AND like(command_line, "%find-generic-password%"), 45,
    1=1, 0
)
| where risk_points > 0
| stats sum(risk_points) as total_risk_score
        values(process_name) as processes
        values(command_line) as commands
        values(dest_domain) as domains
        values(file_hash) as hashes
        by host user
| where total_risk_score >= 70
| eval priority=if(total_risk_score>=120, "P1 - CRITICAL", "P2 - HIGH")
| sort - total_risk_score
'''
    else:
        spl = f'''`comment("Splunk SPL gerado automaticamente pelo Josi Analyzer Malware Web — IOC: {ioc.defanged}")`
`comment("Status de Consenso: {consensus.status} ({consensus.confirmed_sources}/{consensus.total_sources_checked} fontes)")`

index=* (
    {hash_clause}
    OR dest_domain IN ({domain_list})
    OR query IN ({domain_list})
    OR url="*{ioc.extracted_domain or ioc.normalized}*"
)
| eval risk_points=case(
    {hash_clause}, 80,
    dest_domain IN ({domain_list}), 50,
    1=1, 30
)
| stats count sum(risk_points) as total_risk_score values(process_name) as processes values(dest_domain) as domains values(src_ip) as src_ips by host user
| eval priority=if(total_risk_score>=80, "P1 - CRITICAL", "P2 - HIGH")
| sort - total_risk_score
'''

    fname = f"splunk_hunt_{_sanitize_identifier(ioc.normalized[:12]).lower()}.spl"
    return spl, fname


def generate_soc_artifacts(
    ioc: IOCProfile,
    consensus: ConsensusResult,
    campaign: CampaignCorrelationResult,
    lab: ArtifactLabResult,
) -> SOCArtifactsResult:
    """Run MITRE ATT&CK mapping and generate YARA, Splunk SPL, and structured JSON report."""
    techniques = map_mitre_attack(ioc, consensus, campaign, lab)
    yara_rule, yara_filename = generate_yara_rule(ioc, consensus, campaign, lab, techniques)
    splunk_spl, splunk_filename = generate_splunk_spl(ioc, consensus, campaign, lab)

    bundle = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tlp": ioc.tlp,
        "case_1_ioc_profile": ioc.to_dict(),
        "case_2_community_consensus": consensus.to_dict(),
        "case_3_campaign_correlation": campaign.to_dict(),
        "case_4_safe_artifact_lab": lab.to_summary_dict(),
        "case_5_mitre_and_soc": {
            "mitre_attack_techniques": [t.to_dict() for t in techniques],
            "generated_files": {
                "yara": yara_filename,
                "splunk_spl": splunk_filename,
            },
        },
    }
    json_report = json.dumps(bundle, indent=2, ensure_ascii=False)
    json_filename = f"cti_triage_{_sanitize_identifier(ioc.normalized[:12]).lower()}.json"

    return SOCArtifactsResult(
        techniques=techniques,
        yara_rule=yara_rule,
        yara_filename=yara_filename,
        splunk_spl=splunk_spl,
        splunk_filename=splunk_filename,
        json_report=json_report,
        json_filename=json_filename,
    )
