# Josi Analyzer Malware Web

Plataforma web de **Inteligência de Ameaças (CTI)** e **Engenharia de Detecção**, construída com design inspirado na clareza e interatividade do ecossistema **Mercado Livre (Andes)** seguindo as diretrizes **Impeccable** (OKLCH, neutros tintados à paleta, zero padrões visuais de IA), pronta para publicação pública em **HTTPS** (**Streamlit Community Cloud** ou **Render.com**).

## Módulos da Plataforma

| Etapa | Módulo | Funcionamento Técnico | Saída Acionável |
| :--- | :--- | :--- | :--- |
| **01** | **Triagem & Defang** (`core/case1_ioc.py`) | Classifica automaticamente SHA-256, MD5, SHA-1, domínio, URL e IPv4 via Regex (aceitando entradas já *defanged*), calcula entropia de Shannon e aplica defang seguro (`kys[.]li`, `hxxps://...`). | Ficha normalizada + links de pivoting |
| **02** | **Consenso (≥ 3)** (`core/case2_consensus.py`) | Consultas paralelas em VirusTotal v3, ThreatFox, URLhaus, MalwareBazaar, AlienVault OTX + fontes ao vivo sem chave (urlscan.io, CIRCL NSRL, Team Cymru MHR e DNS-over-HTTPS). | Validação automática ≥ 3 + tags agregadas |
| **03** | **Campanhas & RSS** (`core/case3_campaign.py`) | Leitura de feeds RSS públicos de CTI (BleepingComputer, The Hacker News, ESET e Censys) cruzada com tags e famílias da comunidade. | Atribuição de campanha + referências oficiais |
| **04** | **Lab Hex / ASCII** (`core/case4_hex_lab.py`) | Download do MalwareBazaar ou upload local de arquivos/`.zip` (`infected`) lidos exclusivamente em memória RAM (`io.BytesIO`, limite 8 MB, zero disco e zero execução). | Visualizador Hex/ASCII com destaque de C2s, URLs e shell |
| **05** | **MITRE & SOC** (`core/case5_soc_outputs.py`) | Mapeamento automático para MITRE ATT&CK e contramedidas MITRE D3FEND a partir das evidências coletadas. | Download imediato em `.yar`, `.spl` e `.json` |

## Deploy Rápido (Streamlit Community Cloud)

1. Conecte o repositório no [share.streamlit.io](https://share.streamlit.io/) (`main`, arquivo principal `app.py`).
2. Em **Settings → Secrets**, configure opcionalmente suas chaves gratuitas (modelo em `.streamlit/secrets.toml.example`):
   ```toml
   VT_API_KEY = "sua_chave_virustotal"
   ABUSECH_AUTH_KEY = "sua_chave_gratuita_auth_abuse_ch"
   OTX_API_KEY = "sua_chave_otx_opcional"
   HTTP_TIMEOUT_SECONDS = "12"
   ```
3. Execute os testes localmente com `pytest -v` e inicie com `streamlit run app.py`.
