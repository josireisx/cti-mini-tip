# 🛡️ AegisTIP — Threat Intelligence & Detection Engineering Platform

Plataforma web de **Cyber Threat Intelligence (CTI)** e **Engenharia de Detecção**, projetada para triagem rápida de Indicadores de Comprometimento (**SHA-256, MD5, SHA-1, Domínio, URL e IPv4**) em um fluxo ponta a ponta de 5 estágios, pronta para publicação pública em **HTTPS** (**Streamlit Community Cloud** ou **Render.com**).

---

## ✨ Destaques da Plataforma

- **Apresentação Interativa (Landing Page Animada):** experiência inicial com showcase visual animado em 3 cenários de cibersegurança antes de acessar o workbench CTI.
- **Triagem Multi-Fonte com Consenso Automático (≥ 3):** consulta paralela em **VirusTotal v3**, **ThreatFox**, **URLhaus**, **MalwareBazaar**, **AlienVault OTX**, além de fontes públicas gratuitas **sem necessidade de chave** (**urlscan.io**, **CIRCL hashlookup / NSRL**, **Team Cymru MHR** e **Cloudflare DNS-over-HTTPS**).
- **Correlação de Campanha (RSS Públicos + Comunidade):** coleta ao vivo de **BleepingComputer**, **The Hacker News**, **ESET WeLiveSecurity** e **Censys** via `feedparser` cruzada com tags e famílias da comunidade.
- **Lab Seguro de Visualização Hex/ASCII (100% em RAM):** integração com **MalwareBazaar** (`mb-api.abuse.ch/api/v1/`) e **upload seguro em memória** de arquivos/`.zip` (senha `infected`), com isolamento estrito em `io.BytesIO` (**zero gravação em disco, zero execução**) e destaque colorido de strings suspeitas.
- **Mapeamento MITRE ATT&CK / D3FEND & Exportação SOC:** geração automática com cópia em 1 clique e download de **Regra YARA (`.yar`)**, **Query Splunk SPL (`.spl`)** e **Relatório estruturado JSON (`.json`)**.
- **Modo Híbrido + Showcase Pré-carregado:** suporta qualquer IOC ao vivo (com ou sem chaves) e inclui um case real pré-carregado (**Phexia macOS / ClickFix / Dead Drop**) com fallback automático caso alguma API externa esteja indisponível.

---

## 🧭 Arquitetura do Pipeline (5 Estágios)

| Estágio | Módulo | Funcionamento Técnico | Saída Acionável |
| :--- | :--- | :--- | :--- |
| **01 · Ingestão & Defang** | `core/case1_ioc.py` | Regex automático classifica SHA-256, MD5, SHA-1, Domínio, URL e IPv4 (aceita entradas já *defanged*), calcula entropia de Shannon e aplica defang seguro (`kys[.]li`, `hxxps://...`). | Ficha normalizada do IOC + links de pivoting |
| **02 · Consenso (≥ 3)** | `core/case2_consensus.py` | Consultas paralelas (`ThreadPoolExecutor`) em APIs CTI + fontes zero-key. Regra: **≥ 3 fontes independentes → `VALIDADO (Alta Confiança)`**; baseline NSRL descarta falsos positivos. | Veredito de consenso + tags agregadas + telemetria |
| **03 · Campanha & RSS** | `core/case3_campaign.py` | Feeds RSS públicos de CTI via `feedparser` cruzados com tags/famílias da comunidade e base de campanhas ativas. | Atribuição de campanha + referências oficiais |
| **04 · Lab Hex/ASCII** | `core/case4_hex_lab.py` | Download de `.zip` (`infected`) via MalwareBazaar ou upload local lido exclusivamente em RAM (`pyzipper` + `io.BytesIO`, limite 8 MB). | Viewer Hex + ASCII com destaque de URLs, C2s, Shell/AppleScript e persistência |
| **05 · MITRE & SOC** | `core/case5_soc_outputs.py` | Mapeamento automático para **MITRE ATT&CK** e **MITRE D3FEND** a partir das evidências observadas. | Exportação imediata em **`.yar`**, **`.spl`** e **`.json`** |

---

## 🔒 Garantias de Segurança (Análise Estática)

- **Zero escrita em disco:** arquivos baixados do MalwareBazaar ou enviados via upload são processados exclusivamente em memória RAM (`io.BytesIO` / `bytes`).
- **Zero execução:** nenhuma chamada a `subprocess`, `os.system` ou `exec` sobre artefatos analisados.
- **Proteção contra Zip Bombs:** limite rígido de descompressão em memória (`MAX_DECOMPRESSED_BYTES = 8 MB`).
- **Chaves de Sessão Efêmeras:** chaves opcionais inseridas na barra lateral permanecem apenas na memória da sessão do navegador.

---

## 📁 Estrutura do Projeto

```text
├── app.py                          # Interface AegisTIP (Landing Page animada + Workbench 5 Cases)
├── assets/                         # Ilustrações dark-glassmorphism otimizadas (WebP/JPEG)
├── requirements.txt                # Dependências Python
├── render.yaml                     # Blueprint para deploy 1-clique no Render.com
├── .streamlit/
│   ├── config.toml                 # Tema escuro Obsidian/Cyan
│   └── secrets.toml.example        # Modelo de chaves (VT, abuse.ch, OTX)
├── core/
│   ├── config.py                   # Leitura de st.secrets, sessão e .env
│   ├── demo_data.py                # Showcase real (Phexia macOS) + buffer sintético seguro
│   ├── case1_ioc.py                # Classificador Regex + Defang + Entropia
│   ├── case2_consensus.py          # Motor paralelo de consenso (>= 3) + fontes zero-key
│   ├── case3_campaign.py           # Correlacionador RSS + Campanhas CTI
│   ├── case4_hex_lab.py            # MalwareBazaar + Upload em RAM + Viewer Hex/ASCII
│   └── case5_soc_outputs.py        # MITRE ATT&CK/D3FEND + Geradores YARA / SPL / JSON
└── tests/
    └── test_pipeline.py            # Testes automatizados ponta a ponta (pytest + AppTest)
```

---

## 🚀 Deploy em Produção (HTTPS Público)

### Streamlit Community Cloud
1. Acesse [share.streamlit.io](https://share.streamlit.io/) e conecte este repositório (`main`, arquivo principal `app.py`).
2. Em **Settings → Secrets**, configure opcionalmente suas chaves gratuitas (veja `.streamlit/secrets.toml.example`):
   ```toml
   VT_API_KEY = "sua_chave_virustotal"
   ABUSECH_AUTH_KEY = "sua_chave_gratuita_auth_abuse_ch"
   OTX_API_KEY = "sua_chave_otx_opcional"
   HTTP_TIMEOUT_SECONDS = "12"
   ```
3. Clique em **Deploy!**.

### Execução Local & Testes
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest
pytest -v
streamlit run app.py
```
