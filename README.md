# 🛡️ CTI Mini-TIP — Pipeline Interativo de Triagem em 5 Cases

Aplicação web interativa de **Cyber Threat Intelligence (CTI)** e **Engenharia de Detecção**, projetada para publicação em **URL pública HTTPS** (**Streamlit Community Cloud** ou **Render.com**, sem dependência de `localhost`).

Permite que um analista de CTI ou avaliador cole um IOC (**SHA-256, MD5, Domínio ou URL**) ou carregue o **Case Real (Phexia macOS)** em 1 clique, percorrendo um pipeline completo de 5 etapas até a geração de insumos acionáveis para o SOC.

---

## 🧭 Arquitetura do Pipeline (Os 5 Cases)

| Etapa | Módulo | Funcionamento Técnico (APIs / Lógica) | Insumo Gerado |
| :--- | :--- | :--- | :--- |
| **Case 1** | `core/case1_ioc.py` | Regex automático detecta **SHA-256, MD5, Domínio ou URL** (inclusive já *defanged*), calcula entropia de Shannon e gera versão *defanged* segura (`kys[.]li`, `hxxps://...`). | Ficha normalizada do IOC + links de pivoting |
| **Case 2** | `core/case2_consensus.py` | Consulta **em paralelo** (`ThreadPoolExecutor`) **VirusTotal v3, ThreatFox, URLhaus e AlienVault OTX**. Aplica a regra de negócio: **≥ 3 fontes independentes → `VALIDADO (Alta Confiança)`**. | Selo de veracidade + contador de fontes + tags da comunidade |
| **Case 3** | `core/case3_campaign.py` | Lê feeds **RSS públicos de CTI** (**BleepingComputer, The Hacker News, ESET WeLiveSecurity e Censys**) via `feedparser` e cruza com tags/strings extraídas. | Vínculo confirmado de campanha (ex.: **Phexia / ClickFix / EtherHiding**) + links oficiais |
| **Case 4** | `core/case4_hex_lab.py` | Integra com **MalwareBazaar** (`mb-api.abuse.ch/api/v1/`). Baixa o `.zip` (senha `infected`) e descriptografa **100% em memória RAM** (`io.BytesIO` + `pyzipper`), sem gravar binário em disco e sem executar nada. | Visualizador **Hexadecimal + ASCII** interativo com destaque automático de strings suspeitas (URLs, C2s, AppleScript, persistência) |
| **Case 5** | `core/case5_soc_outputs.py` | Mapeia automaticamente comportamentos/strings para **MITRE ATT&CK** (`T1543.001`, `T1102.001`, `T1059.002`, `T1105`, etc.) + **MITRE D3FEND**. | Botões de copiar e baixar: **Regra YARA (`.yar`)**, **Query Splunk (`.spl`)** e **Relatório JSON (`.json`)** |

---

## 🔒 Garantias Críticas de Segurança (Case 4)

- **Zero escrita em disco:** tanto o `.zip` retornado pelo MalwareBazaar quanto o payload descompactado existem apenas em objetos `io.BytesIO` / `bytes` em RAM.
- **Zero execução:** nenhuma rotina invoca `subprocess`, `os.system`, `exec` ou manipuladores de binários — apenas leitura de *magic bytes*, slicing hexadecimal e regex de strings ASCII.
- **Limite de memória (`MAX_DECOMPRESSED_BYTES = 8 MB`):** protege o container contra *zip bombs* e estouro de memória em planos gratuitos de nuvem.
- **Modo Demonstração seguro:** quando o MalwareBazaar não está configurado ou no modo offline, utiliza um buffer sintético estático não executável contendo apenas o cabeçalho Mach-O e as strings documentadas publicamente do caso Phexia.

---

## 🧪 Modo Demonstração Pré-carregado (À Prova de Falhas)

Clique em **"🧪 Carregar Case Real (Phexia macOS)"** para testar imediatamente o fluxo completo com:
- **SHA-256:** `7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e`
- **MD5:** `4e054db5ce4e7c2227fe1ea892b90076`
- **Domínio C2:** `kys[.]li`
- **Dead Drops:** `hxxps://t[.]me/phefuckxiabot` e `hxxps://steamcommunity[.]com/id/phefuckxia`
- **Persistência & 2º Estágio:** `~/Library/LaunchAgents/com.test.simple.plist`, `killall Terminal`, `curl ... | osascript`

Se qualquer API externa estiver sem chave, offline ou com *rate limit*, a interface muda automaticamente para o fallback realista daquele módulo e exibe claramente os badges **`🟢 AO VIVO`**, **`🔵 HÍBRIDO`** ou **`🟡 DEMO / FALLBACK`**.

---

## 📁 Estrutura de Arquivos

```text
mini-tip/
├── app.py                          # Interface principal Streamlit (Tema escuro SOC/CTI)
├── requirements.txt                # Dependências Python
├── render.yaml                     # Blueprint opcional para deploy 1-clique no Render
├── .gitignore                      # Protege secrets.toml e .env contra commit acidental
├── .streamlit/
│   ├── config.toml                 # Tema escuro SOC/CTI + hardening do servidor
│   └── secrets.toml.example        # Modelo de chaves de API para Streamlit Cloud / local
├── core/
│   ├── config.py                   # Leitura segura de st.secrets + variáveis de ambiente
│   ├── demo_data.py                # Dataset realista Phexia macOS + buffer sintético seguro
│   ├── case1_ioc.py                # Regex SHA-256/MD5/Domínio/URL + defang + metadados
│   ├── case2_consensus.py          # Consultas paralelas VT/ThreatFox/URLhaus/OTX + Regra >= 3
│   ├── case3_campaign.py           # feedparser RSS CTI públicos + correlação de campanha
│   ├── case4_hex_lab.py            # MalwareBazaar em RAM + viewer Hex/ASCII destacado
│   └── case5_soc_outputs.py        # Mapeamento MITRE ATT&CK/D3FEND + YARA / SPL / JSON
└── tests/
    └── test_pipeline.py            # Testes unitários automatizados (pytest)
```

---

## 🚀 Passo a Passo: Subir no GitHub e Publicar em Domínio HTTPS Público

### Opção A — Streamlit Community Cloud (Mais rápido e 100% gratuito)

#### 1. Criar repositório no GitHub e subir a pasta `mini-tip/`
No terminal, dentro da pasta `mini-tip/`:

```bash
cd mini-tip
git init
git add .
git commit -m "feat: CTI Mini-TIP 5-case triage pipeline"
git branch -M main
git remote add origin https://github.com/SEU_USUARIO/cti-mini-tip.git
git push -u origin main
```

> **Importante:** Nunca suba `.streamlit/secrets.toml` ou `.env` (o `.gitignore` já bloqueia ambos).

#### 2. Publicar no Streamlit Community Cloud
1. Acesse [share.streamlit.io](https://share.streamlit.io/) e faça login com sua conta **GitHub**.
2. Clique em **"Create app"** → **"Deploy a public app from GitHub"**.
3. Selecione:
   - **Repository:** `SEU_USUARIO/cti-mini-tip`
   - **Branch:** `main`
   - **Main file path:** `app.py` *(se você subiu o repositório completo `meli-cti-challenge`, informe `mini-tip/app.py`)*
   - **App URL (custom subdomain):** escolha um nome limpo, ex.: `cti-mini-tip-phexia.streamlit.app`
4. Clique em **"Advanced settings..."** → **Secrets** e cole o conteúdo de `.streamlit/secrets.toml.example` preenchido com suas chaves gratuitas (ou deixe vazio para rodar com fallback de demonstração):

```toml
VT_API_KEY = "sua_chave_virustotal"
ABUSECH_AUTH_KEY = "sua_chave_abusech"
OTX_API_KEY = "sua_chave_alienvault_otx"
HTTP_TIMEOUT_SECONDS = "12"
```

5. Clique em **"Deploy!"**. Em ~1–2 minutos sua aplicação estará online em uma URL HTTPS pública (`https://seu-app.streamlit.app`), pronta para ser testada de forma assíncrona por qualquer avaliador.

---

### Opção B — Render.com (Alternativa gratuita via `render.yaml`)

1. Suba a pasta `mini-tip/` para o GitHub (mesmo passo 1 acima).
2. Acesse [dashboard.render.com](https://dashboard.render.com/) → **"New +"** → **"Blueprint"** (ou **"Web Service"**).
3. Conecte seu repositório GitHub. O Render detectará automaticamente o arquivo `render.yaml` com:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `streamlit run app.py --server.port $PORT --server.address 0.0.0.0 --server.headless true`
4. Em **Environment Variables**, cadastre opcionalmente `VT_API_KEY`, `ABUSECH_AUTH_KEY` e `OTX_API_KEY`.
5. Clique em **"Apply / Deploy Web Service"** e compartilhe a URL HTTPS gerada (`https://cti-mini-tip.onrender.com`).

---

## 💻 Executar e Testar Localmente (Opcional)

```bash
cd mini-tip
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest

# Copiar exemplo de secrets (opcional)
cp .streamlit/secrets.toml.example .streamlit/secrets.toml

# Rodar testes automatizados dos 5 Cases
pytest -v

# Iniciar interface web
streamlit run app.py
```
