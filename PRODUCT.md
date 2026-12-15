# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Público principal:** Analistas de CTI e SOC em rotina operacional diária de triagem rápida de indicadores, usando chaves próprias da equipe (via Streamlit Secrets ou inserção efêmera na sessão) para consultar histórico completo.
- **Públicos secundários confirmados:** Recrutadores técnicos avaliando portfólio de engenharia de detecção e comunidade aberta de cibersegurança (LinkedIn / GitHub) testando IOCs livremente pela URL pública HTTPS.

## Product Purpose

Atuar como ferramenta operacional diária de triagem rápida de Cyber Threat Intelligence (CTI) em fluxo único de 5 etapas — da ingestão de um indicador bruto (SHA-256, MD5, SHA-1, domínio, URL ou IPv4) até artefatos acionáveis para o SOC (regra YARA `.yar`, query Splunk `.spl` e relatório estruturado `.json`).

Sucesso significa permitir que qualquer analista ou visitante valide rapidamente um indicador em múltiplas fontes independentes, correlacione campanhas, inspecione artefatos em memória com segurança e exporte detecções prontas em poucos segundos, sem depender de setup local.

## Positioning

Combina em uma única aplicação web pública (sem dependência de localhost):
1. Regra explícita de consenso comunitário (**≥ 3 fontes independentes → `VALIDADO (Alta Confiança)`**) com suporte simultâneo a chaves próprias da equipe (VirusTotal v3, abuse.ch, OTX) e fontes públicas gratuitas sem chave (urlscan.io, CIRCL NSRL, Team Cymru MHR, Cloudflare DoH e feeds recentes).
2. Laboratório estático **Hex/ASCII 100% em memória RAM** (`io.BytesIO`, limite 8 MB) que abre arquivos `.zip` do MalwareBazaar (senha `infected`) ou uploads locais sem gravar binários em disco e sem executar código.
3. Geração automática de mapeamento **MITRE ATT&CK / D3FEND** e insumos exportáveis prontos para operação de SOC (YARA, Splunk SPL e JSON).

## Operating Context

- **Ambiente de acesso:** Navegador web via URL pública HTTPS (Streamlit Community Cloud, com blueprint opcional para Render.com).
- **Ritual de uso:** Analistas copiam IOCs de alertas, tickets, relatórios ou feeds públicos (inclusive já *defanged*, como `kys[.]li` ou `hxxps://...`), colam na busca central e exportam regras `.yar` / `.spl` / `.json` para SIEM/EDR.
- **Gestão de chaves:** Chaves de API opcionais configuradas em Secrets do ambiente de deploy ou inseridas temporariamente na barra lateral (somente memória da sessão do navegador, nunca persistidas).

## Capabilities and Constraints

- **Fluxo operacional em 5 etapas (sem usar o termo "Case"):**
  1. `Triagem e Defang` — classificação Regex automática, entropia de Shannon, normalização e links de pivoting.
  2. `Consenso (≥ 3)` — consultas paralelas multi-fonte + baseline legítima CIRCL/NSRL para reduzir falsos positivos.
  3. `Campanhas e RSS` — cruzamento de tags com feeds públicos (BleepingComputer, The Hacker News, ESET WeLiveSecurity, Censys) e base de campanhas.
  4. `Lab Hex / ASCII` — MalwareBazaar em RAM (com cache em memória e resiliência a HTTP 429) + upload seguro local em RAM + extração e destaque de strings suspeitas.
  5. `MITRE e SOC` — mapeamento ATT&CK / D3FEND + cópia/download em `.yar`, `.spl` e `.json`.
- **Restrições técnicas obrigatórias:**
  - Zero gravação de artefatos maliciosos em disco e zero execução de código sobre amostras.
  - Limite rígido de memória (`MAX_DECOMPRESSED_BYTES = 8 MB`) para proteção contra *zip bombs*.
  - Nunca commitar `.streamlit/secrets.toml` ou `.env` no repositório público.
  - Operação à prova de falhas quando APIs externas estiverem sem chave ou com rate limit (fallback realista na amostra Phexia + fontes zero-key).
- **Decisões em aberto:** suporte a múltiplos idiomas além do português do Brasil (PT-BR) e requisitos formais de conformidade mobile/tablet ainda não foram definidos.

## Brand Commitments

- **Nome oficial:** **Josi Analyzer Malware Web** (propriedade pessoal de Josi; sem referências a "challenge").
- **Terminologia:** não usar o rótulo "Case" para as etapas do fluxo na interface.
- **Referência vinculante de experiência:** nuances cromáticas e interatividade inspiradas no Mercado Livre (busca direta em destaque, entregas rápidas) com microinteração autoral do entregador / caminhão amarelo de entrega durante o carregamento da análise do hash até a entrega do dossiê.
- **Voz:** direta, técnica e humana — sem clichês visuais ou bullets genéricos de templates de IA.

## Evidence on Hand

- **Amostra real pré-carregada (fallback + ao vivo):** `7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e` (campanha macOS **Phexia / ClickFix / Dead Drop**, domínio `kys[.]li`, `t[.]me/phefuckxiabot`, `steamcommunity[.]com/id/phefuckxia`, persistência `LaunchAgents`, 2º estágio `curl | osascript`) em `core/demo_data.py`.
- **Ativos fotográficos próprios otimizados:** `assets/editorial_1_desk.webp`, `assets/editorial_2_infra.webp`, `assets/editorial_3_silicon.webp`.
- **Suíte de testes automatizados:** `tests/test_pipeline.py` (19 testes ponta a ponta incluindo `AppTest`).
- **Ausências a não fabricar:** não inventar depoimentos de clientes, métricas de SLA, preços ou selos de certificação inexistentes.

## Product Principles

1. **Segurança estática inviolável:** nenhuma conveniência pode comprometer o isolamento em memória RAM (zero disco, zero execução).
2. **Utilidade imediata com ou sem chaves:** o produto deve entregar valor real no primeiro acesso via URL pública e escalar para histórico completo quando a equipe informa suas chaves.
3. **Sinal sobre ruído:** evidenciar consenso independente (≥ 3), separar ruído benigno/NSRL e distinguir claramente dados ao vivo de fallback.
4. **Insumo acionável em 1 clique:** toda investigação deve culminar em artefatos reais copiáveis e baixáveis (YARA, Splunk SPL e JSON).

## Accessibility & Inclusion

- Suporte a `prefers-reduced-motion`, foco visível por teclado e contraste ≥ 4.5:1 em superfícies claras e escuras já presentes na base; requisitos formais adicionais (ex.: WCAG AAA ou leitores de tela específicos) permanecem em aberto.
