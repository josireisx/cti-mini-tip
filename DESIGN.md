# Design System — Josi Analyzer Malware Web

Auditado segundo **Impeccable** (`SKILL.md`, `craft-floor.md`, `typeset.md`, `animate.md`, `delight.md`, `polish.md`) com identidade inspirada nas nuances e interatividade do **Mercado Livre (Andes)**.

## Cena Física & Modo
- **Modo:** Operate + Persuade (diurno/escritório, contraste alto sobre fundo claro quente), reservando superfície escura de alto contraste exclusivamente para o visualizador técnico **Hex/ASCII** e blocos de código.

## Paleta em OKLCH (zero `#000` e zero `#fff` puros)
- **Amarelo Assinatura:** `oklch(92.2% 0.192 98.5)`
- **Azul Ação:** `oklch(57.5% 0.198 256.5)`
- **Azul Marinho Institucional:** `oklch(27.5% 0.092 268.0)`
- **Canvas Quente:** `oklch(96.0% 0.008 92.0)`
- **Superfície Alabastro:** `oklch(99.2% 0.004 95.0)`
- **Tinta Principal:** `oklch(23.5% 0.026 265.0)`
- **Verde Confiança (Validado ≥ 3):** `oklch(46.5% 0.152 152.0)`
- **Terminal Forense (Hex/ASCII):** `oklch(17.5% 0.024 264.0)`

## Tipografia (`typeset.md`)
- **Interface & Títulos:** `Plus Jakarta Sans` — escala fixa por papel (`--role-display: 2.2rem`, `--role-section: 1.32rem`, `--role-heading: 1.1rem`, `--role-body: 0.98rem`, `--role-meta: 0.875rem`, `--role-caption: 0.785rem`), medida de leitura `45–75ch`, numerais tabulares (`tabular-nums`).
- **Dados Técnicos, Hashes & Código:** `JetBrains Mono` (restrito a IOCs, Hex/ASCII e blocos YARA/SPL/JSON; nunca usado como adorno de interface).

## Refinamento Andes (`critique` + `distill`)
- **Top bar plana full-bleed** em amarelo Mercado Livre (`border-radius: 0`, borda inferior `1px`, sem ícone monograma genérico).
- **Zero pílulas pastel redundantes:** status exibido com ponto discreto + texto simples.
- **Faixa compacta horizontal de metadados:** 5 colunas separadas por divisores verticais `1px` sem caixas empilhadas.
- **Botão primário plano sólido:** `#3483FA` (hover `#2968C8`), sem degradês.
- **Renderização HTML/SVG 100% via `st.html()`:** elimina qualquer risco de bloco de código indentado no Markdown.

## Momento Autoral de Movimento (`animate.md` & `delight.md`)
- **Caminhão Amarelo de Entrega (SVG autoral):** percorre as 4 etapas reais do pipeline (*Coletando IOC → Consultando Comunidade → Inspecionando Artefato → Em rota de entrega*) sem atrasos artificiais e, ao finalizar, estaciona entregando o dossiê lacrado com transição suave para os resultados (respeitando `prefers-reduced-motion`).
