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
- **Interface & Títulos:** `Figtree` — escala fixa por papel (`--role-display: 2.25rem`, `--role-section: 1.35rem`, `--role-heading: 1.125rem`, `--role-body: 1rem`, `--role-meta: 0.875rem`, `--role-caption: 0.785rem`), medida de leitura `45–75ch`, numerais tabulares (`tabular-nums`).
- **Dados Técnicos, Hashes & Código:** `IBM Plex Mono` (restrito a IOCs, Hex/ASCII e blocos YARA/SPL/JSON; nunca usado como adorno de interface).

## Momento Autoral de Movimento (`animate.md` & `delight.md`)
- **Caminhão Amarelo de Entrega (SVG autoral):** percorre as 4 etapas reais do pipeline (*Coletando IOC → Consultando Comunidade → Inspecionando Artefato → Em rota de entrega*) sem atrasos artificiais e, ao finalizar, estaciona entregando o dossiê lacrado com transição suave para os resultados (respeitando `prefers-reduced-motion`).
