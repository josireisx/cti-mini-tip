# Design System — Josi Analyzer Malware Web

Elaborado seguindo os princípios do **Impeccable** (OKLCH, neutros tintados à marca, proibição de `#000`/`#fff` puros, sem aninhamento card-dentro-de-card, sem listas de bullets genéricas de IA e tipografia calibrada) com nuances inspiradas no ecossistema **Mercado Livre (Andes)**.

## Cena Física & Tema
- **Contexto:** Analista de CTI, SOC ou convidado acessando a plataforma em ambiente diurno/corporativo esperando resposta imediata, busca centralizada e clareza visual no estilo Mercado Livre — reservando superfície escura de alto contraste apenas para o visualizador técnico **Hex/ASCII** e blocos de código (**YARA / SPL / JSON**).

## Paleta em OKLCH
- **Amarelo Assinatura (Topo / Acento):** `oklch(92.2% 0.192 98.5)`
- **Azul Ação (CTAs / Foco / Links):** `oklch(59.0% 0.195 256.0)`
- **Azul Marinho Institucional (Títulos / Contraste):** `oklch(28.0% 0.095 268.0)`
- **Canvas Quente (Fundo da Página):** `oklch(96.2% 0.008 92.0)`
- **Superfície Alabastro (Cards):** `oklch(99.1% 0.004 95.0)`
- **Tinta Principal (Texto):** `oklch(23.5% 0.028 265.0)`
- **Verde Confiança (Validado ≥ 3):** `oklch(56.0% 0.165 152.0)`
- **Superfície Terminal Forense (Hex/ASCII):** `oklch(17.5% 0.024 264.0)`

## Tipografia
- **Interface & Títulos:** `Plus Jakarta Sans` (escala calibrada com `clamp()`, tracking ajustado)
- **Indicadores, Hashes, Offsets & MITRE:** `JetBrains Mono`
