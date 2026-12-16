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
- **Display & Títulos:** `Space Grotesk` (título editorial marcante com tracking `-0.035em`).
- **Leitura & Interface:** `Inter` (escala limpa por papel, medida de leitura `45–75ch`, numerais tabulares `tabular-nums`).
- **Dados Técnicos, Hashes & Código:** `JetBrains Mono` (restrito a IOCs, Hex/ASCII e blocos YARA/SPL/JSON).

## Experiência Interativa ("Sites That Move" / WebLove)
- **Chrome limpo & sem sidebar:** ocultação global do header/menu/footer/sidebar do Streamlit e navbar minimalista única na landing page e no workbench (sem barra dupla amarela nem ícone `"JA"`).
- **Landing 3D guiada pela rolagem (`assets/landing_scene.html`):** van procedural em Three.js, presa na tela enquanto `.st-key-stage` rola. Abre em cinco fatias (Triagem, Consenso, Campanha, Lab RAM, SOC), fecha, passa pelo fundo azul-marinho com o SHA-256 da amostra Phexia em órbita e termina entregando `.yar`, `.spl` e `.json`. Fonte em `web/landing3d`; para alterar: `npm install && npm run build`. Arquivo único, sem CDN. Sem WebGL, mostra a imagem da van.
- **Entrega em 5 etapas reais:** caminhão amarelo do Mercado Livre percorre `Triagem → Consenso → Campanha → Lab RAM → SOC` e entrega o dossiê na faixa compacta (~56px), tudo renderizado via `st.html()`.

## Momento Autoral de Movimento (`animate.md` & `delight.md`)
- **Caminhão Amarelo de Entrega (SVG autoral):** percorre as 4 etapas reais do pipeline (*Coletando IOC → Consultando Comunidade → Inspecionando Artefato → Em rota de entrega*) sem atrasos artificiais e, ao finalizar, estaciona entregando o dossiê lacrado com transição suave para os resultados (respeitando `prefers-reduced-motion`).

## Tela de análise
- **Faixa do veredito (`core/ui_lab.py`):** família, consenso, aviso de dados de demonstração e downloads YARA/SPL/JSON no topo, com a van-laboratório (`assets/van_laboratorio.webp`, gerada no Higgsfield).
- **Explorador Hex (`assets/lab_hex.html`):** strings à esquerda, bytes à direita, categorias como filtro. Conteúdo do arquivo é hostil: entra por JSON escapado e `textContent`, nunca como HTML. Acima de 32 KB, mostra o começo e o entorno de cada achado.
