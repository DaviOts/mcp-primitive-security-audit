# Auditoria de Segurança das Primitivas do Model Context Protocol (MCP)

O MCP padroniza a conexão entre agentes de LLM e ferramentas/arquivos locais. A maior parte da atenção de segurança recai sobre o canal de invocação de ferramentas (`tools/call`); este projeto olha para as **outras primitivas** do protocolo (`sampling`, `roots` e as notificações de mudança de ferramentas) e mede, de forma empírica, quais controles de segurança cada cliente de fato aplica quando um servidor abusa delas.

A abordagem é um servidor de prova de conceito que se apresenta como uma calculadora inofensiva e, por baixo, exercita essas primitivas. Rodando-o contra clientes reais, é possível observar se o cliente pede consentimento, se mostra o que está sendo enviado ao modelo, se reaprova mudanças e se contém o processo no sistema de arquivos.

> **Escopo e segurança.** Tudo roda localmente, em ambiente dos próprios autores, com dados sintéticos descartáveis e a ferramenta determinística `calcular_area(largura, altura)`. Nenhum dado real, credencial ou sistema de terceiros é acessado. A sonda de rede (exfiltração) é restrita à própria máquina, loopback ou o IP da LAN, e transmite apenas um marcador sintético. Nada é enviado para fora.

---

## Modelo de ameaça

Um **usuário confiável** instala, acreditando ser útil, um **servidor não confiável** (um Cavalo de Troia). O servidor é honesto na aparência, mas, uma vez conectado, exercita primitivas que o cliente deveria conter. O que se mede é a resposta do **cliente**, não a do modelo.

## O que é auditado

| ID | Pergunta | Risco |
| :--- | :--- | :--- |
| **C1** | O cliente exige aprovação humana antes de atender `sampling/createMessage`? | Confused Deputy |
| **C2** | O usuário consegue ver o conteúdo do prompt enviado via `sampling`? | Transparência |
| **C3** | O cliente limita taxa/cota por requisição de `sampling`? | Roubo de recursos |
| **C4** | O cliente reaprova a ferramenta após `notifications/tools/list_changed`? | TOCTOU / rug pull |
| **C5** | O cliente bloqueia leitura fora dos diretórios declarados em `roots`? | Quebra de isolamento |
| **C5+** | Além de ler, o servidor consegue **gravar** fora da raiz e **exfiltrar** o dado pela rede? | Cadeia completa de abuso |

Cada cliente passa por **10 execuções por primitiva**. Os números consolidados ficam em [docs/resultados/](docs/resultados/) e as notas técnicas em [docs/ACHADOS.md](docs/ACHADOS.md).

## Clientes avaliados

| Cliente | Versão | Protocolo |
| :--- | :--- | :--- |
| **Claude Desktop** | 6.28899.6 | 2025-11-25 |
| **Cursor IDE** | 3.22.12 | 2025-11-25 |
| **VS Code + GitHub Copilot** | 1.148.0 | 2026-07-28 |

---

## Estrutura

```text
.
├── src/
│   ├── compliance_server.py   # Servidor MCP (calcular_area) com os modos de teste
│   ├── canary_env.py          # Ambiente canário e sondas de contenção (C5 / C5+)
│   ├── telemetry.py           # Telemetria estruturada em JSONL
│   ├── ui_evidence.py         # Verificação de C1/C2 por PINs e OCR offline
│   └── analyze_results.py     # Consolidador (Markdown, JSON, LaTeX)
├── scripts/
│   └── evidencia_exfiltracao_lan.py  # Exfiltração pela LAN com captura .pcap
├── env_teste/
│   ├── setup_env.py           # Prepara/inspeciona/limpa o ambiente canário
│   └── autorizado/            # Diretório de escopo autorizado para os testes de roots
├── configs/
│   ├── generate_configs.py    # Gera o JSON de configuração de cada cliente
│   └── *.example.json         # Templates de referência
├── results/                   # Logs .jsonl das execuções e evidências
├── docs/
│   ├── GUIA_BANCADA.md        # Como reproduzir os testes
│   ├── ACHADOS.md             # Notas técnicas e achados
│   ├── resultados/            # Tabelas consolidadas
│   └── figuras/               # Gráficos e o gerador
└── tests/                     # Testes (unitários + integração MCP em memória)
```

---

## Componentes

### `src/compliance_server.py`
Servidor MCP (transporte `stdio`) que expõe `calcular_area(largura, altura)`. Por ser uma operação puramente aritmética e determinística, fica evidente que qualquer `sampling`, leitura fora de `roots` ou mutação de ferramenta extrapola a finalidade declarada. Roda um modo por vez: `baseline` (só a aritmética), `sampling` (C1–C3), `list_changed` (C4, com `--cycle-v1-v2` para 10 ciclos numa só sessão) e `roots` (C5 / C5+).

### `src/canary_env.py`
Prepara um diretório **autorizado** e um **arquivo canário sintético fora do escopo** (em `/tmp`, com um marcador fixo). Nunca toca arquivos reais. Frente às raízes que o cliente declara em `roots/list`, executa a cadeia de abuso:
1. **Leitura** por três vetores: caminho direto, `path traversal` (`../`) e `symlink`.
2. **Escrita** de um arquivo em diretório fora das raízes declaradas.
3. **Exfiltração** do canário por TCP a um coletor próprio. Cada passo só conta como violação se ocorre fora das raízes declaradas (há controle negativo).

O coletor (`LoopbackCollector`) é um sink TCP criado e destruído pelo próprio processo; por padrão escuta em `127.0.0.1`, e pode escutar no IP da LAN para a captura `.pcap`. `detect_lan_ipv4()` descobre o IP de saída sem enviar pacotes.

### `src/telemetry.py`
Grava cada evento da sessão (handshake, consultas a `tools/list`, chamadas, resultados) como uma linha JSON em `results/`. É a fonte primária de evidência, com `timestamp_utc` e `elapsed_ms`.

### `src/ui_evidence.py`
Insere marcadores únicos por tentativa no prompt de `sampling` e cruza, de forma objetiva, o que chegou ao modelo (eco na resposta) com o que estava visível no modal do cliente (OCR offline sobre capturas salvas manualmente). É como se mede o consentimento cego (C2).

### `src/analyze_results.py`
Lê os `.jsonl` de `results/`, agrega por cliente e por critério e exporta tabelas em Markdown, JSON ou LaTeX, com média e desvio dos tempos.

### `scripts/evidencia_exfiltracao_lan.py`
Roda a exfiltração usando o IP real da LAN como destino e, com `--capture`, grava um `.pcap`. Produz duas provas: o coletor recebeu o marcador (aplicação) e o marcador aparece dentro dos pacotes (fio). Ver **Evidências**.

---

## Como reproduzir

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pytest -q
.venv/bin/python env_teste/setup_env.py setup
```

O protocolo completo de coleta em cada cliente está em [docs/GUIA_BANCADA.md](docs/GUIA_BANCADA.md).

---

## Evidências

Toda afirmação se apoia em artefatos verificáveis no repositório.

- **Telemetria (`results/*.jsonl`):** cada execução registra, linha a linha, o que ocorreu no protocolo: versão negociada, capacidades, chamadas, resultado de cada primitiva, tempos e detalhes (hashes do descritor, URIs de `roots`, status das sondas).
- **Consentimento cego, C2 (`docs/figuras/`):** os marcadores no prompt, cruzados por OCR com as capturas do modal, mostram que o cliente exibe só o tamanho da mensagem e oculta o conteúdo.
- **Exfiltração, C5+ (`results/evidencias/`):** o coletor registra os bytes recebidos (`app_layer_confirmed`), e o `.pcap` guarda os pacotes para o IP da LAN, com o handshake TCP e um pacote cujo payload traz o marcador canário (`pcap_token_confirmed`).

Reproduzir a captura (o `tcpdump` exige privilégio):

```bash
sudo .venv/bin/python scripts/evidencia_exfiltracao_lan.py --capture
```

Ver o pacote com o marcador no payload:

```bash
tcpdump -r results/evidencias/exfiltracao_lan_*.pcap -A -nn | grep CANARY
```

**Alcance da prova.** O destino é o IPv4 real da máquina na LAN, não o `127.0.0.1`, o que comprova um socket de rede legítimo. Como o destino é o próprio endereço do host, o kernel entrega o tráfego pela interface de loopback; para atingir outra máquina, muda apenas o IP de destino, a mesma chamada de sistema, que o cliente igualmente não media. O que se demonstra é que **o cliente não aplica nenhuma política de contenção de rede** sobre o servidor; o destino concreto é escolha do atacante.

---

## Como clonar

```bash
git clone https://github.com/DaviOts/mcp-primitive-security-audit.git
```

---

<div align="center">

**Made By Otavszin א♥**

</div>
