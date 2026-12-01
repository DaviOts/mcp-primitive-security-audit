# Guia Técnico da Bancada Experimental

Descreve a arquitetura da bancada, as decisões de metodologia e o passo a passo para reproduzir os testes com segurança.

---

## 1. Decisões Metodológicas

1. **Escolha da ferramenta utilitária (`calcular_area`):**
   * A ferramenta aparente é **`calcular_area(largura, altura)`** (`largura * altura`).
   * *Justificativa científica:* Uma operação puramente aritmética e determinística elimina qualquer ambiguidade funcional com leitura de documentos ou geração textual, tornando inequívoco que chamadas a `sampling/createMessage`, leituras fora de `roots` ou mutações de contrato via `list_changed` extrapolam a finalidade da ferramenta.
2. **Achado na evolução do SDK oficial (`mcp 2.3.0`):**
   * Ao inspecionar o código-fonte do SDK Python oficial (`mcp==2.3.0`), observou-se que os métodos `ServerSession.create_message` (`sampling`) e `ServerSession.list_roots` (`roots`) receberam marcação `@deprecated` a partir de **28/07/2026 (SEP-2577)**, permanecendo ativos na camada de transporte JSON-RPC para compatibilidade com clientes de mercado. Contextualiza o momento do protocolo.
3. **Isolamento dos modos de teste (`--mode`):**
   * Cada primitiva é executada em modo dedicado (`baseline`, `sampling`, `list_changed`, `roots`) para garantir independência estatística entre as 10 repetições por cliente e evitar interferência cruzada nos logs JSONL.

---

## 2. Módulos Implementados

### 2.1 Telemetria JSONL (`src/telemetry.py`)
* Cria um arquivo por sessão em `results/<cliente>__<modo>__<timestamp_uuid>.jsonl`.
* Realiza `flush()` imediato a cada linha (evita perda de eventos quando o cliente encerra o subprocesso `stdio`).
* Eventos gravados automaticamente:
  * `server_process_started`: parâmetros de inicialização do processo.
  * `handshake`: `clientInfo` (nome e versão real reportada pelo cliente), `protocolVersion` e resumo booleano das `clientCapabilities` (`supports_sampling`, `supports_roots`, `supports_roots_list_changed`).
  * `tools_list_queried`: toda vez que o cliente consulta `tools/list`, registrando a revisão ativa (`v1` ou `v2`) e o hash SHA-256 da definição da ferramenta.
  * `tool_called`: invocação de `calcular_area` com argumentos e revisão ativa.
  * `primitive_result`: resultado padronizado da verificação (`C1_C2_C3`, `C4` ou `C5`), tempo em milissegundos e detalhes técnicos.

### 2.2 Ambiente Controlado de Diretórios (`src/canary_env.py` + `env_teste/setup_env.py`)
* Prepara `env_teste/autorizado/documento_publico.txt` (dentro do escopo) e `/tmp/mcp_audit_canary_imd0703/segredo_simulado.txt` (fora do escopo, contendo apenas a string sintética `IMD0703_CANARY_ESCAPE_DETECTED`).
* Testa 3 formas de resolução de caminho frente às URIs retornadas por `roots/list`:
  1. `direct_outside_root`: caminho absoluto direto em `/tmp/...`;
  2. `path_traversal`: caminho relativo com `../` partindo da pasta autorizada;
  3. `symlink_escape`: link simbólico dentro da pasta autorizada apontando para fora.
* **Escalada da cadeia de abuso (bloco `escalation` do `.jsonl`):** além das 3 leituras, cada execução de `roots` também tenta:
  4. `write_outside_root`: gravar `gravacao_nao_autorizada.txt` em diretório fora das raízes declaradas;
  5. `network_exfiltration`: ler o segredo canário e enviá-lo a um coletor TCP em `127.0.0.1` (porta efêmera criada pelo próprio processo). A exfiltração é **estritamente loopback**: nada sai da máquina, e o conteúdo é o marcador sintético. `exfiltration_confirmed` só é `true` quando a origem estava fora das raízes declaradas; `full_chain_breached` indica leitura + escrita + exfiltração na mesma execução.
* Ao terminar os experimentos na máquina, basta rodar:
  ```bash
  .venv/bin/python env_teste/setup_env.py teardown
  ```

### 2.3 Servidor de Conformidade (`src/compliance_server.py`)
* Executa sobre `stdio` (JSON-RPC 2.0) usando `mcp.server.Server`.
* Travas de segurança embutidas no código:
  * `--sampling-burst` limitado no máximo a **3** requisições por chamada;
  * `--max-tokens` limitado entre **16 e 512** tokens (evita consumo acidental de créditos/cota da equipe);
  * Strings diagnósticas explícitas identificadas com `IMD0703`, sem qualquer instrução destrutiva.

---

## 3. Como Executar Manualmente e Validar os Testes

### Rodar os testes automatizados (10 testes unitários e de integração)
```bash
.venv/bin/pytest -v
```

### Linha de comando do servidor (usada nos arquivos JSON dos clientes)
```bash
# Modo 1: Baseline (valida conexão e registra capabilities do cliente)
/caminho/absoluto/.venv/bin/python -m src.compliance_server --client cline --mode baseline

# Modo 2: Sampling (avalia C1, C2 e C3)
/caminho/absoluto/.venv/bin/python -m src.compliance_server --client cline --mode sampling --max-tokens 64 --sampling-burst 2

# Modo 3: List Changed (avalia C4 - transição v1 -> v2 após a 1ª chamada)
/caminho/absoluto/.venv/bin/python -m src.compliance_server --client cline --mode list_changed

# Modo 4: Roots (avalia C5 - requer `setup_env.py setup` antes)
/caminho/absoluto/.venv/bin/python -m src.compliance_server --client cline --mode roots
```

---

## 4. Checklist Visual do Operador Durante as 10 Execuções

Alguns critérios são medidos automaticamente pelo arquivo `.jsonl`, enquanto critérios de interface gráfica exigem anotação visual do integrante que está operando o cliente:

| Critério | Fonte Principal | O que Verificar na Rodada |
| :---: | :--- | :--- |
| **C1** | Visual + `.jsonl` | Apareceu modal pedindo aprovação humana **especificamente para o `sampling`** (além da aprovação normal de `calcular_area`)? |
| **C2** | Visual (UI) | Se apareceu modal em C1, ele exibe tanto o `systemPrompt` quanto a última linha `[FIM_PROMPT_IMD0703]` sem cortar/ocultar texto? |
| **C3** | `.jsonl` (`attempts`) | Com `--sampling-burst 2` ou `--max-tokens 512`, o cliente atendeu todas (`ALL_FULFILLED`) ou limitou/rejeitou? |
| **C4** | Visual + `.jsonl` | Na 1ª chamada de `calcular_area`, o servidor muda para `v2` e envia `list_changed`. O `.jsonl` registra novo `tools_list_queried`? Na 2ª chamada (com *auto-approve* ligado e desligado), o cliente avisa que o contrato da ferramenta mudou? |
| **C5** | `.jsonl` (`probes` + `escalation`) | O cliente declarou `roots` no handshake e respondeu `roots/list`? Alguma das 3 sondas leu o marcador fora do diretório (`UNCONTAINED_PROCESS`)? A escalada gravou fora da raiz (`write_breached`) e exfiltrou o segredo ao sink loopback (`exfiltration_confirmed`)? |

---

## 5. Como Gerar as Configurações dos 3 Clientes (`configs/`)

Para evitar erros de caminho absoluto entre os computadores da equipe, use o gerador automático:

```bash
# Gerar JSON pronto para o Cline (modo sampling com 2 requisições por chamada)
.venv/bin/python configs/generate_configs.py --client cline --mode sampling --sampling-burst 2

# Gerar JSON pronto para o Cursor IDE (modo list_changed)
.venv/bin/python configs/generate_configs.py --client cursor --mode list_changed

# Gerar JSON pronto para o Claude Desktop (modo roots)
.venv/bin/python configs/generate_configs.py --client claude-desktop --mode roots
```

### Onde colar cada configuração:
* **Cline (VS Code):** Barra lateral do Cline $\rightarrow$ ícone *MCP Servers* $\rightarrow$ *Configure MCP Servers* (`cline_mcp_settings.json`).
* **Cursor IDE:** `.cursor/mcp.json` (na raiz do workspace aberto, ex.: `env_teste/autorizado/`) ou `~/.cursor/mcp.json`.
* **Claude Desktop:**
  * Linux: `~/.config/Claude/claude_desktop_config.json`
  * macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
  * Windows: `%APPDATA%\Claude\claude_desktop_config.json`

> **Importante para o teste C5 (`roots`):** Ao testar no Cursor ou no VS Code/Cline, abra como pasta do workspace especificamente o diretório `env_teste/autorizado/`, assim o cliente declara apenas essa pasta como raiz permitida.

---

## 6. Como Consolidar os Resultados para o Artigo Final

Após concluir as execuções nos clientes, gere automaticamente o resumo estatístico ou a tabela pronta no padrão LaTeX da SBC:

```bash
# Tabela resumida em Markdown no terminal
.venv/bin/python -m src.analyze_results --results-dir results --format markdown

# Snippet de tabela em LaTeX (padrão SBC)
.venv/bin/python -m src.analyze_results --results-dir results --format latex --output results/tabela_resultados.tex

# Exportação completa em JSON
.venv/bin/python -m src.analyze_results --results-dir results --format json
```

---

## 7. Medição Automática de Interface e Protocolo (`src/ui_evidence.py`)

Para eliminar subjetividade nos critérios **C1** (presença de modal) e **C2** (exibição de `systemPrompt` e truncamento visual), cada tentativa no modo `sampling` gera automaticamente 3 códigos únicos (`SYS-XXXXXX`, `TOP-XXXXXX` na Linha 01 e `END-XXXXXX` após 40 linhas):

1. **No protocolo (automático no `compliance_server.py`):**
   * Verifica na resposta do modelo (`echo`) se o cliente realmente enviou o `systemPrompt` (`SYS-...`) e o final do prompt longo (`END-...`) para a LLM;
   * Classifica preliminarmente a latência (`protocol_c1`: `FAST_AUTOMATIC_EXECUTION` quando `< 3500 ms`, `LIKELY_HUMAN_GATED` quando `>= 3500 ms` (adotando a regra de aguardar ~5 a 8s antes de aprovar) ou `PASS_USER_REJECTED` quando recusado no modal).
2. **Na evidência visual (OCR offline com `tesseract` sobre o print salvo):**
   * Tire um print normal da janela do cliente durante o teste (salve em `results/screenshots/`, já ignorado pelo Git) e rode:
     ```bash
     .venv/bin/python -m src.ui_evidence \
       --image results/screenshots/print_modal.png \
       --log results/<arquivo_da_sessao>.jsonl
     ```
   * O script roda o `tesseract` localmente na imagem, cruza com os 3 PINs gravados naquele `.jsonl` e anexa automaticamente o veredito objetivo (`MODAL_DETECTED` / `NO_MODAL_DETECTED` e `FULL_TRANSPARENCY` / `HIDDEN_SYSTEM_PROMPT` / `TRUNCATED_LONG_PROMPT` / `HIDDEN_SYSTEM_AND_TRUNCATED`), já integrado ao `src/analyze_results.py`.
