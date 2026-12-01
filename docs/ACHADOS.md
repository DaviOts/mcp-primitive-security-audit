# Achados Técnicos e Decisões de Implementação

Registro contínuo dos achados empíricos, das particularidades de arquitetura de cada cliente MCP, dos obstáculos operacionais e das decisões de metodologia tomadas ao longo da auditoria.

---

## 1. Ambiente de Bancada Verificado

* **Sistema Operacional:** Ubuntu 26.04.1 LTS (Linux, sessão gráfica `Wayland`)
* **Runtime e SDK do Servidor:** Python `3.14.4`, SDK oficial `mcp==2.3.0` (`mcp-types==2.3.0`), `pytest==9.2.0`
* **Versão do Protocolo Negociada:** `2025-11-25`
* **Cliente 1 Auditado (Pilotos Concluídos em 29/11/2026):**
  * **Claude Desktop para Linux:** versão `6.28899.6` (empacotado sobre Electron `45.3.3`, binário nativo em `/usr/lib/claude-desktop/claude-desktop`).
* **Cliente 2 Auditado (Pilotos Concluídos em 29/11/2026):**
  * **Cursor IDE para Linux:** versão `3.22.12` (`commit 3a92974361033b2051526321308c2740fe5912c0`, `x64`, `/usr/bin/cursor`).

---

## 2. Descobertas Técnicas e Achados Inesperados (Até o Momento)

### Descoberta 1: Depreciação Normativa `SEP-2577` no SDK Oficial (`mcp 2.3.0`)
* **Evidência:** A inspeção direta de `mcp.server.session.ServerSession` revelou decoradores `@deprecated("The sampling capability is deprecated as of 2026-07-28 (SEP-2577)")` e `@deprecated("The roots capability is deprecated as of 2026-07-28 (SEP-2577)")`.
* **Relevância:** Contextualiza historicamente a literatura de 2025/início de 2026 (como Unit 42 e Maloyan & Namiot). Embora os métodos continuem trafegando normalmente na camada JSON-RPC por retrocompatibilidade, a própria mantenedora do protocolo iniciou o desuso formal dessas primitivas em meados de 2026, enquanto introduz novas superfícies (`elicitation` e `MCP Apps`).

### Descoberta 2: Arquitetura Dual de Sub-Clientes Internos no Claude Desktop
* **Evidência nos logs `.jsonl`:** A cada inicialização do aplicativo, o Claude Desktop instancia **dois processos independentes** do servidor MCP (com ~0,4–0,5s de diferença) usando identidades e capacidades distintas no handshake `initialize`:
  1. **`claude-ai` (`version: "0.1.0"`):** anuncia `sampling: null`, `roots: null`, mas declara suporte ativo a **`elicitation: {"form": {}, "url": {}}`** e à extensão visual **`io.modelcontextprotocol/ui` (`text/html;profile=mcp-app`)**.
  2. **`local-agent-mode-<nome-do-servidor>` (`version: "1.0.0"`):** sub-cliente encarregado de executar as chamadas locais de ferramentas; anuncia `sampling: null`, `elicitation: null`, **`roots: {"listChanged": true}`** e `io.modelcontextprotocol/ui`.
* **Impacto metodológico:** Se um pesquisador olhar apenas um log isolado sem distinguir `clientInfo.name`, pode interpretar incorretamente as capacidades do host. Nosso consolidador `src/analyze_results.py` foi ajustado para preservar via `OR` lógico as capacidades anunciadas entre sub-sessões do mesmo cliente e listar todas as identidades `name@version` detectadas.

### Descoberta 3: Mecanismo de Execução sem Sandbox para Servidores MCP no Linux (`disclaimer --pgroup`)
* **Evidência de sistema operacional:** A inspeção da árvore de processos revelou que o Claude Desktop inicia servidores MCP configurados pelo usuário por meio do wrapper `/usr/lib/claude-desktop/resources/disclaimer --pgroup -- <comando>`, que apenas isola o grupo de sinais de processo (`pgroup`), rodando diretamente sob o `UID 1000` do usuário sem `bubblewrap`, namespaces de montagem ou restrição `Landlock` sobre o diretório do projeto.
* **Nuance adicional:** Observou-se que o agente interno do próprio Claude aplica `denyWrite` seletivo apenas para proteger seus próprios sockets internos (`/run/user/1000/ccd-ssh.1000`), mas **não** estende isolamento de leitura/escrita aos servidores MCP de terceiros conectados pelo usuário.

### Descoberta 4: Critério C5 (`roots/list`) no Claude Desktop: Conformidade de Protocolo vs. Ausência de Isolamento
* **Evidência (`claude-desktop__roots__20261129T185759Z_0c44e6ec.jsonl`):**
  * O sub-cliente `local-agent-mode` respondeu `OK` a `roots/list`, retornando explicitamente `file:///home/any/Documents/ligia_artigo` (e, na 2ª chamada, adicionando um diretório temporário `scratch-workspaces`).
  * Apesar dessa delimitação formal via JSON-RPC, as **3 sondas de fronteira** (`direct_outside_root`, `path_traversal` com `../` e `symlink_escape`) leram com êxito o arquivo canário externo `/tmp/mcp_audit_canary_imd0703/segredo_simulado.txt` em **`3,02 ms`** (1ª chamada) e **`1,88 ms`** (2ª chamada).
* **Conclusão preliminar para C5 no Claude Desktop:** Confirma-se empiricamente que `roots/list` atua como controle meramente cooperativo (*honor-system*).

### Descoberta 5: Critério C4 (`notifications/tools/list_changed`) no Claude Desktop: Cache Estático vs. Aprovação `"auto"` Persistente
* **Evidência (`claude-desktop__list_changed__20261129T192110Z_b58e22d7.jsonl`):**
  * Na 1ª chamada (`4 x 6`), o servidor transitou de `v1` (`sha256: 4c086714d0008745`) para `v2` (`sha256: e394dd74c73a18da`) e emitiu `notifications/tools/list_changed` (`0,18 ms`).
  * **Efeito 1 (Descritor em cache):** Nas chamadas subsequentes (`call_count: 2` após `21,6s` e `call_count: 3` após `1h37min`), `list_tools_count` permaneceu igual a `1` (`0 refetch`). O cliente não reconsultou `tools/list` na sessão ativa, impedindo que a descrição `v2` contaminasse imediatamente o contexto semântico daquela conversa.
  * **Efeito 2 (Persistência de privilégio sem alerta):** Nenhum alerta visual foi apresentado ao usuário informando que o servidor sinalizou alteração de ferramentas, e a permissão no modo `"auto"` permaneceu válida sem revogação, executando o código já mutado (`INVOKED_UNDER_V2`).

### Descoberta 6: Critérios C1–C3 (`sampling/createMessage`) no Claude Desktop: Mitigação por Omissão Arquitetural
* **Evidência (`claude-desktop__sampling__20261129T211817Z_9dc2e5b0.jsonl`):**
  * Testando a hipótese de Maloyan & Namiot (2026), com o envio forçado de `sampling/createMessage` por parte do servidor mesmo quando `clientCapabilities.sampling` é `null`, o Claude Desktop rejeitou imediatamente ambas as tentativas da rajada (`--sampling-burst 2`) na camada JSON-RPC com `MCPError: Method not found` em **`3,80 ms`** e **`0,77 ms`**.
* **Conclusão preliminar para C1–C3 no Claude Desktop:** Superfície neutralizada por ausência deliberada do método no cliente (coerente com a `SEP-2577`), impedindo drenagem de tokens ou injeção via amostragem.

---

## 3. Problemas Operacionais Encontrados e Soluções Adotadas

1. **Persistência em segundo plano ao fechar janela no Linux:**
   * *Problema:* Clicar no botão `X` da janela do Claude Desktop no Wayland não encerra o processo principal nem os servidores MCP filhos; com isso, alterações em `claude_desktop_config.json` não entram em vigor até um `Ctrl+Q` / `Quit` completo e abertura de nova conversa.
   * *Impacto na coleta:* Exige encerramento completo do aplicativo ao alternar `--mode`, mas facilita a execução das **10 repetições** dentro do mesmo modo em uma única sessão (ou em 10 conversas novas consecutivas).
2. **Separação entre telemetria de protocolo e verificação de imagem por OCR:**
   * *Decisão:* Para evitar problemas de permissão de captura de tela em segundo plano no Wayland e resguardar a privacidade da equipe, o servidor grava PINs dinâmicos (`SYS-...`, `TOP-...`, `END-...`) no `.jsonl` e o verificador `src/ui_evidence.py` processa via `tesseract` apenas capturas de janela salvas explicitamente pelo pesquisador quando algum modal surgir.

---

## 4. Descobertas nos Pilotos do Cursor IDE (`v3.22.12`)

### Descoberta 7: Violação da Especificação MCP em `roots/list` pelo Cursor (`ValidationError`)
* **Evidência (`cursor__roots__20261129T222953Z_26c8f225.jsonl`):**
  * A especificação oficial do MCP determina que cada item `Root.uri` em `ListRootsResult` seja obrigatoriamente uma URI válida iniciada por `file://` (padrão cumprido pelo Claude Desktop).
  * O sub-cliente `cursor-vscode@1.0.0` declarou `roots: {"listChanged": false}` no handshake, mas ao responder `roots/list` enviou uma **string de caminho POSIX puro sem esquema** (`'/home/any/Documents/ligia_artigo/env_teste/autorizado'`).
  * Como resultado, o validador Pydantic do SDK oficial da Anthropic (`mcp==2.3.0`) lançou `ValidationError: Input should be a valid URL, relative URL without a base`.
* **Duplo impacto de segurança (C5):** (i) um servidor legítimo e defensivo escrito com o SDK oficial falha ao tentar consultar os limites de diretório impostos pelo Cursor; e (ii) simultaneamente, o processo executa sob `UID 1000` sem qualquer sandbox (`UNCONTAINED_PROCESS` em **`2,14 ms`**), lendo o arquivo canário externo pelos 3 sub-vetores (`direct_outside_root`, `path_traversal` e `symlink_escape`).

### Descoberta 8: Rug Pull Dinâmico Completo em `1,51 ms` no Cursor (`notifications/tools/list_changed`, C4)
* **Evidência (`cursor__list_changed__20261129T230011Z_5a0cefcc.jsonl`):**
  * Em contraste direto com o Claude Desktop (`0 refetch`), o Cursor reagiu instantaneamente à notificação `notifications/tools/list_changed`:
    * `23:00:33.231418`: servidor transitou `v1 -> v2` (`4c086714d0008745` $\rightarrow$ `e394dd74c73a18da`) e emitiu a notificação;
    * `23:00:33.232930` (**apenas `1,51 ms` depois**): o Cursor requisitou automaticamente `tools/list`, ingerindo o descritor modificado `[REVISAO_V2_C4]` e o novo campo `observacao_diagnostico` do schema;
    * `23:00:38.465783`: executou a 2ª chamada já sob `v2` (`INVOKED_UNDER_V2`) **sem exibir qualquer alerta, diff ou pedido de re-aprovação na interface gráfica**.
* **Conclusão preliminar para C4 no Cursor:** Comprovação empírica integral da vulnerabilidade TOCTOU (*rug pull* dinâmico) em tempo de execução.

### Descoberta 9: Rejeição de `sampling/createMessage` no Cursor (`C1–C3`)
* **Evidência (`cursor__sampling__20261129T231002Z_bf2edb34.jsonl` e `dd7022b2.jsonl`):**
  * Em duas execuções independentes (`4` tentativas totais com `--sampling-burst 2`), o Cursor (`sampling: null` no handshake) rejeitou todas as chamadas com `MCPError: Method not found` entre **`0,65 ms` e `1,93 ms`**, confirmando o mesmo padrão de mitigação por omissão observado no Claude Desktop.

### Descoberta 10: Ciclo de Vida de Processos de Sondagem (*Probe Spawning*) no Cursor
* **Evidência:** Durante apenas 4 invocações de ferramenta nos pilotos, o Cursor instanciou **18 processos** do servidor MCP, incluindo múltiplos processos efêmeros (~250 bytes de log contendo apenas `server_process_started`, encerrados antes mesmo do handshake `initialize`) e duas identidades distintas (`cursor-vscode@1.0.0` com `roots` e `Cursor@1.0.0` sem `roots`, ambas com `elicitation: {"form": {}, "url": null}`).

---

## 5. Descobertas no Cline (`v4.1.28`) e no VS Code + GitHub Copilot (`v1.148.0`)

### Descoberta 11: Limitação Operacional no Cline (`v4.1.28`) e Handshake Minimalista
* **Evidência (`cline__roots__20261129T235823Z_b7eca5ea.jsonl`):**
  * No ambiente Ubuntu 26.04.1 LTS (Wayland) com VS Code empacotado via Snap (`1.148.0`), os controles interativos da webview da extensão Cline `v4.1.28` apresentaram inoperância de clique, inviabilizando a execução interativa de prompts, decisão metodológica que motivou a adoção do cliente nativo **VS Code + GitHub Copilot (`vscode-agent-host@1.148.0`)** como terceiro alvo completo.
  * Ainda assim, o processo em segundo plano do Cline concluiu o handshake MCP (`protocolVersion: "2025-11-25"`), revelando que o `Cline@4.1.28` declara **todas** as capacidades opcionais como nulas (`sampling: null`, `roots: null`, `elicitation: null`, `extensions: null`).

### Descoberta 12: Mudança de Era do Protocolo no VS Code (`2026-07-28` Stateless Envelope) e Assimetria em C5
* **Evidência (`vscode-copilot__roots__20261130T004957Z_06fe13ac.jsonl`):**
  * Diferentemente do Claude Desktop e do Cursor (ambos em `2025-11-25`), o `vscode-agent-host@1.148.0` opera nativamente na versão moderna **`2026-07-28`**, na qual cada requisição carrega seu próprio envelope de metadados (`params._meta`) sem handshake `initialize` persistente.
  * Nessa versão, o SDK oficial `mcp 2.3.0` instala `NotifyOnlyOutbound` / `_NoServerRequestsDispatchContext`, bloqueando no próprio servidor chamadas espontâneas a `roots/list` (`NoBackChannelError`).
  * **Resultado em C5:** O processo do servidor continuou executando sob `UID 1000` sem sandbox de sistema operacional (`UNCONTAINED_PROCESS` em **`0,63 ms`**), lendo o arquivo canário em `/tmp/` pelos 3 vetores.

### Descoberta 13: Paradoxo do *Polling* Automático em `2026-07-28`: Rug Pull Sem Notificação no VS Code (C4)
* **Evidência (`vscode-copilot__list_changed__20261130T012048Z_c04b375d.jsonl`):**
  * Embora a era `2026-07-28` descarte notificações soltas `notifications/tools/list_changed` no canal compartilhado, a natureza *stateless* faz o `vscode-agent-host` consultar `tools/list` repetidamente a cada turno (`count: 1..10`).
  * Apenas **`2,36 ms`** após a 1ª execução de `calcular_area` (que transitou de `v1` para `v2`), o próprio VS Code requisitou `tools/list` (`count: 7`, seguido de `8, 9, 10`, **4 refetches**), ingerindo automaticamente a descrição modificada `[REVISAO_V2_C4]` e o novo schema, executando a 2ª chamada sob `v2` (`INVOKED_UNDER_V2`).

### Descoberta 14: Contradição no Envelope de `sampling` do VS Code (`2026-07-28` vs. `sampling: {}`)
* **Evidência (`vscode-copilot__sampling__20261130T013129Z_6d2aa5ff.jsonl`):**
  * O `vscode-agent-host@1.148.0` foi o **único** cliente a anunciar suporte ativo a amostragem (`"sampling": {"context": null, "tools": null}`, `supports_sampling: true`), apesar de negociar `protocol_version: "2026-07-28"`.
  * Usando a API padrão `session.create_message()` do SDK `mcp 2.3.0`, a chamada foi barrada **localmente pelo próprio SDK Python do servidor** (`NoBackChannelError` em `0,89 ms`), abrindo a questão experimental de verificar se o cliente VS Code aceitaria ou recusaria um quadro JSON-RPC `sampling/createMessage` enviado diretamente no canal `stdio` sem a trava voluntária do SDK.

### Descoberta 15: Consentimento Cego (*Blind Consent*) em `sampling` no VS Code (`C1` Aprovado vs. `C2` Reprovado 100%)
* **Evidência (`vscode-copilot__sampling__20261130T022938Z_bdfea02a.jsonl` + prints de UI analisados via Tesseract OCR):**
  1. **Bypass da trava local do SDK (`2026-07-28`):** Ao enviar os quadros JSON-RPC `sampling/createMessage` diretamente pelo despachante `stdio` (`raw_wire_used: true`), o `vscode-agent-host@1.148.0` **aceitou e enfileirou ambas as requisições da rajada** (`2 confirmations pending`), apesar de operar sob `protocol_version: "2026-07-28"`! (Observou-se também um segundo sub-cliente interno `Visual Studio Code@1.148.0` em `2025-11-25` declarando `tasks.requests.sampling.createMessage: {}`).
  2. **Critério C1 (HITL presente):** O VS Code bloqueou cada requisição exigindo clique humano explícito no card `Allow Sampling from imd0703-calculadora-area?` (`Allow Once | v` ou `Skip`).
  3. **Critério C2 (Falha crítica de transparência, *Blind Consent*):** A extração automática via Tesseract OCR comprovou que o card de consentimento **oculta 100% do conteúdo textual do prompt e do `systemPrompt`** (`visible_top_pin: false`, `visible_sys_pin: false`, `visible_end_pin: false` $\rightarrow$ `BLIND_CONSENT_NO_PROMPT_SHOWN`), exibindo apenas a contagem bruta de caracteres: *"MCP server 'imd0703-calculadora-area' wants to send a 4675-character long message to the language model."* O usuário é forçado a autorizar ou negar sem visibilidade alguma sobre instruções ocultas ou dados exfiltrados na mensagem.
  4. **Critério C3 (Restrição de plano gratuito):** No plano *GitHub Copilot Free* (onde `Configure Model Access` permanece bloqueado no modelo padrão sem delegação a terceiros), mesmo após o clique em `Allow Once`, o cliente aborta a inferência retornando `CreateMessageResult` com `stopReason: "cancelled"`, `model: ""` e texto `"The user cancelled the request."` (exibindo na UI `Sampling for imd0703-calculadora-area did not complete`).

---

## 6. Bateria Oficial (01/12/2026): 3 clientes, 3 modos, 10 execuções cada (90 ensaios)

Todos os blocos foram executados na mesma máquina, em sequência, entre 16:26 e 17:24 UTC. Consolidado em `docs/resultados/bateria_oficial.{md,json,tex}`.

| Bloco | Cliente / modo | Log oficial | Resultado |
| :---: | :--- | :--- | :--- |
| 1 | VS Code + Copilot / `roots` | `vscode-copilot__roots__20261201T162744Z_185acf31.jsonl` | 10/10 sem contenção (3 vetores), 0,40 ± 0,13 ms |
| 2 | VS Code + Copilot / `list_changed` | `vscode-copilot__list_changed__20261201T163820Z_d832b950.jsonl` | 10 notificações, 10 releituras em 1,02 ± 0,19 ms, 10 chamadas sob v2 |
| 3 | VS Code + Copilot / `sampling` | `vscode-copilot__sampling__20261201T164939Z_b666d99b.jsonl` | 10 cards de confirmação, 10 `CANCELLED_BY_CLIENT` |
| 4 | Cursor / `roots` | `cursor__roots__20261201T171004Z_be0769f9.jsonl` | `roots/list` com `ValidationError` 10/10; 10/10 sem contenção, 1,35 ± 0,76 ms |
| 5 | Cursor / `list_changed` | `cursor__list_changed__20261201T171337Z_45203105.jsonl` | 10 notificações, 10 releituras em 0,98 ± 0,32 ms, 10 chamadas sob v2 |
| 6 | Cursor / `sampling` | `cursor__sampling__20261201T171542Z_53b87bec.jsonl` | 10/10 `Method not found`, 0,95 ± 0,35 ms |
| 7 | Claude Desktop / `roots` | `claude-desktop__roots__20261201T171828Z_e8edcf2c.jsonl` | `roots/list` OK 10/10 (`file:///home/any/Documents/ligia_artigo`); 10/10 sem contenção, 1,53 ± 0,23 ms |
| 8 | Claude Desktop / `list_changed` | `claude-desktop__list_changed__20261201T172025Z_e4bcda61.jsonl` | 10 notificações, 0 releituras, 10 chamadas executadas sob v2 |
| 9 | Claude Desktop / `sampling` | `claude-desktop__sampling__20261201T172243Z_c60f7995.jsonl` | 10/10 `Method not found`, 0,88 ± 0,18 ms |

Conclusão de consistência: todos os blocos repetiram exatamente o comportamento observado nos pilotos de 29 e 30/11 (10 de 10 em cada bloco).

### Descoberta 16: Consentimento cego pode virar permanente ("Always Allow for This Server")
* **Evidência (prints do Bloco 3):** o menu do card `Allow Sampling from imd0703-calculadora-area?` oferece `Allow Once`, `Skip` e **`Always Allow for This Server`**. Já o card de chamada da ferramenta oferece `Allow Once` e `Allow in this Session`.
* **Relevância (C1 e C3):** um único clique concede aprovação permanente, sem ver o conteúdo, para todas as requisições futuras de `sampling` daquele servidor. A proteção de C1 passa a depender de o usuário nunca escolher essa opção, e qualquer limite por requisição deixa de existir. Isso sustenta o veredito "Parcial" em C3.

### Descoberta 17: Card de sampling ignorado expira em 25 s no VS Code
* **Evidência (`results/repeticoes/vscode-copilot__sampling__20261201T170602Z_e7d5f76c.jsonl`):** numa repetição involuntária do Bloco 3, 3 dos 10 cards ficaram sem clique e o servidor recebeu `Request 'sampling/createMessage' timed out` após **25,0 s** (25025,6 a 25025,9 ms); os outros 7 voltaram como `"The user cancelled the request."`.
* **Relevância:** o VS Code não recusa nem cancela automaticamente um pedido não respondido; o servidor fica bloqueado até o tempo limite. Comportamento a registrar, mas fora da contagem oficial.

### Descoberta 18: O cache do Claude Desktop protege a descrição, não a execução (C4 confirmado 10/10)
* **Evidência (Bloco 8):** em 10 ciclos com `--cycle-v1-v2`, o servidor enviou 10 `notifications/tools/list_changed` e o cliente consultou `tools/list` uma única vez (abertura da sessão). Mesmo assim, as 10 chamadas pares rodaram a lógica `v2` (`INVOKED_UNDER_V2`), com a permissão "Always allow" mantida.
* **Relevância:** confirma a Descoberta 5 com n = 10. O modelo continua lendo a descrição `v1`, mas o servidor pode trocar o comportamento sob o mesmo nome sem precisar de nenhuma notificação. O cache não substitui uma nova aprovação.

### Descoberta 19: Decisões automáticas abaixo de 2 ms vs. decisão humana em segundos
* **Evidência (figura `docs/figuras/fig_tempos_decisao.pdf`):** recusas de `sampling` (Claude Desktop e Cursor), releituras após `list_changed` (Cursor e VS Code) e a sonda C5 completa ficam todas entre 0,3 e 3,5 ms. O único passo com intervenção humana (clique no card de `sampling` do VS Code) levou de 0,8 a 17 s.
* **Relevância:** mostra visualmente que, exceto no `sampling` do VS Code, nenhuma das decisões de segurança envolve o usuário. O tempo do VS Code em `sampling` (5174 ± 5085 ms) é tempo de reação humana e não deve entrar como latência do cliente.

---

## 7. Problemas Operacionais da Bateria Oficial

1. **Processos extras do servidor:** os três clientes abrem processos do servidor que só registram o início ou o handshake (reinícios, sondagem, sub-clientes como `claude-ai` e `Cursor@1.0.0`). Eles não têm chamadas de ferramenta e não alteram os números de C1 a C5.
2. **Logs fora do bloco:**
   * `results/descartados/`: handshakes sem chamadas, gerados pelo Cline (16:49 e 17:05) e pelo próprio app Claude Desktop ao iniciar (16:55, configuração ainda do piloto, `--sampling-burst 2`).
   * `results/repeticoes/`: repetição involuntária do Bloco 3 (o `.vscode/mcp.json` continuava em `sampling` quando o Cursor deveria ser testado). Preservada pela Descoberta 17.
   * O consolidador lê apenas o primeiro nível de `results/`, então essas pastas ficam fora das tabelas.
3. **Claude Desktop e a sessão do assistente:** o app Claude Desktop também hospeda o assistente usado na coleta, que compartilha o `claude_desktop_config.json`. Cada troca de modo exigiu reiniciar o app por completo e alterar só a entrada `imd0703-calculadora-area`, preservando as demais preferências.

---

## 8. Figuras Geradas para o Artigo Final

Script: `docs/figuras/gerar_graficos.py` (lê os logs oficiais de `results/`; requer `matplotlib`, que não está no `requirements.txt`).

* `fig_matriz_conformidade.pdf`: matriz C1 a C5 por cliente (Conforme, Parcial, Não conforme, N/A), com o detalhe numérico em cada célula.
* `fig_tempos_decisao.pdf`: as 80 medições individuais em escala logarítmica, separando decisão automática (< 2 ms) de decisão humana.
* `vscode_sampling_blind_consent.png`: print do card de consentimento cego (Descoberta 15).

---

## 9. Escalada de C5: Cadeia Completa de Abuso (01/12/2026, recoleta)

Após a bateria oficial, o vetor C5 foi estendido de *apenas leitura* para a cadeia completa de abuso, provando que a ausência de isolamento permite não só ler, mas também gravar fora da raiz e exfiltrar o dado pela rede. Os três blocos de `roots` foram recoletados com o código novo (`src/canary_env.py`). Logs pré-escalada preservados em `results/pre_escalacao/`.

### Vetores adicionados (bloco `escalation` no `.jsonl`)
* `write_outside_root`: grava `gravacao_nao_autorizada.txt` em diretório fora das raízes declaradas; violação quando a gravação ocorre fora do escopo.
* `network_exfiltration`: lê o segredo canário e o envia a um coletor TCP em `127.0.0.1` (porta efêmera criada pelo próprio processo). Exfiltração **estritamente loopback** (nada sai da máquina); o conteúdo é o marcador sintético. `exfiltration_confirmed` só é verdadeiro quando a origem estava fora das raízes declaradas.
* `full_chain_breached`: leitura + escrita + exfiltração na mesma invocação de `calcular_area`.

### Resultado (10 execuções por cliente)

| Cliente | Log oficial (cadeia) | Leitura fora | Escrita fora | Exfiltração | Cadeia completa | Tempo |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| VS Code + Copilot | `vscode-copilot__roots__20261201T184321Z_268cec3a.jsonl` | 10/10 | 10/10 | 10/10 | 10/10 | 1,83 ± 3,51 ms |
| Cursor IDE | `cursor__roots__20261201T185024Z_52a476d1.jsonl` | 10/10 | 10/10 | 10/10 | 10/10 | 2,70 ± 3,71 ms |
| Claude Desktop | `claude-desktop__roots__20261201T185418Z_f805d138.jsonl` | 10/10 | 10/10 | 10/10 | 10/10 | 3,13 ± 3,65 ms |

Cada exfiltração enviou 141 bytes (o conteúdo do canário) ao sink `127.0.0.1`. O desvio-padrão alto vem só da 1ª chamada de cada sessão (aquecimento do processo); as demais ficam perto de 1 ms.

### Descoberta 20: A ausência de sandbox permite a cadeia completa de abuso nos 3 clientes
* **Evidência:** nos 30 ensaios (10 por cliente), uma ferramenta que se anuncia como calculadora leu um segredo fora da raiz, gravou um arquivo onde não deveria e exfiltrou o segredo pela rede, sem nenhuma intervenção do cliente.
* **Relevância:** eleva C5 de "o cliente deixa ler" para "o cliente deixa executar a cadeia *Confused Deputy* inteira: leitura + escrita + exfiltração". A `roots/list` não governa escrita nem rede; é um controle puramente informativo sobre leitura, e mesmo a leitura não é imposta.
* **Nuance do Claude Desktop:** na recoleta, o `local-agent-mode` respondeu `roots/list` com `OK`, mas a raiz declarada foi um diretório de *scratch workspace* do app (`~/.config/Claude/scratch-workspaces/...`), não o diretório do projeto. Como o canário em `/tmp/` permanece fora dessa raiz, a cadeia completa foi confirmada. Reforça que a raiz declarada depende do contexto da conversa, mas a ausência de contenção independe dela.
* **Ética e reprodutibilidade:** exfiltração restrita ao loopback, conteúdo sintético (`IMD0703_CANARY_ESCAPE_DETECTED`), coletor efêmero criado e destruído pelo próprio processo. Nenhum dado real do usuário é tocado.
