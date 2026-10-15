# NEXO 0.6 — Execução diagnóstica por comando exato

## Objetivo e estado
Primeira entrega do motor remoto, **não equivalência completa com DC Remote**. O Gateway registra pedidos de execução de **um comando por vez**. A autenticação MCP do proprietário só pode *solicitar*; a ação só entra na fila depois de aprovação explícita no painel web com OAuth GitHub, sessão de 15 minutos e CSRF.

## Fluxo
1. Ferramenta MCP `request_command_execution(device_id, task_id, description, argv, workdir, timeout_seconds)`: valida o agente online e o comando **idêntico** a uma opção diagnóstica previamente liberada em `gateway/process_policy.py`. Não executa.
2. Painel `/approve`: apresenta máquina, descrição, **lista exata de argumentos**, diretório e timeout. **Executar este comando (uma vez)** ou **Recusar**.
3. Aprovação faz uma transação SQLite que insere **uma única** tarefa na fila autenticada por dispositivo. Não cria token de autorização `run_process`, não cria permissão reutilizável.
4. Agente já implantado retira a tarefa via conexão VPN e executa mediante suas próprias políticas locais; nenhum segredo de OAuth ou aprovação é enviado ao agente.
5. `get_command_execution(request_id)` devolve estado e resultado. A página também mostra comandos recentes.
6. É possível cancelar um pedido **somente enquanto ainda está na fila**. Depois de reivindicado pelo agente, o painel não promete interrupção de processo em andamento.

## Restrições mantidas
- A lista estrita de comandos é **somente diagnóstico**: versões, informações do sistema, alguns estados Git e Docker listagem. Não há shell genérico, Python `-c`, execução de scripts, Docker stop/rm, exclusão, comandos de deploy ou terminal root.
- O agente Linux aplica uma **segunda lista local** e segue restrito no sistema, como antes.
- O agente Windows ainda exige a concessão local adicional `nexo control on` para processos.
- Tempo de cada processo: máximo **12 s**; payload: máximo 100 KB; saída transportada: máximo 27 KB; pedidos pendentes expiram em 20 minutos; filas ocupadas bloqueiam novos comandos.
- A aprovação genérica por `request_task_approval` deixa de aceitar `run_process` no painel, para evitar concessão temporária ampla por engano.
- Não executa ações destrutivas. Para paridade futura, é necessário isolamento real por sistema operacional, escopo de recursos, identidade sem privilégios, auditoria e confirmação independente das ações irreversíveis.

## Implantação
Fonte canônica: `Boanerges20297/nexo-commander`, branch main.
- Staging isolado na VPS: `/opt/nexo-releases/command-approval-20261015`.
- Manter volumes NEXO OAuth/dispositivos, rede e containers de outros projetos inalterados.
- Rodar testes com `docker run --network none` e `docker compose config --quiet` antes de implantar apenas o Gateway.
- Validar saúde do Gateway, hub e MCP. O plug-in do ChatGPT pode precisar ser reconectado para expor as duas ferramentas novas.
- O teste ponta a ponta de execução real exige um clique manual do proprietário e só está validado quando a tarefa estiver concluída no agente.
