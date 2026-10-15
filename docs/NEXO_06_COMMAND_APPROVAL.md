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

## Marco 0.6.1 — diagnósticos seguros (15/10/2026)

**Implantado na VPS BTA:** Gateway `nexo-gateway:0.6.1`, agente Linux a partir de
`/opt/nexo-releases/diagnostics-20261015/scripts/nexo_linux_agent.py`.
O systemd usa um drop-in isolado `20-diagnostics-20261015.conf` e conserva
`10-approval-release.conf` para rollback. O `nexo-agent-hub` permaneceu
na versão existente, sem reinício. Estado do agente `active`, Gateway
`healthy`, SSL válido e `ping` MCP retornando 0.6.1.

**Implementação:** `gateway/process_policy.py` exige listas exatas de
argumentos; `scripts/nexo_linux_diagnostics.py` repete a verificação
localmente. Adicionadas consultas somente leitura a
`systemctl is-active/is-enabled nexo-linux-agent.service`,
`journalctl --unit=nexo-linux-agent.service --lines=20 --no-pager --output=cat`,
e `docker ps --filter name=nexo --format '{{.Names}} {{.Status}}'`.
Git e versões existentes também usam a checagem exata. Nenhum
`restart`, `stop`, `rm`, Docker exec ou shell foi liberado.

**Proteções:** workdir padrão obrigatório para Docker/systemctl/journalctl;
compatibilidade por plataforma; sem herança de ambiente de execução;
timeout até 12 segundos e saída limitada; autorização única por comando.
O agente continua operando como **root**, apesar de systemd endurecido:
a lista exata reduz exposição, mas **não equivale a isolamento de
privilégios**. Para equivalência com DC Remote será obrigatório
um broker separado com privilégios mínimos e confirmação independente
para ações destrutivas.

**Testes:** 60 testes automatizados passaram no staging isolado
(`docker run --network none`), `docker compose config --quiet` passou,
código do agente compilou e processo do Gateway subiu saudável. Ainda
depende de autorização explícita do proprietário para prova ponta a ponta
de Docker pelo NEXO.

**Rollback:** remover somente o drop-in `20-diagnostics-20261015.conf`,
recarregar o systemd e reiniciar o serviço NEXO; restaurar Gateway 0.6.0
usando o release `/opt/nexo-releases/command-approval-20261015` e
a imagem `nexo-gateway:0.6.0`. Não apagar volumes, peers ou serviços
de outros projetos.
