# NEXO 0.7 — Auditoria e planos de administração (prévia)

## Estado do marco

A versão 0.7.0-preview é a **base de controle e rastreabilidade**, e não a liberação de um terminal privilegiado. O Gateway NEXO e seu hub compartilham SQLite; comandos remotos diagnósticos continuam exigindo aprovação manual pelo painel do proprietário. O agente Linux permanece na mesma versão restrita da linha 0.6.1.

## Trilha de auditoria

`gateway/command_audit.py` registra os eventos de cada pedido de execução:

- `requested` — pedido de comando exato submetido;
- `approved` ou `rejected` — decisão pelo proprietário autenticado;
- `cancelled` — cancelamento antes de o agente retirar a tarefa;
- `agent_claimed` — agente autenticado retira o trabalho;
- `agent_completed` — agente retorna o resultado;
- `admin_plan_prepared` — prévia de um plano administrativo, sem autorização.

Cada evento é registrado na **mesma transação SQLite** que atualiza o estado do pedido/fila. O registro inclui IDs de tarefa, dispositivo, pedido e trabalho, hora UTC, SHA-256 do manifesto/resultados e hash do evento anterior. **Nenhum token de aprovação, segredo do agente, argv ou conteúdo de stdout/stderr é armazenado no histórico de auditoria.**

O painel `/approve/audit` exige sessão autenticada, exibe últimos 30 eventos e valida a cadeia inteira por SHA-256. A ferramenta `get_command_audit` permite consultar metadados pelo MCP autenticado.

**Limite de segurança:** hash encadeado não é uma prova criptográfica imutável contra um administrador capaz de reescrever toda a base. Para trilha resistente a adulterações, será necessário encaminhar cópias autenticadas para armazenamento independente com retenção imutável. Os eventos anteriores à implantação do 0.7 não são inventados retroativamente.

## Catálogo de planos de manutenção

`gateway/admin_plans.py` disponibiliza **pré-visualização apenas**, com enumeração fechada de operações/recursos, vinculadas ao dispositivo Linux de nome `bta`:

| Operação | Recurso | Risco |
|---|---|---|
| `docker.restart` | `nexo-gateway` | Interrompe conexões MCP |
| `docker.restart` | `nexo-agent-hub` | Interrompe comunicação de agentes |
| `systemd.restart` | `nexo-linux-agent.service` | Interrompe tarefas no agente |
| `git.fetch` | `nexo-commander` | Altera referências locais Git |

Um plano registra alvo, descrição, impacto, verificação pós-mudança e hash imutável do manifesto. A ferramenta `prepare_admin_plan` **não executa nada**, e o painel **não fornece botão Autorizar/Executar** para esses planos. `execute_plan` rejeita qualquer execução.

Não há permissão para reiniciar, remover, alterar volumes, apagar dados, mudar firewall, fazer deploy ou executar shell livre. Esses recursos NÃO foram liberados com esta versão.

## Critérios para habilitação futura

1. Retirar o agente de polling dos privilégios root e isolá-lo por identidade própria, com credenciais/arquivos delimitados.
2. Construir broker privilegiado separado (socket Unix restrito), validando **identidade do agente, alvo exato, comando exato, estado esperado e prazo**. Não expor Docker socket ao agente genérico.
3. Auditoria obrigatória antes/depois, identificador único, proteção contra repetição, limites de timeout e concorrência, preservando rollback.
4. Para ações críticas, requerer **nova confirmação independente do proprietário para o recurso e ação específicos**, não bastando a sessão GitHub e a autorização genérica.
5. Homologação em ambiente não produtivo, validação de falhas/restarts e aprovação explícita para liberar qualquer operação real.

## Teste e deploy da base

- Staging: `/opt/nexo-releases/admin-audit-20261015`; rollout restrito aos componentes NEXO Gateway/agent-hub.
- Verificação: testes unitários/regressão, `docker compose config --quiet`, health do Gateway/hub, NEXO MCP ping, rota `/approve` sem cookie e `/approve/audit` sem cookie.
- Conectores MCP podem demorar a atualizar o schema; o painel web mantém o acesso à trilha.
- Se houver erro, retornar o Gateway e o hub ao release 0.6.1 mantendo o volume SQLite e sem alterar o agente Linux.
- O hub 0.6.1 ainda não registrava eventos de claim/complete. Para auditoria transacional correta, **Gateway e hub precisam executar a imagem nova** e compartilhar o mesmo volume SQLite.

## Implantação verificada em 15/10/2026

- Release em produção: `0.7.0-preview.1` em `nexo-gateway` e `nexo-agent-hub`, com as duas instâncias saudáveis e o **mesmo volume** `nexo-gateway_nexo_devices_state`. NEXO MCP ping confirmou a versão. Agente Linux systemd permanece ativo; VPS bta e STI01 aparecem online.
- Suíte isolada: **76 testes concluídos com sucesso** usando a imagem compilada `nexo-gateway:0.7.0-preview.1`. Compose config passou antes da implantação.
- Painel web `/approve` e auditoria `/approve/audit` retornaram HTTPS 200, certificado verificado. Sem cookie válido, a auditoria mostrou apenas o botão `Entrar com GitHub`, sem dados internos.
- **Teste vivo sem execução:** criada a prévia `nexo07-preview-git-20261015`, alvo `git.fetch / nexo-commander`, estado `preview_only`, `executable=False`, manifesto SHA-256 `1725ec40dc64ce2447f9bfb111a84b8656d22f388225330b50f97c7eccebd453`. Não foi enviado comando ao agente nem alterado Git.
- Auditoria viva após esse único evento: `{"ok": true, "events": 1}`; evento `admin_plan_prepared` registrado. Fluxo de `requested/approved/agent_claimed/agent_completed` testado integralmente na suíte, mas ainda **não revalidado por clique humano em produção após 0.7**.
- A versão anterior `nexo-gateway:0.6.1` e o diretório `/opt/nexo-releases/diagnostics-20261015` são o caminho de rollback. Recriar **somente** Gateway e hub com as cinco overlays do release anterior, preservando volumes. Não remover peers WireGuard nem editar outros serviços.
- Próximo checkpoint de segurança: retirar o poller Linux de root, definir broker mínimo de operações, canal autenticado local separado e confirmação independente para operações críticas antes de liberar qualquer execução administrativa.
