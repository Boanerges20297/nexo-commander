# Renovação controlada de sessões NEXO

## Contrato aprovado (25/10/2026)

- Quatro sessões simultâneas por lote inicial, **sem bloqueio definitivo**.
- No esgotamento, o agente devolve `capacity_exhausted` com geração e ocupação; nenhuma sessão ativa é encerrada.
- O gateway gera **um único pedido pendente** por dispositivo + instância residente + geração. Pedidos repetidos enquanto pendente reutilizam o mesmo ID.
- Aprovação exclusiva do proprietário no painel NEXO, operação `terminal_capacity`, válida por 5 minutos. **Não é autorização root** nem de execução de comandos críticos.
- Após aprovação, repetir `start_terminal` concede mais quatro sessões e abre uma nova sessão; as existentes permanecem intactas.
- Um lote posterior exige outra aprovação, com geração nova. Autorização vencida, revogada ou de instância anterior não pode renovar lotes novos.
- O gateway consome/revoga a concessão quando o agente confirma a renovação e registra `approval_consumed` na trilha de auditoria.
- A limpeza normal de sessões terminadas/ociosas permanece funcionando.
- A proteção WebAuthn para agentes root permanece independente e obrigatória.

## Testes de regressão adicionados

`tests/test_remote_terminal_agent.py` cobre esgotamento 4/4, renovação para 8 e 12, preservação dos shells e rejeição de reutilização de geração antiga.

`tests/test_terminal_jobs.py` cobre deduplicação do pedido pendente, ausência de renovação antes da autorização, concessão de uso único, auditoria e novo pedido no esgotamento seguinte.

## Implantação

A alteração exige **gateway e agente residente compatíveis**. Implantar apenas via procedimento autorizado, com teste em ambiente isolado, reinicialização controlada e verificação pós-deploy. Não reiniciar o gateway atual sem nova imagem validada; não acessar VPS por Desktop Commander.

O GitHub é fonte da verdade; alteração na branch `feat/owner-approved-session-renewal`, **sem PR, workflows ou deploy automático**.
