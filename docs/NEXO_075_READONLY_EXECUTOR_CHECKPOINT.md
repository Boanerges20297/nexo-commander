# NEXO 0.7.5 — Executor de leitura, etapa experimental (15/10/2026)

## Escopo implementado
- **Não publicado.** NEXO Gateway continua em 0.7.4-sti3; broker operacional permanece `nexo-maintenance-proof:0.1.0`, sem acesso à rede, sem Docker socket e sem executor. Hub permanece 0.7.2.
- Módulo novo: `scripts/nexo_readonly_exec.py`. Somente `git.status` em `/opt/nexo-commander` é permitido, fixado no ID do dispositivo BTA; **não** faz fetch, restart, escrita ou comandos genéricos.
- Prova isolada de **origem criptográfica do plano**: `scripts/nexo_plan_origin.py` confere assinatura Ed25519 da chave pública do Gateway, plano, operação `git.status`, máquina BTA, nonce, hash da descrição e validade máxima de 90s. Retorna apenas `origin_verified`, sempre `executable=false`. **Não está integrado ao broker nem provisionado com chave real**; utiliza exclusivamente chaves temporárias nos testes.
- RPCs experimentais `readonly_prepare` e `readonly_complete` reconhecidos no código do broker, mas **desativados por padrão** (`NEXO_READONLY_EXEC_ENABLED` ausente ou diferente de `yes`). Ainda não há encaminhamento do agente, API Gateway nem botão web para estes RPCs.
- Desafio exclusivo de execução de leitura: `NEXO read-only execution intent v1`, com operação, alvo, plano, dispositivo, nonce e prazo de 90 segundos. Passkeys de provas `preview_only` anteriores NÃO autorizam execução.
- Assinatura validada exclusivamente contra a chave pública root-only do broker, com o contador de assinatura compartilhado. Solicitações são consumidas atomicamente antes da operação. Repetição é rejeitada, inclusive após falha.
- Auditoria SQLite por transições `prepared -> verifying -> executing -> succeeded/failed` ou `denied`, com hash encadeado e verificação prévia. Isto detecta alteração de eventos persistidos; não é uma âncora externa contra truncamento por root.
- A ação usa argv fechado: `/usr/bin/git -c core.fsmonitor=false -c core.hooksPath=/dev/null -C /opt/nexo-commander --no-optional-locks status --porcelain=v1 --untracked-files=no`; shell proibido, timeout 5 segundos, saída limitada a 4 KiB, sem histórico de arquivos não rastreados.
- A imagem experimental `nexo-maintenance-readonly-candidate:0.1.0` contém Git e WebAuthn e foi construída separadamente. **Nunca** fazer `docker compose up` dela sobre o broker existente sem revisão e autorização independente.

## Validações desta etapa
- Suíte NEXO integral: **214 testes, OK (1 ignorado)**, em contêiner isolado sem rede, capabilities ou escrita na árvore de fontes.
- Testes novos: 7 casos de plano assinado com Ed25519 temporária, rejeição de falsificação, alteração de escopo e pinagem insegura; controle antirrepetição permanece responsabilidade do broker; execução recusada por padrão; escopo exclusivo e ID BTA fixado; chave e contador; assinatura inválida; expiração; desafio consumido, replay e auditoria adulterada; resultado delimitado e sem shell; caminhos de RPC novos bloqueados sem flag.
- Smoke real de `git.status` dentro de contêiner experimental: `READ_ONLY_GIT_STATUS_OK` com repositório montado **somente leitura**, `--network none --read-only --cap-drop ALL`. Este smoke testa somente o binário/argv, NÃO simula autorização WebAuthn real.
- Novos testes com credencial temporária geram assinatura **ECDSA real** para a finalidade de execução: aceitam a assinatura fresca e rejeitam uma assinatura antiga de prévia. Ainda não houve teste real no Android da nova finalidade nem homologação de sua interface.

## Próximos gates — exigir consentimento específico
1. **Bloqueio de ativação:** o verificador Ed25519 de origem foi testado isoladamente, mas o Gateway ainda não assina planos, a chave pública confiável não foi provisionada no broker e o broker ainda não valida independentemente o estado e a revogação do plano. Uma assinatura WebAuthn prova intenção sobre o desafio; sozinha NÃO comprova que o plano se originou do Gateway. Exigir prova autenticada da origem do plano e revalidação no broker antes de qualquer habilitação. Revisar também auditoria truncada, reinício/crash, concorrência e retenção.
2. Integração agente Linux/bridge/API/UX sob flags separadas permanece **não implementada**. A gravação do módulo Gateway foi bloqueada pela ferramenta nesta sessão; não tentar contornar por outra via. Somente retomar quando a operação for permitida por um caminho autorizado. Nenhuma prova antiga poderá ser promovida.
3. Subir imagem experimental em homologação **separada da produção**, com socket e DB separados, credencial pública de TESTE (nunca a chave do proprietário) e acesso read-only ao repositório de testes.
4. Solicitar nova autorização do proprietário antes de modificar o broker operacional ou habilitar o executor na VPS. Não ampliar para `git.fetch`/reinícios sem novos testes e aprovação por tarefa.
5. Exigir rollback para o broker proof-only e validação de Gateway + hub + STI. Não alterar VPN, WireGuard, Docker de outros projetos nem o dispositivo Windows.

## Fonte da verdade
Somente o GitHub `Boanerges20297/nexo-commander`, branch `main`, após todos os testes. Não usar a chave SSH read-only da VPS para push; o conector GitHub oferece commit com controle do SHA.
