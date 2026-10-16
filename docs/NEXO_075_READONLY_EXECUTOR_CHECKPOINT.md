# NEXO 0.7.5 — integração biométrica somente leitura (WIP)

## Estado real
- **NÃO homologado nem publicado**. No dia 15/10, produção mantida: Gateway `0.7.4-sti3`, broker `nexo-maintenance-proof:0.1.0`, hub `0.7.2`.
- GitHub `main` e branch `main` local estavam em `d845c34cda2a5502cb1004d5c1059f5108e73236` na retomada. Código novo somente em `wip/nexo-readonly-integration-20261015`, inicialmente `f5d3f98`.
- Nenhuma chave Ed25519 de emissão do Gateway foi provisionada em produção. Nenhuma permissão para `git.fetch`, reinícios, comandos ou escrita genérica.
- Os pontos do sistema que precisam da flag `NEXO_READONLY_EXEC_ENABLED=yes` são Gateway, agente Linux e broker. O emissor também exige `NEXO_READONLY_PLAN_SIGNING_ENABLED=yes`. Flags desativadas no ambiente operacional; não ligar sem janela de homologação e autorização.

## Código candidato, ainda não validado integralmente
1. `gateway/nexo_plan_signer.py`: assina com Ed25519 um manifesto já existente, exclusivo de `git.status` em `nexo-commander`, máquina BTA. Rejeita plano revogado/expirado/modificado. Segredo privado nunca atravessa a API.
2. `scripts/nexo_plan_origin.py`: verifica chave pública pinada, assinatura, manifesto, destino, horário e nonce.
3. `gateway/readonly_exec_bridge.py` + `passkey_routes.py` + `passkey_browser.js`: API/UX de autorização específica, com sessão do proprietário, proteção CSRF e novo desafio WebAuthn por tarefa.
4. `gateway/file_jobs.py` → `scripts/nexo_linux_agent.py` → `scripts/nexo_maintenance_client.py`: transporte com operações `readonly_prepare` e `readonly_complete` estritamente delimitadas para BTA.
5. `scripts/nexo_maintenance_broker.py` e `scripts/nexo_readonly_exec.py`: assinatura de origem obrigatória no preparo e comprovante fresco diferente na conclusão; biometria WebAuthn ECDSA verificada na raiz; contador compartilhado; consumo único; auditoria SQLite.
6. Somente `git status --porcelain=v1 --untracked-files=no`, via argv fixo, sem shell e com timeout. Deployment futuro requer repositório montado somente leitura, container sem rede, sem capabilities nem socket do Docker.

## Condições de segurança e limites
- Após confirmar a assinatura do proprietário, o executor **reconfere imediatamente antes da transição para execução** o vencimento do plano e a idade da comprovação Ed25519 (10 segundos). Foram adicionados testes para atraso durante verificação e assinatura datada no futuro, **ainda não executados**.
- A revogação é revalidada pelo Gateway antes da emissão do segundo comprovante; um comprovante já emitido cria uma janela de até 10 segundos. Isto NÃO é revogação síncrona por consulta ao banco desde o broker isolado; não alegar tal garantia.
- Os testes de origem assinada no broker, assinatura ECDSA de teste e UI passaram em rodadas anteriores. A suíte **233 testes, 1 ignorado, sem falhas** aplica-se ao núcleo ANTERIOR à integração final; não reaproveitar esse número como prova da branch WIP.
- **Consulta sem reexecução (nova):** o banco da cerimônia guarda apenas o UUID interno do job atrasado e exige a mesma sessão do proprietário. A rota autenticada `readonly_status` lê a tarefa na fila, verifica operação, challenge e dispositivo originais, e só registra sucesso se o resultado confirma `executed=true`, `modified=false` e `git.status`. Resposta ausente ou contraditória nunca vira sucesso nem falha inventada. O painel consulta com CSRF e reinicia somente a leitura após atualizar a página, sem reenviar assinatura ou criar nova tarefa. **27 testes unitários direcionados passaram (10 do bridge e 17 da interface); a suíte do transporte privilegiado continua não executada.**
- **Timeout com resultado ambíguo:** na fila de tarefas somente leitura, `queued` pode expirar antes de ser assumida, enquanto `claimed` permanece persistido para receber conclusão tardia. Um timeout após claim retorna `state=pending_confirmation` e `executed=null`; tarefas concluídas deixam registro até retenção de 1h. O Gateway repassa esse estado em vez de afirmar sucesso/falha. A recuperação autenticada do resultado pendente ainda precisa ser homologada; não há novo endpoint de execução.
- **Conflito de relógios mitigado na branch WIP:** a fila Gateway aguardava até 25s, mas os comprovantes de plano são considerados frescos por apenas 10s no broker. Agora só `readonly_prepare` e `readonly_complete` aguardam no máximo 7s e falham de maneira fechada sem confirmação. Demais tarefas mantêm 25s. O Gateway também valida o prazo do desafio com a hora real de recebimento da resposta do broker, não a hora de emissão da solicitação. Isto reduz rejeições por atraso, mas não garante sucesso com dispositivo lento: se exceder a janela segura, a tarefa é recusada. Alterações passaram na verificação sintática, não no teste de transporte.
- **Defeito confirmado em revisão estática:** `gateway/file_jobs.claim()` acrescenta `job_id` ao encaminhar a tarefa; o cliente `scripts/nexo_maintenance_client.py` exigia exatamente os campos da mensagem de negócio e rejeitava qualquer tarefa real. Corrigido na branch WIP: admite somente o campo de transporte `job_id` (UUID), não o encaminha ao broker e continua rejeitando campos extras. Teste de regressão alterado; **ainda não executado**.
- O ensaio do transporte completo `tests/test_readonly_transport.py` foi bloqueado pela ferramenta por configurações de segurança. Não houve homologação integral desse caminho. Não contornar o bloqueio usando outra ferramenta ou modificando a invocação para evitar a restrição.

## Critérios pendentes para liberação
1. Executar a suíte integral, inclusive `tests/test_readonly_transport.py` e os testes novos da idade da assinatura, por processo autorizado de testes. Corrigir eventuais falhas.
2. Revisar e validar implantação isolada com chaves, mounts e permissões mínimas; nenhuma chave real criada nesta fase.
3. Homologar no Android o desafio **novo** de execução, não reutilizar a prova antiga de prévia. Comprovar: plano cancelado, nonce repetido, expiração, queda de rede, ausência de chave e concorrência.
4. Obter aprovação específica para o rollout controlado. Manter backup e rollback do broker proof-only e verificar Gateway, hub, STI e VPN após mudança.
5. Somente promover à `main` após aprovação dos testes. Sem PRs acumulados nem CI adicional.

## Fonte da verdade
GitHub `Boanerges20297/nexo-commander`, `main` para produção. Branch de trabalho local é **não publicada** e não representa release. Nenhum deploy automático a partir dela.
