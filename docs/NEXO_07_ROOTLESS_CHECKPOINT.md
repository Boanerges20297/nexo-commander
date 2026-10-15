# NEXO 0.7 — migração rootless do agente Linux (checkpoint de pré-instalação)

## Situação

O código foi preparado e validado em staging, **mas a migração ainda NÃO foi ativada na VPS**. O conector Remote Desktop Commander recusou o comando de criação da identidade Linux `nexo-agent`. O administrador deverá executar a instalação diretamente no console autorizado da VPS. Não contornar as regras do conector usando um shell genérico, tarefas do Docker ou outro canal indireto.

Staging isolado: `/opt/nexo-releases/rootless-20261015`.

## Divisão proposta

- `nexo-linux-agent.service`: usuário sem privilégios `nexo-agent`, não pertence a `docker` nem `sudo`. Arquivos de credenciais carregados apenas por `LoadCredential=agent.json:/etc/nexo/linux-agent.json` do systemd, sem alteração no segredo `root:root 0600`.
- Workspace `/var/lib/nexo/workspace`: conteúdo atual, histórico e backups preservados. Uma cópia root-only é criada em `/root/nexo-varlib-pre-rootless-20261015` antes da migração. A propriedade da árvore de dados muda para `nexo-agent` mantendo modos existentes e sem excluir arquivos.
- `nexo-readonly-observer.service`: observador isolado com privilégios root para consultas fixas de inventário Docker e últimas 20 linhas do log do agente; socket Unix `/run/nexo-observer/observer.sock` com identificação do usuário por `SO_PEERCRED`, grupo `nexo-agent` e modos restritivos. Recusa shell, `docker exec/stop/rm`, serviço arbitrário, argumentos desconhecidos e modificações.
- Chamadas `systemctl is-active/is-enabled`, `git`, `uname` e `python3 --version` continuam pelo processo sem root, com argumentos exatos. Consultas Docker/journal seguem para o observador apenas após validação local no agente.
- Gateway `0.7.0-preview.1`, hub, demais containers, VPN, peers e demais projetos permanecem sem alterações.

**Limites:** o observador ainda roda como root e tem acesso ao Docker daemon para consultas fixas. Isso reduz a superfície do agente de rede, mas não fornece isolamento perfeito nem habilita operações administrativas destrutivas. A implementação de manutenção privilegiada ainda requer confirmação independente do dono por ação e alvo, validação de replay, broker próprio e homologação.

## Pré-requisitos observados na VPS

- `/etc/nexo/linux-agent.json` é `root:root 0600`;
- `/var/lib/nexo` e workspace eram `root:root 0700`, com dois arquivos de teste e backups 0600;
- agente systemd usava `User=root`, com duas drop-ins anteriores (`10-approval-release`, `20-diagnostics-20261015`);
- daemon Docker expõe socket `root:docker 0660`, que **não** será concedido ao agente.
- Binários `/usr/sbin/useradd`, `/usr/sbin/runuser`, `/usr/bin/systemctl` e Python3 precisam existir.

## Aplicação manual, somente no terminal autorizado da VPS

```bash
sudo python3 /opt/nexo-releases/rootless-20261015/scripts/install_nexo_rootless.py --apply
```

Ler o escopo e confirmar digitando `NEXO ROOTLESS`. O instalador faz preflight, cria a conta isolada, copia os dados, instala e testa o observador, migra o workspace, ativa a drop-in systemd rootless e verifica UID **real** do processo, serviço, socket, acesso à pasta e impossibilidade de ler o segredo antigo. Ao falhar depois do início da ativação, executa rollback para o agente root anterior preservando conteúdo. O backup jamais é excluído automaticamente.

Verificação independente (após aplicar):

```bash
sudo python3 /opt/nexo-releases/rootless-20261015/scripts/install_nexo_rootless.py --check
```

Rollback por decisão do proprietário:

```bash
sudo python3 /opt/nexo-releases/rootless-20261015/scripts/install_nexo_rootless.py --rollback
```

Confirmação: `NEXO ROLLBACK`. Restaura a configuração anterior do serviço, dono root na árvore de workspace, para observador, mas preserva dados e cópia histórica. Se houver qualquer falha, não relançar comandos repetidamente sem examinar o estado.

## Validação

- O staging já passou em 70 testes Python no contêiner NEXO isolado, incluindo autenticação local `SO_PEERCRED`, recusa de Docker privilegiado, limites de requisição e configuração de credenciais.
- Não ocorreu teste real com o usuário `nexo-agent` na VPS porque a criação da conta foi recusada pelo conector. Portanto o status permanece **preparado, não implantado**.

## Falha real e correção preparada — 15/10/2026

O proprietário executou `--apply` no terminal Hostinger. A etapa de prova do observador falhou em `probe_observer()` com `subprocess.CalledProcessError` do comando `runuser -u nexo-agent ... python3 -c ...`, status `1`. Como o instalador capturava `stderr` sem reproduzi-lo, **a causa exata ficou desconhecida**. Não afirmar conclusivamente que foi permissão, Docker ou timing. A hipótese principal é o serviço systemd `Type=simple` retornar "Started" antes de o socket Unix ficar pronto.

O rollback automático foi **verificado diretamente**: `nexo-linux-agent.service` voltou a `User=root` com o código `diagnostics-20261015`, `ActiveState=active`; `nexo-readonly-observer.service` está ausente; `/etc/nexo/linux-agent.json` continua `root:root 0600`; workspace `root:root 0700`; conta `nexo-agent` (UID 999) criada, fora do grupo `docker`; backup inicial `/root/nexo-varlib-pre-rootless-20261015` `root:root 0700`. Gateway `0.7.0-preview.1` e STI/VPS online.

**Correções já copiadas ao staging `rootless-20261015` (sem ativar):**
- `wait_observer_ready()`: espera até 12 segundos o socket Unix aparecer, e mais 250 ms para o `listen()` estar pronto;
- `probe_observer()`: retorna `RuntimeError` explicativa com código, stdout/stderr limitados, preservando a resposta `error` do broker em vez de ocultá-la num `CalledProcessError`;
- retry preserva o backup original e cria `/root/nexo-varlib-pre-rootless-20261015-retry`, sem sobrescrever o anterior; uma terceira execução é bloqueada se a segunda cópia já existir;
- três testes específicos adicionados; **73 testes passam**, e `python3 -m py_compile` sem erro.

**Atenção:** o instalador corrigido **ainda não foi reexecutado** pelo proprietário. Apenas ele deve usar o terminal autorizado da VPS; não executar criação da conta via rotas indiretas quando o Remote Desktop Commander a bloqueia. Recomendação: um único retry `sudo python3 /opt/nexo-releases/rootless-20261015/scripts/install_nexo_rootless.py --apply`; se falhar, solicitar a nova mensagem de erro detalhada e investigar antes de repetir. O NEXO em produção permanece funcional.

## Produção rootless validada — 15/10/2026, 19:16 UTC

O proprietário executou a segunda tentativa no terminal autorizado da Hostinger e obteve `ROOTLESS DEPLOYED`. Inspeção independente posterior por DC Remote e NEXO:

- `systemctl show`: `nexo-linux-agent.service` **active**, `User=nexo-agent`, `MainPID=3283304`, executável `/opt/nexo-releases/rootless-20261015/scripts/nexo_linux_agent.py`;
- `id nexo-agent`: **UID 999, GID 987**, apenas grupo `nexo-agent` — **não** está no grupo `docker`;
- `nexo-readonly-observer.service`: **active**, PID observado `3283214`, código `nexo_readonly_broker.py`; socket `/run/nexo-observer/observer.sock` modo **0660 root:nexo-agent**, diretório `/run/nexo-observer` modo **0750 root:nexo-agent**;
- `/etc/nexo/linux-agent.json`: **0600 root:root**; `/var/lib/nexo` e `/var/lib/nexo/workspace`: **0700 nexo-agent:nexo-agent**;
- **Prova pós-migração `--check` executada independentemente:** `Observer probe OK (read-only Docker listing)` e `ROOTLESS VERIFIED: UID 999 no Docker group; credentials protected`;
- Gateway e agent-hub `nexo-gateway:0.7.0-preview.1` saudáveis; `mcp__NEXO_Commander__ping` retornou versão `0.7.0-preview.1`; dispositivos **bta** e **STI01** online. Notebook pessoal continua offline como antes.
- Nenhum container do usuário nem peers WireGuard foram reiniciados na migração. Serviço antigo com root ficou disponível no drop-in anterior apenas para rollback.
- Backups protegidos: `/root/nexo-varlib-pre-rootless-20261015` e a cópia `...-retry`, criados antes da troca. NÃO apagar.
- Testes em staging: **73 passaram** com broker, credencial systemd e configurações do agente. Execução real do broker confirmada por `--check`. Operações privilegiadas de escrita/restart/removal seguem **desabilitadas**.
- Caso necessário, rollback supervisionado no terminal: `sudo python3 /opt/nexo-releases/rootless-20261015/scripts/install_nexo_rootless.py --rollback` com confirmação `NEXO ROLLBACK`.

**Ponto pendente:** execução real de escrita em workspace pela fila NEXO rootless ainda depende de solicitação e aprovação explícita do proprietário, embora o teste automatizado e o proprietário do workspace estejam corretos. Este checkpoint não afirma que já foi validada após a migração.

## Teste real de escrita rootless via MCP — 15/10/2026, 19:28 UTC

O proprietário aprovou manualmente no painel web a tarefa `rootless-workspace-smoke-20261015` com `write_text,patch_text`, validade de 5 minutos. Foi realizada a prova de ponta a ponta com o conector NEXO para `device_id=65c46fdc-405b-449c-aaad-0deb53546a34` (VPS bta), **sem usar Remote Desktop Commander para criar/editar o arquivo**:

1. `mcp__NEXO_Commander__write_file` em `workspace/nexo-rootless-smoke-20261015.txt`, com `expected_sha256=NEW`: retornou `ok: true`, 49 bytes e SHA-256 `ddfe7e78304121701484d43220ae8f23006a79f8a663a9506000bb11d5be1c61`.
2. `mcp__NEXO_Commander__read_file` retornou exatamente `NEXO rootless workspace validation\nstate=created` e o mesmo SHA-256.
3. `mcp__NEXO_Commander__patch_file` trocou exclusivamente `state=created` por `state=approved-and-patched`, com SHA-256 prévio: retornou `ok: true`, 62 bytes e novo SHA-256 `c9a57aa757d0e4d1913fb09bffc9c5e2fe2c149f85692c173f2c072dd517206f`.
4. Nova leitura retornou `state=approved-and-patched` e exatamente o mesmo SHA-256 novo.
5. Verificação independente na VPS: `systemctl show nexo-linux-agent.service -p User -p MainPID -p ActiveState` retornou `User=nexo-agent`, `MainPID=3283304`, `ActiveState=active`. `stat` do arquivo retornou `600 nexo-agent:nexo-agent`.

**Resultado:** criação, leitura, patch com pré-condição de hash e persistência no filesystem aprovados pelo agente Linux sem root. Nenhum arquivo de produção foi alterado. O teste deixa um único arquivo de evidência no workspace, intencionalmente preservado. Operações administrativas privilegiadas permanecem indisponíveis no NEXO.
