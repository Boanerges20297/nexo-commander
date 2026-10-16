# NEXO 0.8.0 — Remote residente

## Objetivo

NEXO Remote substitui o modelo de executor especializado por um agente residente
compatível com clientes MCP. O agente cria shells persistentes sob demanda e
cada shell herda a identidade/permissões do processo NEXO Remote. O Gateway não
eleva privilégios.

## Capacidades

- sessões persistentes: start, read, input, interrupt, resize e close;
- Windows: agente principal existente continua responsável por arquivos,
  patches, busca e run_process; NEXO Remote e uma capacidade adicional;
- Windows Remote: Scheduled Task no login da conta atual, RunLevel Limited;
- Linux: unidade systemd preparada com User=nexo-agent;
- modo console existe apenas para diagnostico;
- logs rotativos do Remote;
- fila separada e vinculada ao instance_id do agente residente.

## Protecao e auditoria

Todo input de terminal recebe SHA-256 e classificacao normal/critical/destructive.
Input normal segue diretamente. Input critical/destructive nao e enviado ao
agente: cria pedido no portal do proprietario, vinculado a device + instance +
session + hash exato do comando. A autorizacao vale para um unico envio e e
revogada imediatamente depois.

A auditoria de terminal e hash-linked. Guarda hash do input e preview redigido;
padroes comuns de senha/token/Authorization sao mascarados. O log nao deve ser
tratado como armazenamento de segredos.

## Comandos Windows

    nexo help
    nexo help remote
    nexo status
    nexo doctor
    nexo audit
    nexo remote install
    nexo remote status
    nexo remote start
    nexo remote stop
    nexo remote restart
    nexo remote logs
    nexo remote audit
    nexo remote console
    nexo remote uninstall

Aliases de ajuda: nexo -help, nexo --help, nexo /?, nexo commands.

## Comandos Linux

O launcher scripts/nexo oferece a mesma superficie principal. A unidade
systemd/nexo-remote.service e instalada explicitamente pelo comando
nexo remote install; a branch nao ativa servicos automaticamente.

## Deploy

O Gateway e o Agent Hub precisam receber NEXO_REMOTE_TERMINAL_ENABLED=yes.
Use compose.remote.yaml junto com compose.vpn.yaml e os overlays normais da
pilha. Nunca subir compose.remote.yaml isoladamente.

## Limpeza 0.7.5

A arquitetura experimental readonly_exec foi removida desta branch:
readonly_exec_bridge, readonly_jobs, nexo_readonly_exec, Dockerfile de staging,
testes e checkpoint exclusivos desse executor. OAuth, passkey e broker
proof-only foram preservados.

## Validacao

Suite completa do projeto: 230 testes OK em container sem rede, filesystem
read-only, capabilities removidas e no-new-privileges. O teste criptografico do
broker roda como UID 0 apenas dentro do container porque valida ownership
root:root da chave temporaria.

Homologacao E2E isolada da imagem 0.8.0-rc1 concluida: Gateway e Agent Hub
compartilharam a fila real; o agente Remote rodou como nobody/UID 65534 e o
shell herdou essa identidade. Input normal executou e retornou output. O texto
`git push origin main` foi classificado como critical e retido antes de chegar
ao shell, criando pedido de aprovacao. A consulta de auditoria retornou
`Integridade: OK` com os eventos normal e critical esperados. Containers,
rede e volume temporarios foram removidos ao fim do teste.
