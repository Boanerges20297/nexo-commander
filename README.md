# NEXO Commander

## Estado atual — branch NEXO 0.8.0 Remote

A 0.8 adiciona um agente de terminal remoto **residente**. Windows usa uma
Scheduled Task sob a conta atual e Linux possui unidade systemd. As capacidades
existentes do agente Windows (arquivos, patch, busca e processos) permanecem.

Comandos de operacao:

```text
nexo help
nexo help remote
nexo status
nexo audit
nexo remote install
nexo remote status
nexo remote start
nexo remote stop
nexo remote restart
nexo remote logs
nexo remote audit
```

Comandos criticos de terminal sao retidos para aprovacao do proprietario e
registrados em auditoria hash-linked. Veja
`docs/NEXO_080_REMOTE_CHECKPOINT.md` para arquitetura, seguranca e deploy.

> As secoes abaixo sao checkpoints historicos e podem descrever versoes antigas.

## Checkpoint operacional — 14/10/2026

**Versao atual do Gateway: 0.3.0.** Primeiro agente Windows instalado e validado no notebook `Boanerges`.

- **Proprietario unico:** identificacao GitHub OAuth validada pelo ID do titular; nao significa acesso ao codigo via GitHub.
- **MCP HTTPS:** `https://nexo.neuro-diagnosis.tech/mcp`, autenticacao OAuth obrigatoria. ChatGPT plugin ainda nao validado por chamada real.
- **Gateway Docker:** `nexo-gateway` (healthy), com `list_devices` agora lendo o inventario persistido.
- **Agente privado:** `nexo-agent-hub` (healthy), sem porta publica/Traefik, na VPN `172.16.4.21:8001`; acessado pelo peer WireGuard `boanerges` por `http://10.8.0.1:18767`.
- **Acesso:** apenas peer de origem `10.8.0.2`; regras DNAT, SNAT e ACL especificas para o NEXO; `nexo-wg-agent-route.timer` reconcilia a cada minuto.
- **Notebook:** `%LOCALAPPDATA%\NEXO\source\notebook\nexo_agent.py`; credencial individual em `%LOCALAPPDATA%\NEXO\agent.json` (NAO commitar/copiar). Inicia via `pythonw` e `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` ao entrar no Windows. Um processo apenas.
- **Comunicacao comprovada:** cadastro inicial pelo WireGuard, heartbeat e inventario online na VPS. Intervalo heartbeat 60 segundos; status online ate 150 segundos desde o ultimo registro.
- **Permissoes agente 0.1.0:** **somente heartbeat**, sem executar comandos, ler arquivos ou gerenciar Git. STI ainda nao conectado ao NEXO.
- **Cadastro inicial:** habilitado apenas para primeiro dispositivo e fechado na base apos este primeiro registro. Novo equipamento requer aprovar um segundo cadastro, sem remover notebook.
- **Franquia:** nao foi feito teste de consumo da franquia Codex/Work ou validacao de plugin no ChatGPT normal.

Verificacao segura na VPS (sem mostrar credenciais):

```bash
docker ps --filter name=nexo --format '{{.Names}} {{.Status}}'
docker exec nexo-gateway python -c 'from device_registry import list_devices; print(list_devices())'
sh /opt/nexo-commander/scripts/nexo_wg_agent_route.sh --check
systemctl is-active nexo-wg-agent-route.timer
```

---


Gateway MCP em Python com container Docker independente para equipamentos autorizados.

## Estado atual: v0.2 (PRIVADO)
- Container **nexo-gateway** saudavel na VPS. MCP: `/mcp`; liveness: `/health`.
- Disponivel **somente** em `127.0.0.1:18765`; modo `local-only` sem autenticacao, NAO usar na internet.
- Ferramentas nesta etapa: `ping` e `list_devices` (ainda sem agentes).
- Codigo de GitHub OAuth preparado e testado com verificacao do ID numerico do proprietario.
- **Publicacao HTTPS ainda NAO ativada.** A camada externa nao faz parte do deploy normal.
- Sem GitHub Actions, Codex ou deploy automatico.

## Dominio oficial escolhido: Hostinger
Vamos usar `nexo.neuro-diagnosis.tech`, aproveitando o DNS Hostinger do dominio `neuro-diagnosis.tech`, a mesma VPS e seu Traefik/Let's Encrypt existente. Os containers do Neuro Diagnosis nao sao alterados.

1. No painel de DNS da Hostinger, criar registro **A**: nome `nexo`, destino `76.13.121.172` (TTL padrao ou 300). Conferir `dig +short A nexo.neuro-diagnosis.tech`.
2. No GitHub: **Settings > Developer settings > OAuth Apps > New OAuth App**. Application name: `NEXO Commander`; Homepage URL: `https://nexo.neuro-diagnosis.tech`; Authorization callback URL: `https://nexo.neuro-diagnosis.tech/auth/callback`. Criar o app e guardar Client ID/Secret.
3. **Jamais compartilhar o Client Secret pelo chat ou commitar no repositorio.** Gravar no host em `/etc/nexo/oauth_client_secret` (arquivo restrito ao root e GID 10001, `0640`, para o processo nao-root dentro do container). Usar `chown root:10001` e `chmod 0640`.
4. No host, guardar `/etc/nexo/oauth.env` (root 0600) com:
   - `NEXO_PUBLIC_BASE_URL=https://nexo.neuro-diagnosis.tech`
   - `NEXO_GITHUB_CLIENT_ID=<client id>`
   - `NEXO_ALLOWED_GITHUB_ID=<id numerico da unica conta GitHub autorizada>`
5. **Primeiro ativar OAuth SEM HTTPS publico** e testar que uma chamada MCP anonima falha. Executar dentro de `/opt/nexo-commander`:
   ```bash
   docker compose --env-file /etc/nexo/oauth.env -f compose.yaml -f compose.oauth.yaml -p nexo-gateway up -d --no-deps
   docker compose --env-file /etc/nexo/oauth.env -f compose.yaml -f compose.oauth.yaml -p nexo-gateway ps
   ```
   Checar logs, `/health` e `401 Unauthorized` numa chamada anonima a `/mcp` (POST JSON-RPC initialize). Se nao rejeitar acesso, NAO prosseguir.
6. Somente com autenticacao validada, habilitar **a camada HTTPS opt-in**:
   ```bash
   docker compose --env-file /etc/nexo/oauth.env -f compose.yaml -f compose.oauth.yaml -f compose.https.yaml -p nexo-gateway up -d --no-deps
   ```
   Confirmar certificado Let's Encrypt valido, descoberta OAuth publica, login do proprietario e negacao de outras contas. Se houver falha, retirar a camada HTTPS e manter somente o container local.

**Cuidado**: Compose precisa dos tres arquivos ao executar novos `up` depois da ativacao; omitir overlays em operacoes de atualizacao remove suas configuracoes.

## Testes locais antes de OAuth
```bash
cd /opt/nexo-commander
docker compose -p nexo-gateway up -d --build --no-deps
python3 tests/smoke_http.py
curl --fail http://127.0.0.1:18765/health
```

O servidor OAuth foi preparado usando o FastMCP e verifica a identidade exclusivamente pelo GitHub ID; o login nao da acesso a repositorios via GitHub MCP nem substitui as regras por maquina e diretorio dos futuros agentes.

## Regra de seguranca
Nenhum acesso a terminal, arquivos, Git ou maquinas foi publicado. Integracao no ChatGPT normal (sem Work/Codex) e consumo de franquia **ainda precisam ser demonstrados por teste real**. A publicacao so pode ocorrer apos validar autenticação e TLS.

## Canal privado WireGuard (usuario unico)

O unico proprietario NEXO e o titular da conta GitHub autorizada pelo OAuth. O peer WireGuard `boanerges` e atualmente `10.8.0.2`, e permanece independente dos agentes (STI/notebook). Os peers `valentim` e `mariano` nao recebem autorizacao para acesso NEXO. Nao reutilizar a mesma identidade/chave WireGuard em dois dispositivos **simultaneamente**; agentes futuros podem ter peers separados, sempre pertencentes ao mesmo proprietario.

O NEXO so ingressa na rede do `wg-easy` mediante overlay explicito `compose.vpn.yaml`. Esse overlay fornece endereco interno `172.16.4.20`. O script separado adiciona somente DNAT de origem `10.8.0.2` para `10.8.0.1:18766`; ele NAO modifica `VPN_RESTRICTED`, outras regras ou peers. A aplicacao continua exigindo OAuth; **agentes NEXO ainda nao estao implementados**.

Ativacao manual, mantendo os overlays anteriores OAuth e HTTPS:

```bash
cd /opt/nexo-commander
docker compose --env-file /etc/nexo/oauth.env -f compose.yaml -f compose.oauth.yaml -f compose.https.yaml -f compose.vpn.yaml -p nexo-gateway up -d --no-build --no-deps
sh scripts/nexo_wg_route.sh --check
sh scripts/nexo_wg_route.sh --apply
```

Remocao apenas da rota NEXO: `sh scripts/nexo_wg_route.sh --remove`. A regra e o filtro sao reconciliados por `nexo-wg-route.timer` (systemd, a cada minuto) para resistir a reinicios do `wg-easy`. A instalacao na VPS deve habilitar o timer explicitamente; confirmar `systemctl is-active nexo-wg-route.timer`. A politica VPN bloqueia qualquer outro peer para o IP interno NEXO, inclusive acessos diretos. Nunca ampliar o source IP para toda a subrede VPN. **Ainda falta validar o acesso a partir do peer WireGuard real e instalar agentes STI/notebook; nao reutilizar a mesma chave de peer em duas maquinas simultaneamente.**


## Edicao de projetos pelo notebook — NEXO 0.5.0 / Agent 0.3.0

O agente Windows opera **somente** na pasta real do Windows **Desktop/Projetos**, com suporte a Desktop redirecionado. Ferramentas MCP: `list_files`, `read_file`, `write_file`, `patch_file`. Caminhos devem ser relativos a essa pasta. A API nao executa comandos, nao remove arquivos e nao edita fora do escopo. Alteracoes requerem SHA-256 da leitura previa (ou `NEW` para criar); operacoes sao atomicas com backup automatico.

**Politica de backup/NVMe (obrigatoria):** os backups sao internos ao NEXO em `%LOCALAPPDATA%\\NEXO\\backups`, fora do Desktop/OneDrive. **No maximo 2 versoes por arquivo**, expiram apos **72 horas**, e todos juntos nao podem exceder **20 MiB**. Limpeza ocorre antes e apos gravacoes e a cada hora pelo agente, inclusive sem novas gravacoes. Apenas arquivos com nome no formato criado pelo NEXO sao apagados; arquivos dos projetos e arquivos desconhecidos nunca sao varridos. O historico de backup e temporario, nao substitui controle de versao/Git.

Execute a atualizacao do agente pelo script `notebook/update_agent.ps1` apos sincronizar a main. O script valida separadamente `test_readonly_security.py` e `test_project_files.py` ANTES de reiniciar o agente antigo. Versoes do agente anteriores a 0.3.0 nao podem receber tarefas Desktop/Projetos. No ChatGPT e preciso atualizar a descoberta de ferramentas MCP para usar as novas funcoes.
