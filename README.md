# NEXO Commander

Gateway MCP privado, desenvolvido em Python, para maquinas autorizadas do proprietario.

## V0.2 — Preparacao OAuth
- Container dedicado `nexo-gateway`; acesso somente na VPS: `127.0.0.1:18765`.
- MCP streamable HTTP `/mcp`; saude em `/health`.
- Ferramentas por enquanto: `ping` e `list_devices` (sem agentes).
- Dois modos explicitos: `local-only` (sem autenticacao, SEM acesso externo), `oauth` (GitHub OAuth 2.1 via FastMCP).
- O modo OAuth rejeita configuracoes incompletas; valida exclusivamente o ID GitHub autorizado.
- NENHUM proxy publico, Traefik ou DNS foi configurado nesta fase.
- Sem CI/CD automatico. Deploy manual e auditado.

## Rodar em modo local, sem exposicao externa

```bash
cd /opt/nexo-commander
docker compose -p nexo-gateway up -d --build
curl --fail http://127.0.0.1:18765/health
python3 tests/smoke_http.py
```

## Preparar OAuth (NAO ativar ate validar HTTPS)
1. Criar registro DNS A para `nexo.somosoenigma.com.br` apontando ao IP da VPS (apos aprovacao).
2. Criar GitHub OAuth App (https://github.com/settings/developers) com callback `https://nexo.somosoenigma.com.br/auth/callback`, permissao `read:user`.
3. Gravar o **Client Secret somente na VPS** em `/etc/nexo/oauth_client_secret`, permissoes 600 root; NUNCA commitar.
4. Informar as variaveis no ambiente seguro de deploy:
    - `NEXO_MODE=oauth`
    - `NEXO_PUBLIC_BASE_URL=https://nexo.somosoenigma.com.br`
    - `NEXO_GITHUB_CLIENT_ID=<public ID>`
    - `NEXO_ALLOWED_GITHUB_ID=<numeric GitHub account ID>`
5. Ativar `compose.oauth.yaml` somente depois de verificar a autenticacao.
6. Ligar Traefik HTTPS exclusivamente quando checagens 401, OAuth discovery e login funcionarem.

O provedor OAuth usa GitHub so para identidade; nao usa GitHub como executor de codigo. Apenas o login autorizado pode receber acesso.

## Validações
```bash
python3 tests/smoke_http.py
docker compose -p nexo-gateway ps
```

## Politica
NUNCA expor o modo `local-only` ao publico. O Gateway nao tem ainda agente Windows nem acesso a shell.
