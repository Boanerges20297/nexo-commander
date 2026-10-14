# NEXO Commander

Gateway MCP proprio, em Python, para conectar maquinas autorizadas ao ChatGPT.

## Etapa 0 — Gateway isolado

- Container dedicado `nexo-gateway`; somente `127.0.0.1:18765` na VPS.
- Transporte MCP Streamable HTTP: `/mcp`; health HTTP: `/health`.
- Ferramentas: `ping` e `list_devices` (retorna lista vazia ate termos agentes).
- Nenhum acesso a arquivos, shell, Git ou Docker do host nesta etapa.
- **Nao ha autenticacao nem TLS no Gateway ainda. NUNCA publicar a porta, nem ligar ao Traefik, antes de implementar OAuth.**
- Nao usar Work/Codex automaticamente para esta implantacao.

## Requisitos e implantacao

Docker com Compose, no host da VPS:

```bash
cd /opt/nexo-commander
docker compose -p nexo-gateway up -d --build --no-deps
docker compose -p nexo-gateway ps
curl --fail http://127.0.0.1:18765/health
python3 tests/smoke_http.py
```

Para conferir sem alterar outros serviços:

```bash
docker logs --tail 30 nexo-gateway
docker ps --filter name=^/nexo-gateway$
```

## Regras

- Instancia independente; sem montar Docker socket e sem acesso ao sistema de arquivos do host.
- Sem CI/CD automático; alterações versionadas no GitHub, com deploy manual e validação.
- Autenticação OAuth, TLS, autorização por dispositivo, auditoria e testes de franquia são marcos **posteriores**.
- Não declarar a integração ao ChatGPT concluída antes de uma chamada real pelo plugin.
