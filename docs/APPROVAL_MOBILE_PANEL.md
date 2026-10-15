# NEXO — Aprovação pelo celular (versão preparada)

## Estado atual
O código do painel está no GitHub e passou nos testes isolados na VPS; **não está habilitado publicamente**. A produção mantém o NEXO atual e as autorizações pelo terminal até a validação manual do navegador.

## Autenticação
- Painel: `https://nexo.neuro-diagnosis.tech/approve`
- Login OAuth independente, via conta GitHub do proprietário, cujo ID numérico deve corresponder a `NEXO_ALLOWED_GITHUB_ID`.
- **Adicionar ao OAuth App do GitHub** a URL de callback exata:
  `https://nexo.neuro-diagnosis.tech/approve/oauth/callback`
- Preservar a URL já usada pelo MCP: `https://nexo.neuro-diagnosis.tech/auth/callback`.
- Não habilitar *wildcard matching*: usar callback(s) exato(s).
- O login da página não herda a autenticação dos recursos MCP; a proteção é independente em cada rota, com cookie Secure/HttpOnly/SameSite, estado OAuth único de cinco minutos, sessão temporária, POST com verificação Origin e token CSRF.
- Não expor credenciais nem links com tokens de aprovação ao ChatGPT.

## Operação
1. A solicitação de tarefa apenas cria um pedido pendente; **não concede permissão**.
2. Proprietário entra no painel pelo navegador e confere descrição, máquina, operações permitidas e prazo.
3. Botões de autorizar/recusar são POST autenticados, protegidos contra CSRF. Nenhuma mudança é feita por GET.
4. Aprovada a tarefa, o Gateway usa a autorização existente no SQLite. Um botão permite revogar.
5. Ações destrutivas não são oferecidas pelo painel nesta etapa.

## Implantação (após configurar OAuth Callback)
1. Atualizar o release do Gateway em um diretório separado, sem resetar o checkout original.
2. Executar a suíte de testes no contêiner **isolado** e executar `docker compose config --quiet` com os quatro overlays de produção.
3. Confirmar `NEXO_APPROVAL_WEB_ENABLED=yes` apenas após a configuração e revisão.
4. Fazer deploy **apenas** de `nexo-gateway` e `nexo-agent-hub`, mantendo os volumes OAuth/dispositivos.
5. Verificar `/health`, o conector MCP, /approve sem cookie, retorno do GitHub, acesso com conta autorizada e sessão inválida.
6. Testar uma tarefa inofensiva até a revogação, sem acesso a serviços de outros projetos.
7. Rollback: desabilitar flag e restaurar a imagem anterior, preservando os volumes e os outros contêineres.

## Advertências
- GitHub OAuth e HTTPS reduzem riscos, mas não demonstram sozinhos ausência de vulnerabilidades.
- O usuário nunca precisa conceder poder administrativo pelo link; o painel só autoriza permissões previamente definidas no Gateway.
- Administrar Docker e shell privilegiado ainda requer um broker separado que não permita contornar a confirmação de operações destrutivas.

## Sessões do proprietário — NEXO 0.5.4 (15/10/2026)
- O navegador recebe um cookie `Secure`, `HttpOnly`, `SameSite=Lax`, com `Max-Age=900` (15 minutos).
- O Gateway confere a expiração absoluta a cada GET/POST, inclusive para formulários já abertos, sem renovação por atividade.
- A migração para o cookie `__Host-nexo-owner-session-v2` e a tabela `nexo_portal_sessions_v2` revoga todos os cookies anteriores. Na implantação, o registro da única sessão legada foi excluído (`old_sessions_before=1`, `old_sessions_after=0`).
- Ao expirar, uma tentativa de aprovação redireciona para o login; o CSRF da sessão anterior deixa de ser aceito.
- O login GitHub pode usar a sessão GitHub que já está aberta e não obrigar a digitar senha novamente. Para verificação independente em operações críticas, planejar confirmação adicional (passkey/WebAuthn ou outro segundo fator), não presumir que 15 minutos impedem acesso em dispositivo desbloqueado.
- Validações isoladas: 39 testes passaram na VPS. Deploy de `nexo-gateway:0.5.4` com `nexo-agent-hub` mantido intacto. HTTPS público e ping MCP confirmados.
