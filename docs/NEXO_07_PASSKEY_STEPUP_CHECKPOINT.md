# NEXO 0.7 — Passkey do proprietário (checkpoint de homologação)

**Situação em 15/10/2026:** implementação de backend e interface WebAuthn no GitHub, **desligada por padrão**. **NÃO instalada, NÃO testada em navegador nem homologada na VPS.** Gateway e hub em produção permanecem na imagem `nexo-gateway:0.7.0-preview.1`, sem alteração nos serviços. O agente Linux `nexo-agent` continua sem root.

## O que foi implementado

- `gateway/passkey_stepup.py`: cerimônias de cadastro e autenticação com `py_webauthn`, `webauthn==2.6.0` fixado no `gateway/requirements.txt`. Usa `verify_registration_response` e `verify_authentication_response` com `require_user_verification=True`.
- `gateway/passkey_routes.py`: formulário de primeira inscrição e confirmação de identidade por plano em `/approve/passkeys`, JavaScript mesmo domínio, endpoint JSON `/approve/passkeys/api`. O browser chama `navigator.credentials.create/get`.
- `gateway/approval_portal.py`: adiciona o link e anexa as rotas **apenas** quando `NEXO_PASSKEY_ENABLED=yes`. Por padrão não existe link e não há rota.
- `gateway/Dockerfile`: inclui os dois módulos adicionais; **a imagem em execução na VPS não foi reconstruída nem substituída**.
- `tests/test_passkey_stepup.py` e `tests/test_passkey_routes.py`: testes escritos de sessão, CSRF, token inicial, expiração, troca de alvo, assinatura reutilizada, origem HTTPS e ações administrativas inexistentes.

## Controles e limitações

1. **Não basta uma sessão GitHub:** cadastrar a primeira passkey exige `NEXO_PASSKEY_BOOTSTRAP_SHA256`, hash SHA-256 de um segredo aleatório de 256 bits produzido pessoalmente no terminal da VPS. O token puro só é inserido pelo proprietário na página; **nunca** deve ir para GitHub, logs ou chat. Não definir um token curto/memorável. O servidor contabiliza no máximo cinco tentativas de início. Uma passkey ativa impede nova inscrição sem recuperação supervisionada na VPS.
2. **Domínio exato:** aceita unicamente `https://nexo.neuro-diagnosis.tech` (`RP_ID=nexo.neuro-diagnosis.tech`), HTTPS obrigatório. A assinatura inclui desafio imprevisível e a biblioteca valida origem, RP ID, assinatura e bit `user_verified`.
3. **Escopo exato:** os desafios de confirmação são derivados de plano, dispositivo, operação, recurso, manifesto SHA-256 e um nonce aleatório. O plano é reconstruído e verificado de novo antes de guardar prova.
4. **Sessão/CSRF:** o endpoint exige a sessão GitHub do NEXO (15 minutos) e token CSRF, além de rejeitar indicadores cross-origin explícitos. Cerimônia amarrada ao hash da sessão, expira em 180 segundos no cadastro e 90 segundos na confirmação; tentativa de conclusão consome o desafio uma única vez, mesmo se inválida.
5. **Rate limit/antirrepetição:** até quatro cerimônias pendentes por sessão; limites de payload, verificação de contador do autenticador e atualização transacional.
6. **Não executa nada:** uma confirmação bem-sucedida retorna `state=preview_verified`, `executable=false`. Não gera job, não cria permissão, não chama Docker/systemd/Git, não reinicia serviços e não reabilita `admin_plans.execute_plan`.
7. **A verificação criptográfica do broker privilegiado continua pendente.** As chaves públicas atualmente seriam mantidas no banco do Gateway. Esse banco **não será aceito como autoridade pelo broker root**; futuramente o broker deve validar ele próprio a asserção WebAuthn e usar uma chave pública de confiança provisionada/confirmada sob custódia root. Nunca confiar em `owner_approved=true`, `preview_verified` ou outro booleano enviado pelo Gateway.

## Preparação para homologação (NÃO executar automaticamente)

- Usar Python >=3.12, instalar `webauthn==2.6.0` em imagem de testes isolada e verificar compatibilidade com `fastmcp==3.4.8`.
- Executar primeiro `python -m unittest discover -s tests -p 'test_*.py'` em ambiente **local/autorizado**, mais testes de integração WebAuthn com navegador Android real. Os testes unitários criados usam mocks do verificador criptográfico para exercitar fluxo; não comprovam uma assinatura real.
- Revisar com cuidado os fluxos de bootstrap/recovery, CSP e armazenamento das chaves antes de ativar qualquer rota web.
- Se aprovado, produzir hash de segredo **aleatório**, guardar a configuração fora do repositório, habilitar `NEXO_PASSKEY_ENABLED=yes` apenas em homologação. Jamais publicar ou compartilhar o token puro.
- Para produção, registrar primeiro credencial WebAuthn do proprietário **sem habilitar operação administrativa**, validar passo-a-passo expiração, erro de biometria, assinatura de origem errada, replay, sessão encerrada e dispositivo não cadastrado.
- Em caso de incompatibilidade, manter `NEXO_PASSKEY_ENABLED=no`, sem reiniciar serviços existentes. A operação administrativa privilegiada permanece bloqueada em todos os cenários.

## Checkpoint de segurança

Passkeys, uma vez validadas, serão fator independente do SSO GitHub. Porém uma passkey sozinha **não comprova autorização para executar no broker**: a assinatura deverá ser verificada novamente pelo broker root com armazenamento de confiança próprio e vinculação à ação exata. **Nenhuma função privilegiada está liberada nesta entrega.**
