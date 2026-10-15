# NEXO 0.7.4 — WebAuthn independente do broker (checkpoint 15/10/2026)

## Situação comprovada

- **Código em GitHub/main e imagem CANDIDATA local `nexo-gateway:0.7.4` construída e testada. NÃO publicada no Gateway.**
- Gateway de produção permanece `nexo-gateway:0.7.3`, com WebAuthn da primeira fase e OAuth GitHub em funcionamento. Hub permanece `nexo-gateway:0.7.2`. Agente BTA continua rootless como `nexo-agent` (UID999).
- **141 testes passaram** dentro da imagem candidata em contêiner isolado, sem rede.
- Prova adicional real: contêiner de teste `nexo-maintenance-proof:0.1.0` com `--network none --cap-drop ALL --read-only`, socket root:grupo nexo-agent 0660, chave de teste temporária (NÃO do proprietário). Cliente UID999 assinou desafio WebAuthn com ECDSA real, root broker verificou, rejeitou replay e recusou ação `execute`. Mensagem `BROKER_SOCKET_REAL_ECDSA_OK`. Contêiner temporário parado e removido depois; NEXO produção inalterado.
- Preparação local de teste em `/opt/nexo-releases/broker-webauthn-stage-20261015`. Imagens compiladas: `nexo-gateway:0.7.4` e `nexo-maintenance-proof:0.1.0`; a imagem 0.7.3 permanece disponível para rollback.

## Modelo de confiança

1. O Gateway faz OAuth proprietário e exige CSRF; novo botão só aparece se `NEXO_BROKER_PROOF_ENABLED=yes`. Sem este overlay, nenhuma nova rota UX aparece.
2. O broker cria seu **próprio desafio**, vinculado a `plan_id`, dispositivo BTA, operação literal, alvo literal, manifesto, nonce e prazo de **90s**. Reutilização de desafio é rejeitada.
3. O broker verifica ele mesmo a assinatura WebAuthn, origem `https://nexo.neuro-diagnosis.tech`, RP ID exato, credencial fixada em `/etc/nexo/owner-passkey.json` root 0600 e o bit user-verified. **O status `preview_verified` do Gateway NÃO é usado como autorização.**
4. A chave privada nunca sai do autenticador Android. A chave pública antes registrada pelo Gateway é transferida **uma única vez**, após confirmação humana do seu fingerprint, ao arquivo root-only do broker.
5. O agente sem root apenas encaminha a prova pelo socket Unix. **Não** pertence ao grupo docker. Windows STI e notebook continuam editando arquivos escopados normalmente sem autorização do painel.
6. O broker executa em contêiner próprio, **sem rede**, **sem socket Docker**, **sem capacidades Linux**, com sistema de arquivos somente leitura, limites de PID/memória, e duas montagens graváveis restritas a seu socket e banco SQLite.
7. **Nenhuma operação administrativa é executável.** `execute()` lança `PermissionError`, e nenhum caminho de IPC aceita `execute/authorize/approve`. Uma assinatura verificada retorna `signature_verified_preview_only`, `executable=false`.

## Próximo passo obrigatório: confirmação única do proprietário no terminal da VPS

Já verificado: a base do Gateway está acessível no volume Docker esperado, existe exatamente uma passkey ativa, `/etc/nexo` é root:root 0750 e o broker ainda **não** recebeu a chave pública em `/etc/nexo/owner-passkey.json`. **Não** gerar novo segredo WebAuthn nem recadastrar a passkey.

Executar pessoalmente no terminal Hostinger:

```bash
sudo python3 /opt/nexo-releases/broker-webauthn-stage-20261015/scripts/prepare_nexo_broker_runtime.py
```

O programa exibe o **fingerprint da chave pública** já cadastrada e solicita confirmação digitando `PIN <12 primeiros caracteres exibidos>`. Não enviar o fingerprint completo, segredos ou dados de conta por chat. O script cria apenas `/etc/nexo/owner-passkey.json` (root:root 0600), `/etc/nexo/nexo-maintenance.env` (root:root 0600, UID/GID numéricos), `/run/nexo-maintenance` (root:nexo-agent 0750) e `/var/lib/nexo-maintenance` (root:root 0700). Não reinicia nada e não cria autorização para operações.

**Não repetir se o script falhar após pinagem parcial.** Inspecionar o estado antes de reparar e preservar a credencial original.

## Depois da pinagem (precisa nova aprovação para reinício)

Com confirmação explícita do proprietário para a janela de publicação:
1. Iniciar **somente** o contêiner de broker de assinatura pelo `compose.maintenance-proof.yaml` com `/etc/nexo/nexo-maintenance.env`; conferir socket root:nexo-agent 0660 e saúde.
2. Instalar drop-in opcional `systemd/nexo-agent-proof-bridge.conf`, mantendo o usuário `nexo-agent`, suas credenciais systemd e o rollback para o drop-in rootless anterior; reiniciar somente `nexo-linux-agent.service` e validar heartbeat BTA.
3. Publicar **somente Gateway** `0.7.4` com as sobreposições OAuth, HTTPS, VPN, aprovação, passkey e **`compose.broker-proof-preview.yaml`**. Evitar reiniciar o hub, WireGuard ou contêineres de outros projetos. Validar saúde e reconexão OAuth ChatGPT antes de encerrar a publicação.
4. Criar plano administrativo **somente prévia**. Proprietário clica em `Verificar assinatura no broker (teste sem execução)` no Android e confirma biometria. Verificar a mudança de estado no banco SQLite protegido do broker, sem confiar em `preview_verified` do Gateway.
5. Em qualquer regressão, remover o drop-in do agente se aplicável e restaurar Gateway 0.7.3 usando o lançamento `passkey-feedback-20261015`, preservando volumes OAuth e banco de passkeys. Parar apenas o contêiner de broker; manter chaves públicas e dados root-only para diagnóstico. Não excluir conteúdo.

## Restrições deliberadas

Nenhuma ação destrutiva, reinício de serviço operacional ou deploy crítico foi autorizado pela simples aprovação desta implementação. O broker de manutenção ainda NÃO foi implantado com a passkey real. Reapresentar uma confirmação por tarefa para cada ação crítica futura.

Arquivos principais: `scripts/nexo_owner_proof.py`, `scripts/nexo_maintenance_broker.py`, `scripts/pin_nexo_owner_passkey.py`, `scripts/prepare_nexo_broker_runtime.py`, `scripts/nexo_maintenance_client.py`, `gateway/broker_passkey_bridge.py`, `compose.maintenance-proof.yaml`, `compose.broker-proof-preview.yaml`.
