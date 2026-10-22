# NEXO — Identidade root separada para Pronto-Ar

Estado: codigo conciliado em main; cadastro da identidade e instalacao do processo root na Pronto-Ar ainda pendentes.

## Modelo de seguranca

- NEXO_ROOT_REMOTE_DEVICE_ID preserva a identidade privilegiada existente da BTA.
- NEXO_ROOT_REMOTE_EXTRA_DEVICE_IDS e a allowlist explicita de identidades root adicionais, separadas por virgula. Usar no gateway e no agenthub por meio do overlay compose.root-extra.yaml.
- Cada VPS precisa de UUID e segredo de agente distintos no registro de dispositivos; a identidade normal prontoar com usuario nexo-agent nao deve ser reaproveitada como root.
- O desafio WebAuthn e vinculado ao ID e a instancia do agente. Leases de 15 minutos sao independentes. A interface exibe a maquina alvo e permite revogacao individual.
- O broker docker_diagnostics continua limitado a identidade original da BTA; a expansao nao concede Docker API a segunda VPS.
- Porta 8001 do AgentHub fica estritamente privada. O tunel atualmente configurado na Pronto-Ar encaminha 127.0.0.1:18767 para esse endpoint.

## Requisitos antes de implantar

1. Validar a branch e executa-la em ambiente isolado. Em 22/10/2026, a suite unittest discover passou 271/271 testes num container sem rede e com filesystem somente leitura.
2. Gerar credencial aleatoria exclusiva NA PROPRIA Pronto-Ar, armazenada somente em arquivo root-only 0600; registrar no Gateway apenas o hash que o agente NEXO espera. Nunca imprimir/copiar o segredo no ChatGPT, logs ou Git.
3. Instalar uma SEGUNDA unidade systemd root; nao modificar a unidade prontoar-nexo-remote.service que executa como nexo-agent.
4. O codigo Python executado por root deve ser copiado de blob canonical GitHub verificado para um diretorio root-owned. Nao executar como root codigo localizado no diretorio gravavel pelo servidor web ou pelo agente sem privilegio.
5. Publicar a imagem Gateway+AgentHub da main com o novo overlay e rollback pronto; preservar todas as demais overlays e rede WireGuard existentes.
6. Aprovar via passkey um pedido root da Pronto-Ar e confirmar que nao aprove automaticamente a BTA; revogar apenas a Pronto-Ar e conferir auditoria.
7. Somente depois desligar o DC Remote da Pronto-Ar se o proprietario solicitar.

Nao iniciar o segundo agente root nem atualizar o Gateway sem a identidade adicional corretamente cadastrada, testes e plano de retorno.