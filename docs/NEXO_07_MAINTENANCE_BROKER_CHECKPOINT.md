# NEXO 0.7 — Broker de manutenção privilegiada (checkpoint, 15/10/2026)

## Status exato

**Protocolo e testes registrados no GitHub, ainda NÃO homologados nem implantados.** Gateway de produção permaneceu em `0.7.0-preview.1`, com VPS BTA e STI01 online. O agente BTA permanece rootless (usuário `nexo-agent`), e o broker **de leitura** anteriormente validado continua responsável pelas consultas Docker. Nenhum processo, serviço, contêiner, volume ou peer foi modificado nesta etapa.

Novos arquivos:
- `scripts/nexo_maintenance_broker.py`: processo local separado, ainda não instalado; protocolo fechado `prepare / inspect / cancel` em socket Unix, comparação do UID real do cliente via `SO_PEERCRED`, catálogo exato de 4 pares operação/recurso, desafio de 90 segundos, nonce aleatório e SHA-256 de manifesto. Estado persistido em SQLite root-only, com recusa de segundo desafio para o mesmo plano.
- `tests/test_maintenance_broker.py`: testes projetados para expiração, plano repetido, UID inválido, recurso adulterado, tentativas de `approve / authorize / execute`, campos extras e requisições excedentes.

**Bloqueio intencional:** `execute()` lança `PermissionError` incondicionalmente; NÃO existe executor de `docker.restart`, `systemd.restart` ou `git.fetch`, e o socket NÃO oferece ações de aprovação ou execução. O desafio de 90 segundos NÃO é uma autorização de 90 segundos. O login Github do painel também NÃO equivale a prova independente de consentimento.

## Regras para a fase seguinte

1. **Identidade do proprietário independente da sessão GitHub:** preferir WebAuthn/passkey autenticada por dispositivo com verificação local do desafio canônico. A assinatura deverá cobrir o identificador de plano, dispositivo, recurso, operação exata, nonce, expiração e versão do protocolo.
2. **Prova vinculada ao broker:** não confiar num booleano `approved` vindo do Gateway, numa mensagem do modelo, em senha persistida no arquivo do agente ou em meros tokens de sessão do painel.
3. **Antirrepetição:** armazenar o identificador de desafio como consumido em transação atômica ANTES de permitir uma mutação; rejeitar mudanças do alvo e da operação entre prévia, consentimento e execução, e revalidar o estado do recurso imediatamente antes.
4. **Privilégios mínimos:** processo root separado do agent poller, socket local com `SO_PEERCRED` e diretórios root-only. Não adicionar `nexo-agent` ao grupo `docker`, `sudo` ou dar-lhe um shell privilegiado.
5. **Execução restrita:** inicializar com uma só operação não destrutiva e um alvo NEXO, com lista literal de binários/argumentos, sem `sh -c`, argumentos livres ou manipulação de outros projetos. Reinícios, exclusões, alterações de firewall e volumes exigirão aprovação adicional e homologação específica.
6. **Auditoria e recuperação:** registrar cada transição antes/depois em storage root-owned com cadeia de hashes e exportação independente futura; capturar saída truncada, timeout e estado final. Garantir rollback e impedir que reiniciar o próprio Gateway elimine a trilha de autorização.

## Validação pendente

**Nenhum teste automatizado desses arquivos novos foi executado.** A criação de um diretório de staging na VPS foi bloqueada pelas verificações de segurança do canal remoto. Uma alteração incremental posterior ao protocolo foi igualmente bloqueada. Não tentar contornar bloqueios por outro comando ou ferramenta. A revisão de segurança e os testes precisam ocorrer em ambiente explicitamente autorizado, antes de instalar um serviço privilegiado.

Critérios de aceite: sintaxe Python, suíte de testes NEXO completa, validação anti-replay e credenciais, recusa de `execute`, teste de SO_PEERCRED, limites de payload, falha na verificação de auditoria, instalação em homologação, rollback, aprovação do proprietário para qualquer ação crítica real.

**Próxima decisão de arquitetura:** implementar o desafio WebAuthn/passkey com chave pública registrada em diretório protegido do broker, evitando exigir login no terminal VPS a cada operação. Não habilitar o executor privilegiado até essa confirmação independente estar homologada.
