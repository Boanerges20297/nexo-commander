# STI: server de homologacao Django ÔÇö pedido de aprovacao NEXO
## Diagnostico
- `request_task_approval(..., operations=["run_process"])` retorna `Invalid request scope` **por desenho de seguranca**. Nao ampliar esse escopo.
- `request_command_execution` aceita apenas diagn├│sticos allowlisted curtos; nao iniciar `runserver` por esse metodo.
- O NEXO Remote possui a autorizacao de uso unico `terminal_critical`. A nova politica classifica `manage.py runserver` e `Start-Process` como **critical** em vez de **normal**, sem abrir comandos diagnosticos.
- O Gateway gera `approval_required` com hash do comando exato, session/instance/device, exibe no portal do proprietario e so permite encaminhamento mediante aprovacao e reenviar os mesmos bytes enquanto valida.
- Nem a alteracao do codigo nem o pedido de aprovacao executam automaticamente o servidor.
## Homologacao protegida
- Usar exclusivamente STI01 e `somos-o-enigma-web`.
- `config.settings.qa_local` exige `SOMOS_QA_LOCAL_ONLY=1`, limita `runserver` a `127.0.0.1:8873`, banco SQLite exclusivo em TEMP, midia privada fora da publica e comentarios desabilitados.
- Nenhuma senha, conta ou arquivo real deve ser copiado para QA.
- O agente residente executa como usuario STI01, sem elevacao.
- Para parar, interromper a sessao que iniciou o Django. Verificar que a porta nao permaneceu aberta.
- A instalacao do Gateway nao foi modificada por este commit: a nova classificacao so passa a valer apos deploy **separado, autorizado, testado e com rollback**.
- Nunca mudar a diagnostica allowlist para permitir shells, `-c` ou `runserver`. Nao contornar bloqueio adicional da plataforma.
## Evidencia
- No STI, `python -m unittest discover -s tests -p test_terminal_policy.py -q`: 11 testes OK.
- `python -m unittest discover -s tests -p test_qa_terminal_approval.py -q`: 4 testes OK.
- Su├¡te multiplataforma: 232 testes, 60 erros sob Windows (faltam `webauthn`, arquivos temporarios bloqueados). **Nao homologada integralmente.**
- Qualquer ativacao ainda precisa de autorizacao humana do portal e validacao de saude do Gateway sem regressao.
## Correcao adicional do classificador Git
O classificador antigo nao detectava comandos Git mutantes usando as opcoes globais de diretorio (`git -C`). Corrigido neste branch para exigir aprovacao tambem para commit, push, reset e force push com essas opcoes. Testes de regressao incluidos.
