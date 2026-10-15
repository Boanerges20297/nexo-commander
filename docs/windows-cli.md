# NEXO Commander - operacao Windows

O CLI gerencia apenas o agente NEXO, sem modificar WireGuard, outros programas ou as credenciais locais do dispositivo.

## Comandos

| Comando | Funcao |
| --- | --- |
| `nexo install` | Verifica o codigo/testes, cria o comando no PATH do usuario e liga auto-inicio. Nao apaga identidade. |
| `nexo start` | Inicia o agente se estiver parado, sem criar processo duplicado. |
| `nexo stop` | Para somente processos do agente NEXO. |
| `nexo restart` | Para e inicia novamente. |
| `nexo restore` | Retoma sessao local existente sem trocar device_id ou segredo. |
| `nexo status` | Mostra processo, conectividade com Gateway, registro e auto-inicio. |
| `nexo doctor` | Mostra diagnostico da rede e log recente. |
| `nexo logs` | Mostra 30 linhas do log. |
| `nexo update` | Git pull --ff-only, roda dois conjuntos de testes e so entao reinicia agente ativo. |
| `nexo autostart on/off` | Habilita/desabilita inicializacao no login do Windows. |

Arquivos do NEXO: `%LOCALAPPDATA%\NEXO`. Escopo de projetos: **somente `Desktop/Projetos`**. O comando de atualizacao nao modifica a VPN.

## Atualizar um computador ja instalado (uma vez)

No PowerShell, abra a sessao local e execute:

```powershell
git -C "$env:LOCALAPPDATA\NEXO\source" pull --ff-only
if ($LASTEXITCODE -eq 0) {
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\NEXO\source\notebook\nexo.ps1" install
}
```

Depois abra um novo terminal:

```powershell
nexo status
nexo doctor
```

A criacao de `nexo.cmd` em `%LOCALAPPDATA%\NEXO\bin` e a adicao deste diretorio ao PATH do usuario acontecem durante `nexo install`. Um terminal que ja estava aberto pode precisar ser reaberto.

## Maquina nova

Requer Git para Windows, Python 3 e acesso autorizado ao repositorio privado. Clone e depois execute `nexo install`. **Instalar o software nao significa aprovar um novo dispositivo.** O servidor atual restringe o cadastro de novos dispositivos; o pareamento TOTP/Google Authenticator ainda nao foi habilitado.

## Diagnostico

Se a rede Wi-Fi bloquear a VPN, `nexo doctor` pode indicar Gateway inacessivel. O agente mantem a identidade local e tenta se reconectar ao voltar a uma rede que permita o WireGuard.

## Estado em 15/10/2026

- STI01: CLI instalado e validado (install, stop, start, restore, restart, update, doctor), credencial preservada, auto-inicio ativo.
- Boanerges: agente NEXO online; instalacao do novo CLI ainda depende de executar os comandos acima localmente, pois o Desktop Commander desse dispositivo nao estava acessivel.
