# NEXO Windows CLI. Controls only NEXO; never changes WireGuard.
[CmdletBinding()]
param([Parameter(Position=0)][string]$Action='help',
      [Parameter(Position=1,ValueFromRemainingArguments=$true)][string[]]$ExtraArgs)
$ErrorActionPreference='Stop'
$homeDir=Join-Path $env:LOCALAPPDATA 'NEXO'
$source=Join-Path $homeDir 'source'
$agent=Join-Path $source 'notebook\nexo_agent.py'
$remote=Join-Path $source 'scripts\nexo_remote_agent.py'
$config=Join-Path $homeDir 'agent.json'
$log=Join-Path $homeDir 'agent.log'
$remoteLog=Join-Path $homeDir 'remote.log'
$remoteTask='NEXORemote'
$watchdogTask='NEXORemoteWatchdog'
$remoteHealth=Join-Path $homeDir 'remote.health.json'
$remoteRuntime=Join-Path $homeDir 'remote.runtime.json'
$remoteWatchdogCooldown=Join-Path $homeDir 'remote-watchdog-last-restart.txt'
$remoteEndpoint='http://10.8.0.1:18767'
$auditUrl='https://nexo.neuro-diagnosis.tech/approve/audit'
$bin=Join-Path $homeDir 'bin'
$reg='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
function Fail([string]$message) { throw ('NEXO: '+$message) }
function PythonExe {
    $found=Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $found) { Fail 'Python ausente do PATH.' }
    $exe=(& $found.Source -c 'import sys; print(sys.executable)' | Select-Object -Last 1)
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $exe)) { Fail 'Python nao operacional.' }
    return [string]$exe
}
function PythonWindow {
    $p=PythonExe
    $w=Join-Path (Split-Path -Parent $p) 'pythonw.exe'
    if (-not (Test-Path $w)) { Fail 'pythonw.exe nao encontrado.' }
    return $w
}
function Running {
    if (-not (Test-Path $agent)) { return @() }
    $pattern=[regex]::Escape($agent)
    return @(Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe' OR Name = 'python.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine -match $pattern -and $_.CommandLine -match '\-\-loop' })
}
function RemoteRunning {
    if (-not (Test-Path $remote)) { return @() }
    $pattern=[regex]::Escape($remote)
    return @(Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe' OR Name = 'python.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine -match $pattern })
}
function RemoteHealthAgeSeconds {
    if (-not (Test-Path -LiteralPath $remoteHealth)) { return $null }
    try {
        $state=Get-Content -LiteralPath $remoteHealth -Raw -Encoding UTF8 | ConvertFrom-Json
        $stamp=[long]$state.last_ok_utc
        if ($stamp -le 0) { return $null }
        return [math]::Max(0,([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-$stamp))
    } catch { return $null }
}
function RemoteRuntimeInfo($found) {
    if (-not (Test-Path -LiteralPath $remoteRuntime)) { return $null }
    try {
        $state=Get-Content -LiteralPath $remoteRuntime -Raw -Encoding UTF8 | ConvertFrom-Json
        $matched=@($found | Where-Object { $_.ProcessId -eq $state.pid })
        $age=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[long]$state.updated_utc
        if (-not $matched.Count -or $age -lt 0) { return $null }
        return [pscustomobject]@{Age=$age;Heartbeat=$state.heartbeat_state;Phase=$state.executor_phase}
    } catch { return $null }
}
function WireGuardDiagnostic {
    # Diagnostic only. Do not create, disable or mutate any VPN adapter.
    $adapters=@(Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceDescription -match 'WireGuard|Wintun' -or $_.Name -match 'WireGuard|wg-' })
    if (-not $adapters.Count) { Write-Host 'WireGuard: adaptador nao identificado'; return }
    foreach ($adapter in $adapters) {
        $ips=@(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -like '10.8.0.*' } |
            Select-Object -ExpandProperty IPAddress)
        Write-Host ('WireGuard: '+$adapter.Name+' ['+$adapter.Status+'] IP='+$(if ($ips.Count) { $ips -join ',' } else { 'sem 10.8.0.x' }))
    }
}
function RemoteTaskDisabled($task) {
    return ($task.State -eq 'Disabled' -or $task.Settings.Enabled -eq $false)
}
function RemoteEnsure {
    $task=RemoteTaskInfo
    if (-not $task) { Write-Host 'Remote nao instalado. Use nexo remote install.'; return }
    if (RemoteTaskDisabled $task) { Write-Host 'Remote pausado pelo proprietario.'; return }
    $found=@(RemoteRunning)
    if ($found.Count) {
        $age=RemoteHealthAgeSeconds
        if ($null -ne $age -and $age -lt 150) { return }
        if (-not (VpnAvailable)) {
            Write-Warning 'Remote vivo; rede/Gateway indisponivel. Reconexao em andamento.'
        } else {
            Write-Warning 'Remote vivo; heartbeat atrasado. Estado degradado; diagnostique antes de reiniciar.'
        }
        # TCP reachability cannot prove that a live process is hung.
        # Never terminate live sessions automatically on a stale heartbeat.
        return
    }
    if ($task.State -eq 'Running' -or $task.State -eq 'Queued') { return }
    # Only recover an absent process on an enabled resident task.
    if (Test-Path -LiteralPath $remoteWatchdogCooldown) {
        $elapsed=([DateTime]::UtcNow - (Get-Item -LiteralPath $remoteWatchdogCooldown).LastWriteTimeUtc).TotalSeconds
        if ($elapsed -lt 900) { return }
    }
    $task=RemoteTaskInfo
    if (-not $task -or (RemoteTaskDisabled $task)) { return }
    Set-Content -LiteralPath $remoteWatchdogCooldown -Value 'attempted' -Encoding ASCII
    Write-Warning 'Processo Remote ausente; recuperando tarefa habilitada.'
    StartRemoteService
}
function InstallRemoteWatchdog {
    $identity=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    # Pythonw has no console; its helper starts PowerShell with CREATE_NO_WINDOW.
    $w=PythonWindow
    $runner=Join-Path $source 'notebook\nexo_watchdog.py'
    if (-not (Test-Path -LiteralPath $runner)) { Fail 'Watchdog ausente. Use nexo update.' }
    $args='"'+$runner+'"'
    $action=New-ScheduledTaskAction -Execute $w -Argument $args -WorkingDirectory $source
    $trigger=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
    $principal=New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Limited
    $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $watchdogTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
}
function RemoteTaskInfo {
    return Get-ScheduledTask -TaskName $remoteTask -ErrorAction SilentlyContinue
}
function VpnAvailable {
    $socket=New-Object System.Net.Sockets.TcpClient
    try {
        $result=$socket.BeginConnect('10.8.0.1',18767,$null,$null)
        if (-not $result.AsyncWaitHandle.WaitOne(1700,$false)) { return $false }
        try { $socket.EndConnect($result); return $true } catch { return $false }
    } catch { return $false } finally { $socket.Close() }
}
function SetupLauncher {
    New-Item -ItemType Directory -Path $bin -Force | Out-Null
    $newline=[Environment]::NewLine
    $body='@echo off'+$newline+'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%LOCALAPPDATA%\NEXO\source\notebook\nexo.ps1" %*'+$newline
    [IO.File]::WriteAllText((Join-Path $bin 'nexo.cmd'),$body,[Text.Encoding]::ASCII)
    $parts=@([Environment]::GetEnvironmentVariable('Path','User') -split ';' | Where-Object { $_ })
    if (-not @($parts | Where-Object { $_.TrimEnd('\') -ieq $bin.TrimEnd('\') }).Count) {
        [Environment]::SetEnvironmentVariable('Path',(($parts + $bin) -join ';'),'User')
    }
    if (-not @(($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $bin.TrimEnd('\') }).Count) { $env:Path += ';'+$bin }
}
function TestCode {
    $python=PythonExe
    if (-not (Test-Path $agent)) { Fail 'Codigo do agente ausente.' }
    foreach ($pattern in @('test_project_files.py','test_remote_process.py','test_project_search.py','test_terminal_policy.py','test_windows_cli_surface.py','test_remote_resilience.py')) {
        & $python -m unittest discover -s (Join-Path $source 'tests') -p $pattern
        if ($LASTEXITCODE -ne 0) { Fail ('Testes nao passaram: '+$pattern) }
    }
}
function ControlGrant {
    $grant=Join-Path $homeDir 'control-grant.json'
    if ($ExtraArgs.Count -eq 0 -or $ExtraArgs[0] -eq 'status') {
        if (-not (Test-Path $grant)) { Write-Host 'Controle remoto de processos: desabilitado.'; return }
        try {
            $value=Get-Content -LiteralPath $grant -Raw -Encoding UTF8 | ConvertFrom-Json
            $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            if ($value.capability -eq 'process' -and $value.expires_at -gt $now) {
                Write-Host ('Controle remoto de processos habilitado ate UNIX '+$value.expires_at)
            } else { Write-Host 'Controle remoto de processos: expirado.' }
        } catch { Write-Host 'Controle remoto de processos: configuracao invalida.' }
        return
    }
    if ($ExtraArgs[0] -eq 'off') {
        Remove-Item -LiteralPath $grant -Force -ErrorAction SilentlyContinue
        Write-Host 'Controle remoto de processos desabilitado.'
        return
    }
    if ($ExtraArgs[0] -ne 'on') { Fail 'Use: nexo control on [minutos]|off|status' }
    if (-not (Test-Path -LiteralPath $config)) { Fail 'Dispositivo ainda nao cadastrado.' }
    $minutes=30
    if ($ExtraArgs.Count -gt 1) {
        if (-not [int]::TryParse($ExtraArgs[1],[ref]$minutes)) { Fail 'Duracao invalida.' }
    }
    if ($minutes -lt 1 -or $minutes -gt 120) { Fail 'Duracao permitida: 1 a 120 minutos.' }
    $until=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+60*$minutes
    $record=@{capability='process'; expires_at=[int64]$until} | ConvertTo-Json -Compress
    New-Item -ItemType Directory -Path $homeDir -Force | Out-Null
    [IO.File]::WriteAllText($grant,$record,(New-Object Text.UTF8Encoding($false)))
    Write-Host ("Controle remoto habilitado nesta maquina por $minutes minutos.")
    Write-Host 'Comandos executados herdam os privilegios do usuario Windows.'
}
function AutoStart([bool]$enabled) {
    if ($enabled) {
        $w=PythonWindow
        New-Item -Path $reg -Force | Out-Null
        Set-ItemProperty -Path $reg -Name 'NEXOAgent' -Value ('"'+$w+'" "'+$agent+'" --loop')
        Write-Host 'Auto-inicio habilitado no login do Windows.'
    } else {
        Remove-ItemProperty -Path $reg -Name 'NEXOAgent' -ErrorAction SilentlyContinue
        Write-Host 'Auto-inicio desabilitado.'
    }
}
function StartAgent {
    if (-not (Test-Path $agent)) { Fail 'Nao instalado. Execute nexo install.' }
    $found=@(Running)
    if ($found.Count) { Write-Host ('Agente ja executando: '+(($found | Select-Object -ExpandProperty ProcessId) -join ',')); return }
    if (-not (VpnAvailable)) { Write-Warning 'VPN/Gateway inacessivel; o agente tentara reconectar automaticamente.' }
    if (-not (Test-Path $config)) { Write-Warning 'Maquina nova: cadastro no Gateway requer autorizacao.' }
    $w=PythonWindow
    $p=Start-Process -FilePath $w -ArgumentList @('"'+$agent+'"','--loop') -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 2
    if (-not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue)) { Fail 'Agente encerrou. Use nexo logs.' }
    Write-Host ('NEXO iniciado, PID '+$p.Id)
}
function StopAgent {
    $found=@(Running)
    if (-not $found.Count) { Write-Host 'NEXO ja estava parado.'; return }
    foreach ($p in $found) { Stop-Process -Id $p.ProcessId -Force }
    $limit=[DateTime]::UtcNow.AddSeconds(7)
    while (@(Running).Count -and [DateTime]::UtcNow -lt $limit) { Start-Sleep -Milliseconds 250 }
    if (@(Running).Count) { Fail 'Agente nao encerrou.' }
    Write-Host 'NEXO parado.'
}
function InstallRemoteTask {
    $previous=RemoteTaskInfo
    $paused=($previous -and (RemoteTaskDisabled $previous))
    if (-not (Test-Path $remote)) { Fail 'NEXO Remote ausente. Execute nexo update.' }
    if (-not (Test-Path $config)) { Fail 'Dispositivo ainda nao cadastrado.' }
    $w=PythonWindow
    $identity=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $args='"'+$remote+'" --service --config "'+$config+'" --endpoint "'+$remoteEndpoint+'" --log-file "'+$remoteLog+'"'
    $taskAction=New-ScheduledTaskAction -Execute $w -Argument $args -WorkingDirectory $source
    $trigger=New-ScheduledTaskTrigger -AtLogOn -User $identity
    $principal=New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Limited
    $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    if ($paused) { $settings.Enabled=$false }
    Register-ScheduledTask -TaskName $remoteTask -Action $taskAction -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    InstallRemoteWatchdog
    Write-Host ('NEXO Remote instalado com watchdog de 1 minuto para '+$identity+'.')
}
function StartRemoteService([switch]$Resume) {
    $task=RemoteTaskInfo
    if (-not $task) { Fail 'Remote nao instalado. Use: nexo remote install' }
    if (RemoteTaskDisabled $task) {
        if (-not $Resume) { Write-Host 'Remote pausado pelo proprietario.'; return }
        Enable-ScheduledTask -TaskName $remoteTask | Out-Null
    }
    if (@(RemoteRunning).Count) { Write-Host 'Remote ja ativo.'; return }
    if (-not (VpnAvailable)) { Write-Warning 'VPN/Gateway inacessivel; o Remote tentara reconectar.' }
    $task=RemoteTaskInfo
    if (-not $task -or (RemoteTaskDisabled $task)) { Write-Host 'Remote pausado ou indisponivel.'; return }
    Start-ScheduledTask -TaskName $remoteTask
    Start-Sleep -Seconds 2
    $found=@(RemoteRunning)
    if (-not $found.Count) { Fail 'Remote nao iniciou. Use: nexo remote logs' }
    Write-Host ('NEXO Remote ativo, PID '+(($found | Select-Object -ExpandProperty ProcessId) -join ',')+'.')
}
function StopRemoteService {
    $task=RemoteTaskInfo
    if ($task) {
        # Persist owner intent BEFORE stopping the process. A failed disable
        # must not be treated as a successful pause.
        Disable-ScheduledTask -TaskName $remoteTask | Out-Null
        Stop-ScheduledTask -TaskName $remoteTask -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 500
    $found=@(RemoteRunning)
    foreach ($p in $found) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    $remaining=@(RemoteRunning)
    if ($remaining.Count) { Fail 'Remote pausado, mas processo ainda ativo. Verifique manualmente.' }
    Write-Host 'NEXO Remote parado.'
}
function RemoveRemoteTask {
    StopRemoteService
    if (Get-ScheduledTask -TaskName $watchdogTask -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $watchdogTask -Confirm:$false
    }
    if (RemoteTaskInfo) { Unregister-ScheduledTask -TaskName $remoteTask -Confirm:$false }
    Write-Host 'Tarefa residente NEXO Remote removida. O agente NEXO principal foi mantido.'
}
function RemoteStatus {
    $task=RemoteTaskInfo
    $found=@(RemoteRunning)
    if ($task) {
        Write-Host 'Instalado:    sim'
        Write-Host ('Tarefa:       '+$task.State)
        Write-Host ('Intencao:     '+$(if (RemoteTaskDisabled $task) { 'pausado pelo proprietario' } else { 'habilitado' }))
        Write-Host ('Usuario:      '+$task.Principal.UserId)
        Write-Host ('Elevacao:     '+$task.Principal.RunLevel)
    } else {
        Write-Host 'Instalado:    nao'
    }
    Write-Host ('Processo:     '+$(if ($found.Count) { 'ativo PID '+(($found | Select-Object -ExpandProperty ProcessId) -join ',') } else { 'parado' }))
    Write-Host ('Log:          '+$remoteLog)
    $runtime=RemoteRuntimeInfo $found
    if ($runtime) {
        Write-Host ('Heartbeat:    '+$runtime.Heartbeat)
        Write-Host ('Executor:     '+$runtime.Phase)
        Write-Host ('Diagnostico:  '+$(if ($runtime.Age -ge 150) { 'marcador local atrasado; verificar manualmente' } else { "$($runtime.Age) segundos atras" }))
    }
    $age=RemoteHealthAgeSeconds
    Write-Host ('Ultimo OK:    '+$(if ($null -eq $age) { 'ainda nao registrado' } else { "$age segundos atras" }))
    Write-Host ('Watchdog:     '+$(if (Get-ScheduledTask -TaskName $watchdogTask -ErrorAction SilentlyContinue) { 'instalado (a cada 1 min)' } else { 'nao instalado' }))
    Write-Host ('Gateway:      '+$(if (VpnAvailable) { 'acessivel' } else { 'inacessivel agora' }))
}
function RemoteConsole {
    if (-not (Test-Path $remote)) { Fail 'NEXO Remote ausente. Execute nexo update.' }
    if (-not (Test-Path $config)) { Fail 'Dispositivo ainda nao cadastrado.' }
    if (@(RemoteRunning).Count) { Fail 'Ja existe NEXO Remote ativo. Pare o servico antes do modo console.' }
    $python=PythonExe
    Write-Host 'Modo console de diagnostico. Ctrl+C encerra.'
    Write-Host 'Este modo herda exatamente as permissoes deste PowerShell.'
    & $python $remote --config $config --endpoint $remoteEndpoint --log-file $remoteLog
    if ($LASTEXITCODE -ne 0) { Fail ('NEXO Remote encerrou com codigo '+$LASTEXITCODE) }
}
function RemoteLogs {
    if (Test-Path $remoteLog) { Get-Content $remoteLog -Tail 50 }
    else { Write-Host ('Sem log em '+$remoteLog) }
}
function RemoteAudit {
    if (-not (Test-Path $remote)) { Fail 'NEXO Remote ausente. Execute nexo update.' }
    if (-not (Test-Path $config)) { Fail 'Dispositivo ainda nao cadastrado.' }
    $python=PythonExe
    & $python $remote --audit --config $config --endpoint $remoteEndpoint --log-file $remoteLog --limit 30
    if ($LASTEXITCODE -ne 0) { Fail 'Falha ao consultar auditoria deste dispositivo.' }
}
function OpenAudit {
    Write-Host ('Abrindo auditoria: '+$auditUrl)
    Start-Process $auditUrl
}
function ShowHelp([string]$topic='') {
    if ($topic -eq 'remote') {
        Write-Host 'NEXO Remote - agente residente de terminal'
        Write-Host ''
        Write-Host 'nexo remote install    instala e inicia no login do Windows'
        Write-Host 'nexo remote status     mostra tarefa, usuario, processo e Gateway'
        Write-Host 'nexo remote start      inicia o agente residente'
        Write-Host 'nexo remote stop       pausa o NEXO Remote ate inicio explicito'
        Write-Host 'nexo remote restart    reinicia o agente residente'
        Write-Host 'nexo remote ensure     recupera processo ausente se habilitado, sem alterar VPN'
        Write-Host 'nexo remote doctor     diagnostica tunel, gateway, processo e ultimo OK'
        Write-Host 'nexo remote logs       mostra as ultimas 50 linhas do log'
        Write-Host 'nexo remote audit      mostra a auditoria recente deste dispositivo'
        Write-Host 'nexo remote console    modo diagnostico em primeiro plano'
        Write-Host 'nexo remote uninstall  remove a tarefa residente; preserva o NEXO principal'
        Write-Host ''
        Write-Host 'Comandos criticos sao retidos para aprovacao e auditoria antes do envio ao shell.'
        return
    }
    Write-Host 'NEXO Commander - comandos'
    Write-Host ''
    Write-Host 'nexo help [remote]                 mostra esta ajuda'
    Write-Host 'nexo status                        estado geral, VPN, cadastro e Remote'
    Write-Host 'nexo doctor                        diagnostico VPN/Gateway/Remote + logs'
    Write-Host 'nexo logs                          log do agente principal'
    Write-Host 'nexo audit                         abre a auditoria central no navegador'
    Write-Host 'nexo start|stop|restart            controla o agente principal'
    Write-Host 'nexo remote <comando>              controla o terminal remoto residente'
    Write-Host 'nexo control on [minutos]          habilita o fluxo legado de processos'
    Write-Host 'nexo control off|status            revoga/consulta o fluxo legado'
    Write-Host 'nexo autostart on|off              auto-inicio do agente principal'
    Write-Host 'nexo update                        atualiza, testa e reinicia componentes ativos'
    Write-Host 'nexo restore                       recupera a sessao local existente'
    Write-Host ''
    Write-Host 'Aliases de ajuda: nexo -help | nexo --help | nexo /? | nexo commands'
    Write-Host 'Detalhes do Remote: nexo help remote'
}
function RemoteCommand {
    $sub=if ($ExtraArgs.Count) { $ExtraArgs[0].ToLowerInvariant() } else { 'help' }
    switch ($sub) {
        'install' { InstallRemoteTask; StartRemoteService -Resume }
        'start' { StartRemoteService -Resume }
        'stop' { StopRemoteService }
        'restart' { StopRemoteService; StartRemoteService -Resume }
        'status' { RemoteStatus }
        'doctor' { WireGuardDiagnostic; RemoteStatus; RemoteLogs }
        'ensure' { RemoteEnsure }
        'logs' { RemoteLogs }
        'audit' { RemoteAudit }
        'console' { RemoteConsole }
        'uninstall' { RemoveRemoteTask }
        'help' { ShowHelp 'remote' }
        '-help' { ShowHelp 'remote' }
        '--help' { ShowHelp 'remote' }
        '/?' { ShowHelp 'remote' }
        default { Fail 'Comando remote desconhecido. Use: nexo help remote' }
    }
}
function Status {
    $found=@(Running)
    $running=if ($found.Count) { 'executando' } else { 'parado' }
    $vpn=if (VpnAvailable) { 'acessivel' } else { 'inacessivel (VPN/rede/firewall)' }
    $enroll='nao configurado'
    if (Test-Path $config) {
        try {
            $state=Get-Content -Raw -Encoding UTF8 $config | ConvertFrom-Json
            $enroll=if ($state.enrolled) { 'identidade cadastrada' } else { 'pareamento pendente' }
        } catch { $enroll='configuracao invalida' }
    }
    $auto=(Get-ItemProperty -Path $reg -Name NEXOAgent -ErrorAction SilentlyContinue).NEXOAgent
    Write-Host ('Maquina:      '+$env:COMPUTERNAME)
    Write-Host ('Agente:       '+$running)
    Write-Host ('VPN/Gateway:  '+$vpn)
    Write-Host ('Cadastro:     '+$enroll)
    Write-Host ('Auto-inicio:  '+$(if ($auto) { 'sim' } else { 'nao' }))
    $remoteTaskInfo=RemoteTaskInfo
    $remoteState=if (@(RemoteRunning).Count) { 'ativo' } elseif ($remoteTaskInfo) { 'instalado/parado' } else { 'nao instalado' }
    Write-Host ('Remote:       '+$remoteState)
}
try {
    switch ($Action.ToLowerInvariant()) {
        'install' {
            if (-not (Test-Path (Join-Path $source '.git'))) {
                if (Test-Path $source) { Fail 'Pasta source existente sem .git; nao vou sobrescrever.' }
                if (-not (Get-Command git.exe -ErrorAction SilentlyContinue)) { Fail 'Instale Git para Windows.' }
                New-Item -ItemType Directory -Path $homeDir -Force | Out-Null
                & git clone 'https://github.com/Boanerges20297/nexo-commander.git' $source
                if ($LASTEXITCODE -ne 0) { Fail 'Git clone falhou. Verifique acesso ao repo privado.' }
            }
            TestCode
            SetupLauncher
            AutoStart $true
            StartAgent
            InstallRemoteTask
            StartRemoteService -Resume
            Write-Host 'Instalado. Abra novo terminal e use: nexo status'
        }
        'start' { StartAgent }
        'stop' { StopAgent }
        'restart' { StopAgent; StartAgent }
        'restore' {
            if (-not (Test-Path $config)) { Fail 'Sessao local ausente. Use nexo install e autorize o dispositivo.' }
            StartAgent
            Status
        }
        'status' { Status }
        'doctor' { Status; WireGuardDiagnostic; RemoteStatus; if (Test-Path $log) { Write-Host '--- log ---'; Get-Content $log -Tail 10 } }
        'diagnose' { Status; if (Test-Path $log) { Get-Content $log -Tail 10 } }
        'logs' { if (Test-Path $log) { Get-Content $log -Tail 30 } else { Write-Host 'Sem log.' } }
        'audit' { OpenAudit }
        'control' { ControlGrant }
        'remote' { RemoteCommand }
        'help' { ShowHelp $(if ($ExtraArgs.Count) { $ExtraArgs[0].ToLowerInvariant() } else { '' }) }
        '-help' { ShowHelp }
        '--help' { ShowHelp }
        '/?' { ShowHelp }
        'commands' { ShowHelp }
        'autostart' {
            if ($ExtraArgs.Count -ne 1 -or $ExtraArgs[0] -notin @('on','off')) { Fail 'Use: nexo autostart on|off' }
            AutoStart ($ExtraArgs[0] -eq 'on')
        }
        'post-update' {
            # Runs in a FRESH PowerShell process after the repository pull.
            # The updater's old functions stay loaded in its calling process;
            # never reinstall tasks with stale in-memory definitions.
            TestCode
            SetupLauncher
            if (@(Running).Count) { StopAgent; StartAgent }
            $remoteBefore=RemoteTaskInfo
            if ($remoteBefore) {
                $pausedBefore=RemoteTaskDisabled $remoteBefore
                InstallRemoteTask
                if (-not $pausedBefore) { StopRemoteService; StartRemoteService -Resume }
            }
            Write-Host 'NEXO atualizado e validado.'
        }
        'update' {
            if (-not (Test-Path (Join-Path $source '.git'))) { Fail 'Use nexo install primeiro.' }
            $changes=& git -C $source status --porcelain
            if ($LASTEXITCODE -ne 0 -or $changes) { Fail 'Repositorio com mudancas locais. Sem atualizacao automatica.' }
            & git -C $source pull --ff-only
            if ($LASTEXITCODE -ne 0) { Fail 'Atualizacao Git falhou. Agente mantido.' }
            # Reload the updated script before applying service/watchdog definitions.
            # Direct invocation reuses this console; no extra visible window.
            $launcher=Join-Path $source 'notebook\nexo.ps1'
            $powershell=Join-Path $PSHOME 'powershell.exe'
            & $powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $launcher 'post-update'
            if ($LASTEXITCODE -ne 0) { Fail 'Atualizacao baixada, mas a aplicacao/testes falhou. Agente anterior preservado quando possivel.' }
        }
        default {
            Write-Warning ('Comando desconhecido: '+$Action)
            ShowHelp
            exit 2
        }
    }
} catch { Write-Error $_.Exception.Message; exit 1 }
