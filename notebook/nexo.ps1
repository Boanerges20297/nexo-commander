# NEXO Windows CLI. Controls only NEXO; never changes WireGuard.
[CmdletBinding()]
param([Parameter(Position=0)][string]$Action='help',
      [Parameter(Position=1,ValueFromRemainingArguments=$true)][string[]]$ExtraArgs)
$ErrorActionPreference='Stop'
$homeDir=Join-Path $env:LOCALAPPDATA 'NEXO'
$source=Join-Path $homeDir 'source'
$agent=Join-Path $source 'notebook\nexo_agent.py'
$config=Join-Path $homeDir 'agent.json'
$log=Join-Path $homeDir 'agent.log'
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
    foreach ($pattern in @('test_readonly_security.py','test_project_files.py','test_remote_process.py','test_project_search.py')) {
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
        'doctor' { Status; if (Test-Path $log) { Write-Host '--- log ---'; Get-Content $log -Tail 10 } }
        'diagnose' { Status; if (Test-Path $log) { Get-Content $log -Tail 10 } }
        'logs' { if (Test-Path $log) { Get-Content $log -Tail 30 } else { Write-Host 'Sem log.' } }
        'control' { ControlGrant }
        'autostart' {
            if ($ExtraArgs.Count -ne 1 -or $ExtraArgs[0] -notin @('on','off')) { Fail 'Use: nexo autostart on|off' }
            AutoStart ($ExtraArgs[0] -eq 'on')
        }
        'update' {
            if (-not (Test-Path (Join-Path $source '.git'))) { Fail 'Use nexo install primeiro.' }
            $changes=& git -C $source status --porcelain
            if ($LASTEXITCODE -ne 0 -or $changes) { Fail 'Repositorio com mudancas locais. Sem atualizacao automatica.' }
            & git -C $source pull --ff-only
            if ($LASTEXITCODE -ne 0) { Fail 'Atualizacao Git falhou. Agente mantido.' }
            TestCode
            SetupLauncher
            if (@(Running).Count) { StopAgent; StartAgent }
            Write-Host 'NEXO atualizado e validado.'
        }
        default {
            Write-Host 'NEXO Commander - Windows'
            Write-Host 'nexo install   - instala, configura PATH e auto-inicio'
            Write-Host 'nexo start     - inicia sem duplicar'
            Write-Host 'nexo stop      - para somente o NEXO'
            Write-Host 'nexo restart   - reinicia'
            Write-Host 'nexo restore   - recupera identidade/sessao existente'
            Write-Host 'nexo status    - processo, VPN e cadastro'
            Write-Host 'nexo doctor    - diagnostico e log'
            Write-Host 'nexo logs      - ultimas 30 linhas'
            Write-Host 'nexo update    - sincroniza Git, testa e reinicia'
            Write-Host 'nexo autostart on|off'
            Write-Host 'nexo control on [minutos]|off|status - permissao temporaria para processos remotos'
        }
    }
} catch { Write-Error $_.Exception.Message; exit 1 }
