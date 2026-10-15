# Atualiza somente o agente NEXO do notebook (nao toca outros processos).
# Execute no PowerShell do proprio notebook, a partir do repositorio privado.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:LOCALAPPDATA 'NEXO'
$source = Join-Path $root 'source'
$script = Join-Path $source 'notebook\nexo_agent.py'
if (-not (Test-Path (Join-Path $source '.git'))) {
    throw 'Repositorio NEXO local nao encontrado.'
}
$env:GIT_TERMINAL_PROMPT='0'
& git -C $source pull --ff-only
if ($LASTEXITCODE -ne 0) { throw 'Nao foi possivel sincronizar a main do NEXO.' }
& python -m unittest discover -s (Join-Path $source 'tests') -p 'test_readonly_security.py'
if ($LASTEXITCODE -ne 0) { throw 'Testes de seguranca nao passaram: agente antigo mantido.' }
& python -m unittest discover -s (Join-Path $source 'tests') -p 'test_project_files.py'
if ($LASTEXITCODE -ne 0) { throw 'Testes de sandbox/backup nao passaram: agente antigo mantido.' }
$python = (& python -c 'import sys; print(sys.executable)').Trim()
$pythonw = Join-Path (Split-Path $python) 'pythonw.exe'
if (-not (Test-Path $pythonw) -or -not (Test-Path $script)) {
    throw 'Pythonw ou novo agente ausente: agente antigo mantido.'
}
$processes = @(Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe'" |
    Where-Object { $_.CommandLine -and $_.CommandLine.Contains($script) })
foreach ($item in $processes) {
    Stop-Process -Id $item.ProcessId -ErrorAction Stop
}
Start-Sleep -Milliseconds 800
$proc = Start-Process -FilePath $pythonw -ArgumentList @('"'+$script+'"','--loop') -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 6
if (-not (Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)) {
    throw 'Novo agente encerrou. Conferir o log em %LOCALAPPDATA%\NEXO\agent.log'
}
Write-Output ("NEXO atualizado: processo {0}" -f $proc.Id)
Write-Output ('Versao notebook: '+((Get-Content -Path (Join-Path $source 'notebook\nexo_agent.py') -TotalCount 28 | Select-String '^VERSION = ').Line))
Get-Content (Join-Path $root 'agent.log') -Tail 4
