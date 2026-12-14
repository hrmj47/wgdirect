param(
    [string]$EnginePath = (Join-Path $PSScriptRoot 'Engine.ps1'),
    [switch]$Worker,
    [string]$SandboxPath
)
$ErrorActionPreference = 'Stop'

if ($Worker) {
    . $EnginePath
    $script:Root = $SandboxPath
    $script:ConfigPath = Join-Path $Root 'config.json'
    $script:StatePath = Join-Path $Root 'state.json'
    $script:JournalPath = Join-Path $Root 'owned-routes.json'
    $script:Log = Join-Path $Root 'monitor.log'
    Start-NetworkMonitor
    return
}

$sandbox = Join-Path ([IO.Path]::GetTempPath()) ('wgdirect-monitor-test-' + [Guid]::NewGuid().ToString('N'))
$backup = Join-Path $sandbox 'backups'
$lockPath = Join-Path $backup 'reconcile.lock'
$logPath = Join-Path $sandbox 'monitor.log'
$statePath = Join-Path $sandbox 'state.json'
$workerProcess = $null
$held = $null

try {
    [void][IO.Directory]::CreateDirectory($backup)
    [IO.File]::WriteAllText((Join-Path $sandbox 'config.json'), '{"Tunnel":"TestOnly","Enabled":false,"Entries":[]}')
    $held = [IO.File]::Open($lockPath,'OpenOrCreate','ReadWrite','None')
    $exe = "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe"
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Worker -EnginePath "{1}" -SandboxPath "{2}"' -f $PSCommandPath,$EnginePath,$sandbox
    $launch = @{ArgumentList=$arguments; WindowStyle='Hidden'; PassThru=$true
        RedirectStandardError=(Join-Path $sandbox 'stderr.txt'); RedirectStandardOutput=(Join-Path $sandbox 'stdout.txt')}
    $workerProcess = Start-Process $exe @launch
    $startup = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $logPath)) {
        if ($workerProcess.HasExited -or $startup.Elapsed.TotalSeconds -gt 20) { throw 'The test monitor did not start.' }
        Start-Sleep -Milliseconds 100
    }
    if ($workerProcess.WaitForExit(23000)) {
        throw ('Monitor exited while the reconciliation lock was held. ' + (Get-Content -LiteralPath (Join-Path $sandbox 'stderr.txt') -Raw))
    }
    if (Test-Path -LiteralPath $statePath) { throw 'The monitor reconciled without taking the lock.' }
    $held.Dispose()
    $held = $null
    $recovery = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $statePath)) {
        if ($workerProcess.HasExited -or $recovery.Elapsed.TotalSeconds -gt 8) { throw 'The monitor did not reconcile after lock release.' }
        Start-Sleep -Milliseconds 100
    }
    if ($workerProcess.HasExited) { throw 'The monitor exited after recovery.' }
    Write-Output ("PASS: Monitor survived 23 seconds of lock contention and reconciled {0} ms after release." -f $recovery.ElapsedMilliseconds)
} finally {
    if ($held) { $held.Dispose() }
    if ($workerProcess) {
        if (-not $workerProcess.HasExited) { $workerProcess.Kill(); $workerProcess.WaitForExit() }
        $workerProcess.Dispose()
    }
    if (Test-Path -LiteralPath $backup) {
        Get-ChildItem -LiteralPath $backup -File | Remove-Item
        Remove-Item -LiteralPath $backup
    }
    if (Test-Path -LiteralPath $sandbox) {
        Get-ChildItem -LiteralPath $sandbox -File | Remove-Item
        Remove-Item -LiteralPath $sandbox
    }
}
