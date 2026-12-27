param([switch]$WatchdogChild,[string]$TestLog)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Engine.ps1')

if ($WatchdogChild) {
    $watchdog = [WGDirect.Native+MonitorWatchdog]::new($TestLog,1000)
    $watchdog.Progress('testing a wedged route update')
    Start-Sleep -Seconds 20
    throw 'The watchdog did not exit.'
}

$sandbox = Join-Path ([IO.Path]::GetTempPath()) ('wgdirect-worker-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($sandbox)
$path = Join-Path $sandbox 'test.lock'
$marker = Join-Path $sandbox 'locked'
$log = Join-Path $sandbox 'watchdog.log'
$child = $null
$hung = $null
try {
    $script = '[IO.File]::Open(''{0}'',''CreateNew'',''ReadWrite'',''None'') | ForEach-Object {{[IO.File]::WriteAllText(''{1}'',''ready''); Start-Sleep 20; $_.Dispose()}}' -f
        $path.Replace("'","''"),$marker.Replace("'","''")
    $payload = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
    $launch = New-Object Diagnostics.ProcessStartInfo
    $launch.FileName = $PsExe
    $launch.Arguments = "-NoProfile -NonInteractive -EncodedCommand $payload"
    $launch.UseShellExecute = $false
    $launch.CreateNoWindow = $true
    $child = [WGDirect.Native+MonitorChild]::new($launch)
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($marker)) {
        if ($child.HasExited -or $wait.Elapsed.TotalSeconds -gt 10) { throw 'The job-managed child did not acquire its test lock.' }
        Start-Sleep -Milliseconds 100
    }
    $child.Dispose()
    $child = $null
    $wait.Restart()
    while ($true) {
        try { $probe = [IO.File]::Open($path,'Open','ReadWrite','None'); $probe.Dispose(); break }
        catch [IO.IOException] {
            if ($wait.Elapsed.TotalSeconds -gt 5) { throw 'The child kept its lock after closing the job.' }
            Start-Sleep -Milliseconds 100
        }
    }
    $args = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -WatchdogChild -TestLog "{1}"' -f $PSCommandPath,$log
    $hung = Start-Process $PsExe -ArgumentList $args -WindowStyle Hidden -PassThru
    if (-not $hung.WaitForExit(15000) -or $hung.ExitCode -ne 1 -or
        -not ([IO.File]::Exists($log) -and [IO.File]::ReadAllText($log) -match 'Monitor stalled')) {
        throw 'The stalled monitor did not exit with a recovery diagnostic.'
    }
    Write-Output 'PASS: closing the monitor job released a DNS worker lock and a wedged monitor exited for scheduled recovery.'
} finally {
    if ($child) { $child.Dispose() }
    if ($hung) {
        if (-not $hung.HasExited) { $hung.Kill(); $hung.WaitForExit() }
        $hung.Dispose()
    }
    Get-ChildItem -LiteralPath $sandbox -File | Remove-Item
    Remove-Item -LiteralPath $sandbox
}
