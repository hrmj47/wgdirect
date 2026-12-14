param([Parameter(Mandatory=$true)][ValidateSet('Provision','Restore','Recover')][string]$Action)
. (Join-Path $PSScriptRoot 'Engine.ps1')
$script:WireGuard = "$env:ProgramFiles\WireGuard\wireguard.exe"
$script:RecoveryTask = 'WGDirect WireGuard Recovery'
$script:RestoreTask = 'WGDirect Restore Original'
$script:Metadata = Join-Path $Root 'backups\original.json'
$script:Original = Join-Path $Root 'backups\original.conf.dpapi'
$script:Guard = Join-Path $Root 'backups\recovery-armed.json'

function Get-TunnelService($Name) {
    Get-Service -Name ('WireGuardTunnel$' + $Name) -ErrorAction SilentlyContinue
}

function Stop-Tunnel($Name) {
    $service = Get-TunnelService $Name
    if ($service -and $service.Status -ne 'Stopped') {
        $service.Stop()
        $service.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(18))
    }
}

function Start-Tunnel($Name,$Path) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $service = Get-TunnelService $Name
    if (-not $service) {
        $p = Start-Process -FilePath $WireGuard -ArgumentList ('/installtunnelservice "' + $Path + '"') -WindowStyle Hidden -PassThru
        if (-not $p.WaitForExit(15000)) { throw 'WireGuard service installation timed out.' }
        if ($p.ExitCode -ne 0) { throw 'The official WireGuard service installer failed.' }
        $service = Get-TunnelService $Name
    }
    if (-not $service) { throw 'WireGuard tunnel service is missing.' }
    if ($service.Status -eq 'Stopped') { $service.Start() }
    $service.WaitForStatus('Running',[TimeSpan]::FromSeconds([Math]::Max(2,20-$timer.Elapsed.TotalSeconds)))
}

function Set-EncryptedConfig([string]$Path,[byte[]]$Data) {
    if (-not [IO.File]::Exists($Path)) { throw 'The original WireGuard configuration path is unavailable.' }
    $temporary = Join-Path (Split-Path -Parent $Path) ('.wgdirect-' + [Guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllBytes($temporary,$Data)
    try { [IO.File]::Replace($temporary,$Path,[NullString]::Value) }
    finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}

function Register-SystemRun([string]$Name,[string]$Operation,[datetime]$At) {
    $argument = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -Action ' + $Operation
    $taskAction = New-ScheduledTaskAction -Execute $PsExe -Argument $argument
    $options = @{AllowStartIfOnBatteries=$true; DontStopIfGoingOnBatteries=$true; StartWhenAvailable=$true
        MultipleInstances='IgnoreNew'; ExecutionTimeLimit=(New-TimeSpan -Minutes 15)}
    Register-ScheduledTask -TaskName $Name -Action $taskAction -Trigger (New-ScheduledTaskTrigger -Once -At $At) -Settings (New-ScheduledTaskSettingsSet @options) -User SYSTEM -RunLevel Highest -Force | Out-Null
}

function Get-OriginalMetadata {
    $record = Read-Json $Metadata
    if (-not $record -or -not [IO.File]::Exists($Original) -or (Get-FileHash -LiteralPath $Original).Hash -ne $record.Hash) {
        throw 'Original encrypted WireGuard backup is missing or its checksum is invalid.'
    }
    $expected = "$env:ProgramFiles\WireGuard\Data\Configurations\$($record.Tunnel).conf.dpapi"
    if ($record.Path -ne $expected -or $record.Tunnel -notmatch '^[a-zA-Z0-9_.+=-]{1,32}$') { throw 'Backup tunnel path is invalid.' }
    $record
}

function Invoke-OriginalRestore($Record) {
    Invoke-Locked {
        $configuration = Read-Json $ConfigPath
        $configuration.Enabled = $false
        Save-Json $ConfigPath $configuration
        Invoke-Reconcile $configuration (Read-Json $StatePath (New-State)) 'Original restore'
    }
    $restoreNeeded = (Get-FileHash -LiteralPath $Record.Path).Hash -ne $Record.Hash
    if ($restoreNeeded) {
        Stop-Tunnel $Record.Tunnel
        try { Set-EncryptedConfig $Record.Path ([IO.File]::ReadAllBytes($Original)) }
        finally { Start-Tunnel $Record.Tunnel $Record.Path }
    } else { Start-Tunnel $Record.Tunnel $Record.Path }
    if ((Get-FileHash -LiteralPath $Record.Path).Hash -ne $Record.Hash) { throw 'WireGuard restoration checksum failed.' }
    if ($Record.StartMode -eq 'Auto') { Set-Service -Name ('WireGuardTunnel$' + $Record.Tunnel) -StartupType Automatic }
    if ($Record.StartMode -eq 'Manual') { Set-Service -Name ('WireGuardTunnel$' + $Record.Tunnel) -StartupType Manual }
    Write-Log 'Original encrypted WireGuard configuration verified and tunnel service running.'
}

function Set-Recovery([string]$Mode) {
    Register-SystemRun $RecoveryTask Recover (Get-Date).AddMinutes(3)
    Save-Json $Guard @{ Mode=$Mode; Armed=[DateTime]::UtcNow.ToString('O') }
    Write-Log "Local recovery armed ($Mode)."
}

function Clear-Recovery {
    if ([IO.File]::Exists($Guard)) { [IO.File]::Delete($Guard) }
    if (Get-ScheduledTask -TaskName $RecoveryTask -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $RecoveryTask -Confirm:$false
    }
}

function Invoke-Recovery {
    $armed = Read-Json $Guard
    if (-not $armed) { return }
    $record = Get-OriginalMetadata
    if ($armed.Mode -eq 'Reconnect') {
        Start-Tunnel $record.Tunnel $record.Path
        Write-Log 'Deferred local recovery started the WireGuard tunnel.'
    } else { Invoke-OriginalRestore $record }
    Clear-Recovery
}

function Wait-SplitTunnel($Configuration) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $topology = Get-Topology $Configuration
        if ($topology.Ready -and @(Get-Endpoints $Configuration).Count) { return $topology }
        Start-Sleep -Milliseconds 180
    } while ($timer.Elapsed.TotalSeconds -lt 20)
    throw 'The restarted tunnel did not establish its split IPv4 defaults and peer endpoint.'
}

function Wait-TunnelTraffic($Baseline) {
    if (-not $Baseline.Count) { return }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        foreach ($destination in $Baseline) {
            $probe = [WGDirect.Native]::Probe($destination,443,2300)
            Write-Log ("Tunnel control {0} TCP 443: {1} at {2}ms." -f $destination,$probe,$watch.ElapsedMilliseconds)
            if ($probe -like 'open*') { return }
        }
        Start-Sleep -Milliseconds 650
    } while ($watch.Elapsed.TotalSeconds -lt 48)
    throw 'Previously reachable tunnel controls did not recover after 48 seconds.'
}

function Invoke-Provision {
    $configuration = Read-Json $ConfigPath
    $candidates = @(Get-CimInstance Win32_Service -Filter "Name LIKE 'WireGuardTunnel%' AND State = 'Running'" | Where-Object Name -like 'WireGuardTunnel$*')
    if ($candidates.Count -ne 1 -or $candidates[0].Name.Substring(16) -ne $configuration.Tunnel) {
        throw 'Expected exactly the WireGuard tunnel identified at install time.'
    }
    $service = $candidates[0]
    $path = "$env:ProgramFiles\WireGuard\Data\Configurations\$($configuration.Tunnel).conf.dpapi"
    if ($service.PathName -notlike ('*/tunnelservice "' + $path + '"') -or -not [IO.File]::Exists($path)) {
        throw 'Expected an official WireGuard manager-owned encrypted configuration.'
    }
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'WireGuard configuration is a filesystem reparse point.'
    }
    if ([IO.File]::Exists($Metadata)) { $originalRecord = Get-OriginalMetadata }
    else {
        if ([IO.File]::Exists($Original)) { throw 'An unverified original backup already exists.' }
        [IO.File]::Copy($path,$Original,$false)
        $hash = (Get-FileHash -LiteralPath $path).Hash
        if ((Get-FileHash -LiteralPath $Original).Hash -ne $hash) { throw 'Secure backup checksum could not be verified.' }
        $originalRecord = [pscustomobject]@{ Path=$path; Tunnel=$configuration.Tunnel; Hash=$hash; StartMode=$service.StartMode }
        Save-Json $Metadata $originalRecord
        route.exe print | Set-Content -LiteralPath (Join-Path $Root 'backups\original-routing.txt') -Encoding UTF8
    }
    $plain = [WGDirect.Native]::WireGuardBlob([IO.File]::ReadAllBytes($path),$configuration.Tunnel,$false)
    try {
        $encoding = New-Object Text.UTF8Encoding($false,$true)
        $contents = $encoding.GetString($plain)
        $peerCount = [regex]::Matches($contents,'(?im)^\s*\[Peer\]\s*$').Count
        $has4 = [regex]::IsMatch($contents,'(?im)^\s*AllowedIPs\s*=.*\b0\.0\.0\.0/0\b')
        $has6 = [regex]::IsMatch($contents,'(?im)^\s*AllowedIPs\s*=.*(?<![0-9a-f:])::/0\b')
        $v6Address = [regex]::IsMatch($contents,'(?im)^\s*Address\s*=.*[0-9a-f]*:')
        Write-Log "Configuration inspected: peers=$peerCount, IPv4 default=$has4, IPv6 default=$has6, configured IPv6 address=$v6Address."
        if ($peerCount -ne 1 -and ($has4 -or $has6)) { throw 'More than one WireGuard peer is configured. Automatic default transformation requires review.' }
        $replacement = [regex]::Replace($contents,'(?im)^([ \t]*AllowedIPs[ \t]*=[ \t]*)([^\r\n#]*)', {
            param($match)
            $addresses = $match.Groups[2].Value -replace '(?<![^,\s])0\.0\.0\.0/0(?=\s|,|$)','0.0.0.0/1, 128.0.0.0/1'
            $addresses = $addresses -replace '(?<![^,\s])::/0(?=\s|,|$)','::/1, 8000::/1'
            $match.Groups[1].Value + $addresses
        })
        if ($replacement -ne $contents) {
            $newPlain = $encoding.GetBytes($replacement)
            try { $encrypted = [WGDirect.Native]::WireGuardBlob($newPlain,$configuration.Tunnel,$true) }
            finally { [Array]::Clear($newPlain,0,$newPlain.Length) }
            $roundTrip = [WGDirect.Native]::WireGuardBlob($encrypted,$configuration.Tunnel,$false)
            try { if ($encoding.GetString($roundTrip) -cne $replacement) { throw 'Encrypted WireGuard round-trip verification failed.' } }
            finally { [Array]::Clear($roundTrip,0,$roundTrip.Length) }
        } else { $encrypted = $null }
    } finally {
        [Array]::Clear($plain,0,$plain.Length)
        $contents = $null
        $replacement = $null
    }
    $controlIPs = @('1.1.1.1','8.8.8.8','140.82.112.3')
    $baseline = @($controlIPs | Where-Object { [WGDirect.Native]::Probe($_,443,1100) -like 'open*' })
    Write-Log "Baseline tunnel TCP controls open: $($baseline -join ', ')."
    if ($encrypted) {
        Set-Recovery 'Restore'
        try {
            Stop-Tunnel $configuration.Tunnel
            Set-EncryptedConfig $path $encrypted
            Start-Tunnel $configuration.Tunnel $path
            $links = Wait-SplitTunnel $configuration
            if ($has6 -and ($links.TunnelRoutes.Prefix -notcontains '::/1' -or $links.TunnelRoutes.Prefix -notcontains '8000::/1')) {
                throw 'Original IPv6 default coverage was not preserved.'
            }
            foreach ($control in $controlIPs) {
                if (([WGDirect.Native]::Best($control)).Index -notin $links.Tunnel) { throw 'Ordinary IPv4 route verification failed.' }
            }
            foreach ($endpoint in @(Get-Endpoints $configuration)) {
                $endpointRoute = [WGDirect.Native]::Best($endpoint.ToString())
                $endpointFamily = $endpoint.AddressFamily
                $endpointOnLan = @($links.Rows | Where-Object {
                    $links.Interfaces.ContainsKey([int]$_.Index) -and $_.Length -gt 0 -and
                    [WGDirect.Native]::Contains($_.Network,$_.Length,$endpoint)
                }).Count -gt 0
                Write-Log ("Peer transport family={0}, general Windows route ifIndex={1}, physical on-link={2}." -f
                    $endpointFamily,$endpointRoute.Index,$endpointOnLan)
            }
            Wait-TunnelTraffic $baseline
            Clear-Recovery
        } catch {
            Invoke-OriginalRestore $originalRecord
            Clear-Recovery
            throw
        }
    } else { $null = Wait-SplitTunnel $configuration }
    Invoke-Locked {
        $configuration = Read-Json $ConfigPath
        Invoke-Reconcile $configuration (Read-Json $StatePath (New-State)) 'Provision'
    }
    if (-not $configuration.Startup -and $configuration.Enabled) { Invoke-DnsRefresh $true }
    Set-MonitorStartup ([bool]$configuration.Startup)
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if ($Action -eq 'Restore' -and -not $identity.IsSystem) {
        $result = Join-Path $Root 'restore-result.json'
        if ([IO.File]::Exists($result)) { [IO.File]::Delete($result) }
        Register-SystemRun $RestoreTask Restore (Get-Date).AddMinutes(10)
        Start-ScheduledTask -TaskName $RestoreTask
        try {
            $deadline = [DateTime]::UtcNow.AddSeconds(65)
            do {
                Start-Sleep -Milliseconds 250
                $outcome = Read-Json $result
            } until ($outcome -or [DateTime]::UtcNow -gt $deadline)
            if (-not $outcome -or -not $outcome.Success) { throw 'Original restore failed or timed out. Review the manager log.' }
            Write-Host 'Original WireGuard configuration restored. Direct routing is off.' -ForegroundColor Green
        } finally { Unregister-ScheduledTask -TaskName $RestoreTask -Confirm:$false -ErrorAction SilentlyContinue }
        return
    }
    if (-not $identity.IsSystem) { throw 'This lifecycle operation runs under the Windows SYSTEM account.' }
    switch ($Action) {
        'Provision' { Invoke-Provision; Save-Json (Join-Path $Root 'install-result.json') @{Success=$true} }
        'Restore' {
            $record = Get-OriginalMetadata
            Set-Recovery 'Restore'
            Invoke-OriginalRestore $record
            Clear-Recovery
            Save-Json (Join-Path $Root 'restore-result.json') @{Success=$true}
        }
        'Recover' { Invoke-Recovery }

    }
} catch {
    # The WireGuard plaintext never enters output, a command argument, or a file.
    $safeMessage = $_.Exception.GetBaseException().Message
    Write-Log "$Action failed: $safeMessage"
    if ($Action -in 'Provision','Restore') {
        $name = if ($Action -eq 'Provision') { 'install-result.json' } else { 'restore-result.json' }
        Save-Json (Join-Path $Root $name) @{Success=$false; Error=$safeMessage}
    }
    if ($Action -eq 'Restore' -and -not $identity.IsSystem) { throw }
    exit 1
}
