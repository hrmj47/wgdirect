$ErrorActionPreference = 'Stop'
$script:Root = $PSScriptRoot
$script:PsExe = "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe"
$script:WgExe = "$env:ProgramFiles\WireGuard\wg.exe"
$script:TaskName = 'WGDirect Network Monitor'
$script:Metric = 7
$script:ConfigPath = Join-Path $Root 'config.json'
$script:StatePath = Join-Path $Root 'state.json'
$script:JournalPath = Join-Path $Root 'owned-routes.json'
$script:Log = Join-Path $Root 'logs\manager.log'
$script:PrivatePrefixes = @('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10','169.254.0.0/16','fc00::/7','fe80::/10')

if (-not ('WGDirect.Native' -as [type])) {
    Add-Type -Path @((Join-Path $Root 'Native.cs'),(Join-Path $Root 'DnsWatcher.cs'),(Join-Path $Root 'CommunityDomains.cs'))
}
. (Join-Path $Root 'Community.ps1')

function Test-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Read-Json($Path, $Default = $null) {
    if (-not [IO.File]::Exists($Path)) { return $Default }
    for ($attempt = 0; ; $attempt++) {
        try {
            $stream = [IO.File]::Open($Path,'Open','Read',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            $reader = New-Object IO.StreamReader($stream,[Text.Encoding]::UTF8)
            try { $document = ConvertFrom-Json -InputObject $reader.ReadToEnd() }
            finally { $reader.Dispose() }
            break
        } catch [IO.IOException] {
            if ($attempt -ge 6) { throw }
            Start-Sleep -Milliseconds (18 * ($attempt + 1))
        }
    }
    if ($document -is [array]) {
        foreach ($item in $document) { $item }
    } else { $document }
}

function Get-Utc($Value) {
    if (-not $Value) { return [DateTime]::MinValue }
    if ($Value -is [DateTime]) { return $Value.ToUniversalTime() }
    [DateTimeOffset]::Parse([string]$Value,[Globalization.CultureInfo]::InvariantCulture).UtcDateTime
}

function Save-Json($Path, $Value) {
    $temporary = "$Path.$PID.tmp"
    [IO.File]::WriteAllText($temporary, (ConvertTo-Json -InputObject $Value -Depth 16), (New-Object Text.UTF8Encoding($false)))
    try {
        for ($attempt = 0; ; $attempt++) {
            try {
                if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temporary, $Path, [NullString]::Value) }
                else { [IO.File]::Move($temporary, $Path) }
                break
            } catch [IO.IOException] {
                if ($attempt -ge 6) { throw }
                Start-Sleep -Milliseconds (18 * ($attempt + 1))
            }
        }
    } finally {
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

function Write-Log([string]$Message) {
    try {
        if ([IO.File]::Exists($Log) -and (Get-Item -LiteralPath $Log).Length -gt 1048576) {
            Move-Item -LiteralPath $Log -Destination "$Log.1" -Force
        }
        Add-Content -LiteralPath $Log -Encoding UTF8 -Value ('{0:O} {1}' -f [DateTime]::UtcNow,$Message)
    } catch { Write-Verbose 'Log file temporarily unavailable.' }
}

function Invoke-Locked([scriptblock]$Action, [int]$WaitMilliseconds = 20000, [string]$LockName = 'reconcile.lock') {
    $path = Join-Path $Root "backups\$LockName"
    $wait = [Diagnostics.Stopwatch]::StartNew()
    $lock = $null
    do {
        try { $lock = [IO.File]::Open($path,'OpenOrCreate','ReadWrite','None') }
        catch [IO.IOException] {
            $errorCode = $_.Exception.GetBaseException().HResult -band 0xFFFF
            if ($errorCode -notin 32,33) { throw }
            if ($wait.ElapsedMilliseconds -ge $WaitMilliseconds) {
                throw [TimeoutException]::new('Another route update is still in progress. Try again.')
            }
            Start-Sleep -Milliseconds 50
        }
    } until ($lock)
    try { & $Action } finally { $lock.Dispose() }
}

function Test-WorkLockHeld([string]$Name) {
    $path = Join-Path $Root "backups\$Name"
    try {
        $file = [IO.File]::Open($path,'OpenOrCreate','ReadWrite','None')
        $file.Dispose()
        return $false
    } catch [IO.IOException] {
        if (($_.Exception.GetBaseException().HResult -band 0xFFFF) -notin 32,33) { throw }
        return $true
    }
}

function Test-DnsCommitWaiting { Test-WorkLockHeld 'dns-commit.lock' }

function Invoke-DnsCommit([scriptblock]$CommitAction) {
    # Give a DNS writer the next turn between monitor passes.
    Invoke-Locked -LockName 'dns-commit.lock' -WaitMilliseconds 45000 -Action {
        Invoke-Locked -WaitMilliseconds 45000 -Action $CommitAction
    }
}

function New-State {
    [pscustomobject]@{
        Dns = @(); WildcardDns = @(); Entries = @(); LastRefresh = $null; LastReconcile = $null
        TunnelActive = $false; Ready = $false; TunnelIndex = 0; Physical = @()
        RouteCount = 0; LastTransition = $null; LastReason = ''; EndpointStatus = ''
        DnsNetworkKey = ''; DnsRoutingDirty = $false; RoutingDeferred = $false; TunnelUnreadySince = $null
    }
}

function Convert-Target([string]$Text) {
    $textValue = $Text.Trim()
    if ($textValue.Length -gt 2048 -or $textValue -match '[\x00-\x20\x7f]') { throw 'Use a hostname, *.domain, an HTTP(S) URL, an IP address or a CIDR.' }
    $wildcard = $textValue.StartsWith('*.')
    $port = 0
    $scheme = ''
    if ($textValue -match '^[a-z][a-z0-9+.-]*://') {
        $uri = $null
        if (-not [Uri]::TryCreate($textValue,[UriKind]::Absolute,[ref]$uri) -or
            $uri.Scheme -notin 'http','https' -or $uri.UserInfo) { throw 'Use an HTTP(S) URL without embedded credentials.' }
        $textValue = $uri.IdnHost.Trim('[',']')
        $port = $uri.Port
        $scheme = $uri.Scheme
    }
    $parts = $textValue.Split('/')
    $ip = $null
    if ($parts.Count -le 2 -and $parts[0] -notmatch '%' -and
        [Net.IPAddress]::TryParse($parts[0],[ref]$ip) -and
        ($parts[0] -match ':' -or $parts[0] -eq $ip.ToString())) {
        $maximum = $ip.GetAddressBytes().Length * 8
        $bits = $maximum
        if ($parts.Count -eq 2 -and ($parts[1] -notmatch '^\d{1,3}$' -or
            -not [int]::TryParse($parts[1],[ref]$bits))) { throw 'Invalid CIDR prefix length.' }
        if ($bits -lt 2 -or $bits -gt $maximum -or [Net.IPAddress]::IsLoopback($ip) -or
            $ip.IsIPv4MappedToIPv6 -or $ip.IsIPv6Multicast -or $ip.IsIPv6LinkLocal -or
            ($maximum -eq 32 -and ($ip.GetAddressBytes()[0] -eq 0 -or $ip.GetAddressBytes()[0] -ge 224))) {
            throw 'This default, reserved, loopback, or scope-specific destination cannot be managed.'
        }
        $ip = [WGDirect.Native]::Network($ip,$bits)
        if ($ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any)) {
            throw 'A subnet starting at the unspecified address cannot be managed.'
        }
        $prefix = "$ip/$bits"
        $value = $prefix
        if ($bits -eq $maximum) { $value = $ip.ToString() }
        return [pscustomobject]@{ Key=$value; Kind='IP'; Prefix=$prefix; Port=$port; Scheme=$scheme; Enabled=$true }
    }
    if ($wildcard) { $textValue = $textValue.Substring(2) }
    if ($textValue -match '^[0-9.]+$' -or $textValue -match '[/\[\]#?@:*]') { throw 'Invalid hostname, wildcard, IP address, or CIDR.' }
    try { $name = (New-Object Globalization.IdnMapping).GetAscii($textValue.TrimEnd('.')).ToLowerInvariant() }
    catch { throw 'Invalid internationalized hostname.' }
    $iranWildcard = $wildcard -and $name -eq 'ir'
    if ($name.Length -gt 253 -or (-not $iranWildcard -and $name -notmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')) {
        throw 'Enter a fully qualified domain name or a leading *. followed by a domain.'
    }
    if ($wildcard) { return [pscustomobject]@{ Key="*.$name"; Kind='Wildcard'; Prefix=''; Port=0; Scheme=''; Enabled=$true } }
    [pscustomobject]@{ Key=$name; Kind='Domain'; Prefix=''; Port=$port; Scheme=$scheme; Enabled=$true }
}

function Get-RouteTarget($Entry) {
    if (-not $Entry.Scheme -or -not $Entry.Port) { return $Entry.Key }
    $address = if ($Entry.Kind -eq 'IP' -and $Entry.Key.Contains(':')) { "[$($Entry.Key)]" } else { $Entry.Key }
    '{0}://{1}:{2}/' -f $Entry.Scheme,$address,$Entry.Port
}

function Read-RouteList([string]$Path) {
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Length -gt 1MB) { throw 'Choose a route list file of at most 1 MB.' }
    $content = [IO.File]::ReadAllText($file.FullName)
    if ($file.Extension -ieq '.json') {
        $document = ConvertFrom-Json -InputObject $content
        if ($document.format -cne 'wgdirect-routes' -or $document.version -ne 1 -or $document.entries -isnot [array]) {
            throw 'Unsupported WGDirect route list format.'
        }
        $items = $document.entries
    } elseif ($file.Extension -ieq '.txt') {
        $items = @($content -split '\r?\n' | ForEach-Object { $_.Trim() } |
            Where-Object { $_ -and -not $_.StartsWith('#') } |
            ForEach-Object { [pscustomobject]@{ Target=$_; Enabled=$true } })
    } else { throw 'Choose a WGDirect JSON file or a plain-text .txt list.' }

    $entries = [ordered]@{}
    foreach ($item in $items) {
        if ($item.Target -isnot [string] -or $item.Enabled -isnot [bool]) { throw 'Invalid route list entry.' }
        $route = Convert-Target $item.Target
        $route.Enabled = $item.Enabled
        $entries[$route.Key] = $route
    }
    if (-not $entries.Count) { throw 'The route list is empty.' }
    $entries.Values
}

function Save-RouteList([string]$Path,[object[]]$Entries) {
    if ([IO.Path]::GetExtension($Path) -ine '.json') { throw 'Save exported routes as a .json file.' }
    Save-Json ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)) @{
        format='wgdirect-routes'; version=1
        entries=@(foreach ($entry in $Entries) {
            [ordered]@{ Target=(Get-RouteTarget $entry); Enabled=[bool]$entry.Enabled }
        })
    }
}

function Merge-RouteList($Configuration,[object[]]$Entries) {
    $byKey = [ordered]@{}
    foreach ($item in $Configuration.Entries) { $byKey[$item.Key] = $item }
    foreach ($item in $Entries) {
        $previous = $byKey[$item.Key]
        if ($previous -and -not $item.Port -and $previous.Port) {
            $previous.Enabled = $item.Enabled
        } else { $byKey[$item.Key] = $item }
    }
    $Configuration.Entries = @($byKey.Values)
}

function Import-RouteList([object[]]$Entries) {
    $manualRefresh = Invoke-Locked {
        $configuration = Read-Json $ConfigPath
        Merge-RouteList $configuration $Entries
        Save-Json $ConfigPath $configuration
        Invoke-Reconcile $configuration (Read-Json $StatePath (New-State)) 'Route list import'
        -not $configuration.Startup
    }
    $names = [string[]]@($Entries | Where-Object { $_.Kind -eq 'Domain' -and $_.Enabled } | ForEach-Object Key)
    if ($manualRefresh -and $names.Count) { Invoke-DnsRefresh $true $names }
}

function Update-WildcardDns($Configuration,$State,$Observations,$Community = $null) {
    $suffixes = @($Configuration.Entries | Where-Object { $_.Enabled -and $_.Kind -eq 'Wildcard' } |
        ForEach-Object { $_.Key.Substring(1) })
    $now = [DateTime]::UtcNow
    $leases = @{}
    if ($Configuration.Enabled -and ($suffixes.Count -or $Community)) {
        foreach ($lease in $State.WildcardDns) {
            if ((Get-Utc $lease.Expires) -gt $now -and ([WGDirect.DnsWatcher]::Matches($lease.Name,$suffixes) -or
                ($Community -and $Community.Matches($lease.Name)))) {
                $lease.Addresses = @(foreach ($value in $lease.Addresses) {
                    $ip = [Net.IPAddress]::Parse($value)
                    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
                    $ip.ToString()
                })
                $leases["$($lease.Name)/$($lease.Type)"] = $lease
            }
        }
        foreach ($answer in $Observations) {
            if ([WGDirect.DnsWatcher]::Matches($answer.Name,$suffixes) -or ($Community -and $Community.Matches($answer.Name))) {
                $leases["$($answer.Name)/$($answer.Type)"] = [pscustomobject]@{
                    Name=$answer.Name; Type=$answer.Type; Addresses=@($answer.Addresses)
                    Expires=$now.AddMinutes(10).ToString('O')
                }
            }
        }
    }
    $State | Add-Member -NotePropertyName WildcardDns -NotePropertyValue @($leases.Values) -Force
}

function Renew-KnownDnsAnswers($State,$Observations) {
    $now = [DateTime]::UtcNow
    $known = @{}
    foreach ($lease in $State.WildcardDns) { $known["$($lease.Name)/$($lease.Type)"] = $lease }
    $renew = @(foreach ($answer in $Observations) {
        $lease = $known["$($answer.Name)/$($answer.Type)"]
        if (-not $lease -or (Get-Utc $lease.Expires) -le $now -or
            (($lease.Addresses | Sort-Object -Unique) -join ',') -ne (($answer.Addresses | Sort-Object -Unique) -join ',')) {
            return $false
        }
        if ((Get-Utc $lease.Expires) -le $now.AddMinutes(9)) { $lease }
    })
    if ($renew.Count) {
        foreach ($lease in $renew) { $lease.Expires = $now.AddMinutes(10).ToString('O') }
        Save-Json $StatePath $State
    }
    return $true
}

function Get-Topology($Configuration) {
    $rows = [WGDirect.Native]::Routes()
    $interfaces = @{}
    $metrics = @{}
    $tunnel = @()
    foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($adapter.OperationalStatus -ne 'Up') { continue }
        $properties = $adapter.GetIPProperties()
        $v4 = 0
        $v6 = 0
        try { $v4 = $properties.GetIPv4Properties().Index } catch {}
        try { $v6 = $properties.GetIPv6Properties().Index } catch {}
        $indices = @($v4,$v6 | Where-Object { $_ -gt 0 } | Select-Object -Unique)
        if ($adapter.Name -eq $Configuration.Tunnel -and $adapter.Description -like '*WireGuard*') {
            $tunnel = $indices
            continue
        }
        foreach ($index in $indices) {
            if (-not [WGDirect.Native]::IsPhysical($index)) { continue }
            $interfaces[[int]$index] = [pscustomobject]@{
                Name=$adapter.Name; Id=$adapter.Id; Index=[int]$index
                Dns=@($properties.DnsAddresses | ForEach-Object ToString)
            }
        }
    }
    $tunnelRoutes = @($rows | Where-Object { [int]$_.Index -in $tunnel })
    $ready = ($tunnelRoutes.Prefix -contains '0.0.0.0/1') -and ($tunnelRoutes.Prefix -contains '128.0.0.0/1') -and
        ($tunnelRoutes.Prefix -notcontains '0.0.0.0/0') -and ($tunnelRoutes.Prefix -notcontains '::/0')
    $gatewayList = @($rows | Where-Object {
        $interfaces.ContainsKey([int]$_.Index) -and $_.Length -eq 0 -and $_.Hop -notin '0.0.0.0','::'
    })
    # Windows compares route metric plus the address-family interface metric.
    foreach ($gateway in $gatewayList) {
        $metricKey = '{0}:{1}' -f $gateway.Index,$gateway.Network.AddressFamily
        if ($metrics.ContainsKey($metricKey)) { continue }
        $gatewayInterfaceMetric = [WGDirect.Native]::InterfaceMetric($gateway.Index, ($gateway.Network.AddressFamily -eq 'InterNetworkV6'))
        $metrics[$metricKey] = $gatewayInterfaceMetric
    }
    $gateways = @($gatewayList | Sort-Object @{Expression={
        [uint64]$_.Metric + [uint64]$metrics[('{0}:{1}' -f $_.Index,$_.Network.AddressFamily)]
    }},Index)
    $physical = @($gateways | ForEach-Object {
        [pscustomobject]@{ Name=$interfaces[[int]$_.Index].Name; Index=$_.Index; Hop=$_.Hop
            Family=[string]$_.Network.AddressFamily; Dns=$interfaces[[int]$_.Index].Dns }
    })
    $byPrefix = @{}
    foreach ($row in $rows) {
        if (-not $byPrefix.ContainsKey($row.Prefix)) { $byPrefix[$row.Prefix] = [Collections.Generic.List[object]]::new() }
        $byPrefix[$row.Prefix].Add($row)
    }
    $physicalSpecific = @($rows | Where-Object {
        $_.Length -gt 0 -and $interfaces.ContainsKey([int]$_.Index) -and
        -not ($_.Protocol -eq 3 -and $_.Metric -eq $Metric)
    } | Sort-Object @{Expression='Length';Descending=$true},Metric,Index)
    [pscustomobject]@{ Rows=$rows; RowsByPrefix=$byPrefix; PhysicalSpecific=$physicalSpecific
        Interfaces=$interfaces; Gateways=$gateways; Physical=$physical
        Tunnel=$tunnel; TunnelRoutes=$tunnelRoutes; Active=($tunnel.Count -gt 0); Ready=$ready }
}

function Stop-ChildProcess([Diagnostics.Process]$Process) {
    if ($Process.WaitForExit(0)) { return }
    try { $Process.Kill() }
    catch { if (-not $Process.WaitForExit(250)) { throw } }
}

function Start-MonitorChild([string]$Command) {
    $launch = New-Object Diagnostics.ProcessStartInfo
    $launch.FileName = $PsExe
    $launch.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
        (Join-Path $Root 'WGDirect.ps1') + '" ' + $Command
    $launch.UseShellExecute = $false
    $launch.CreateNoWindow = $true
    [WGDirect.Native+MonitorChild]::new($launch)
}

function Get-DnsNetworkKey($Topology) {
    $gateways = @($Topology.Physical | ForEach-Object {
        "$($_.Family)/$($_.Index)/$($_.Hop)/$($_.Dns -join ',')"
    }) -join '|'
    "$($Topology.Ready)/$($Topology.Tunnel -join ',')/$gateways"
}

function Get-Endpoints($Configuration) {
    $command = New-Object Diagnostics.ProcessStartInfo
    $command.FileName = $WgExe
    $command.Arguments = 'show "' + $Configuration.Tunnel + '" endpoints'
    $command.UseShellExecute = $false
    $command.CreateNoWindow = $true
    $command.RedirectStandardOutput = $true
    $command.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($command)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        [void]$process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(3000)) { Stop-ChildProcess $process; return }
        if ($process.ExitCode -ne 0) { return }
        foreach ($line in ($output.GetAwaiter().GetResult() -split '\r?\n')) {
            if ($line -match '\s(?<address>\[[0-9a-fA-F:%]+\]|[0-9.]+):\d+$') {
                [Net.IPAddress]::Parse(($Matches.address.Trim('[',']') -split '%')[0])
            }
        }
    } finally { $process.Dispose() }
}

function Test-SameRoute($Left,$Right) {
    $Left.Prefix -eq $Right.Prefix -and $Left.Index -eq $Right.Index -and
        $Left.Hop -eq $Right.Hop -and [string]$Left.Luid -eq [string]$Right.Luid
}

function Find-DirectRoute($Topology,[string]$Prefix,$Endpoints,$VerifiedLan = $null) {
    $subnet = $Prefix.Split('/')
    $ip = [Net.IPAddress]::Parse($subnet[0])
    $bits = [int]$subnet[1]
    foreach ($endpoint in $Endpoints) {
        if ([WGDirect.Native]::Contains($ip,$bits,$endpoint)) { return @{ Result='WireGuard endpoint protected' } }
    }
    if ($ip.AddressFamily -eq 'InterNetworkV6' -and
        ($Topology.TunnelRoutes.Prefix -notcontains '::/1' -or $Topology.TunnelRoutes.Prefix -notcontains '8000::/1')) {
        return @{ Result='IPv6 VPN coverage missing' }
    }
    $matching = @($Topology.PhysicalSpecific | Where-Object {
        $_.Length -le $bits -and [WGDirect.Native]::Contains($_.Network,$_.Length,$ip)
    })
    $local = @($matching | Where-Object Protocol -eq 2 | Select-Object -First 1)
    $physical = $null
    if ($local.Count) { $physical = $local[0] }
    else { $physical = $matching | Select-Object -First 1 }
    if (-not $physical) {
        $privateDestination = $false
        foreach ($special in $PrivatePrefixes) {
            $parts = $special.Split('/')
            if ([WGDirect.Native]::Contains([Net.IPAddress]::Parse($parts[0]),[int]$parts[1],$ip) -or
                ($bits -lt [int]$parts[1] -and [WGDirect.Native]::Contains($ip,$bits,[Net.IPAddress]::Parse($parts[0])))) {
                $privateDestination = $true
                break
            }
        }
        $familyGateways = @($Topology.Gateways | Where-Object { $_.Network.AddressFamily -eq $ip.AddressFamily })
        if ($privateDestination) {
            $known = @($VerifiedLan | Where-Object Prefix -eq $Prefix)
            foreach ($candidate in $familyGateways) {
                $adapterId = $Topology.Interfaces[[int]$candidate.Index].Id
                $saved = $known | Where-Object { $_.InterfaceId -eq $adapterId -and $_.Gateway -eq $candidate.Hop } | Select-Object -First 1
                if ($saved -and $saved.HardwareAddress -and [WGDirect.Native]::GatewayIdentity($candidate.Index,$candidate.Hop) -eq $saved.HardwareAddress) {
                    $physical = $candidate
                    break
                }
            }
            if (-not $physical) { return @{ Result='No verified physical LAN next hop' } }
        } else { $physical = $familyGateways | Select-Object -First 1 }
    }
    if (-not $physical) { return @{ Result='No physical gateway for address family' } }
    $best = [WGDirect.Native]::Best($ip.ToString())
    $route = [pscustomobject]@{ Prefix=$Prefix; Index=$physical.Index; Hop=$physical.Hop; Luid=[string]$physical.Luid }
    if ($best -and $best.Index -eq $physical.Index -and $best.Hop -eq $physical.Hop -and
        ($best.Prefix -eq $Prefix -or ($physical.Length -gt 0 -and $best.Length -ge $physical.Length -and $best.Length -le $bits))) {
        return @{ Result='Existing direct route'; Route=$route }
    }
    $conflicting = @($Topology.RowsByPrefix[$Prefix] | Where-Object {
        $_ -and ($_.Index -ne $physical.Index -or $_.Hop -ne $physical.Hop) -and
        -not ($_.Protocol -eq 3 -and $_.Metric -eq $Metric)
    })
    if ($conflicting.Count) { return @{ Result='Conflicting exact route exists' } }
    if ($bits -lt $ip.GetAddressBytes().Length * 8) {
        $overlap = @($Topology.Rows | Where-Object {
            $_.Length -gt $bits -and [WGDirect.Native]::Contains($ip,$bits,$_.Network) -and $_.Index -ne $physical.Index
        })
        if ($overlap.Count) { return @{ Result='More-specific route overlaps this subnet' } }
    }
    @{ Result='Candidate'; Route=$route }
}

function Invoke-Reconcile($Configuration,$State,[string]$Reason,$Observations = @()) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $community = Get-CommunityMatcher $Configuration
    Update-WildcardDns $Configuration $State $Observations $community
    $topology = Get-Topology $Configuration
    $owned = @(Read-Json $JournalPath @() | Where-Object { $_ })
    $wanted = @{}
    $status = @{}
    $references = @{}
    $endpoints = @()
    if ($Configuration.Enabled -and $topology.Ready -and $topology.Physical.Count) {
        $endpoints = @(Get-Endpoints $Configuration | Where-Object { $_ })
    }
    $waitingForTunnel = $false
    if ($Configuration.Enabled -and $topology.Active -and -not $topology.Ready -and $State.Ready) {
        if (-not $State.TunnelUnreadySince) {
            $State | Add-Member -NotePropertyName TunnelUnreadySince -NotePropertyValue ([DateTime]::UtcNow.ToString('O')) -Force
        }
        $waitingForTunnel = (Get-Utc $State.TunnelUnreadySince).AddSeconds(6) -gt [DateTime]::UtcNow
    } else {
        $State | Add-Member -NotePropertyName TunnelUnreadySince -NotePropertyValue $null -Force
    }
    if ($waitingForTunnel -or ($Configuration.Enabled -and $topology.Ready -and (-not $topology.Physical.Count -or -not $endpoints.Count))) {
        if (-not $State.RoutingDeferred) { Write-Log 'Waiting for a stable WireGuard interface, gateway, and peer endpoints before changing routes.' }
        $State | Add-Member -NotePropertyName RoutingDeferred -NotePropertyValue $true -Force
        $State.EndpointStatus = 'Waiting for network transition'
        Save-Json $StatePath $State
        return
    }
    $networkKey = Get-DnsNetworkKey $topology
    if ($State.DnsNetworkKey -and $State.DnsNetworkKey -ne $networkKey -and $topology.Ready) {
        $due = [DateTime]::UtcNow.ToString('O')
        foreach ($record in $State.Dns) { $record.NextAttempt = $due }
        Write-Log 'Network changed. Cached domains are due for DNS refresh.'
    }
    $State | Add-Member -NotePropertyName DnsNetworkKey -NotePropertyValue $networkKey -Force
    $State | Add-Member -NotePropertyName RoutingDeferred -NotePropertyValue $false -Force
    $entries = @($Configuration.Entries | Where-Object { $_ })
    if ($community) { $entries += [pscustomobject]@{ Key='Community subscriptions'; Kind='Community'; Enabled=$true } }
    $dnsByKey = @{}
    foreach ($record in $State.Dns) { $dnsByKey[$record.Key] = $record }
    foreach ($entry in $entries) {
        $records = @()
        $hosts = @()
        if ($entry.Kind -eq 'Domain') {
            $minimum = [DateTime]::UtcNow.AddHours(-1)
            $records = @($dnsByKey[$entry.Key].Families |
                Where-Object { (Get-Utc $_.LastGood) -gt $minimum } | ForEach-Object Addresses | Sort-Object -Unique)
        }
        if ($entry.Kind -eq 'Wildcard') {
            $learned = @($State.WildcardDns | Where-Object { [WGDirect.DnsWatcher]::Matches($_.Name,@($entry.Key.Substring(1))) })
            $hosts = @($learned | ForEach-Object Name | Sort-Object -Unique)
            $records = @($learned | ForEach-Object Addresses | Sort-Object -Unique)
        }
        if ($entry.Kind -eq 'Community') {
            $learned = @($State.WildcardDns | Where-Object { $community.Matches($_.Name) })
            $hosts = @($learned | ForEach-Object Name | Sort-Object -Unique)
            $records = @($learned | ForEach-Object Addresses | Sort-Object -Unique)
        }
        $prefixes = @()
        if ($entry.Kind -eq 'IP') { $prefixes = @($entry.Prefix) }
        foreach ($record in $records) {
            $ip = [Net.IPAddress]::Parse($record)
            $size = $ip.GetAddressBytes().Length * 8
            try { $prefixes += (Convert-Target "$ip/$size").Prefix } catch {}
        }
        $defaultState = if ($entry.Kind -eq 'Wildcard') { 'Waiting for subdomain DNS' } else { 'Unresolved' }
        $status[$entry.Key] = [pscustomobject]@{ Key=$entry.Key; Routes=@(); Addresses=@($records); Hosts=$hosts; State=$defaultState }
        if (-not $entry.Enabled) { $status[$entry.Key].State='Disabled'; continue }
        if (-not $prefixes.Count) { continue }
        if (-not $Configuration.Enabled) { $status[$entry.Key].State='Global off'; continue }
        if (-not $topology.Ready) { $status[$entry.Key].State='Tunnel disconnected or defaults not split'; continue }
        if (-not $endpoints.Count) { $status[$entry.Key].State='Waiting for physical gateway and peer endpoint'; continue }
        $status[$entry.Key].State='Evaluated'
        foreach ($prefix in $prefixes) {
            if (-not $references.ContainsKey($prefix)) {
                $references[$prefix] = @()
                $selection = Find-DirectRoute $topology $prefix $endpoints $Configuration.VerifiedLan
                $wanted[$prefix] = $selection
            }
            $references[$prefix] += $entry.Key
        }
    }
    foreach ($old in @($owned)) {
        $actual = @($topology.RowsByPrefix[$old.Prefix] | Where-Object { Test-SameRoute $_ $old } |
            Where-Object { $_.Metric -eq $Metric -and $_.Protocol -eq 3 })
        $selected = $wanted[$old.Prefix]
        if ($actual.Count -and $selected -and $selected.Route -and (Test-SameRoute $selected.Route $old)) { continue }
        if ($actual.Count) {
            try { [WGDirect.Native]::Change($false,$old.Prefix,$old.Index,$old.Hop,$Metric) }
            catch { Write-Log "Could not remove $($old.Prefix). $($_.Exception.GetBaseException().Message)"; continue }
        }
        $owned = @($owned | Where-Object { -not (Test-SameRoute $_ $old) })
    }
    $ownedByPrefix = @{}
    foreach ($route in $owned) { $ownedByPrefix[$route.Prefix] += @($route) }
    $create = @{}
    foreach ($prefix in $wanted.Keys) {
        $selection = $wanted[$prefix]
        if ($selection.Result -ne 'Candidate') { continue }
        $route = $selection.Route
        if (@($ownedByPrefix[$prefix] | Where-Object { Test-SameRoute $_ $route }).Count) { continue }
        if (@($topology.RowsByPrefix[$prefix] | Where-Object { Test-SameRoute $_ $route }).Count) {
            $selection.Result = 'Existing exact route does not win'
        } else {
            $owned += $route
            $ownedByPrefix[$prefix] += @($route)
            $create[$prefix] = $route
        }
    }
    # Persist the complete batch before adding its first route so its ownership survives interruption.
    Save-Json $JournalPath @($owned)
    $changedJournal = $false
    foreach ($prefix in @($wanted.Keys | Sort-Object)) {
        $selected = $wanted[$prefix]
        $route = $selected.Route
        $result = $selected.Result
        if ($route) {
            $isOwned = @($ownedByPrefix[$prefix] | Where-Object { Test-SameRoute $_ $route }).Count -gt 0
            if ($create.ContainsKey($prefix)) {
                try { [WGDirect.Native]::Change($true,$prefix,$route.Index,$route.Hop,$Metric) }
                catch {
                    $owned = @($owned | Where-Object { -not (Test-SameRoute $_ $route) })
                    $isOwned = $false
                    $changedJournal = $true
                    $result = 'Route creation failed: ' + $_.Exception.GetBaseException().Message
                }
            }
            if ($isOwned -and ($result -ne 'Existing direct route' -or $create.ContainsKey($prefix))) {
                $effective = [WGDirect.Native]::Best($prefix.Split('/')[0])
                $result = 'Managed route not selected'
                if ($effective -and (Test-SameRoute $effective $route)) { $result='Direct verified' }
            }
        }
        $index = if ($route) { $route.Index } else { $null }
        $gateway = if ($route) { $route.Hop } else { $null }
        foreach ($key in $references[$prefix]) {
            $status[$key].Routes += [pscustomobject]@{ Prefix=$prefix; Status=$result; Interface=$index
                Gateway=$gateway; References=$references[$prefix].Count; SharedWith=@($references[$prefix] | Where-Object { $_ -ne $key }) }
        }
    }
    if ($changedJournal) { Save-Json $JournalPath @($owned) }
    $oldCount = $State.RouteCount
    $transition = $State.TunnelActive -ne $topology.Active -or $State.Ready -ne $topology.Ready
    $State.Entries = @($Configuration.Entries | ForEach-Object { $status[$_.Key] })
    $State | Add-Member -NotePropertyName Community -NotePropertyValue $status['Community subscriptions'] -Force
    $State.TunnelActive = $topology.Active
    $State.Ready = $topology.Ready
    $State.TunnelIndex = $topology.Tunnel | Select-Object -First 1
    $State.Physical = $topology.Physical
    $State.RouteCount = $owned.Count
    $State.LastReconcile = [DateTime]::UtcNow.ToString('O')
    $State.LastReason = $Reason
    $State.EndpointStatus = if ($endpoints.Count) { 'Peer endpoints checked' } else { 'Peer endpoints not required or unavailable' }
    if ($transition) { $State.LastTransition = $State.LastReconcile }
    $State | Add-Member -NotePropertyName DnsRoutingDirty -NotePropertyValue $false -Force
    if ($transition -or $oldCount -ne $owned.Count -or $Reason -notin 'Network event','Fallback timer') {
        Write-Log ("{0}: tunnel={1} ready={2} global={3} routes={4} elapsed={5}ms" -f
            $Reason,$topology.Active,$topology.Ready,$Configuration.Enabled,$owned.Count,$watch.ElapsedMilliseconds)
    }
    Save-Json $StatePath $State
}

function Invoke-DnsRefresh([bool]$Force, [string[]]$Only = @(), [switch]$Quick) {
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        try { Invoke-DnsRefreshPass $Force $Only -Quick:$Quick; return }
        catch [OperationCanceledException] {
            if ($attempt -eq 1) { throw }
            Start-Sleep -Milliseconds 750
        }
    }
}

function Invoke-DnsRefreshPass([bool]$Force, [string[]]$Only, [switch]$Quick) {
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    $configuration = Read-Json $ConfigPath
    $state = Read-Json $StatePath (New-State)
    $now = [DateTime]::UtcNow
    $cachedByKey = @{}
    foreach ($record in $state.Dns) { $cachedByKey[$record.Key] = $record }
    $requests = @{}
    $due = @(foreach ($entry in $configuration.Entries) {
        if ($entry.Kind -ne 'Domain' -or ($Only.Count -and $entry.Key -notin $Only) -or (-not $Force -and -not $entry.Enabled)) { continue }
        $cached = $cachedByKey[$entry.Key]
        if (-not $Force -and $cached -and (Get-Utc $cached.NextAttempt) -gt $now) { continue }
        [pscustomobject]@{ Entry=$entry; LastAttempt=(Get-Utc $cached.Attempt) }
    })
    $dueCount = $due.Count
    if (-not $Force) {
        $batchSize = if ($Quick) { 16 } else { 48 }
        $due = @($due | Sort-Object LastAttempt | Select-Object -First $batchSize)
    }
    foreach ($item in $due) {
        $entry = $item.Entry
        $requests[$entry.Key] = @($entry.Key)
        if ($configuration.DiscoverWww -and -not $entry.Key.StartsWith('www.')) { $requests[$entry.Key] += 'www.' + $entry.Key }
    }
    if (-not $requests.Count) {
        if ($Quick) { Write-Output 'All enabled DNS entries are up to date.' }
        return
    }
    $topology = Get-Topology $configuration
    $networkKey = Get-DnsNetworkKey $topology
    $index = 0
    if ($configuration.DnsMode -eq 'Physical') {
        $gateway = $topology.Physical | Select-Object -First 1
        if (-not $gateway) { throw [OperationCanceledException]::new('Waiting for a physical network before refreshing DNS.') }
        $index = $gateway.Index
    }
    $names = @($requests.Values | ForEach-Object { $_ } | Sort-Object -Unique)
    $answers = @{}
    foreach ($reply in [WGDirect.Native]::ResolveMany([string[]]$names,$index)) {
        $answers["$($reply.Name)/$($reply.Type)"] = $reply
    }
    $lookupMs = $elapsed.ElapsedMilliseconds
    Invoke-DnsCommit {
        $current = Read-Json $ConfigPath
        if ($current.DnsMode -ne $configuration.DnsMode -or $current.DiscoverWww -ne $configuration.DiscoverWww -or
            (Get-DnsNetworkKey (Get-Topology $current)) -ne $networkKey) {
            throw [OperationCanceledException]::new('The network or DNS settings changed during refresh. Please retry once connected.')
        }
        $latest = Read-Json $StatePath (New-State)
        $configured = @{}
        foreach ($entry in $current.Entries) { $configured[$entry.Key] = $entry }
        $latestDns = @{}
        foreach ($record in $latest.Dns) {
            if ($configured.ContainsKey($record.Key)) { $latestDns[$record.Key] = $record }
        }
        $previousRoutes = @{}
        foreach ($entry in $latest.Entries) { $previousRoutes[$entry.Key] = $entry }
        $routesChanged = -not $current.Startup -or -not $latest.Ready -or
            (Get-Utc $latest.LastReconcile) -lt [DateTime]::UtcNow.AddSeconds(-30)
        foreach ($key in $requests.Keys) {
            if (-not $configured.ContainsKey($key)) { continue }
            $prior = $latestDns[$key]
            if ($prior -and (Get-Utc $prior.Attempt) -gt $now) { continue }
            $families = @()
            $interval = [int]$current.RefreshSeconds
            foreach ($name in $requests[$key]) {
                foreach ($type in 1,28) {
                    $reply = $answers["$name/$type"]
                    $success = $reply.Status -in 0,9003,9501
                    $old = @()
                    if ($prior) { $old = @($prior.Families | Where-Object { $_.Name -eq $name -and $_.Type -eq $type }) }
                    $addressList = @($reply.Addresses)
                    $lastGood = $null
                    if ($success) {
                        $lastGood = $now.ToString('O')
                        if ($addressList.Count) { $interval = [Math]::Min($interval,[Math]::Max(60,$reply.Ttl)) }
                    } elseif ($old.Count -and $old[0].LastGood -and (Get-Utc $old[0].LastGood).AddHours(1) -gt $now) {
                        $addressList = @($old[0].Addresses)
                        $lastGood = $old[0].LastGood
                    }
                    $families += [pscustomobject]@{ Name=$name; Type=$type; Code=$reply.Status; Ttl=$reply.Ttl
                        Aliases=@($reply.Aliases); Addresses=$addressList; LastGood=$lastGood; Cached=(-not $success -and $addressList.Count -gt 0) }
                }
            }
            $lastResolved = $null
            if ($prior) { $lastResolved = $prior.LastResolved }
            if (@($families | Where-Object { -not $_.Cached -and $_.Addresses.Count }).Count) { $lastResolved = $now.ToString('O') }
            $record = [pscustomobject]@{ Key=$key; Attempt=$now.ToString('O'); LastResolved=$lastResolved
                NextAttempt=$now.AddSeconds($interval).ToString('O'); Families=$families
                Addresses=@($families | ForEach-Object Addresses | Sort-Object -Unique) }
            $latestDns[$key] = $record
            if ($configured[$key].Enabled -and
                (-not $previousRoutes.ContainsKey($key) -or
                 ($record.Addresses -join ',') -ne (($previousRoutes[$key].Addresses | Sort-Object -Unique) -join ','))) {
                $routesChanged = $true
            }
        }
        $latest.Dns = @($latestDns.Values)
        $latest.LastRefresh = [DateTime]::UtcNow.ToString('O')
        if ($routesChanged) { $latest | Add-Member -NotePropertyName DnsRoutingDirty -NotePropertyValue $true -Force }
        if ($routesChanged -and (-not $current.Startup -or -not (Test-WorkLockHeld 'monitor.lock'))) {
            Invoke-Reconcile $current $latest 'DNS refresh'
        }
        else { Save-Json $StatePath $latest }
        if ($Force) { Write-Log "Manual DNS refresh: $($requests.Count) domains, lookup=$($lookupMs)ms total=$($elapsed.ElapsedMilliseconds)ms." }
        if ($Quick) { Write-Output "Refreshed $($requests.Count) of $dueCount due domains." }
    }
}

function Start-NetworkMonitor {
    $workerLock = $null
    try { $workerLock = [IO.File]::Open((Join-Path $Root 'backups\monitor.lock'),'OpenOrCreate','ReadWrite','None') }
    catch [IO.IOException] { return }
    $watcher = $null
    $watchdog = $null
    $dnsWorker = $null
    $communityWorker = $null
    $communityDeadline = 0L
    $previousCommunity = ''
    $nextCommunityCheck = [DateTime]::MinValue
    $dnsTrace = $null
    $nextDnsTrace = [DateTime]::MinValue
    $pendingDns = @{}
    try {
        $watchdog = [WGDirect.Native+MonitorWatchdog]::new($Log,75000)
        $watcher = New-Object WGDirect.Native+Watcher
        $reason = 'Monitor startup'
        $nextScan = [DateTime]::MinValue
        $dnsDeadline = 0L
        $nextDnsCheck = 0L
        $waitingForLock = $false
        $lastNativeError = [DateTime]::MinValue
        Write-Log 'Listening for native Windows route and interface notifications.'
        while ($true) {
            try {
                $watchdog.Progress('polling network and DNS state')
                $activeTime = [WGDirect.Native]::ActiveMilliseconds()
                if ($dnsWorker -and ($dnsWorker.HasExited -or $activeTime -ge $dnsDeadline)) {
                    if (-not $dnsWorker.HasExited) { Write-Log 'DNS worker exceeded its active time limit. Its job will close.' }
                    $dnsWorker.Dispose()
                    $dnsWorker = $null
                }
                $configuration = Read-Json $ConfigPath
                $status = Read-Json $StatePath (New-State)
                $community = if ($configuration.Enabled) { Get-CommunityMatcher $configuration }
                $communityKey = if ($community) { $script:CommunitySignature } else { '' }
                if ($communityKey -ne $previousCommunity) {
                    $reason = 'Community sources changed'
                    $previousCommunity = $communityKey
                }
                if ($communityWorker -and ($communityWorker.HasExited -or $activeTime -ge $communityDeadline)) {
                    $communityWorker.Dispose()
                    $communityWorker = $null
                }
                if (-not $communityWorker -and $configuration.Enabled -and $configuration.Community.Count -and
                    $status.Ready -and [DateTime]::UtcNow -ge $nextCommunityCheck) {
                    $nextCommunityCheck = [DateTime]::UtcNow.AddMinutes(5)
                    $communityDeadline = $activeTime + 480000
                    $communityWorker = Start-MonitorChild 'community-internal'
                }
                $suffixes = [string[]]@($configuration.Entries |
                    Where-Object { $configuration.Enabled -and $_.Enabled -and $_.Kind -eq 'Wildcard' } |
                    ForEach-Object { $_.Key.Substring(1) })
                if ($dnsTrace -and ((-not $suffixes.Count -and -not $community) -or -not $dnsTrace.IsRunning)) {
                    $dnsTrace.Dispose()
                    $dnsTrace = $null
                }
                if (($suffixes.Count -or $community) -and -not $dnsTrace -and [DateTime]::UtcNow -ge $nextDnsTrace) {
                    $nextDnsTrace = [DateTime]::UtcNow.AddSeconds(25)
                    try {
                        $dnsTrace = [WGDirect.DnsWatcher]::new($suffixes)
                        Write-Log 'Watching Windows DNS lookups for configured wildcard routes.'
                    } catch { Write-Log "Wildcard DNS listener will retry: $($_.Exception.GetBaseException().Message)" }
                }
                if ($dnsTrace) {
                    $dnsTrace.Watch($suffixes)
                    $dnsTrace.WatchCommunity($community)
                    foreach ($answer in $dnsTrace.Drain()) {
                        $pendingDns["$($answer.Name)/$($answer.Type)"] = $answer
                        if (-not $reason) { $reason = 'Wildcard DNS' }
                    }
                }
                if ($watcher.Wait(0)) { $reason = 'Network event' }
                if ($reason -in $null,'Wildcard DNS' -and $status.DnsRoutingDirty -and -not $status.RoutingDeferred) { $reason = 'DNS addresses changed' }
                if ($reason -or [DateTime]::UtcNow -ge $nextScan) {
                    $networkBefore = $status.DnsNetworkKey
                    if (Test-DnsCommitWaiting) {
                        Start-Sleep -Milliseconds 250
                        continue
                    }
                    if (-not $reason) { $reason = 'Fallback timer' }
                    try {
                        $watchdog.Progress("reconciling routes for $reason")
                        $reconciled = Invoke-Locked -WaitMilliseconds 0 -Action {
                            $latestConfig = Read-Json $ConfigPath
                            $latestState = Read-Json $StatePath (New-State)
                            if ($reason -eq 'Wildcard DNS' -and $latestConfig.Enabled -and [DateTime]::UtcNow -lt $nextScan -and
                                (Renew-KnownDnsAnswers $latestState @($pendingDns.Values))) { return $false }
                            Invoke-Reconcile $latestConfig $latestState $reason @($pendingDns.Values)
                            return $true
                        }
                    } catch [TimeoutException] {
                        if (-not $waitingForLock) {
                            Write-Log 'Route update in progress. The monitor will retry reconciliation.'
                            $waitingForLock = $true
                        }
                        Start-Sleep -Milliseconds 500
                        continue
                    }
                    $pendingDns.Clear()
                    $waitingForLock = $false
                    $status = Read-Json $StatePath (New-State)
                    if ($status.DnsNetworkKey -ne $networkBefore) { $nextDnsCheck = 0L }
                    if ($reconciled) {
                        $delay = if ($status.RoutingDeferred) { 2 } else { 25 }
                        $nextScan = [DateTime]::UtcNow.AddSeconds($delay)
                    }
                    $reason = $null
                }
                if (-not $dnsWorker -and $configuration.Enabled -and $status.Ready -and -not $status.RoutingDeferred -and
                    $activeTime -ge $nextDnsCheck) {
                    $due = @($configuration.Entries | Where-Object { $_.Kind -eq 'Domain' -and $_.Enabled } | Where-Object {
                        $key = $_.Key
                        -not @($status.Dns | Where-Object { $_.Key -eq $key -and (Get-Utc $_.NextAttempt) -gt [DateTime]::UtcNow }).Count
                    })
                    if ($due.Count) {
                        $nextDnsCheck = $activeTime + 25000
                        $dnsDeadline = $activeTime + 100000
                        $dnsWorker = Start-MonitorChild 'refresh-internal'
                    }
                }
                $eventWait = if ($dnsTrace) { 500 } else { 1000 }
                if ($watcher.Wait($eventWait)) {
                    Start-Sleep -Milliseconds 180
                    [void]$watcher.Wait(0)
                    $reason = 'Network event'
                }
            } catch {
                $failure = $_.Exception.GetBaseException()
                if ($failure -isnot [IO.IOException] -and $failure -isnot [ComponentModel.Win32Exception] -and
                    $failure -isnot [UnauthorizedAccessException]) { throw }
                if ([DateTime]::UtcNow -ge $lastNativeError.AddSeconds(30)) {
                    Write-Log ("Monitor will retry {0}. {1}" -f $failure.GetType().Name,$failure.Message)
                    $lastNativeError = [DateTime]::UtcNow
                }
                $reason = 'Windows operation retry'
                Start-Sleep -Milliseconds 750
            }
        }
    } finally {
        if ($dnsWorker) { $dnsWorker.Dispose() }
        if ($communityWorker) { $communityWorker.Dispose() }
        if ($dnsTrace) { $dnsTrace.Dispose() }
        if ($watcher) { $watcher.Dispose() }
        $workerLock.Dispose()
        if ($watchdog) { $watchdog.Dispose() }
    }
}

function Set-MonitorStartup([bool]$Enable) {
    if ($Enable) {
        $action = New-ScheduledTaskAction -Execute $PsExe -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
            (Join-Path $Root 'WGDirect.ps1') + '" worker')
        $taskOptions = @{MultipleInstances='IgnoreNew'; AllowStartIfOnBatteries=$true; DontStopIfGoingOnBatteries=$true
            StartWhenAvailable=$true; ExecutionTimeLimit=[TimeSpan]::Zero; RestartCount=6; RestartInterval=(New-TimeSpan -Minutes 1)}
        $settings = New-ScheduledTaskSettingsSet @taskOptions
        $triggers = @((New-ScheduledTaskTrigger -AtStartup),(New-ScheduledTaskTrigger -AtLogOn))
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $triggers -Settings $settings -User SYSTEM -RunLevel Highest -Description 'Reconciles WireGuard Direct Manager exclusions on Windows network changes.' -Force | Out-Null
        Start-ScheduledTask -TaskName $TaskName
    } else {
        if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $TaskName
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        }
        [WGDirect.DnsWatcher]::StopOrphan()
    }
}

function Invoke-Recovery([switch]$Reset) {
    Invoke-Locked -LockName 'recovery.lock' -WaitMilliseconds 0 -Action {
        try {
            $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            if ($task.State -eq 'Running') { Stop-ScheduledTask -TaskName $TaskName }
            Invoke-Locked -WaitMilliseconds 30000 -Action {
                $configuration = Read-Json $ConfigPath
                $status = Read-Json $StatePath (New-State)
                if ($Reset) {
                    $status.Dns = @()
                    $status.WildcardDns = @()
                    $status.LastRefresh = $null
                    $status | Add-Member -NotePropertyName DnsRoutingDirty -NotePropertyValue $true -Force
                }
                $reason = if ($Reset) { 'Reset DNS cache and routes' } else { 'Manual monitor recovery' }
                Invoke-Reconcile $configuration $status $reason
            }
            if ($Reset) { Invoke-DnsRefresh $true }
        } finally {
            if ((Read-Json $ConfigPath).Startup) {
                $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
                if (-not $task -or $task.State -eq 'Disabled') { Set-MonitorStartup $true }
                elseif ($task.State -ne 'Running') { Start-ScheduledTask -TaskName $TaskName }
            }
        }
    }
}
