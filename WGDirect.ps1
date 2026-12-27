param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Command = @())
. (Join-Path $PSScriptRoot 'Engine.ps1')

function Show-Status {
    $configuration = Read-Json $ConfigPath
    $state = Read-Json $StatePath (New-State)
    $links = Get-Topology $configuration
    $flag = if ($configuration.Enabled) { 'Enabled' } else { 'Off' }
    $tunnelStatus = if ($links.Ready) { 'Connected, split defaults active' } elseif ($links.Active) { 'Connected, split defaults unavailable' } else { 'Disconnected' }
    Write-Host ''
    Write-Host ' WireGuard Direct Manager' -ForegroundColor Cyan
    Write-Host " Tunnel       $($configuration.Tunnel) | $tunnelStatus"
    Write-Host " Direct       $flag | $($state.RouteCount) managed routes"
    foreach ($physical in $links.Physical) {
        Write-Host " Network      $($physical.Name) [$($physical.Index)] -> $($physical.Hop)"
    }
    if (-not $links.Physical.Count) { Write-Host ' Network      No usable physical gateway' -ForegroundColor Yellow }
    $enabled = @($configuration.Entries | Where-Object Enabled)
    $domains = @($enabled | Where-Object Kind -in 'Domain','Wildcard').Count
    $ips = @($enabled | Where-Object Kind -eq 'IP').Count
    $failed = @($state.Entries | Where-Object { $_.State -eq 'Unresolved' -or @($_.Routes | Where-Object Status -notin 'Direct verified','Existing direct route').Count } | ForEach-Object Key)
    Write-Host " Entries      $domains domains | $ips IPs/subnets enabled"
    Write-Host " DNS          $($configuration.DnsMode) | last refresh $($state.LastRefresh) | up to $($configuration.RefreshSeconds)s"
    Write-Host " Monitor      Startup $($configuration.Startup) | last $($state.LastReason) $($state.LastReconcile)"
    if ($failed.Count) { Write-Host " Review       $($failed -join ', ')" -ForegroundColor Yellow }
    Write-Host ''
}

function Show-Entries {
    $configuration = Read-Json $ConfigPath
    $state = Read-Json $StatePath (New-State)
    foreach ($entry in @($configuration.Entries | Sort-Object Kind,Key)) {
        $known = $state.Entries | Where-Object Key -eq $entry.Key
        $cache = $state.Dns | Where-Object Key -eq $entry.Key
        $flag = if ($entry.Enabled) { 'DIRECT / enabled' } else { 'disabled' }
        $port = if ($entry.Port) { " / test TCP $($entry.Port)" } else { '' }
        $color = if ($entry.Enabled) { 'Cyan' } else { 'DarkGray' }
        Write-Host "$($entry.Key) [$flag$port]" -ForegroundColor $color
        if ($known.Hosts.Count) { Write-Host "  Observed: $($known.Hosts -join ', ')" }
        if ($cache) {
            if ($cache.LastResolved) { Write-Host "  Last resolved $($cache.LastResolved)" }
            foreach ($family in $cache.Families) {
                if ($family.Addresses.Count) {
                    $cached = if ($family.Cached) { ' (cached after DNS failure)' } else { '' }
                    Write-Host "  $($family.Name) = $($family.Addresses -join ', ')$cached"
                } elseif ($family.Code -notin 0,9501) {
                    Write-Host "  DNS $($family.Name) type $($family.Type) status $($family.Code)" -ForegroundColor Yellow
                }
            }
        }
        foreach ($route in $known.Routes) {
            $shared = if ($route.References -gt 1) { " | shared with $($route.SharedWith -join ', ')" } else { '' }
            $color = if ($route.Status -in 'Direct verified','Existing direct route') { 'Green' } else { 'Yellow' }
            Write-Host "  $($route.Prefix) $($route.Status)$shared" -ForegroundColor $color
        }
        if (-not $known.Routes.Count) { Write-Host "  $($known.State)" }
    }
}

function Show-Tests([string]$Target) {
    $configuration = Read-Json $ConfigPath
    $state = Read-Json $StatePath (New-State)
    $entries = @($configuration.Entries)
    if ($Target) {
        $parsed = Convert-Target $Target
        $entries = @($entries | Where-Object Key -eq $parsed.Key)
        if (-not $entries.Count) { $entries = @($parsed) }
        if ($parsed.Port) { $entries[0].Port = $parsed.Port }
    }
    $adapters = @{}
    foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        try { $adapters[$adapter.GetIPProperties().GetIPv4Properties().Index] = $adapter.Name } catch {}
        try { $adapters[$adapter.GetIPProperties().GetIPv6Properties().Index] = $adapter.Name } catch {}
    }
    foreach ($entry in $entries) {
        $cached = $state.Dns | Where-Object Key -eq $entry.Key
        $managed = $state.Entries | Where-Object Key -eq $entry.Key
        $addresses = @()
        if ($entry.Kind -eq 'IP') { $addresses = @($entry.Prefix.Split('/')[0]) }
        elseif ($entry.Kind -eq 'Wildcard') { $addresses = @($managed.Addresses | Where-Object { $_ }) }
        elseif ($cached) { $addresses = @($cached.Addresses) }
        else {
            $addresses = @([WGDirect.Native]::ResolveMany([string[]]@($entry.Key),0) | ForEach-Object Addresses)
        }
        if (-not $addresses.Count) {
            if ($entry.Kind -eq 'Wildcard') { Write-Host "$($entry.Key) | waiting for observed subdomain DNS" -ForegroundColor Yellow }
            else { Write-Host "$($entry.Key) | unresolved | DNS $($cached.Families.Code -join ', ')" -ForegroundColor Yellow }
            continue
        }
        foreach ($address in $addresses) {
            $best = [WGDirect.Native]::Best($address)
            $result = 'No effective route'
            if ($best) { $result = "$($adapters[[int]$best.Index]) [$($best.Index)] | $($best.Prefix) via $($best.Hop)" }
            $port = if ($entry.Port) { $entry.Port } else { 443 }
            $routeState = @($managed.Routes | Where-Object { $_.Prefix.Split('/')[0] -eq $address }) | Select-Object -First 1
            $probe = 'skipped (direct path not verified)'
            if ($best -and ($routeState.Status -in 'Direct verified','Existing direct route' -or $Target)) {
                $probe = [WGDirect.Native]::Probe($address,$port,1900)
            }
            Write-Host "$($entry.Key) | $address | $result | TCP $port $probe | $($routeState.Status)"
        }
    }
}

function Show-Doctor {
    Show-Status
    $configuration = Read-Json $ConfigPath
    $topology = Get-Topology $configuration
    $systemProxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    Write-Host "User proxy enabled: $([bool]$systemProxy.ProxyEnable) | PAC configured: $([bool]$systemProxy.AutoConfigURL)"
    netsh winhttp show proxy
    foreach ($name in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY') {
        if ([Environment]::GetEnvironmentVariable($name)) { Write-Host "Environment setting $name exists (value hidden)." }
    }
    $policyPaths = @('HKCU:\Software\Policies\Google\Chrome','HKLM:\Software\Policies\Google\Chrome',
        'HKCU:\Software\Policies\Microsoft\Edge','HKLM:\Software\Policies\Microsoft\Edge')
    foreach ($path in $policyPaths) {
        $policy = Get-ItemProperty $path -ErrorAction SilentlyContinue
        $keys = @($policy.PSObject.Properties.Name | Where-Object { $_ -match 'Proxy|DnsOverHttps' })
        if ($keys.Count) { Write-Host "$path policy settings: $($keys -join ', ')" }
    }
    $firefox = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
    if (Test-Path $firefox) {
        $prefs = @(Get-ChildItem -LiteralPath $firefox -Filter prefs.js -Recurse -ErrorAction SilentlyContinue)
        if ($prefs.Count -and ($prefs | Select-String -Pattern 'user_pref\("network\.(proxy|trr)\.' -Quiet)) {
            Write-Host 'Firefox has explicit proxy or DNS-over-HTTPS preferences (values hidden).'
        }
    }
    if (Get-Command git.exe -ErrorAction SilentlyContinue) {
        $gitSetting = @(git config --get-regexp '^(http\..*proxy|https\.proxy|core\.gitproxy)$' 2>$null)
        if ($gitSetting.Count) { Write-Host 'Git has proxy configuration (values hidden).' }
    }
    Write-Host 'A proxy or independent DNS resolver can change the IP a client actually connects to.'
    foreach ($gateway in $topology.Physical) {
        Write-Host "$($gateway.Name) DNS servers: $($gateway.Dns -join ', ')"
    }
    Write-Host 'DNS views (system, selected physical interface, and WireGuard interface)'
    $dnsNames = @($configuration.Entries | Where-Object Kind -eq Domain | ForEach-Object Key) + @('console.liara.ir')
    $sources = [ordered]@{ System=0 }
    if ($topology.Physical.Count) { $sources.Physical=$topology.Physical[0].Index }
    if ($topology.Tunnel.Count) { $sources.WireGuard=$topology.Tunnel[0] }
    foreach ($source in $sources.Keys) {
        Write-Host "  $source" -ForegroundColor Cyan
        foreach ($reply in [WGDirect.Native]::ResolveMany([string[]]$dnsNames,$sources[$source])) {
            if ($reply.Addresses.Count -or $reply.Status -notin 0,9501) {
                Write-Host "  $($reply.Name) / $($reply.Type) | $($reply.Addresses -join ', ') | DNS $($reply.Status)"
            }
        }
    }
    if (@($topology.Physical | Where-Object Family -eq 'InterNetworkV6').Count -and
        ($topology.TunnelRoutes.Prefix -notcontains '::/1' -or $topology.TunnelRoutes.Prefix -notcontains '8000::/1')) {
        Write-Host 'A physical IPv6 default exists without split IPv6 coverage in WireGuard.' -ForegroundColor Yellow
    }
    Write-Host 'After default-route splitting, ordinary traffic can use the physical network if WireGuard disconnects.' -ForegroundColor Yellow
    if (Test-Path -LiteralPath $Log) { Get-Content -LiteralPath $Log -Tail 20 }
}

function Invoke-UserAction([string[]]$Tokens) {
    $verb = $Tokens[0].ToLowerInvariant()
    $value = if ($Tokens.Count -gt 1) { $Tokens[1] } else { '' }
    $entry = $null
    switch ($verb) {
        'status' { Show-Status; return }
        'list' { Show-Entries; return }
        'community' {
            $cfg = Read-Json $ConfigPath
            foreach ($group in $script:CommunityCatalog.Keys) {
                $report = Read-Json (Join-Path $Root "community-$group.json")
                [pscustomobject]@{ Category=$group; Enabled=$group -in $cfg.Community; Rules=$report.Count
                    Updated=$report.Updated; Error=$report.Error }
            }
            return
        }
        'community-set' {
            $groups = if ($value -eq 'none') { @() } else { @($value.ToLowerInvariant() -split ',') }
            foreach ($group in $groups) {
                if ($group -notin $script:CommunityCatalog.Keys) { throw "Unknown community category: $group" }
            }
            Invoke-Locked -WaitMilliseconds 60000 -Action {
                $cfg = Read-Json $ConfigPath
                $cfg | Add-Member -NotePropertyName Community -NotePropertyValue @($groups | Select-Object -Unique) -Force
                Save-Json $ConfigPath $cfg
                if (-not $cfg.Startup) { Invoke-Reconcile $cfg (Read-Json $StatePath (New-State)) 'Community settings' }
            }
            return
        }
        'community-refresh' { Update-CommunitySources $true; return }
        'community-internal' { Update-CommunitySources; return }
        'import' {
            if (-not $value) { throw 'Use wgdirect import <file.json or file.txt>.' }
            $entries = @(Read-RouteList $value)
            Import-RouteList $entries
            Write-Host "Imported $($entries.Count) route rules." -ForegroundColor Green
            return
        }
        'export' {
            if (-not $value) { throw 'Use wgdirect export <file.json>.' }
            $entries = @((Read-Json $ConfigPath).Entries)
            Save-RouteList $value $entries
            Write-Host "Exported $($entries.Count) route rules." -ForegroundColor Green
            return
        }
        'test' { Show-Tests $value; return }
        'doctor' { Show-Doctor; return }
        'worker' { Start-NetworkMonitor; return }
        'refresh-internal' { Invoke-DnsRefresh $false; return }
        'refresh-quick' { Invoke-DnsRefresh $false -Quick; return }
        'refresh' { Invoke-DnsRefresh $true; return }
        'recover' { Invoke-Recovery; return }
        'reset-dns' { Invoke-Recovery -Reset; return }
        'restore' { & (Join-Path $Root 'Lifecycle.ps1') -Action Restore; return }
        'startup' {
            if ($value -notin 'on','off') { throw 'Use wgdirect startup on or wgdirect startup off.' }
            Set-MonitorStartup ($value -eq 'on')
        }
        'interval' {
            if ($value -notmatch '^\d{1,4}$' -or [int]$value -notin (60..3600)) { throw 'Use a refresh interval in seconds from 60 to 3600.' }
        }
        'dns' { if ($value -notin 'System','Physical') { throw 'Use wgdirect dns system or wgdirect dns physical.' } }
        'www' { if ($value -notin 'on','off') { throw 'Use wgdirect www on or wgdirect www off.' } }
        { $_ -in 'add','remove','enable','disable','toggle','add-domain','add-ip' } {
            if (-not $value) { throw 'A destination is required.' }
            $entry = Convert-Target $value
            if (($verb -eq 'add-domain' -and $entry.Kind -notin 'Domain','Wildcard') -or ($verb -eq 'add-ip' -and $entry.Kind -ne 'IP')) {
                throw 'This destination belongs in the other add menu.'
            }
        }
        { $_ -in 'on','off' } {}
        default { throw 'Commands: list, add, remove, enable, disable, import, export, community, community-set, community-refresh, on, off, refresh-quick, refresh, recover, reset-dns, status, test, doctor, startup, interval, dns, www, restore.' }
    }
    $refresh = Invoke-Locked {
        $configuration = Read-Json $ConfigPath
        $state = Read-Json $StatePath (New-State)
        $selected = if ($entry) { $configuration.Entries | Where-Object Key -eq $entry.Key }
        $resolve = ''
        switch ($verb) {
            { $_ -in 'add','add-domain','add-ip' } {
                if ($selected) {
                    if ($entry.Port -and $selected.Port -ne $entry.Port) { $selected.Port=$entry.Port; $selected.Scheme=$entry.Scheme }
                    else { throw "$($entry.Key) is already configured." }
                } else { $configuration.Entries = @($configuration.Entries) + @($entry) }
                if ($entry.Kind -eq 'Domain') { $resolve=$entry.Key }
            }
            'remove' {
                if (-not $selected) { throw "$($entry.Key) is not configured." }
                $configuration.Entries = @($configuration.Entries | Where-Object Key -ne $entry.Key)
                $state.Dns = @($state.Dns | Where-Object Key -ne $entry.Key)
            }
            { $_ -in 'enable','disable','toggle' } {
                if (-not $selected) { throw "$($entry.Key) is not configured." }
                if ($verb -eq 'toggle') { $selected.Enabled = -not $selected.Enabled }
                else { $selected.Enabled = $verb -eq 'enable' }
                if ($selected.Enabled -and $entry.Kind -eq 'Domain') { $resolve=$entry.Key }
            }
            { $_ -in 'on','off' } { $configuration.Enabled = $verb -eq 'on' }
            'startup' { $configuration.Startup = $value -eq 'on' }
            'interval' {
                $configuration.RefreshSeconds = [int]$value
                foreach ($item in $state.Dns) {
                    $later = (Get-Utc $item.Attempt).AddSeconds([int]$value)
                    if ($later -lt (Get-Utc $item.NextAttempt)) { $item.NextAttempt = $later.ToString('O') }
                }
            }
            'dns' { $configuration.DnsMode = $value; $resolve='*' }
            'www' {
                $configuration.DiscoverWww = $value -eq 'on'
                if (-not $configuration.DiscoverWww) {
                    foreach ($item in $state.Dns) {
                        $item.Families = @($item.Families | Where-Object Name -eq $item.Key)
                        $item.Addresses = @($item.Families | ForEach-Object Addresses | Sort-Object -Unique)
                    }
                }
                $resolve='*'
            }
        }
        Save-Json $ConfigPath $configuration
        Invoke-Reconcile $configuration $state "Command $verb"
        $resolve
    }
    if ($refresh -eq '*') { Invoke-DnsRefresh $true }
    elseif ($refresh) { Invoke-DnsRefresh $true $refresh }
    Write-Host 'Updated.' -ForegroundColor Green
}

function Show-Menu {
    $menu = [ordered]@{
        '1'='List all domains and IP addresses'; '2'='Add domain or URL'; '3'='Add IP address or subnet'
        '4'='Remove entry'; '5'='Enable or disable individual entry'; '6'='Activate direct routing'
        '7'='Deactivate direct routing'; '8'='Refresh all resolved domain IPs'; '9'='Test connectivity and routing'
        '10'='Configure automatic startup and refresh interval'; '11'='View diagnostics and logs'
        '12'='Restore original WireGuard configuration'; '13'='Import route list'; '14'='Export all routes'; '0'='Exit'
    }
    while ($true) {
        Show-Status
        foreach ($key in $menu.Keys) { Write-Host (' [{0,2}] {1}' -f $key,$menu[$key]) }
        try {
            switch (Read-Host ' Choose') {
                '0' { return }
                '1' { Show-Entries }
                '2' { Invoke-UserAction @('add-domain',(Read-Host ' Domain or URL')) }
                '3' { Invoke-UserAction @('add-ip',(Read-Host ' IP or subnet')) }
                '4' { Invoke-UserAction @('remove',(Read-Host ' Destination to remove')) }
                '5' { Invoke-UserAction @('toggle',(Read-Host ' Destination to toggle')) }
                '6' { Invoke-UserAction @('on') }
                '7' { Invoke-UserAction @('off') }
                '8' { Invoke-UserAction @('refresh') }
                '9' { Show-Tests (Read-Host ' Destination (blank tests all)') }
                '10' {
                    $startup = Read-Host ' Startup on/off (blank keeps current)'
                    if ($startup) { Invoke-UserAction @('startup',$startup) }
                    $interval = Read-Host ' Refresh seconds 60 to 3600 (blank keeps current)'
                    if ($interval) { Invoke-UserAction @('interval',$interval) }
                    $mode = Read-Host ' DNS system/physical (blank keeps current)'
                    if ($mode) { Invoke-UserAction @('dns',$mode) }
                    $www = Read-Host ' www discovery on/off (blank keeps current)'
                    if ($www) { Invoke-UserAction @('www',$www) }
                }
                '11' { Show-Doctor }
                '12' {
                    if ((Read-Host ' The tunnel will reconnect. Type RESTORE to proceed') -ceq 'RESTORE') {
                        Invoke-UserAction @('restore')
                    }
                }
                '13' { Invoke-UserAction @('import',(Read-Host ' Route list path')) }
                '14' { Invoke-UserAction @('export',(Read-Host ' Export JSON path')) }
                default { Write-Host ' Choose an option from the menu.' -ForegroundColor Yellow }
            }
        } catch { Write-Host $_.Exception.GetBaseException().Message -ForegroundColor Red }
        [void](Read-Host ' Press Enter to return to the menu')
    }
}

try {
    if ($Command.Count -gt 2) { throw 'Use a single quoted destination or option value.' }
    $mode = if ($Command.Count) { $Command[0].ToLowerInvariant() } else { 'menu' }
    if ($mode -eq 'import' -and $Command.Count -eq 2) {
        $Command[1] = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Command[1])
    }
    if ($mode -notin 'list','status','test','doctor','export','community' -and -not (Test-Admin)) {
        if ($mode -in 'worker','refresh-internal','community-internal') { throw 'The background command requires an administrator.' }
        $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @($Command) -Compress)))
        $scriptPath = $PSCommandPath.Replace("'","''")
        $code = "$" + "items = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$payload'))); & '$scriptPath' @" + "items; exit $" + 'LASTEXITCODE'
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
        $process = Start-Process $PsExe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded" -PassThru -Wait
        if ($process.ExitCode -ne 0) { throw "Elevated command returned exit code $($process.ExitCode). Review wgdirect status or the manager log." }
        if ($mode -ne 'menu') { Write-Host 'Elevated command completed.' -ForegroundColor Green }
        exit 0
    }
    if ($mode -eq 'menu') { Show-Menu } else { Invoke-UserAction $Command }
    exit 0
} catch {
    $message = $_.Exception.GetBaseException().Message
    if ((Test-Admin) -and $mode -in 'worker','refresh-internal','community-internal') { Write-Log "$mode failure: $message" }
    [Console]::Error.WriteLine($message)
    exit 1
}
