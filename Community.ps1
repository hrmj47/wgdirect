$script:CommunityCatalog = [ordered]@{
    regional = @('category-ir')
    finance = @('category-bank-ir','category-bourse-ir','category-payment-ir','category-insurance-ir')
    public = @('category-gov-ir','category-education-ir','category-scholar-ir')
    commerce = @('category-shopping-ir','category-travel-ir')
    media = @('category-media-ir','category-news-ir','category-social-media-ir','category-tech-ir')
    hosted = @()
}
$script:GeositeBase = 'https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/'
$script:HostedUrl = 'https://raw.githubusercontent.com/bootmortis/iran-hosted-domains/release/clash_rules_other.txt'
$script:CommunitySignature = ''
$script:CommunityMatcher = $null

function Get-CommunityPath([string]$Name) { Join-Path $Root "backups\community-$Name" }

function Get-CommunityFiles($Config) {
    foreach ($group in $script:CommunityCatalog.Keys) {
        if ($group -in $Config.Community) {
            $file = Get-Item -LiteralPath (Get-CommunityPath "$group.txt") -ErrorAction SilentlyContinue
            if ($file) { $file }
        }
    }
}

function Get-CommunityMatcher($Config) {
    $files = @(Get-CommunityFiles $Config)
    $signature = ($files | ForEach-Object { "$($_.FullName):$($_.LastWriteTimeUtc.Ticks):$($_.Length)" }) -join '|'
    if ($signature -ne $script:CommunitySignature) {
        $script:CommunityMatcher = if ($files.Count) { [WGDirect.CommunityDomains]::new([string[]]$files.FullName) }
        $script:CommunitySignature = $signature
    }
    $script:CommunityMatcher
}

function Get-GeositeRules([string]$Name,$Visited,[bool]$RootOnly = $false) {
    if ($Name -notmatch '^[a-z0-9][a-z0-9-]{0,78}$' -or $Name -like '*ads*') { return }
    if (-not $Visited.Add($Name)) { return }
    if ($Visited.Count -gt 48) { throw 'Too many nested Geosite lists.' }
    $body = [WGDirect.CommunityDomains]::Download($script:GeositeBase + $Name,512KB)
    foreach ($line in ($body -split '\r?\n')) {
        $rule = ($line -split '#',2)[0].Trim()
        if (-not $rule) { continue }
        $fields = $rule -split '\s+'
        if ($fields -contains '@ads') { continue }
        $rule = $fields[0]
        if ($rule.StartsWith('include:')) {
            $included = $rule.Substring(8)
            $assigned = $RootOnly -and $included -in @($script:CommunityCatalog.Values | ForEach-Object { $_ })
            if (-not $assigned -and $fields.Count -eq 1) { Get-GeositeRules $included $Visited }
            continue
        }
        $valid = [WGDirect.CommunityDomains]::NormalizeRule($rule,$Name -eq 'category-ir')
        if ($valid) { $valid }
    }
}

function Update-CommunitySources([bool]$Force = $false) {
    $lock = $null
    try { $lock = [IO.File]::Open((Get-CommunityPath 'refresh.lock'),'OpenOrCreate','ReadWrite','None') }
    catch [IO.IOException] { if ($Force) { throw 'A community refresh is already running.' }; return }
    $failures = @()
    try {
        $config = Read-Json $ConfigPath
        foreach ($group in $script:CommunityCatalog.Keys) {
            if ($group -notin $config.Community) { continue }
            $infoPath = Join-Path $Root "community-$group.json"
            $path = Get-CommunityPath "$group.txt"
            $info = Read-Json $infoPath
            $now = [DateTime]::UtcNow
            $interval = if ($info.Error) { 1 } else { 24 }
            if (-not $Force -and $info -and (Get-Utc $info.Attempt).AddHours($interval) -gt $now) { continue }
            $info = [ordered]@{ Attempt=$now.ToString('O'); Updated=$info.Updated; Count=$info.Count; Error='' }
            $temporary = "$path.$PID.tmp"
            try {
                $rules = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                if ($group -eq 'hosted') {
                    $body = [WGDirect.CommunityDomains]::Download($script:HostedUrl,4MB)
                    foreach ($line in ($body -split '\r?\n')) {
                        if (-not $line.StartsWith('+.')) { continue }
                        $valid = [WGDirect.CommunityDomains]::NormalizeRule($line.Trim(),$false)
                        if ($valid) { [void]$rules.Add($valid) }
                    }
                    if ($rules.Count -lt 1000) { throw 'Hosted list is unexpectedly small.' }
                } else {
                    $visited = New-Object 'System.Collections.Generic.HashSet[string]'
                    foreach ($name in $script:CommunityCatalog[$group]) {
                        Get-GeositeRules $name $visited ($name -eq 'category-ir') | ForEach-Object { [void]$rules.Add($_) }
                    }
                    if (-not $rules.Count) { throw 'Geosite published no supported domain rules.' }
                }
                [IO.File]::WriteAllLines($temporary,[string[]]@($rules),(New-Object Text.UTF8Encoding($false)))
                if ([IO.File]::Exists($path)) { [IO.File]::Replace($temporary,$path,[NullString]::Value) }
                else { [IO.File]::Move($temporary,$path) }
                $info.Updated = [DateTime]::UtcNow.ToString('O')
                $info.Count = $rules.Count
                Write-Log "Community $group refreshed: $($rules.Count) domain rules."
            } catch {
                $info.Error = $_.Exception.GetBaseException().Message
                $failures += "$group ($($info.Error))"
                Write-Log "Community $group refresh failed: $($info.Error)"
            } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
            Save-Json $infoPath $info
        }
    } finally { $lock.Dispose() }
    if ($Force -and $failures.Count) { throw ($failures -join ' | ') }
}
