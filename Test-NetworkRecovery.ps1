$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Engine.ps1')

$sandbox = Join-Path ([IO.Path]::GetTempPath()) ('wgdirect-network-' + [Guid]::NewGuid().ToString('N'))
$script:Root = $sandbox
$script:ConfigPath = Join-Path $sandbox 'config.json'
$script:StatePath = Join-Path $sandbox 'state.json'
$script:JournalPath = Join-Path $sandbox 'owned-routes.json'
$script:Log = Join-Path $sandbox 'manager.log'
$backup = Join-Path $sandbox 'backups'
[void][IO.Directory]::CreateDirectory($backup)
try {
    $config = [pscustomobject]@{ Enabled=$true; Entries=@() }
    $topology = [pscustomobject]@{ Ready=$true; Active=$true; Physical=@(); Tunnel=@(5); RowsByPrefix=@{} }
    function Get-Topology { $topology }
    function Get-Endpoints { $peer }
    $state = New-State
    $state.Ready = $true
    $state.TunnelActive = $true
    $state.RouteCount = 1
    $oldGateway = [pscustomobject]@{ Family='InterNetwork'; Index=31; Hop='192.0.2.1'; Dns=@('192.0.2.53') }
    $topology.Physical = @($oldGateway)
    $state.DnsNetworkKey = Get-DnsNetworkKey $topology
    $state.Dns = @([pscustomobject]@{ Key='example.com'; NextAttempt=[DateTime]::UtcNow.AddMinutes(5).ToString('O') })
    Save-Json $JournalPath @([pscustomobject]@{ Prefix='192.0.2.42/32'; Index=31; Hop='192.0.2.1'; Luid='1' })
    $oldJournal = [IO.File]::ReadAllText($JournalPath)
    $topology.Ready = $false
    Invoke-Reconcile $config $state 'Brief loss of tunnel routes'
    if (-not $state.RoutingDeferred -or [IO.File]::ReadAllText($JournalPath) -ne $oldJournal) {
        throw 'A brief loss of tunnel routes did not get a recovery window.'
    }
    $topology.Ready = $true
    $topology.Physical = @()
    Invoke-Reconcile $config $state 'Network event'
    if (-not $state.RoutingDeferred -or $state.RouteCount -ne 1 -or [IO.File]::ReadAllText($JournalPath) -ne $oldJournal) {
        throw 'Missing gateway discarded route ownership.'
    }
    $topology.Physical = @([pscustomobject]@{ Family='InterNetwork'; Index=31; Hop='192.0.2.2'; Dns=@('192.0.2.53') })
    $peer = $null
    Invoke-Reconcile $config $state 'Network event'
    if (-not $state.RoutingDeferred -or [IO.File]::ReadAllText($JournalPath) -ne $oldJournal) { throw 'Missing peer discarded route ownership.' }
    $peer = [Net.IPAddress]::Parse('198.51.100.42')
    Invoke-Reconcile $config $state 'Network event'
    if ($state.RoutingDeferred -or (Get-Utc $state.Dns[0].NextAttempt) -gt [DateTime]::UtcNow) {
        throw 'A new gateway on the same interface did not schedule DNS recovery.'
    }
    $state.Dns[0].NextAttempt = [DateTime]::UtcNow.AddMinutes(5).ToString('O')
    $topology.Physical = @([pscustomobject]@{ Family='InterNetwork'; Index=12; Hop='192.0.2.2'; Dns=@('192.0.2.53') })
    Invoke-Reconcile $config $state 'Switch from Wi-Fi to Ethernet'
    if ((Get-Utc $state.Dns[0].NextAttempt) -gt [DateTime]::UtcNow) {
        throw 'Wi-Fi to Ethernet on the same subnet did not requeue DNS.'
    }
    Invoke-DnsCommit {
        if (-not (Test-DnsCommitWaiting)) { throw 'The monitor cannot see a pending DNS commit.' }
    }
    if (Test-DnsCommitWaiting) { throw 'A completed DNS commit still blocks the monitor.' }
    Write-Output 'PASS: gateway, peer, tunnel and Wi-Fi/Ethernet transitions recover route and DNS state.'

    $config | Add-Member -NotePropertyName Startup -NotePropertyValue $false
    $config.Entries = @((Convert-Target 'example.com'))
    Save-Json $ConfigPath $config
    $configBefore = [IO.File]::ReadAllText($ConfigPath)
    $state.WildcardDns = @([pscustomobject]@{ Name='www.example.com'; Type=1; Addresses=@('192.0.2.15') })
    Save-Json $StatePath $state
    function Get-ScheduledTask {}
    function Invoke-Reconcile($Configuration,$State,[string]$Reason) {
        if ($State.Dns.Count -or $State.WildcardDns.Count) { throw 'Reset retained cached DNS.' }
        Save-Json $StatePath $State
    }
    function Invoke-DnsRefresh([bool]$Force) {
        if (-not $Force) { throw 'Recovery reset did not force a fresh query.' }
        $checked = Read-Json $StatePath
        $checked.LastRefresh = [DateTime]::UtcNow.ToString('O')
        Save-Json $StatePath $checked
    }
    Invoke-Recovery -Reset
    if ([IO.File]::ReadAllText($ConfigPath) -ne $configBefore -or -not (Read-Json $StatePath).LastRefresh) {
        throw 'Reset changed destination rules or failed to finish a refresh.'
    }
    Write-Output 'PASS: Recovery reset clears WGDirect DNS results, forces a lookup, and preserves saved rules.'
} finally {
    Get-ChildItem -LiteralPath $backup -File | Remove-Item
    Remove-Item -LiteralPath $backup
    Get-ChildItem -LiteralPath $sandbox -File | Remove-Item
    Remove-Item -LiteralPath $sandbox
}
