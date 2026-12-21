$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Engine.ps1')

$folder = Join-Path ([IO.Path]::GetTempPath()) ('wgdirect-route-test-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($folder)
$json = Join-Path $folder 'routes.json'
$text = Join-Path $folder 'routes.txt'
try {
    $routes = @(
        (Convert-Target 'https://on.example.net:2083/path?session=secret'),
        (Convert-Target '*.example.net'),
        (Convert-Target '192.0.2.10'),
        (Convert-Target '198.51.100.27/24'),
        (Convert-Target 'https://[2001:db8::10]:9443/login')
    )
    $routes[1].Enabled = $false
    Save-RouteList $json $routes
    $imported = @(Read-RouteList $json)
    foreach ($index in 0..4) {
        foreach ($property in 'Key','Kind','Prefix','Port','Scheme','Enabled') {
            if ($imported[$index].$property -cne $routes[$index].$property) { throw "Route $index changed $property during export." }
        }
    }
    if ([IO.File]::ReadAllText($json) -match 'session|secret|/path|/login|NextHop') { throw 'Export leaked non-routing data.' }
    Save-RouteList $json @($routes[1])
    $subset = @(Read-RouteList $json)
    if ($subset.Count -ne 1 -or $subset[0].Enabled -or $subset[0].Key -ne '*.example.net') { throw 'A single selected rule did not round-trip.' }
    [IO.File]::WriteAllLines($text,[string[]]@('# comment','ON.EXAMPLE.NET',' *.example.net ','on.example.net'))
    $plain = @(Read-RouteList $text)
    if ($plain.Count -ne 2 -or @($plain | Where-Object { -not $_.Enabled }).Count) { throw 'Text import did not canonicalize and deduplicate entries.' }
    $cfg = [pscustomobject]@{ Entries=$routes }
    Merge-RouteList $cfg $plain
    if ($cfg.Entries.Count -ne 5 -or $cfg.Entries[0].Port -ne 2083 -or -not $cfg.Entries[1].Enabled) {
        throw 'Merge did not preserve URL metadata or update a duplicate.'
    }
    [IO.File]::AppendAllText($text,"broken/url`n")
    $rejected = $false
    try { Read-RouteList $text | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'A partially invalid import was accepted.' }
    Write-Output 'PASS: route list round-trip, selected export, URL normalization, text import and duplicate merge.'
} finally {
    [IO.File]::Delete($json)
    [IO.File]::Delete($text)
    [IO.Directory]::Delete($folder)
}
