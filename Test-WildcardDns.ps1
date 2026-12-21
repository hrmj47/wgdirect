$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Engine.ps1')

$rule = Convert-Target '*.Example.NET.'
if ($rule.Key -cne '*.example.net' -or $rule.Kind -ne 'Wildcard') { throw 'Wildcard normalization failed.' }
foreach ($invalid in 'a.*.example.net','*example.net','*.192.0.2.5','*.example.net/path') {
    $accepted = try { [void](Convert-Target $invalid); $true } catch { $false }
    if ($accepted) { throw "Invalid wildcard accepted: $invalid" }
}

$configuration = [pscustomobject]@{ Enabled=$true; Entries=@($rule) }
$state = New-State
$answers = @(
    [pscustomobject]@{ Name='pay.example.net'; Type=1; Addresses=@('192.0.2.15') },
    [pscustomobject]@{ Name='nested.pay.example.net'; Type=28; Addresses=@('2001:db8::20') },
    [pscustomobject]@{ Name='example.net'; Type=1; Addresses=@('192.0.2.33') },
    [pscustomobject]@{ Name='notexample.net'; Type=1; Addresses=@('192.0.2.41') },
    [pscustomobject]@{ Name='pay.example.net.invalid'; Type=1; Addresses=@('192.0.2.44') }
)
Update-WildcardDns $configuration $state $answers
if ($state.WildcardDns.Count -ne 2 -or '192.0.2.15' -notin $state.WildcardDns.Addresses -or
    '2001:db8::20' -notin $state.WildcardDns.Addresses) { throw 'Wildcard label boundaries or address families failed.' }

$previous = $state.WildcardDns | Where-Object Name -eq 'nested.pay.example.net'
$previous.Expires = [DateTime]::UtcNow.AddSeconds(-1).ToString('O')
$saved = $state.WildcardDns | Where-Object Name -eq 'pay.example.net'
$saved.Addresses = @('::ffff:192.0.2.15')
Update-WildcardDns $configuration $state @()
if ($state.WildcardDns[0].Addresses[0] -ne '192.0.2.15') { throw 'Saved IPv4-mapped answers did not normalize.' }
Update-WildcardDns $configuration $state @([pscustomobject]@{
    Name='pay.example.net'; Type=1; Addresses=@('192.0.2.16')
})
if ($state.WildcardDns.Count -ne 1 -or $state.WildcardDns[0].Addresses[0] -ne '192.0.2.16') {
    throw 'Wildcard expiry or address replacement failed.'
}
$rule.Enabled = $false
Update-WildcardDns $configuration $state $answers
if ($state.WildcardDns.Count) { throw 'A disabled wildcard retained routes.' }
'PASS: Wildcard validation, nested subdomains, IPv4/IPv6, replacement, expiry, and disable.'
