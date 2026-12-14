# Run from an administrator PowerShell window.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Engine.ps1')
if (-not (Test-Admin)) { throw 'Open PowerShell as Administrator and run Uninstall.ps1 again.' }
if ($Root -ne (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) WGDirect)) {
    throw 'Run the installed copy of Uninstall.ps1.'
}
& (Join-Path $Root 'Lifecycle.ps1') -Action Restore
Set-MonitorStartup $false
foreach ($name in 'WGDirect Install','WGDirect Acceptance Tests','WGDirect WireGuard Recovery','WGDirect Restore Original') {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
}
$environmentKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment',$true)
try {
    $path = $environmentKey.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $parts = $path.Split(';') | Where-Object { $_.TrimEnd('\') -ne $Root }
    $environmentKey.SetValue('Path',($parts -join ';'),$environmentKey.GetValueKind('Path'))
} finally { $environmentKey.Dispose() }
$link = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'WireGuard Direct Manager.lnk'
if (Test-Path -LiteralPath $link) {
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
    $desktopScript = Join-Path $Root 'Desktop.ps1'
    if ($shortcut.TargetPath -eq (Join-Path $Root 'wgdirect.cmd') -or $shortcut.Arguments.Contains($desktopScript)) {
        Remove-Item -LiteralPath $link
    }
}
foreach ($name in 'wgdirect.cmd','WGDirect.ps1','Engine.ps1','Native.cs','Lifecycle.ps1','Desktop.ps1','Desktop.xaml','Strings.json') {
    $file = Join-Path $Root $name
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
}
Remove-Item -LiteralPath (Join-Path $Root 'install-result.json') -ErrorAction SilentlyContinue
Write-Host "Uninstalled. Original encrypted configuration, logs, and settings are retained at $Root."
