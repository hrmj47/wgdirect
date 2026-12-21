[CmdletBinding()]
param([switch]$UseUac,[switch]$Update,[ValidatePattern('^[A-Za-z0-9+/=]*$')][string]$Options)
$ErrorActionPreference = 'Stop'
$windowsPowerShell = "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if (-not $UseUac) { throw 'Start Install.ps1 with -UseUac to approve the Windows administrator prompt.' }
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
    if ($Update) { $arguments += ' -Update' }
    if ($Options) { $arguments += " -Options $Options" }
    Start-Process -FilePath $windowsPowerShell -Verb RunAs -ArgumentList $arguments -WindowStyle Hidden -PassThru
    return
}

$target = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) WGDirect
$admin = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
$system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
$users = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')
$requested = if ($Options) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Options)) | ConvertFrom-Json }
if (-not $Update) {
    if (-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or
        -not (Test-Path "$env:ProgramFiles\WireGuard\wg.exe")) {
        throw 'Setup requires x64 Windows and the official WireGuard client.'
    }
    $running = @(Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')
    if ($running.Count -ne 1) { throw 'Connect exactly one WireGuard tunnel before installation.' }
    $tunnelName = $running[0].Name.Substring(16)
    if ($tunnelName -notmatch '^[a-zA-Z0-9_.+=-]{1,32}$' -or ($requested -and $requested.Tunnel -cne $tunnelName)) {
        throw 'The selected tunnel is unavailable or its name is unsupported.'
    }
    if (-not $requested -or $requested.DnsMode -notin 'System','Physical' -or
        [int]$requested.RefreshSeconds -lt 60 -or [int]$requested.RefreshSeconds -gt 3600) {
        throw 'Run Setup.cmd to choose the initial settings.'
    }
    . (Join-Path $PSScriptRoot 'Engine.ps1')
    $entries = @($requested.Targets | Where-Object { $_ } | ForEach-Object { Convert-Target $_ } | Sort-Object Key -Unique)
}

function New-ProtectedDirectory([string]$Path,[bool]$AllowRead) {
    if ([IO.Directory]::Exists($Path)) {
        $existing = Get-Item -LiteralPath $Path -Force
        if ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing to use reparse point $Path." }
        $acl = Get-Acl -LiteralPath $Path
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $access = $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
        if ($owner -notin $admin.Value,$system.Value -or -not $acl.AreAccessRulesProtected) { throw "Existing directory is not protected: $Path." }
        foreach ($rule in $access) {
            if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $admin.Value,$system.Value) { continue }
            if (-not $AllowRead -or $rule.IdentityReference.Value -ne $users.Value -or
                ($rule.FileSystemRights -band 0x000D0156)) { throw "Existing directory grants unexpected access: $Path." }
        }
        return
    }
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetOwner($admin)
    $security.SetAccessRuleProtection($true,$false)
    foreach ($sid in $system,$admin) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $security.AddAccessRule($rule)
    }
    if ($AllowRead) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($users,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')
        $security.AddAccessRule($rule)
    }
    [void][IO.Directory]::CreateDirectory($Path,$security)
}

New-ProtectedDirectory $target $true
New-ProtectedDirectory (Join-Path $target 'backups') $false
$logs = Join-Path $target 'logs'
New-ProtectedDirectory $logs $true
$setupLog = Join-Path $logs 'install.log'
$setupTaskName = 'WGDirect Install'

try {
    if ($Update -and (-not [IO.File]::Exists((Join-Path $target 'config.json')) -or
        -not [IO.File]::Exists((Join-Path $target 'backups\original.conf.dpapi')))) { throw 'Update requires a previously installed manager and original backup.' }
    $networkTask = Get-ScheduledTask -TaskName 'WGDirect Network Monitor' -ErrorAction SilentlyContinue
    if ($networkTask -and $networkTask.State -eq 'Running') { Stop-ScheduledTask -TaskName 'WGDirect Network Monitor' }
    foreach ($file in 'WGDirect.ps1','Engine.ps1','Native.cs','DnsWatcher.cs','Community.ps1','CommunityDomains.cs','Lifecycle.ps1','wgdirect.cmd','README.md','README.fa.md','LICENSE',
        'Uninstall.ps1','Desktop.ps1','Desktop.xaml','Strings.json') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination (Join-Path $target $file) -Force
    }
    . (Join-Path $target 'Engine.ps1')
    if (-not $Update) {
        $previous = Read-Json $ConfigPath
        if ($previous -and $previous.Tunnel -cne $tunnelName) { throw 'Use the same tunnel for this installation. Restore the previous installation before changing tunnels.' }
        Save-Json $ConfigPath ([pscustomobject]@{
            Tunnel=$tunnelName; Enabled=[bool]$requested.Enabled; Startup=[bool]$requested.Startup
            RefreshSeconds=[int]$requested.RefreshSeconds; DnsMode=[string]$requested.DnsMode
            DiscoverWww=[bool]$requested.DiscoverWww; Entries=$entries
            VerifiedLan=@($previous.VerifiedLan | Where-Object { $_ })
        })
    }
    $result = Join-Path $target 'install-result.json'
    if (-not $Update -and [IO.File]::Exists($result)) { [IO.File]::Delete($result) }
    $lifecycle = Join-Path $target 'Lifecycle.ps1'
    $action = New-ScheduledTaskAction -Execute $windowsPowerShell -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $lifecycle + '" -Action Provision')
    $taskOptions = @{MultipleInstances='IgnoreNew'; AllowStartIfOnBatteries=$true; DontStopIfGoingOnBatteries=$true
        ExecutionTimeLimit=(New-TimeSpan -Minutes 8)}
    if ($Update) {
        if ((Read-Json $ConfigPath).Startup) { Set-MonitorStartup $true }
    } else {
        Register-ScheduledTask -TaskName $setupTaskName -Action $action -Settings (New-ScheduledTaskSettingsSet @taskOptions) -User SYSTEM -RunLevel Highest -Force | Out-Null
        Start-ScheduledTask -TaskName $setupTaskName
        $deadline = [DateTime]::UtcNow.AddSeconds(180)
        do {
            Start-Sleep -Milliseconds 450
            $outcome = Read-Json $result
        } until ($outcome -or [DateTime]::UtcNow -ge $deadline)
        if (-not $outcome) { throw 'WireGuard provisioning did not report completion. Review logs\manager.log.' }
        if (-not $outcome.Success) { throw $outcome.Error }
    }
    $machineEnvironment = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment',$true)
    try {
        $current = $machineEnvironment.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($target -notin @($current.Split(';') | ForEach-Object { $_.TrimEnd('\') })) {
            $kind = $machineEnvironment.GetValueKind('Path')
            $machineEnvironment.SetValue('Path',($current.TrimEnd(';') + ';' + $target),$kind)
        }
    } finally { $machineEnvironment.Dispose() }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WGDirectEnvironment {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(
        IntPtr window, uint message, IntPtr wParam, string change, uint flags, uint timeout, out IntPtr result);
}
'@
    $broadcast = [IntPtr]::Zero
    [void][WGDirectEnvironment]::SendMessageTimeout([IntPtr]65535,0x1A,[IntPtr]::Zero,'Environment',2,200,[ref]$broadcast)
    $desktop = [Environment]::GetFolderPath('DesktopDirectory')
    $shortcutPath = Join-Path $desktop 'WireGuard Direct Manager.lnk'
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $windowsPowerShell
    $shortcut.Arguments = '-NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + (Join-Path $target 'Desktop.ps1') + '"'
    $shortcut.WorkingDirectory = $target
    $shortcut.IconLocation = "$env:ProgramFiles\WireGuard\wireguard.exe,0"
    $shortcut.Description = 'Manage direct destinations for the official WireGuard tunnel.'
    $shortcut.Save()
    $uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WGDirect'
    $uninstaller = Join-Path $target 'Uninstall.ps1'
    [void](New-Item -Path $uninstallKey -Force)
    Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayName -Value 'WireGuard Direct Manager'
    Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayVersion -Value '1.3.0'
    Set-ItemProperty -LiteralPath $uninstallKey -Name Publisher -Value 'WGDirect'
    Set-ItemProperty -LiteralPath $uninstallKey -Name InstallLocation -Value $target
    Set-ItemProperty -LiteralPath $uninstallKey -Name UninstallString -Value ('"' + $windowsPowerShell +
        '" -NoProfile -ExecutionPolicy Bypass -File "' + $uninstaller + '" -UseUac')
    [void](New-ItemProperty -LiteralPath $uninstallKey -Name NoModify -Value 1 -PropertyType DWord -Force)
    [void](New-ItemProperty -LiteralPath $uninstallKey -Name NoRepair -Value 1 -PropertyType DWord -Force)
    Add-Content -LiteralPath $setupLog -Value ('{0:O} Installation completed. Shortcut: {1}' -f [DateTime]::UtcNow,$shortcutPath)
} catch {
    Add-Content -LiteralPath $setupLog -Value ('{0:O} Installation failed: {1}' -f [DateTime]::UtcNow,$_.Exception.GetBaseException().Message)
    throw
} finally {
    if (Get-ScheduledTask -TaskName $setupTaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $setupTaskName -Confirm:$false
    }
}
