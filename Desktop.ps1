param([switch]$Setup,[switch]$SmokeTest,[ValidateSet('en','fa')][string]$Language,[string]$CaptureDirectory)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase

$exe = "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe"
$localePath = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'WGDirect\language.txt'
$translations = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Strings.json')) | ConvertFrom-Json
if (-not $Language -and [IO.File]::Exists($localePath)) { $Language = [IO.File]::ReadAllText($localePath).Trim() }
if ($Language -notin 'en','fa') { $Language = if ([Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'fa') { 'fa' } else { 'en' } }
$script:locale = $Language
$script:words = $translations.$Language
function T([string]$Key) { $script:words.$Key }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $SmokeTest -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = '-NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $PSCommandPath + '" -Language ' + $Language
    if ($Setup) { $arguments += ' -Setup' }
    try { Start-Process $exe -Verb RunAs -ArgumentList $arguments -WindowStyle Hidden }
    catch { [void][Windows.MessageBox]::Show((T 'SetupFault'),(T 'Title')) }
    return
}

. (Join-Path $PSScriptRoot 'Engine.ps1')
$installed = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'WGDirect'
$upgrade = $Setup -and -not $SmokeTest -and (Test-Path (Join-Path $installed 'config.json')) -and
    ((Read-Json (Join-Path $installed 'install-result.json')).Success)
if (-not ($Setup -or $SmokeTest) -and -not [IO.File]::Exists($ConfigPath)) {
    [void][Windows.MessageBox]::Show((T 'NoConfig'),(T 'Title'))
    return
}

$markup = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Desktop.xaml'))
$window = [Windows.Markup.XamlReader]::Parse($markup)
$ui = @{}
foreach ($match in [regex]::Matches($markup,'x:Name="(\w+)"')) {
    $name = $match.Groups[1].Value
    $ui[$name] = $window.FindName($name)
}
$script:running = $null
$script:selectedKeys = @()
$script:loadingRows = $false
$script:needsSettings = $true
$script:configuration = $null
$script:state = $null
$script:communityCards = @{}
$script:communityLoaded = $false

foreach ($group in $script:CommunityCatalog.Keys) {
    $card = [Windows.Controls.Border]::new()
    $card.Background = [Windows.Media.BrushConverter]::new().ConvertFromString('#F1F5FA')
    $card.CornerRadius = [Windows.CornerRadius]::new(5)
    $card.Margin = [Windows.Thickness]::new(0,0,8,8)
    $card.Padding = [Windows.Thickness]::new(12)
    $body = [Windows.Controls.StackPanel]::new()
    $card.Child = $body
    $option = [Windows.Controls.CheckBox]::new()
    $option.FontWeight = 'SemiBold'
    [void]$body.Children.Add($option)
    $source = [Windows.Controls.TextBlock]::new()
    $source.Margin = [Windows.Thickness]::new(0,5,0,0)
    $source.Foreground = [Windows.Media.BrushConverter]::new().ConvertFromString('#41546C')
    $source.Text = if ($group -eq 'hosted') { 'bootmortis / iran-hosted-domains' } else { 'V2Fly / Geosite' }
    $source.FlowDirection = 'LeftToRight'
    $source.TextWrapping = 'Wrap'
    [void]$body.Children.Add($source)
    $info = [Windows.Controls.TextBlock]::new()
    $info.Margin = [Windows.Thickness]::new(0,5,0,0)
    $info.TextWrapping = 'Wrap'
    [void]$body.Children.Add($info)
    [void]$ui.CommunityCards.Children.Add($card)
    $script:communityCards[$group] = @{ Option=$option; Info=$info }
}

function Get-SelectedRoute { $ui.Routes.SelectedItem }

function Update-Buttons {
    $idle = $null -eq $script:running
    foreach ($name in 'ToggleDirect','RefreshRoutes','RefreshAllRoutes','RecoverMonitor','ForceDnsRefresh','ResetDns',
        'AddDestination','ImportRoutes','SaveSettings','OpenLog','Restore') { $ui[$name].IsEnabled = $idle }
    foreach ($name in 'ToggleEntry','RemoveEntry','TestEntry') { $ui[$name].IsEnabled = $idle -and $ui.Routes.SelectedItems.Count -eq 1 }
    $ui.ExportAll.IsEnabled = $idle -and $script:configuration.Entries.Count -gt 0
    $ui.ExportSelected.IsEnabled = $idle -and $ui.Routes.SelectedItems.Count -gt 0
    $ui.CommunityCards.IsEnabled = $idle
    $ui.CommunitySave.IsEnabled = $idle
    $ui.CommunityRefresh.IsEnabled = $idle -and @($script:configuration.Community | Where-Object { $_ }).Count -gt 0
    $ui.RescanButton.IsEnabled = $idle
    $ui.InstallButton.IsEnabled = $idle -and ($upgrade -or ($ui.Tunnel.Items.Count -eq 1 -and $ui.Tunnel.SelectedIndex -eq 0))
}

function Update-Tunnels {
    $names = if ($SmokeTest) { @('Example') } else {
        @(Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue |
            Where-Object Status -eq 'Running' | ForEach-Object { $_.Name.Substring(16) })
    }
    $ui.Tunnel.ItemsSource = [string[]]@($names)
    $ui.Tunnel.SelectedIndex = if ($names.Count -eq 1) { 0 } else { -1 }
    if (-not $upgrade) { $ui.Feedback.Text = if ($names.Count -eq 1) { '' } else { T 'NeedTunnel' } }
    Update-Buttons
}

function Refresh-View {
    if ($Setup) { return }
    if ($SmokeTest) {
        $cfg = [pscustomobject]@{ Tunnel='Example'; Enabled=$true; Startup=$true; DiscoverWww=$false; DnsMode='System'; RefreshSeconds=300
            Entries=@((Convert-Target 'example.com'),(Convert-Target '192.0.2.15'),(Convert-Target 'example.invalid'),(Convert-Target '*.example.net')) }
        $snapshot = New-State
        $snapshot.Ready=$true
        $snapshot.RouteCount=2
        $snapshot.LastReconcile=[DateTime]::UtcNow.ToString('O')
        $snapshot.Entries=@(
            [pscustomobject]@{Key='example.com'; Addresses=@('192.0.2.40'); State='Evaluated'; Routes=@(@{Status='Direct verified'})},
            [pscustomobject]@{Key='192.0.2.15'; State='Evaluated'; Routes=@(@{Status='Direct verified'})},
            [pscustomobject]@{Key='example.invalid'; State='Unresolved'},
            [pscustomobject]@{Key='*.example.net'; State='Waiting for subdomain DNS'})
    } else {
        $cfg = Read-Json $ConfigPath
        $snapshot = Read-Json $StatePath (New-State)
    }
    $script:configuration=$cfg
    $script:state=$snapshot
    foreach ($group in $script:CommunityCatalog.Keys) {
        $card = $script:communityCards[$group]
        if (-not $script:communityLoaded) { $card.Option.IsChecked = $group -in $cfg.Community }
        $info = if (-not $SmokeTest) { Read-Json (Join-Path $Root "community-$group.json") }
        $card.Info.Text = if ($info.Updated) {
            $last = (Get-Utc $info.Updated).ToLocalTime().ToString('g')
            $label = if ($info.Error) { T 'CommunityCached' } else { T 'CommunityUpdated' }
            $label -f $info.Count,$last
        } elseif ($info.Error) { T 'CommunityUnavailable' }
        else { T 'CommunityPending' }
        $card.Info.ToolTip = $info.Error
    }
    $script:communityLoaded=$true
    $ui.CommunitySummary.Text = if ($cfg.Startup) { (T 'CommunityObserved') -f @($snapshot.Community.Hosts | Where-Object { $_ }).Count }
        else { T 'CommunityNeedsMonitor' }
    $direct = if ($cfg.Enabled) { T 'On' } else { T 'Off' }
    $connection = if (-not $snapshot.LastReconcile) { T 'Waiting' }
        elseif (([DateTime]::UtcNow - (Get-Utc $snapshot.LastReconcile)).TotalSeconds -gt 90) { T 'Stale' }
        elseif ($snapshot.Ready) { T 'Connected' } else { T 'Disconnected' }
    $ui.Summary.Text = "$([char]0x2066)$($cfg.Tunnel)$([char]0x2069)  |  $connection  |  $direct  |  $((T 'Count') -f $snapshot.RouteCount)"
    $ui.RecoveryMonitorInfo.Text = if (-not $cfg.Startup) { T 'RecoveryMonitorOff' }
        elseif ($SmokeTest -or (Test-WorkLockHeld 'monitor.lock')) { T 'RecoveryMonitorRunning' }
        else { T 'RecoveryMonitorStopped' }
    $refreshTime = if ($snapshot.LastRefresh) { (Get-Utc $snapshot.LastRefresh).ToLocalTime().ToString('g') } else { T 'RecoveryNoRefresh' }
    $ui.RecoveryDnsInfo.Text = (T 'RecoveryLastRefresh') -f $refreshTime
    $ui.ToggleDirect.Content = if ($cfg.Enabled) { T 'ToggleOff' } else { T 'ToggleOn' }
    $filter = $ui.Search.Text.Trim()
    $statusByKey = @{}
    foreach ($item in $snapshot.Entries) { $statusByKey[$item.Key] = $item }
    $rows = @(foreach ($entry in $cfg.Entries) {
        $current = $statusByKey[$entry.Key]
        $addresses = if ($entry.Kind -eq 'IP') { $entry.Prefix } else { $current.Addresses -join ', ' }
        if ($filter -and $entry.Key.IndexOf($filter,[StringComparison]::OrdinalIgnoreCase) -lt 0 -and
            ([string]$addresses).IndexOf($filter,[StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $status = if (-not $entry.Enabled) { 'Disabled' }
            elseif ($current.State -eq 'Unresolved') { 'Unresolved' }
            elseif ($current.State -eq 'Waiting for subdomain DNS') { 'WaitingWildcard' }
            elseif (-not $cfg.Enabled -or $connection -eq (T 'Stale') -or -not $current.Routes.Count) { 'Pending' }
            elseif (@($current.Routes | Where-Object Status -notin 'Direct verified','Existing direct route').Count) { 'Review' }
            else { 'Direct' }
        [pscustomobject]@{Destination=$entry.Key; Addresses=$addresses; Status=(T $status)}
    })
    $script:loadingRows=$true
    try {
        $ui.Routes.ItemsSource = $rows
        foreach ($row in $rows) {
            if ($row.Destination -in $script:selectedKeys) { [void]$ui.Routes.SelectedItems.Add($row) }
        }
    } finally { $script:loadingRows=$false }
    if ($script:needsSettings) {
        $ui.Dns.SelectedIndex = if ($cfg.DnsMode -eq 'Physical') { 1 } else { 0 }
        $ui.Interval.Text = [string]$cfg.RefreshSeconds
        $ui.Startup.IsChecked = $cfg.Startup
        $ui.DiscoverWww.IsChecked = $cfg.DiscoverWww
        $script:needsSettings=$false
    }
    Update-Buttons
}

function Set-Language([string]$Code) {
    $script:locale=$Code
    $script:words=$translations.$Code
    $ui.Layout.FlowDirection = if ($Code -eq 'fa') { 'RightToLeft' } else { 'LeftToRight' }
    $window.Title=T 'Title'
    $ui.Heading.Text=if ($Setup) { T 'SetupTitle' } else { T 'Title' }
    foreach ($name in 'RoutesTab','SettingsTab','CommunityTab','RecoveryTab') { $ui[$name].Header=T $name }
    foreach ($group in $script:CommunityCatalog.Keys) {
        $script:communityCards[$group].Option.Content = T "Community-$group"
    }
    $ui.CommunityIntro.Text = T 'CommunityIntro'
    $ui.ResetDnsHint.Text = T 'ResetDnsHint'
    foreach ($name in 'AddDestination','RefreshRoutes','RefreshAllRoutes','ImportRoutes','ExportAll','ExportSelected','ToggleEntry','RemoveEntry','TestEntry','SaveSettings','OpenLog','Restore',
        'CommunitySave','CommunityRefresh','CommunitySearch','CommunityLookupLabel','RecoverMonitor','ForceDnsRefresh','ResetDns',
        'DestinationLabel','SearchLabel','DnsLabel','IntervalLabel','Startup','DiscoverWww','TunnelLabel','InitialLabel','SetupDirect','InstallButton','RescanButton') {
        $ui[$name].Content=T $name
    }
    $ui.SetupDnsLabel.Content=T 'DnsLabel'
    $ui.SetupIntervalLabel.Content=T 'IntervalLabel'
    $ui.SetupStartup.Content=T 'Startup'
    $ui.SetupWww.Content=T 'DiscoverWww'
    $ui.SetupNotice.Text=T 'SetupNotice'
    $ui.InitialHint.Text=T 'InitialHint'
    foreach ($combo in $ui.Dns,$ui.SetupDns) { foreach ($item in $combo.Items) { $item.Content=T $item.Tag } }
    $ui.Routes.Columns[0].Header=T 'ColumnDestination'
    $ui.Routes.Columns[1].Header=T 'ColumnAddresses'
    $ui.Routes.Columns[2].Header=T 'ColumnStatus'
    $ui.Routes.SetValue([Windows.Automation.AutomationProperties]::NameProperty,(T 'RoutesTab'))
    if ($Setup) {
        $ui.Summary.Text=if ($upgrade) { T 'UpdateSummary' } else { T 'SetupSummary' }
        if ($upgrade) { $ui.InstallButton.Content=T 'UpdateButton' }
        Update-Tunnels
    } else { Refresh-View }
    if (-not $SmokeTest) {
        [void][IO.Directory]::CreateDirectory((Split-Path $localePath))
        [IO.File]::WriteAllText($localePath,$Code)
    }
}

function Start-Operation([string]$Code,[string]$Kind) {
    if ($script:running) { return }
    $launch = New-Object Diagnostics.ProcessStartInfo
    $launch.FileName=$exe
    $launch.Arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' +
        [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Code))
    $launch.UseShellExecute=$false
    $launch.CreateNoWindow=$true
    $launch.RedirectStandardOutput=$true
    $launch.RedirectStandardError=$true
    $process=[Diagnostics.Process]::Start($launch)
    $script:running=@{Process=$process; Out=$process.StandardOutput.ReadToEndAsync(); Err=$process.StandardError.ReadToEndAsync(); Kind=$Kind}
    $ui.Feedback.Text=T 'Working'
    Update-Buttons
}

function Start-Command([string[]]$Parts) {
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Parts -Compress))
    $payload = [Convert]::ToBase64String($bytes)
    $path = Join-Path $Root 'WGDirect.ps1'
    $code = '$items = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(''{0}''))); & ''{1}'' @items' -f $payload,$path.Replace("'","''")
    Start-Operation $code $Parts[0]
}

function Get-Interval([string]$Text) {
    $normalized = $Text.Trim()
    for ($i=0; $i -lt 10; $i++) {
        $normalized=$normalized.Replace([char](0x06F0+$i),[char](48+$i)).Replace([char](0x0660+$i),[char](48+$i))
    }
    $number=0
    if (-not [int]::TryParse($normalized,[ref]$number) -or $number -lt 60 -or $number -gt 3600) { throw (T 'InvalidInterval') }
    $number
}

function Invoke-Ui([scriptblock]$Action) {
    try { & $Action } catch { $ui.Feedback.Text="$((T 'Failed')) $($_.Exception.GetBaseException().Message)" }
}

function New-ImportDialog([object[]]$Entries) {
    $dialog = [Windows.Window]::new()
    $dialog.Title = T 'ImportRoutes'
    $dialog.WindowStartupLocation = 'CenterOwner'
    $dialog.Width = $dialog.MinWidth = 480
    $dialog.Height = 480
    $dialog.MinHeight = 320
    $dialog.FlowDirection = $ui.Layout.FlowDirection
    $panel = [Windows.Controls.DockPanel]::new()
    $panel.Margin = [Windows.Thickness]::new(16)
    $dialog.Content = $panel

    $hint = [Windows.Controls.TextBlock]::new()
    $hint.Text = T 'ImportHint'
    $hint.TextWrapping = 'Wrap'
    $hint.Margin = [Windows.Thickness]::new(0,0,0,10)
    [Windows.Controls.DockPanel]::SetDock($hint,'Top')
    [void]$panel.Children.Add($hint)
    $actions = [Windows.Controls.WrapPanel]::new()
    [Windows.Controls.DockPanel]::SetDock($actions,'Bottom')
    [void]$panel.Children.Add($actions)
    $list = [Windows.Controls.ListBox]::new()
    $list.SelectionMode = 'Multiple'
    $list.FlowDirection = 'LeftToRight'
    $list.DisplayMemberPath = 'Label'
    $list.SetValue([Windows.Automation.AutomationProperties]::NameProperty,(T 'ImportRoutes'))
    $list.ItemsSource = @(foreach ($entry in $Entries) {
        $target = Get-RouteTarget $entry
        $label = if ($entry.Enabled) { $target } else { "$target  ($((T 'Disabled')))" }
        [pscustomobject]@{ Label=$label; Entry=$entry }
    })
    [void]$panel.Children.Add($list)

    $buttons = @{}
    foreach ($key in 'ImportSelected','SelectAll','ClearSelection','Cancel') {
        $button = [Windows.Controls.Button]::new()
        $button.Content = T $key
        $button.Margin = [Windows.Thickness]::new(0,10,8,0)
        $button.Padding = [Windows.Thickness]::new(10,5,10,5)
        [void]$actions.Children.Add($button)
        $buttons[$key] = $button
    }
    $confirm = $buttons.ImportSelected
    $confirm.IsDefault = $true
    $buttons.Cancel.IsCancel = $true
    $buttons.SelectAll.Add_Click({ $list.SelectAll() }.GetNewClosure())
    $buttons.ClearSelection.Add_Click({ $list.UnselectAll() }.GetNewClosure())
    $list.Add_SelectionChanged({ $confirm.IsEnabled = $list.SelectedItems.Count -gt 0 }.GetNewClosure())
    $confirm.Add_Click({ param($sender) [Windows.Window]::GetWindow($sender).DialogResult = $true })
    $list.SelectAll()
    @{ Window=$dialog; List=$list; Confirm=$confirm }
}

function Export-FromDesktop([object[]]$Entries) {
    $dialog = [Microsoft.Win32.SaveFileDialog]::new()
    $dialog.Title = T 'ExportAll'
    $dialog.Filter = 'WGDirect (*.json)|*.json'
    $dialog.DefaultExt = '.json'
    $dialog.FileName = 'WGDirect-routes.json'
    if ($dialog.ShowDialog($window)) {
        Save-RouteList $dialog.FileName $Entries
        $ui.Feedback.Text = (T 'Exported') -f $Entries.Count
    }
}

$ui.Language.SelectedIndex = if ($Language -eq 'fa') { 1 } else { 0 }
$ui.SetupDns.SelectedIndex=0
if ($Setup) {
    $ui.ManagerTabs.Visibility='Collapsed'
    $ui.SetupPanel.Visibility='Visible'
    if ($upgrade) {
        foreach ($name in 'TunnelLabel','Tunnel','InitialLabel','Initial','InitialHint','SetupDnsLabel','SetupDns','SetupIntervalLabel',
            'SetupInterval','SetupDirect','SetupStartup','SetupWww','SetupNotice','RescanButton') { $ui[$name].Visibility='Collapsed' }
    }
} else { $ui.AddDestination.IsDefault=$true }
Set-Language $Language
if (-not $Setup -and -not $script:configuration.Entries.Count) { $ui.Feedback.Text=T 'NoEntries' }

$ui.Language.Add_SelectionChanged({ Invoke-Ui { Set-Language $ui.Language.SelectedItem.Tag } })
$ui.Search.Add_TextChanged({ Invoke-Ui { Refresh-View } })
$ui.Routes.Add_SelectionChanged({
    if (-not $script:loadingRows) {
        $script:selectedKeys = @($ui.Routes.SelectedItems | ForEach-Object Destination)
        Update-Buttons
    }
})
$ui.ToggleDirect.Add_Click({ Invoke-Ui {
    $action = if ($script:configuration.Enabled) { 'off' } else { 'on' }
    Start-Command @($action)
} })
$ui.RefreshRoutes.Add_Click({ Invoke-Ui { Start-Command @('refresh-quick') } })
$ui.RefreshAllRoutes.Add_Click({ Invoke-Ui { Start-Command @('refresh') } })
$ui.RecoverMonitor.Add_Click({ Invoke-Ui { Start-Command @('recover') } })
$ui.ForceDnsRefresh.Add_Click({ Invoke-Ui { Start-Command @('refresh') } })
$ui.ResetDns.Add_Click({ Invoke-Ui {
    $confirmation=[Windows.MessageBox]::Show($window,(T 'AskResetDns'),(T 'Title'),'YesNo','Question','No')
    if ($confirmation -eq 'Yes') { Start-Command @('reset-dns') }
} })
$ui.CommunitySave.Add_Click({ Invoke-Ui {
    $groups = @($script:CommunityCatalog.Keys | Where-Object { $script:communityCards[$_].Option.IsChecked })
    $selection = if ($groups.Count) { $groups -join ',' } else { 'none' }
    Start-Command @('community-set',$selection)
} })
$ui.CommunityRefresh.Add_Click({ Invoke-Ui { Start-Command @('community-refresh') } })
$ui.CommunitySearch.Add_Click({ Invoke-Ui {
    $target = Convert-Target $ui.CommunityLookup.Text
    if ($target.Kind -ne 'Domain') { throw (T 'CommunityLookupLabel') }
    $matches = @(foreach ($group in $script:CommunityCatalog.Keys) {
        $path = Get-CommunityPath "$group.txt"
        if ($group -in $script:configuration.Community -and [IO.File]::Exists($path) -and
            [WGDirect.CommunityDomains]::new([string[]]@($path)).Matches($target.Key)) { T "Community-$group" }
    })
    $ui.CommunityLookupResult.Text = if ($matches.Count) { $matches -join ' · ' } else { T 'CommunityNoMatch' }
} })
$ui.ImportRoutes.Add_Click({ Invoke-Ui {
    $dialog = [Microsoft.Win32.OpenFileDialog]::new()
    $dialog.Title = T 'ImportRoutes'
    $dialog.Filter = 'WGDirect (*.json;*.txt)|*.json;*.txt'
    if (-not $dialog.ShowDialog($window)) { return }
    $preview = New-ImportDialog @(Read-RouteList $dialog.FileName)
    $preview.Window.Owner = $window
    if (-not $preview.Window.ShowDialog()) { return }
    $selected = @($preview.List.SelectedItems | ForEach-Object Entry)
    $temporary = Join-Path $Root ('backups\import-' + [Guid]::NewGuid().ToString('N') + '.json')
    try {
        Save-RouteList $temporary $selected
        Start-Command @('import',$temporary)
        $script:running.CleanupPath = $temporary
    } catch {
        [IO.File]::Delete($temporary)
        throw
    }
} })
$ui.ExportAll.Add_Click({ Invoke-Ui { Export-FromDesktop @($script:configuration.Entries) } })
$ui.ExportSelected.Add_Click({ Invoke-Ui {
    $keys = @($ui.Routes.SelectedItems | ForEach-Object Destination)
    Export-FromDesktop @($script:configuration.Entries | Where-Object { $_.Key -in $keys })
} })
$ui.AddDestination.Add_Click({ Invoke-Ui {
    if (-not $ui.Destination.Text.Trim()) { throw (T 'InputRequired') }
    [void](Convert-Target $ui.Destination.Text)
    Start-Command @('add',$ui.Destination.Text.Trim())
} })
$ui.ToggleEntry.Add_Click({ Invoke-Ui { Start-Command @('toggle',(Get-SelectedRoute).Destination) } })
$ui.TestEntry.Add_Click({ Invoke-Ui { Start-Command @('test',(Get-SelectedRoute).Destination) } })
$ui.RemoveEntry.Add_Click({ Invoke-Ui {
    $key=(Get-SelectedRoute).Destination
    if ([Windows.MessageBox]::Show($window,((T 'AskRemove') -f $key),(T 'Title'),'YesNo','Question','No') -eq 'Yes') {
        Start-Command @('remove',$key)
    }
} })
$ui.Restore.Add_Click({ Invoke-Ui {
    if ([Windows.MessageBox]::Show($window,(T 'AskRestore'),(T 'Title'),'YesNo','Warning','No') -eq 'Yes') { Start-Command @('restore') }
} })
$ui.OpenLog.Add_Click({ Invoke-Ui {
    if (Test-Path -LiteralPath $Log) {
        Start-Process "$env:windir\System32\notepad.exe" -ArgumentList ('"' + $Log + '"')
    } else { $ui.Feedback.Text=T 'NoLog' }
} })
$ui.SaveSettings.Add_Click({ Invoke-Ui {
    $interval=Get-Interval $ui.Interval.Text
    $dns=$ui.Dns.SelectedItem.Tag
    $startup=if ($ui.Startup.IsChecked) { 'on' } else { 'off' }
    $www=if ($ui.DiscoverWww.IsChecked) { 'on' } else { 'off' }
    $path= (Join-Path $Root 'WGDirect.ps1').Replace("'","''")
    $calls=@(
        if ($interval -ne $script:configuration.RefreshSeconds) { "interval $interval" }
        if ($startup -ne $(if ($script:configuration.Startup) { 'on' } else { 'off' })) { "startup $startup" }
        if ($www -ne $(if ($script:configuration.DiscoverWww) { 'on' } else { 'off' })) { "www $www" }
        if ($dns -ne $script:configuration.DnsMode) { "dns $dns" }
    )
    if (-not $calls.Count) { return }
    $code=($calls | ForEach-Object { "& '$exe' -NoProfile -ExecutionPolicy Bypass -File '$path' $_; if (" + '$LASTEXITCODE' + " -ne 0) { exit 1 }" }) -join '; '
    Start-Operation $code 'settings'
} })
$ui.RescanButton.Add_Click({ Invoke-Ui { Update-Tunnels } })
$ui.InstallButton.Add_Click({ Invoke-Ui {
    $path=(Join-Path $PSScriptRoot 'Install.ps1').Replace("'","''")
    if ($upgrade) { Start-Operation "& '$path' -Update" 'install'; return }
    $targets=@($ui.Initial.Text -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($target in $targets) { [void](Convert-Target $target) }
    $options=@{Tunnel=[string]$ui.Tunnel.SelectedItem; Targets=$targets; Enabled=$ui.SetupDirect.IsChecked
        Startup=$ui.SetupStartup.IsChecked; DiscoverWww=$ui.SetupWww.IsChecked
        DnsMode=$ui.SetupDns.SelectedItem.Tag; RefreshSeconds=(Get-Interval $ui.SetupInterval.Text)}
    $payload=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($options | ConvertTo-Json -Compress)))
    Start-Operation "& '$path' -Options '$payload'" 'install'
} })

$timer=New-Object Windows.Threading.DispatcherTimer
$timer.Interval=[TimeSpan]::FromMilliseconds(500)
$script:nextView=[DateTime]::UtcNow
$timer.Add_Tick({ Invoke-Ui {
    if ($script:running) {
        $job=$script:running
        if (-not $job.Process.HasExited) { return }
        $script:running=$null
        $exitCode=$job.Process.ExitCode
        $job.Process.Dispose()
        $out=$job.Out.GetAwaiter().GetResult().Trim()
        $err=$job.Err.GetAwaiter().GetResult().Trim()
        if ($job.CleanupPath) { [IO.File]::Delete($job.CleanupPath) }
        if ($exitCode -eq 0) {
            $ui.Feedback.Text=switch ($job.Kind) {
                'install' { T 'InstallDone' }
                'test' { $out }
                'add' { $ui.Destination.Clear(); T 'Saved' }
                'import' { T 'Imported' }
                'refresh-quick' { T 'QuickRefreshed' }
                'refresh' { T 'FullDnsRefreshed' }
                'recover' { T 'RecoveryDone' }
                'reset-dns' { T 'ResetDnsDone' }
                default { T 'Saved' }
            }
        } else { $ui.Feedback.Text="$((T 'Failed')) $err" }
        if ($job.Kind -eq 'settings' -and $exitCode -eq 0) { $script:needsSettings=$true }
        if ($job.Kind -eq 'community-set' -and $exitCode -eq 0) { $script:communityLoaded=$false }
        Update-Buttons
        Refresh-View
    } elseif (-not $Setup -and [DateTime]::UtcNow -ge $script:nextView) {
        $script:nextView=[DateTime]::UtcNow.AddSeconds(5)
        Refresh-View
    }
} })
$window.Add_Closing({ param($sender,$eventArgs)
    if ($script:running) { $eventArgs.Cancel=$true; $ui.Feedback.Text=T 'BusyClose' } else { $timer.Stop() }
})

if ($SmokeTest) {
    if ($CaptureDirectory) {
        $window.ShowActivated=$false
        $window.Show()
    }
    foreach ($code in 'en','fa') {
        $ui.Language.SelectedIndex=if ($code -eq 'fa') { 1 } else { 0 }
        if ($script:locale -ne $code) { throw 'Changing the language did not update the interface.' }
        if (-not $CaptureDirectory) {
            $window.Measure([Windows.Size]::new($window.Width,$window.Height))
            $window.Arrange([Windows.Rect]::new(0,0,$window.Width,$window.Height))
        }
        $window.UpdateLayout()
        if ($CaptureDirectory) {
            $window.Dispatcher.Invoke([Action]{},[Windows.Threading.DispatcherPriority]::ApplicationIdle)
            [void][IO.Directory]::CreateDirectory($CaptureDirectory)
            $content=$window.Content
            $bitmap=[Windows.Media.Imaging.RenderTargetBitmap]::new([int]$content.ActualWidth,[int]$content.ActualHeight,96,96,[Windows.Media.PixelFormats]::Pbgra32)
            $bitmap.Render($content)
            $encoder=New-Object Windows.Media.Imaging.PngBitmapEncoder
            $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
            $screen=if ($Setup) { 'setup' } else { 'routes' }
            $file=[IO.File]::Create((Join-Path $CaptureDirectory "$screen-$code.png"))
            try { $encoder.Save($file) } finally { $file.Dispose() }
        }
        if (-not $Setup) {
            if (-not $ui.RecoveryTab.Header -or -not $ui.RecoveryDnsInfo.Text -or
                -not $ui.RecoverMonitor.Content -or -not $ui.ResetDns.Content -or -not $ui.ForceDnsRefresh.Content) {
                throw 'The localized Recovery controls are incomplete.'
            }
            if ($script:communityCards.Count -ne 6 -or -not $script:communityCards['hosted'].Option.Content) {
                throw 'Community categories are missing from the localized desktop.'
            }
            $preview = New-ImportDialog @($script:configuration.Entries)
            if ($preview.List.SelectedItems.Count -ne 4) { throw 'Import preview did not select all routes.' }
            $preview.List.UnselectAll()
            if ($preview.Confirm.IsEnabled) { throw 'Import preview accepted an empty selection.' }
            [void]$preview.List.SelectedItems.Add($preview.List.Items[0])
            if (-not $preview.Confirm.IsEnabled -or $preview.List.SelectedItems.Count -ne 1) { throw 'Import preview did not allow a subset.' }
            $preview.Window.Close()
            $ui.Search.Text='example.com'
            if ($ui.Routes.Items.Count -ne 1) { throw 'The destination filter did not match the fixture.' }
            $ui.Search.Clear()
            if ($ui.Routes.Items.Count -ne 4 -or -not ($ui.Routes.Items | Where-Object Destination -eq '*.example.net')) {
                throw 'The destination grid did not show all fixtures, including the wildcard.'
            }
            [void]$ui.Routes.SelectedItems.Add($ui.Routes.Items[0])
            [void]$ui.Routes.SelectedItems.Add($ui.Routes.Items[1])
            Refresh-View
            if ($ui.Routes.SelectedItems.Count -ne 2 -or -not $ui.ExportSelected.IsEnabled) { throw 'Export selection did not survive refresh.' }
            $ui.Routes.UnselectAll()
        } elseif ($ui.Tunnel.Items.Count -ne 1 -or -not $ui.InstallButton.IsEnabled) { throw 'Setup did not accept the example tunnel.' }
        Write-Output "$code $($ui.Layout.FlowDirection) $($ui.Heading.Text)"
    }
    $persianDigits = [string][char]0x06F3 + [char]0x06F0 + [char]0x06F0
    if ((Get-Interval $persianDigits) -ne 300) { throw 'Persian digits did not parse.' }
    if ($CaptureDirectory) { $window.Close() }
    return
}
$timer.Start()
[void]$window.ShowDialog()
