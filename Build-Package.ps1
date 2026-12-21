$ErrorActionPreference='Stop'
$files=@('Setup.cmd','Desktop.ps1','Desktop.xaml','Strings.json','Install.ps1','Uninstall.ps1','Engine.ps1',
    'WGDirect.ps1','wgdirect.cmd','Lifecycle.ps1','Native.cs','DnsWatcher.cs','Community.ps1','CommunityDomains.cs','README.md','README.fa.md','LICENSE')
$paths=@(foreach ($file in $files) {
    $path=Join-Path $PSScriptRoot $file
    if (-not [IO.File]::Exists($path)) { throw "Missing package file $file." }
    $path
})
$dist=Join-Path $PSScriptRoot 'dist'
[void][IO.Directory]::CreateDirectory($dist)
$archive=Join-Path $dist 'WGDirect-Windows-x64.zip'
Compress-Archive -LiteralPath $paths -DestinationPath $archive -Force

$framework = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
$compiler = Join-Path $framework 'csc.exe'
if (-not [IO.File]::Exists($compiler)) { throw 'The Windows .NET Framework C# compiler is required.' }
$installer = Join-Path $dist 'WGDirect-Setup-x64.exe'
$arguments = @('/nologo','/target:winexe','/platform:x64','/optimize+','/r:System.Windows.Forms.dll',
    "/r:$framework\System.IO.Compression.dll","/r:$framework\System.IO.Compression.FileSystem.dll",
    "/resource:$archive,WGDirect.Payload","/out:$installer",(Join-Path $PSScriptRoot 'SetupLauncher.cs'))
& $compiler @arguments
if ($LASTEXITCODE -ne 0) { throw 'The executable installer failed to build.' }

foreach ($artifact in $installer,$archive) {
    $hash=(Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$artifact.sha256",("$hash  " + [IO.Path]::GetFileName($artifact) + [Environment]::NewLine))
    Write-Output $artifact
}
