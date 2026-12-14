$ErrorActionPreference='Stop'
$files=@('Setup.cmd','Desktop.ps1','Desktop.xaml','Strings.json','Install.ps1','Uninstall.ps1','Engine.ps1',
    'WGDirect.ps1','wgdirect.cmd','Lifecycle.ps1','Native.cs','README.md','README.fa.md','LICENSE')
$paths=@(foreach ($file in $files) {
    $path=Join-Path $PSScriptRoot $file
    if (-not [IO.File]::Exists($path)) { throw "Missing package file $file." }
    $path
})
$dist=Join-Path $PSScriptRoot 'dist'
[void][IO.Directory]::CreateDirectory($dist)
$archive=Join-Path $dist 'WGDirect-Windows-x64.zip'
Compress-Archive -LiteralPath $paths -DestinationPath $archive -Force
$hash=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$archive.sha256",("$hash  " + [IO.Path]::GetFileName($archive) + [Environment]::NewLine))
Write-Output $archive
