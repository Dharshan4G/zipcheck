# Installs the Zip Checker native messaging host for the current Windows user.
#   install.bat                      allow the Zip Checker extension (fixed ID below)
#   install.bat <id> [<id> ...]      allow other extension IDs instead (e.g. if you removed "key" from manifest.json)
# No administrator rights needed: everything goes under %LOCALAPPDATA% and HKCU.
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ExtensionIds)

$ErrorActionPreference = 'Stop'
$HostName = 'com.zipcheck.host'
$DefaultId = 'dhokdilnbbpnlfpchlhmnaeonfnbidmo'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dest = Join-Path $env:LOCALAPPDATA 'ZipChecker'

if (-not $ExtensionIds -or $ExtensionIds.Count -eq 0) { $ExtensionIds = @($DefaultId) }
$ExtensionIds = $ExtensionIds | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLower() }
foreach ($id in $ExtensionIds) {
    if ($id -notmatch '^[a-p]{32}$') { throw "'$id' is not a Chrome extension ID (32 letters a-p). Copy it from chrome://extensions." }
}

Write-Host "Installing Zip Checker helper to $Dest"
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
# The release zip has the exes next to this script; a source build puts them in ..\build\
$Bin = $Here
if (-not (Test-Path (Join-Path $Bin 'zc_host.exe'))) { $Bin = Join-Path (Split-Path -Parent $Here) 'build' }
$src = Join-Path $Bin 'zc_host.exe'
if (-not (Test-Path $src)) { throw "zc_host.exe not found next to install.ps1 or in ..\build\. Download the release zip, or run build.bat first." }
Copy-Item -Force $src (Join-Path $Dest 'zc_host.exe')
$app = Join-Path $Bin 'zipcheck.exe'
if (Test-Path $app) {
    Copy-Item -Force $app (Join-Path $Dest 'zipcheck.exe')
    Write-Host "  + zipcheck.exe (full app, used by 'Open in Zip Checker app')"
} else {
    Write-Host "  zipcheck.exe not found here: 'Open in Zip Checker app' will be hidden"
}

$manifest = [ordered]@{
    name            = $HostName
    description     = 'Zip Checker native helper: checks downloaded files locally'
    path            = (Join-Path $Dest 'zc_host.exe')
    type            = 'stdio'
    allowed_origins = @($ExtensionIds | ForEach-Object { "chrome-extension://$_/" })
}
$manifestPath = Join-Path $Dest "$HostName.json"
# UTF-8 without BOM: Chrome rejects a manifest that starts with a BOM
[IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))

$browsers = @(
    'Software\Google\Chrome',
    'Software\Google\Chrome Beta',
    'Software\Google\Chrome Dev',
    'Software\Google\Chrome SxS',
    'Software\Chromium',
    'Software\Microsoft\Edge',
    'Software\BraveSoftware\Brave-Browser',
    'Software\Vivaldi'
)
foreach ($b in $browsers) {
    $key = "HKCU:\$b\NativeMessagingHosts\$HostName"
    New-Item -Force -Path $key | Out-Null
    Set-Item -Path $key -Value $manifestPath
}
Write-Host "  + registered for Chrome, Edge, Brave, Vivaldi and Chromium (current user)"

# Self-test: send {"cmd":"ping"} the way the browser does
$psi = New-Object Diagnostics.ProcessStartInfo
$psi.FileName = Join-Path $Dest 'zc_host.exe'
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.CreateNoWindow = $true
$p = [Diagnostics.Process]::Start($psi)
$body = [Text.Encoding]::UTF8.GetBytes('{"cmd":"ping"}')
$p.StandardInput.BaseStream.Write([BitConverter]::GetBytes([int]$body.Length), 0, 4)
$p.StandardInput.BaseStream.Write($body, 0, $body.Length)
$p.StandardInput.Close()
$out = $p.StandardOutput.BaseStream
$lenBytes = New-Object byte[] 4
$null = $out.Read($lenBytes, 0, 4)
$len = [BitConverter]::ToInt32($lenBytes, 0)
$buf = New-Object byte[] $len
$read = 0
while ($read -lt $len) { $n = $out.Read($buf, $read, $len - $read); if ($n -le 0) { break }; $read += $n }
$p.WaitForExit(5000) | Out-Null
$reply = [Text.Encoding]::UTF8.GetString($buf, 0, $read)
if ($reply -match '"ok":true') {
    Write-Host "  + self-test passed: $reply"
    Write-Host ''
    Write-Host 'Done. Go back to Chrome and click "Test again" on the Zip Checker setup page.'
} else {
    throw "Self-test failed. The helper answered: $reply"
}
