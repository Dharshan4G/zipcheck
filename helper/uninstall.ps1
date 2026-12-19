# Removes the Zip Checker native messaging host for the current user.
# Quarantined files in %USERPROFILE%\zip-quarantine are left alone.
$HostName = 'com.zipcheck.host'
$browsers = 'Software\Google\Chrome', 'Software\Google\Chrome Beta', 'Software\Google\Chrome Dev', 'Software\Google\Chrome SxS',
            'Software\Chromium', 'Software\Microsoft\Edge', 'Software\BraveSoftware\Brave-Browser', 'Software\Vivaldi'
foreach ($b in $browsers) {
    $key = "HKCU:\$b\NativeMessagingHosts\$HostName"
    if (Test-Path $key) { Remove-Item -Force -Path $key }
}
$Dest = Join-Path $env:LOCALAPPDATA 'ZipChecker'
if (Test-Path $Dest) { Remove-Item -Recurse -Force -Path $Dest }
Write-Host 'Zip Checker helper removed. Remove the extension itself from chrome://extensions.'
Write-Host 'Quarantined files are still in' (Join-Path $env:USERPROFILE 'zip-quarantine')
