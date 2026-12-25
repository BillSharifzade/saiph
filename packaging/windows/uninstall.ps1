#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Removes the Saiph agent and everything install.ps1 added. Revoke the device
  in the console as well.
#>
$ErrorActionPreference = 'Stop'
$program = Join-Path $env:ProgramFiles 'Saiph'
$data = Join-Path $env:ProgramData 'Saiph'

$settings = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
if ((Get-ItemProperty $settings).AutoConfigURL -eq 'http://127.0.0.1:8877/proxy.pac') {
    Remove-ItemProperty $settings AutoConfigURL
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' ProxySettingsPerUser -ErrorAction SilentlyContinue
}
$root = Join-Path $program 'interception-root.pem'
if ([Environment]::GetEnvironmentVariable('NODE_EXTRA_CA_CERTS', 'Machine') -eq $root) {
    [Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS', $null, 'Machine')
}
if ([Environment]::GetEnvironmentVariable('HTTPS_PROXY', 'Machine') -eq 'http://127.0.0.1:8877') {
    [Environment]::SetEnvironmentVariable('HTTPS_PROXY', $null, 'Machine')
    [Environment]::SetEnvironmentVariable('NO_PROXY', $null, 'Machine')
}
foreach ($browser in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave') {
    $list = "HKLM:\SOFTWARE\Policies\$browser\ExtensionInstallForcelist"
    if (Test-Path $list) { Remove-ItemProperty $list 8877 -ErrorAction SilentlyContinue }
}
if (Test-Path $root) {
    $thumbprint = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $root).Thumbprint
    Remove-Item "Cert:\LocalMachine\Root\$thumbprint" -ErrorAction SilentlyContinue
}
foreach ($service in 'SaiphUpdate', 'SaiphAgent', 'SaiphOwner') {
    if (Get-Service $service -ErrorAction SilentlyContinue) {
        Stop-Service $service
        sc.exe delete $service | Out-Null
    }
}
Remove-Item -Recurse -Force $program, $data -ErrorAction SilentlyContinue
Write-Host 'Removed. Programs that are open need a restart.'
