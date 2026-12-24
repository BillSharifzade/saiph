#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs the Saiph agent as a Windows service. Meant to be run by Intune,
  SCCM or a GPO startup script, with a signed saiph-agent.exe beside it.
.PARAMETER Gateway
  Address of the ingestion gateway, such as https://saiph-gateway.example.com:8443
.PARAMETER Token
  Enrollment token from the console.
#>
param(
    [Parameter(Mandatory)] [string] $Gateway,
    [Parameter(Mandatory)] [string] $Token
)
$ErrorActionPreference = 'Stop'
$program = Join-Path $env:ProgramFiles 'Saiph'
$data = Join-Path $env:ProgramData 'Saiph'
$exe = Join-Path $program 'saiph-agent.exe'
$service = 'SaiphAgent'
$account = "NT SERVICE\$service"

if ((Get-AuthenticodeSignature "$PSScriptRoot\saiph-agent.exe").Status -ne 'Valid') {
    throw 'saiph-agent.exe has no valid signature.'
}
if (Get-Service $service -ErrorAction SilentlyContinue) { Stop-Service $service }
New-Item -ItemType Directory -Force $program, $data, "$data\state" | Out-Null
Copy-Item "$PSScriptRoot\saiph-agent.exe" $exe -Force
Copy-Item "$PSScriptRoot\gateway-ca.pem" $data -Force

# A literal string, because Windows paths contain backslashes.
$toml = "gateway = '$Gateway'`ngateway_ca = '$data\gateway-ca.pem'`n"
[IO.File]::WriteAllText("$data\agent.toml", $toml)

if (-not (Get-Service $service -ErrorAction SilentlyContinue)) {
    New-Service -Name $service -BinaryPathName "`"$exe`" service" -StartupType Automatic `
        -DisplayName 'Saiph agent' `
        -Description 'Records use of AI services under the company monitoring policy. Run "saiph-agent status" to see what is covered.' | Out-Null
}
# A virtual account with no rights beyond its own directories.
sc.exe config $service obj= $account | Out-Null
sc.exe failure $service reset= 86400 actions= restart/5000/restart/30000/restart/60000 | Out-Null
sc.exe failureflag $service 1 | Out-Null

# Users may read the status file, but not the state. Built-in groups are given
# by SID, because their names are translated on localized Windows.
icacls $data /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${account}:(OI)(CI)M" '*S-1-5-32-545:(OI)(RX)' | Out-Null
icacls "$data\state" /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${account}:(OI)(CI)M" | Out-Null

$env:SAIPH_ENROLL_TOKEN = $Token
& $exe enroll
if ($LASTEXITCODE -ne 0) { throw 'Enrollment failed.' }
Remove-Item Env:SAIPH_ENROLL_TOKEN

Import-Certificate "$data\state\interception-root.pem" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null

# The PAC file sends only catalogued AI hosts to the agent and falls back to a
# direct connection when it does not answer.
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
# -Force on an existing key would erase the settings already in it.
if (-not (Test-Path $policy)) { New-Item -Force $policy | Out-Null }
Set-ItemProperty $policy ProxySettingsPerUser 0 -Type DWord
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' AutoConfigURL 'http://127.0.0.1:8877/proxy.pac'

Start-Service $service
