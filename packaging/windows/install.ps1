#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs the Saiph agent as a Windows service, or updates it. Run it from
  the unpacked folder that the console offers, by hand or with Intune, SCCM or
  a GPO startup script.
.PARAMETER Gateway
  Address of the ingestion gateway. Read from gateway.txt if omitted.
.PARAMETER Token
  Enrollment token. Read from the file enroll-token if omitted.
.PARAMETER CommandLineTools
  Also send command-line programs through the agent, by setting HTTPS_PROXY
  for the whole computer. Unlike browsers, they stop working when the agent
  is stopped.
.PARAMETER RequireSignature
  Refuse a saiph-agent.exe without a valid signature.
#>
param(
    [string] $Gateway,
    [string] $Token,
    [switch] $CommandLineTools,
    [switch] $RequireSignature
)
$ErrorActionPreference = 'Stop'
$program = Join-Path $env:ProgramFiles 'Saiph'
$data = Join-Path $env:ProgramData 'Saiph'
$exe = Join-Path $program 'saiph-agent.exe'
$account = 'NT SERVICE\SaiphAgent'
$services = 'SaiphAgent', 'SaiphOwner'
# An update has no such file, and the device keeps the address it has.
if (-not $Gateway -and (Test-Path "$PSScriptRoot\gateway.txt")) { $Gateway = (Get-Content -Raw "$PSScriptRoot\gateway.txt").Trim() }
if (-not $Gateway -and -not (Test-Path "$data\agent.toml")) { throw 'Give the address of the gateway with -Gateway.' }

if ((Get-AuthenticodeSignature "$PSScriptRoot\saiph-agent.exe").Status -ne 'Valid') {
    if ($RequireSignature) { throw 'saiph-agent.exe has no valid signature.' }
    Write-Warning 'saiph-agent.exe is not signed. Security software may block it; sign it before a wide rollout.'
}
Get-Service $services -ErrorAction SilentlyContinue | Stop-Service
New-Item -ItemType Directory -Force $program, $data, "$data\state" | Out-Null
# The program that installs an update is this one, and a running program can be
# renamed but not replaced. A new name each time, because going back from an
# update that failed happens while the first one is still running.
Remove-Item "$program\*.old" -Force -ErrorAction SilentlyContinue
if (Test-Path $exe) { Move-Item $exe "$exe.$([guid]::NewGuid().ToString('N')).old" }
Copy-Item "$PSScriptRoot\saiph-agent.exe" $exe -Force
Copy-Item "$PSScriptRoot\uninstall.ps1" $program -Force
Copy-Item "$PSScriptRoot\release.json" $program -Force
# Kept to go back to, if a later update does not work.
$package = Join-Path $program 'package'
if ($PSScriptRoot -ne $package) {
    if (Test-Path $package) { Remove-Item -Recurse -Force $package }
    New-Item -ItemType Directory $package | Out-Null
    foreach ($file in 'saiph-agent.exe', 'install.ps1', 'uninstall.ps1', 'release.json') { Copy-Item "$PSScriptRoot\$file" $package }
}

if ($Gateway) {
    Copy-Item "$PSScriptRoot\gateway-ca.pem" $data -Force
    # A literal string, because Windows paths contain backslashes.
    $toml = "gateway = '$Gateway'`ngateway_ca = '$data\gateway-ca.pem'`n"
    [IO.File]::WriteAllText("$data\agent.toml", $toml)
}

if (-not (Get-Service SaiphAgent -ErrorAction SilentlyContinue)) {
    New-Service -Name SaiphAgent -BinaryPathName "`"$exe`" service" -StartupType Automatic `
        -DisplayName 'Saiph agent' `
        -Description 'Records use of AI services under the company monitoring policy. Run "saiph-agent status" to see what is covered.' | Out-Null
}
# A virtual account with no rights beyond its own directories.
sc.exe config SaiphAgent obj= $account | Out-Null
# The one thing that account cannot do: see whose program made a request. This
# answers only that, and only to the agent. It gives up SYSTEM's privileges.
if (-not (Get-Service SaiphOwner -ErrorAction SilentlyContinue)) {
    New-Service -Name SaiphOwner -BinaryPathName "`"$exe`" owner-service" -StartupType Automatic `
        -DisplayName 'Saiph agent: accounts' `
        -Description 'Tells the Saiph agent which account a program belongs to.' | Out-Null
}
sc.exe privs SaiphOwner SeChangeNotifyPrivilege | Out-Null
# Installs updates, which the agent has no rights to do. It runs only when the
# agent starts it, and takes only what the company has signed.
if (-not (Get-Service SaiphUpdate -ErrorAction SilentlyContinue)) {
    New-Service -Name SaiphUpdate -BinaryPathName "`"$exe`" update-service" -StartupType Manual `
        -DisplayName 'Saiph agent: updates' `
        -Description 'Installs updates of the Saiph agent that the company has signed.' | Out-Null
}
$sid = (New-Object Security.Principal.NTAccount $account).Translate([Security.Principal.SecurityIdentifier]).Value
sc.exe sdset SaiphUpdate "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;LCRP;;;$sid)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Setting permissions on the service SaiphUpdate failed.' }
foreach ($service in $services) {
    sc.exe failure $service reset= 86400 actions= restart/5000/restart/30000/restart/60000 | Out-Null
    sc.exe failureflag $service 1 | Out-Null
}

# An update keeps the identity this device already has. Enrolling before the
# permissions are set lets the administrator write the state.
$new = -not (Test-Path "$data\state\device.json")
if ($new) {
    if (-not $Token) { $Token = (Get-Content -Raw "$PSScriptRoot\enroll-token").Trim() }
    $env:SAIPH_ENROLL_TOKEN = $Token
    & $exe enroll
    $code = $LASTEXITCODE
    Remove-Item Env:SAIPH_ENROLL_TOKEN
    if ($code -ne 0) { throw "Enrollment failed. Can this computer reach $Gateway? The token may also have expired." }
}

# Users may read the status file, but not the state. Built-in groups are given
# by SID, because their names are translated on localized Windows.
icacls $data /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${account}:(OI)(CI)M" '*S-1-5-32-545:(OI)(RX)' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Setting permissions on $data failed." }
icacls "$data\state" /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${account}:(OI)(CI)M" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Setting permissions on $data\state failed." }

# Edge, Chrome and most programs use this store. Firefox is told to. This
# certificate and the key for updates come from the enrollment only: the agent
# can write where they are kept, so a later copy could have been tampered with.
$root = Join-Path $program 'interception-root.pem'
if ($new -or -not (Test-Path $root)) { Copy-Item "$data\state\interception-root.pem" $root -Force }
$key = Join-Path $program 'release-key'
if ($new -or -not (Test-Path $key)) {
    $value = & $exe release-key
    if ($LASTEXITCODE -ne 0) { throw 'The key for updates could not be read.' }
    [IO.File]::WriteAllText($key, $value)
}
Import-Certificate $root -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
$firefox = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Certificates'
if (-not (Test-Path $firefox)) { New-Item -Force $firefox | Out-Null }
Set-ItemProperty $firefox ImportEnterpriseRoots 1 -Type DWord

# Records sites that refuse an agent in between. Chrome and Edge accept it only
# on computers that are managed: joined to a domain, or enrolled in Entra or in
# the browser's own cloud management.
$extension = & $exe extension
if ($LASTEXITCODE -ne 0) { throw 'The browser extension could not be prepared.' }
foreach ($browser in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave') {
    $list = "HKLM:\SOFTWARE\Policies\$browser\ExtensionInstallForcelist"
    if (-not (Test-Path $list)) { New-Item -Force $list | Out-Null }
    # Other entries keep their numbers.
    Set-ItemProperty $list 8877 $extension -Type String
}
$computer = Get-CimInstance Win32_ComputerSystem
if (-not $computer.PartOfDomain -and -not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo\*')) {
    Write-Warning 'This computer is not managed, so Chrome and Edge will not add the extension. Sites that refuse the agent, such as claude.ai, then work but are not recorded in browsers.'
}

# The PAC file sends only catalogued AI hosts to the agent and falls back to a
# direct connection when it does not answer.
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
# -Force on an existing key would erase the settings already in it.
if (-not (Test-Path $policy)) { New-Item -Force $policy | Out-Null }
Set-ItemProperty $policy ProxySettingsPerUser 0 -Type DWord
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' AutoConfigURL 'http://127.0.0.1:8877/proxy.pac'

[Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS', $root, 'Machine')
if ($CommandLineTools) {
    [Environment]::SetEnvironmentVariable('HTTPS_PROXY', 'http://127.0.0.1:8877', 'Machine')
    [Environment]::SetEnvironmentVariable('NO_PROXY', 'localhost,127.0.0.1,::1', 'Machine')
}

Start-Service $services
Write-Host 'Installed. Programs that are open need a restart.'
Write-Host "See what is recorded with: & '$exe' status"
