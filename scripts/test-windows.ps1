#Requires -RunAsAdministrator
# Installs the agent the way the console tells an administrator to, uses an AI
# service through it, and removes it. It changes the computer it runs on, so
# use a throwaway one. Needs PostgreSQL and the two built programs.
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot
$work = Join-Path $env:TEMP 'saiph-test'
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$work\agents\windows-x86_64" | Out-Null
Set-Location $work
function Check($what, $ok) { if ($ok) { Write-Host "ok: $what" } else { throw "FAILED: $what" } }
function Wait-For($what, [scriptblock] $probe) {
    foreach ($i in 1..360) {
        try { if (& $probe) { Write-Host "ok: $what"; return } } catch { }
        Start-Sleep -Milliseconds 500
    }
    throw "FAILED: $what"
}
# Windows PowerShell turns what native programs write to stderr into errors.
function Native([scriptblock] $run) {
    $ErrorActionPreference = 'Continue'
    $out = & $run 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "exit code ${LASTEXITCODE}: $($out -join "`n")" }
    $out
}

# The backend, with a throwaway database.
$pg = if ($env:PGBIN) { $env:PGBIN } else { (Get-ChildItem 'C:\Program Files\PostgreSQL\*\bin' | Select-Object -Last 1).FullName }
Native { & "$pg\initdb.exe" -U saiph -A trust --no-sync -E UTF8 --locale=C -D "$work\pg" } | Out-Null
# pg_ctl drops administrator rights, without which PostgreSQL refuses to start.
# Not -Wait, which would wait for the database itself to end.
$start = Start-Process "$pg\pg_ctl.exe" -ArgumentList "-D `"$work\pg`" -o `"-p 54329`" -l `"$work\pg.log`" -w start" -NoNewWindow -PassThru
if (-not $start.WaitForExit(60000)) { throw 'PostgreSQL did not start.' }
Copy-Item "$repo\target\release\saiph-agent.exe" "$work\agents\windows-x86_64\"
@"
database_url = 'postgres://saiph@127.0.0.1:54329/postgres'
key_dir = '$work\keys'
content_store = 'file:///$($work.Replace('\', '/'))/content'
create_keys = true
public_url = 'http://localhost:8080'
gateway_names = ['localhost']
gateway_listen = '127.0.0.1:8443'
console_listen = '127.0.0.1:8080'
agent_dir = '$work\agents'
"@ | Set-Content -Encoding ascii server.toml
New-Item -ItemType Directory content | Out-Null
$server = "$repo\target\debug\saiph-server.exe"
$script:backend = $null
function Start-Backend($log) {
    if ($script:backend) { Stop-Process $script:backend; $script:backend.WaitForExit() }
    $script:backend = Start-Process $server '--config server.toml serve' -PassThru -NoNewWindow -RedirectStandardOutput "$log.log" -RedirectStandardError "$log.err"
    Wait-For 'the backend answers' { (Invoke-WebRequest -UseBasicParsing http://localhost:8080/healthz).StatusCode -eq 200 }
}
try {
    Start-Backend server

    # The first administrator, through the link in the log.
    $code = ([regex] 'setup\?code=([0-9a-f]+)').Match((Get-Content -Raw server.log)).Groups[1].Value
    $origin = @{ Origin = 'http://localhost:8080' }
    $form = @{ code = $code; email = 'admin@corp.example'; password = 'correct horse battery staple' }
    Invoke-WebRequest -UseBasicParsing http://localhost:8080/setup -Method Post -Body $form -Headers $origin -SessionVariable console | Out-Null
    # Browsers send secure cookies to localhost without TLS; PowerShell does not.
    foreach ($cookie in $console.Cookies.GetCookies('https://localhost:8080')) { $cookie.Secure = $false }
    function Post($path, $body) { (Invoke-WebRequest -UseBasicParsing "http://localhost:8080$path" -Method Post -Body $body -Headers $origin -WebSession $console).Content }
    Post '/policy' @{ notice_reference = 'AUP-1'; notice_url = ''; effective_from = '2026-01-01'; dpia_reference = 'DPIA-1'; capture_enabled = '1'; parse_at = 'backend'; when_full = 'drop_oldest'; raw_days = '30'; event_days = '365'; min_cohort = '5'; note = 'Go live' } | Out-Null

    # Exactly the command that the console shows.
    $page = [Net.WebUtility]::HtmlDecode((Post '/devices' @{ label = 'test'; uses = '1'; days = '1' }))
    $command = ([regex] 'curl\.exe [^<]*install\.ps1').Match($page).Value
    Check 'the console shows an install command' $command
    Write-Host $command
    Set-Content -Encoding ascii install-command.ps1 $command
    Native { powershell -NoProfile -ExecutionPolicy Bypass -File install-command.ps1 } | Write-Host
    $exe = "$env:ProgramFiles\Saiph\saiph-agent.exe"

    Check 'the services run' (-not (Get-Service SaiphAgent, SaiphOwner | Where-Object Status -ne 'Running'))
    Check 'the agent under its own account' ((Get-CimInstance Win32_Service -Filter "Name='SaiphAgent'").StartName -eq 'NT SERVICE\SaiphAgent')
    Wait-For 'the policy arrived' { (Native { & $exe status }) -match 'AUP-1' }
    Native { & $exe status } | Write-Host
    $acl = (Get-Acl "$env:ProgramData\Saiph\state").Access | Where-Object { $_.IdentityReference -match 'Users|Everyone' }
    Check 'ordinary users cannot read the state' (-not $acl)
    $pac = (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8877/proxy.pac).Content
    if ($pac -is [byte[]]) { $pac = [Text.Encoding]::UTF8.GetString($pac) }
    Check 'the proxy script names the services' ($pac -match 'api\.anthropic\.com')

    $extension = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist').8877
    Check 'browsers are told to add the extension' ($extension -match '^[a-p]{32};http://127\.0\.0\.1:8877/')
    $offered = (Invoke-WebRequest -UseBasicParsing ($extension -split ';')[1]).Content
    if ($offered -is [byte[]]) { $offered = [Text.Encoding]::UTF8.GetString($offered) }
    Check 'and the agent offers it' ($offered -match ($extension -split ';')[0])

    # Windows programs find the agent by themselves, through the proxy script,
    # and accept its certificate, because it is in the system's store.
    # Each question differs: the same one again, after an error, counts as a
    # repeated attempt.
    $ask = {
        param($question)
        $request = [Net.HttpWebRequest]::Create('https://api.anthropic.com/v1/messages')
        $request.Method = 'POST'; $request.ContentType = 'application/json'; $request.UserAgent = 'Mozilla/5.0 (Windows NT 10.0) Chrome/140.0'
        $request.Proxy = New-Object Net.WebProxy 'http://127.0.0.1:8877'
        $body = [Text.Encoding]::UTF8.GetBytes('{"model":"claude-haiku-5-5","max_tokens":5,"messages":[{"role":"user","content":"' + $question + '"}]}')
        $request.GetRequestStream().Write($body, 0, $body.Length)
        try { $response = $request.GetResponse() } catch [Net.WebException] { $response = $_.Exception.Response }
        if (-not $response) { throw 'no answer' }
        "$([int] $response.StatusCode) $($request.ServicePoint.Certificate.Issuer)"
    }
    # Without a key the service answers 401. Asking it is what counts here.
    $answer = & $ask 'installation test'
    Write-Host $answer
    Check 'the request reached the service through the agent' ($answer -match '^401 .*Saiph')
    $sql = { param($q) Native { & "$pg\psql.exe" -h 127.0.0.1 -p 54329 -U saiph -d postgres -Atc $q } }
    Wait-For 'it was recorded' { (& $sql 'SELECT service, prompt_chars, http_status FROM interactions') -eq 'claude|17|401' }
    $who = & $sql 'SELECT os_user FROM accounts'
    Check "it was attributed to $who" ($who -match [regex]::Escape($env:USERNAME))

    # An update keeps the identity.
    $before = Get-Content -Raw "$env:ProgramData\Saiph\state\device.json"
    Native { powershell -NoProfile -ExecutionPolicy Bypass -File .\saiph-agent\install.ps1 } | Out-Null
    Check 'an update keeps the identity' ((Get-Content -Raw "$env:ProgramData\Saiph\state\device.json") -eq $before)

    # A new release, which the agent fetches by itself. Programs do not mind
    # something at their end.
    $offered = "$work\agents\windows-x86_64\saiph-agent.exe"
    $installed = { (Get-Content -Raw "$env:ProgramFiles\Saiph\release.json" | ConvertFrom-Json).id }
    $settled = { (Get-Service SaiphUpdate).Status -eq 'Stopped' -and (Get-Service SaiphAgent).Status -eq 'Running' }
    $one = & $installed
    $file = [IO.File]::Open($offered, 'Append'); $file.WriteByte(10); $file.Close()
    Start-Backend second
    Post '/devices/rollout' @{ to = 'everyone' } | Out-Null
    Restart-Service SaiphAgent
    Wait-For 'the update was installed' { (& $installed) -ne $one }
    Wait-For 'the updater is done' $settled
    Check 'it did not go back' (-not (Test-Path "$env:ProgramFiles\Saiph\failed-update.json"))
    Check 'the program is the new one' ((Get-FileHash $exe).Hash -eq (Get-FileHash $offered).Hash)
    Check 'the device kept its identity' ((Get-Content -Raw "$env:ProgramData\Saiph\state\device.json") -eq $before)
    Check 'it works as before' ((& $ask 'after the update') -match '^401 .*Saiph')
    Wait-For 'it was recorded' { (& $sql 'SELECT count(*) FROM interactions') -eq '2' }
    $two = & $installed

    # A release that cannot work.
    Copy-Item $offered good.exe
    Set-Content -Encoding ascii $offered 'This is not a program.'
    Start-Backend third
    Post '/devices/rollout' @{ to = 'everyone' } | Out-Null
    Restart-Service SaiphAgent
    Wait-For 'the broken update was tried' { Test-Path "$env:ProgramFiles\Saiph\failed-update.json" }
    Wait-For 'the updater is done' $settled
    Check 'the version before is back' ((Get-FileHash $exe).Hash -eq (Get-FileHash good.exe).Hash)
    Check 'and known as such' ((& $installed) -eq $two)
    Wait-For 'it works as before' { (& $ask 'after going back') -match '^401 .*Saiph' }

    # The agent may start the updater, and nothing else about it.
    $rights = (sc.exe sdshow SaiphUpdate) -join ''
    $sid = (New-Object Security.Principal.NTAccount 'NT SERVICE\SaiphAgent').Translate([Security.Principal.SecurityIdentifier]).Value
    Check 'the agent may only start the updater' ($rights -match "\(A;;LCRP;;;$sid\)")

    Native { powershell -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\Saiph\uninstall.ps1" } | Write-Host
    Wait-For 'the services are gone' { -not (Get-Service SaiphAgent, SaiphOwner, SaiphUpdate -ErrorAction SilentlyContinue) }
    Check 'the files are gone' (-not (Test-Path "$env:ProgramFiles\Saiph") -and -not (Test-Path "$env:ProgramData\Saiph"))
    Check 'the certificate is gone' (-not (Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -Match 'Saiph'))
    Check 'the extension is gone' (-not (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist').8877)
    Check 'the proxy setting is gone' (-not (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings').AutoConfigURL)
    Write-Host 'Windows works.'
} catch {
    Get-Content *.log, *.err -Tail 30 -ErrorAction SilentlyContinue
    Get-Content "$env:ProgramFiles\Saiph\failed-update.json" -ErrorAction SilentlyContinue
    throw
} finally {
    if ($script:backend) { Stop-Process $script:backend -ErrorAction SilentlyContinue }
    Start-Process "$pg\pg_ctl.exe" -ArgumentList "-D `"$work\pg`" -m immediate stop" -NoNewWindow -Wait
}
