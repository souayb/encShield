param([ValidateRange(1, 65535)][int] $HubPort = 18080)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$result = [ordered]@{ id=''; registered=$false; alloy='pending'; wazuh='skipped'; reporting=$false; message='' }
$lock = $null

function Get-Port([string] $value, [int] $fallback) {
    if (!$value) { return $fallback }
    if ($value -notmatch '^\d{1,5}$' -or [int]$value -lt 1 -or [int]$value -gt 65535) { throw 'A configured receiver port is invalid.' }
    return [int]$value
}

function Invoke-Remote([string] $command, [string] $script = '') {
    $ErrorActionPreference = 'Continue'
    if ($script) {
        $output = $script -replace "`r", '' | & $ssh @sshOptions $target $command 2>&1 | Out-String
    } else {
        $output = & $ssh @sshOptions $target $command 2>&1 | Out-String
    }
    return [pscustomobject]@{ ok = ($LASTEXITCODE -eq 0); output = $output.Trim() }
}

function Ensure-Relay([string] $probe, [switch] $wazuh) {
    if ((Invoke-Remote $probe).ok) { return }
    $execution = (Get-Process -Id $PID).Path
    $relay = '"' + (Join-Path $PSScriptRoot 'start-relay.ps1') + '"'
    $relayArgs = @('-NoProfile', '-NonInteractive', '-File', $relay, '-AgentHost', $target)
    if ($wazuh) { $relayArgs += '-WazuhOnly'; $suffix = 'wazuh' }
    else { $relayArgs += @('-PrometheusPort', $metricsPort, '-LokiPort', $logsPort); $suffix = 'alloy' }
    $relayProcess = Start-Process -FilePath $execution -ArgumentList $relayArgs -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $directory "$id-$suffix-relay.log") `
        -RedirectStandardError (Join-Path $directory "$id-$suffix-relay-error.log")
    for ($attempt = 0; $attempt -lt 5; $attempt++) {
        if ((Invoke-Remote $probe).ok) { return }
        Start-Sleep -Seconds 2
    }
    if (!$relayProcess.HasExited) { Stop-Process -Id $relayProcess.Id -ErrorAction SilentlyContinue }
    throw "Could not establish the $suffix relay. Check the hub and SSH forwarding."
}

function Install-Agent([string] $file, [string] $arguments) {
    $scriptText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $file))
    $response = Invoke-Remote "tr -d '\r' | timeout 180 sudo -n sh -s -- $arguments" $scriptText
    if (!$response.ok) {
        $message = $response.output -split "\r?\n" | Select-Object -Last 6
        throw (($message -join "`n") + "`nAgent setup failed on $target.")
    }
}

try {
    $request = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $id = ([string]$request.id).Trim()
    $name = ([string]$request.name).Trim()
    $target = ([string]$request.sshHost).Trim()
    if ($id -cnotmatch '^[a-z0-9][a-z0-9-]{0,62}$') { throw 'Server ID must use lowercase letters, digits, or hyphens.' }
    if (!$name -or $name.Length -gt 80 -or $name -match '[\x00-\x1f\x7f]') { throw 'Enter a server name up to 80 characters.' }
    if ($target -notmatch '^[a-z0-9_][a-z0-9_.-]{0,31}@[a-z0-9][a-z0-9.-]{0,252}$') { throw 'Enter an SSH destination in the form user@server.' }
    if ($request.installWazuh -isnot [bool]) { throw 'Choose whether to install Wazuh.' }
    $result.id = $id
    $hub = "http://127.0.0.1:$HubPort/api"
    $config = Invoke-RestMethod -UseBasicParsing -TimeoutSec 6 -Uri "$hub/config"
    if (!$config.enrollmentEnabled) { throw 'This hub has not enabled app-managed server registration.' }
    if ($request.installWazuh -and !$config.wazuhEnabled) { throw 'Connect the Wazuh Manager to this hub before installing its agent.' }
    $directory = $env:FLEET_SETUP_DIR
    if (!$directory) { $directory = Join-Path $PSScriptRoot '.fleet-servers' }
    $directory = [IO.Path]::GetFullPath($directory)
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $item = Join-Path $directory "host-$id.json"
    $lock = [IO.File]::Open((Join-Path $directory "host-$id.lock"), 'OpenOrCreate', 'ReadWrite', 'None')
    if ([IO.File]::Exists($item)) {
        $previous = [IO.File]::ReadAllText($item) | ConvertFrom-Json
        if ($previous.ssh_host -ne $target) { throw 'This server ID is registered to a different SSH destination.' }
    }
    $current = @(Invoke-RestMethod -UseBasicParsing -TimeoutSec 12 -Uri "$hub/servers") | Where-Object { $_.id -eq $id } | Select-Object -First 1
    if ($current -and !$previous -and $request.existingServer -ne $true) { throw 'This server ID already exists. Choose Set up selected server to use it.' }
    if ($current.ssh_host -and $current.ssh_host -ne $target) { throw 'The hub already knows this server ID at a different SSH destination.' }
    $ssh = (Get-Command ssh.exe -ErrorAction Stop).Source
    $sshOptions = @('-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=7', '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=3')
    $preflight = Invoke-Remote 'date -u +%s'
    $epoch = [regex]::Match($preflight.output, '\d{9,12}$')
    if (!$preflight.ok -or !$epoch.Success) { throw "Could not verify the server over SSH at $target. $($preflight.output)" }
    if (!(Invoke-Remote 'sudo -n true').ok) {
        throw "Administrator access is required on $target. Ask the server administrator to authorize non-interactive sudo for this account or choose an authorized SSH account, then retry setup."
    }
    if ([Math]::Abs([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [long]$epoch.Value) -gt 60) { throw 'The server clock differs from the hub. Synchronize it before installing the agents.' }
    $metricsPort = Get-Port $env:FLEET_PROMETHEUS_PORT 19090
    $logsPort = Get-Port $env:FLEET_LOKI_PORT 13100

    if (![IO.File]::Exists($item)) {
        $record = [ordered]@{ id=$id; name=$name; group='Managed servers'; region='SSH relay'; kind='linux'; ssh_host=$target }
        $temporary = "$item.$PID.tmp"
        try {
            [IO.File]::WriteAllText($temporary, ($record | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
            [IO.File]::Move($temporary, $item)
        } finally {
            if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
        }
    }
    $result.registered = $true
    $result.alloy = 'failed'
    Ensure-Relay "curl -fsS --max-time 3 http://127.0.0.1:$metricsPort/-/ready >/dev/null && curl -fsS --max-time 3 http://127.0.0.1:$logsPort/ready >/dev/null"
    $installationTime = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Install-Agent 'install-alloy-agent.sh' "$id $metricsPort $logsPort"
    $result.alloy = 'active'
    if ($request.installWazuh) {
        $result.wazuh = 'failed'
        Ensure-Relay 'ss -H -ltn | grep -q 127.0.0.1:1514 && ss -H -ltn | grep -q 127.0.0.1:1515' -wazuh
        Install-Agent 'install-wazuh-agent.sh' "127.0.0.1 $id"
        $result.wazuh = 'active'
    }
    for ($attempt = 0; $attempt -lt 12; $attempt++) {
        $reading = @(Invoke-RestMethod -UseBasicParsing -TimeoutSec 12 -Uri "$hub/servers") | Where-Object {
            $_.id -eq $id -and $_.online -and $_.last_sample -ge ($installationTime - 2)
        }
        if ($reading) { $result.reporting = $true; break }
        Start-Sleep -Seconds 3
    }
    $result.message = if ($result.reporting) {'Alloy is reporting live samples.'} else {'Agent setup finished. Waiting for the first live sample.'}
} catch {
    $result.message = $_.Exception.Message
} finally {
    if ($lock) { $lock.Dispose() }
}
$result | ConvertTo-Json -Compress
