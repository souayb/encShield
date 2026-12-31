param([ValidateRange(1, 65535)][int] $HubPort = 18080)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$checks = [Collections.Generic.List[object]]::new()
$result = [ordered]@{ id=''; registered=$false; alloy='pending'; wazuh='skipped'; reporting=$false; message=''; checks=$checks }
$lock = $null
$hub = "http://127.0.0.1:$HubPort/api"

function Add-Check([string] $step, [string] $status, [string] $message, [string] $detail = '') {
    $detail = $detail -replace '\x1b\[[0-?]*[ -/]*[@-~]', '' -replace '[\x00-\x08\x0b-\x1f\x7f]', ''
    $detail = $detail -replace '://[^/\s@]+@', '://[redacted]@'
    if ($detail.Length -gt 900) { $detail = $detail.Substring($detail.Length - 900).TrimStart() }
    $checks.Add([ordered]@{ step=$step; status=$status; message=$message; detail=$detail.Trim() })
}

function Stop-Setup([string] $step, [string] $message, [string] $detail = '') {
    Add-Check $step 'failed' $message $detail
    throw $message
}

function Get-HubConfig([string] $query = '') {
    Invoke-RestMethod -UseBasicParsing -TimeoutSec 6 -Uri "$hub/config$query"
}

function Get-Overview {
    # Windows PowerShell can pass the REST array as one object to Where-Object.
    $servers = Invoke-RestMethod -UseBasicParsing -TimeoutSec 12 -Uri "$hub/servers"
    return $servers
}

function Get-Port([string] $value, [int] $fallback) {
    if (!$value) { return $fallback }
    if ($value -notmatch '^\d{1,5}$' -or [int]$value -lt 1 -or [int]$value -gt 65535) { throw 'A configured receiver port is invalid.' }
    return [int]$value
}

function Find-RegistrationDirectory {
    $default = Join-Path $PSScriptRoot '.fleet-servers'
    if (!(Test-Path -LiteralPath $default -PathType Container)) {
        $default = Join-Path $env:LOCALAPPDATA 'encShield\Fleet\registrations'
    }
    $docker = (Get-Command docker.exe -ErrorAction SilentlyContinue).Source
    if (!$docker) { return $default }
    $localEngine = 'npipe:////./pipe/docker_engine'
    $containers = & $docker --host $localEngine ps --filter 'label=com.docker.compose.service=ui' --format '{{.ID}} {{.Ports}}' 2>$null
    foreach ($container in $containers) {
        if ($container -match "^([a-f0-9]+) .*127\.0\.0\.1:$HubPort->8080/tcp") {
            $containerId = $Matches[1]
            $mounts = & $docker --host $localEngine inspect --format '{{json .Mounts}}' $containerId 2>$null
            if ($LASTEXITCODE -eq 0 -and $mounts) {
                $mount = ($mounts | ConvertFrom-Json) | Where-Object Destination -eq '/app/registered-servers' | Select-Object -First 1
                if ($mount.Source -and (Test-Path -LiteralPath $mount.Source -PathType Container)) { return $mount.Source }
            }
        }
    }
    return $default
}

function Test-RegistrationDirectory([string] $folder) {
    if (!$folder) { $folder = $env:FLEET_SETUP_DIR }
    if (!$folder) { $folder = Find-RegistrationDirectory }
    if (![IO.Path]::IsPathRooted($folder) -or !(Test-Path -LiteralPath $folder -PathType Container)) {
        throw "Choose the existing Windows registration folder mounted by Fleet Monitor. Looked in $folder"
    }
    $folder = (Get-Item -LiteralPath $folder).FullName
    $nonce = [Guid]::NewGuid().ToString('N')
    $marker = Join-Path $folder "probe-$nonce"
    try {
        [IO.File]::WriteAllText($marker, '')
        $probe = Get-HubConfig "?registration_probe=$nonce"
        if ($null -eq $probe.registrationVisible) {
            throw 'Update and restart the Fleet Monitor hub to enable registration checks.'
        }
        if (!$probe.registrationVisible) {
            throw "The hub cannot see the registration folder $folder. Choose the Windows path mounted as /app/registered-servers in Docker."
        }
    } finally {
        if ([IO.File]::Exists($marker)) { [IO.File]::Delete($marker) }
    }
    return $folder
}

function Write-Registration([string] $json) {
    $temporary = "$item.$PID.tmp"
    try {
        [IO.File]::WriteAllText($temporary, $json, [Text.UTF8Encoding]::new($false))
        if ([IO.File]::Exists($item)) {
            [IO.File]::Replace($temporary, $item, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [IO.File]::Move($temporary, $item)
        }
    } finally {
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

function Get-RegisteredServer {
    (Get-HubConfig "?server_id=$id").registeredServer
}

function Save-Registration {
    $item = Join-Path $directory "host-$id.json"
    $script:lock = [IO.File]::Open((Join-Path $directory "host-$id.lock"), 'OpenOrCreate', 'ReadWrite', 'None')
    $current = Get-RegisteredServer
    if ($current -and $request.existingServer -ne $true) {
        Stop-Setup 'Save server' 'That server ID is already in use. Select the existing server to edit it or choose a different ID.'
    }
    $oldJson = if ([IO.File]::Exists($item)) { [IO.File]::ReadAllText($item) }
    $previous = if ($oldJson) { $oldJson | ConvertFrom-Json }
    $agentHost = $previous.agent_host
    if (!$agentHost -and $current.ssh_host -and (!$previous -or !$previous.PSObject.Properties['agent_host'])) {
        $reading = Get-Overview | Where-Object id -eq $id
        if ($reading.last_sample -or $reading.telemetry_available -eq $false) {
            $agentHost = ($current.ssh_host -split '@', 2)[-1]
        }
    }
    if ($agentHost -and $agentHost -ne ($target -split '@', 2)[1]) {
        Stop-Setup 'Agent identity' "This server ID was enrolled on $agentHost. Use a new server ID for a different host."
    }
    $record = [ordered]@{
        id=$id; name=$name
        group=if ($current.group) { $current.group } else { 'Managed servers' }
        region=if ($current.region) { $current.region } else { 'SSH relay' }
        kind=if ($current.kind) { $current.kind } else { 'linux' }
        ssh_host=$target; agent_host=$agentHost
    }
    if ($previous.wazuh_agent_name) { $record.wazuh_agent_name = $previous.wazuh_agent_name }
    Write-Registration ($record | ConvertTo-Json -Compress)
    $confirmed = $false
    try {
        for ($attempt = 0; $attempt -lt 7; $attempt++) {
            $saved = Get-RegisteredServer
            if ($saved.name -ceq $name -and $saved.ssh_host -ceq $target) { $confirmed = $true; break }
            Start-Sleep -Milliseconds 600
        }
        if (!$confirmed) {
            Stop-Setup 'Save server' 'The hub did not load the new details. Check the hub logs for registration errors.'
        }
    } finally {
        if (!$confirmed) {
            if ($oldJson) { Write-Registration $oldJson } else { [IO.File]::Delete($item) }
        }
    }
    $result.registered = $true
    Add-Check 'Save server' 'passed' 'The hub loaded the saved server details.'
    return $record
}

function Invoke-Remote([string] $command, [string] $script = '') {
    $ErrorActionPreference = 'Continue'
    $lines = if ($script) {
        $script -replace '\r', '' | & $ssh @sshOptions $target $command 2>&1
    } else {
        & $ssh @sshOptions '-n' $target $command 2>&1
    }
    $ok = $LASTEXITCODE -eq 0
    $output = @($lines | ForEach-Object {
        if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message }
        else { [string]$_ }
    }) -join [Environment]::NewLine
    return [pscustomobject]@{ ok=$ok; output=$output.Trim() }
}

function Get-SshFailure([string] $detail) {
    switch -Regex ($detail) {
        'REMOTE HOST IDENTIFICATION HAS CHANGED' { return 'The SSH host key changed. Verify its fingerprint with the server administrator before updating Windows known_hosts.' }
        'Host key verification failed|host key is known' { return 'Windows needs to trust the SSH host key. Verify its fingerprint and connect once from a Windows terminal.' }
        'Permission denied|authentication failed|Too many authentication failures' { return 'SSH reached the server, but it rejected the login. Check the username and which Windows SSH key this account is authorized to use.' }
        'Could not resolve hostname|Name or service not known' { return 'Windows could not resolve the server name. Check the SSH destination or use its IP address.' }
        'Connection refused' { return 'The server refused the SSH connection. Check that sshd is running and accepts connections on its SSH port.' }
        'timed out|No route to host|Network is unreachable' { return 'The Windows hub could not reach the server over SSH. Check the address, network route, VPN, and firewall.' }
        default { return 'The SSH session could not run a command on the server. Open the technical details for the SSH response.' }
    }
}

function Test-Receivers {
    $ready = $true
    $receivers = @(
        @{ name='Prometheus'; port=$metricsPort; path='/-/ready' }
        @{ name='Loki'; port=$logsPort; path='/ready' }
    )
    foreach ($receiver in $receivers) {
        $address = "http://127.0.0.1:$($receiver.port)$($receiver.path)"
        try {
            Invoke-WebRequest -UseBasicParsing -TimeoutSec 4 -Uri $address | Out-Null
            Add-Check $receiver.name 'passed' "The local receiver is ready on port $($receiver.port)."
        } catch {
            Add-Check $receiver.name 'failed' "The local receiver is unavailable on port $($receiver.port). Check its Docker service and published port." $_.Exception.Message
            $ready = $false
        }
    }
    return $ready
}

function Ensure-Relay([string] $probe, [string] $agent, [switch] $wazuh) {
    $step = "$agent SSH relay"
    if ((Invoke-Remote $probe).ok) {
        Add-Check $step 'passed' 'The server can reach the existing relay.'
        return
    }
    $execution = (Get-Process -Id $PID).Path
    $relay = '"' + (Join-Path $PSScriptRoot 'start-relay.ps1') + '"'
    $relayArgs = @('-NoProfile', '-NonInteractive', '-File', $relay, '-AgentHost', $target)
    if ($wazuh) { $relayArgs += '-WazuhOnly' }
    else { $relayArgs += @('-PrometheusPort', $metricsPort, '-LokiPort', $logsPort) }
    $relayError = Join-Path $directory "$id-$agent-relay-error.log"
    $processArguments = @{
        FilePath=$execution; ArgumentList=$relayArgs; WindowStyle='Hidden'; PassThru=$true
        RedirectStandardOutput=(Join-Path $directory "$id-$agent-relay.log"); RedirectStandardError=$relayError
    }
    try { $relayProcess = Start-Process @processArguments }
    catch { Stop-Setup $step 'Windows could not start the SSH relay. Check the technical details.' $_.Exception.Message }
    $ready = $false
    try {
        for ($attempt = 0; $attempt -lt 5; $attempt++) {
            $remote = Invoke-Remote $probe
            if ($remote.ok) {
                $ready = $true
                Add-Check $step 'passed' 'The server can reach the new relay.'
                return
            }
            if ($relayProcess.HasExited) { break }
            Start-Sleep -Seconds 2
        }
        $relayLog = Get-Content -LiteralPath $relayError -Tail 4 -ErrorAction SilentlyContinue | Out-String
        Stop-Setup $step 'The server cannot reach the SSH relay. Check reverse forwarding, occupied ports, and the local receivers.' ($relayLog + $remote.output)
    } finally {
        if (!$ready -and !$relayProcess.HasExited) { Stop-Process -Id $relayProcess.Id -ErrorAction SilentlyContinue }
    }
}

function Invoke-AgentScript([string] $file, [string] $arguments) {
    $scriptText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $file))
    Invoke-Remote "tr -d '\r' | timeout 180 sudo -n sh -s -- $arguments" $scriptText
}

function Install-Agent([string] $agent, [string] $file, [string] $arguments) {
    $response = Invoke-AgentScript $file $arguments
    if (!$response.ok) {
        Stop-Setup "$agent installation" "$agent setup failed on the server. Review the command output before retrying." $response.output
    }
    Add-Check "$agent installation" 'passed' "$agent is active on the server." $response.output
}

function Confirm-Alloy {
    $response = Invoke-AgentScript 'install-alloy-agent.sh' "$id $metricsPort $logsPort verify"
    if ($response.ok) {
        $result.alloy = 'active'
        Add-Check 'Alloy configuration' 'passed' "Verified Alloy is active and configured to report as $id." $response.output
        return $true
    }
    $result.alloy = 'failed'
    Add-Check 'Alloy configuration' 'warning' "Alloy could not be verified for $id. Review the agent details." $response.output
    return $false
}

function Set-SampleStatus($reading) {
    if (!$reading) {
        Add-Check 'Live samples' 'warning' 'This server ID does not appear in the Fleet hub inventory.'
        return
    }
    if ($reading.telemetry_available -eq $false) {
        Add-Check 'Live samples' 'failed' 'The hub could not query its metrics receiver. Check Prometheus in the hub.'
        return
    }
    if ($reading.online) {
        $result.reporting = $true
        $age = [Math]::Max(0, [Math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $reading.last_sample))
        Add-Check 'Live samples' 'passed' "The hub received a sample $age seconds ago."
    } else {
        Add-Check 'Live samples' 'warning' 'The hub has no fresh samples for this server ID. Check the Alloy service and the SSH relay.'
    }
}

function Invoke-Setup {
    $request = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $action = if ($request.action) { [string]$request.action } else { 'install' }
    $id = ([string]$request.id).Trim()
    $name = ([string]$request.name).Trim()
    $target = ([string]$request.sshHost).Trim()
    if ($action -cnotin 'save','diagnose','install') { throw 'Choose a valid server setup action.' }
    if ($id -cnotmatch '^[a-z0-9][a-z0-9-]{0,62}$') { throw 'Server ID must use lowercase letters, digits, or hyphens.' }
    if (!$name -or $name.Length -gt 80 -or $name -match '[\x00-\x1f\x7f]') { throw 'Enter a server name up to 80 characters.' }
    if ($target -notmatch '^[a-z0-9_][a-z0-9_.-]{0,31}@[a-z0-9][a-z0-9.-]{0,252}$') { throw 'Enter an SSH destination in the form user@server.' }
    if ($request.installWazuh -isnot [bool] -or $request.existingServer -isnot [bool]) { throw 'Invalid server setup request.' }
    $result.id = $id

    try {
        $config = Get-HubConfig
        if ($null -eq $config.enrollmentEnabled) { throw 'The service on this port did not return Fleet Monitor settings.' }
        Add-Check 'Fleet hub' 'passed' "Fleet Monitor responded at 127.0.0.1:$HubPort."
    } catch {
        $message = "The app cannot reach the Fleet Monitor hub at 127.0.0.1:$HubPort. Check the hub service and API port."
        if ($action -ne 'diagnose') { Stop-Setup 'Fleet hub' $message $_.Exception.Message }
        Add-Check 'Fleet hub' 'failed' $message $_.Exception.Message
        $config = $null
    }
    if ($config) {
        try {
            if (!$config.enrollmentEnabled) { throw 'This hub has not enabled app-managed registration. Mount a registration directory and restart the hub.' }
            $directory = Test-RegistrationDirectory (([string]$request.registrationDirectory).Trim())
            Add-Check 'Registration folder' 'passed' 'The hub can read registrations saved by the app.' $directory
        } catch {
            if ($action -ne 'diagnose') { Stop-Setup 'Registration folder' $_.Exception.Message }
            Add-Check 'Registration folder' 'failed' $_.Exception.Message
        }
        if ($action -eq 'diagnose') {
            try {
                $saved = Get-RegisteredServer
                $result.registered = $saved.ssh_host -ceq $target
                if ($saved -and !$result.registered) {
                    Add-Check 'Saved SSH destination' 'warning' 'The hub has a different SSH destination for this server ID.'
                }
            } catch {
                Add-Check 'Saved SSH destination' 'warning' 'The hub could not verify the saved server identity.' $_.Exception.Message
            }
        }
    }
    if ($action -ne 'diagnose') {
        try { $record = Save-Registration }
        catch {
            if ($checks.Count -eq 0 -or $checks[$checks.Count - 1].status -ne 'failed') {
                Stop-Setup 'Save server' 'Could not save this server. Check folder permissions or wait for another setup to finish.' $_.Exception.Message
            }
            throw
        }
        if ($action -eq 'save') { $result.message = 'Server details saved.'; return }
        if ($request.installWazuh -and !$config.wazuhEnabled) {
            Stop-Setup 'Wazuh' 'Connect Wazuh Manager to this hub before installing its agent.'
        }
        $hostName = ($target -split '@', 2)[1]
    }
    $metricsPort = Get-Port $env:FLEET_PROMETHEUS_PORT 19090
    $logsPort = Get-Port $env:FLEET_LOKI_PORT 13100
    $receiversReady = Test-Receivers
    $ssh = (Get-Command ssh.exe -ErrorAction SilentlyContinue).Source
    if (!$ssh) { Stop-Setup 'Windows OpenSSH' 'Install the OpenSSH Client optional feature on Windows to connect to the server.' }
    $sshOptions = @('-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=7', '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=3')
    $preflight = Invoke-Remote 'date -u +%s'
    $epoch = [regex]::Match($preflight.output, '(?m)^\d{9,12}\s*$')
    if (!$preflight.ok -or !$epoch.Success) { Stop-Setup 'SSH connection' (Get-SshFailure $preflight.output) $preflight.output }
    Add-Check 'SSH connection' 'passed' "Windows authenticated to $target using a trusted host key."

    $sudo = Invoke-Remote 'sudo -n true'
    if ($sudo.ok) { Add-Check 'Administrator access' 'passed' 'The SSH account can run sudo without an interactive prompt.' }
    else { Add-Check 'Administrator access' 'failed' 'Authorize non-interactive sudo for this SSH account before installing agents.' $sudo.output }

    # Read the ID directly. Windows PowerShell can strip quotes from native SSH arguments.
    $os = Invoke-Remote "grep -m 1 '^ID=' /etc/os-release"
    $osId = [regex]::Match($os.output, '(?m)^ID=(?<quote>["'']?)(?<id>[a-z0-9._-]+)\k<quote>[ \t]*\r?$').Groups['id'].Value
    if (!$os.ok -or !$osId) {
        Add-Check 'Server OS' 'failed' 'Could not read the distribution ID from /etc/os-release.' $os.output
    } elseif ($osId -cin 'debian', 'ubuntu') {
        Add-Check 'Server OS' 'passed' "Detected $osId. Automatic agent installation is supported."
    } else {
        Add-Check 'Server OS' 'failed' "Detected $osId. Automatic agent installation requires Debian or Ubuntu." $os.output
    }

    $skew = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [long]$epoch.Value
    if ([Math]::Abs($skew) -le 60) { Add-Check 'Server clock' 'passed' 'The server and hub clocks are within one minute.' }
    else { Add-Check 'Server clock' 'failed' "The server and hub clocks differ by $([Math]::Abs($skew)) seconds. Synchronize the server clock before installing agents." }

    $curl = Invoke-Remote 'command -v curl'
    if (!$curl.ok) { Add-Check 'Server tools' 'failed' 'Install curl on the server to check the SSH relay and download agent packages.' }

    $alloyProbe = "curl -fsS --max-time 3 http://127.0.0.1:$metricsPort/-/ready >/dev/null && curl -fsS --max-time 3 http://127.0.0.1:$logsPort/ready >/dev/null"
    $wazuhProbe = 'ss -H -ltn | grep -q 127.0.0.1:1514 && ss -H -ltn | grep -q 127.0.0.1:1515'
    if ($action -eq 'diagnose') {
        if ($curl.ok) {
            $relay = Invoke-Remote $alloyProbe
            if ($relay.ok) { Add-Check 'Alloy SSH relay' 'passed' 'The server can reach both metrics and log receivers through SSH.' }
            else { Add-Check 'Alloy SSH relay' 'warning' 'The relay is not yet reachable from the server. Agent setup can start it.' $relay.output }
        }
        $agents = @('alloy')
        if ($config.wazuhEnabled) {
            $agents += 'wazuh-agent'
            $relay = Invoke-Remote $wazuhProbe
            if ($relay.ok) { Add-Check 'Wazuh SSH relay' 'passed' 'The Wazuh relay ports are listening on the server.' }
            else { Add-Check 'Wazuh SSH relay' 'warning' 'The Wazuh relay ports are not both listening. Agent setup can start the relay.' $relay.output }
        }
        foreach ($agent in $agents) {
            $service = Invoke-Remote "systemctl is-active $agent"
            if ($service.ok) { Add-Check "$agent service" 'passed' "$agent is active." }
            else { Add-Check "$agent service" 'warning' "$agent is inactive or has not been installed." $service.output }
        }
        $agentVerified = $sudo.ok -and $osId -cin 'debian', 'ubuntu' -and (Confirm-Alloy)
        if ($config -and $result.registered -and $agentVerified) {
            try { Set-SampleStatus (Get-Overview | Where-Object id -eq $id) }
            catch { Add-Check 'Live samples' 'failed' 'The hub could not report live sample status.' $_.Exception.Message }
        } elseif ($config) {
            Add-Check 'Live samples' 'warning' 'Verify the saved SSH destination and Alloy identity before attributing samples to this host.'
        }
        $result.message = if ($checks.status -contains 'failed' -or $checks.status -contains 'warning') {
            'Connection checks finished with issues. Review the steps below.'
        } elseif ($result.reporting) {
            'Alloy is verified and reporting live samples.'
        } else { 'Connection checks finished.' }
        return
    }
    if (!$receiversReady -or $checks.status -contains 'failed') {
        $result.message = ($checks | Where-Object status -eq 'failed' | Select-Object -First 1).message
        return
    }

    $item = Join-Path $directory "host-$id.json"
    $result.alloy = 'failed'
    $installationTime = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Install-Agent 'Alloy' 'install-alloy-agent.sh' "$id $metricsPort $logsPort"
    if (!(Confirm-Alloy)) { Stop-Setup 'Agent verification' 'Alloy setup completed, but verification could not confirm the expected server and receivers.' }
    $record.agent_host = $hostName
    Write-Registration ($record | ConvertTo-Json -Compress)
    Ensure-Relay $alloyProbe 'Alloy'
    if ($request.installWazuh) {
        $result.wazuh = 'failed'
        Ensure-Relay $wazuhProbe 'Wazuh' -wazuh
        Install-Agent 'Wazuh' 'install-wazuh-agent.sh' "127.0.0.1 $id"
        $result.wazuh = 'active'
    }

    $reading = $null
    for ($attempt = 0; $attempt -lt 12; $attempt++) {
        $reading = Get-Overview | Where-Object id -eq $id | Select-Object -First 1
        if (($reading.online -and $reading.last_sample -ge ($installationTime - 2)) -or $reading.telemetry_available -eq $false) { break }
        Start-Sleep -Seconds 3
    }
    if ($reading -and $reading.last_sample -lt ($installationTime - 2)) { $reading.online = $false }
    Set-SampleStatus $reading
    $result.message = if ($result.reporting) {'Alloy is reporting live samples.'} else {'Agent setup finished. Review the live sample check below.'}
}

try {
    Invoke-Setup
} catch {
    $result.message = $_.Exception.Message
    if ($checks.Count -eq 0 -or $checks[$checks.Count - 1].status -ne 'failed') {
        Add-Check 'Server setup' 'failed' $result.message
    }
} finally {
    if ($lock) { $lock.Dispose() }
}
$result | ConvertTo-Json -Depth 5 -Compress
