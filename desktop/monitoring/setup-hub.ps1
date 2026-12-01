param([ValidateRange(1, 65535)][int] $HubPort = 18080)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$result = [ordered]@{ ready=$false; message=''; detail='' }
# The shared app launcher sends JSON on stdin. This operation uses the local configuration.
if ([Console]::IsInputRedirected) { $null = [Console]::In.ReadToEnd() }
$lock = $null
$engine = 'npipe:////./pipe/docker_engine'
$project = 'encshield-fleet'
$configUrl = "http://127.0.0.1:$HubPort/api/config"

function Test-Hub {
    try {
        $config = Invoke-RestMethod -UseBasicParsing -Uri $configUrl -TimeoutSec 3 -MaximumRedirection 0
        return $config.enrollmentEnabled -eq $true
    } catch {
        return $false
    }
}

function Test-HubPort {
    $client = [Net.Sockets.TcpClient]::new()
    try {
        return $client.ConnectAsync('127.0.0.1', $HubPort).Wait(500) -and $client.Connected
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Invoke-Docker([string[]] $Arguments) {
    # Windows PowerShell writes native stderr to the error stream, including normal build progress.
    $ErrorActionPreference = 'Continue'
    $output = & $docker --host $engine @Arguments 2>&1 | ForEach-Object { "$_" }
    return @{ code=$LASTEXITCODE; output=($output -join [Environment]::NewLine) }
}

function Get-ManagedInventoryMounts {
    $containers = Invoke-Docker @('ps', '--all', '--quiet', '--filter', "label=com.docker.compose.project=$project", '--filter', 'label=com.docker.compose.service=ui')
    if ($containers.code -ne 0 -or !$containers.output.Trim()) { return }
    $container = ($containers.output -split '\s+')[0]
    $mounts = Invoke-Docker @('inspect', '--format', '{{json .Mounts}}', $container)
    if ($mounts.code -eq 0) {
        ($mounts.output | ConvertFrom-Json) | Where-Object Type -eq 'bind'
    }
}

try {
    if (Test-Hub) {
        $result.ready = $true
        $result.message = "Fleet Monitor is ready on this PC at 127.0.0.1:$HubPort."
        return
    }
    if (Test-HubPort) {
        throw "Port $HubPort is in use. Check which service owns the port or choose another Fleet API port in Connection settings."
    }

    $docker = (Get-Command docker.exe -ErrorAction SilentlyContinue).Source
    $dockerDesktop = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (!$docker) {
        $bundledCli = Join-Path $env:ProgramFiles 'Docker\Docker\resources\bin\docker.exe'
        if (Test-Path -LiteralPath $bundledCli -PathType Leaf) { $docker = $bundledCli }
        else { throw 'Install Docker Desktop for Windows with Linux containers, then try Set up local hub again.' }
    }
    $engineStatus = Invoke-Docker @('info', '--format', '{{.OSType}}')
    if ($engineStatus.code -ne 0 -and (Test-Path -LiteralPath $dockerDesktop -PathType Leaf) -and !(Get-Process -Name 'Docker Desktop' -ErrorAction SilentlyContinue)) {
        Start-Process -FilePath $dockerDesktop -WindowStyle Hidden
        $deadline = [DateTime]::UtcNow.AddSeconds(90)
        do {
            Start-Sleep -Seconds 3
            $engineStatus = Invoke-Docker @('info', '--format', '{{.OSType}}')
        } while ($engineStatus.code -ne 0 -and [DateTime]::UtcNow -lt $deadline)
    }
    if ($engineStatus.code -ne 0) {
        $result.detail = $engineStatus.output
        throw 'Docker Desktop is unavailable. Open it, complete any setup prompts, and check that your Windows account can use Docker.'
    }
    if ($engineStatus.output.Trim() -ne 'linux') {
        throw 'Switch Docker Desktop to Linux containers, then try again.'
    }
    $compose = Invoke-Docker @('compose', 'version')
    if ($compose.code -ne 0) {
        $result.detail = $compose.output
        throw 'Docker Compose is unavailable. Update Docker Desktop to enable the Compose plugin.'
    }

    $dataDirectory = if ($env:FLEET_HUB_DATA_DIR) { $env:FLEET_HUB_DATA_DIR } else { Join-Path $env:LOCALAPPDATA 'encShield\Fleet' }
    $dataDirectory = [IO.Directory]::CreateDirectory($dataDirectory).FullName
    try {
        $lock = [IO.File]::Open((Join-Path $dataDirectory 'setup.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    } catch [IO.IOException] {
        throw 'Another Fleet hub setup is running. Wait for it to finish, then refresh.'
    }
    if (Test-Hub) {
        $result.ready = $true
        $result.message = "Fleet Monitor is ready on this PC at 127.0.0.1:$HubPort."
        return
    }

    $mounts = @(Get-ManagedInventoryMounts)
    $mountedInventory = ($mounts | Where-Object Destination -eq '/app/servers.json' | Select-Object -First 1).Source
    $mountedRegistrations = ($mounts | Where-Object Destination -eq '/app/registered-servers' | Select-Object -First 1).Source
    $sourceInventory = Join-Path $PSScriptRoot 'servers.json'
    if (!$env:FLEET_SERVERS_FILE) {
        if ([IO.File]::Exists($mountedInventory)) {
            $env:FLEET_SERVERS_FILE = $mountedInventory
        } elseif ([IO.File]::Exists($sourceInventory)) {
            $env:FLEET_SERVERS_FILE = $sourceInventory
        } else {
            $env:FLEET_SERVERS_FILE = Join-Path $dataDirectory 'servers.json'
            if (![IO.File]::Exists($env:FLEET_SERVERS_FILE)) {
                [IO.File]::WriteAllText($env:FLEET_SERVERS_FILE, '[]', [Text.UTF8Encoding]::new($false))
            }
        }
    }
    if (!$env:FLEET_SETUP_DIR) {
        $sourceRegistrations = Join-Path $PSScriptRoot '.fleet-servers'
        $env:FLEET_SETUP_DIR = if ([IO.Directory]::Exists($mountedRegistrations)) {
            $mountedRegistrations
        } elseif ([IO.Directory]::Exists($sourceRegistrations)) {
            $sourceRegistrations
        } else {
            Join-Path $dataDirectory 'registrations'
        }
    }
    $env:FLEET_SETUP_DIR = [IO.Directory]::CreateDirectory($env:FLEET_SETUP_DIR).FullName
    $env:FLEET_SERVERS_FILE = (Get-Item -LiteralPath $env:FLEET_SERVERS_FILE).FullName
    if (!$env:FLEET_ALERTS_FILE) {
        $sourceAlerts = Join-Path $PSScriptRoot 'alerts.yml'
        $env:FLEET_ALERTS_FILE = if ([IO.File]::Exists($sourceAlerts)) { $sourceAlerts } else { Join-Path $PSScriptRoot 'alerts.default.yml' }
    }
    $env:FLEET_API_PORT = "$HubPort"
    $env:COMPOSE_DISABLE_ENV_FILE = '1'

    $manifest = Join-Path $PSScriptRoot 'compose.yaml'
    $composeArgs = @('compose', '--ansi', 'never', '--project-name', $project, '--file', $manifest)
    $builtInAlerts = Join-Path $PSScriptRoot 'alerts.default.yml'
    if ((Get-FileHash -LiteralPath $env:FLEET_ALERTS_FILE).Hash -eq (Get-FileHash -LiteralPath $builtInAlerts).Hash) {
        $composeArgs += @('--file', (Join-Path $PSScriptRoot 'compose.alerts.yaml'))
    }
    $buildMode = '--build'
    if ($env:FLEET_BUILD_CA_FILE) {
        $ca = Get-Item -LiteralPath $env:FLEET_BUILD_CA_FILE
        $built = Invoke-Docker @('build', '--tag', "$project-ui", '--secret', "id=fleet-build-ca,src=$($ca.FullName)", (Join-Path $PSScriptRoot 'hub'))
        if ($built.code -ne 0) {
            $result.detail = $built.output
            throw 'Fleet Monitor could not build its API image. Check the trusted build certificate and Docker network in Technical details.'
        }
        $buildMode = '--no-build'
    }
    $started = Invoke-Docker ($composeArgs + @('up', '--detach', $buildMode, 'ui'))
    if ($started.code -ne 0) {
        $result.detail = $started.output
        throw 'Fleet Monitor could not start. Check Docker Desktop, image downloads, and port conflicts in Technical details.'
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    do {
        if (Test-Hub) { $result.ready = $true; break }
        Start-Sleep -Seconds 2
    } while ([DateTime]::UtcNow -lt $deadline)
    if (!$result.ready) {
        $status = Invoke-Docker ($composeArgs + @('ps', '--all'))
        $logs = Invoke-Docker ($composeArgs + @('logs', '--no-color', '--tail', '15'))
        $result.detail = "$($status.output)" + [Environment]::NewLine + "$($logs.output)"
        throw "The Fleet containers started, but the registration API on 127.0.0.1:$HubPort did not become ready."
    }
    $result.message = 'Fleet Monitor is ready. You can add a server or install its agents.'
} catch {
    $result.message = $_.Exception.Message
} finally {
    if ($lock) { $lock.Dispose() }
    $result.detail = $result.detail -replace '\x1b\[[0-?]*[ -/]*[@-~]', '' -replace '://[^/\s@]+@', '://[redacted]@'
    if ($result.detail.Length -gt 4000) { $result.detail = $result.detail.Substring($result.detail.Length - 4000) }
    $result | ConvertTo-Json -Compress
}
