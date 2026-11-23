param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9_.:-]*$')]
    [string] $AgentHost,
    [ValidateRange(1, 65535)]
    [int] $PrometheusPort = 19090,
    [ValidateRange(1, 65535)]
    [int] $LokiPort = 13100
)

$ssh = (Get-Command ssh -ErrorAction Stop).Source
$options = @(
    '-N', '-T',
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=6',
    '-o', 'StrictHostKeyChecking=yes',
    '-o', 'ExitOnForwardFailure=yes',
    '-o', 'ServerAliveInterval=15',
    '-o', 'ServerAliveCountMax=3',
    '-R', "127.0.0.1:${PrometheusPort}:127.0.0.1:${PrometheusPort}",
    '-R', "127.0.0.1:${LokiPort}:127.0.0.1:${LokiPort}",
    $AgentHost
)

while ($true) {
    & $ssh @options
    Write-Output ("Relay to {0} closed (SSH exit {1}). Retrying in 10 seconds." -f $AgentHost, $LASTEXITCODE)
    Start-Sleep -Seconds 10
}
