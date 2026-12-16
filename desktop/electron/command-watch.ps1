# Private JSON pipe to Electron. Only newly started shells in the user's session
# are candidates. Never evaluate command text or accept a PID from the UI.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$shells = @('powershell','pwsh','cmd','wscript','cscript','mshta','bash')
$known = @{}
$pending = @{}
$baseline = $true

function Read-CommandStarts {
    $next = @{}
    $script:pending.Clear()
    $rows = [Collections.Generic.List[object]]::new()
    foreach ($process in @(Get-Process -Name $shells -ErrorAction SilentlyContinue)) {
        try {
            if ($process.Id -eq $PID -or $process.SessionId -ne $session -or !$process.StartTime) { continue }
            $ticks = $process.StartTime.ToUniversalTime().Ticks
            $key = "$($process.Id)-$ticks"
            # Windows can list a new PID before CIM exposes its command line.
            # Retry incomplete metadata twice, always keyed by PID and start time.
            $attempts = [int]$script:known[$key]
            $next[$key] = 3
            if ($script:baseline -or $attempts -ge 3) { continue }
            $info = Get-CimInstance Win32_Process -Filter "ProcessId=$($process.Id)" -OperationTimeoutSec 3
            if (!$info -or !$info.CommandLine -or !$info.ExecutablePath -or $process.HasExited) {
                $next[$key] = $attempts + 1
                continue
            }
            if ((Invoke-CimMethod -InputObject $info -MethodName GetOwnerSid -OperationTimeoutSec 3).Sid -ne $owner) { continue }
            $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($info.ParentProcessId)" -OperationTimeoutSec 3
            $token = [Guid]::NewGuid().ToString()
            $script:pending[$token] = @{ id = $process.Id; ticks = $ticks; exe = $info.ExecutablePath; cmd = $info.CommandLine }
            $rows.Add(@{
                token = $token; pid = $process.Id; name = $info.Name; exe = $info.ExecutablePath
                cmd = $info.CommandLine; parent = $parent.ExecutablePath; parentPid = $info.ParentProcessId
                created = [DateTimeOffset]::new($process.StartTime).ToUnixTimeMilliseconds()
            })
        } catch {
            if (!$process.HasExited) { throw }
        } finally { $process.Dispose() }
    }
    $script:known = $next
    $script:baseline = $false
    return @{ rows = $rows.ToArray() }
}

function Stop-MatchedShell([string] $token) {
    $match = $script:pending[$token]
    if (!$match) { return 'expired' }
    $script:pending.Remove($token)
    $process = $null
    try {
        $process = [Diagnostics.Process]::GetProcessById($match.id)
        # Pin the handle before checking identity to guard against PID reuse.
        $null = $process.Handle
        if ($process.HasExited -or $process.StartTime.ToUniversalTime().Ticks -ne $match.ticks -or
            $process.SessionId -ne $session) { return 'expired' }
        $info = Get-CimInstance Win32_Process -Filter "ProcessId=$($match.id)" -OperationTimeoutSec 3
        if (!$info -or $info.ExecutablePath -cne $match.exe -or $info.CommandLine -cne $match.cmd -or
            (Invoke-CimMethod -InputObject $info -MethodName GetOwnerSid -OperationTimeoutSec 3).Sid -ne $owner) { return 'expired' }
        if ($process.HasExited) { return 'expired' }
        $process.Kill()
        if ($process.WaitForExit(1000)) { return 'stopped' }
        return 'failed'
    } catch [ArgumentException] { return 'expired' }
    catch { return 'failed' }
    finally { if ($process) { $process.Dispose() } }
}

while ($null -ne ($line = [Console]::ReadLine())) {
    $request = $line | ConvertFrom-Json
    try {
        $data = switch ($request.command) {
            'scan' { Read-CommandStarts }
            'stop-match' { Stop-MatchedShell $request.args.token }
            default { throw 'Unknown command watcher operation' }
        }
        $reply = @{ id = $request.id; data = $data }
    } catch { $reply = @{ id = $request.id; error = $_.Exception.Message } }
    [Console]::WriteLine((ConvertTo-Json -InputObject $reply -Depth 5 -Compress))
}
