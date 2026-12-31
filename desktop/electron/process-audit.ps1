# Read-only Windows scan for Electron when the native helper cannot start.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

# Compare two rounds so processes starting or exiting between queries do not
# appear as persistent differences. Avoid Get-Process .Path for protected PIDs.
$firstCim = @(Get-CimInstance Win32_Process -Property ProcessId -OperationTimeoutSec 8 |
    ForEach-Object { $_.ProcessId })
$firstList = @(Get-Process | ForEach-Object { $_.Id })

$details = @(Get-CimInstance Win32_Process -OperationTimeoutSec 8 -Property ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate |
    ForEach-Object {
        [pscustomobject]@{
            pid = $_.ProcessId
            parentPid = $_.ParentProcessId
            name = $_.Name
            exePath = $_.ExecutablePath
            startedMs = if ($_.CreationDate) { ([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds() } else { 0 }
            # Only pass shell arguments to the local rule matcher.
            shell = if ($_.Name -match '^(powershell|pwsh|cmd|bash|wscript|cscript|mshta)\.exe$') { [string]$_.CommandLine } else { $null }
        }
    })
$list = @(Get-Process | ForEach-Object { [pscustomobject]@{ pid = $_.Id; name = $_.ProcessName } })
ConvertTo-Json -Compress -Depth 4 -InputObject @{
    firstCim = $firstCim
    firstList = $firstList
    details = $details
    list = $list
}
