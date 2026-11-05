# Running copies of $env:ENC_PATH with their command line and parent process.
$target = $env:ENC_PATH
$all = @(Get-CimInstance Win32_Process)
$byId = @{}
foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }
$result = @($all | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -ieq $target } | ForEach-Object {
  $parent = $byId[[int]$_.ParentProcessId]
  [pscustomobject]@{
    pid = [int]$_.ProcessId
    commandLine = [string]$_.CommandLine
    startedAtMs = if ($_.CreationDate) { [long](([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds()) } else { 0 }
    parentPid = [int]$_.ParentProcessId
    parentName = if ($parent) { [string]$parent.Name } else { $null }
    parentExe = if ($parent) { [string]$parent.ExecutablePath } else { $null }
  }
})
ConvertTo-Json -InputObject $result -Depth 3 -Compress
