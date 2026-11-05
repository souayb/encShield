# pid -> name/exe map for joining netstat rows. CIM, not Get-Process .Path,
# which can take minutes when endpoint protection inspects every handle.
$result = @(Get-CimInstance Win32_Process -Property ProcessId,Name,ExecutablePath | ForEach-Object {
  [pscustomobject]@{ pid = [int]$_.ProcessId; name = [string]$_.Name; exePath = if ($_.ExecutablePath) { [string]$_.ExecutablePath } else { $null } }
})
ConvertTo-Json -InputObject $result -Compress
