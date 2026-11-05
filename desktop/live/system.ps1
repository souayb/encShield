# Live-mode (browser dev) counterpart of sysinfo: processes, drives, page file.
# One CIM query: reading Get-Process .Path per process can take minutes on
# machines where endpoint protection inspects every process handle.
$procs = @(Get-CimInstance Win32_Process -Property ProcessId,Name,ExecutablePath,WorkingSetSize,KernelModeTime,UserModeTime | ForEach-Object {
  [pscustomobject]@{
    pid = [int]$_.ProcessId
    name = [string]$_.Name
    cpuSeconds = ([double]$_.KernelModeTime + [double]$_.UserModeTime) / 1e7
    memoryBytes = [long]$_.WorkingSetSize
    exePath = if ($_.ExecutablePath) { [string]$_.ExecutablePath } else { $null }
  }
})
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2 or DriveType=3' | ForEach-Object {
  [pscustomobject]@{
    name = [string]$_.VolumeName
    mountPoint = "$($_.DeviceID)\"
    totalBytes = [long]$_.Size
    availableBytes = [long]$_.FreeSpace
    fileSystem = [string]$_.FileSystem
    isRemovable = ($_.DriveType -eq 2)
  }
})
$swap = @(Get-CimInstance Win32_PageFileUsage)
[pscustomobject]@{
  processes = $procs
  disks = $disks
  swapTotalMb = [long](($swap | Measure-Object AllocatedBaseSize -Sum).Sum)
  swapUsedMb = [long](($swap | Measure-Object CurrentUsage -Sum).Sum)
} | ConvertTo-Json -Depth 3 -Compress
