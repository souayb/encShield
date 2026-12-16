# Removes the FaceLock login task and stops the monitor. Keeps code, models and owner.npy.
# Add -RemoveFaceData to also delete your enrolled face (owner.npy).
param([switch]$RemoveFaceData)
$root = $PSScriptRoot
Stop-ScheduledTask -TaskName 'FaceLock' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'FaceLock' -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" |
  Where-Object { $_.CommandLine -like '*facelock.py*run*' } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
if ($RemoveFaceData) { Remove-Item "$root\owner.npy", "$root\training.json" -ErrorAction SilentlyContinue; Write-Host "Legacy owner data and training weights removed." }
Write-Host "FaceLock removed from login and stopped."
