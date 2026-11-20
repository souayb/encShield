# FaceLock installer: dependencies, models, and a per-user "run at login" scheduled task.
# Usage:  powershell -ExecutionPolicy Bypass -File install.ps1   (no admin rights needed)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$py   = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
$pyw  = "$env:LOCALAPPDATA\Programs\Python\Python312\pythonw.exe"
if (-not (Test-Path $py)) { throw "Python 3.12 not found at $py. Install with: winget install Python.Python.3.12 --scope user" }

Write-Host "Installing Python packages..."
& $py -m pip install --user --quiet --disable-pip-version-check -r "$root\requirements.txt"

$models = @{
  'face_detection_yunet_2023mar.onnx'   = 'https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx'
  'face_recognition_sface_2021dec.onnx' = 'https://github.com/opencv/opencv_zoo/raw/main/models/face_recognition_sface/face_recognition_sface_2021dec.onnx'
}
New-Item -ItemType Directory -Force "$root\models" | Out-Null
foreach ($name in $models.Keys) {
  $dest = Join-Path "$root\models" $name
  if (-not (Test-Path $dest) -or (Get-Item $dest).Length -lt 100KB) {
    Write-Host "Downloading $name..."
    Invoke-WebRequest -Uri $models[$name] -OutFile $dest -UseBasicParsing
  }
}

if (-not (Test-Path "$root\owner.npy") -and -not (Test-Path "$root\people\*\*.npy")) {
  Write-Warning 'Nobody is enrolled yet. Add yourself in Desktop Analyser > FaceLock (Allowed people), then press Start there.'
  return
}

Write-Host "Registering scheduled task 'FaceLock' (runs at your login)..."
$action   = New-ScheduledTaskAction -Execute $pyw -Argument "`"$root\facelock.py`" run" -WorkingDirectory $root
$trigger  = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
            -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName 'FaceLock' -Action $action -Trigger $trigger -Settings $settings `
  -Principal $principal -Description 'Locks the PC when the webcam sees an unknown face.' -Force | Out-Null

Enable-ScheduledTask -TaskName 'FaceLock' | Out-Null   # in case emergency-stop disabled it

# Desktop shortcut to the emergency stop
$lnkPath = Join-Path ([Environment]::GetFolderPath('Desktop')) 'FaceLock Emergency Stop.lnk'
$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut($lnkPath)
$lnk.TargetPath = "$root\emergency-stop.cmd"
$lnk.WorkingDirectory = $root
$lnk.IconLocation = "$env:SystemRoot\System32\imageres.dll,93"
$lnk.Description = 'Stop FaceLock and disable it at login'
$lnk.Save()

Start-ScheduledTask -TaskName 'FaceLock'
Write-Host "FaceLock installed and running. Log: $root\facelock.log"
