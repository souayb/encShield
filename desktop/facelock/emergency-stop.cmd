@echo off
rem FaceLock EMERGENCY STOP: kills the monitor and disables start-at-login.
rem Re-enable later with:  powershell -ExecutionPolicy Bypass -File "%~dp0install.ps1"
schtasks /End /TN FaceLock >nul 2>&1
schtasks /Change /TN FaceLock /DISABLE >nul 2>&1
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='pythonw.exe' or Name='python.exe'\" | Where-Object { $_.CommandLine -like '*facelock.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
echo FaceLock stopped and disabled at login.
echo To turn it back on, run install.ps1 in %~dp0
pause
