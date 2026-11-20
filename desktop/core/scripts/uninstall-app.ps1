# Starts one program's own uninstaller. $env:ENC_ID is "<root>|<subkey>" from
# installed-apps.ps1; it is resolved against a fixed list of roots and must be
# a single key name, so the UI can't point this at any other registry key.
$roots = @{
  'hklm64' = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
  'hklm32' = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
  'hkcu'   = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
}
$root, $name = "$env:ENC_ID" -split '\|', 2
if (-not $roots.ContainsKey($root) -or -not $name -or $name.IndexOfAny([char[]]'\/') -ge 0 -or $name -eq '.' -or $name -eq '..') { 'Unknown program'; exit }
$p = Get-ItemProperty -LiteralPath (Join-Path $roots[$root] $name)
if (-not $p -or -not $p.DisplayName) { 'Program not found; refresh and try again'; exit }
# Same command Settings > Apps runs. It's the program's own uninstaller, which asks for elevation itself if needed.
$command = if ($p.UninstallString) { [string]$p.UninstallString } else { [string]$p.QuietUninstallString }
if (-not $command) { 'This program has no uninstaller registered'; exit }
Start-Process -FilePath "$env:ComSpec" -ArgumentList '/d', '/c', $command -WindowStyle Hidden
'ok'
