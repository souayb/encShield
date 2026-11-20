# Desktop programs registered for uninstall (what Settings > Apps lists), read-only.
# The id is "<root>|<subkey>" so the uninstall script can find the entry again
# under a known root instead of trusting a registry path from the UI.
$roots = [ordered]@{
  'hklm64' = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
  'hklm32' = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
  'hkcu'   = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
}
$apps = foreach ($root in $roots.Keys) {
  foreach ($key in @(Get-ChildItem -Path $roots[$root])) {
    $p = Get-ItemProperty -Path $key.PSPath
    if (-not $p.DisplayName -or $p.SystemComponent -eq 1 -or $p.ParentKeyName) { continue }
    $date = $null
    if ("$($p.InstallDate)" -match '^(\d{4})(\d{2})(\d{2})$') { $date = "$($Matches[1])-$($Matches[2])-$($Matches[3])" }
    [pscustomobject]@{
      id            = "$root|$($key.PSChildName)"
      name          = [string]$p.DisplayName
      publisher     = [string]$p.Publisher
      version       = [string]$p.DisplayVersion
      installDate   = $date
      sizeBytes     = if ($p.EstimatedSize) { [int64]$p.EstimatedSize * 1024 } else { $null }
      location      = [string]$p.InstallLocation
      scope         = if ($root -eq 'hkcu') { 'user' } else { 'machine' }
      canUninstall  = [bool]($p.UninstallString -or $p.QuietUninstallString)
    }
  }
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
ConvertTo-Json -Compress -Depth 3 -InputObject @{ isAdmin = $isAdmin; apps = @($apps) }
