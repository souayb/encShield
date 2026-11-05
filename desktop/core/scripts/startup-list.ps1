$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$approvedBase = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
$providerProps = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')

# An entry is enabled unless its StartupApproved value has the low bit of the
# first byte set (0x03 / 0x07 = disabled), which is what Task Manager writes.
function IsApproved($Path, $Name) {
  try {
    $bytes = (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
    if ($bytes -is [byte[]] -and $bytes.Length -gt 0) { ($bytes[0] -band 1) -eq 0 } else { $true }
  } catch { $true }
}

$registrySources = @(
  @{ id = 'hkcu-run'; label = 'Registry (current user)'; scope = 'user'; key = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; approved = "HKCU:\$approvedBase\Run" },
  @{ id = 'hklm-run'; label = 'Registry (all users)'; scope = 'machine'; key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; approved = "HKLM:\$approvedBase\Run" },
  @{ id = 'hklm-run32'; label = 'Registry (all users, 32-bit)'; scope = 'machine'; key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; approved = "HKLM:\$approvedBase\Run32" }
)
$folderSources = @(
  @{ id = 'user-folder'; label = 'Startup folder (current user)'; scope = 'user'; path = [Environment]::GetFolderPath('Startup'); approved = "HKCU:\$approvedBase\StartupFolder" },
  @{ id = 'common-folder'; label = 'Startup folder (all users)'; scope = 'machine'; path = [Environment]::GetFolderPath('CommonStartup'); approved = "HKLM:\$approvedBase\StartupFolder" }
)

$entries = New-Object System.Collections.Generic.List[object]
foreach ($s in $registrySources) {
  $props = Get-ItemProperty -LiteralPath $s.key
  if ($props -eq $null) { continue }
  foreach ($p in $props.PSObject.Properties) {
    if ($providerProps -contains $p.Name) { continue }
    $entries.Add([pscustomobject]@{ source = $s.id; name = [string]$p.Name; command = [string]$p.Value; location = $s.label; scope = $s.scope; enabled = (IsApproved $s.approved $p.Name) })
  }
}

$shell = New-Object -ComObject WScript.Shell
foreach ($s in $folderSources) {
  if (-not $s.path -or -not (Test-Path -LiteralPath $s.path)) { continue }
  foreach ($f in Get-ChildItem -LiteralPath $s.path -File -Force) {
    if ($f.Name -ieq 'desktop.ini') { continue }
    $command = $f.FullName
    if ($f.Extension -ieq '.lnk') {
      try { $link = $shell.CreateShortcut($f.FullName); $command = ("$($link.TargetPath) $($link.Arguments)").Trim() } catch {}
    }
    $entries.Add([pscustomobject]@{ source = $s.id; name = $f.Name; command = $command; location = $s.label; scope = $s.scope; enabled = (IsApproved $s.approved $f.Name) })
  }
}

[pscustomobject]@{ isAdmin = $isAdmin; entries = $entries.ToArray() } | ConvertTo-Json -Depth 4 -Compress
