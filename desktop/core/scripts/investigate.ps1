$path = $env:ENC_PATH
$item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
$result = [ordered]@{ exists = [bool]$item; scheduledTasks = @(); services = @() }

if ($item) {
  $result.sizeBytes = [long]$item.Length
  $result.createdUtc = $item.CreationTimeUtc.ToString('o')
  $result.modifiedUtc = $item.LastWriteTimeUtc.ToString('o')
  $result.sha256 = try { (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { $null }
  $sig = Get-AuthenticodeSignature -LiteralPath $path
  $result.signatureStatus = [string]$sig.Status
  if ($sig.SignerCertificate) { $result.signer = ($sig.SignerCertificate.Subject -replace '^CN=(?:"([^"]+)"|([^,]+)).*$', '$1$2') }
  $info = $item.VersionInfo
  if ($info) {
    $result.productName = $info.ProductName
    $result.companyName = $info.CompanyName
    $result.fileDescription = $info.FileDescription
  }
  # Mark of the Web: written by browsers, mail and chat clients on download.
  # Some clients pad the stream with NUL characters.
  $zone = (Get-Content -LiteralPath $path -Stream Zone.Identifier -Raw -ErrorAction SilentlyContinue) -replace '\x00', '' -split "`r?`n"
  foreach ($line in $zone) {
    if ($line -match '^ZoneId=(\d+)') { $result.zoneId = [int]$Matches[1] }
    elseif ($line -match '^ReferrerUrl=(.+)$') { $result.referrerUrl = $Matches[1].Trim() }
    elseif ($line -match '^HostUrl=(.+)$') { $result.hostUrl = $Matches[1].Trim() }
  }
}

$needle = $path.ToLower()
$result.scheduledTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
  $task = $_
  foreach ($action in @($task.Actions)) {
    $exe = [Environment]::ExpandEnvironmentVariables([string]$action.Execute).Trim('"')
    $command = ("$exe $($action.Arguments)").Trim()
    if ($command.ToLower().Contains($needle)) {
      [pscustomobject]@{ path = [string]$task.TaskPath; name = [string]$task.TaskName; state = [string]$task.State; command = $command }
      break
    }
  }
})

$result.services = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.PathName -and $_.PathName.ToLower().Contains($needle) } | ForEach-Object {
  [pscustomobject]@{ name = [string]$_.Name; displayName = [string]$_.DisplayName; state = [string]$_.State; startMode = [string]$_.StartMode; pathName = [string]$_.PathName }
})

$uninstallKeys = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$program = Get-ItemProperty -Path $uninstallKeys -ErrorAction SilentlyContinue |
  Where-Object { $_.InstallLocation -and $_.DisplayName -and $needle.StartsWith(([string]$_.InstallLocation).Trim('"').TrimEnd('\').ToLower() + '\') } |
  Sort-Object { ([string]$_.InstallLocation).Length } -Descending | Select-Object -First 1
if ($program) {
  $result.installedProgram = [pscustomobject]@{ name = [string]$program.DisplayName; publisher = [string]$program.Publisher; installLocation = [string]$program.InstallLocation }
}

[pscustomobject]$result | ConvertTo-Json -Depth 4 -Compress
