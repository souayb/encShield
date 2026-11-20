# Device drivers in use (one row per device), read-only.
$rows = foreach ($d in @(Get-CimInstance Win32_PnPSignedDriver)) {
  # Devices with no driver installed report an empty signature; they aren't unsigned drivers.
  if (-not $d.DeviceName -or (-not $d.InfName -and -not $d.DriverVersion)) { continue }
  [pscustomobject]@{
    device       = [string]$d.DeviceName
    deviceClass  = [string]$d.DeviceClass
    provider     = [string]$d.DriverProviderName
    version      = [string]$d.DriverVersion
    date         = if ($d.DriverDate) { $d.DriverDate.ToString('yyyy-MM-dd') } else { $null }
    signed       = [bool]$d.IsSigned
    signer       = [string]$d.Signer
    inf          = [string]$d.InfName
  }
}
ConvertTo-Json -Compress -Depth 3 -InputObject @{ drivers = @($rows) }
