# CPU clocks, thermal zones, battery and power plan, read-only, no admin needed.
# Effective speed = base clock x "% Processor Performance" (above 100 means boosting).
$cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1
$perf = Get-CimInstance Win32_PerfFormattedData_Counters_ProcessorInformation -Filter "Name='_Total'"
$cores = @(Get-CimInstance Win32_PerfFormattedData_Counters_ProcessorInformation | Where-Object { $_.Name -notmatch '_Total' } | Sort-Object { [int]($_.Name -replace '^\d+,', '') } | ForEach-Object { [int]$_.PercentProcessorPerformance })
$zones = foreach ($z in @(Get-CimInstance Win32_PerfFormattedData_Counters_ThermalZoneInformation)) {
  # HighPrecisionTemperature is tenths of a kelvin.
  [pscustomobject]@{ name = ([string]$z.Name -replace '^.*\.', ''); celsius = [math]::Round($z.HighPrecisionTemperature / 10 - 273.15, 1) }
}
$battery = Get-CimInstance Win32_Battery | Select-Object -First 1
$scheme = (powercfg /getactivescheme) -join ' '
ConvertTo-Json -Compress -Depth 3 -InputObject @{
  cpuName        = ([string]$cpu.Name).Trim()
  baseMhz        = [int]$cpu.MaxClockSpeed
  cores          = [int]$cpu.NumberOfCores
  logical        = [int]$cpu.NumberOfLogicalProcessors
  performancePct = [int]$perf.PercentProcessorPerformance
  corePerformancePct = @($cores)
  thermalZones   = @($zones)
  batteryPercent = if ($battery) { [int]$battery.EstimatedChargeRemaining } else { $null }
  onAc           = if ($battery) { [int]$battery.BatteryStatus -eq 2 -or [int]$battery.BatteryStatus -ge 6 } else { $true }
  powerPlan      = if ($scheme -match '\(([^)]+)\)\s*\*?\s*$') { $Matches[1] } else { $null }
}
