$ErrorActionPreference = 'Stop'
$hours = 24
$requestedHours = 0
if ([int]::TryParse($env:ENCSHIELD_SENSOR_HOURS, [ref]$requestedHours)) {
    $hours = [Math]::Min(72, [Math]::Max(1, $requestedHours))
}
$now = [DateTimeOffset]::UtcNow
$since = $now.AddHours(-$hours).ToUnixTimeMilliseconds()
$nowMs = $now.ToUnixTimeMilliseconds()
$root = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore'
$kinds = @()
$sessions = [Collections.Generic.List[object]]::new()
$grants = @{}

function Get-TimeMs($value) {
    if ($value -is [long] -and $value -gt 0) {
        try { [DateTimeOffset]::FromFileTime($value).ToUnixTimeMilliseconds() }
        catch [ArgumentOutOfRangeException] { return $null }
    }
}

function Add-AppRecord($entry, [string] $kind, [bool] $desktopApp) {
    $record = Get-ItemProperty -LiteralPath $entry.PSPath
    $id = $entry.PSChildName
    $name = ($id -split '_', 2)[0]
    $path = $null
    $system = $false
    if ($desktopApp) {
        $path = $id.Replace('#', '\')
        $id = $path
        $name = [IO.Path]::GetFileNameWithoutExtension($path)
        $system = $path.StartsWith("$env:SystemRoot\", [StringComparison]::OrdinalIgnoreCase)
    }
    $app = @{ bundleId=$id; name=$name; path=$path; system=$system }
    $recordKey = "$kind|$id"

    $access = switch ($record.Value) {
        'Allow' { 'allowed' }
        'Deny' { 'denied' }
    }
    if ($access) {
        if ($grants.ContainsKey($recordKey) -and $grants[$recordKey].access -ne $access) { $access = 'limited' }
        $grants[$recordKey] = @{ kind=$kind; app=$app; access=$access; changedMs=$null }
    }

    $start = Get-TimeMs $record.LastUsedTimeStart
    if ($null -eq $start -or $start -lt 0 -or $start -gt $nowMs) { return }
    $stop = $record.LastUsedTimeStop
    $end = Get-TimeMs $stop
    $active = $stop -is [long] -and $stop -eq 0
    if (!$active -and ($null -eq $end -or $end -lt $start -or $end -lt $since -or $end -gt $nowMs)) { return }
    $sessions.Add([pscustomobject]@{ kind=$kind; app=$app; startMs=$start; endMs=$end })
}

$capabilities = [ordered]@{
    webcam='camera'
    microphone='microphone'
    location='location'
    graphicsCaptureProgrammatic='screen'
    graphicsCaptureWithoutBorder='screen'
}
foreach ($capability in $capabilities.Keys) {
    $key = Join-Path $root $capability
    if (!(Test-Path -LiteralPath $key)) { continue }
    $kind = $capabilities[$capability]
    if ($kind -notin $kinds) { $kinds += $kind }
    foreach ($entry in Get-ChildItem -LiteralPath $key) {
        if ($entry.PSChildName -eq 'NonPackaged') {
            foreach ($appEntry in Get-ChildItem -LiteralPath $entry.PSPath) {
                Add-AppRecord $appEntry $kind $true
            }
        } else {
            Add-AppRecord $entry $kind $false
        }
    }
}

# A screen capture can be recorded under both graphics capabilities.
$latest = @($sessions | Sort-Object @{ Expression={ $null -eq $_.endMs }; Descending=$true }, @{ Expression='startMs'; Descending=$true } |
    Group-Object { "$($_.kind)|$($_.app.bundleId)" } |
    ForEach-Object { $_.Group[0] } | Sort-Object startMs -Descending)
$errorMessage = if (!$kinds.Count) { 'Windows privacy activity is unavailable for this Windows account.' } else { $null }
@{
    supported=($kinds.Count -gt 0)
    availableKinds=@($kinds)
    active=@($latest | Where-Object { $null -eq $_.endMs })
    sessions=$latest
    historySinceMs=$since
    grants=@($grants.Values)
    grantsError=$null
    error=$errorMessage
} | ConvertTo-Json -Depth 7 -Compress
