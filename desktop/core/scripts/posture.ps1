function Probe([scriptblock]$Block) { try { & $Block } catch { $null } }
function RegValue($Path, $Name) { Probe { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } }

$cv = Probe { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop }
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$mp = Probe { Get-MpComputerStatus -ErrorAction Stop }

$av = @(Probe {
  Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
    $state = [int]$_.productState
    [pscustomobject]@{ name = [string]$_.displayName; enabled = (($state -band 0x1000) -ne 0); upToDate = (($state -band 0x10) -eq 0) }
  }
}) | Where-Object { $_ -ne $null }

$fw = @(Probe {
  Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ name = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') } }
}) | Where-Object { $_ -ne $null }

$isAdmin = $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# The shell property is readable without elevation and fast; the BitLocker
# and SMB cmdlets need admin and take seconds just to fail, so only try them
# when they can succeed.
$bitlocker = Probe {
  $value = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
  if ($value -ne $null) { [int]$value } else { $null }
}
if ($bitlocker -eq $null -and $isAdmin) {
  $bitlocker = Probe {
    $status = (Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus
    if ([string]$status -eq 'On') { 1 } else { 2 }
  }
}

$policies = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$enableLua = RegValue $policies 'EnableLUA'
$consentPrompt = RegValue $policies 'ConsentPromptBehaviorAdmin'

$secureBoot = Probe { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) }
if ($secureBoot -eq $null) {
  $sb = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
  if ($sb -ne $null) { $secureBoot = ([int]$sb -eq 1) }
}

# Get-HotFix lists OS patches only. Windows Update history is the fallback, but
# it must skip the daily Defender definition updates, which would mask a stale OS.
$lastUpdate = Probe { (Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn }
if ($lastUpdate -eq $null) {
  $lastUpdate = Probe {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $count = $searcher.GetTotalHistoryCount()
    if ($count -gt 0) {
      ($searcher.QueryHistory(0, [Math]::Min($count, 200)) |
        Where-Object { $_.ResultCode -eq 2 -and $_.Title -notmatch 'KB2267602|Security Intelligence|Definition' } |
        Sort-Object Date -Descending | Select-Object -First 1).Date
    }
  }
}
$daysSinceUpdate = if ($lastUpdate -ne $null) { [int][Math]::Floor(((Get-Date) - [datetime]$lastUpdate).TotalDays) } else { $null }

$smb1 = if ($isAdmin) { Probe { [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } } else { $null }
if ($smb1 -eq $null) {
  $smbReg = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
  # Absent value means the OS default, which is disabled on Windows 10 1709+.
  $smb1 = if ($smbReg -ne $null) { [int]$smbReg -ne 0 } elseif ($cv -ne $null -and [int]$cv.CurrentBuild -ge 16299) { $false } else { $null }
}

$terminalServer = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$denyTs = RegValue $terminalServer 'fDenyTSConnections'
$nla = RegValue "$terminalServer\WinStations\RDP-Tcp" 'UserAuthentication'

$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$autoAdmin = RegValue $winlogon 'AutoAdminLogon'
$defaultPassword = RegValue $winlogon 'DefaultPassword'

# The built-in Guest account always has RID 501, whatever it has been renamed to.
$guest = Probe { (Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' } | Select-Object -First 1).Enabled }

$smartScreen = RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
if ($smartScreen -eq $null) { $smartScreen = RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled' }
$smartScreenOn = if ($smartScreen -eq $null) { $null } elseif ($smartScreen -is [string]) { $smartScreen -ne 'Off' } else { [int]$smartScreen -ne 0 }

$osName = if ($cv -ne $null) { [string]$cv.ProductName } else { $null }
# ProductName still says "Windows 10" on Windows 11; the build number is authoritative.
if ($osName -ne $null -and [int]$cv.CurrentBuild -ge 22000) { $osName = $osName -replace 'Windows 10', 'Windows 11' }

[pscustomobject]@{
  osName = $osName
  osBuild = if ($cv -ne $null) { "$($cv.DisplayVersion) (build $($cv.CurrentBuild).$($cv.UBR))".Trim() } else { $null }
  isAdmin = $isAdmin
  defenderAntivirusEnabled = if ($mp) { [bool]$mp.AntivirusEnabled } else { $null }
  defenderRealtimeEnabled = if ($mp) { [bool]$mp.RealTimeProtectionEnabled } else { $null }
  defenderTamperProtected = if ($mp -and $mp.IsTamperProtected -ne $null) { [bool]$mp.IsTamperProtected } else { $null }
  defenderSignatureAgeDays = if ($mp -and $mp.AntivirusSignatureAge -ne $null) { [int]$mp.AntivirusSignatureAge } else { $null }
  antivirusProducts = @($av)
  firewallProfiles = @($fw)
  bitlockerProtection = $bitlocker
  uacEnabled = if ($enableLua -ne $null) { [int]$enableLua -ne 0 } else { $null }
  uacConsentPromptAdmin = if ($consentPrompt -ne $null) { [int]$consentPrompt } else { $null }
  secureBootEnabled = $secureBoot
  daysSinceLastUpdate = $daysSinceUpdate
  smb1Enabled = $smb1
  rdpEnabled = if ($denyTs -ne $null) { [int]$denyTs -eq 0 } else { $null }
  rdpNlaRequired = if ($nla -ne $null) { [int]$nla -eq 1 } else { $null }
  autoLogonWithStoredPassword = if ($autoAdmin -ne $null) { ([string]$autoAdmin -eq '1') -and ($defaultPassword -ne $null) -and ([string]$defaultPassword -ne '') } else { $false }
  guestAccountEnabled = if ($guest -ne $null) { [bool]$guest } else { $null }
  smartscreenEnabled = $smartScreenOn
} | ConvertTo-Json -Depth 4 -Compress
