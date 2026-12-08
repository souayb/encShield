# One-shot setup for a Windows machine that BUILDS EncShield.
# End users never need this: they only run the installer this produces.
#
#   powershell -ExecutionPolicy Bypass -File scripts\setup-windows.ps1          # install prerequisites
#   powershell -ExecutionPolicy Bypass -File scripts\setup-windows.ps1 -Build   # ...then build the installers
#
# Installs (via winget, skipping anything already present): Node.js LTS, Rust (rustup, MSVC
# toolchain), NSIS, and the Visual Studio 2022 C++ Build Tools with the Windows SDK. The Build Tools step
# asks for administrator approval once.

param([switch]$Build)

$ErrorActionPreference = 'Stop'

function Test-Command($Name) { [bool](Get-Command $Name -ErrorAction SilentlyContinue) }

function Install-Package($Id, $Label, [string]$Override) {
  Write-Host "==> $Label" -ForegroundColor Cyan
  $wingetArgs = @('install', '--id', $Id, '--exact', '--silent', '--accept-package-agreements', '--accept-source-agreements')
  if ($Override) { $wingetArgs += @('--override', $Override) }
  & winget @wingetArgs
  # winget returns a non-zero "already installed" code; only stop on real failures.
  if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189) {
    # -1978335226 wraps the installer's own failure; for Visual Studio that is almost always 1602.
    $hint = if ($LASTEXITCODE -eq -1978335226) { ' The installer was cancelled: approve the administrator prompt and make sure no other Visual Studio Installer window is open, then re-run.' } else { '' }
    throw "$Label failed to install (winget exit $LASTEXITCODE).$hint"
  }
}

if (-not (Test-Command winget)) {
  throw 'winget is not available. Install "App Installer" from the Microsoft Store, then re-run this script.'
}

if (-not (Test-Command node)) { Install-Package 'OpenJS.NodeJS.LTS' 'Node.js LTS' }
if (-not (Test-Command rustup)) { Install-Package 'Rustlang.Rustup' 'Rust (rustup)' }
$nsis = Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe'
if (-not $env:ENCSHIELD_MAKENSIS -and -not (Test-Command makensis.exe)) {
  if (-not (Test-Path -LiteralPath $nsis)) { Install-Package 'NSIS.NSIS' 'NSIS' }
  $env:ENCSHIELD_MAKENSIS = $nsis
}

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$hasCpp = (Test-Path $vswhere) -and (& $vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
if (-not $hasCpp) {
  Install-Package 'Microsoft.VisualStudio.2022.BuildTools' 'Visual Studio C++ Build Tools + Windows SDK' `
    '--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended'
}

# Pick up PATH changes from the installs above without opening a new terminal.
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')

& rustup default stable-x86_64-pc-windows-msvc | Out-Null
Write-Host "`nPrerequisites ready: $(node --version), $(rustc --version)" -ForegroundColor Green

if ($Build) {
  Push-Location (Join-Path $PSScriptRoot '..')
  try {
    npm ci
    if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }
    npm run build:native:windows
    if ($LASTEXITCODE -ne 0) { throw 'Windows helper build failed' }
    npm run package:windows
    if ($LASTEXITCODE -ne 0) { throw 'Electron installer build failed' }
  } finally {
    Pop-Location
  }
}
