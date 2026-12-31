Unicode True
Name "EncShield"
OutFile "${OUTPUT}"
InstallDir "$PROGRAMFILES64\EncShield"
RequestExecutionLevel admin
!ifdef LOCAL_TEST
  SetCompressor zlib
!else
  SetCompressor lzma
!endif
Icon "${BRAND_ICON}"
UninstallIcon "${BRAND_ICON}"
VIProductVersion "${PRODUCT_VERSION}"
VIAddVersionKey "ProductName" "EncShield"
VIAddVersionKey "FileDescription" "EncShield Windows Installer"
VIAddVersionKey "CompanyName" "EncShield"
VIAddVersionKey "FileVersion" "${DISPLAY_VERSION}"
VIAddVersionKey "LegalCopyright" "EncShield contributors"

!include "x64.nsh"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\EncShieldElectron"

Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Function .onInit
  ${Unless} ${RunningX64}
    MessageBox MB_ICONSTOP "EncShield requires 64-bit Windows."
    Abort
  ${EndUnless}
  Call CloseRunningApp
  StrCpy $INSTDIR "$PROGRAMFILES64\EncShield"
FunctionEnd

Function un.onInit
  FindWindow $0 "Chrome_WidgetWin_1" "EncShield"
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Close EncShield before uninstalling."
    Abort
  ${EndIf}
  StrCpy $INSTDIR "$PROGRAMFILES64\EncShield"
FunctionEnd

Function CloseRunningApp
  FindWindow $0 "Chrome_WidgetWin_1" "EncShield"
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Close EncShield before installing."
    Abort
  ${EndIf}
FunctionEnd

Section "EncShield"
  SetShellVarContext all
  SetRegView 64
  SetOutPath "$INSTDIR"
  File /r "${PAYLOAD}\*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\EncShield.lnk" "$INSTDIR\EncShield.exe" "" "$INSTDIR\resources\app\dist\favicon.ico"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "EncShield"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayVersion" "${DISPLAY_VERSION}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "Publisher" "EncShield"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\resources\app\dist\favicon.ico"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  SetRegView 64
  !include "${UNINSTALL_FILES}"
  Delete "$SMPROGRAMS\EncShield.lnk"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINSTALL_KEY}"
SectionEnd
