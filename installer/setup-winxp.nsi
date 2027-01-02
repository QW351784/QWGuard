; QW 安全电脑管家 —— Windows XP / Vista 兼容版安装器（NSIS 3）
; NSIS 3 安装器可在 Windows XP SP3 / XP x64 / Vista 上运行；载荷为对应架构的
; QWGuard.Win32.exe + toolkit_native.dll + i18n.json。

!include "MUI2.nsh"

!ifndef MyPayloadDir
  !define MyPayloadDir "dist/QWGuard-MultiLang-WinXP-x86"
!endif
!ifndef MyArch
  !define MyArch "x86"
!endif
!ifndef MyVariant
  !define MyVariant "WinXP"
!endif
!ifndef MyOutFile
  !define MyOutFile "dist/QWGuard-MultiLang-${MyVariant}-${MyArch}-Setup-1.4.0.exe"
!endif

!define MyAppName "QW 安全电脑管家 多编程语言兼容版"
!define MyAppVersion "1.4.0"
!define MyAppPublisher "QW"
!define MyAppExeName "QWGuard.Win32.exe"
!define MyUninstallReg "Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuardMultiLang"

Name "${MyAppName} (${MyVariant} ${MyArch})"
OutFile "${MyOutFile}"
InstallDir "$LOCALAPPDATA\Programs\QWGuardMultiLang"
InstallDirRegKey HKCU "${MyUninstallReg}" "InstallLocation"
RequestExecutionLevel user
Unicode true
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

Section "安装 QWGuard" SecInstall
  SetOutPath "$INSTDIR"
  File /r "${MyPayloadDir}/*"
  WriteUninstaller "$INSTDIR\unins000.exe"

  WriteRegStr HKCU "${MyUninstallReg}" "DisplayName" "${MyAppName} (${MyVariant} ${MyArch})"
  WriteRegStr HKCU "${MyUninstallReg}" "DisplayVersion" "${MyAppVersion}"
  WriteRegStr HKCU "${MyUninstallReg}" "Publisher" "${MyAppPublisher}"
  WriteRegStr HKCU "${MyUninstallReg}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${MyUninstallReg}" "DisplayIcon" "$INSTDIR\${MyAppExeName}"
  WriteRegStr HKCU "${MyUninstallReg}" "UninstallString" '"$INSTDIR\unins000.exe"'
  WriteRegStr HKCU "${MyUninstallReg}" "QuietUninstallString" '"$INSTDIR\unins000.exe" /S'
  WriteRegDWORD HKCU "${MyUninstallReg}" "NoModify" 1
  WriteRegDWORD HKCU "${MyUninstallReg}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\QWGuard.Win32.exe"
  Delete "$INSTDIR\toolkit_native.dll"
  Delete "$INSTDIR\i18n.json"
  Delete "$INSTDIR\README-win32.md"
  Delete "$INSTDIR\unins000.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${MyUninstallReg}"
SectionEnd
