; QW 安全电脑管家 —— 多编程语言版 Windows 8+ 安装器（Inno Setup）
; 支持 x86（32 位）/ x64 两个载荷，Windows 8 / 8.1 / 10 / 11 均可安装。
; 复用便携目录载荷：QWGuard.Win32.exe + toolkit_native.dll + i18n.json。

#ifndef MyPayloadDir
  #define MyPayloadDir "..\dist\QWGuard-MultiLang-Win8-x86"
#endif
#ifndef MyArch
  #define MyArch "x86"
#endif
#ifndef MyVariant
  #define MyVariant "Win8"
#endif
#ifndef MyMinVersion
  #define MyMinVersion "6.2"
#endif

#define MyAppName "QW 安全电脑管家（多编程语言版）"
#define MyAppVersion "1.4.0"
#define MyAppPublisher "QW"
#define MyAppExeName "QWGuard.Win32.exe"
#ifndef MyAppId
  #define MyAppId "{{C3A2E6D1-6B0B-4C55-9D6F-8A5D3B7F2C10}"
#endif

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\QWGuardMultiLang
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=QWGuard-MultiLang-{#MyVariant}-{#MyArch}-Setup-{#MyAppVersion}
Compression=lzma2/normal
SolidCompression=no
WizardStyle=modern
; 默认 Windows 8 = NT 6.2；Win7 兼容构建覆盖为 6.1。
MinVersion={#MyMinVersion}
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\{#MyAppExeName}
CloseApplications=no
RestartApplications=no
SetupLogging=yes

[Languages]
Name: "chinesesimplified"; MessagesFile: "languages\ChineseSimplified.isl"
Name: "chinesetraditional"; MessagesFile: "languages\ChineseTraditional.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#MyPayloadDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{userprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{userdesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuardMultiLang"; ValueType: string; ValueName: "DisplayName"; ValueData: "{#MyAppName}"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuardMultiLang"; ValueType: string; ValueName: "DisplayVersion"; ValueData: "{#MyAppVersion}"
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuardMultiLang"; ValueType: string; ValueName: "Publisher"; ValueData: "{#MyAppPublisher}"
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuardMultiLang"; ValueType: string; ValueName: "InstallLocation"; ValueData: "{app}"
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuardMultiLang"; ValueType: string; ValueName: "DisplayIcon"; ValueData: "{app}\{#MyAppExeName}"
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Uninstall\QWGuardMultiLang"; ValueType: string; ValueName: "UninstallString"; ValueData: """{app}\unins000.exe"""

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent
