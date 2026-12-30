; OpenTally Bridge — Per-User Windows Installer (Zero UAC Prompt)
; Clean-Room MIT Open Source | https://github.com/opentally/opentally-bridge
;
; Build example (Windows / Wine with Inno Setup 6):
;   iscc /DAppVersion=1.0.0 /DSourceBin=..\dist\opentally-bridge.exe opentally-bridge.iss
;
; Optional Code Signing (Azure Trusted Signing or SignPath.io):
;   iscc /DAppVersion=1.0.0 /DSIGNTOOL="ot_sign" /S"ot_sign=signtool.exe sign /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 $f" opentally-bridge.iss

#ifndef AppVersion
  #define AppVersion "1.0.3"
#endif

#ifndef SourceBin
  #define SourceBin "..\dist\opentally-bridge.exe"
#endif

#define AppName "OpenTally Bridge"
#define AppPublisher "OpenTally Contributors"
#define AppURL "https://github.com/opentally/opentally-bridge"
#define AppExeName "opentally-bridge.exe"

[Setup]
AppId={{8F54A3E1-9F6B-4C7D-9A1F-6B2C5D8E4101}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}
AppUpdatesURL={#AppURL}
; Strictly per-user install under %LOCALAPPDATA%\OpenTallyBridge — ZERO UAC prompt!
PrivilegesRequired=lowest
DefaultDirName={localappdata}\OpenTallyBridge
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
OutputDir=..\dist
OutputBaseFilename=opentally-bridge-setup-{#AppVersion}
LicenseFile=..\LICENSE
CloseApplications=yes
RestartApplications=no
UninstallDisplayIcon={app}\{#AppExeName}
#ifdef SIGNTOOL
SignTool={#SIGNTOOL}
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Start {#AppName} automatically when I sign in to Windows"; GroupDescription: "Startup options:"; Flags: checkedonce
Name: "openui"; Description: "Open Local Setup UI (http://127.0.0.1:19450) after installation"; GroupDescription: "Post-install:"

[Files]
Source: "{#SourceBin}"; DestDir: "{app}"; DestName: "{#AppExeName}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{autoprograms}\{#AppName} Local Console"; Filename: "http://127.0.0.1:19450"
Name: "{autoprograms}\Uninstall {#AppName}"; Filename: "{uninstallexe}"

[Registry]
; Per-user auto-start under HKCU (zero Administrator elevation required)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "OpenTallyBridge"; ValueData: """{app}\{#AppExeName}"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent
Filename: "http://127.0.0.1:19450"; Flags: shellexec nowait postinstall skipifsilent; Tasks: openui

[UninstallDelete]
Type: dirifempty; Name: "{app}"
