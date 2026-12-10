#define MyAppName "IPVerity"
#define MyAppVersion "0.1.1"
#define MyAppPublisher "CypherX Samii Company"
#define MyAppExeName "IPVerity.exe"

[Setup]
AppId={{A7C7D3B1-9D8A-4D7B-9B52-8C0B72F4A610}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\IPVerity
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=IPVerity-Setup-Windows-x64
ArchitecturesInstallIn64BitMode=x64
ArchitecturesAllowed=x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\packaging\ipverity.ico
UninstallDisplayName={#MyAppName}
Uninstallable=yes
UsePreviousAppDir=yes
CloseApplications=yes
CloseApplicationsFilter=IPVerity.exe
RestartApplications=no

[Tasks]
; Tasks are checked by default. Use the "unchecked" flag only when the option
; should start disabled in the installer wizard.
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Files]
Source: "..\dist\IPVerity\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
; Keep the user's SQLite history, preferences and other local application data on uninstall.
Name: "{localappdata}\IPVerity"; Flags: uninsneveruninstall

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: postinstall nowait skipifsilent
