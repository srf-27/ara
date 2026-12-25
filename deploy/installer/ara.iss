; Ara Windows Installer (Inno Setup 6)
; Defaults to per-user install (no UAC required); user may choose All Users if desired.

#ifndef MyAppVersion
  #define MyAppVersion "0.2.6"
#endif
#ifndef ReleaseDir
  #define ReleaseDir "..\..\target\x86_64-pc-windows-msvc\release"
#endif
#ifndef OutDir
  #define OutDir "..\..\dist"
#endif

#define MyAppName "Ara"
#define MyAppPublisher "Ara"
#define MyAppURL "https://srf-27.github.io/ara/"
#define MyAppExeName "ara-desktop.exe"

[Setup]
AppId={{8F6A3D2E-4C1B-4E9A-9D7F-2A5C8E1B3F40}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} v{#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL=https://github.com/srf-27/ara/issues
AppUpdatesURL=https://github.com/srf-27/ara/releases/latest
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutDir}
OutputBaseFilename=ara-v{#MyAppVersion}-windows-x86_64-setup
SetupIconFile=ara.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
ChangesEnvironment=yes
ChangesAssociations=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
#if FileExists(AddBackslash(CompilerPath) + "Languages\ChineseSimplified.isl")
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
#endif

[CustomMessages]
english.TaskAddToPath=Add ara-client CLI to PATH (recommended)
english.TaskAssocArakey=Associate .arakey passkey files with Ara
english.RemoveDataPrompt=Do you also want to remove Ara settings and local device identity (%LOCALAPPDATA%\Ara)?%n%nChoose No to keep your configuration for future reinstalls.
#if FileExists(AddBackslash(CompilerPath) + "Languages\ChineseSimplified.isl")
chinesesimplified.TaskAddToPath=将 ara-client 命令行工具加入 PATH（推荐）
chinesesimplified.TaskAssocArakey=关联 .arakey 通行密钥文件（双击自动导入连接）
chinesesimplified.RemoveDataPrompt=是否同时删除 Ara 的本地配置与设备密钥（%LOCALAPPDATA%\Ara）？%n%n选择“否”可保留配置以便日后重装。
#endif

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "{cm:TaskAddToPath}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "assocarakey"; Description: "{cm:TaskAssocArakey}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#ReleaseDir}\ara-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ReleaseDir}\ara-client.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "Software\Classes\.arakey"; ValueType: string; ValueName: ""; ValueData: "AraPasskeyFile"; Flags: uninsdeletevalue; Tasks: assocarakey
Root: HKA; Subkey: "Software\Classes\AraPasskeyFile"; ValueType: string; ValueName: ""; ValueData: "Ara Passkey File"; Flags: uninsdeletekey; Tasks: assocarakey
Root: HKA; Subkey: "Software\Classes\AraPasskeyFile\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyAppExeName},0"; Tasks: assocarakey
Root: HKA; Subkey: "Software\Classes\AraPasskeyFile\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""; Tasks: assocarakey

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
procedure StopAraProcesses();
var
  ResultCode: Integer;
begin
  Exec('taskkill.exe', '/F /IM ara-desktop.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM ara-client.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function EnvRootKey(): Integer;
begin
  if IsAdminInstallMode then
    Result := HKEY_LOCAL_MACHINE
  else
    Result := HKEY_CURRENT_USER;
end;

function EnvSubKey(): string;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

procedure AddDirToPath(Dir: string);
var
  Paths: string;
begin
  if not RegQueryStringValue(EnvRootKey(), EnvSubKey(), 'Path', Paths) then
    Paths := '';
  if Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';') > 0 then
    Exit;
  if (Paths <> '') and (Paths[Length(Paths)] <> ';') then
    Paths := Paths + ';';
  Paths := Paths + Dir;
  RegWriteExpandStringValue(EnvRootKey(), EnvSubKey(), 'Path', Paths);
end;

procedure RemoveDirFromPath(Dir: string);
var
  Paths, UpperPaths, UpperDir: string;
  P: Integer;
begin
  if not RegQueryStringValue(EnvRootKey(), EnvSubKey(), 'Path', Paths) then
    Exit;
  UpperPaths := ';' + Uppercase(Paths) + ';';
  UpperDir := ';' + Uppercase(Dir) + ';';
  P := Pos(UpperDir, UpperPaths);
  if P = 0 then
    Exit;
  Delete(Paths, P, Length(Dir) + 1);
  if (Length(Paths) > 0) and (Paths[Length(Paths)] = ';') then
    Delete(Paths, Length(Paths), 1);
  if (Length(Paths) > 0) and (Paths[1] = ';') then
    Delete(Paths, 1, 1);
  RegWriteExpandStringValue(EnvRootKey(), EnvSubKey(), 'Path', Paths);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopAraProcesses();
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToPath(ExpandConstant('{app}'));
end;

function InitializeUninstall(): Boolean;
begin
  StopAraProcesses();
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: string;
begin
  if CurUninstallStep = usUninstall then
    RemoveDirFromPath(ExpandConstant('{app}'));
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
  begin
    DataDir := ExpandConstant('{localappdata}\Ara');
    if DirExists(DataDir) then
    begin
      if MsgBox(CustomMessage('RemoveDataPrompt'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DataDir, True, True, True);
    end;
  end;
end;
