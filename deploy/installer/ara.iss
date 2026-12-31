; Ara Windows Installer (Inno Setup 6)
; Defaults to per-user install (no UAC required); user may choose All Users if desired.

#ifndef MyAppVersion
  #define MyAppVersion "0.2.12"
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

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
#if FileExists(AddBackslash(CompilerPath) + "Languages\ChineseSimplified.isl")
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
#endif

[CustomMessages]
english.InstalledChoice=Ara %1 is installed at %2.%n%nYes = upgrade, No = uninstall, Cancel = exit.
english.StopFailed=Could not safely close the running Ara instance. Please close Ara and retry.
english.TaskAddToPath=Add ara-client CLI to PATH (recommended)
english.RemoveDataPrompt=Do you also want to remove Ara settings and local device identity (%LOCALAPPDATA%\Ara)?%n%nChoose No to keep your configuration for future reinstalls.
#if FileExists(AddBackslash(CompilerPath) + "Languages\ChineseSimplified.isl")
chinesesimplified.InstalledChoice=检测到 Ara %1，安装位置 %2。%n%n是 = 升级，否 = 卸载，取消 = 退出。
chinesesimplified.StopFailed=无法安全关闭正在运行的 Ara 实例，请关闭该实例后重试。
chinesesimplified.TaskAddToPath=将 ara-client 命令行工具加入 PATH（推荐）
chinesesimplified.RemoveDataPrompt=是否同时删除 Ara 的本地配置与设备密钥（%LOCALAPPDATA%\Ara）？%n%n选择“否”可保留配置以便日后重装。
#endif

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "{cm:TaskAddToPath}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#ReleaseDir}\ara-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ReleaseDir}\ara-client.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ReleaseDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ReleaseDir}\LICENSE-WINTUN.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#MyAppExeName}"; Parameters: "--wait-relaunch"; Flags: nowait postinstall; Check: ShouldRelaunchAfterSilent

[Code]
function ShouldRelaunchAfterSilent(): Boolean;
begin
  Result := WizardSilent and (ExpandConstant('{param:relaunch|0}') = '1');
end;
function InitializeSetup(): Boolean;
var
  Key, Version, Location, Uninstaller: String;
  Choice, ExitCode: Integer;
begin
  Result := True;
  Key := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{8F6A3D2E-4C1B-4E9A-9D7F-2A5C8E1B3F40}_is1';
  if WizardSilent or not RegQueryStringValue(HKA, Key, 'DisplayVersion', Version) then Exit;
  if not RegQueryStringValue(HKA, Key, 'InstallLocation', Location) then Exit;
  Choice := MsgBox(FmtMessage(CustomMessage('InstalledChoice'), [Version, Location]),
    mbConfirmation, MB_YESNOCANCEL);
  Result := Choice = IDYES;
  if (Choice = IDNO) and RegQueryStringValue(HKA, Key, 'UninstallString', Uninstaller) then
    if not Exec(RemoveQuotes(Uninstaller), '', '', SW_SHOW, ewNoWait, ExitCode) then
      MsgBox(SysErrorMessage(ExitCode), mbError, MB_OK);
end;

function OpenEvent(Access: LongWord; Inherit: Boolean; Name: String): THandle;
  external 'OpenEventW@kernel32.dll stdcall';
function SignalStop(Event: THandle): Boolean;
  external 'SetEvent@kernel32.dll stdcall';
function OpenProcess(Access: LongWord; Inherit: Boolean; Pid: LongWord): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function ImageName(Proc: THandle; Flags: LongWord; Buffer: String; var Size: LongWord): Boolean;
  external 'QueryFullProcessImageNameW@kernel32.dll stdcall';
function WaitForExit(Proc: THandle; Timeout: LongWord): LongWord;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function CloseHandle(Handle: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';

function StopInstance(Pid: LongWord; Expected: String): Boolean;
var
  Proc, Event: THandle;
  Path: String;
  Size: LongWord;
begin
  Result := False;
  Proc := OpenProcess($101000, False, Pid);
  if Proc = 0 then Exit;
  try
    Size := 32768;
    SetLength(Path, Size);
    if not ImageName(Proc, 0, Path, Size) then Exit;
    if CompareText(Copy(Path, 1, Size), Expected) <> 0 then Exit;
    Event := OpenEvent(2, False, 'Local\Ara.Stop.' + IntToStr(Pid));
    if Event = 0 then begin
      Result := WaitForExit(Proc, 0) = 0;
      Exit;
    end;
    try
      Result := SignalStop(Event) and (WaitForExit(Proc, 15000) = 0);
    finally
      CloseHandle(Event);
    end;
  finally
    CloseHandle(Proc);
  end;
end;

function StopInstalledAra(): Boolean;
var
  Locator, Service, Items, Item: Variant;
  I, Pass: Integer;
  Exe, Path: String;
begin
  Result := False;
  try
    Locator := CreateOleObject('WbemScripting.SWbemLocator');
    Service := Locator.ConnectServer('.', 'root\CIMV2');
    for Pass := 1 to 2 do begin
      if Pass = 1 then Exe := 'ara-desktop.exe' else Exe := 'ara-client.exe';
      Path := ExpandConstant('{app}\') + Exe;
      Items := Service.ExecQuery('SELECT ProcessId, ExecutablePath FROM Win32_Process WHERE Name="' + Exe + '"');
      for I := 0 to Items.Count - 1 do begin
        Item := Items.ItemIndex(I);
        if not VarIsNull(Item.ExecutablePath) then
          if CompareText(Item.ExecutablePath, Path) = 0 then
            if not StopInstance(Item.ProcessId, Path) then Exit;
      end;
    end;
    Result := True;
  except
    Log(GetExceptionMessage);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if FileExists(ExpandConstant('{app}\ara-client.exe')) or
     FileExists(ExpandConstant('{app}\ara-desktop.exe')) then
    if not StopInstalledAra() then Result := CustomMessage('StopFailed');
end;

function InitializeUninstall(): Boolean;
begin
  Result := StopInstalledAra();
  if not Result then SuppressibleMsgBox(CustomMessage('StopFailed'), mbError, MB_OK, IDOK);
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

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToPath(ExpandConstant('{app}'));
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
