; The installer of the Windows app, for Inno Setup 6. ..\package.ps1 has it compiled, and
; tells it the version, which kind of machine it is for, where the app's folder is, and
; what to call what it makes:
;
;   ISCC /DAppVersion=1.2.0 /DArch=x64 /DSourceDir=... /DOutputDir=... /DOutputName=... NativeWarden.iss
;
; It sets the app up for the user who runs it, in that user's own folder for programs, and
; asks for no rights it does not have: nothing of the machine's is changed. What the app
; itself keeps, the account that is logged in and its settings, is in another folder, and
; is left where it is when the app is taken away: it is the user's, and logging out in the
; app is what removes it.

#ifndef AppVersion
  #error AppVersion is not said. This is compiled by ..\package.ps1.
#endif
#ifndef Arch
  #error Arch is not said: x64 or arm64.
#endif
#ifndef SourceDir
  #error SourceDir is not said: the folder of the app as it is handed out.
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif
#ifndef OutputName
  #define OutputName "NativeWarden-" + AppVersion + "-windows-" + Arch + "-setup"
#endif

[Setup]
; What Windows knows this app's installer by, from one version to the next. Never changed.
AppId={{6F0B8A51-6B2B-4E0E-9C55-3D0B6E4E7F21}
AppName=NativeWarden
AppVersion={#AppVersion}
AppVerName=NativeWarden {#AppVersion}
AppPublisher=the nativewarden contributors
AppPublisherURL=https://github.com/hronro/nativewarden
AppSupportURL=https://github.com/hronro/nativewarden/issues
AppUpdatesURL=https://github.com/hronro/nativewarden/releases
AppCopyright=Copyright (C) 2026 the nativewarden contributors
VersionInfoVersion={#AppVersion}.0
VersionInfoDescription=NativeWarden Setup
VersionInfoProductName=NativeWarden
VersionInfoProductTextVersion={#AppVersion}

; For the user who runs it, with the rights that user has. {autopf} is then the user's own
; folder for programs.
PrivilegesRequired=lowest
DefaultDirName={autopf}\NativeWarden
DisableProgramGroupPage=yes
DisableDirPage=auto
DisableReadyPage=yes
UsePreviousAppDir=yes

#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
; A machine of the ARM kind runs this as well, more slowly: there is an installer for it.
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
MinVersion=10.0.17763

OutputDir={#OutputDir}
OutputBaseFilename={#OutputName}
SetupIconFile=..\..\icons\windows\NativeWarden.ico
UninstallDisplayIcon={app}\NativeWarden.exe
UninstallDisplayName=NativeWarden
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
; The app is asked to end in its own way, below, and not by having its window closed: it
; may have none, and be in the notification area.
CloseApplications=no
; Command lines that are opened afterwards are told where `nw` is, where that was asked for.
ChangesEnvironment=yes

[Tasks]
; `nw`, the command line, comes with the app, in a folder of its own inside the app's. A
; command line finds it by name once that folder is among those its user's command lines
; look in. Only that folder is added: the app's own has what is the app's business alone.
Name: "path"; Description: "Add the nw command to the PATH"; GroupDescription: "The command line:"

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\NativeWarden"; Filename: "{app}\NativeWarden.exe"

[Registry]
; What the browsers were told, if the app was set to answer their extension: where the
; command line of this copy is. The app writes these, for the browsers that are there:
; see core\crates\nw-agent\src\browsers.rs, which names the same keys. Setup makes none
; of them. They are taken away with the app, which would otherwise leave each browser an
; entry for a program that is gone. Another copy of the app that is still there tells
; the browsers again the next time it is started.
Root: HKCU; Subkey: "Software\Google\Chrome\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Chromium\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Microsoft\Edge\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Vivaldi\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Mozilla\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey

[Run]
Filename: "{app}\NativeWarden.exe"; Description: "{cm:LaunchProgram,NativeWarden}"; Flags: nowait postinstall skipifsilent

[Code]
// Whether a program is running from this file: one that is cannot be opened by anyone
// else who means to have it to themselves.
function IsRunningFrom(const FileName: String): Boolean;
var
  Stream: TFileStream;
begin
  Result := False;
  try
    Stream := TFileStream.Create(FileName, fmOpenReadWrite or fmShareExclusive);
    Stream.Free;
  except
    Result := True;
  end;
end;

// A copy of the app that is running holds its own files, and may be nowhere to be seen:
// in the notification area, with no window. It is told to end the way anything tells it,
// by being started with --quit, and then waited for.
procedure EndTheApp(const Folder: String);
var
  Exe: String;
  ResultCode: Integer;
  Waited: Integer;
begin
  Exe := Folder + '\NativeWarden.exe';
  if not FileExists(Exe) then
    exit;
  Exec(Exe, '--quit', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Waited := 0;
  while (Waited < 15000) and IsRunningFrom(Exe) do
  begin
    Sleep(250);
    Waited := Waited + 250;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  EndTheApp(ExpandConstant('{app}'));
  Result := '';
end;

// The app enters itself among the programs Windows starts at sign-in when it is asked to,
// in its settings, and Windows keeps beside that what its user said of the entry. Neither
// is made by this installer. Both are taken away with the app, which would otherwise leave
// Windows an entry for a program that is gone: but only an entry for this copy. One for a
// copy of the app somewhere else is that copy's.
procedure ForgetStartingWithWindows(const Folder: String);
var
  Command: String;
begin
  if RegQueryStringValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'NativeWarden', Command)
    and (Pos(Lowercase(Folder + '\NativeWarden.exe'), Lowercase(Command)) > 0) then
  begin
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'NativeWarden');
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run', 'NativeWarden');
  end;
end;

// The folders its user's command lines look in for a program, as Windows keeps them: one
// line, with a semicolon between them. The folder `nw` is in is put at its end, or taken
// out of it wherever it is, and nothing else of the line is touched.
const
  EnvironmentKey = 'Environment';

function WithoutFolder(const Folders, Folder: String): String;
var
  Rest, One: String;
  At: Integer;
begin
  Result := '';
  Rest := Folders;
  while Rest <> '' do
  begin
    At := Pos(';', Rest);
    if At = 0 then
    begin
      One := Rest;
      Rest := '';
    end
    else
    begin
      One := Copy(Rest, 1, At - 1);
      Rest := Copy(Rest, At + 1, Length(Rest));
    end;
    if (One <> '') and (CompareText(RemoveBackslashUnlessRoot(One), RemoveBackslashUnlessRoot(Folder)) <> 0) then
    begin
      if Result <> '' then
        Result := Result + ';';
      Result := Result + One;
    end;
  end;
end;

procedure SetOnPath(const Folder: String; const IsOn: Boolean);
var
  Folders, Changed: String;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Folders) then
    Folders := '';
  Changed := WithoutFolder(Folders, Folder);
  if IsOn then
  begin
    if Changed <> '' then
      Changed := Changed + ';';
    Changed := Changed + Folder;
  end;
  if Changed <> Folders then
    RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Changed);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  // As it was asked for this time: set up again without it, it is taken off.
  if CurStep = ssPostInstall then
    SetOnPath(ExpandConstant('{app}\bin'), WizardIsTaskSelected('path'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    EndTheApp(ExpandConstant('{app}'));
    ForgetStartingWithWindows(ExpandConstant('{app}'));
    SetOnPath(ExpandConstant('{app}\bin'), False);
  end;
end;
