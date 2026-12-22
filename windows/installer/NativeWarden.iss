; Inno Setup 6 installer script for NativeWarden on Windows. Compiled by ..\package.ps1,
; which passes the version, target architecture, staged build directory, and output name:
;
;   ISCC /DAppVersion=1.2.0 /DArch=x64 /DSourceDir=... /DOutputDir=... /DOutputName=... NativeWarden.iss
;
; plus five /DRuntime... defines specifying the required Windows App Runtime version and download.
;
; Installs for the current user, into their local programs folder and without administrator
; privileges, or for all users of the PC, into Program Files with an administrator's
; permission. Setup asks which on a first install and keeps to it afterwards. User data
; (logged-in account and settings) lives in a separate directory of each user's and is
; preserved on uninstall; log out inside the app to remove local vault data.
;
; Installing for all users, Setup runs elevated, perhaps as another person: whoever approved
; the Windows prompt. Whatever concerns the person at the PC (their running app, their Windows
; App Runtime, starting the app) is done as them, through the *AsOriginalUser functions.
;
; NativeWarden depends on the Windows App Runtime rather than bundling it. Most Windows 11
; PCs already have a compatible version installed; if not, EnsureRuntime downloads
; Microsoft's official installer, verifies its SHA-256 digest, and runs it as the current user
; before copying app files. ..\package.ps1 supplies the target runtime details from the SDK
; packages and runtime.psd1.

#ifndef AppVersion
  #error AppVersion is required. Run this script via ..\package.ps1.
#endif
#ifndef Arch
  #error Arch is required (x64 or arm64).
#endif
#ifndef SourceDir
  #error SourceDir is required (path to the staged app directory).
#endif
#ifndef RuntimePackage
  #error RuntimePackage is required (Windows App Runtime package family name).
#endif
#ifndef RuntimeMinVersion
  #error RuntimeMinVersion is required (minimum four-part runtime version).
#endif
#ifndef RuntimeRelease
  #error RuntimeRelease is required (Windows App Runtime release label).
#endif
#ifndef RuntimeUrl
  #error RuntimeUrl is required (download URL for Microsoft's runtime installer).
#endif
#ifndef RuntimeSha256
  #error RuntimeSha256 is required (expected SHA-256 digest of the runtime installer).
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif
#ifndef OutputName
  #define OutputName "NativeWarden-" + AppVersion + "-windows-" + Arch + "-setup"
#endif

[Setup]
; Stable installer identity across upgrades. Never change this GUID.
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

; Install for the current user unless they choose all users, which Windows asks an
; administrator to allow. An update keeps to what the installed copy has. {autopf} resolves to
; the user's local Programs folder or to Program Files. /CURRENTUSER and /ALLUSERS choose from
; the command line, as the app's updater does.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
UsePreviousPrivileges=yes
DefaultDirName={autopf}\NativeWarden
DisableProgramGroupPage=yes
; Asked on a first install only: an update replaces the installed copy where it is.
DisableDirPage=auto
DisableReadyPage=yes
UsePreviousAppDir=yes

#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
; ARM64 PCs can run the x64 build under emulation, though a native ARM64 installer is also provided.
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
MinVersion=10.0.17763

OutputDir={#OutputDir}
OutputBaseFilename={#OutputName}
SetupIconFile=..\..\icons\windows\NativeWarden.ico
UninstallDisplayIcon={app}\NativeWarden.exe
UninstallDisplayName=NativeWarden
; Use Inno Setup's default modern wizard imagery; the app icon appears on the title bar and executable.
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
; Shut down running instances via --quit in [Code] below, since the app may be minimized to the system tray with no open window.
CloseApplications=no
; Broadcast environment changes so new terminals pick up PATH updates for `nw`.
ChangesEnvironment=yes

[Tasks]
; The `nw` CLI lives in its own `bin` subdirectory so adding it to PATH doesn't expose internal app binaries.
Name: "path"; Description: "Add the nw command to PATH"; GroupDescription: "Command-line tool:"

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\NativeWarden"; Filename: "{app}\NativeWarden.exe"

[Run]
Filename: "{app}\NativeWarden.exe"; Description: "{cm:LaunchProgram,NativeWarden}"; Flags: nowait postinstall skipifsilent
; The app's updater runs this installer silently with /RELAUNCH=1, after which the app starts again,
; as the person using it rather than as the administrator who allowed the update.
Filename: "{app}\NativeWarden.exe"; Flags: nowait runasoriginaluser; Check: WantsRelaunch

[Code]
const
  // Where Setup records an installation, under HKEY_CURRENT_USER or HKEY_LOCAL_MACHINE.
  InstalledKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{6F0B8A51-6B2B-4E0E-9C55-3D0B6E4E7F21}_is1';
  // Exit code of a Setup that was cancelled, or whose elevation was declined, before it began.
  CancelledBeforeInstall = 2;

var
  // The folder of the copy being updated, or given with /DIR; empty on a first install.
  KnownFolder: String;
  // Whether the new version was installed.
  IsInstalled: Boolean;
  // Whether this Setup ends because another, for all users, did the work.
  IsHandedOver: Boolean;

// Whether the app's updater asked for the app to be started again once installed.
function WantsRelaunch: Boolean;
begin
  Result := ExpandConstant('{param:RELAUNCH|0}') = '1';
end;

// Runs `FileName` as the person at the PC, even while Setup itself runs elevated. The
// uninstaller has no such way, and runs it as whoever it runs as.
function ExecAsPerson(const FileName, Params: String; const Wait: TExecWait; var ResultCode: Integer): Boolean;
begin
  if IsUninstaller then
    Result := Exec(FileName, Params, '', SW_HIDE, Wait, ResultCode)
  else
    Result := ExecAsOriginalUser(FileName, Params, '', SW_HIDE, Wait, ResultCode);
end;

function CreateFile(FileName: String; Access, Share: Cardinal; Security: Integer; Disposition, Flags: Cardinal; Template: Integer): Integer;
  external 'CreateFileW@kernel32.dll stdcall';
function CloseHandle(Handle: Integer): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';

// Checks whether `FileName` is currently executing: Windows then refuses to open it for
// writing with a sharing violation. Any other refusal, such as for lack of permission, says
// nothing about whether it runs.
function IsRunningFrom(const FileName: String): Boolean;
var
  Handle: Integer;
begin
  // GENERIC_READ or GENERIC_WRITE, shared with nobody, OPEN_EXISTING.
  Handle := CreateFile(FileName, $C0000000, 0, 0, 3, 0, 0);
  Result := (Handle = -1) and (DLLGetLastError = 32);
  if Handle <> -1 then
    CloseHandle(Handle);
end;

// Waits up to 15 seconds for `FileName` to stop running, and says whether it did.
function WaitUntilFree(const FileName: String): Boolean;
var
  Waited: Integer;
begin
  Waited := 0;
  while (Waited < 15000) and IsRunningFrom(FileName) do
  begin
    Sleep(250);
    Waited := Waited + 250;
  end;
  Result := not IsRunningFrom(FileName);
end;

// Gracefully terminates any running instance of this installation (including one running
// in the system tray with no window) via `--quit`, and an `nw` agent started from it via
// `nw agent stop`, then waits for both executables to unlock. Returns False if one still
// runs, such as in the session of another user, which neither command reaches.
function EndTheApp(const Folder: String): Boolean;
var
  Exe: String;
  Cli: String;
  ResultCode: Integer;
begin
  Exe := Folder + '\NativeWarden.exe';
  Cli := Folder + '\bin\nw.exe';
  if FileExists(Exe) and IsRunningFrom(Exe) then
  begin
    ExecAsPerson(Exe, '--quit', ewWaitUntilTerminated, ResultCode);
    WaitUntilFree(Exe);
  end;
  if FileExists(Cli) and IsRunningFrom(Cli) then
  begin
    ExecAsPerson(Cli, 'agent stop', ewWaitUntilTerminated, ResultCode);
    WaitUntilFree(Cli);
  end;
  Result := not (FileExists(Exe) and IsRunningFrom(Exe)) and not (FileExists(Cli) and IsRunningFrom(Cli));
end;

// Whether Setup, with the privileges it has, can put files in `Folder`, which need not exist
// yet. Tried out rather than worked out from permissions.
function CanInstallIn(const Folder: String): Boolean;
var
  Nearest: String;
  Probe: String;
begin
  Nearest := RemoveBackslashUnlessRoot(Folder);
  if DirExists(Nearest) then
  begin
    Probe := GenerateUniqueName(Nearest, '.tmp');
    Result := SaveStringToFile(Probe, '', False);
    DeleteFile(Probe);
    exit;
  end;
  // The folder would be made in the nearest one above it that exists. Making folders can be
  // allowed where making files is not, as in the root of the system drive.
  while not DirExists(Nearest) and (ExtractFileDir(Nearest) <> Nearest) do
    Nearest := ExtractFileDir(Nearest);
  if not DirExists(Nearest) then
  begin
    // No such drive, which Setup itself has more to say about.
    Result := True;
    exit;
  end;
  Probe := GenerateUniqueName(Nearest, '.tmp');
  Result := CreateDir(Probe);
  RemoveDir(Probe);
end;

// This Setup's own command line for another that installs for all users in `Folder`.
function ParamsForAllUsers(const Folder: String): String;
var
  I: Integer;
  One, Named, Tasks: String;
begin
  Result := '/ALLUSERS "/DIR=' + Folder + '" /KEEPFOLDER=1';
  for I := 1 to ParamCount do
  begin
    One := ParamStr(I);
    Named := Uppercase(One);
    if (Named = '/ALLUSERS') or (Named = '/CURRENTUSER') or (Pos('/DIR=', Named) = 1) then
      continue;
    // This Setup is still writing to its own log.
    if Pos('/LOG=', Named) = 1 then
      One := ChangeFileExt(One, '') + '-all-users' + ExtractFileExt(One);
    Result := Result + ' "' + One + '"';
  end;
  // Choices are kept with the installation, which the other Setup does not look for in this
  // user's part of the registry.
  if RegQueryStringValue(HKEY_CURRENT_USER, InstalledKey, 'Inno Setup: Deselected Tasks', Tasks) and (Pos('path', Tasks) > 0) then
    Result := Result + ' "/MERGETASKS=!path"';
end;

// Starts the app again after an update that did not happen, which it says to the user.
procedure ReopenTheApp(const Folder: String);
var
  Exe: String;
  ResultCode: Integer;
begin
  Exe := Folder + '\NativeWarden.exe';
  if FileExists(Exe) then
    ExecAsOriginalUser(Exe, '--update-failed', '', SW_SHOWNORMAL, ewNoWait, ResultCode);
end;

// Progress page displayed while downloading and installing the Windows App Runtime if needed.
var
  RuntimePage: TOutputProgressWizardPage;

procedure InitializeWizard;
begin
  RuntimePage := CreateOutputProgressPage('Windows App Runtime',
    'NativeWarden requires the Windows App Runtime, which is not yet installed on this PC.');
end;

// Checks whether a compatible Windows App Runtime framework package is installed for the person
// at the PC and this architecture. Others who use a copy installed for all users are offered it
// by Windows when they start the app, if they lack it. Windows releases older than Windows 11
// 22H2 (build 22621) also require the DDLM package for unpackaged apps; 22H2 and newer handle
// this built-in.
function HasRuntime: Boolean;
var
  ResultCode: Integer;
  Ask: String;
begin
  Ask := '$min = [version]''{#RuntimeMinVersion}''; ' +
    '$has = { param($name) [bool](Get-AppxPackage -Name $name | Where-Object { $_.Architecture -eq ''{#Arch}'' -and [version]$_.Version -ge $min }) }; ' +
    'if ((& $has ''{#RuntimePackage}'') -and ([Environment]::OSVersion.Version.Build -ge 22621 -or (& $has ''Microsoft.WinAppRuntime.DDLM.*''))) { exit 0 } else { exit 1 }';
  Result := ExecAsPerson(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + Ask + '"',
    ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

// Ensures the required Windows App Runtime is installed before copying app files. If missing,
// downloads Microsoft's official installer, verifies its SHA-256 digest, and runs it quietly.
// Returns an empty string on success or an error message to abort installation.
function EnsureRuntime: String;
var
  ResultCode: Integer;
  Fetched: String;
begin
  Result := '';
  if HasRuntime then
    exit;
  RuntimePage.SetText('Downloading Windows App Runtime from Microsoft (about 125 MB)...', '');
  RuntimePage.SetProgress(0, 0);
  RuntimePage.Show;
  try
    try
      DownloadTemporaryFile('{#RuntimeUrl}', 'WindowsAppRuntimeInstall.exe', '{#RuntimeSha256}', nil);
    except
      Result := 'NativeWarden requires the Windows App Runtime {#RuntimeRelease}, which could not be downloaded from Microsoft:' + #13#10#13#10 +
        GetExceptionMessage + #13#10#13#10 +
        'Download and install it manually from {#RuntimeUrl}, then run this installer again.';
      exit;
    end;
    RuntimePage.SetText('Installing Windows App Runtime...', '');
    Fetched := ExpandConstant('{tmp}\WindowsAppRuntimeInstall.exe');
    if IsAdminInstallMode then
    begin
      // The person at the PC cannot read an elevated Setup's temporary folder. They can read
      // the installation folder, which only an administrator can change.
      ForceDirectories(ExpandConstant('{app}'));
      Fetched := ExpandConstant('{app}\WindowsAppRuntimeInstall.exe');
      CopyFile(ExpandConstant('{tmp}\WindowsAppRuntimeInstall.exe'), Fetched, False);
    end;
    if not ExecAsPerson(Fetched, '--quiet', ewWaitUntilTerminated, ResultCode) then
      Result := 'Could not install the Windows App Runtime required by NativeWarden: ' + SysErrorMessage(ResultCode)
    else if ResultCode <> 0 then
      Result := 'Could not install the Windows App Runtime required by NativeWarden: Microsoft''s installer exited with code ' + IntToStr(ResultCode) + '.';
  finally
    RuntimePage.Hide;
    if IsAdminInstallMode then
    begin
      DeleteFile(ExpandConstant('{app}\WindowsAppRuntimeInstall.exe'));
      // Goes only if empty, which it is on a first install.
      RemoveDir(ExpandConstant('{app}'));
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  // Everything that can fail is checked before any running app is stopped or any file replaced,
  // so a failure leaves the existing install intact.
  if not CanInstallIn(ExpandConstant('{app}')) then
  begin
    Result := 'Setup is not allowed to change the folder ' + ExpandConstant('{app}') + '. Ask an administrator of this PC to install NativeWarden, or uninstall it and choose another folder.';
    exit;
  end;
  Result := EnsureRuntime;
  if (Result = '') and not EndTheApp(ExpandConstant('{app}')) then
    Result := 'NativeWarden is still running, perhaps for another user who is signed in to this PC. Quit it there, then run Setup again.';
end;

// Removes what the app registered for one user: that it starts with Windows, if it is this
// copy that does, and the native messaging hosts, so browsers are not left pointing at a
// deleted program. The app makes these entries itself when the user turns the features on (see
// NativeWarden\Startup.cpp and core\crates\nw-agent\src\browsers.rs); Setup never does. If
// the user has another copy of NativeWarden, it registers itself with browsers again.
procedure ForgetForUser(const RootKey: Integer; const Prefix, Folder: String);
var
  Command: String;
begin
  if RegQueryStringValue(RootKey, Prefix + 'Software\Microsoft\Windows\CurrentVersion\Run', 'NativeWarden', Command)
    and (Pos(Lowercase(Folder + '\NativeWarden.exe'), Lowercase(Command)) > 0) then
  begin
    RegDeleteValue(RootKey, Prefix + 'Software\Microsoft\Windows\CurrentVersion\Run', 'NativeWarden');
    RegDeleteValue(RootKey, Prefix + 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run', 'NativeWarden');
  end;
  RegDeleteKeyIncludingSubkeys(RootKey, Prefix + 'Software\Google\Chrome\NativeMessagingHosts\app.nativewarden');
  RegDeleteKeyIncludingSubkeys(RootKey, Prefix + 'Software\Chromium\NativeMessagingHosts\app.nativewarden');
  RegDeleteKeyIncludingSubkeys(RootKey, Prefix + 'Software\Microsoft\Edge\NativeMessagingHosts\app.nativewarden');
  RegDeleteKeyIncludingSubkeys(RootKey, Prefix + 'Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\app.nativewarden');
  RegDeleteKeyIncludingSubkeys(RootKey, Prefix + 'Software\Vivaldi\NativeMessagingHosts\app.nativewarden');
  RegDeleteKeyIncludingSubkeys(RootKey, Prefix + 'Software\Mozilla\NativeMessagingHosts\app.nativewarden');
end;

// Removes what the app registered for everyone who used this copy: the current user, or, for
// one installed for all users, everyone signed in. Windows has the registry of other users
// only while they are signed in, so theirs is left alone.
procedure ForgetForUsers(const Folder: String);
var
  Users: TArrayOfString;
  I: Integer;
begin
  if not IsAdminInstallMode then
    ForgetForUser(HKEY_CURRENT_USER, '', Folder)
  else if RegGetSubkeyNames(HKEY_USERS, '', Users) then
    for I := 0 to GetArrayLength(Users) - 1 do
      // Accounts of people, local or from a domain (S-1-5-21) or Microsoft Entra ID (S-1-12-1).
      if ((Pos('S-1-5-21-', Users[I]) = 1) or (Pos('S-1-12-1-', Users[I]) = 1)) and (Pos('_Classes', Users[I]) = 0) then
        ForgetForUser(HKEY_USERS, Users[I] + '\', Folder);
end;

// Adds or removes `Folder` in a semicolon-delimited PATH environment variable, that of the
// current user or of all users, without altering any other entries.
const
  UserEnvironmentKey = 'Environment';
  SharedEnvironmentKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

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

procedure SetOnPath(const ForAllUsers: Boolean; const Folder: String; const IsOn: Boolean);
var
  RootKey: Integer;
  Key: String;
  Folders, Changed: String;
begin
  RootKey := HKEY_CURRENT_USER;
  Key := UserEnvironmentKey;
  if ForAllUsers then
  begin
    RootKey := HKEY_LOCAL_MACHINE;
    Key := SharedEnvironmentKey;
  end;
  if not RegQueryStringValue(RootKey, Key, 'Path', Folders) then
  begin
    // A user may have no PATH of their own, but one that is there and cannot be read must not
    // be replaced.
    if ForAllUsers or RegValueExists(RootKey, Key, 'Path') then
      exit;
    Folders := '';
  end;
  Changed := WithoutFolder(Folders, Folder);
  if IsOn then
  begin
    if Changed <> '' then
      Changed := Changed + ';';
    Changed := Changed + Folder;
  end;
  if Changed <> Folders then
    RegWriteExpandStringValue(RootKey, Key, 'Path', Changed);
end;

type
  // STARTUPINFOW, PROCESS_INFORMATION and MSG, as the 32-bit Setup program sees them.
  TStartup = record
    Size, Reserved, Desktop, Title, X, Y, XSize, YSize, XChars, YChars, Fill, Flags: Cardinal;
    ShowWindow, ReservedSize: Word;
    ReservedData, Input, Output, Error: Cardinal;
  end;
  TStarted = record
    Process, Thread, ProcessId, ThreadId: Cardinal;
  end;
  TMessage = record
    Window, Message, WParam, LParam, Time: Cardinal;
    X, Y: Integer;
  end;

function CreateProcess(FileName, CommandLine: String; ProcessSecurity, ThreadSecurity: Cardinal; InheritHandles: Boolean;
  Flags, Environment: Cardinal; CurrentFolder: String; var Startup: TStartup; var Started: TStarted): Boolean;
  external 'CreateProcessW@kernel32.dll stdcall';
function WaitForSingleObject(Handle, Milliseconds: Cardinal): Cardinal;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function GetExitCodeProcess(Process: Cardinal; var ExitCode: Integer): Boolean;
  external 'GetExitCodeProcess@kernel32.dll stdcall';
function PeekMessage(var Message: TMessage; Window, First, Last, Remove: Cardinal): Boolean;
  external 'PeekMessageW@user32.dll stdcall';
function DispatchMessage(const Message: TMessage): Integer;
  external 'DispatchMessageW@user32.dll stdcall';

// Runs this very installer again with `Params` and waits for it, as Exec does for any other
// program: Exec refuses this one with "Access is denied" until files are being installed.
// Returns False, with Windows' error code in `ResultCode`, if it did not start.
function ExecThisSetup(const Params: String; var ResultCode: Integer): Boolean;
var
  Startup: TStartup;
  Started: TStarted;
  Message: TMessage;
  Exe: String;
begin
  Exe := ExpandConstant('{srcexe}');
  Startup.Size := SizeOf(Startup);
  Startup.Flags := 1; // STARTF_USESHOWWINDOW
  Startup.ShowWindow := SW_SHOWNORMAL;
  Result := CreateProcess(Exe, '"' + Exe + '" ' + Params, 0, 0, False, 0, 0, ExtractFileDir(Exe), Startup, Started);
  if not Result then
  begin
    ResultCode := DLLGetLastError;
    exit;
  end;
  CloseHandle(Started.Thread);
  // Windows still sends this Setup's hidden windows messages, and whoever sent one may wait
  // for the answer. 258 is WAIT_TIMEOUT, and 1 is PM_REMOVE.
  while WaitForSingleObject(Started.Process, 50) = 258 do
    while PeekMessage(Message, 0, 0, 0, 1) do
      DispatchMessage(Message);
  GetExitCodeProcess(Started.Process, ResultCode);
  CloseHandle(Started.Process);
end;

// Installs for all users in `Folder` instead, with another Setup that Windows asks an
// administrator to allow, and waits for it. Returns its exit code, or -1 if it did not start.
//
// Versions up to 0.1.4 could be installed in a folder only an administrator can change by
// running Setup as one, yet were recorded as installed for that user alone, so an update could
// not replace them. Such a copy becomes one installed for all users here: once the other Setup
// has replaced it, what records it for this user goes. This Setup does that, not the other,
// which may run as another person.
function InstallForAllUsers(const Folder: String): Integer;
var
  Recorded: String;
begin
  if ExecThisSetup(ParamsForAllUsers(Folder), Result) then
    Log('Setup for all users ended with ' + IntToStr(Result) + '.')
  else
  begin
    Log('Setup for all users did not start: ' + IntToStr(Result) + ' ' + SysErrorMessage(Result));
    Result := -1;
  end;
  if (Result = 0) and RegQueryStringValue(HKEY_CURRENT_USER, InstalledKey, 'Inno Setup: App Path', Recorded)
    and (CompareText(RemoveBackslashUnlessRoot(Recorded), RemoveBackslashUnlessRoot(Folder)) = 0) then
  begin
    RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, InstalledKey);
    SetOnPath(False, Folder + '\bin', False);
    DeleteFile(ExpandConstant('{userprograms}\NativeWarden.lnk'));
  end;
end;

function InitializeSetup: Boolean;
begin
  Result := True;
  KnownFolder := ExpandConstant('{param:DIR|}');
  if KnownFolder = '' then
    RegQueryStringValue(HKA, InstalledKey, 'Inno Setup: App Path', KnownFolder);
  KnownFolder := RemoveBackslashUnlessRoot(KnownFolder);
  // `expand:` marks a folder with constants in it, which PrepareToInstall checks once expanded.
  if IsAdminInstallMode or (KnownFolder = '') or (Pos('expand:', KnownFolder) = 1) or CanInstallIn(KnownFolder) then
    exit;
  // Only an administrator can change the folder. Setup's own exit code is then 1 even when the
  // other Setup succeeds, since this one installs nothing.
  Log('Only an administrator can change ' + KnownFolder + '; installing for all users instead.');
  IsHandedOver := InstallForAllUsers(KnownFolder) = 0;
  Result := False;
end;

// The folder was chosen already when this Setup was started by InstallForAllUsers.
function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = wpSelectDir) and (ExpandConstant('{param:KEEPFOLDER|0}') = '1');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID <> wpSelectDir) or IsAdminInstallMode or CanInstallIn(WizardDirValue) then
    exit;
  Result := False;
  if SuppressibleMsgBox('Only an administrator can install programs in this folder:' + #13#10#13#10 + WizardDirValue + #13#10#13#10 +
    'Do you want to install NativeWarden there for all users of this PC? Windows will ask for permission. To install it only for you, choose No, then another folder.',
    mbConfirmation, MB_YESNO, IDNO) <> IDYES then
    exit;
  WizardForm.Hide;
  if InstallForAllUsers(RemoveBackslashUnlessRoot(WizardDirValue)) = CancelledBeforeInstall then
    WizardForm.Show
  else
  begin
    // The other Setup has said how it went.
    WizardForm.Show;
    IsHandedOver := True;
    WizardForm.Close;
  end;
end;

procedure CancelButtonClick(CurPageID: Integer; var Cancel, Confirm: Boolean);
begin
  // No questions when it is this Setup that closes its window.
  if IsHandedOver then
    Confirm := False;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  // Update PATH to match the current install choice, removing it if unchecked on reinstall.
  if CurStep = ssPostInstall then
  begin
    IsInstalled := True;
    SetOnPath(IsAdminInstallMode, ExpandConstant('{app}\bin'), WizardIsTaskSelected('path'));
  end;
end;

procedure DeinitializeSetup;
begin
  // The updater's app has quit by now, or been closed by this Setup: bring back the version
  // that is still there. If it is running after all, it only comes forward.
  if WantsRelaunch and not IsInstalled and not IsHandedOver and (KnownFolder <> '') then
    ReopenTheApp(KnownFolder);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    while not EndTheApp(ExpandConstant('{app}')) do
      if SuppressibleMsgBox('NativeWarden is still running, perhaps for another user who is signed in to this PC. Quit it there, then try again.',
        mbError, MB_RETRYCANCEL, IDCANCEL) <> IDRETRY then
        Abort;
    ForgetForUsers(ExpandConstant('{app}'));
    SetOnPath(IsAdminInstallMode, ExpandConstant('{app}\bin'), False);
  end;
end;
