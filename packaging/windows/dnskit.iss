; Inno Setup script for dnskit-setup.exe: a per-user install (no admin rights) of the
; PyInstaller build in build\dist\dnskit, with dnskit added to the user's PATH. build.ps1 runs
; it after PyInstaller:
;
;   ISCC /DAppVersion=0.2.0 /DAppFileVersion=0.2.0.0 dnskit.iss
;
; The version always comes from pyproject.toml through build.ps1, never from this file.

#ifndef AppVersion
  #error Pass the version: ISCC /DAppVersion=X.Y.Z /DAppFileVersion=X.Y.Z.0 dnskit.iss
#endif
#ifndef AppFileVersion
  #error Pass the numeric file version: /DAppFileVersion=X.Y.Z.0
#endif

[Setup]
; Never change the AppId: Windows uses it to find an existing install to upgrade.
AppId={{4DA6EEBF-C691-4123-BA73-3AC928D33AAA}
AppName=dnskit
AppVersion={#AppVersion}
AppVerName=dnskit {#AppVersion}
AppPublisher=Glad Khumalo
AppPublisherURL=https://github.com/gladkhumalo/dnskit
AppSupportURL=https://github.com/gladkhumalo/dnskit/issues
AppUpdatesURL=https://github.com/gladkhumalo/dnskit/releases
VersionInfoVersion={#AppFileVersion}
VersionInfoProductVersion={#AppFileVersion}
VersionInfoDescription=dnskit setup
; Per user: installs into %LOCALAPPDATA%\Programs\dnskit and changes only the user's PATH,
; so it needs no administrator rights.
PrivilegesRequired=lowest
DefaultDirName={autopf}\dnskit
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; Tell running programs (Explorer, new terminals) that PATH changed, after install and uninstall.
ChangesEnvironment=yes
; The same icon as dnskit.exe (dnskit.spec), made from dnskit-icon.svg: on the setup file,
; and in Apps & features (installed next to the exe).
SetupIconFile=dnskit.ico
UninstallDisplayIcon={app}\dnskit.ico
OutputDir=Output
OutputBaseFilename=dnskit-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes

[InstallDelete]
; An upgrade replaces the whole PyInstaller library folder, so no file from an older version
; is left behind for dnskit.exe to load.
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "build\dist\dnskit\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "build\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "dnskit.ico"; DestDir: "{app}"; Flags: ignoreversion

[Messages]
FinishedLabel=dnskit is installed. It's a command-line tool: open a new terminal (PowerShell or Command Prompt) and run%n%n    dnskit --help

[Code]
const
  EnvironmentKey = 'Environment';

{ PathValue without any entry equal to Dir (ignoring case and a trailing backslash), and
  without empty entries. }
function RemoveFromPath(PathValue, Dir: String): String;
var
  Rest, Part: String;
  P: Integer;
begin
  Result := '';
  Rest := PathValue;
  while Rest <> '' do
  begin
    P := Pos(';', Rest);
    if P = 0 then
    begin
      Part := Rest;
      Rest := '';
    end
    else
    begin
      Part := Copy(Rest, 1, P - 1);
      Delete(Rest, 1, P);
    end;
    if (Trim(Part) <> '') and
       (CompareText(RemoveBackslashUnlessRoot(Trim(Part)), RemoveBackslashUnlessRoot(Dir)) <> 0) then
    begin
      if Result <> '' then
        Result := Result + ';';
      Result := Result + Part;
    end;
  end;
end;

function PathHas(PathValue, Dir: String): Boolean;
begin
  { '|' can't be in a folder name, so the second call only drops empty entries. }
  Result := RemoveFromPath(PathValue, Dir) <> RemoveFromPath(PathValue, '|');
end;

function UserPath(): String;
begin
  if not RegQueryStringValue(HKCU, EnvironmentKey, 'Path', Result) then
    Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  PathValue, Dir: String;
begin
  if CurStep <> ssPostInstall then
    exit;
  Dir := ExpandConstant('{app}');
  PathValue := UserPath();
  if PathHas(PathValue, Dir) then
    exit;
  if PathValue = '' then
    PathValue := Dir
  else if Copy(PathValue, Length(PathValue), 1) = ';' then
    PathValue := PathValue + Dir
  else
    PathValue := PathValue + ';' + Dir;
  { REG_EXPAND_SZ, as Windows itself stores the user's Path, so %VARIABLES% in it keep working. }
  if not RegWriteExpandStringValue(HKCU, EnvironmentKey, 'Path', PathValue) then
    MsgBox('Couldn''t add ' + Dir + ' to your PATH. Add it yourself to run dnskit from any folder.',
      mbError, MB_OK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  PathValue, Dir: String;
begin
  if CurUninstallStep <> usPostUninstall then
    exit;
  Dir := ExpandConstant('{app}');
  PathValue := UserPath();
  if PathHas(PathValue, Dir) then
    RegWriteExpandStringValue(HKCU, EnvironmentKey, 'Path', RemoveFromPath(PathValue, Dir));
end;
