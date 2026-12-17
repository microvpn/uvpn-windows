; SPDX-License-Identifier: MPL-2.0
; uvpn-windows installer (Inno Setup 6).
;
; Copyright (C) 2026 OpenVPN Inc.
; Author: Lev Stipakov <lev@lestisoftware.fi>
;
;   iscc /DBuildDir=..\build installer\uvpn.iss
;
; (/DAppVersion=X.Y.Z to name another version than the build's.)
;
; (/DSignTool for a signed release: see SignTool below.)
;
; It copies the executables and the driver package, then runs
; `uvpn-service --install`, which installs the driver, creates the adapter
; and registers and starts the service; uninstall runs --uninstall.

#ifndef BuildDir
  #define BuildDir "..\build"
#endif
; The product version the executables carry (-Dversion, in BuildDir)
#include BuildDir + "\version.iss"
; The flavour's product, AppId and icon (flavour/flavour.py, in BuildDir)
#include BuildDir + "\flavour.iss"
; The provider to ship and register, if any (-Dprovider, in BuildDir)
#include BuildDir + "\provider.iss"
#ifndef OutputName
  #define OutputName FlavourId + "-" + AppVersion + "-setup"
#endif
#ifndef DriverDir
  #define DriverDir "..\driver\ovpn-dco"
#endif
; /DTestCert=PATH: a test build whose driver is test-signed with that
; certificate (.cer), which setup trusts (Root, TrustedPublisher) before it
; installs the driver.  Such a build installs only where test signing is on.

[Setup]
AppId={#FlavourAppId}
AppName={#FlavourProduct}
AppVersion={#AppVersion}
AppPublisher=OpenVPN Inc.
VersionInfoCompany=OpenVPN Inc.
VersionInfoCopyright=Copyright (C) 2026 OpenVPN Inc.
VersionInfoProductName={#FlavourProduct}
VersionInfoVersion={#AppVersion}
AppPublisherURL=https://github.com/microvpn/uvpn-windows
DefaultDirName={autopf}\{#FlavourId}
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=output
OutputBaseFilename={#OutputName}
#ifdef FlavourIcon
SetupIconFile={#FlavourIcon}
#else
SetupIconFile=..\gui\icons\connected.ico
#endif
UninstallDisplayIcon={app}\uvpn-gui.exe
WizardStyle=modern
CloseApplications=yes
; A signed release: iscc /DSignTool=NAME /SNAME="command $f" signs the
; uninstaller as it is made, and setup.exe at the end.  The executables it
; packs must be signed already (BuildDir).
#ifdef SignTool
SignTool={#SignTool}
SignedUninstaller=yes
#endif

[Tasks]
Name: autostart; Description: "Start {#FlavourProduct} when signing in"

[Files]
Source: "{#BuildDir}\uvpn-service.exe";          DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\gui\uvpn-gui.exe";          DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\subprojects\uvpn\uvpn.exe"; DestDir: "{app}"; Flags: ignoreversion
; the driver build for this Windows (driver/README.md)
Source: "{#DriverDir}\win11\ovpn-dco.*"; DestDir: "{app}\driver"; Check: IsWin11;   Flags: ignoreversion
Source: "{#DriverDir}\win10\ovpn-dco.*"; DestDir: "{app}\driver"; Check: not IsWin11;   Flags: ignoreversion
#ifdef TestCert
Source: "{#TestCert}"; DestDir: "{tmp}"; DestName: "driver-test.cer"; Flags: deleteafterinstall
#endif
#if ProviderExe != ""
; managed mode's provider, run by the service for the user at the console
Source: "{#ProviderExe}"; DestDir: "{app}\provider"; Flags: ignoreversion
#endif

[Icons]
Name: "{autoprograms}\{#FlavourProduct}"; Filename: "{app}\uvpn-gui.exe"

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; \
  ValueName: "uvpn"; ValueData: """{app}\uvpn-gui.exe"" --tray"; \
  Flags: uninsdeletevalue; Tasks: autostart
#if ProviderExe != ""
; the service reads it when it starts (--install, below, starts it)
Root: HKLM; Subkey: "Software\uvpn"; ValueType: string; ValueName: "Provider"; \
  ValueData: "{app}\provider\{#ExtractFileName(ProviderExe)}"; Flags: uninsdeletevalue
#endif

[UninstallDelete]
; what the mock's demo writes beside it
Type: filesandordirs; Name: "{app}\provider"

[Run]
Filename: "{app}\uvpn-gui.exe"; Description: "Start {#FlavourProduct}"; \
  Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/f /im uvpn-gui.exe"; \
  Flags: runhidden; RunOnceId: "StopGui"
Filename: "{app}\uvpn-service.exe"; Parameters: "--uninstall"; \
  Flags: runhidden waituntilterminated; RunOnceId: "Uninstall"

[Code]
var
  GuiWasRunning: Boolean;

// Windows 11 and Server 2025 are build 22000 and later
function IsWin11: Boolean;
begin
  Result := (GetWindowsVersion and $FFFF) >= 22000;
end;

// An upgrade replaces files the running service, uvpn and the GUI hold open.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  // taskkill succeeds only if there was a GUI to close
  GuiWasRunning := Exec(ExpandConstant('{sys}\taskkill.exe'), '/f /im uvpn-gui.exe', '',
                        SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop uvpn', '', SW_HIDE,
       ewWaitUntilTerminated, Code);
  // sc returns before the service is gone; its stop takes up to ~20s
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
       '-NoProfile -Command "(Get-Service uvpn -EA 0).WaitForStatus(''Stopped'', ''00:00:30'')"',
       '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    WizardForm.StatusLabel.Caption := 'Installing the driver and the uvpn service...';
#ifdef TestCert
    Exec(ExpandConstant('{sys}\certutil.exe'), ExpandConstant('-f -addstore Root "{tmp}\driver-test.cer"'),
         '', SW_HIDE, ewWaitUntilTerminated, Code);
    Exec(ExpandConstant('{sys}\certutil.exe'),
         ExpandConstant('-f -addstore TrustedPublisher "{tmp}\driver-test.cer"'), '', SW_HIDE,
         ewWaitUntilTerminated, Code);
#endif
#if ProviderMock != ""
    // the demo signs in in the browser, on the mock's own page, where a
    // profile is uploaded too (test/provider/mock_main.c)
    SaveStringToFile(ExpandConstant('{app}\provider\mock-signin'), 'browser', False);
#endif
    if not Exec(ExpandConstant('{app}\uvpn-service.exe'), '--install', '',
                SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
      SuppressibleMsgBox('Installing the uvpn driver and service failed (code ' +
        IntToStr(Code) + '). Run "' + ExpandConstant('{app}\uvpn-service.exe') +
        ' --install" from an administrator prompt to see why.',
        mbError, MB_OK, IDOK);
    // the GUI we closed comes back; a fresh install offers to start it
    if GuiWasRunning and not WizardSilent then
      ExecAsOriginalUser(ExpandConstant('{app}\uvpn-gui.exe'), '--tray', '', SW_SHOWNORMAL,
                         ewNoWait, Code);
  end;
end;
