!define NO_LAG_HOOK_DIR "${__FILEDIR__}"
Var NoLagPowerShell
Var NoLagRegistryCheck
Var NoLagRegExe
Var NoLagRegExitCode
Var NoLagDiagnosticHandle

; Keep diagnostics side-effect-free: do not push/pop the NSIS stack or borrow
; $0, because ExecWait stores the helper exit code there and the hook compares
; that same value immediately afterwards.
!macro NOLAG_DIAG MESSAGE
  ; NSIS opens append-mode files with the file pointer at the beginning.
  ; Seek explicitly to EOF or each diagnostic overwrites the previous entry.
  ClearErrors
  FileOpen $NoLagDiagnosticHandle "$TEMP\NoLagInstallerDiagnostics.log" a
  IfErrors +3 0
  FileSeek $NoLagDiagnosticHandle 0 END
  FileWrite $NoLagDiagnosticHandle "${MESSAGE}$\r$\n"
  FileClose $NoLagDiagnosticHandle
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; Stop the old service before Windows sees any replacement driver file.
  ; The helper preserves a locked WinDivert file only when its hash is exactly the pinned release.
  !insertmacro NOLAG_DIAG "PREINSTALL: entered"
  !insertmacro NOLAG_DIAG "PREINSTALL: checking Windows PowerShell"
  ; NSIS can be a 32-bit process even for x64 packages. Prefer Sysnative so
  ; helper scripts always run in native 64-bit Windows PowerShell and the
  ; intended HKLM registry view. Sysnative is visible only to 32-bit processes.
  StrCpy $NoLagPowerShell "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists "$NoLagPowerShell" nolag_powershell_ready
    StrCpy $NoLagPowerShell "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    IfFileExists "$NoLagPowerShell" nolag_powershell_ready
      DetailPrint "Windows PowerShell was not found at the native or System32 path."
      MessageBox MB_ICONSTOP "Windows PowerShell 5.1 is required to safely install NoLag." /SD IDOK
      Abort
  nolag_powershell_ready:
  !insertmacro NOLAG_DIAG "PREINSTALL: PowerShell executable exists"
  SetOutPath "$PLUGINSDIR"
  File "${NO_LAG_HOOK_DIR}\Prepare-NoLagUpgrade.ps1"
  IfFileExists "$PLUGINSDIR\Prepare-NoLagUpgrade.ps1" nolag_upgrade_helper_ready
    DetailPrint "The NoLag upgrade preflight helper could not be extracted."
    MessageBox MB_ICONSTOP "NoLag could not extract its installer safety helper. Setup has stopped." /SD IDOK
    Abort
  nolag_upgrade_helper_ready:
  !insertmacro NOLAG_DIAG "PREINSTALL: upgrade helper extracted"
  !insertmacro NOLAG_DIAG "PREINSTALL: executing upgrade helper"
  DetailPrint "Stopping NoLag and checking existing WinDivert files..."
  ExecWait '"$NoLagPowerShell" -NoProfile -ExecutionPolicy Bypass -File "$PLUGINSDIR\Prepare-NoLagUpgrade.ps1" -InstallRoot "$INSTDIR" -MarkerDirectory "$PLUGINSDIR"' $0
  DetailPrint "NoLag upgrade preflight returned exit code $0."
  !insertmacro NOLAG_DIAG "PREINSTALL: upgrade helper returned exit code $0"
  IntCmp $0 0 nolag_upgrade_ready nolag_upgrade_failed nolag_upgrade_failed
  nolag_upgrade_failed:
    !insertmacro NOLAG_DIAG "PREINSTALL: aborting because upgrade helper returned a nonzero exit code"
    MessageBox MB_ICONSTOP "NoLag could not safely prepare the existing service/driver files (exit code $0). Setup has stopped. Close NoLag and restart Windows before trying again. Do not choose Ignore for a driver file." /SD IDOK
    Abort
  nolag_upgrade_ready:
  !insertmacro NOLAG_DIAG "PREINSTALL: safety checks passed"
  ; PREINSTALL extracted its helper into $PLUGINSDIR. Restore Tauri's
  ; install output directory before Tauri extracts the desktop executable.
  SetOutPath "$INSTDIR"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  !insertmacro NOLAG_DIAG "POSTINSTALL: entered"
  ; Tauri should have copied the native desktop binary and generated the shortcuts
  ; before this hook runs. Fail loudly rather than leave a successful-looking
  ; installation with a shortcut that points to a missing executable.
  IfFileExists "$INSTDIR\nolag-desktop.exe" nolag_desktop_binary_present
    MessageBox MB_ICONSTOP "The NoLag desktop executable was not installed. Setup cannot finish safely. Please restart Windows and reinstall." /SD IDOK
    Abort
  nolag_desktop_binary_present:

  SetOutPath "$INSTDIR"
  File "${NO_LAG_HOOK_DIR}\package-resources\nolag-service.exe"
  File "${NO_LAG_HOOK_DIR}\package-resources\windivert-manifest.json"

  CreateDirectory "$INSTDIR\drivers"
  SetOutPath "$INSTDIR\drivers"

  IfFileExists "$PLUGINSDIR\keep-WinDivert.dll" nolag_keep_windivert_dll nolag_copy_windivert_dll
  nolag_copy_windivert_dll:
    File "${NO_LAG_HOOK_DIR}\package-resources\drivers\WinDivert.dll"
    Goto nolag_windivert_dll_done
  nolag_keep_windivert_dll:
    DetailPrint "Keeping the already verified WinDivert.dll; Windows still has the file open."
  nolag_windivert_dll_done:

  IfFileExists "$PLUGINSDIR\keep-WinDivert64.sys" nolag_keep_windivert_sys nolag_copy_windivert_sys
  nolag_copy_windivert_sys:
    File "${NO_LAG_HOOK_DIR}\package-resources\drivers\WinDivert64.sys"
    Goto nolag_windivert_sys_done
  nolag_keep_windivert_sys:
    DetailPrint "Keeping the already verified WinDivert64.sys; Windows still has the driver image loaded."
  nolag_windivert_sys_done:

  CreateDirectory "$INSTDIR\third_party"
  SetOutPath "$INSTDIR\third_party"
  File "${NO_LAG_HOOK_DIR}\package-resources\third_party\WinDivert-LICENSE.txt"
  File "${NO_LAG_HOOK_DIR}\package-resources\third_party\WinDivert-2.2.2-Source.zip"

  CreateDirectory "$INSTDIR\scripts"
  SetOutPath "$INSTDIR\scripts"
  File "${NO_LAG_HOOK_DIR}\Register-NoLagService.ps1"
  File "${NO_LAG_HOOK_DIR}\Remove-NoLagService.ps1"

  DetailPrint "Registering the NoLag Windows service..."
  IfFileExists "$NoLagPowerShell" nolag_register_powershell_ready
    MessageBox MB_ICONSTOP "Windows PowerShell 5.1 is required to register the NoLag service." /SD IDOK
    Abort
  nolag_register_powershell_ready:
  IfFileExists "$INSTDIR\scripts\Register-NoLagService.ps1" nolag_register_helper_ready
    MessageBox MB_ICONSTOP "The NoLag service registration helper is missing. Setup cannot finish safely." /SD IDOK
    Abort
  nolag_register_helper_ready:
  Delete "$TEMP\NoLagServiceRegistration.log"
  ExecWait '"$NoLagPowerShell" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\scripts\Register-NoLagService.ps1" -InstallRoot "$INSTDIR"' $0
  DetailPrint "NoLag service registration returned exit code $0."
  !insertmacro NOLAG_DIAG "POSTINSTALL: service registration returned exit code $0"
  IntCmp $0 0 service_registered service_failed service_failed
  service_failed:
    !insertmacro NOLAG_DIAG "POSTINSTALL: service registration failed; see NoLagServiceRegistration.log in the installer temporary directory"
    MessageBox MB_ICONSTOP "NoLag could not register or start its Windows service (exit code $0). The detailed reason is in NoLagServiceRegistration.log in your Windows temporary folder." /SD IDOK
    Abort
  service_registered:
  !insertmacro NOLAG_DIAG "POSTINSTALL: service registration passed"
  ; Restore the normal install working directory for any finish-page launch action.
  SetOutPath "$INSTDIR"
  !insertmacro NOLAG_DIAG "POSTINSTALL: hook completed"
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro NOLAG_DIAG "UNINSTALL: entered"
  DetailPrint "Stopping and removing the NoLag Windows service..."
  ; Mirror PREINSTALL: prefer native 64-bit PowerShell when uninstall is
  ; launched by 32-bit NSIS so the 64-bit protected registry key is removed.
  StrCpy $NoLagPowerShell "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists "$NoLagPowerShell" nolag_uninstall_powershell_ready
    StrCpy $NoLagPowerShell "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    IfFileExists "$NoLagPowerShell" nolag_uninstall_powershell_ready
      MessageBox MB_ICONSTOP "Windows PowerShell 5.1 is required to safely remove the NoLag service." /SD IDOK
      Abort
  nolag_uninstall_powershell_ready:
  IfFileExists "$INSTDIR\scripts\Remove-NoLagService.ps1" nolag_uninstall_helper_ready
    MessageBox MB_ICONSTOP "The NoLag service removal helper is missing. NoLag files have been left in place." /SD IDOK
    Abort
  nolag_uninstall_helper_ready:
  Delete "$TEMP\NoLagServiceRemoval.log"
  !insertmacro NOLAG_DIAG "UNINSTALL: invoking service-removal helper"
  ExecWait '"$NoLagPowerShell" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\scripts\Remove-NoLagService.ps1"' $0
  DetailPrint "NoLag service removal returned exit code $0."
  !insertmacro NOLAG_DIAG "UNINSTALL: service-removal helper returned exit code $0"
  IntCmp $0 0 service_removed service_remove_failed service_remove_failed
  service_remove_failed:
    DetailPrint "NoLag removal log: $TEMP\NoLagServiceRemoval.log"
    MessageBox MB_ICONSTOP "NoLag could not safely stop/remove its Windows service (exit code $0). Files have been left in place. Detailed diagnostics: $TEMP\NoLagServiceRemoval.log" /SD IDOK
    Abort
  service_removed:
  ; Delete protected service configuration with native NSIS registry commands.
  ; This deliberately avoids PowerShell registry providers and their WOW64
  ; redirection differences. The installer is x64, so select the 64-bit view.
  SetRegView 64
  !insertmacro NOLAG_DIAG "UNINSTALL: selected 64-bit registry view"
  ClearErrors
  DeleteRegKey HKLM "SOFTWARE\NoLag"
  IfErrors nolag_native_registry_delete_error
    !insertmacro NOLAG_DIAG "UNINSTALL: native DeleteRegKey completed without an NSIS error"
    Goto nolag_verify_registry
  nolag_native_registry_delete_error:
    !insertmacro NOLAG_DIAG "UNINSTALL: native DeleteRegKey reported an error"
  nolag_verify_registry:
  ClearErrors
  ReadRegStr $NoLagRegistryCheck HKLM "SOFTWARE\NoLag" "InstallerUserSid"
  IfErrors nolag_registry_removed
  !insertmacro NOLAG_DIAG "UNINSTALL: SID value remains; trying Windows 64-bit reg.exe fallback"
  StrCpy $NoLagRegExe "$WINDIR\Sysnative\reg.exe"
  IfFileExists "$NoLagRegExe" nolag_reg_exe_ready
    StrCpy $NoLagRegExe "$WINDIR\System32\reg.exe"
    IfFileExists "$NoLagRegExe" nolag_reg_exe_ready
      !insertmacro NOLAG_DIAG "UNINSTALL: reg.exe was not found"
      MessageBox MB_ICONSTOP "NoLag removed its service but could not find reg.exe to clean the protected registry key. Application files have been left in place." /SD IDOK
      Abort
  nolag_reg_exe_ready:
  ExecWait '"$NoLagRegExe" delete "HKLM\SOFTWARE\NoLag" /f /reg:64' $NoLagRegExitCode
  DetailPrint "64-bit reg.exe cleanup returned exit code $NoLagRegExitCode."
  !insertmacro NOLAG_DIAG "UNINSTALL: reg.exe fallback returned exit code $NoLagRegExitCode"
  ClearErrors
  ReadRegStr $NoLagRegistryCheck HKLM "SOFTWARE\NoLag" "InstallerUserSid"
  IfErrors nolag_registry_removed
  !insertmacro NOLAG_DIAG "UNINSTALL: registry SID remains after native NSIS and reg.exe deletion attempts"
  DetailPrint "Protected NoLag registry key still exists after native cleanup."
  MessageBox MB_ICONSTOP "NoLag removed its service, but Windows still has the protected registry key. Application files have been left in place. Please contact support before reinstalling." /SD IDOK
  Abort
  nolag_registry_removed:
  !insertmacro NOLAG_DIAG "UNINSTALL: protected registry SID value is absent"
  DetailPrint "Protected 64-bit HKLM\SOFTWARE\NoLag configuration removed and verified."
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; The custom payload is outside Tauri's resource manifest. Remove only these files.
  ; Use a neutral working directory before removing folders under $INSTDIR.
  !insertmacro NOLAG_DIAG "POSTUNINSTALL: entered"
  SetOutPath "$TEMP"
  Delete "$INSTDIR\nolag-service.exe"
  Delete "$INSTDIR\windivert-manifest.json"
  Delete "$INSTDIR\drivers\WinDivert.dll"
  ClearErrors
  Delete /REBOOTOK "$INSTDIR\drivers\WinDivert64.sys"
  IfErrors nolag_driver_delete_error
    !insertmacro NOLAG_DIAG "POSTUNINSTALL: WinDivert64.sys deletion succeeded or was queued for reboot"
    Goto nolag_driver_delete_done
  nolag_driver_delete_error:
    !insertmacro NOLAG_DIAG "POSTUNINSTALL: WinDivert64.sys Delete /REBOOTOK reported an error"
  nolag_driver_delete_done:
  ClearErrors
  RMDir /REBOOTOK "$INSTDIR\drivers"
  IfErrors nolag_driver_directory_error
    !insertmacro NOLAG_DIAG "POSTUNINSTALL: drivers directory deletion succeeded or was queued for reboot"
    Goto nolag_driver_directory_done
  nolag_driver_directory_error:
    !insertmacro NOLAG_DIAG "POSTUNINSTALL: drivers directory RMDir /REBOOTOK reported an error"
  nolag_driver_directory_done:
  Delete "$INSTDIR\third_party\WinDivert-LICENSE.txt"
  Delete "$INSTDIR\third_party\WinDivert-2.2.2-Source.zip"
  RMDir "$INSTDIR\third_party"
  Delete "$INSTDIR\scripts\Register-NoLagService.ps1"
  Delete "$INSTDIR\scripts\Remove-NoLagService.ps1"
  RMDir "$INSTDIR\scripts"
  Delete /REBOOTOK "$INSTDIR\uninstall.exe"
  RMDir /REBOOTOK "$INSTDIR"
  !insertmacro NOLAG_DIAG "POSTUNINSTALL: completed"
!macroend
