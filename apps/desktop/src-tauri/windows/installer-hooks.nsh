!define NO_LAG_HOOK_DIR "${__FILEDIR__}"

!macro NSIS_HOOK_POSTINSTALL
  SetOutPath "$INSTDIR"
  File "${NO_LAG_HOOK_DIR}\package-resources\nolag-service.exe"
  File "${NO_LAG_HOOK_DIR}\package-resources\windivert-manifest.json"

  CreateDirectory "$INSTDIR\drivers"
  SetOutPath "$INSTDIR\drivers"
  File "${NO_LAG_HOOK_DIR}\package-resources\drivers\WinDivert.dll"
  File "${NO_LAG_HOOK_DIR}\package-resources\drivers\WinDivert64.sys"

  CreateDirectory "$INSTDIR\third_party"
  SetOutPath "$INSTDIR\third_party"
  File "${NO_LAG_HOOK_DIR}\package-resources\third_party\WinDivert-LICENSE.txt"
  File "${NO_LAG_HOOK_DIR}\package-resources\third_party\WinDivert-2.2.2-Source.zip"

  CreateDirectory "$INSTDIR\scripts"
  SetOutPath "$INSTDIR\scripts"
  File "${NO_LAG_HOOK_DIR}\Register-NoLagService.ps1"
  File "${NO_LAG_HOOK_DIR}\Remove-NoLagService.ps1"

  DetailPrint "Registering the NoLag Windows service..."
  ExecWait '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\scripts\Register-NoLagService.ps1" -InstallRoot "$INSTDIR"' $0
  IntCmp $0 0 service_registered service_failed service_failed
  service_failed:
    MessageBox MB_ICONSTOP "NoLag could not register or start its Windows service (exit code $0)."
    Abort
  service_registered:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Stopping and removing the NoLag Windows service..."
  ExecWait '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\scripts\Remove-NoLagService.ps1"' $0
  IntCmp $0 0 service_removed service_remove_failed service_remove_failed
  service_remove_failed:
    MessageBox MB_ICONSTOP "NoLag could not safely stop/remove its Windows service (exit code $0). NoLag files have been left in place."
    Abort
  service_removed:
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; The custom payload is outside Tauri's resource manifest. Remove only these files.
  ; Use a neutral working directory before removing folders under $INSTDIR.
  SetOutPath "$TEMP"
  Delete "$INSTDIR\nolag-service.exe"
  Delete "$INSTDIR\windivert-manifest.json"
  Delete "$INSTDIR\drivers\WinDivert.dll"
  Delete "$INSTDIR\drivers\WinDivert64.sys"
  RMDir "$INSTDIR\drivers"
  Delete "$INSTDIR\third_party\WinDivert-LICENSE.txt"
  Delete "$INSTDIR\third_party\WinDivert-2.2.2-Source.zip"
  RMDir "$INSTDIR\third_party"
  Delete "$INSTDIR\scripts\Register-NoLagService.ps1"
  Delete "$INSTDIR\scripts\Remove-NoLagService.ps1"
  RMDir "$INSTDIR\scripts"
  ; NSIS cannot delete the running uninstaller. Queue it and the now-empty
  ; install directory for removal on reboot, without recursively deleting user files.
  Delete /REBOOTOK "$INSTDIR\uninstall.exe"
  RMDir /REBOOTOK "$INSTDIR"
!macroend
