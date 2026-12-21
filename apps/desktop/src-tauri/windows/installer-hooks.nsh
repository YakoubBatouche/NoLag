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
