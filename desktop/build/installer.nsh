; Keep the folder chooser while skipping the installation-scope question.
; Use the current Windows account, matching the app's credentials and results.
!macro customInstallMode
  !ifndef BUILD_UNINSTALLER
    StrCpy $isForceCurrentInstall "1"
  !endif
!macroend
