@echo off
chcp 65001 >nul
title WorkBuddy Diagnostic Kit (Deep)

set "HERE=%~dp0"
set "PS1=%HERE%DiagKit.ps1"

if not exist "%PS1%" (
  echo.
  echo [ERROR] DiagKit.ps1 not found.
  echo         Keep this launcher in the same folder as DiagKit.ps1
  echo.
  pause
  exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -Deep %*
set "RC=%ERRORLEVEL%"

echo.
echo ------------------------------------------------------------
if "%RC%"=="0" (
  echo Done. Reports are in the Reports folder.
) else (
  echo Finished with exit code %RC%. If no report was produced,
  echo please send the error above to your IT team.
)
echo ------------------------------------------------------------
echo.
pause
exit /b %RC%
