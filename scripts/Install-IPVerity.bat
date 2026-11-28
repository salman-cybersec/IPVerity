@echo off
setlocal
title Install IPVerity
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-IPVerity.ps1"
if errorlevel 1 (
  echo.
  echo IPVerity installation did not complete. Please share this message.
  pause
  exit /b 1
)
echo.
echo IPVerity is installed. Use the new desktop shortcut to open it.
pause
