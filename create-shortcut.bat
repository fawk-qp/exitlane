@echo off
title ExitLane
setlocal EnableExtensions DisableDelayedExpansion
set "EXITLANE_ROOT=%~dp0"
if not exist "%EXITLANE_ROOT%exitlane.exe" goto missing
powershell.exe -NoProfile -NonInteractive -Command ^
  "$ErrorActionPreference = 'Stop'; try {" ^
  "$desktop = [Environment]::GetFolderPath('Desktop');" ^
  "$root = $env:EXITLANE_ROOT;" ^
  "$shell = New-Object -ComObject WScript.Shell;" ^
  "$link = $shell.CreateShortcut((Join-Path $desktop 'ExitLane.lnk'));" ^
  "$link.TargetPath = Join-Path $root 'exitlane.exe';" ^
  "$link.WorkingDirectory = $root;" ^
  "$link.IconLocation = (Join-Path $root 'exitlane.exe') + ',0';" ^
  "$link.WindowStyle = 1; $link.Save()" ^
  "} catch { exit 1 }"
if errorlevel 1 (
    echo Could not save the desktop shortcut.
    exit /b 1
)
echo ExitLane shortcut created.
exit /b 0

:missing
echo Keep this script next to exitlane.exe.
exit /b 1
