@echo off
title ExitLane
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || goto failed
".\exitlane.exe" unhook >nul 2>&1
if errorlevel 1 goto failed
echo OpenCode service unhooked.
pause
exit /b 0
:failed
echo [ERROR] Could not unhook OpenCode. Check the CLI configuration.
pause
exit /b 1
