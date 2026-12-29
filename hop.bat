@echo off
title ExitLane
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || goto failed
".\exitlane.exe" hop >nul 2>&1
if errorlevel 1 goto failed
echo IP rotation complete.
timeout /t 2 /nobreak >nul 2>&1
exit /b 0
:failed
echo [ERROR] Rotation failed. Check daemon status and available nodes.
pause
exit /b 1
