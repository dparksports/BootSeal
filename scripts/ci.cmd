@echo off
rem BootSeal local CI - convenience wrapper for scripts\ci.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0ci.ps1"
exit /b %ERRORLEVEL%
