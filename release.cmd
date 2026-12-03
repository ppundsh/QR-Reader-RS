@echo off
rem Release: release.cmd <x.y.z> [-Force]   (see scripts\release.ps1)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\release.ps1" %*
set EXITCODE=%ERRORLEVEL%
echo.
pause
exit /b %EXITCODE%
