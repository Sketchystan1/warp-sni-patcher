@echo off
setlocal
cd /d "%~dp0"

where dotnet >nul 2>&1
if errorlevel 1 goto :missing
python scripts\build.py %*
exit /b %errorlevel%

:missing
echo Install .NET SDK 11 and run: dotnet workload install maui-windows
echo By default this builds Windows, Linux, and macOS. Use --windows-only for Windows.
echo macOS uses OSXCross in WSL, or a Mac with Xcode when --mac-host is supplied.
exit /b 1
