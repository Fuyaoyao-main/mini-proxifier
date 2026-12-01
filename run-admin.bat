@echo off
chcp 65001 >nul
cd /d "%~dp0"

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges for WinDivert driver...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

if not exist "%~dp0WinDivert.dll" (
    echo [ERROR] Missing WinDivert.dll beside mini-proxifier.exe!
    echo Please extract x64\WinDivert.dll and x64\WinDivert64.sys from WinDivert-2.2.2-A.zip into:
    echo   %~dp0
    pause
    exit /b 1
)

if not exist "%~dp0WinDivert64.sys" (
    echo [ERROR] Missing WinDivert64.sys beside mini-proxifier.exe!
    echo Please extract x64\WinDivert.dll and x64\WinDivert64.sys from WinDivert-2.2.2-A.zip into:
    echo   %~dp0
    pause
    exit /b 1
)

echo Starting Mini-Proxifier (Ctrl+C to stop cleanly)...
"%~dp0mini-proxifier.exe" -config "%~dp0config.json"
echo.
pause
