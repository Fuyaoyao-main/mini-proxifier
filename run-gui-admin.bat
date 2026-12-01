@echo off
cd /d "%~dp0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~dp0MiniProxifier.exe' -WorkingDirectory '%~dp0' -Verb RunAs"
    exit /b
)
start "" "%~dp0MiniProxifier.exe"
