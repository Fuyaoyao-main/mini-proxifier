@echo off
chcp 65001 >nul
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo [1/3] Terminating any running mini-proxifier.exe ...
taskkill /F /IM mini-proxifier.exe >nul 2>&1

echo [2/3] Stopping WinDivert driver service if still loaded ...
sc stop WinDivert >nul 2>&1
sc delete WinDivert >nul 2>&1

echo [3/3] Checking status:
sc query WinDivert 2>&1 | findstr /I "STATE 1060"
echo Done! Network stack is clean (no reboot needed).
pause
