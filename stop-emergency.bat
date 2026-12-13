@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set "FAILED=0"

echo [1/4] Requesting graceful shutdown of MiniProxifier.exe (GUI) and mini-proxifier.exe (CLI)...
taskkill /IM MiniProxifier.exe >nul 2>&1
taskkill /IM mini-proxifier.exe >nul 2>&1
timeout /t 2 /nobreak >nul

tasklist /FI "IMAGENAME eq MiniProxifier.exe" 2>nul | find /I "MiniProxifier.exe" >nul
if %errorlevel% equ 0 (
    echo   [WARN] MiniProxifier.exe did not exit gracefully; forcing termination...
    taskkill /F /IM MiniProxifier.exe >nul 2>&1
    if !errorlevel! neq 0 (
        echo   [FAIL] Could not terminate MiniProxifier.exe.
        set "FAILED=1"
    )
)

tasklist /FI "IMAGENAME eq mini-proxifier.exe" 2>nul | find /I "mini-proxifier.exe" >nul
if %errorlevel% equ 0 (
    echo   [WARN] mini-proxifier.exe did not exit gracefully; forcing termination...
    taskkill /F /IM mini-proxifier.exe >nul 2>&1
    if !errorlevel! neq 0 (
        echo   [FAIL] Could not terminate mini-proxifier.exe.
        set "FAILED=1"
    )
)

echo [2/4] Checking WinDivert driver service state...
sc query WinDivert >nul 2>&1
set "QUERY_RC=%errorlevel%"
if %QUERY_RC% equ 1060 (
    echo   [OK] WinDivert service is not registered.
    goto :done
)
if %QUERY_RC% neq 0 (
    echo   [FAIL] Failed to query WinDivert service (sc exit code %QUERY_RC%).
    set "FAILED=1"
    goto :done
)

echo [3/4] Stopping WinDivert driver service...
sc stop WinDivert >nul 2>&1
set "STOP_RC=%errorlevel%"
if %STOP_RC% neq 0 if %STOP_RC% neq 1062 if %STOP_RC% neq 1060 (
    echo   [FAIL] sc stop WinDivert failed (exit code %STOP_RC%). Another process may still hold a WinDivert handle.
    set "FAILED=1"
    goto :done
)

set "STOPPED=0"
for /L %%i in (1,1,10) do (
    sc query WinDivert 2>nul | findstr /I "STOPPED" >nul
    if !errorlevel! equ 0 (
        set "STOPPED=1"
        goto :after_stop_wait
    )
    timeout /t 1 /nobreak >nul
)
:after_stop_wait
if !STOPPED! neq 1 (
    echo   [FAIL] Timed out waiting for WinDivert service to reach STOPPED; skipping delete.
    set "FAILED=1"
    goto :done
)

echo [4/4] Unregistering WinDivert driver service...
sc delete WinDivert >nul 2>&1
set "DEL_RC=%errorlevel%"
if %DEL_RC% neq 0 if %DEL_RC% neq 1060 (
    echo   [FAIL] sc delete WinDivert failed (exit code %DEL_RC%). Service may be marked for deletion until all handles close.
    set "FAILED=1"
    goto :done
)

sc query WinDivert >nul 2>&1
if %errorlevel% neq 1060 (
    echo   [WARN] WinDivert service still exists after delete (likely marked for deletion; reboot or close remaining consumers).
    set "FAILED=1"
)

:done
echo.
if "%FAILED%"=="0" (
    echo [OK] Verified: Mini-Proxifier processes stopped and WinDivert driver service removed.
    echo      Note: If manual Windows system proxy was previously disabled by Mini-Proxifier and forced termination occurred, verify Windows Proxy Settings.
    pause
    exit /b 0
) else (
    echo [ERROR] Emergency cleanup did NOT complete cleanly. Review the [FAIL]/[WARN] lines above.
    pause
    exit /b 1
)
