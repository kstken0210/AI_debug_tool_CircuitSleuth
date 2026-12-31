@echo off
setlocal

set "PORT=5173"
set "STOPPED=0"

for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":%PORT% " ^| findstr "LISTENING"') do (
    echo Stopping CircuitSleuth Frontend PID %%a...
    taskkill /PID %%a /T /F >nul 2>&1
    set "STOPPED=1"
)

:: Clean up any minimized launcher window if still open
taskkill /FI "WINDOWTITLE eq CircuitSleuth Frontend Server*" /T /F >nul 2>&1

if "%STOPPED%"=="1" (
    echo CircuitSleuth Frontend stopped.
) else (
    echo CircuitSleuth Frontend is not running.
)

timeout /t 2 /nobreak >nul
exit /b 0
