@echo off
setlocal
cd /d "%~dp0"

set "PORT=5173"
set "URL=http://127.0.0.1:%PORT%/"

:: Check if already running on port 5173
netstat -ano | findstr ":%PORT% " | findstr "LISTENING" >nul 2>&1
if %errorlevel%==0 (
    echo CircuitSleuth Frontend is already running. Opening browser...
    start "" "%URL%"
    timeout /t 1 /nobreak >nul
    exit /b 0
)

:: Auto-install dependencies for teammates on first run
if not exist "node_modules" (
    echo Installing frontend dependencies for the first time...
    call npm install
    if errorlevel 1 (
        echo Failed to install dependencies. Please check Node.js installation.
        pause
        exit /b 1
    )
)

echo Starting CircuitSleuth Frontend on %URL% ...
start "CircuitSleuth Frontend Server" /min cmd /c "npm run dev -- --host 127.0.0.1 --port %PORT%"

:: Wait up to 10 seconds for the server to listen
for /l %%i in (1,1,10) do (
    netstat -ano | findstr ":%PORT% " | findstr "LISTENING" >nul 2>&1
    if not errorlevel 1 goto :open_browser
    timeout /t 1 /nobreak >nul
)

:open_browser
start "" "%URL%"
exit /b 0
