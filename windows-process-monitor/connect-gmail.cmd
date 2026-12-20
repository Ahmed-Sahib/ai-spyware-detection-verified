@echo off
setlocal
if "%~1"=="" (
    echo Pass the path to your Google desktop OAuth client JSON.
    exit /b 1
)
call "%~dp0resolve-python.cmd"
if errorlevel 1 exit /b 1
"%MONITOR_PYTHON%" %MONITOR_PYTHON_ARGS% -B -c "import google_auth_oauthlib, requests" >nul 2>&1
if errorlevel 1 (
    echo Gmail dependencies are missing. See the Gmail setup in README.md.
    exit /b 1
)
"%MONITOR_PYTHON%" %MONITOR_PYTHON_ARGS% -B "%~dp0gmail_scan.py" "%~1"
exit /b %errorlevel%
