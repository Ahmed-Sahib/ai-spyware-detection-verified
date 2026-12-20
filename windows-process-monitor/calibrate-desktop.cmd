@echo off
setlocal
call "%~dp0resolve-python.cmd"
if errorlevel 1 (
    pause
    exit /b 1
)
echo Starting Windows desktop calibration...
"%MONITOR_PYTHON%" %MONITOR_PYTHON_ARGS% -B -u "%~dp0calibrate_desktop.py" --launch %*
set "MONITOR_STATUS=%errorlevel%"
if not "%MONITOR_STATUS%"=="0" pause
exit /b %MONITOR_STATUS%
