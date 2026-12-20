@echo off
setlocal
call "%~dp0resolve-python.cmd"
if errorlevel 1 (
    pause
    exit /b 1
)
"%MONITOR_PYTHON%" %MONITOR_PYTHON_ARGS% -B "%~dp0monitor.py" --model "%~dp0pilot\model.joblib" --ai-interval 1 --ai-samples 3 %*
set "MONITOR_STATUS=%errorlevel%"
if not "%MONITOR_STATUS%"=="0" pause
exit /b %MONITOR_STATUS%
