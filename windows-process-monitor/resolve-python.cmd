@echo off
set "MONITOR_PYTHON=%~dp0.venv\Scripts\python.exe"
set "MONITOR_PYTHON_ARGS="
if exist "%MONITOR_PYTHON%" exit /b 0
py -3 -c "import sys; raise SystemExit(sys.version_info < (3, 11))" >nul 2>&1
if not errorlevel 1 (
    set "MONITOR_PYTHON=py"
    set "MONITOR_PYTHON_ARGS=-3"
    exit /b 0
)
python -c "import sys; raise SystemExit(sys.version_info < (3, 11))" >nul 2>&1
if not errorlevel 1 (
    set "MONITOR_PYTHON=python"
    exit /b 0
)
set "MONITOR_PYTHON=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if exist "%MONITOR_PYTHON%" (
    set "PYTHONPATH=%~dp0..\..\work\ai-dependencies;%PYTHONPATH%"
    exit /b 0
)
echo Python 3.11 or newer was not found. See README.md for setup.
exit /b 1
