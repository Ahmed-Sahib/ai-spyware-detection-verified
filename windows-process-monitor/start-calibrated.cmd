@echo off
setlocal
set "RUN=%~dp0data\calibration\20261118-200506-27712e"
call "%~dp0start-ai.cmd" --port 8766 --model "%RUN%\model.joblib" --database "%RUN%\live.sqlite3" %*

