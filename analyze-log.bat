@echo off
rem Drag a failed-run log file onto this file (or run it and paste the path).
cd /d "%~dp0"
set "LOGFILE=%~1"
if "%LOGFILE%"=="" set /p LOGFILE=Paste the full path of the log file: 
set "LOGFILE=%LOGFILE:"=%"
for %%F in ("%LOGFILE%") do set "NAME=%%~nxF"
if not exist logs mkdir logs
copy /y "%LOGFILE%" "logs\%NAME%" >nul
if errorlevel 1 (
  echo Could not read that file. Check the path and try again.
  pause
  exit /b 1
)
if not exist out mkdir out
docker compose run --rm fix heal --log-file "/logs/%NAME%" --path /repo --verify "python -m unittest discover -s tests"
pause
