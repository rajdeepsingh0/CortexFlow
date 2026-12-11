@echo off
rem Drag a project folder onto this file (or run it and type the path).
cd /d "%~dp0"
set "TARGET_REPO=%~1"
if "%TARGET_REPO%"=="" set /p TARGET_REPO=Paste the full path of the folder to scan: 
if not exist out mkdir out
docker compose run --rm scan
pause
