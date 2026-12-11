@echo off
rem SELF-HEAL a real project. Usage: fix-project.bat  (set HEAL_DIR in .env to the project folder, put the failed log in logs\failed.log)
rem The repair is WRITTEN into that folder. Use git to review or undo it. LLM patches are kept only if the verify command passes.
cd /d "%~dp0"
if not exist logs mkdir logs
if not exist out mkdir out
set "VERIFY=%~1"
if "%VERIFY%"=="" set "VERIFY=python -m unittest discover -s tests"
docker compose run --rm fix heal --log-file /logs/failed.log --path /repo --fix --verify "%VERIFY%"
pause
