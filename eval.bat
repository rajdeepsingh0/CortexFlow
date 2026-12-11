@echo off
cd /d "%~dp0"
if not exist out mkdir out
docker compose run --rm guard eval --out /out
echo.
echo Report saved in the out folder (eval-report.md / eval-report.json)
pause
