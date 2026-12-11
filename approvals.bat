@echo off
cd /d "%~dp0"
docker compose run --rm guard approvals list
echo.
echo To decide: use the dashboard (Human approvals card) or
echo   docker compose run --rm guard approvals approve AP-ID --by YOURNAME
pause
