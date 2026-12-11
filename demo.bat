@echo off
cd /d "%~dp0"
if not exist out mkdir out
docker compose run --rm demo
pause
