@echo off
rem Runs the 24/7 watcher: checks GitHub every few minutes for failed runs (at any time of day), heals/contains them, writes reports, sends emails.
rem Needs GITHUB_TOKEN and GITHUB_REPOSITORY in .env. Stop with stop.bat or: docker compose --profile watch down
cd /d "%~dp0"
if not exist out mkdir out
docker compose --profile watch up -d --build watcher
echo Watcher started. Logs: docker compose logs -f watcher
pause
