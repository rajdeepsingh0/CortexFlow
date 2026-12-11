@echo off
rem Simulates failed pipeline runs. Shows: the agent heals or contains it, writes the incident report, emails people.
cd /d "%~dp0"
if not exist out mkdir out
docker compose run --rm incident-demo
echo.
echo Reports: out\incidents\   Emails: out\outbox\   (also visible in the dashboard)
pause
