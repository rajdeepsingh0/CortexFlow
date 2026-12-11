@echo off
cd /d "%~dp0"
if not exist out mkdir out
echo Measuring HELD-OUT failures with rules + LLM (about 41 small API calls)...
docker compose run --rm guard eval --ai --heldout-only --out /out
echo.
echo Report saved in the out folder (eval-report.md). Put the held-out number on your slide.
pause
