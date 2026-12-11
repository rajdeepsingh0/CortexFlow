@echo off
cd /d "%~dp0"
docker info >nul 2>&1
if errorlevel 1 (
  echo Docker is not running. Open Docker Desktop, wait for "Engine running", then try again.
  pause
  exit /b 1
)
if exist .env.txt if not exist .env (
  ren .env.txt .env
  echo Renamed .env.txt to .env
)
if not exist .env (
  copy .env.example .env >nul
  echo Created the .env file. Open it in Notepad, paste your ANTHROPIC_API_KEY, save, then run start.bat again.
  echo ^(The dashboard works without it, using rules only.^)
  echo.
)
findstr /b /c:"ANTHROPIC_API_KEY=sk-" .env >nul 2>&1
if errorlevel 1 (
  echo [warning] No LLM key found in .env ^(line must look like ANTHROPIC_API_KEY=sk-ant-...^). AI will be OFF.
  echo.
)
rem remove the dashboard of the OLD "PipelineGuard" version if it is still running (it would block the port)
docker rm -f pipelineguard-dashboard-1 >nul 2>&1
set "DASHBOARD_PORT=8080"
if exist .env for /f "tokens=1,* delims==" %%A in ('findstr /b "DASHBOARD_PORT=" .env') do set "DASHBOARD_PORT=%%B"
if "%DASHBOARD_PORT%"=="" set "DASHBOARD_PORT=8080"
echo Building and starting CortexFlow (first time takes 1-3 minutes)...
docker compose up -d --build --force-recreate dashboard
if errorlevel 1 (
  echo.
  echo Something went wrong. If the message says "port is already allocated", open the .env file,
  echo set DASHBOARD_PORT=8090 ^(any free number^), save, and run start.bat again.
  pause
  exit /b 1
)
echo.
echo ---- Testing the LLM API from inside Docker ----
docker compose run --rm llm-check
echo ---------------------------------------------------
echo.
echo Dashboard is ready: http://localhost:%DASHBOARD_PORT%
start http://localhost:%DASHBOARD_PORT%
pause
