@echo off
rem Inject a failure type into a log, then diagnose it - the live-judging flow.
cd /d "%~dp0"
set "CAT=%~1"
if "%CAT%"=="" set /p CAT=Failure type (network_flaky, runner_issue, out_of_memory, disk_full, timeout, dependency_error, missing_secret, permission_auth, docker_error, infra_error, build_error, lint_error, test_failure): 
if not exist logs mkdir logs
docker compose run --rm -T guard inject --category %CAT% --seed %RANDOM% > logs\injected.log
echo ---- injected log ----
type logs\injected.log
echo ---- diagnosis ----
docker compose run --rm fix heal --log-file /logs/injected.log --path /repo
pause
