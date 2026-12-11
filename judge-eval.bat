@echo off
rem Drag a FOLDER of labelled logs onto this file. File names: <category>__anything.log
rem categories: network_flaky runner_issue out_of_memory disk_full timeout dependency_error missing_secret
rem             permission_auth docker_error infra_error build_error lint_error test_failure
cd /d "%~dp0"
set "SRC=%~1"
if "%SRC%"=="" set /p SRC=Paste the folder path with labelled logs: 
set "SRC=%SRC:"=%"
if exist logs\judge rmdir /s /q logs\judge
mkdir logs\judge
xcopy /y /q "%SRC%\*.log" logs\judge\ >nul
xcopy /y /q "%SRC%\*.txt" logs\judge\ >nul
if not exist out mkdir out
docker compose run --rm guard eval --cases /logs/judge --ai --out /out
pause
