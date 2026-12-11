@echo off
setlocal
echo.
echo  Push the CortexFlow demo repo to GitHub
echo  (Create an EMPTY private repo on github.com first, then paste its URL.)
echo.
set /p URL=Repo URL (https://github.com/you/name.git): 
if "%URL%"=="" (echo No URL given. & exit /b 1)
if exist .env (echo NOTE: .env is listed in .gitignore and will NOT be pushed.)
git init
git add .
git commit -m "CortexFlow demo repo"
git branch -M main
git remote remove origin 2>nul
git remote add origin %URL%
git push -u origin main
echo.
echo  Next: open DEMO_REPO_GUIDE.md and follow step 1.3 onwards.
pause
