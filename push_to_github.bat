@echo off
title Push Likhon Auth to GitHub
cd /d "%~dp0"

where git >nul 2>nul
if errorlevel 1 (
    echo [INFO] Git is not installed on this PC.
    echo Opening GitHub Web Upload page in your browser...
    start https://github.com/likhonisbb-jpg/likhon-auth-/upload/main
    pause
    exit /b 0
)

if not exist ".git" (
    git init
)
git config user.name "likhonisbb-jpg"
git config user.email "likhonisbb-jpg@users.noreply.github.com"
git branch -M main
git remote remove origin 2>nul
git remote add origin https://likhonisbb-jpg@github.com/likhonisbb-jpg/likhon-auth-.git
git add .
git commit -m "Deploy Likhon Auth"
(echo protocol=https& echo host=github.com& echo.) | git credential reject 2>nul
git push -u origin main --force

echo.
echo ============================================
echo  Done! Now click "Manual Deploy" on Render!
echo ============================================
pause
