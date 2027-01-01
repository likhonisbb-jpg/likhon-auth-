@echo off
setlocal enabledelayedexpansion
title Auto Update GitHub - Likhon Auth
cd /d "%~dp0"

echo ============================================
echo     Auto-Updating Likhon Auth to GitHub
echo ============================================
echo.

where git >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Git is not installed! Opening web upload instead...
    start https://github.com/likhonisbb-jpg/likhon-auth-/upload/main
    pause
    exit /b 1
)

if not exist ".git" (
    git init
)
git config user.name "likhonisbb-jpg"
git config user.email "likhonisbb-jpg@users.noreply.github.com"
git branch -M main

git add .
git commit -m "Auto update Likhon Auth" >nul 2>nul

:: Check if saved GitHub token exists for 1-click silent push
if exist ".github_token" (
    set /p GH_TOKEN=<.github_token
    if not "!GH_TOKEN!"=="" (
        echo Pushing with saved token...
        git push "https://likhonisbb-jpg:!GH_TOKEN!@github.com/likhonisbb-jpg/likhon-auth-.git" main --force
        if not errorlevel 1 (
            echo.
            echo [SUCCESS] All updates pushed to GitHub!
            echo Now click "Manual Deploy -> Deploy latest commit" on Render.
            pause
            exit /b 0
        )
        echo [WARN] Saved token failed. Let's refresh it...
        del /f /q ".github_token" >nul 2>nul
    )
)

echo.
echo [FIRST-TIME SETUP] Opening GitHub Token page in Chrome...
echo 1. Click the green "Generate token" button at the bottom.
echo 2. Copy the token (starts with ghp_...) and paste it below.
echo    (You only need to do this ONCE! Future clicks are 100%% automatic.)
echo.
start "" "https://github.com/settings/tokens/new?scopes=repo&description=LikhonAuthAutoPush"

set /p GH_TOKEN="Paste your GitHub Token (ghp_...) and press Enter: "
if "!GH_TOKEN!"=="" (
    echo [CANCELLED] No token entered.
    pause
    exit /b 1
)

echo !GH_TOKEN!>.github_token
git push "https://likhonisbb-jpg:!GH_TOKEN!@github.com/likhonisbb-jpg/likhon-auth-.git" main --force
if errorlevel 1 (
    echo [ERROR] Push failed! Please check the token and try again.
    del /f /q ".github_token" >nul 2>nul
    pause
    exit /b 1
)

echo.
echo ============================================
echo  [SUCCESS] Updated GitHub automatically!
echo  Saved token for future 1-click updates.
echo  Now click "Manual Deploy" on Render!
echo ============================================
pause
