@echo off
title Likhon Auth Server
cd /d "%~dp0"

echo ============================================
echo         Starting Likhon Auth Server
echo ============================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH!
    echo Download Python from https://www.python.org/downloads/
    echo Make sure to check "Add Python to PATH" during installation.
    pause
    exit /b 1
)

if not exist "venv\Scripts\python.exe" (
    echo [1/3] Creating virtual environment...
    python -m venv venv
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
)

echo [2/3] Installing / verifying dependencies...
venv\Scripts\python.exe -m pip install -q -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Failed to install packages from requirements.txt.
    pause
    exit /b 1
)

if not exist ".env" (
    echo [INFO] Creating .env from .env.example...
    copy /Y ".env.example" ".env" >nul
)

echo.
echo [3/3] Starting FastAPI server...
echo  - Admin Dashboard : http://127.0.0.1:8000/admin
echo  - API Docs        : http://127.0.0.1:8000/docs
echo  - Press CTRL+C to stop the server.
echo.

venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
pause
