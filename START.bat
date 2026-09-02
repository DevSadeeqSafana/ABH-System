@echo off
title ABH WORLDWIDE MULTIPURPOSE COMPANY - Server
color 0A
cls
echo.
echo  ============================================================
echo    ABH WORLDWIDE MULTIPURPOSE COMPANY
echo    Inventory ^& Sales Management System
echo  ============================================================
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo  [ERROR] Python is not installed.
    echo.
    echo  Download from: https://www.python.org/downloads/
    echo  IMPORTANT: Tick "Add Python to PATH" during install.
    echo.
    pause
    exit /b
)

echo  Setting up... please wait...
pip install -r requirements.txt --quiet --disable-pip-version-check
if errorlevel 1 (
    echo  [WARNING] One or more optional packages failed to install ^(this is
    echo  usually just psycopg2-binary, only needed for the online/Postgres
    echo  side ^- this computer doesn't need it^). Retrying with just what
    echo  this computer actually needs to run...
    pip install flask flask-sqlalchemy werkzeug pyscrypt requests --quiet --disable-pip-version-check
    if errorlevel 1 (
        echo.
        echo  [ERROR] Setup failed. Check your internet connection and try again.
        echo.
        pause
        exit /b
    )
)

echo  Starting server...
echo.
echo  ============================================================
echo   Once started, this computer opens automatically.
echo   Other devices on the same WiFi: check the network address
echo   printed below and type it into any browser.
echo  ============================================================
echo.

python app.py

echo.
echo  Server stopped.
pause
