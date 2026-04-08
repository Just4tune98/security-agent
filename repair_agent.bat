@echo off
echo ==========================================
echo      SECURITY AGENT - REPAIR TOOL
echo ==========================================
echo.
echo This script will KILL all Python processes, DELETE venv, and clean install.
echo Use this if the tool is locked or crashing.
echo.
pause

echo.
echo [0/3] Killing stuck processes...
taskkill /F /IM python.exe /T >nul 2>&1
taskkill /F /IM uvicorn.exe /T >nul 2>&1
timeout /t 3 /nobreak >nul

echo.
echo [1/3] Removing old environment...
if exist venv echo Attempting direct delete...
if exist venv rmdir /s /q venv >nul 2>&1

if exist venv echo Delete failed. Renaming instead...
if exist venv ren venv venv_trash_%RANDOM%

if exist venv (
    echo.
    echo CRITICAL ERROR: Could not remove or rename venv.
    echo Please RESTART YOUR COMPUTER and run this again.
    pause
    exit
)

echo.
echo [2/3] Creating new environment...
python -m venv venv

echo.
echo [3/3] Installing dependencies...
call venv\Scripts\pip install -r requirements.txt

if %errorlevel% neq 0 (
    echo.
    echo ERROR: Dependency installation failed!
    echo Check your internet connection or requirements.txt
    pause
    exit
)

echo.
echo ==========================================
echo          REPAIR COMPLETE!
echo ==========================================
echo You can now run the agent normally.
pause
