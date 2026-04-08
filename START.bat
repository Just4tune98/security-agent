@echo off
chcp 65001 >nul

REM --- Check venv exists ---
if not exist venv\Scripts\python.exe (
    echo [!] Virtual environment non trovato.
    echo [!] Lancia prima INSTALL.bat per configurare il tool.
    pause
    exit /b 1
)

echo.
echo  =======================================================
echo   SyntaX Security Agent V2  --  Starting...
echo   http://127.0.0.1:8000
echo  =======================================================
echo.
echo  Premi CTRL+C per arrestare il server.
echo.

start "" http://127.0.0.1:8000
venv\Scripts\python.exe main.py
