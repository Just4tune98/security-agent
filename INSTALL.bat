@echo off
chcp 65001 >nul
echo.
echo  =======================================================
echo   SyntaX Security Agent V2 -- FIRST-TIME SETUP
echo  =======================================================
echo.

REM --- Check Python ---
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python non trovato. Installa Python 3.10+ da https://python.org
    echo         Assicurati di spuntare "Add Python to PATH" durante l'installazione.
    pause
    exit /b 1
)

echo [OK] Python trovato.

REM --- Create virtual environment ---
if exist venv (
    echo [INFO] Virtual environment gia' presente, skip creazione.
) else (
    echo [SETUP] Creazione virtual environment...
    python -m venv venv
    if errorlevel 1 (
        echo [ERROR] Impossibile creare il virtual environment.
        pause
        exit /b 1
    )
    echo [OK] Virtual environment creato.
)

REM --- Install dependencies ---
echo [SETUP] Installazione dipendenze Python...
venv\Scripts\pip install --upgrade pip --quiet
venv\Scripts\pip install -r requirements.txt --quiet
if errorlevel 1 (
    echo [ERROR] Installazione dipendenze fallita. Controlla la connessione internet.
    pause
    exit /b 1
)
echo [OK] Dipendenze installate.

REM --- Check tools ---
echo.
echo [CHECK] Verifica tools inclusi...
if exist gitleaks.exe (
    echo [OK] gitleaks.exe presente
) else (
    echo [WARN] gitleaks.exe NON trovato -- scaricalo da https://github.com/gitleaks/gitleaks/releases
)
if exist trivy.exe (
    echo [OK] trivy.exe presente
) else (
    echo [WARN] trivy.exe NON trovato -- scaricalo da https://github.com/aquasecurity/trivy/releases
)

echo.
echo  =======================================================
echo   SETUP COMPLETATO. Avvia con: START.bat
echo  =======================================================
echo.
pause
