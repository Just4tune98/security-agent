@echo off
echo STARTING SECURITY AGENT V2.0...
echo.
.\venv\Scripts\python.exe -m uvicorn main:app
pause
