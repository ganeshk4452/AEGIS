@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (set "PY=python") else (set "PY=py -3")
%PY% -m pip install -r requirements.txt
if errorlevel 1 goto failed
echo.
echo AEGIS AI is starting. Open http://127.0.0.1:8000 in your browser.
%PY% server.py
pause
exit /b
:failed
echo Dependency installation failed. Check Python and internet connectivity.
pause
exit /b 1
