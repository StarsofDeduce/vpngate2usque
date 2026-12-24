@echo off
cd /d "%~dp0"
where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw "%~dp0start_gui.pyw"
) else (
    start "" python "%~dp0vpngate_to_usque.py" --gui
)
