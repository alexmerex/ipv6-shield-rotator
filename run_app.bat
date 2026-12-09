@echo off
cd /d "%~dp0"
start "" pythonw.exe -m src.desktop_shell
if errorlevel 1 (
    python.exe -m src.desktop_shell
)
