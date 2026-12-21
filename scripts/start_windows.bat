@echo off
cd /d "%~dp0\.."
if not exist ".venv" (
  python -m venv .venv
  .venv\Scripts\pip install -q -r requirements.txt
)
.venv\Scripts\python.exe desktop_launcher.py
pause
