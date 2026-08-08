@echo off
cd /d %~dp0
py -m pip install pyinstaller
py -m PyInstaller --noconfirm --onefile --name PasswordVaultApp main.py
echo.
echo Build complete. Run dist\PasswordVaultApp.exe
pause
