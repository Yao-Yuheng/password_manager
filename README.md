# Local Password Manager

A local-only password manager with:
- Python CLI for secure vault operations
- Flask local web app (HTML/CSS/JavaScript frontend)
- Native desktop app (Tkinter)
- AES-GCM encryption via `cryptography`
- SQLite storage with encrypted secrets

## Security model

- Your master password is never stored.
- A key is derived from your master password using PBKDF2-HMAC-SHA256.
- Stored passwords and notes are encrypted with AES-GCM.
- Data remains on your machine in `vault.db`.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Run CLI mode

```bash
python main.py cli init
python main.py cli add github my-username --notes "personal account"
python main.py cli list
python main.py cli get 1
python main.py cli update 1 github my-username --notes "updated"
python main.py cli delete 1
```

You will be prompted for your master password and entry password as needed.

## Run web mode

```bash
python main.py web
```

Open `http://127.0.0.1:5000` in your browser.

## Run desktop mode (taskbar app)

```bash
py main.py desktop
```

This opens a native Windows desktop app window that shows in the taskbar.

Or on Windows, double-click `launch_desktop.bat`.

## Build a Windows executable (.exe)

Install PyInstaller:

```bash
pip install pyinstaller
```

Build:

```bash
py -m PyInstaller --noconfirm --onefile --name PasswordVaultApp main.py
```

Run the generated app from:

```text
dist\PasswordVaultApp.exe
```

Then right-click the running app icon in the taskbar and choose "Pin to taskbar".

You can also run `build_exe.bat` to install PyInstaller and build automatically.

## Optional database location

Set environment variable `PM_DB_PATH` to use a custom vault database location.

PowerShell example:

```powershell
$env:PM_DB_PATH = "C:\Users\you\secure\my-vault.db"
python main.py cli list
```

## Project layout

- `main.py`: entry point (`cli` or `web` mode)
- `password_manager/desktop.py`: native desktop UI
- `password_manager/crypto.py`: key derivation and encryption/decryption
- `password_manager/storage.py`: SQLite vault operations
- `password_manager/cli.py`: command line interface
- `password_manager/web.py`: Flask API + page serving
- `templates/index.html`: web app shell
- `static/style.css`: styling
- `static/app.js`: browser logic
- `launch_desktop.bat`: one-click desktop launch on Windows
- `build_exe.bat`: one-click executable build on Windows
