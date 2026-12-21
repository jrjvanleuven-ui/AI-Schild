"""
Desktop & Web launcher for AI-Schild (macOS, Windows, Linux).

Starts the FastAPI security server on a local loopback port (127.0.0.1:8080),
generates a fresh random admin token if SHIELD_ADMIN_TOKEN is not set, and
automatically opens the dashboard in the user's browser (or app window).
"""

from __future__ import annotations

import os
import secrets
import sys
import threading
import time
import webbrowser

import uvicorn


def open_browser_later(url: str, delay: float = 1.2) -> None:
    time.sleep(delay)
    try:
        webbrowser.open(url)
    except Exception:
        pass


def _ensure_streams() -> None:
    """Windowed macOS .app bundles have stdout/stderr set to None; redirect to a log file."""
    if sys.stdout is None or sys.stderr is None:
        log_dir = os.path.join(os.path.expanduser("~"), "Library", "Logs")
        if not os.path.isdir(log_dir):
            log_dir = os.path.expanduser("~")
        try:
            log_file = open(os.path.join(log_dir, "AI-Schild.log"), "a", encoding="utf-8", buffering=1)
        except Exception:
            log_file = open(os.devnull, "w", encoding="utf-8")
        if sys.stdout is None:
            sys.stdout = log_file
        if sys.stderr is None:
            sys.stderr = log_file


def _port_in_use(host: str, port: int) -> bool:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex((host, port)) == 0


def main() -> None:
    _ensure_streams()
    host = os.environ.get("SHIELD_HOST", "127.0.0.1")
    port = int(os.environ.get("SHIELD_PORT", "8080"))
    url = f"http://{host}:{port}/"

    if _port_in_use(host, port):
        if os.environ.get("SHIELD_NO_BROWSER", "0") != "1":
            webbrowser.open(url)
        return

    if not os.environ.get("SHIELD_ADMIN_TOKEN"):
        token = secrets.token_urlsafe(18)
        os.environ["SHIELD_ADMIN_TOKEN"] = token
        print("=" * 60)
        print("  AI-Schild v1.0.0 gestart (Mac / Windows / Linux / Web)")
        print(f"  Dashboard:   {url}")
        print(f"  Mobiele PWA: {url}mobile")
        print(f"  API Docs:    {url}api/docs")
        print(f"  Admin Token: {token}")
        print("=" * 60)
    else:
        print(f"AI-Schild v1.0.0 gestart op {url}")

    from app.main import app

    if os.environ.get("SHIELD_NO_BROWSER", "0") != "1":
        threading.Thread(target=open_browser_later, args=(url,), daemon=True).start()

    uvicorn.run(app, host=host, port=port, log_level="info", use_colors=False)


if __name__ == "__main__":
    # Ensure PyInstaller frozen binaries can find bundled static files
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        os.chdir(sys._MEIPASS)
    main()
