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


def main() -> None:
    host = os.environ.get("SHIELD_HOST", "127.0.0.1")
    port = int(os.environ.get("SHIELD_PORT", "8080"))

    if not os.environ.get("SHIELD_ADMIN_TOKEN"):
        token = secrets.token_urlsafe(18)
        os.environ["SHIELD_ADMIN_TOKEN"] = token
        print("=" * 60)
        print("  AI-Schild v1.0.0 gestart (Mac / Windows / Linux / Web)")
        print(f"  Dashboard:   http://{host}:{port}/")
        print(f"  Mobiele PWA: http://{host}:{port}/mobile")
        print(f"  API Docs:    http://{host}:{port}/api/docs")
        print(f"  Admin Token: {token}")
        print("=" * 60)
    else:
        print(f"AI-Schild v1.0.0 gestart op http://{host}:{port}/")

    from app.main import app

    if os.environ.get("SHIELD_NO_BROWSER", "0") != "1":
        threading.Thread(target=open_browser_later, args=(f"http://{host}:{port}/",), daemon=True).start()

    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    # Ensure PyInstaller frozen binaries can find bundled static files
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        os.chdir(sys._MEIPASS)
    main()
