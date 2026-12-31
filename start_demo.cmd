@echo off
rem Starts the detector in Docker (inside Ubuntu under WSL) and opens its screen.
rem Keep this window open: Windows stops Ubuntu, and the detector with it, when the window closes.
title XDR phishing detector
echo Starting the detector. The first time takes a few minutes...
wsl -d Ubuntu --cd "%~dp0." --exec bash -c "docker compose up -d --wait && (explorer.exe http://127.0.0.1:8501; echo; echo Ready at http://127.0.0.1:8501 - close this window to stop) && exec bash"
pause
