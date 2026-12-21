@echo off
chcp 65001 >nul
rem One-time setup: makes this PC collect automatically whenever a
rem USB Credential Collector stick is plugged in (no clicks needed).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup\install-autostart.ps1"
