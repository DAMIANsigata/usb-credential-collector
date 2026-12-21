@echo off
chcp 65001 >nul
rem Removes automatic collection from this PC.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall-autostart.ps1"
