@echo off
chcp 65001 >nul
rem Installs automatic collection on this PC (one time, needs admin).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-autostart.ps1"
