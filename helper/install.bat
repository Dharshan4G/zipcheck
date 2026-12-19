@echo off
rem Installs the Zip Checker helper for this Windows user (no admin needed).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
if errorlevel 1 (echo. & echo INSTALL FAILED - see the message above.)
pause
