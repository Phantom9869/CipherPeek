@echo off
rem Windows wrapper for the controlled browser.
rem   scripts\controlled_browser.bat en.wikipedia.org [--proxy-host IP] [--headless] [--no-hold]
setlocal
cd /d "%~dp0.."
if "%~1"=="" (
  echo usage: scripts\controlled_browser.bat SITE [--proxy-host IP] [--headless] [--no-hold]
  exit /b 2
)
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -m collector.controlled_browser %*
) else (
  py -3.11 -m collector.controlled_browser %*
)
exit /b %ERRORLEVEL%
