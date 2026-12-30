@echo off
setlocal
cd /d "%~dp0"

where uv >nul 2>nul
if errorlevel 1 (
    echo ERROR: uv was not found. Install uv, then run setup.bat first.
    pause
    exit /b 1
)

uv run netscope doctor
if errorlevel 1 (
    echo.
    echo Dependency check failed. See README.md for Wireshark/TShark requirements.
    pause
    exit /b 1
)

pause
