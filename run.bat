@echo off
setlocal
cd /d "%~dp0"

where uv >nul 2>nul
if errorlevel 1 (
    echo ERROR: uv was not found. Install uv, then run setup.bat first.
    pause
    exit /b 1
)

uv run netscope gui
if errorlevel 1 (
    echo.
    echo NetScope did not start. Run setup.bat and check the requirements in README.md.
    pause
    exit /b 1
)
