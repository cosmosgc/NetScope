@echo off
setlocal
cd /d "%~dp0"

where uv >nul 2>nul
if errorlevel 1 (
    echo ERROR: uv was not found.
    echo Install uv from https://docs.astral.sh/uv/getting-started/installation/
    pause
    exit /b 1
)

echo Installing Python 3.12 and project dependencies...
uv python install 3.12
if errorlevel 1 goto :failed

uv sync --extra dev
if errorlevel 1 goto :failed

echo.
echo Setup complete. Run run.bat to start NetScope.
pause
exit /b 0

:failed
echo.
echo Setup failed. Check the error above and try again.
pause
exit /b 1
