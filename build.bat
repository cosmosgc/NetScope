@echo off
setlocal
cd /d "%~dp0"

where uv >nul 2>nul
if errorlevel 1 (
    echo ERROR: uv was not found. Install uv, then run setup.bat first.
    pause
    exit /b 1
)

if not exist "netscope.spec" (
    echo ERROR: netscope.spec was not found.
    pause
    exit /b 1
)

echo Building NetScope with PyInstaller...
uv run pyinstaller --noconfirm --clean netscope.spec
if errorlevel 1 goto :failed

if not exist "dist\NetScope\NetScope.exe" (
    echo.
    echo ERROR: The build completed, but NetScope.exe was not found.
    pause
    exit /b 1
)

echo.
echo Build complete:
echo   dist\NetScope\NetScope.exe
echo Distribute the entire dist\NetScope folder.
pause
exit /b 0

:failed
echo.
echo Build failed. Check the error above.
pause
exit /b 1
