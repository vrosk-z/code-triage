@echo off
setlocal
if "%~1"=="" (
    echo Drag a file or folder onto this .bat file to run code-triage.
    pause
    exit /b 2
)
set "SCANNER=%~dp0src\code_triage\scanner.py"
if not exist "%SCANNER%" set "SCANNER=%~dp0scanner.py"
where py >nul 2>&1
if %errorlevel%==0 (
    py -3 "%SCANNER%" "%~1" --pause
) else (
    python "%SCANNER%" "%~1" --pause
)
