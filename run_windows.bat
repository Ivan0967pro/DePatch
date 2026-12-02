@echo off
setlocal EnableExtensions
chcp 65001 >nul

set "ROOT_DIR=%~dp0"
set "SRC_DIR=%ROOT_DIR%source"
set "VENV_DIR=%SRC_DIR%\.venv"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"

if not exist "%SRC_DIR%\main.py" (
    echo [!] Error: source\main.py not found next to this script.
    pause
    exit /b 1
)

rem 1. Use existing virtualenv if available
if exist "%VENV_PY%" (
    "%VENV_PY%" -c "import packaging" >nul 2>&1
    if not errorlevel 1 (
        "%VENV_PY%" "%SRC_DIR%\main.py" %*
        set "RC=%ERRORLEVEL%"
        goto :done
    )
)

rem 2. Locate system Python 3
set "SYS_PY="
where py >nul 2>&1 && (
    py -3 --version >nul 2>&1 && set "SYS_PY=py -3"
)
if not defined SYS_PY (
    where python >nul 2>&1 && (
        python --version >nul 2>&1 && set "SYS_PY=python"
    )
)
if not defined SYS_PY (
    echo [!] Python 3 was not found in PATH.
    echo [i] Download Python 3 from https://www.python.org/downloads/
    echo     and check "Add python.exe to PATH" during installation.
    pause
    exit /b 1
)

rem 3. Run directly with system Python (works with or without packaging installed)
%SYS_PY% "%SRC_DIR%\main.py" %*
set "RC=%ERRORLEVEL%"
goto :done

:done
if not "%RC%"=="0" (
    echo.
    echo [!] Open AG Patcher exited with code %RC%.
    pause
)
exit /b %RC%
