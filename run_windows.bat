@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>&1

set "ROOT_DIR=%~dp0"
set "SRC_DIR=%ROOT_DIR%source"
set "VENV_DIR=%SRC_DIR%\.venv"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"

if not exist "%SRC_DIR%\main.py" (
    echo [!] Ошибка: файл source\main.py не найден рядом со скриптом.
    pause
    exit /b 1
)

rem 1. Use existing virtualenv if available and healthy
if exist "%VENV_PY%" (
    "%VENV_PY%" -c "import sys, packaging; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if not errorlevel 1 (
        "%VENV_PY%" "%SRC_DIR%\main.py" %*
        set "RC=%ERRORLEVEL%"
        goto :done
    )
)

rem 2. Locate system Python 3.10+ (avoiding Microsoft Store stub and Python 2)
set "SYS_PY_EXE="
set "SYS_PY_ARG="

where py >nul 2>&1
if not errorlevel 1 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if not errorlevel 1 (
        set "SYS_PY_EXE=py"
        set "SYS_PY_ARG=-3"
    )
)

if not defined SYS_PY_EXE (
    for %%P in (python python3) do (
        if not defined SYS_PY_EXE (
            where %%P >nul 2>&1
            if not errorlevel 1 (
                %%P -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
                if not errorlevel 1 set "SYS_PY_EXE=%%P"
            )
        )
    )
)

if not defined SYS_PY_EXE (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*" "%ProgramFiles%\Python3*") do (
        if exist "%%~fD\python.exe" (
            "%%~fD\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
            if not errorlevel 1 set "SYS_PY_EXE=%%~fD\python.exe"
        )
    )
)

if not defined SYS_PY_EXE (
    echo [!] Python 3.10+ не найден в системе.
    echo [i] Скачайте Python 3 с https://www.python.org/downloads/
    echo     и отметьте галочку "Add python.exe to PATH" при установке.
    pause
    exit /b 1
)

rem 3. Run directly with system Python (built-in version parser works even without packaging)
if defined SYS_PY_ARG (
    "%SYS_PY_EXE%" %SYS_PY_ARG% "%SRC_DIR%\main.py" %*
) else (
    "%SYS_PY_EXE%" "%SRC_DIR%\main.py" %*
)
set "RC=%ERRORLEVEL%"

:done
if not "%RC%"=="0" (
    echo.
    echo [!] DePatch завершился с кодом %RC%.
    pause
)
exit /b %RC%
