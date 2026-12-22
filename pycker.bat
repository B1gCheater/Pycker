@echo off
setlocal
set "PYCKER_PY=%~dp0python\python.exe"
set "PYCKER_MAIN=%~dp0tools\pycker.py"
if not exist "%PYCKER_PY%" (
    echo [pycker] portable python not found: "%PYCKER_PY%"
    echo [pycker] extract python-3.14.11-embed-amd64.zip into the "python" folder first
    exit /b 1
)
"%PYCKER_PY%" "%PYCKER_MAIN%" %*
exit /b %ERRORLEVEL%
