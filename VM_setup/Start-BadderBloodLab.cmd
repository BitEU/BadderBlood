@echo off
rem ==========================================================================
rem  BadderBlood lab - one-click setup. Double-click this file.
rem  Asks for administrator rights (UAC), then runs Setup-BadderBloodLab.ps1.
rem  Safe to double-click again after a failure or reboot: it resumes.
rem  Arguments (e.g. -WorkDir D:\Lab) are passed through when this is started
rem  from an already-elevated command prompt.
rem ==========================================================================
setlocal

rem 64-bit Windows PowerShell even if this .cmd was started from a 32-bit process
set "PSEXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PSEXE=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PSEXE%" (
    echo ERROR: Windows PowerShell was not found at %PSEXE%.
    echo        It ships with every Windows 10/11 install; repair Windows and try again.
    pause
    exit /b 1
)

set "SETUPPS1=%~dp0Setup-BadderBloodLab.ps1"
if not exist "%SETUPPS1%" (
    echo ERROR: %SETUPPS1% not found. Keep this .cmd inside the repo's VM_setup folder.
    pause
    exit /b 1
)

rem fltmc only succeeds in an elevated process
fltmc >nul 2>&1
if errorlevel 1 goto :elevate

echo Running BadderBlood lab setup ^(elevated^). Log: setup.log in the work folder ^(default %USERPROFILE%\BadderBloodLab^)
echo.
"%PSEXE%" -NoProfile -ExecutionPolicy Bypass -File "%SETUPPS1%" %*
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (
    echo ==========================================================================
    echo  SUCCESS - BadderBlood lab setup finished. Connection details are above.
    echo ==========================================================================
) else (
    echo ==========================================================================
    echo  FAILED with exit code %RC%. Read the error above ^(also in setup.log^).
    echo  Fix the cause and double-click Start-BadderBloodLab.cmd again to resume.
    echo ==========================================================================
)
pause
exit /b %RC%

:elevate
if not "%~1"=="" (
    echo ERROR: arguments were given but this window is not elevated.
    echo        Arguments cannot be forwarded through the UAC prompt reliably.
    echo        Open an elevated Command Prompt ^(Run as administrator^) and run:
    echo        "%~f0" %*
    pause
    exit /b 1
)
echo Requesting administrator rights ^(UAC^)...
set "BB_SELF=%~f0"
"%PSEXE%" -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference = 'Stop'; try { Start-Process -FilePath $env:ComSpec -ArgumentList ('/c \"\"' + $env:BB_SELF + '\"\"') -Verb RunAs } catch { Write-Host ('ERROR: elevation failed or was declined: ' + $_.Exception.Message) -ForegroundColor Red; exit 1 }"
if errorlevel 1 (
    echo The setup needs administrator rights ^(Hyper-V platform, QEMU install, port checks^).
    pause
    exit /b 1
)
echo The setup continues in the new elevated window. You can close this one.
timeout /t 5 >nul
exit /b 0
