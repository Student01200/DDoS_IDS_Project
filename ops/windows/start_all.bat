@echo off
REM One-click launcher: opens the Flask detection API and the live sensor, each in its own window.
REM The sensor needs Administrator (Npcap capture), so this file self-elevates.
REM Start XAMPP (Apache + MySQL) from the XAMPP Control Panel first - those services are managed there.
REM If you reinstall VirtualBox and the host-only adapter changes, update the \Device\NPF_{...} id below
REM (find it with:  Get-NetAdapter | ? InterfaceDescription -like "*Host-Only*" | ft Name,InterfaceGuid ).

net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Requesting administrator privileges...
  powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

cd /d "%~dp0..\.."
set SENSOR_IFACE=\Device\NPF_{859F98AC-45FE-443F-B86D-930DDC8D41A4}

echo Opening the Flask detection API window...
start "DDoS Sentry - Flask API" cmd /k ops\windows\start_flask.bat
timeout /t 4 >nul

echo Opening the live sensor window...
start "DDoS Sentry - Sensor" cmd /k ops\windows\start_sensor.bat "%SENSOR_IFACE%"

echo.
echo Both windows are open. Reminder: XAMPP (Apache + MySQL) must be running.
echo Close either window to stop that service.
pause
