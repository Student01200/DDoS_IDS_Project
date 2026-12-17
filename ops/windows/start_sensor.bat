@echo off
REM Live sensor. Run this window AS ADMINISTRATOR (needs Npcap).  Usage:  ops\windows\start_sensor.bat "Wi-Fi"
REM Without an argument it lists the network interfaces so you can pick one.
cd /d "%~dp0..\.."
set PYTHONPATH=%CD%\src;%PYTHONPATH%
if "%~1"=="" (
  echo Available interfaces:
  python -m ddos_sentry.sensor --list-ifaces
  echo.
  echo Run again with the interface name, for example:  ops\windows\start_sensor.bat "Wi-Fi"
  pause & exit /b 0
)
for /f "delims=" %%i in ('C:\xampp\php\php.exe web\tools\get_key.php ingest_key') do set INGEST=%%i
if "%INGEST%"=="" (echo ERROR: could not read ingest_key from web\config.local.php & pause & exit /b 1)
python -m ddos_sentry.sensor --iface "%~1" --url http://localhost/fullstack/Github_DDoS_IDS_Project/web/api --ingest-key %INGEST% --model models\rf_v3\model.joblib
pause
