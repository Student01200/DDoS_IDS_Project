@echo off
REM Live sensor. Run this window AS ADMINISTRATOR (needs Npcap).  Usage:  start_sensor.bat "Wi-Fi"
REM Without an argument it lists the network interfaces so you can pick one.
cd /d "%~dp0"
if "%~1"=="" (
  echo Available interfaces:
  python sensor.py --list-ifaces
  echo.
  echo Run again with the interface name, for example:  start_sensor.bat "Wi-Fi"
  pause & exit /b 0
)
for /f "delims=" %%i in ('C:\xampp\php\php.exe web\tools\get_key.php ingest_key') do set INGEST=%%i
if "%INGEST%"=="" (echo ERROR: could not read ingest_key from web\config.local.php & pause & exit /b 1)
python sensor.py --iface "%~1" --url http://localhost/fullstack/Github_DDoS_IDS_Project/web/api --ingest-key %INGEST% --model random_forest_v3.joblib
pause
