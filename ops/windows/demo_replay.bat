@echo off
REM Demo without a real attack: replays a capture through the sensor so it shows on the dashboard as recent traffic.
REM Usage:  demo_replay.bat [capture.pcap]      (default: dec_NetBIOS.pcap)
cd /d "%~dp0..\.."
set PYTHONPATH=%CD%\src;%PYTHONPATH%
set CAP=%~1
if "%CAP%"=="" set CAP=dec_NetBIOS.pcap
for /f "delims=" %%i in ('C:\xampp\php\php.exe web\tools\get_key.php ingest_key') do set INGEST=%%i
if "%INGEST%"=="" (echo ERROR: could not read ingest_key from web\config.local.php & pause & exit /b 1)
python -m ddos_sentry.sensor --pcap "%CAP%" --url http://localhost/fullstack/Github_DDoS_IDS_Project/web/api --ingest-key %INGEST% --model models\rf_v3\model.joblib --shift-to-now
pause
