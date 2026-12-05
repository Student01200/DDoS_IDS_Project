@echo off
REM Detection API (Flask). Keep this window open.
cd /d "%~dp0"
for /f "delims=" %%i in ('C:\xampp\php\php.exe web\tools\get_key.php flask_key') do set DDOS_API_KEY=%%i
if "%DDOS_API_KEY%"=="" (echo ERROR: could not read flask_key from web\config.local.php & pause & exit /b 1)
set DDOS_MODEL=random_forest_v3.joblib
echo Starting the detection API on http://127.0.0.1:5000 with model %DDOS_MODEL%
python api\app.py
pause
