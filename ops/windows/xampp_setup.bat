@echo off
REM One-time setup for DDoS Sentry on XAMPP. Start Apache and MySQL in the XAMPP control panel first.
cd /d "%~dp0..\.."
set PYTHONPATH=%CD%\src;%PYTHONPATH%
set MYSQL=C:\xampp\mysql\bin\mysql.exe
set PHP=C:\xampp\php\php.exe

if not exist "%MYSQL%" (echo ERROR: %MYSQL% not found. Is XAMPP installed in C:\xampp? & pause & exit /b 1)
if not exist "web\config.local.php" (echo ERROR: web\config.local.php is missing. Copy web\config.local.php.example and set the two keys. & pause & exit /b 1)

echo [1/4] Creating the database and tables...
"%MYSQL%" -u root < web\sql\schema_mysql.sql
if errorlevel 1 (echo ERROR: could not import the schema. Is MySQL running in the XAMPP control panel? & pause & exit /b 1)

echo [2/4] Making sure the users table has the status column (needed for registration approval)...
"%MYSQL%" -u root ddos_sentry -e "ALTER TABLE users ADD COLUMN IF NOT EXISTS status ENUM('active','pending') NOT NULL DEFAULT 'active' AFTER role;"

echo [3/4] Python packages...
python -m pip install -e .[dev]

echo [4/4] Create the administrator account (password: 10+ characters). Press Ctrl+C to skip if it already exists.
"%PHP%" web\tools\create_user.php admin admin

echo.
echo Done. Next: start_flask.bat in one window, then start_sensor.bat or demo_replay.bat in another.
echo Website: http://localhost/fullstack/Github_DDoS_IDS_Project/web/
pause
