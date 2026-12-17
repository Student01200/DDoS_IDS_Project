@echo off
REM Upgrade the database of an existing installation (new tables: incidents, sensor_status; new alert columns).
REM Start MySQL in the XAMPP control panel first. Safe to run more than once.
cd /d "%~dp0..\.."
set MYSQL=C:\xampp\mysql\bin\mysql.exe
"%MYSQL%" -u root < web\sql\schema_mysql.sql || (echo ERROR: is MySQL running? & pause & exit /b 1)
"%MYSQL%" -u root < web\sql\upgrade_mysql.sql || (echo ERROR: upgrade failed & pause & exit /b 1)
echo Database is up to date.
pause
