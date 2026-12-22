@echo off
rem Runs the checks without a person: for Group Policy, a scheduled task or a management tool. settings.ini says where the reports go.
"%~dp0runtime\python.exe" -E -s -B "%~dp0tools\readiness.py" --scheduled %*
exit /b %errorlevel%
