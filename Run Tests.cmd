@echo off
rem Runs the offline tests: made-up systems, no network.
if exist "%~dp0runtime\python.exe" (
	"%~dp0runtime\python.exe" -E -s -B "%~dp0tests\run_tests.py"
) else (
	py -3 -B "%~dp0tests\run_tests.py"
)
set "RESULT=%errorlevel%"
if "%~1"=="" pause
exit /b %RESULT%
