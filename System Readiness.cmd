@echo off
rem Opens System Readiness. It carries its own Python in runtime\: nothing to install, no admin rights needed.
rem Add --guide for the step-by-step walk-through in this window, or --cli for scripts.
if "%~1"=="" (
	if exist "%~dp0runtime\pythonw.exe" (
		start "" "%~dp0runtime\pythonw.exe" -E -s -B "%~dp0tools\readiness.py"
		exit /b 0
	)
)
if exist "%~dp0runtime\python.exe" (
	"%~dp0runtime\python.exe" -E -s -B "%~dp0tools\readiness.py" %*
) else (
	py -3 -B "%~dp0tools\readiness.py" %*
)
exit /b %errorlevel%
