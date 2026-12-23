@echo off
rem Opens the tool on a simulated server that fails most gates. This computer is not checked.
if exist "%~dp0runtime\pythonw.exe" (
	start "" "%~dp0runtime\pythonw.exe" -E -s -B "%~dp0tools\readiness.py" --simulate "%~dp0tests\scenarios\windows-blocked.json"
	exit /b 0
)
py -3 -B "%~dp0tools\readiness.py" --simulate "%~dp0tests\scenarios\windows-blocked.json"
