@echo off
rem Opens the tool on a made-up server that fails most gates, to see how it works. This computer isn't checked.
if exist "%~dp0runtime\pythonw.exe" (
	start "" "%~dp0runtime\pythonw.exe" -E -s -B "%~dp0tools\readiness.py" --simulate "%~dp0tests\scenarios\windows-blocked.json"
	exit /b 0
)
py -3 -B "%~dp0tools\readiness.py" --simulate "%~dp0tests\scenarios\windows-blocked.json"
