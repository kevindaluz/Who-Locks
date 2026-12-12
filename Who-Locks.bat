@echo off
REM Double-click this to open the Who Locks window (no console window stays open),
REM or drag a file or folder onto it to check that straight away.
REM Everything it does is in who_locks.py next to this file.
REM Who-Locks.exe is the same tool packaged to run without Python.
start "" pythonw "%~dp0who_locks.py" --gui %*
