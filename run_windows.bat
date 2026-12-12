@echo off
cd /d "%~dp0"
where py >nul 2>nul && (set PY=py -3) || (set PY=python)
if not exist .venv\Scripts\python.exe (
  echo Premiere installation...
  %PY% -m venv .venv || goto error
)
if not exist .venv\installed.ok (
  .venv\Scripts\python.exe -m pip install -r requirements.txt || goto error
  echo ok> .venv\installed.ok
)
.venv\Scripts\python.exe run.py
pause
exit /b 0
:error
echo Echec. Verifiez que Python 3.10 ou plus est installe et la connexion Internet.
pause
exit /b 1
