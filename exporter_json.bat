@echo off
setlocal
cd /d "%~dp0"
if "%~1"=="" (
  echo Glissez le fichier .raw sur ce script, ou ecrivez : exporter_json.bat "C:\chemin\memoire.raw"
  pause
  exit /b 1
)
if not exist .venv\Scripts\vol.exe (
  echo Volatility n'est pas installe. Lancez d'abord run_windows.bat une fois.
  pause
  exit /b 1
)
set OUT=json_export
if not exist %OUT% mkdir %OUT%
echo Export en cours. Cela peut durer plusieurs minutes. Ne fermez pas cette fenetre.
for %%P in (info pslist psscan cmdline netscan dlllist svcscan) do (
  echo [%%P] ...
  .venv\Scripts\vol.exe -q -r json -f "%~1" windows.%%P > %OUT%\%%P.json 2> %OUT%\%%P.err
)
echo [malfind] ...
.venv\Scripts\vol.exe -q -r json -f "%~1" windows.malware.malfind > %OUT%\malfind.json 2> %OUT%\malfind.err
if errorlevel 1 .venv\Scripts\vol.exe -q -r json -f "%~1" windows.malfind > %OUT%\malfind.json 2> %OUT%\malfind.err
for %%F in (%OUT%\*.json) do if %%~zF==0 del "%%F"
echo.
echo Termine. Les fichiers JSON sont dans le dossier : %CD%\%OUT%
echo Dans l'application : ouvrez l'affaire, puis "Importer des resultats Volatility (JSON)" et choisissez ces fichiers.
dir /b %OUT%\*.json
pause
