@echo off
setlocal EnableExtensions

set "KIT_DIR=%~dp0"
if "%KIT_DIR:~-1%"=="\" set "KIT_DIR=%KIT_DIR:~0,-1%"

set "OUT_DIR=%TG_OUT_DIR%"
if "%OUT_DIR%"=="" set "OUT_DIR=%TEMP%\tracegate-r39-demo"

where node >nul 2>nul
if errorlevel 1 (
  echo [TraceGate R39 ERROR] Node.js ^(node.exe^) was not found in PATH. 1>&2
  exit /b 64
)

if /I "%~1"=="--r44-demo" (
  if "%~2"=="" (
    echo Usage: run-windows-demo.cmd --r44-demo "D:\path\to\cam_r44_run1" [--open] 1>&2
    exit /b 64
  )
  set "R44_OUT=%TG_OUT_DIR%"
  if "%R44_OUT%"=="" set "R44_OUT=%TEMP%\tracegate-r44-demo-%RANDOM%-%RANDOM%"
  node "%KIT_DIR%\r44-measurement-verdict-demo.mjs" --gate "%KIT_DIR%\native-gate.mjs" --case-dir "%~2" --require-visible-display --out-dir "%R44_OUT%"
  set "RC=%ERRORLEVEL%"
  if not "%RC%"=="0" exit /b %RC%
  if /I "%~3"=="--open" if exist "%R44_OUT%\r44-live-target-demo-screen.html" start "" "%R44_OUT%\r44-live-target-demo-screen.html"
  exit /b 0
)

if /I "%~1"=="--r44-synthetic-preview" (
  set "R44_OUT=%TG_OUT_DIR%"
  if "%R44_OUT%"=="" set "R44_OUT=%TEMP%\tracegate-r44-synth-%RANDOM%-%RANDOM%"
  node "%KIT_DIR%\r44-measurement-verdict-demo.mjs" --gate "%KIT_DIR%\native-gate.mjs" --synthetic-preview --out-dir "%R44_OUT%"
  set "RC=%ERRORLEVEL%"
  if not "%RC%"=="0" exit /b %RC%
  if /I "%~2"=="--open" if exist "%R44_OUT%\r44-live-target-demo-screen.html" start "" "%R44_OUT%\r44-live-target-demo-screen.html"
  exit /b 0
)

if /I "%~1"=="--judge-first-screen" (
  node "%KIT_DIR%\r42-first-time-judge-overview.mjs" --out-dir "%OUT_DIR%"
  set "RC=%ERRORLEVEL%"
  if not "%RC%"=="0" exit /b %RC%
  if /I "%~2"=="--open" if exist "%OUT_DIR%\r42-judge-first-screen.html" start "" "%OUT_DIR%\r42-judge-first-screen.html"
  exit /b 0
)

if /I "%~1"=="--preflight" (
  node "%KIT_DIR%\r39-preflight-and-repro.mjs" --preflight
  exit /b %ERRORLEVEL%
)

if /I "%~1"=="--verify-repro-parity" (
  if not "%~2"=="" if not "%~3"=="" (
    node "%KIT_DIR%\r39-preflight-and-repro.mjs" --verify-repro-parity --receipt-a "%~2" --receipt-b "%~3"
  ) else (
    node "%KIT_DIR%\r39-preflight-and-repro.mjs" --verify-repro-parity
  )
  exit /b %ERRORLEVEL%
)

if /I "%~1"=="--synthetic-demo" (
  node "%KIT_DIR%\r39-preflight-and-repro.mjs" --keyless-synthetic-demo --out-dir "%OUT_DIR%"
  set "RC=%ERRORLEVEL%"
  if not "%RC%"=="0" exit /b %RC%
  if /I "%~2"=="--open" if exist "%OUT_DIR%\s1-synthetic-pass-compare.html" start "" "%OUT_DIR%\s1-synthetic-pass-compare.html"
  exit /b 0
)

if /I "%~1"=="--screen-template" (
  if "%~2"=="" (
    node "%KIT_DIR%\r39-live-run-continuity-verifier.mjs" --generate-observation-template "%OUT_DIR%\screen-observation.json"
  ) else (
    node "%KIT_DIR%\r39-live-run-continuity-verifier.mjs" --generate-observation-template "%~2"
  )
  exit /b %ERRORLEVEL%
)

if /I "%~1"=="--verify-continuity" (
  if "%~2"=="" (
    echo Usage: run-windows-demo.cmd --verify-continuity "D:\path\to\capture" ["D:\path\to\receipt.json"] ["D:\path\to\screen-obs.json"] [--open] 1>&2
    exit /b 64
  )
  set "RECEIPT_ARG=%~3"
  if "%RECEIPT_ARG%"=="" set "RECEIPT_ARG=%OUT_DIR%\r39-verification-receipt.json"
  if /I "%~3"=="--open" set "RECEIPT_ARG=%OUT_DIR%\r39-verification-receipt.json"

  if not "%~4"=="" if /I not "%~4"=="--open" (
    node "%KIT_DIR%\r39-live-run-continuity-verifier.mjs" --gate "%KIT_DIR%\native-gate.mjs" --case-dir "%~2" --receipt "%RECEIPT_ARG%" --historical-reference "%KIT_DIR%\measured-reference.json" --screen-observation "%~4" --out-dir "%OUT_DIR%"
  ) else (
    node "%KIT_DIR%\r39-live-run-continuity-verifier.mjs" --gate "%KIT_DIR%\native-gate.mjs" --case-dir "%~2" --receipt "%RECEIPT_ARG%" --historical-reference "%KIT_DIR%\measured-reference.json" --out-dir "%OUT_DIR%"
  )
  set "RC=%ERRORLEVEL%"
  if not "%RC%"=="0" exit /b %RC%
  if /I "%~3"=="--open" if exist "%OUT_DIR%\r39-continuity-audit.html" start "" "%OUT_DIR%\r39-continuity-audit.html"
  if /I "%~4"=="--open" if exist "%OUT_DIR%\r39-continuity-audit.html" start "" "%OUT_DIR%\r39-continuity-audit.html"
  if /I "%~5"=="--open" if exist "%OUT_DIR%\r39-continuity-audit.html" start "" "%OUT_DIR%\r39-continuity-audit.html"
  exit /b 0
)

if /I "%~1"=="--single" (
  if "%~2"=="" (
    echo Usage: run-windows-demo.cmd --single "D:\path\to\capture-case" [--open] 1>&2
    exit /b 64
  )
  node "%KIT_DIR%\r39-host-verify-wrapper.mjs" --gate "%KIT_DIR%\native-gate.mjs" --single-case "%~2" --require-visible-display --demo-readonly --demo-banner --out-dir "%OUT_DIR%"
  set "RC=%ERRORLEVEL%"
  if not "%RC%"=="0" exit /b %RC%
  if /I "%~3"=="--open" if exist "%OUT_DIR%\r39-judge-compare.html" start "" "%OUT_DIR%\r39-judge-compare.html"
  exit /b 0
)

set "W3=%~1"
set "W4=%~2"
set "OPT3=%~3"
set "OPEN_FLAG=0"

if /I "%~1"=="--open" (
  set "W3="
  set "OPEN_FLAG=1"
)
if /I "%OPT3%"=="--open" set "OPEN_FLAG=1"

if "%W3%"=="" set "W3=%TG_WAVE3_ROOT%"
if "%W4%"=="" set "W4=%TG_WAVE4_ROOT%"

if "%W3%"=="" if "%W4%"=="" (
  echo [TraceGate R39] No live capture paths supplied; running READ-ONLY offline reference audit... 1>&2
  node "%KIT_DIR%\r39-host-verify-wrapper.mjs" --gate "%KIT_DIR%\native-gate.mjs" --audit-reference "%KIT_DIR%\measured-reference.json" --demo-readonly --demo-banner --out-dir "%OUT_DIR%"
  set "RC=%ERRORLEVEL%"
  goto :AFTER_WAVE
)

if not "%W3%"=="" if not "%W4%"=="" (
  node "%KIT_DIR%\r39-host-verify-wrapper.mjs" --gate "%KIT_DIR%\native-gate.mjs" --wave3-root "%W3%" --wave4-root "%W4%" --reference "%KIT_DIR%\measured-reference.json" --demo-readonly --demo-banner --out-dir "%OUT_DIR%"
  set "RC=%ERRORLEVEL%"
  goto :AFTER_WAVE
)

node "%KIT_DIR%\r39-host-verify-wrapper.mjs" --gate "%KIT_DIR%\native-gate.mjs" --capture-root "%W3%" --demo-readonly --demo-banner --out-dir "%OUT_DIR%"
set "RC=%ERRORLEVEL%"

:AFTER_WAVE
if not "%RC%"=="0" exit /b %RC%
if "%OPEN_FLAG%"=="1" if exist "%OUT_DIR%\r39-demo-report.html" (
  start "" "%OUT_DIR%\r39-demo-report.html"
)
exit /b 0
