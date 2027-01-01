@echo off
REM ------------------------------------------------------------------
REM KARA VPN / SaeedVPN - release build with signing applied automatically
REM Usage:   build-release.bat
REM Output:  app\build\outputs\apk\release\app-release.apk
REM ------------------------------------------------------------------
setlocal EnableExtensions
cd /d "%~dp0"

if not exist keystore.properties (
    echo !! keystore.properties not found next to this script.
    echo    Copy keystore.properties.example to keystore.properties and fill it in.
    exit /b 1
)

REM --- read KEY=VALUE lines from keystore.properties ---
for /f "usebackq tokens=1,* delims==" %%A in ("keystore.properties") do (
    if not "%%A"=="" if not "%%A"=="#" set "%%A=%%B"
)

if not exist "%KALAN_KEYSTORE_PATH%" (
    echo !! keystore not found: %KALAN_KEYSTORE_PATH%
    echo    Put SaeedVPN-release-local.jks next to this script.
    exit /b 1
)

echo ^>^> keystore : %KALAN_KEYSTORE_PATH%
echo ^>^> alias    : %KALAN_KEY_ALIAS%
echo ^>^> version  : %KALAN_VERSION_NAME% (code %KALAN_VERSION_CODE%)
echo.

if exist gradlew.bat ( call gradlew.bat --no-daemon assembleRelease ) else ( call gradle --no-daemon assembleRelease )
if errorlevel 1 (
    echo.
    echo ❌ build failed - check the Gradle output above.
    exit /b 1
)

set "APK=app\build\outputs\apk\release\app-release.apk"
echo.
if exist "%APK%" (
    echo ✅ APK ready: %APK%
    dir "%APK%"
) else (
    echo ❌ APK not produced.
    exit /b 1
)
endlocal
