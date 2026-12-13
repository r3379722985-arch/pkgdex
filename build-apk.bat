@echo off
setlocal
set VERSION=2.0.3

echo [1/4] Syncing Go modules and checking gomobile/gobind...
go mod tidy || exit /b 1
where gomobile >nul 2>&1 || (
    echo Installing gomobile...
    go install golang.org/x/mobile/cmd/gomobile@latest || exit /b 1
)
where gobind >nul 2>&1 || (
    echo Installing gobind...
    go install golang.org/x/mobile/cmd/gobind@latest || exit /b 1
)
gomobile init || exit /b 1

echo [2/4] Building pkgdex.aar (arm64)...
copy /y go.mod go.mod.bak >nul
if exist go.sum copy /y go.sum go.sum.bak >nul
go get golang.org/x/mobile/bind@latest || goto :restore_fail
if not exist android\app\libs mkdir android\app\libs
gomobile bind -target=android/arm64 -androidapi 24 -ldflags="-s -w -X pkgdex/internal/engine.Version=%VERSION%" -o android\app\libs\pkgdex.aar ./mobile || goto :restore_fail
move /y go.mod.bak go.mod >nul
if exist go.sum.bak move /y go.sum.bak go.sum >nul

echo [3/4] Building Android APK...
pushd android
gradle assembleDebug || (popd & exit /b 1)
popd

echo [4/4] Done! APK output:
echo   android\app\build\outputs\apk\debug\app-debug.apk
exit /b 0

:restore_fail
if exist go.mod.bak move /y go.mod.bak go.mod >nul
if exist go.sum.bak move /y go.sum.bak go.sum >nul
exit /b 1
