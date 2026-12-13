@echo off
setlocal
set VERSION=2.0.3

if not exist go.sum (
  echo [0/3] go.sum missing, running go mod tidy...
  go mod tidy || exit /b 1
)

echo [1/3] Running go vet...
go vet ./... || exit /b 1

echo [2/3] Running unit tests...
go test -v ./... || exit /b 1

echo [3/3] Building pkgdex.exe (v%VERSION%)...
go build -trimpath -ldflags="-s -w -X pkgdex/internal/engine.Version=%VERSION%" -o pkgdex.exe ./cmd/pkgdex || exit /b 1

echo Done! Try:
echo   pkgdex.exe ui
echo   pkgdex.exe search -rules ./rules "ripgrep"
echo   pkgdex.exe watch add -version 14.0.0 Ripgrep
echo   pkgdex.exe version
