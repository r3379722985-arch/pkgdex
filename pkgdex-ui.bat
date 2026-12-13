@echo off
setlocal
if not exist pkgdex.exe (
  echo pkgdex.exe not found. Running build.bat first...
  call build.bat || exit /b 1
)
pkgdex.exe ui
