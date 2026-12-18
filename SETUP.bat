@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Rusterfold setup

rem Rusterfold needs NO administrator rights, so this script refuses to run as administrator:
rem building code from the internet with full admin power is exactly what we want to avoid.
net session >nul 2>&1
if not errorlevel 1 goto :elevated

if not exist Cargo.toml goto :noextract
if not exist Cargo.lock goto :nolock
set "PATH=%PATH%;%USERPROFILE%\.cargo\bin"

echo [1/5] Checking Visual Studio Build Tools (the C++ linker that Rust needs)...
set "HASVS="
set "VSW=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSW%" for /f "usebackq delims=" %%i in (`"%VSW%" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set HASVS=1
if defined HASVS goto :rust
echo Installing the Build Tools. Windows will ask for permission once for this step.
echo This can take 10-30 minutes, please wait...
winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-package-agreements --accept-source-agreements --override "--wait --passive --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
if errorlevel 1 goto :fail

:rust
echo [2/5] Checking Rust...
where cargo >nul 2>&1
if not errorlevel 1 goto :tests
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\get-rustup.ps1"
if errorlevel 1 goto :fail
where cargo >nul 2>&1
if errorlevel 1 goto :fail

:tests
echo [3/5] Running the self-tests (they check the encryption on this PC)...
cargo test --release --locked --quiet
if errorlevel 1 goto :testsfailed
goto :build

:testsfailed
echo.
echo The self-tests reported a problem. Do not trust this build with important data.
choice /C YN /M "Continue anyway"
if errorlevel 2 goto :fail

:build
echo [4/5] Building Rusterfold (a few minutes)...
cargo build --release --locked
if errorlevel 1 goto :fail

echo [5/5] Adding the right-click menu entries for your account...
target\release\rusterfold.exe --install --no-pause <nul
if errorlevel 1 goto :fail

echo.
echo ==== DONE ====
echo Right-click a folder, click "Show more options" (Windows 11) or hold Shift while
echo right-clicking, then choose "Set Folder Password".
pause
exit /b 0

:elevated
echo Please run SETUP.bat as a NORMAL user: double-click it, do not use "Run as administrator".
echo Rusterfold does not need administrator rights.
pause
exit /b 1

:noextract
echo Cargo.toml was not found. Extract the whole zip first, then run SETUP.bat from the extracted folder.
pause
exit /b 1

:nolock
echo Cargo.lock was not found. It pins the exact, checked versions of every library, so it is required.
pause
exit /b 1

:fail
echo.
echo Something failed. If the message above mentions a Rust version, run:  rustup update
echo Otherwise take a screenshot of this window and send it to me.
pause
exit /b 1
