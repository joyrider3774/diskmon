@echo off
rem Builds diskmon.exe with the MSYS2 UCRT64 gcc toolchain.
setlocal
if "%MSYS2_BIN%"=="" set MSYS2_BIN=C:\msys64\ucrt64\bin
set PATH=%MSYS2_BIN%;%PATH%
cd /d "%~dp0"

if not exist diskmon.ico (
    g++ -O2 -std=c++17 -static -o mkicon.exe tools\mkicon.cpp || goto :fail
    .\mkicon.exe diskmon.ico || goto :fail
    del mkicon.exe
)

windres diskmon.rc -O coff -o diskmon_res.o || goto :fail
g++ -O2 -std=c++17 -Wall -municode -mwindows -static -o diskmon.exe diskmon.cpp diskmon_res.o ^
    -lcomctl32 -ladvapi32 -lpdh -lshell32 -lole32 -luser32 -lgdi32 -lkernel32 || goto :fail
del diskmon_res.o
echo Built diskmon.exe
exit /b 0

:fail
echo Build failed.
exit /b 1
