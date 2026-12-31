@echo off
title Build NetRadar
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" 2>nul
if errorlevel 1 call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" 2>nul
if errorlevel 1 (
    echo [ERROR] Could not find vcvars64.bat. Run this inside x64 Native Tools Command Prompt.
    pause
    exit /b 1
)

cl /O2 /EHsc /W3 /Fe:NetRadar.exe NetRadar.cpp /link /SUBSYSTEM:WINDOWS iphlpapi.lib ws2_32.lib psapi.lib user32.lib gdi32.lib
if errorlevel 1 (
    echo [BUILD FAILED]
    pause
    exit /b 1
)
echo [BUILD OK] Launching NetRadar.exe...
start "" NetRadar.exe