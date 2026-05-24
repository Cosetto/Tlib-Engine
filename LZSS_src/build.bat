@echo off
setlocal

set "SRC=%~dp0lzss.c"
set "OUT=%~dp0lzss.dll"

echo Building %OUT%
gcc -O3 -shared -static-libgcc -o "%OUT%" "%SRC%"
if errorlevel 1 (
    echo Build failed.
    exit /b 1
)

echo Build complete.
pause
