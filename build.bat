@echo off
setlocal
set CC=D:\Maker\Coding\mingw64\bin\gcc.exe
set RC=D:\Maker\Coding\mingw64\bin\windres.exe

"%RC%" -i hash64.rc -o hash64.res -O coff || goto :err
"%CC%" -m64 -Os -s -static -mwindows hash64.c hash64.res -o Hash64.exe -lcomctl32 -lversion -lshell32 -lcomdlg32 || goto :err
del /q hash64.res
echo OK: Hash64.exe built
exit /b 0

:err
echo BUILD FAILED
exit /b 1
