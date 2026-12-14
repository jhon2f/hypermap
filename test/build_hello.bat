@echo off
:: build_hello.bat - builds hello_world.sys (harmless hypermap test driver)
setlocal
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (echo [-] vcvars64 not found & exit /b 1)
cd /d "%~dp0"
set WDK_INC=C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\km
set WDK_LIB=C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\km\x64
cl /nologo /c /O2 /GS- /Gy /Zl /D_AMD64_ /D_WIN32_WINNT=0x0A00 /DNTDDI_VERSION=0x0A000005 /I "%WDK_INC%" /I "%WDK_INC%\crt" hello_world.c || exit /b 1
link /nologo /DRIVER /ENTRY:DriverEntry /SUBSYSTEM:NATIVE /NODEFAULTLIB /OUT:hello_world.sys hello_world.obj "%WDK_LIB%\ntoskrnl.lib" || exit /b 1
echo [+] built hello_world.sys
endlocal
