@echo off
:: builds loader/dpc blobs then regenerates the headers. needs vcvars in the env.
setlocal
cd /d "%~dp0"

cl /nologo /c /O2 /GS- /Gy /TC loader.c || exit /b 1
cl /nologo /c /O2 /GS- /Gy /TC dpc.c || exit /b 1
ml64 /nologo /c /Fo stac.obj stac.asm || exit /b 1

link /nologo /DLL /NODEFAULTLIB /NOENTRY /IGNORE:4108 /FILEALIGN:0x1000 /ALIGN:0x1000 /OUT:loader.dll loader.obj stac.obj || exit /b 1
link /nologo /DLL /NODEFAULTLIB /NOENTRY /IGNORE:4108 /FILEALIGN:0x1000 /ALIGN:0x1000 /OUT:dpc.dll dpc.obj || exit /b 1

python embed_assets.py || exit /b 1
del /q loader.obj dpc.obj stac.obj loader.dll dpc.dll loader.lib loader.exp dpc.lib dpc.exp 2>nul
endlocal
