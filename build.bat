@echo off
setlocal
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find VC\Auxiliary\Build\vcvars64.bat`) do set "VCVARS=%%i"
if not defined VCVARS (echo [-] vcvars64.bat not found & pause & exit /b 1)
call "%VCVARS%" >nul || (echo [-] vcvars64 failed & pause & exit /b 1)
cd /d "%~dp0"
msbuild hypermap.sln /p:Configuration=Release /p:Platform=x64 /m /nologo /v:minimal
if errorlevel 1 (echo [-] build failed & pause & exit /b 1)
copy /y "bin\Release\hypermap.exe" "hypermap.exe" >nul
echo [+] built hypermap.exe
endlocal
