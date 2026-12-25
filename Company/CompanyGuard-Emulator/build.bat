@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (
  echo vcvars64.bat not found - edit this file for your Visual Studio path
  exit /b 1
)
cd /d "%~dp0"
cl /nologo /std:c++17 /utf-8 /O2 /EHsc /MT /DUNICODE /D_UNICODE main.cpp /Fe:CompanyEmu.exe /link /SUBSYSTEM:WINDOWS
if errorlevel 1 exit /b 1
echo built CompanyEmu.exe
