@echo off
rem NetTray Monitor - build with the C# compiler included in .NET Framework 4.x
rem Copyright (c) 2026 Mohammad Haqqi - MIT License
setlocal
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist build mkdir build
"%CSC%" /nologo /codepage:65001 /target:winexe /platform:x64 /optimize+ /nowarn:414 /out:build\NetTrayMonitor.exe /win32res:res\app.res /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Core.dll /r:Microsoft.CSharp.dll src\*.cs
if errorlevel 1 (echo Build failed.& exit /b 1)
echo Built build\NetTrayMonitor.exe
