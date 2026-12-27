@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo Microsoft .NET Framework 4.8 is required.
  goto fail
)
"%CSC%" /nologo /codepage:65001 /target:winexe /optimize+ /r:System.Web.Extensions.dll /r:System.Security.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /out:BIT-Reconnect.exe Portal.cs Monitor.cs
if errorlevel 1 goto fail
if /i "%~1"=="build" goto done
start "" "%~dp0BIT-Reconnect.exe"
:done
popd
exit /b 0
:fail
echo Please extract the ZIP into a writable folder and close any running copy first.
if /i not "%~1"=="build" pause
popd
exit /b 1
