@echo off
setlocal
set "INPUT=%USERPROFILE%\Downloads\rustpj.exe"
if not "%~1"=="" set "INPUT=%~f1"
if exist "%INPUT%" (
    start "" "%~dp0OhMyBinary.exe" "%INPUT%"
) else (
    start "" "%~dp0OhMyBinary.exe"
)
