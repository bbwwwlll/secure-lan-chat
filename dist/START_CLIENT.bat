@echo off
echo Start Secure LAN Chat CLI client
set /p USER=Username: 
if "%USER%"=="" goto :eof
set /p SERVER_IP=Server IP: 
if "%SERVER_IP%"=="" goto :eof
set /p PORT=Port [9000]: 
if "%PORT%"=="" set PORT=9000
set /p IDENTITY_PATH=Identity path [default]: 
set /p KNOWN_HOSTS_PATH=Known hosts path [default]: 
set IDENTITY_ARG=
if not "%IDENTITY_PATH%"=="" set IDENTITY_ARG=--identity "%IDENTITY_PATH%"
set KNOWN_HOSTS_ARG=
if not "%KNOWN_HOSTS_PATH%"=="" set KNOWN_HOSTS_ARG=--known-hosts "%KNOWN_HOSTS_PATH%"
secure-lan-chat-cli.exe --mode client --addr %SERVER_IP%:%PORT% --user %USER% %IDENTITY_ARG% %KNOWN_HOSTS_ARG%
