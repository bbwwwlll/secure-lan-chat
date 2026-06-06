#!/usr/bin/env pwsh

$ErrorActionPreference = "Stop"

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    Write-Error "Go executable not found in PATH. Install Go and reopen PowerShell."
    exit 1
}

$repo = Get-Location
$logPath = Join-Path -Path $repo -ChildPath "build_windows.log"
if (Test-Path $logPath) {
    Remove-Item -Force $logPath
}

function Write-Step {
    param([string]$Message)
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$timestamp] $Message"
    Write-Host $line -ForegroundColor Cyan
    Add-Content -Path $logPath -Value $line
}

function Invoke-GoStep {
    param(
        [string]$Title,
        [string[]]$Arguments
    )

    Write-Step "START: $Title"
    Write-Step "Command: go $($Arguments -join ' ')"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & go @Arguments 2>&1 | ForEach-Object {
            $line = $_.ToString()
            Write-Host $line
            Add-Content -Path $logPath -Value $line
        }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    $sw.Stop()
    Write-Step "END: $Title exit=$exitCode elapsed=$($sw.Elapsed)"

    if ($exitCode -ne 0) {
        Write-Error "$Title failed. See $logPath"
        exit $exitCode
    }
}

Write-Step "Secure LAN Chat Windows build started"
Write-Step "Verbose mode is enabled. GUI/Fyne first build can be slow; package names below show progress."
Write-Step "Set SECURE_LAN_CHAT_BUILD_TRACE=1 before running this script to add go build -x command tracing."

Invoke-GoStep "Run tests" @("test", "-v", "./...")

$dist = Join-Path -Path $repo -ChildPath "dist"
if (Test-Path $dist) {
    Write-Step "Removing existing dist directory: $dist"
    Remove-Item -Recurse -Force $dist
}
New-Item -ItemType Directory -Path $dist | Out-Null
Write-Step "Created dist directory: $dist"

$buildVerbosity = @("build", "-v")
if ($env:SECURE_LAN_CHAT_BUILD_TRACE -eq "1") {
    $buildVerbosity = @("build", "-v", "-x")
}

Invoke-GoStep "Build CLI executable" ($buildVerbosity + @("-ldflags", "-s -w", "-o", (Join-Path $dist "secure-lan-chat-cli.exe"), "./cmd/secure-lan-chat"))
Invoke-GoStep "Build GUI executable" ($buildVerbosity + @("-ldflags", "-s -w -H=windowsgui", "-o", (Join-Path $dist "secure-lan-chat-gui.exe"), "./cmd/secure-lan-chat-gui"))

Write-Step "Copying user docs"
Copy-Item -Path "README_USER.md" -Destination $dist -Force
Copy-Item -Path "TESTING.md" -Destination $dist -Force
Copy-Item -Path "RELEASE_NOTES.md" -Destination $dist -Force

Write-Step "Generating helper .bat files in dist"
$quick = @"
@echo off
echo Quick start for Secure LAN Chat v4
echo GUI:
echo   secure-lan-chat-gui.exe
echo CLI server example:
echo   secure-lan-chat-cli.exe --mode server --addr 127.0.0.1:9000 --user alice --identity .\testdata\alice_identity.json --known-hosts .\testdata\alice_known_hosts.json
echo CLI client example:
echo   secure-lan-chat-cli.exe --mode client --addr 127.0.0.1:9000 --user bob --identity .\testdata\bob_identity.json --known-hosts .\testdata\bob_known_hosts.json
pause
"@

$server = @"
@echo off
echo Start Secure LAN Chat CLI server
set /p USER=Username: 
if "%USER%"=="" goto :eof
set /p PORT=Port [9000]: 
if "%PORT%"=="" set PORT=9000
set /p IDENTITY_PATH=Identity path [default]: 
set /p KNOWN_HOSTS_PATH=Known hosts path [default]: 
set IDENTITY_ARG=
if not "%IDENTITY_PATH%"=="" set IDENTITY_ARG=--identity "%IDENTITY_PATH%"
set KNOWN_HOSTS_ARG=
if not "%KNOWN_HOSTS_PATH%"=="" set KNOWN_HOSTS_ARG=--known-hosts "%KNOWN_HOSTS_PATH%"
secure-lan-chat-cli.exe --mode server --addr :%PORT% --user %USER% %IDENTITY_ARG% %KNOWN_HOSTS_ARG%
"@

$client = @"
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
"@

Set-Content -Path (Join-Path $dist "QUICK_START.bat") -Value $quick -Encoding ASCII
Set-Content -Path (Join-Path $dist "START_SERVER.bat") -Value $server -Encoding ASCII
Set-Content -Path (Join-Path $dist "START_CLIENT.bat") -Value $client -Encoding ASCII

Write-Step "Dist package created at: $dist"
Write-Step "Files in dist:"
Get-ChildItem $dist

Write-Step "Build complete. Log saved to: $logPath"
