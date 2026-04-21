@echo off
title EDR Simulation Test Suite
color 0e
cls
echo ========================================================
echo       EDR SIMULATION TEST SUITE (HARMLESS)
echo ========================================================
echo.
echo This script simulates 3 types of attacks to test your DSA.
echo.
echo [1] HASH/SIGNATURE ATTACK (mimikatz.exe, wannacry.exe)
echo [2] BLOOM FILTER ATTACK (unknown variants)
echo [3] GRAPH PATTERN ATTACK (Fake Word -> Cmd Chain)
echo.
pause

mkdir "test_bin" 2>nul
cd "test_bin"

echo.
echo --------------------------------------------------------
echo [TEST 1] Creating FAKE Malware (Signature Hash Test)
echo --------------------------------------------------------
echo These are just renamed copies of standard Windows tools.
echo.

:: Using timeout.exe as a dummy process because it waits
copy C:\Windows\System32\timeout.exe mimikatz.exe >nul
copy C:\Windows\System32\timeout.exe wannacry.exe >nul
copy C:\Windows\System32\timeout.exe cobaltstrike.exe >nul

echo [+] Created 'mimikatz.exe'
echo [+] Created 'wannacry.exe'
echo [+] Created 'cobaltstrike.exe'
echo.
echo [ACTION] Launching them now... Watch your EDR Dashboard!
start "Fake Mimikatz" mimikatz.exe 100
start "Fake WannaCry" wannacry.exe 100
start "Fake CobaltStrike" cobaltstrike.exe 100

echo.
echo [CHECK] Do you see CRITICAL alerts?
pause

echo.
echo --------------------------------------------------------
echo [TEST 2] Graph Pattern Attack (Chain Detection)
echo --------------------------------------------------------
echo Simulating: winword.exe -> cmd.exe -> powershell.exe
echo.

:: Create a fake "winword.exe" that runs a script
copy C:\Windows\System32\cmd.exe winword.exe >nul

echo [+] Launching Fake WinWord...
echo     This will spawn cmd.exe...
echo     Which will spawn powershell.exe
echo.

:: We launch winword.exe, which runs cmd, which runs powershell
start "Fake Word Macro Attack" winword.exe /c "echo I am Word spawning Cmd & start cmd.exe /k powershell.exe -NoExit -Command \"Write-Host 'I am the payload'\""

echo.
echo [CHECK] Look for "CRITICAL: Office Macro Attack Chain"
echo.
pause

echo.
echo --------------------------------------------------------
echo [CLEANUP] Cleaning up test files...
echo --------------------------------------------------------
taskkill /F /IM mimikatz.exe 2>nul
taskkill /F /IM wannacry.exe 2>nul
taskkill /F /IM cobaltstrike.exe 2>nul
taskkill /F /IM winword.exe 2>nul
cd ..
rmdir /S /Q "test_bin"
echo Done.
pause
