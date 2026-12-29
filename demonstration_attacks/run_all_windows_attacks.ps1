# ==============================================================================
# CloudShield SIEM - Automated Windows Attack Demo Runner
# ==============================================================================
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "    CloudShield SIEM - Windows Attacks Demonstration Suite" -ForegroundColor Cyan
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "Choose an attack scenario to execute on Windows:"
Write-Host "  1) Attack 1: Repeated Failed Logons (Event 4625 - Brute Force)"
Write-Host "  2) Attack 2: Backdoor User Account Creation (Event 4720 - net user)"
Write-Host "  3) Attack 3: Clear Windows Security Audit Log (Event 1102 - wevtutil)"
Write-Host "  4) Attack 4: Full Windows Attack Chain (Event 4625 -> 4624 -> 4688)"
Write-Host "  5) Exit"
Write-Host "====================================================================" -ForegroundColor Cyan

$choice = Read-Host "Enter choice [1-4]"

switch ($choice) {
    "1" {
        Write-Host "[+] Generating 6 failed network logons (Event ID 4625)..." -ForegroundColor Yellow
        1..6 | ForEach-Object {
            net use \\localhost\IPC$ /user:Attacker$_ WrongPassword123! 2>$null
        }
        Write-Host "[✓] Fired 6 failed logons. Check dashboard under 'Credential Access'!" -ForegroundColor Green
    }
    "2" {
        Write-Host "[+] Creating backdoor local account 'BackdoorUser' (Event ID 4720)..." -ForegroundColor Yellow
        net user BackdoorUser P@ssw0rd999! /add
        Write-Host "[✓] User account created! Check 'Persistence' on dashboard!" -ForegroundColor Green
        Start-Sleep -Seconds 3
        Write-Host "[*] Cleaning up: Deleting test user 'BackdoorUser'..." -ForegroundColor Gray
        net user BackdoorUser /delete
    }
    "3" {
        Write-Host "[+] Clearing Windows Security Audit Log (Event ID 1102)..." -ForegroundColor Yellow
        wevtutil cl Security
        Write-Host "[✓] Security log cleared. Check 'Defense Evasion' on dashboard!" -ForegroundColor Green
    }
    "4" {
        Write-Host "[+] Executing Windows Attack Chain: Failed Logon -> Success -> Process Creation..." -ForegroundColor Yellow
        Write-Host "[*] Step 1: Failed logon..."
        net use \\127.0.0.1\IPC$ /user:Attacker BadPass999! 2>$null
        Start-Sleep -Seconds 2
        Write-Host "[*] Step 2: Successful network logon..."
        net use \\127.0.0.1\IPC$ 2>$null
        Start-Sleep -Seconds 2
        Write-Host "[*] Step 3: Spawning suspicious process..."
        Start-Process cmd.exe -ArgumentList "/c whoami /priv"
        Write-Host "[✓] Sequence complete! Check dashboard for CHAIN-WINDOWS-LOGIN-PROCESS!" -ForegroundColor Green
    }
    Default {
        Write-Host "Exiting."
    }
}
