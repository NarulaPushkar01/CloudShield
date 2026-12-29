#!/usr/bin/env bash
# ==============================================================================
# CloudShield SIEM - Automated Linux Attack Demo Runner
# ==============================================================================
echo "===================================================================="
echo "    CloudShield SIEM - Linux Attacks Demonstration Suite"
echo "===================================================================="
echo "Choose an attack scenario to execute:"
echo "  1) Attack 1: SSH Brute Force (T1110.001 - 5 Failed Logins)"
echo "  2) Attack 2: Privileged Account Failed Login (T1078.003 - Root Target)"
echo "  3) Attack 3: Sudo Auth Password Failure (T1548.003 - Sudo Fail)"
echo "  4) Attack 4: Root Interactive Shell Escalation (T1548.003 - Sudo Shell)"
echo "  5) Attack 5: Backdoor User Account Creation (T1136.001 - useradd)"
echo "  6) Attack 6: Log Tampering Evidence Clearing (T1070.002 - logger clear)"
echo "  7) Attack 7: Full 3-Step Attack Chain (CHAIN-LINUX-LOGIN-SUDO)"
echo "  8) Exit"
echo "===================================================================="
read -p "Enter choice [1-7]: " choice

case $choice in
    1)
        echo "[+] Executing SSH Brute Force against localhost..."
        for i in {1..6}; do
            sshpass -p "WrongPassword$i" ssh -o StrictHostKeyChecking=no testuser@127.0.0.1 2>/dev/null || true
        done
        echo "[✓] Fired 6 failed SSH logins. Check dashboard under 'Credential Access'!"
        ;;
    2)
        echo "[+] Attempting SSH login as root with incorrect password..."
        sshpass -p "HackerPass123" ssh -o StrictHostKeyChecking=no root@127.0.0.1 2>/dev/null || true
        echo "[✓] Fired privileged account failure. Check dashboard for RULE-VM-LINUX-PRIV-FAIL!"
        ;;
    3)
        echo "[+] Triggering sudo authentication failure..."
        sudo -k
        echo "Please type an INCORRECT password below when prompted:"
        sudo whoami || true
        echo "[✓] Sudo failure recorded in auth.log!"
        ;;
    4)
        echo "[+] Triggering sudo interactive shell elevation..."
        sudo /bin/bash -c "whoami; exit"
        echo "[✓] Sudo interactive shell executed!"
        ;;
    5)
        echo "[+] Creating backdoor user account 'backdoor_hacker'..."
        sudo useradd -m backdoor_hacker 2>/dev/null || true
        echo "[✓] User account created. Check 'Persistence' on dashboard!"
        echo "[*] Cleaning up: Removing test user..."
        sudo userdel -r backdoor_hacker 2>/dev/null || true
        ;;
    6)
        echo "[+] Simulating audit log clearing..."
        logger "audit_log_cleared: /var/log/auth.log cleared by root"
        echo "[✓] Log clear event recorded. Check 'Defense Evasion' on dashboard!"
        ;;
    7)
        echo "[+] Executing 3-Step Attack Chain: Failed SSH -> Success SSH -> Sudo..."
        sshpass -p "WrongPassword" ssh -o StrictHostKeyChecking=no testuser@127.0.0.1 2>/dev/null || true
        echo "[*] Step 1 complete. Sleeping 2 seconds..."
        sleep 2
        sshpass -p "password" ssh -o StrictHostKeyChecking=no testuser@127.0.0.1 "echo 'Logged in!'" 2>/dev/null || true
        echo "[*] Step 2 complete. Sleeping 2 seconds..."
        sleep 2
        sudo whoami
        echo "[✓] Attack chain sequence executed! Check dashboard for CHAIN-LINUX-LOGIN-SUDO & SOAR containment!"
        ;;
    *)
        echo "Exiting."
        ;;
esac
