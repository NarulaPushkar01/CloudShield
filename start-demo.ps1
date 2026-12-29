param([int]$Port = 3001)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:CLOUDSHIELD_PORT = "$Port"
$env:CLOUDSHIELD_MODE = 'demo'
$env:CLOUDSHIELD_SECURE_COOKIES = 'false'
$env:CLOUDSHIELD_ALLOW_LIVE_ACTIONS = 'false'
$env:CLOUDSHIELD_ALLOWED_ORIGINS = "http://localhost:$Port,http://127.0.0.1:$Port"
docker compose -p cloudshield-presentation up -d --build
if ($LASTEXITCODE -ne 0) { throw 'Docker startup failed. Check Docker Desktop and the port.' }
Write-Host "CloudShield presentation: http://localhost:$Port/demo"
Write-Host 'First start: create your account using the command below (password entered privately).'
Write-Host 'docker compose -p cloudshield-presentation exec dashboard-api python scripts/manage_user.py pushkar --role admin'
Write-Host 'Then sign in and open Presentation walkthrough. Existing accounts and data are preserved.'
