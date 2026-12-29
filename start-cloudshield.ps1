param([string]$BindIP = '127.0.0.1',[int]$Port=3001)
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$env:CLOUDSHIELD_BIND_IP=$BindIP
$env:CLOUDSHIELD_PORT="$Port"
$env:CLOUDSHIELD_ALLOWED_ORIGINS="http://${BindIP}:$Port,http://localhost:$Port,http://127.0.0.1:$Port"
docker compose -f docker-compose.cloudshield.yml up -d --build
if ($LASTEXITCODE -ne 0) { throw 'Startup failed. Inspect Docker Desktop and compose logs.' }
Write-Host "Open http://${BindIP}:$Port . Create first administrator if this is a new stack:"
Write-Host 'docker compose -f docker-compose.cloudshield.yml exec dashboard-api python scripts/manage_user.py pushkar --tenant local --role admin'
Write-Host 'Enroll each VM in Endpoints. Follow docs/VM_LAB.md for agent setup. Broker, Redis and Elasticsearch are not published.'
