# Ensure we are in the script's directory
Set-Location $PSScriptRoot

$date = Get-Date -Format "yyyyMMdd-HHmm"
$backupName = "backup_v2.3_STABLE_$date.zip"
$source = "core", "rules", "static", "utils", "main.py", "server.py", "run.bat", "requirements.txt", "install.md", "semgrep_wrapper.py", "repair_agent.bat"

Write-Host "Creating backup: $backupName ..." -ForegroundColor Cyan

Compress-Archive -Path $source -DestinationPath $backupName -Update

Write-Host "Backup Created Successfully!" -ForegroundColor Green
Write-Host "File: $PWD\$backupName" -ForegroundColor Yellow
Pause
