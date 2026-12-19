$ErrorActionPreference = 'Continue'
$log = 'D:\Exfiltrap\win_tests\cleanup_elevated.log'
Remove-Item 'C:\ProgramData\ExfilTrap\service.log' -Force -ErrorAction SilentlyContinue
Remove-Item 'C:\ProgramData\ExfilTrap' -Force -ErrorAction SilentlyContinue
Remove-Item 'C:\Program Files\Npcap' -Recurse -Force -ErrorAction SilentlyContinue
"ProgramData ExfilTrap exists: " + (Test-Path 'C:\ProgramData\ExfilTrap') | Out-File $log
"Program Files Npcap exists:   " + (Test-Path 'C:\Program Files\Npcap') | Out-File $log -Append
"npcap service: " + $(if (Get-Service npcap -ErrorAction SilentlyContinue) { 'PRESENT' } else { 'gone' }) | Out-File $log -Append
