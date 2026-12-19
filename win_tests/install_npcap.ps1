$ErrorActionPreference = 'Continue'
try {
    $p = Start-Process 'D:\Exfiltrap\win_tests\npcap_dl\npcap-1.90.exe' `
        -ArgumentList '/S','/admin_only=yes','/loopback_support=yes','/winpcap_mode=no','/dot11_scan=no' `
        -Verb RunAs -Wait -PassThru -ErrorAction Stop
    Write-Output ("installer exit code: " + $p.ExitCode)
} catch {
    Write-Output ("elevation/start FAILED: " + $_.Exception.Message)
}
Start-Sleep 2
$svc = Get-Service npcap -ErrorAction SilentlyContinue
Write-Output ("npcap service: " + $(if ($svc) { $svc.Status } else { "NOT INSTALLED" }))
Write-Output ("System32\Npcap: " + $(Test-Path 'C:\Windows\System32\Npcap'))
