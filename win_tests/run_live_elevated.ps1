$ErrorActionPreference = 'Stop'
try {
    $p = Start-Process powershell `
        -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','D:\Exfiltrap\win_tests\live_test_elevated.ps1' `
        -Verb RunAs -Wait -PassThru
    Write-Output ("elevated runner exit code: " + $p.ExitCode)
} catch {
    Write-Output ("elevation FAILED: " + $_.Exception.Message)
}
