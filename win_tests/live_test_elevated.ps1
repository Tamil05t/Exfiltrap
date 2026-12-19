$out = 'D:\Exfiltrap\win_tests\live_results'
function Log($m) { "$(Get-Date -Format HH:mm:ss) $m" | Out-File "$out\meta.txt" -Append }
try {
    New-Item -ItemType Directory -Force -Path $out | Out-Null
    Log "checkpoint 0: elevated runner alive"
    $ErrorActionPreference = 'Continue'
    $py = 'D:\Exfiltrap\.venv-win\Scripts\python.exe'
    $env:PYTHONPATH = 'D:\Exfiltrap'
    # private hosts file: even if the sinkhole were armed via the API, the
    # real hosts file is unreachable for this whole test. Mitigation = log.
    $env:EXFILTRAP_HOSTS_FILE = 'D:\Exfiltrap\win_tests\hosts_private.txt'

    # 1. start the engine (packet capture needs this elevated context)
    Log "checkpoint 1: starting engine"
    $svc = Start-Process -FilePath $py -ArgumentList '-m','exfiltrap','service','--iface','auto','--mitigation','log','--db','D:\Exfiltrap\win_tests\live.db','--fresh-db','-v' -RedirectStandardOutput "$out\service_stdout.log" -RedirectStandardError "$out\service_stderr.log" -PassThru -WindowStyle Hidden
    Log "checkpoint 2: engine pid $($svc.Id)"

    # 2. wait for the localhost API
    $up = $false
    for ($i = 0; $i -lt 60; $i++) {
        try { Invoke-RestMethod 'http://127.0.0.1:5050/api/status' -TimeoutSec 2 | Out-Null; $up = $true; break }
        catch { Start-Sleep 1 }
    }
    Log "checkpoint 3: api up=$up (waited ${i}s)"
    if (-not $up) {
        Get-Content "$out\service_stderr.log" -ErrorAction SilentlyContinue | ForEach-Object { Log "stderr: $_" }
        Get-Content "$out\service_stdout.log" -ErrorAction SilentlyContinue | ForEach-Object { Log "stdout: $_" }
        Stop-Process -Id $svc.Id -Force -ErrorAction SilentlyContinue
        exit 1
    }

    # 3. capture health BEFORE any traffic (does Npcap feed the engine?)
    Invoke-RestMethod 'http://127.0.0.1:5050/api/status' | ConvertTo-Json -Depth 6 | Out-File "$out\status.json"
    Log "checkpoint 4: status captured"

    # 4. the attack gauntlet (5 phases, real DNS on the wire, ~6 minutes)
    Log "checkpoint 5: gauntlet start"
    & $py 'D:\Exfiltrap\win_tests\live_adversarial_windows.py' 2>&1 | Out-File "$out\gauntlet.txt"
    Log "checkpoint 6: gauntlet done"

    # 5. after-state evidence
    Invoke-RestMethod 'http://127.0.0.1:5050/api/stats' | ConvertTo-Json -Depth 6 | Out-File "$out\stats.json"
    try { Invoke-RestMethod 'http://127.0.0.1:5050/api/events?limit=20' | ConvertTo-Json -Depth 6 | Out-File "$out\events.json" } catch {}
    Log "checkpoint 7: after-state collected"

    # 6. stop the engine (mitigation=log: nothing to clean up on the system)
    Stop-Process -Id $svc.Id -Force
    Log "checkpoint 8: engine stopped - DONE"
    exit 0
} catch {
    Log "CRASH: $($_.Exception.Message)"
    Log $_.ScriptStackTrace
    exit 2
}
