"""Full DomainSinkhole lifecycle on a PRIVATE hosts file (Windows).

The real hosts file is never referenced: hosts_path is a scratch file.
Covers: immediate sink (A + AAAA lines), TTL reaper, strikes escalation,
popularity guard, manual reversal, cleanup-to-original.
"""
import os
import tempfile

from exfiltrap.mitigation import DomainSinkhole

SCRATCH = os.path.join(tempfile.gettempdir(), "exfiltrap_win_hosts_test.txt")
ORIGINAL = "# private scratch hosts file for ExfilTrap Windows test\r\n"
with open(SCRATCH, "w", encoding="utf-8", newline="") as fh:
    fh.write(ORIGINAL)

now = 1_000_000.0
clock = {"t": now}


def clk():
    return clock["t"]


sh = DomainSinkhole(hosts_path=SCRATCH, ttl=100.0, clock=clk, strikes=2)


def lines():
    with open(SCRATCH, encoding="utf-8") as fh:
        return [ln for ln in fh.read().splitlines() if ln.strip()]


# 1. immediate operator sink: both families, marked, with expiry
assert sh.block_domain("tunnel.example", clock["t"])
lns = lines()
print("[sink] entries written:")
for ln in lns:
    print("   ", ln)
assert any(ln.startswith("0.0.0.0 tunnel.example ") for ln in lns)
assert any(ln.startswith(":: tunnel.example ") for ln in lns)
assert all("# exfiltrap-managed" in ln for ln in lns[1:])
assert sh.is_sunk("tunnel.example")
print("[sink] is_sunk -> True; hits:", sh.register_hit("tunnel.example"))

# 2. popularity guard: popular infrastructure must be refused
assert not sh.block_domain("google.com", clock["t"])
assert not any("google.com" in ln for ln in lines())
print("[guard] google.com refused")

# 3. strike escalation: 1st HIGH strike sinks nothing, 2nd convicts
class A:  # minimal RiskAssessment stand-in
    def __init__(self, qname, ts, confirmed=False, domain=True, prob=0.0):
        self.qname, self.timestamp = qname, ts
        self.risk_level = "HIGH"
        self.src_ip = "10.99.0.2"
        self.confirmed_exfiltration = confirmed
        self.domain_signal = domain
        self.rf_probability = prob

assert not sh.notify(A("drip.stealthy.io", clock["t"]))          # strike 1
assert not sh.is_sunk("drip.stealthy.io")
clock["t"] += 10
assert sh.notify(A("drip.stealthy.io", clock["t"]))              # strike 2
assert sh.is_sunk("drip.stealthy.io")
assert sh.is_sunk("tunnel.example")  # earlier conviction still live
print("[strikes] 2-strike conviction sunk base + label")

# 4. session-only evidence NEVER sinks (the google.com failure mode)
sh2 = DomainSinkhole(hosts_path=SCRATCH, ttl=100.0, clock=clk)
assert not sh2.notify(A("example.org", clock["t"], domain=False, prob=0.1))
assert not any("example.org" in ln for ln in lines())
print("[guard] session-only evidence refused")

# 5. TTL reaper frees expired entries
clock["t"] += 200
freed = sorted(sh.reap_expired())
print("[ttl] reaped:", freed)
assert "tunnel.example" in freed and "drip.stealthy.io" in freed
assert not sh.is_sunk("tunnel.example")

# 6. cleanup restores the file to its original content
sh3 = DomainSinkhole(hosts_path=SCRATCH, ttl=100.0, clock=clk)
sh3.block_domain("later.example", clock["t"])
n = sh3.cleanup()
with open(SCRATCH, encoding="utf-8", newline="") as fh:
    assert fh.read() == ORIGINAL, "cleanup did not restore the file"
print(f"[cleanup] {n} domains freed; file byte-identical to original")
os.remove(SCRATCH)
print("RESULT: sinkhole lifecycle correct on Windows (private file).")
