"""Verify the Windows netsh mitigation rails on the real OS.

Expected outcome (all non-elevated):
  1. dry_run=True  -> command recorded, never executed
  2. admin rail    -> SafetyError before any subprocess
  3. OS rail       -> even with the admin rail bypassed, unelevated netsh
                      is refused by Windows itself (rc != 0)
  4. rule count before == after == 0
"""
import subprocess
import sys

from exfiltrap.mitigation import NetshMitigation, SafetyError

IP = "192.0.2.1"  # TEST-NET-1, never routable


def live_rule_count():
    out = subprocess.run(
        ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
        capture_output=True, text=True)
    return sum("ExfilTrap" in ln for ln in out.stdout.splitlines())


before = live_rule_count()
print(f"[baseline] ExfilTrap firewall rules on this PC: {before}")

# 1. dry-run: default and explicit. NOTE: the admin check runs BEFORE the
# dry-run branch, so an unprivileged dry-run must pass require_admin=False
# (what the offline demo console does).
m = NetshMitigation(require_admin=False)
ok = m.block_ip(IP, 0.0, "HIGH")
print(f"[dry_run default] block_ip -> {ok}; recorded command:")
for argv in m.pending_commands():
    print("   ", " ".join(argv))
assert m.pending_commands()[0][:4] == ["netsh", "advfirewall", "firewall", "add"]
assert f"name=ExfilTrap-block-{IP}" in m.pending_commands()[0]

# 2. admin rail: real execution attempt from a non-elevated process
m2 = NetshMitigation(dry_run=False, require_admin=True)
try:
    m2.block_ip(IP, 0.0, "HIGH")
    print("[admin rail] !! NO SafetyError -- RAIL BROKEN")
    sys.exit(1)
except SafetyError as exc:
    print(f"[admin rail] SafetyError as designed: {exc}")

# 3. OS rail: bypass the code-level rail; netsh itself must refuse
m3 = NetshMitigation(dry_run=False, require_admin=False)
ok3 = m3.block_ip(IP, 0.0, "HIGH")
print(f"[OS rail] rail bypassed -> block_ip returned {ok3}; backend errors:")
for err in m3.errors():
    print("   ", err)
assert ok3 is False and m3.errors(), "unelevated netsh unexpectedly succeeded"

after = live_rule_count()
print(f"[after] ExfilTrap firewall rules on this PC: {after}")
assert before == after == 0, "FIREWALL STATE CHANGED"
print("RESULT: all three rails hold; firewall untouched.")
