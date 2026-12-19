"""Cold-start replay: the exact sequence that produced the live FPs.

One source IP (a single PC), fresh pipeline, tunnel traffic FIRST (its
heavy labels contaminate the shared session), then ordinary app traffic —
on the pre-fix code the app queries inherited the elevated session state
and flagged HIGH (observed live: discord.com, zcode.z.ai). With the
cold-start guards: tunnel still CONFIRMED via decode, app traffic stays
LOW/MEDIUM-capped, zero HIGH on benign names.
"""
import base64
import sys
from collections import Counter

sys.path.insert(0, r"D:\Exfiltrap")
from exfiltrap.classifier import DNSClassifier
from exfiltrap.events import DNSQuery
from exfiltrap.pipeline import ExfilTrapPipeline
from exfiltrap.storage import NullStorage

SRC = "10.18.238.23"   # the user's real LAN IP from the live run
queries = []

# Phase T: loud base32 tunnel first (t=20..80)
for i in range(20):
    payload = f"QUARTERLY-RESULTS-XLSX {i:02d}".encode()
    enc = base64.b32encode(payload).decode().rstrip("=")
    qname = ".".join(enc[j:j + 50] for j in range(0, len(enc), 50)) \
        + ".tunnel.example"
    queries.append(DNSQuery(src_ip=SRC, qname=qname, timestamp=20.0 + i * 3.0,
                            dst_ip="10.18.238.1"))

# Phase B: ordinary traffic AFTER the tunnel (t=100..220) — the FP window
benign = ["google.com", "wikipedia.org", "github.com", "cloudflare.com",
          "youtube.com", "openai.com"]
t = 100.0
for i in range(30):
    queries.append(DNSQuery(src_ip=SRC, qname=benign[i % len(benign)],
                            timestamp=t, dst_ip="10.18.238.1"))
    t += 3.0
# the app keepalive pattern: SAME name, every 2s, 15 in a minute
for i in range(15):
    queries.append(DNSQuery(src_ip=SRC, qname="gateway.discord.gg",
                            timestamp=t, dst_ip="10.18.238.1"))
    t += 2.0

pipeline = ExfilTrapPipeline(classifier=DNSClassifier.load(),
                             storage=NullStorage())
verdicts = pipeline.process_many(queries)

tunnel = verdicts[:20]
benign_v = verdicts[20:50]
poller = verdicts[50:]

hist = lambda vs: dict(Counter(a.risk_level for a in vs))
print("tunnel  (20 q):", hist(tunnel))
print("benign  (30 q):", hist(benign_v))
print("poller  (15 q):", hist(poller))

assert all(a.risk_level == "CONFIRMED" for a in tunnel), \
    "tunnel must stay CONFIRMED (decode is domain evidence)"
assert not any(a.risk_level in ("HIGH", "CONFIRMED") for a in benign_v), \
    "benign names must never reach HIGH after a cold start"
assert not any(a.risk_level in ("HIGH", "CONFIRMED") for a in poller), \
    "same-name app polling must not reach HIGH (velocity + cap)"
print("\nPASS: cold-start replay — tunnel detected, zero benign HIGH.")
