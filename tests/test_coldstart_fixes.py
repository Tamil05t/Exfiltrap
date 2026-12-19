"""Cold-start false-positive regression tests (single-host deployments).

Three failure modes observed live on a real desktop (fresh service, first
minutes), each fixed by one change:

  F3  the baseline "warmed up" on 30 near-simultaneous boot queries —
      BaselineEngine now also requires packet-time spread.
  F1  the domain-velocity entropy path counted IDENTICAL-label repeats,
      so an app polling the same name 15x/minute read as DGA velocity —
      it now requires distinct labels (what the cardinality path always
      required).
  F2  with one source IP (every desktop), the z-test's leave-one-source-
      out population is empty and the reference degenerates to a window
      containing the session itself — M7 now caps source-only session
      evidence at MEDIUM in that view.
"""

from exfiltrap import config
from exfiltrap.baseline_engine import BaselineEngine
from exfiltrap.events import DNSQuery
from exfiltrap.risk_engine import RiskEngine
from exfiltrap.session_tracker import SessionTracker

UNPOPULAR = "tunnel.example"   # IETF-reserved: never in any popularity corpus


def _q(src, ts, qname, qtype=1):
    return DNSQuery(src_ip=src, dst_ip="10.0.0.53", qname=qname,
                    timestamp=ts, qtype=qtype)


def _tracker():
    return SessionTracker(baseline=BaselineEngine())


def _feed_velocity(tracker, names, t0=1000.0, step=2.0, ent=3.5):
    state = None
    for i, name in enumerate(names):
        # the full verdict lives in the state RETURNED by update() —
        # tracker.get() is the cheap read-only view (no M3c recomputation)
        state = tracker.update("10.0.0.7", t0 + i * step, 40.0, ent,
                               qname=f"{name}.{UNPOPULAR}")
    return state


# ---------------------------------------------------------------- F3 ----
def test_baseline_span_gate_blocks_burst_warmup():
    """30 values packed into 40s of packet time are NOT a warmed baseline."""
    b = BaselineEngine()
    for i in range(40):
        b.update(10.0 + (i % 3), timestamp=i)          # span 39s < 120s
    assert b._n >= b.warmup
    assert not b.ready, "count-only burst must not pass the warmup gate"
    b.update(10.0, timestamp=200.0)                     # span now 200s
    assert b.ready


def test_baseline_span_gate_legacy_mode_without_timestamps():
    """Callers that never pass timestamps keep the count-only behavior."""
    b = BaselineEngine()
    for _ in range(config.BASELINE_WARMUP):
        b.update(10.0)
    assert b.ready


# ---------------------------------------------------------------- F1 ----
def test_velocity_ignores_identical_label_repeats():
    """15x the SAME high-entropy name in 60s = keepalive, not DGA velocity."""
    tracker = _tracker()
    same = "KhFeTnWzPqRv"
    state = _feed_velocity(tracker, [same] * 16)
    assert state.query_count >= config.DOMAIN_VELOCITY_COUNT
    assert not state.velocity_candidate, (
        "identical-label repeats must not trip the entropy velocity path")


def test_velocity_still_fires_on_distinct_labels():
    """The actual tunnel signature — a fresh label per query — still flags."""
    tracker = _tracker()
    names = [f"ab{i:02d}Zq9X" for i in range(16)]
    state = _feed_velocity(tracker, names)
    assert state.velocity_candidate


# ---------------------------------------------------------------- F2 ----
def _single_host_stream(tracker, heavy_n=30, light_n=50, step=5.0):
    """One src: heavy burst, then a long light tail (z-test fires on the
    lagging session mean; no other source exists). Returns final state."""
    t = 0.0
    state = None
    for _ in range(heavy_n):
        state = tracker.update("10.0.0.1", t, 200.0, 4.0); t += step
    for _ in range(light_n):
        state = tracker.update("10.0.0.1", t, 10.0, 2.0); t += step
    return state


def test_single_host_session_flags_without_independent_reference():
    tracker = _tracker()
    state = _single_host_stream(tracker)
    assert tracker.baseline.ready
    assert state.query_count >= tracker.min_queries
    assert not state.independent_reference
    assert state.slow_drip_candidate  # the degenerate test still fires...


def test_m7_caps_source_only_session_evidence_on_single_host():
    q = _q("10.0.0.1", 100.0, "api.app.example")
    eng = RiskEngine()
    a = eng.assess(q, 0.1, True, None, independent_reference=False)
    assert a.risk_level == "MEDIUM"
    assert any("independent population" in r for r in a.reasons)


def test_m7_keeps_high_when_reference_is_independent():
    q = _q("10.0.0.1", 100.0, "api.app.example")
    eng = RiskEngine()
    a = eng.assess(q, 0.1, True, None, independent_reference=True)
    assert a.risk_level == "HIGH"


def test_m7_domain_evidence_is_never_capped():
    """Per-domain signals name their channel; the single-host cap must not
    swallow them (this is the slow-drip detection path on multi-host)."""
    q = _q("10.0.0.1", 100.0, "drip.tunnel.example")
    eng = RiskEngine()
    a = eng.assess(q, 0.1, True, None, independent_reference=False,
                   domain_signal=True)
    assert a.risk_level == "HIGH"


def test_m7_decode_confirmed_is_never_capped():
    q = _q("10.0.0.1", 100.0, "exfil.tunnel.example")

    class Dec:
        success = True
        decoded = b"SECRET-DOCUMENT"
        method = "base32"

    eng = RiskEngine()
    a = eng.assess(q, 0.1, True, Dec(), independent_reference=False)
    assert a.risk_level == "CONFIRMED"


def test_multi_host_session_keeps_independent_reference():
    """The eval/lab regime (several client IPs) is untouched: the z-test
    finds its leave-one-source-out population and stays authoritative."""
    tracker = _tracker()
    _single_host_stream(tracker)
    for i in range(35):                       # a second client's benign mix
        tracker.update("10.0.0.2", 400.0 + i * 5.0, 10.0, 2.0)
    state = tracker.get("10.0.0.1")
    assert state.independent_reference
