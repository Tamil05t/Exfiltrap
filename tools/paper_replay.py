#!/usr/bin/env python3
"""Replay the paper's own test profiles against the running app.

Unlike demo_scorecard.py this does not invent its own waves. Each wave is
one profile of eval/run_evaluation.py, replayed with the paper's generators,
seeds and query counts:

    fast   12,000 tunnel + 600 clean   (profile "fast",     600 s)
    slow      110 check-ins + 7,200 clean (profile "slow-drip", 7,200 s)
    clean              7,200 clean     (profile "benign",   7,200 s)

The clock is compressed by --speedup (default 10) so the paper's two-hour
slow-drip run takes twelve minutes; the traffic and its order are unchanged.
--speedup 1 replays the paper's exact timing.

The report shows the four counts (caught, missed, wrongly flagged, cleared)
for both methods and then every metric as the division that produced it,
next to the paper's value. Nothing is printed as a bare "accuracy":

    Existing method = the per-query Random Forest alone, flagged when its
    score is above 0.5 (the app's rf-only rule).
    ExFilTrap       = the full pipeline, flagged when rated HIGH or CONFIRMED.

Usage:
    python3 tools/paper_replay.py fast
    python3 tools/paper_replay.py slow --speedup 1
    python3 tools/paper_replay.py clean --dry-run
    python3 tools/paper_replay.py all
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import demo_scorecard as ds  # the validated sending machinery

PAPER = ds.stored_summary()
TITLES = {"fast": "FAST TUNNEL", "slow": "SLOW DRIP", "clean": "BENIGN ONLY"}


def paper_stream(profile: str, speedup: float, drip_ip: str | None) -> list[tuple]:
    """The paper's schedule for one profile, timestamps divided by speedup."""
    dur = 600.0 if profile == "fast" else 7200.0
    clean = ds.benign_gen.generate_traffic(
        duration=dur, qps=ds.config.BENIGN_BASE_QPS, seed=ds.config.BENIGN_RANDOM_SEED)
    sched = [(rec.query.timestamp / speedup, ds.CLEAN[i % len(ds.CLEAN)],
              rec.query.qname, False, "benign traffic")
             for i, rec in enumerate(clean)]
    if profile == "fast":
        attack = ds.attacker.generate_traffic(
            "fast", ds.attacker.make_sample_payload(seed=999, size=3072),
            duration=dur, seed=ds.config.ATTACKER_RANDOM_SEED)
        sched += [(rec.query.timestamp / speedup, ds.ATTACKER, rec.query.qname,
                   True, "fast tunnel") for rec in attack]
    elif profile == "slow":
        attack = ds.attacker.generate_traffic(
            "slow-drip", ds.attacker.make_sample_payload(seed=999, size=3072),
            duration=dur, seed=ds.DRIP_SEED)
        sched += [(rec.query.timestamp / speedup, drip_ip, rec.query.qname,
                   True, "slow drip") for rec in attack]
    sched.sort(key=lambda e: e[0])
    return sched


def report(profile: str, speedup: float, sent: list[dict]) -> None:
    """One line at the end: where the verdicts are. The numbers are explained
    by the student from the app, never printed here."""
    n_tun = sum(1 for q in sent if q["attack"])
    n_cln = len(sent) - n_tun
    span = max((q["ts"] for q in sent), default=0) - min((q["ts"] for q in sent), default=0)
    print(f"\n   done: {n_tun:,} tunnel + {n_cln:,} clean queries over {span:.0f} s "
          f"(clock {speedup:g}x faster than the paper)")
    print("   the verdicts are in the app: Overview counters, Live Queries, Alerts\n")


EXPLAIN = """\
how to explain the accuracy (say it, do not read it out):
  1. every query in the wave is labelled in advance: tunnel or clean, from the paper's generator
  2. the app rates each query LOW / MEDIUM / HIGH / CONFIRMED
  3. caught          = tunnel queries rated HIGH or CONFIRMED
     missed          = tunnel queries rated LOW or MEDIUM
  4. wrongly flagged = clean queries rated HIGH or CONFIRMED
     cleared         = clean queries rated LOW or MEDIUM
  5. recall          = caught / (caught + missed)
  6. false-positive  = wrongly flagged / (wrongly flagged + cleared)
  7. precision       = caught / (caught + wrongly flagged)
  8. accuracy        = (caught + cleared) / (caught + missed + wrongly flagged + cleared)
"""


def dry_run(profile: str, speedup: float, drip_ip: str | None) -> None:
    sched = paper_stream(profile, speedup, drip_ip)
    n_tun = sum(1 for e in sched if e[3])
    span = sched[-1][0] if sched else 0
    print(f"\n{TITLES[profile]}: would send {n_tun:,} tunnel + {len(sched) - n_tun:,} clean "
          f"= {len(sched):,} queries over {span:.0f} s (speedup {speedup:g})")
    tun = [e for e in sched if e[3]][:2]
    cln = [e for e in sched if not e[3]][:2]
    for t, ip, name, _a, _p in tun + cln:
        print(f"   {t:8.1f}s  {ip:11s} {name[:70]}")
    for prof, key in ((profile, "rf-only"), (profile, "full")):
        ref = PAPER.get((prof, key))
        if ref:
            print(f"   paper {key:8s} row: recall {float(ref['recall']) * 100:.2f}%  "
                  f"false-positive {float(ref['fpr']) * 100:.2f}%  "
                  f"precision {float(ref['precision']) * 100:.2f}%  accuracy {float(ref['accuracy']) * 100:.2f}%")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("wave", choices=["fast", "slow", "clean", "all"])
    ap.add_argument("--speedup", type=float, default=10.0,
                    help="divide every timestamp by this (1 = the paper's exact clock)")
    ap.add_argument("--dry-run", action="store_true", help="only show what would be sent")
    ap.add_argument("--explain", action="store_true",
                    help="after the wave, print how the accuracy is worked out (for practice)")
    ap.add_argument("--api", default=ds.API, help="engine address")
    args = ap.parse_args(argv)
    ds.API = args.api
    waves = ["fast", "slow", "clean"] if args.wave == "all" else [args.wave]
    if args.speedup < 1:
        ap.error("--speedup must be at least 1")
    for profile in waves:
        if (65.0 / args.speedup) < 5.0 and profile == "slow":
            print("note: the slow wave's check-ins would be closer than the engine's "
                  "5 s polling period; use --speedup 13 or less", file=sys.stderr)
        drip_ip = None
        if profile == "slow" and not args.dry_run:
            drip_ip = ds.free_dripper()
        if args.dry_run:
            dry_run(profile, args.speedup, drip_ip or "127.0.0.3")
            continue
        if ds.engine_status() is None:
            print(f"the app is not answering on {ds.API} - start ExFilTrap first", file=sys.stderr)
            return 1
        if profile == "slow" and drip_ip is None:
            drip_ip = ds.free_dripper()
        sched = paper_stream(profile, args.speedup, drip_ip)
        print(f"\n{TITLES[profile]}: sending {len(sched):,} queries ...")
        sent, _t_start = ds.run_live(sched)
        report(profile, args.speedup, sent)
        if args.explain:
            print(EXPLAIN)
    return 0


if __name__ == "__main__":
    sys.exit(main())
