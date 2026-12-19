#!/usr/bin/env python3
"""ExFilTrap — live scorecard: the paper's accuracy, measured in front of you.

Answers the one question every demo gets: *"how did you get that accuracy?"*

* **live** — this machine plays the whole lab. One infected client and five
  clean ones send REAL DNS packets at the same time; the running engine
  captures them and this script reads the verdicts back from the engine's
  API. The script knows the truth about every packet (it sent them), so it
  scores what the app actually decided into a confusion matrix — accuracy,
  precision, recall and false-positive rate come out of that, not out of a
  slide.
* **replay** — the paper's own test, regenerated from scratch. The same
  generators and the same detector as the paper, run over the full profiles
  with virtual timestamps (two hours of slow-drip traffic in seconds), shown
  next to the numbers stored in ``eval/results``.

The traffic never leaves the machine: every query goes to a loopback address
nobody listens on, so nothing reaches a campus or upstream resolver and the
demo works with the Wi-Fi off.

The live half is stdlib-only (any python3). The replay half needs the
project's dependencies and switches to ``.venv/bin/python`` when the current
interpreter lacks them.

Usage (the app image must be running — the engine serves 127.0.0.1:5050):
  python3 tools/demo_scorecard.py                 # full demo, about 4 minutes
  python3 tools/demo_scorecard.py --skip-drip     # about 90 s
  python3 tools/demo_scorecard.py --skip-live     # only regenerate the paper's tables
  python3 tools/demo_scorecard.py --skip-fast --skip-replay   # only the drip act
  python3 tools/demo_scorecard.py --seed 7        # fresh traffic on a re-run
"""

from __future__ import annotations

import argparse
import collections
import csv
import importlib.util
import json
import random
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "eval" / "results"
API = "http://127.0.0.1:5050"

# Queries are sent to a loopback address with no listener: the engine
# captures them on `lo` (AF_PACKET sees a packet before it is delivered),
# the kernel then drops them, and nothing leaves the machine.
SINK = "127.0.0.1"
# Same rule as the evaluation: a query counts as detected when the engine
# rates it HIGH or CONFIRMED.
FLAGGED = ("HIGH", "CONFIRMED")
# The paper's lab had one attacker and five background clients, each on its
# own address. Session accounting is per-source, so the demo keeps them
# separate too — loopback aliases stand in for the lab's namespace IPs.
ATTACKER = "127.0.0.2"
# The drip gets its own infected machine: a session is per source, and the
# fast tunnel's history on ATTACKER would otherwise sit in the drip's timing
# series (in the paper the slow-drip profile is a fresh run). A session
# lives two hours in the engine, so a re-run picks the next free address —
# see free_dripper().
DRIP_FIRST, DRIP_LAST = 3, 10
CLEAN = tuple(f"127.0.0.{i}" for i in range(11, 16))
# Seconds to let the engine score and commit the last packets before the
# verdicts are read back.
SETTLE = 4.0

# The slow-drip run has no config constant; this is the seed the evaluation
# harness fixes for it (eval/run_evaluation.py: PROFILES["slow-drip"]).
DRIP_SEED = 1338

PHASE_CLEAN = "clean network — five ordinary clients browsing"
PHASE_ATTACK = "the infected client starts tunnelling; the clean clients carry on"


def _import_tool(name: str):
    """Load a sibling script as a module (tools/ is not a package)."""
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).resolve().parent / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


attacker = _import_tool("attacker_client")
benign_gen = _import_tool("benign_traffic_gen")
config = attacker.config


# ------------------------------------------------------------------ engine IO
def engine_status() -> dict | None:
    try:
        with urllib.request.urlopen(API + "/api/status", timeout=3) as r:
            return json.load(r)
    except (urllib.error.URLError, OSError, ValueError):
        return None


def read_verdicts(t_start: float) -> tuple[list[dict], list[dict]]:
    """Every query row and alert the engine stored since ``t_start``.

    /api/export flushes the write buffer before it selects, so the last
    packets of a burst are never missing from the scorecard.
    """
    time.sleep(SETTLE)
    return export_rows(t_start - 1.0)


def export_rows(since: float) -> tuple[list[dict], list[dict]]:
    window = max(60.0, time.time() - since + 30.0)
    with urllib.request.urlopen(API + f"/api/export?window={window:.0f}",
                                timeout=15) as r:
        body = json.load(r)
    return ([q for q in body["queries"] if q["ts"] >= since],
            [e for e in body["risk_events"] if e["ts"] >= since])


def free_dripper() -> str:
    """The first drip client address whose session is still empty.

    A re-run on the address of the previous run starts with that history
    already inside the engine: the mass test then speaks after a handful of
    check-ins instead of after the 30 the paper's fresh run needs, and the
    act no longer shows the "19 pass, then flagged" sequence.
    """
    since = time.time() - 2 * 3600.0          # the engine's session window
    try:
        used = {q["src_ip"] for q in export_rows(since)[0]}
    except (urllib.error.URLError, OSError, ValueError):
        return f"127.0.0.{DRIP_FIRST}"
    for i in range(DRIP_FIRST, DRIP_LAST + 1):
        if f"127.0.0.{i}" not in used:
            return f"127.0.0.{i}"
    return f"127.0.0.{DRIP_LAST}"


# ------------------------------------------------------------ traffic builders
class Client:
    """One simulated machine: a UDP socket bound to its own loopback address."""

    def __init__(self, ip: str) -> None:
        self.ip = ip
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((ip, 0))

    def query(self, name: str) -> None:
        """Send one real DNS query (header + question, rd=1, type A)."""
        qname = b"".join(bytes([len(p)]) + p.encode()
                         for p in name.split(".")) + b"\x00"
        msg = (struct.pack(">HHHHHH", random.randrange(65536),
                           0x0100, 1, 0, 0, 0)
               + qname + struct.pack(">HH", 1, 1))
        self.sock.sendto(msg, (SINK, config.DNS_PORT))


def _clean_stream(duration: float, qps: float, seed: int) -> list[tuple]:
    """Benign queries spread over the five clean clients."""
    return [(rec.query.timestamp, CLEAN[i % len(CLEAN)],
             rec.query.qname, False)
            for i, rec in enumerate(benign_gen.generate_traffic(
                duration=duration, qps=qps, seed=seed))]


def fast_schedule(clean_s: float, attack_s: float, clean_qps: float,
                  seed: int) -> list[tuple]:
    """(when, client, qname, is_attack, phase) in seconds from the start.

    A clean-network phase first, then the tunnel starts while the clean
    clients carry on. With the default seed this is the paper's own traffic:
    same generators, same seeds, so the first N queries are byte-identical
    to the fast profile of the evaluation.
    """
    attack = attacker.generate_traffic(
        "fast", attacker.make_sample_payload(seed=999 + seed, size=3072),
        duration=attack_s, seed=config.ATTACKER_RANDOM_SEED + seed)
    sched = [(t, ip, name, False, PHASE_CLEAN if t < clean_s else PHASE_ATTACK)
             for t, ip, name, _mal in _clean_stream(
                 clean_s + attack_s, clean_qps,
                 config.BENIGN_RANDOM_SEED + seed)]
    sched += [(clean_s + rec.query.timestamp, ATTACKER, rec.query.qname, True,
               PHASE_ATTACK) for rec in attack]
    sched.sort(key=lambda e: e[0])
    return sched


def drip_schedule(clean_qps: float, seed: int, interval: float,
                  count: int, ip: str) -> list[tuple]:
    """The paper's slow-drip attacker, re-paced to one query per ``interval``.

    Same encrypted hex chunks and the same 65-second cadence as the paper,
    only the clock is compressed so the beacon test's 20 check-ins fit in a
    demo. Clean traffic runs underneath, as in the paper's profile.
    """
    attack = attacker.generate_traffic(
        "slow-drip", attacker.make_sample_payload(seed=999 + seed, size=3072),
        duration=count * config.SLOW_DRIP_QUERY_INTERVAL,
        seed=DRIP_SEED + seed)[:count]
    duration = (count - 1) * interval + 1.0
    sched = [(t, c, name, False, "slow drip")
             for t, c, name, _mal in _clean_stream(duration, clean_qps,
                                                   config.BENIGN_RANDOM_SEED + seed)]
    sched += [(i * interval, ip, rec.query.qname, True, "slow drip")
              for i, rec in enumerate(attack)]
    sched.sort(key=lambda e: e[0])
    return sched


def run_live(schedule: list[tuple]) -> tuple[list[dict], float]:
    """Send the schedule in real time; returns (what was sent, start time)."""
    clients: dict[str, Client] = {}
    sent: list[dict] = []
    counts: dict[str, int] = {"tunnel": 0, "clean": 0}
    last_sent: dict[tuple[str, str], float] = {}
    phase, last_draw = None, 0.0
    mono0 = time.monotonic()
    t_start = time.time()
    try:
        for when, ip, name, is_attack, this_phase in schedule:
            delay = when - (time.monotonic() - mono0)
            if delay > 0:
                time.sleep(delay)
            if this_phase != phase:
                phase = this_phase
                print(f"\n   [{when:5.1f}s] {phase}")
            client = clients.get(ip) or clients.setdefault(ip, Client(ip))
            client.query(name)
            now = time.time()
            # The engine drops a frame that repeats a query from the same
            # socket within 50 ms (capture.DuplicateFilter). Remember such
            # repeats so a verdict that never comes back can be explained.
            repeat = now - last_sent.get((ip, name), -1e9) <= 0.05
            last_sent[(ip, name)] = now
            sent.append({"ts": now, "src_ip": ip, "qname": name,
                         "attack": is_attack, "phase": this_phase,
                         "repeat": repeat})
            counts["tunnel" if is_attack else "clean"] += 1
            if time.monotonic() - last_draw > 0.4:
                last_draw = time.monotonic()
                print(f"\r          sent — tunnel {counts['tunnel']:5d}   "
                      f"clean {counts['clean']:5d}   ",
                      end="", flush=True)
    finally:
        for c in clients.values():
            c.sock.close()
    print("\r" + " " * 66 + "\r", end="", flush=True)
    return sent, t_start


# -------------------------------------------------------------------- scoring
def score(sent: list[dict], rows: list[dict]) -> dict:
    """Pair every sent packet with the engine's row for it.

    A row is matched on (source address, query name) and consumed once, so a
    query name sent twice gets two verdicts, and the machine's own real
    lookups — different source addresses — are never counted.
    """
    pool: dict[tuple[str, str], list[dict]] = collections.defaultdict(list)
    for row in rows:
        pool[(row["src_ip"], row["qname"])].append(row)
    out = {"tp": 0, "tn": 0, "fp": 0, "fn": 0, "unseen": 0, "unseen_repeat": 0,
           "confirmed": 0, "verdicts": [],
           "levels": {"tunnel": collections.Counter(),
                      "clean": collections.Counter()}}
    for q in sent:
        kind = "tunnel" if q["attack"] else "clean"
        found = pool.get((q["src_ip"], q["qname"]))
        if not found:
            out["unseen"] += 1
            out["unseen_repeat"] += bool(q.get("repeat"))
            out["verdicts"].append(None)
            continue
        level = found.pop(0)["risk_level"]
        out["verdicts"].append(level)
        out["levels"][kind][level] += 1
        out["confirmed"] += q["attack"] and level == "CONFIRMED"
        if q["attack"]:
            out["tp" if level in FLAGGED else "fn"] += 1
        else:
            out["fp" if level in FLAGGED else "tn"] += 1
    return out


def metrics(tp: int, tn: int, fp: int, fn: int) -> dict:
    """The evaluation's formulas (eval/run_evaluation.py: compute_metrics).

    Repeated here so the live half stays stdlib-only — importing the harness
    would pull in the ML stack.
    """
    def div(a: float, b: float) -> float:
        return a / b if b else 0.0
    return {"recall": div(tp, tp + fn), "fpr": div(fp, fp + tn),
            "accuracy": div(tp + tn, tp + tn + fp + fn),
            "precision": div(tp, tp + fp)}


def pct(x: float) -> str:
    return f"{x * 100:.2f}%"


def _shown(key: str, r: dict) -> str:
    """A percentage, or — where a profile has no queries of that kind.

    The harness records 0.0 for a zero division; the benign-only profile has
    no tunnel queries, so its precision and recall are undefined, not zero.
    """
    undefined = {"precision": int(r["tp"]) + int(r["fp"]),
                 "recall": int(r["tp"]) + int(r["fn"])}[key] == 0
    return "—" if undefined else pct(float(r[key]))


def show_live(sent: list[dict], rows: list[dict], events: list[dict],
              ref: tuple[str, str], note: str) -> None:
    """Confusion matrix from the app's verdicts, next to a stored paper row."""
    s = score(sent, rows)
    m = metrics(s["tp"], s["tn"], s["fp"], s["fn"])
    n_tunnel = sum(1 for q in sent if q["attack"])
    print("\n  ── LIVE SCORECARD — scored from what the running app decided " + "─" * 18)
    print(f"     {'':38s}{'flagged':>9s}{'passed':>9s}")
    print(f"     {'infected client — tunnel queries':38s}{s['tp']:>9d}{s['fn']:>9d}"
          f"   → recall            {pct(m['recall']):>8s}")
    print(f"     {'clean clients — ordinary queries':38s}{s['fp']:>9d}{s['tn']:>9d}"
          f"   → false-positive    {pct(m['fpr']):>8s}")
    print(f"     {'':58s}→ accuracy         {pct(m['accuracy']):>8s}")
    print(f"     {'':58s}→ precision        {pct(m['precision']):>8s}")
    print(f"     sent {len(sent):,} ({n_tunnel:,} tunnel + {len(sent) - n_tunnel:,} clean); "
          f"verdicts read back {len(sent) - s['unseen']:,}")
    if s["unseen"]:
        print(f"     not read back: {s['unseen']} — {s['unseen_repeat']} of them an exact "
              f"repeat inside 50 ms,\n     which the app drops as a duplicate frame by design")
    levels = ", ".join(f"{k} ×{v}" for k, v in sorted(s["levels"]["clean"].items()))
    print(f"     clean queries by rating: {levels}")
    tunnel_seen = s["tp"] + s["fn"]
    paper = stored_summary().get(ref)
    if tunnel_seen:
        print(f"     payload decoded by the app: {s['confirmed']:,} of {tunnel_seen:,} "
              f"tunnel queries ({pct(s['confirmed'] / tunnel_seen)})"
              + (f"   paper: {pct(float(paper['decode_success_rate']))}"
                 if paper and paper.get("decode_success_rate") else ""))

    if paper:
        print(f"\n     {'metric':22s}{'live now':>11s}{'paper, ' + ref[0]:>21s}")
        for key in ("recall", "fpr", "accuracy", "precision"):
            print(f"     {key:22s}{pct(m[key]):>11s}{pct(float(paper[key])):>21s}")
        print("     " + note)

    decoded = [e for e in events if e["risk_level"] == "CONFIRMED"
               and e.get("decoded_preview") and e["src_ip"] == ATTACKER]
    if decoded:
        e = decoded[len(decoded) // 2]
        print(f"\n     the app decoded the tunnelled data, e.g. "
              f"{e['qname'][:36]}…\n       → {e['decoded_preview'][:70]}")
    print("     the same queries are in the app now: Overview counters, "
          "Live Queries, Alerts ▸ CONFIRMED")


def show_drip(sent: list[dict], rows: list[dict], events: list[dict],
              interval: float) -> None:
    """The drip act check-in by check-in.

    Recall over a short drip is meaningless — the beacon test needs a fixed
    number of evenly spaced check-ins before it can speak, so what matters
    is WHERE the app starts flagging, not a percentage over 25 queries.
    """
    s = score(sent, rows)
    drip_ip = next((q["src_ip"] for q in sent if q["attack"]), "")
    drip = [level for q, level in zip(sent, s["verdicts"]) if q["attack"]]
    flagged = [level in FLAGGED for level in drip]
    paper = stored_summary().get(("slow-drip", "full"))
    print("\n  ── SLOW DRIP — what the app decided, check-in by check-in " + "─" * 20)
    first = flagged.index(True) + 1 if True in flagged else None
    last = len(drip) - flagged[::-1].index(True) if True in flagged else 0
    if first is None:
        print(f"     all {len(drip)} check-ins passed — the app did not flag "
              f"this drip within the act's window")
    else:
        col = lambda label: label.ljust(17)   # noqa: E731 — keeps the verdicts aligned
        if first > 1:
            print(f"     {col(f'check-in 1…{first - 1}')}passed   (each query alone "
                  f"looks like an ordinary hash-named lookup)")
        at = round((first - 1) * interval)
        print(f"     {col(f'check-in {first}')}FLAGGED {drip[first - 1]}  "
              f"at {at // 60}:{at % 60:02d}")
        if last > first:
            print(f"     {col(f'check-in {first + 1}…{last}')}FLAGGED")
        alerts = [e for e in events if e["src_ip"] == drip_ip
                  and e["risk_level"] in FLAGGED]
        if alerts:
            print(f"     why: {alerts[0]['reasons'][:120]}")
    print(f"     clean traffic underneath: {s['fp']} of {s['fp'] + s['tn']} wrongly flagged"
          f" ({pct(s['fp'] / (s['fp'] + s['tn'])) if s['fp'] + s['tn'] else '—'})")
    if paper:
        n = int(paper["n_malicious"])
        print(f"     paper: {n} check-ins over two hours at 65 s — the first "
              f"{n - int(paper['tp'])} build the evidence, {int(paper['tp'])} of {n} "
              f"flagged = {pct(float(paper['recall']))} recall, first alert after "
              f"{float(paper['detection_latency_s']):.0f} s")


def stored_summary() -> dict:
    """The paper's Table 1, keyed by (profile, mode) — eval/results/summary.csv."""
    path = RESULTS / "summary.csv"
    if not path.exists():
        return {}
    with path.open(newline="", encoding="utf-8") as fh:
        return {(r["profile"], r["mode"]): r for r in csv.DictReader(fh)}


# ---------------------------------------------------------------------- replay
# The interpreter probe's answer. A process that merely exits 0 is no proof
# of a working Python — see _replay_python.
_PROBE = "import sys, sklearn, joblib, pandas; print('EXFILTRAP_PY', sys.version.split()[0])"


def _replay_python() -> str | None:
    """An interpreter that has the project's ML stack."""
    # sys.executable is not always a plain interpreter. Inside an AppImage —
    # IDE terminals ship as one — it is the AppImage itself, and executing it
    # starts that application (which exits 0) instead of Python. Measured
    # here: "import sklearn" run against it launched the IDE three times, and
    # the harness it then "ran" wrote nothing. So the name must say python,
    # and the probe must answer with the marker.
    current = Path(sys.executable)
    candidates = [ROOT / ".venv" / "bin" / "python"]
    if "python" in current.name.lower():
        candidates.append(current)
    for py in candidates:
        if not py.exists():
            continue
        r = subprocess.run([str(py), "-c", _PROBE],
                           capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.startswith("EXFILTRAP_PY"):
            return str(py)
    return None


def replay() -> int:
    """Regenerate the paper's numbers with the evaluation harness itself."""
    py = _replay_python()
    if py is None:
        print("\n  replay skipped: no interpreter with sklearn/joblib/pandas "
              "(create .venv and pip install -r requirements.txt)")
        return 1
    harness = str(ROOT / "eval" / "run_evaluation.py")
    print("\n  ── PART 2 · HOW THE PAPER'S NUMBERS ARE PRODUCED " + "─" * 17)
    print("     (regenerated from scratch right now — same generators, same "
          "detector, virtual time)")
    meta_path = ROOT / "data" / "model" / "rf_model.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text())
        h = meta["holdout"]
        print(f"\n     step 1 · train the classifier on {meta['benign_rows']:,}"
              f" clean + {meta['malicious_rows']:,} tunnel queries")
        print(f"              held-out 20%:  TP {h['tp']:,}  FP {h['fp']:,}  "
              f"TN {h['tn']:,}  FN {h['fn']:,}"
              f"   → accuracy {pct(h['accuracy'])}, recall {pct(h['recall'])}, "
              f"false-positive {pct(h['fpr'])}")

    with tempfile.TemporaryDirectory(prefix="exfiltrap_scorecard_") as tmp:
        def run(*extra: str) -> None:
            r = subprocess.run([py, harness, "--out-dir", tmp, *extra],
                               capture_output=True, text=True)
            if r.returncode != 0:
                print(r.stdout[-1500:], r.stderr[-1500:])
                raise SystemExit("the evaluation harness failed (output above)")
        print("\n     step 2 · push three fixed test profiles through the detector, "
              "and through the\n              classifier alone (the baseline)…",
              end="", flush=True)
        t0 = time.monotonic()
        run()
        print(f" done in {time.monotonic() - t0:.0f}s")
        if not (Path(tmp) / "summary.csv").exists():
            print("     the evaluation harness produced no result — it did "
                  "not run properly with that interpreter")
            return 1
        print("     step 3 · repeat the slow-drip test with five different random "
              "seeds…", end="", flush=True)
        t0 = time.monotonic()
        run("--multiseed", "5")
        print(f" done in {time.monotonic() - t0:.0f}s")

        with (Path(tmp) / "summary.csv").open(newline="", encoding="utf-8") as fh:
            fresh = {(r["profile"], r["mode"]): r for r in csv.DictReader(fh)}
        paper = stored_summary()
        print(f"\n     {'profile':10s}{'detector':9s}{'TP':>8s}{'TN':>8s}{'FP':>7s}{'FN':>7s}"
              f"{'accuracy':>11s}{'precision':>11s}{'recall':>10s}{'FPR':>9s}   vs paper")
        same_all = True
        for key, r in fresh.items():
            same = all(float(r[c]) == float(paper[key][c]) for c in
                       ("accuracy", "precision", "recall", "fpr")) if key in paper else None
            same_all &= bool(same)
            print(f"     {key[0]:10s}{key[1]:9s}{int(r['tp']):>8,d}{int(r['tn']):>8,d}"
                  f"{int(r['fp']):>7d}{int(r['fn']):>7d}{pct(float(r['accuracy'])):>11s}"
                  f"{_shown('precision', r):>11s}{_shown('recall', r):>10s}"
                  f"{pct(float(r['fpr'])):>9s}   "
                  f"{'identical' if same else 'DIFFERS' if same is False else 'no stored row'}")
        if not paper:
            print("     (eval/results/summary.csv is not here, so there is no "
                  "stored result to compare against)")
        elif same_all:
            print("     every regenerated value equals the number printed in "
                  "the paper (Tables 1 and 2)")

        full, ctrl = fresh[("slow-drip", "full")], fresh[("slow-drip", "rf-only")]
        tp, tn, fp, fn = (int(full[k]) for k in ("tp", "tn", "fp", "fn"))
        print("\n     where the slow-drip numbers come from, one line each:")
        print(f"       recall             {tp} of {tp + fn} tunnel queries were flagged"
              f"           {tp}/{tp + fn}   = {pct(float(full['recall']))}")
        print(f"       false-positive     {fp} of {fp + tn:,} clean queries were flagged"
              f"        {fp}/{fp + tn:,} = {pct(float(full['fpr']))}")
        print(f"       accuracy           {tp + tn:,} correct out of {tp + tn + fp + fn:,}"
              f"              = {pct(float(full['accuracy']))}")
        print(f"       precision          {tp} of the {tp + fp} flagged queries were real"
              f"       {tp}/{tp + fp}   = {pct(float(full['precision']))}")
        ctp, cfp = int(ctrl["tp"]), int(ctrl["fp"])
        print(f"       baseline, RF only  {ctp}/{ctp + int(ctrl['fn'])} → "
              f"{pct(float(ctrl['recall']))} recall;  {cfp}/{cfp + int(ctrl['tn']):,} → "
              f"{pct(float(ctrl['fpr']))} false-positive\n"
              f"                          (same traffic, same classifier, no session layer)")

        multi = json.loads((Path(tmp) / "multiseed_stats.json").read_text())
        fr = [x * 100 for x in multi["full_recall"]]
        cr = [x * 100 for x in multi["ctrl_recall"]]
        print("\n     five randomised slow-drip trials (Tables 3–5):")
        print(f"       {'trial':14s}" + "".join(f"{'#' + str(i + 1):>8s}" for i in range(len(fr)))
              + f"{'mean ± SD':>17s}")
        print(f"       {'ExFilTrap':14s}" + "".join(f"{x:>8.2f}" for x in fr)
              + f"{multi['mean_full_recall'] * 100:>11.2f} ± "
              f"{multi['std_full_recall'] * 100:.2f}")
        print(f"       {'RF only':14s}" + "".join(f"{x:>8.2f}" for x in cr)
              + f"{multi['mean_ctrl_recall'] * 100:>11.2f} ± "
              f"{multi['std_ctrl_recall'] * 100:.2f}")
        p = multi.get("p_value")
        print("       paired t-test on the five pairs: "
              f"t = {multi['t_stat']:.2f}, "
              + (f"p = {p:.6f}" if p is not None
                 else "p = not available (scipy is not installed)"))
        stored = RESULTS / "multiseed_stats.json"
        if stored.exists() and json.loads(stored.read_text()) == multi:
            print("       identical to the stored five-trial result")
    return 0


# ----------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    global API
    p = argparse.ArgumentParser(
        prog="demo_scorecard",
        description="Live accuracy scorecard against the running ExFilTrap "
                    "engine, plus a regeneration of the paper's numbers.")
    p.add_argument("--api", default=API, help="engine API base URL")
    p.add_argument("--clean-seconds", type=float, default=20.0,
                   help="phase 1: clean traffic only (default 20)")
    p.add_argument("--attack-seconds", type=float, default=40.0,
                   help="phase 2: tunnel + clean traffic (default 40)")
    p.add_argument("--clean-qps", type=float, default=10.0,
                   help="clean queries per second across the five clients "
                        "(default 10; the paper's profile uses 1)")
    p.add_argument("--seed", type=int, default=0,
                   help="0 = the paper's exact queries; another value sends "
                        "fresh traffic (use it when re-running)")
    p.add_argument("--skip-live", action="store_true",
                   help="send no traffic: only regenerate the paper's numbers")
    p.add_argument("--skip-fast", action="store_true",
                   help="skip the fast-tunnel act")
    p.add_argument("--skip-drip", action="store_true",
                   help="skip the slow-drip act (~2.5 min)")
    p.add_argument("--drip-interval", type=float, default=5.5,
                   help="seconds between drip check-ins (paper: 65; the engine "
                        "ignores periodicity faster than 5 s by design)")
    p.add_argument("--drip-count", type=int, default=25,
                   help="drip check-ins to send (paper: 110 over two hours)")
    p.add_argument("--skip-replay", action="store_true")
    a = p.parse_args(argv)

    API = a.api

    acts = ([] if a.skip_fast else ["fast"]) + ([] if a.skip_drip else ["drip"])
    if acts and not a.skip_live:
        info = engine_status()
        if info is None:
            print(f"ENGINE NOT REACHABLE at {API} — start the ExFilTrap app "
                  "(the engine serves 127.0.0.1:5050), then run this again.")
            return 2
        print("═" * 78)
        print("  PART 1 · LIVE — real packets, the running app, scored now")
        print("═" * 78)
        print(f"     engine   : {info.get('mode')}   uptime {info.get('uptime_s', 0):.0f}s"
              f"   capture {'healthy' if info.get('capture_healthy') else 'DEGRADED'}")
        if "fast" in acts:
            print(f"     attacker : {ATTACKER} (the paper's fast-tunnel client)")
        if "drip" in acts:
            dripper = free_dripper()
            print(f"     attacker : {dripper} (the paper's slow-drip client — a second "
                  f"infected machine)")
            if dripper != f"127.0.0.{DRIP_FIRST}":
                print(f"                fresh address: an earlier run's drip client is "
                      f"still inside the engine's\n                two-hour session "
                      f"window, and the paper's drip starts from an empty one")
        print(f"     clean    : {', '.join(CLEAN)} (ordinary browsing)")
        print(f"     destination {SINK}:53 over loopback — nothing leaves this machine")
        if not info.get("capture_healthy"):
            print("     ⚠ capture is degraded — packets will not be seen. "
                  "Restart the app before demoing.")

        if "fast" in acts:
            print(f"\n  ACT 1 · FAST TUNNEL — {a.clean_seconds:.0f} s of clean "
                  f"network, then the infected client dumps data for "
                  f"{a.attack_seconds:.0f} s")
            sent, t_start = run_live(
                fast_schedule(a.clean_seconds, a.attack_seconds, a.clean_qps, a.seed))
            rows, events = read_verdicts(t_start)
            show_live(sent, rows, events, ("fast", "full"),
                      "traffic mix here is about half tunnel; the paper's fast profile "
                      "is 95% tunnel,\n     so its accuracy sits higher — accuracy "
                      "moves with the mix, recall and\n     false-positive rate do not.")

        if "drip" in acts:
            print(f"\n  ACT 2 · SLOW DRIP — the stealthy attacker: one small encrypted "
                  f"fragment every {a.drip_interval:g} s")
            print("     (the paper paces this at 65 s over two hours; the clock is "
                  "compressed here so it fits a demo)")
            sent, t_start = run_live(
                drip_schedule(a.clean_qps, a.seed, a.drip_interval, a.drip_count,
                              dripper))
            rows, events = read_verdicts(t_start)
            show_drip(sent, rows, events, a.drip_interval)

    if not a.skip_replay:
        rc = replay()
        if not acts or a.skip_live:
            return rc
    print("\n" + "═" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
