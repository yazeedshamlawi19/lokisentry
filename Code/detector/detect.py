"""LokiSentry detection logic.

Pure functions: they take a list of login events and the config, and return
alerts. No network here, so this module is unit-tested on its own (tests/).

An event is a dict:
    {"ts": float epoch seconds, "src_ip": str, "user": str,
     "status": "Failed" | "Accepted", "invalid": bool}

The three detectors answer three questions a fixed per-window threshold
cannot answer together:
  - fast        : is one IP hammering us right now?
  - slow        : is one IP failing quietly but persistently?
  - distributed : are many quiet IPs adding up to an attack?
Each alert explains itself: it says which rule fired and the evidence.
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class Alert:
    kind: str                     # "fast" | "slow" | "distributed"
    sources: list                 # offending IPs
    severity: str                 # "medium" | "high"
    reason: str                   # human-readable explanation
    evidence: dict = field(default_factory=dict)


def _failures(events):
    return [e for e in events if e["status"] == "Failed"]


def detect_fast(events, cfg, now):
    """One IP with many failures inside a short window."""
    w = cfg["fast"]["window_seconds"]
    need = cfg["fast"]["min_failures"]
    recent = [e for e in _failures(events) if now - e["ts"] <= w]

    by_ip = defaultdict(list)
    for e in recent:
        by_ip[e["src_ip"]].append(e)

    alerts = []
    for ip, evs in by_ip.items():
        if len(evs) >= need:
            users = sorted({e["user"] for e in evs})
            alerts.append(Alert(
                kind="fast", sources=[ip], severity="high",
                reason=(f"{ip} failed {len(evs)} logins in "
                        f"{w}s (limit {need}); users tried: "
                        f"{', '.join(users[:5])}"),
                evidence={"ip": ip, "failures": len(evs),
                          "window_s": w, "users": users},
            ))
    return alerts


def detect_slow(events, cfg, now):
    """One IP that stays under the fast limit but fails over a long span."""
    w = cfg["slow"]["window_seconds"]
    need = cfg["slow"]["min_failures"]
    spread = cfg["slow"]["min_spread_seconds"]
    fast_limit = cfg["fast"]["min_failures"]
    fast_w = cfg["fast"]["window_seconds"]
    recent = [e for e in _failures(events) if now - e["ts"] <= w]

    # A source that authenticated successfully is a legitimate user.
    succeeded = {e["src_ip"] for e in events
                 if e["status"] == "Accepted" and now - e["ts"] <= w}

    by_ip = defaultdict(list)
    for e in recent:
        if e["src_ip"] not in succeeded:
            by_ip[e["src_ip"]].append(e)

    alerts = []
    for ip, evs in by_ip.items():
        if len(evs) < need:
            continue
        times = sorted(e["ts"] for e in evs)
        if times[-1] - times[0] < spread:
            continue  # not spread out: the fast rule already owns this
        # Confirm it never tripped the fast rule in any sub-window.
        if _max_in_window(times, fast_w) >= fast_limit:
            continue
        users = sorted({e["user"] for e in evs})
        alerts.append(Alert(
            kind="slow", sources=[ip], severity="medium",
            reason=(f"{ip} failed {len(evs)} logins spread over "
                    f"{int(times[-1] - times[0])}s, always under the "
                    f"fast limit ({fast_limit}/{fast_w}s) — "
                    f"low-and-slow"),
            evidence={"ip": ip, "failures": len(evs),
                      "span_s": int(times[-1] - times[0]), "users": users},
        ))
    return alerts


def detect_distributed(events, cfg, now, baseline=None):
    """Many IPs, each low, together abnormal."""
    w = cfg["distributed"]["window_seconds"]
    min_src = cfg["distributed"]["min_sources"]
    cap = cfg["distributed"]["max_fails_per_source"]
    recent = [e for e in _failures(events) if now - e["ts"] <= w]

    # An IP that logged in successfully in the window is a real user who
    # fumbled a password, not an attacker: never count it as a source.
    succeeded = {e["src_ip"] for e in events
                 if e["status"] == "Accepted" and now - e["ts"] <= w}

    by_ip = defaultdict(list)
    for e in recent:
        if e["src_ip"] not in succeeded:
            by_ip[e["src_ip"]].append(e)

    # Keep the low-profile sources: the fast rule would miss these.
    low = {ip: evs for ip, evs in by_ip.items() if len(evs) <= cap}
    n = len(low)
    if n < min_src:
        return []

    # If a baseline of quiet-time source counts is given, require the
    # current count to stand out from it; otherwise fall back to min_src.
    if baseline:
        mean, std = _mean_std(baseline)
        threshold = mean + cfg["distributed"]["baseline_sigma"] * std
        if n < max(min_src, threshold):
            return []

    users = sorted({e["user"] for evs in low.values() for e in evs})
    return [Alert(
        kind="distributed", sources=sorted(low.keys()), severity="high",
        reason=(f"{n} different IPs each failed ≤{cap} times within "
                f"{w}s — coordinated low-profile guessing; "
                f"users tried: {', '.join(users[:5])}"),
        evidence={"sources": n, "window_s": w, "users": users},
    )]


def score_ips(events, cfg, now):
    """Decaying severity score per IP. Ranks offenders; does not alert."""
    pf = cfg["scoring"]["points_per_failure"]
    pi = cfg["scoring"]["points_per_invalid_user"]
    half = cfg["scoring"]["half_life_seconds"]
    decay = math.log(2) / half

    scores = defaultdict(float)
    for e in _failures(events):
        age = max(0.0, now - e["ts"])
        weight = math.exp(-decay * age)
        scores[e["src_ip"]] += (pf + (pi if e.get("invalid") else 0)) * weight
    return dict(sorted(scores.items(), key=lambda kv: kv[1], reverse=True))


def _max_in_window(sorted_times, window):
    """Largest number of timestamps falling inside any window-long span."""
    best = 0
    j = 0
    for i in range(len(sorted_times)):
        while sorted_times[i] - sorted_times[j] > window:
            j += 1
        best = max(best, i - j + 1)
    return best


def _mean_std(values):
    n = len(values)
    if n == 0:
        return 0.0, 0.0
    mean = sum(values) / n
    var = sum((v - mean) ** 2 for v in values) / n
    return mean, math.sqrt(var)
