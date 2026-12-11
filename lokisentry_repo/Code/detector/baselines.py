"""Two baseline detectors to compare LokiSentry against.

Both are given the EXACT same events LokiSentry sees, so the comparison is
fair. They stand in for what a small team would realistically deploy:

  static_threshold : a single fixed "N failures in a window" alert, the
                     kind you would write directly as a Loki/Grafana rule.

  fail2ban_like    : Fail2ban's default SSH jail behaviour, re-implemented
                     on the same events: ban an IP after `maxretry` failures
                     inside `findtime`. Values are Fail2ban's documented
                     defaults (5 failures / 10 minutes).

Each returns the set of src_ips it would flag, so detection can be scored
the same way for every method.
"""
from __future__ import annotations

from collections import defaultdict


def static_threshold(events, window_seconds=120, min_failures=8, now=None):
    """Fixed per-IP volume threshold in one window. Returns flagged IPs."""
    now = now if now is not None else max((e["ts"] for e in events), default=0)
    by_ip = defaultdict(int)
    for e in events:
        if e["status"] == "Failed" and now - e["ts"] <= window_seconds:
            by_ip[e["src_ip"]] += 1
    return {ip for ip, n in by_ip.items() if n >= min_failures}


def fail2ban_like(events, findtime=600, maxretry=5):
    """Fail2ban default SSH jail: ban after maxretry fails in findtime.
    Slides a findtime window per IP over the event stream."""
    fails = defaultdict(list)
    banned = set()
    for e in sorted(events, key=lambda x: x["ts"]):
        if e["status"] != "Failed":
            continue
        ip = e["src_ip"]
        fails[ip].append(e["ts"])
        fails[ip] = [t for t in fails[ip] if e["ts"] - t <= findtime]
        if len(fails[ip]) >= maxretry:
            banned.add(ip)
    return banned
