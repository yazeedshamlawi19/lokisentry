"""Reads SSH login events back out of Loki over its HTTP query API.

Kept apart from detect.py so the detection logic stays testable without a
network. Returns the same event dicts that detect.py expects.

The event time is read from the *log line itself* (the leading rsyslog
timestamp), not from Loki's entry timestamp. The log line carries the true
time the server recorded the event, immune to any delay or batching in the
collection agent, so spread-out attacks stay spread out and runs never bleed
into one another.
"""
from __future__ import annotations

import datetime
import json
import re
import urllib.parse
import urllib.request

# Leading rsyslog timestamp, e.g. "2026-12-10T12:19:30.473704+00:00".
_TS = re.compile(r"^(\S+)\s")
# The authentication event itself, anchored so a crafted username cannot
# smuggle a fake "from <ip>" into the extracted fields.
_EVT = re.compile(
    r"(?P<status>Failed|Accepted) password for "
    r"(?P<invalid>invalid user )?(?P<user>.+?) "
    r"from (?P<src_ip>\S+) port \d+ ssh2$")


def _query_range(url, logql, start_ns, end_ns, limit=5000):
    q = urllib.parse.urlencode({
        "query": logql, "start": start_ns, "end": end_ns,
        "limit": limit, "direction": "forward",
    })
    req = urllib.request.Request(url.rstrip("/") +
                                 "/loki/api/v1/query_range?" + q)
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)


def _line_time(line):
    """Epoch seconds from the log line's own leading timestamp, or None."""
    m = _TS.match(line)
    if not m:
        return None
    try:
        return datetime.datetime.fromisoformat(m.group(1)).timestamp()
    except ValueError:
        return None


def fetch_events(url, job, lookback_seconds, now=None):
    """Return login events from the last lookback_seconds, oldest first."""
    import time
    now = now if now is not None else time.time()
    end_ns = int((now + 5) * 1e9)              # small forward pad
    start_ns = int((now - lookback_seconds) * 1e9)
    logql = f'{{job="{job}"}} |= "password for"'

    data = _query_range(url, logql, start_ns, end_ns)
    events = []
    for stream in data.get("data", {}).get("result", []):
        for _entry_ns, line in stream.get("values", []):
            ev = _parse(line)
            if ev:
                events.append(ev)
    events.sort(key=lambda e: e["ts"])
    return events


def _parse(line):
    """Pull time, status, user, and src_ip out of one sshd log line."""
    m = _EVT.search(line)
    if not m:
        return None
    ts = _line_time(line)
    if ts is None:
        return None
    return {
        "ts": ts,
        "status": m.group("status"),
        "user": m.group("user"),
        "src_ip": m.group("src_ip"),
        "invalid": bool(m.group("invalid")),
    }
