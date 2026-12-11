#!/usr/bin/env python3
"""Lab attack driver — generates the attack traffic the detector is tested
against. Runs ONLY inside the isolated lab network (no route to the
internet; see the 'internal' network in docker-compose.yml).

Three profiles, matching the three things LokiSentry claims to catch:
  fast        : one source, many quick guesses (what every tool catches)
  slow        : one source, few guesses with long gaps (evades fixed limits)
  distributed : several sources, each staying under the limit, together loud

This is a standard test harness for evaluating detection; the passwords are
the lab's own throwaway values and the only target is the lab server.

Usage:
  attack.py fast        --user nurse --attempts 15 --gap 1
  attack.py slow        --user nurse --attempts 6  --gap 240
  attack.py distributed --user nurse --per-source 4 --sources 172.30.0.111,...
"""
import argparse
import random
import time

from ssh_try import try_login

# A tiny wordlist of weak guesses. Real campaigns use large dictionaries;
# a handful is enough to exercise the detector without a working password.
GUESSES = ["123456", "password", "admin", "root123", "qwerty",
           "letmein", "welcome", "changeme", "P@ssw0rd", "iloveyou"]


def guesses(n):
    out = list(GUESSES)
    while len(out) < n:
        out.append("guess" + str(len(out)))
    random.shuffle(out)
    return out[:n]


def run_fast(a):
    for i, pw in enumerate(guesses(a.attempts), 1):
        r = try_login(a.user, pw, a.server, src=a.source)
        print(f"[fast {i}/{a.attempts}] {r}")
        time.sleep(a.gap)


def run_slow(a):
    for i, pw in enumerate(guesses(a.attempts), 1):
        r = try_login(a.user, pw, a.server, src=a.source)
        print(f"[slow {i}/{a.attempts}] from {a.source or 'default'}: {r}")
        if i < a.attempts:
            time.sleep(a.gap)       # long gaps: stays under fixed limits


def run_distributed(a):
    srcs = [s.strip() for s in a.sources.split(",") if s.strip()]
    pw = guesses(a.per_source)
    # Interleave sources so they fail together, each one staying low.
    for round_i in range(a.per_source):
        for s in srcs:
            r = try_login(a.user, pw[round_i], a.server, src=s)
            print(f"[dist r{round_i + 1}] {s}: {r}")
            time.sleep(a.gap)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)

    f = sub.add_parser("fast")
    f.add_argument("--attempts", type=int, default=15)
    f.add_argument("--gap", type=float, default=0.5)

    s = sub.add_parser("slow")
    s.add_argument("--attempts", type=int, default=6)
    s.add_argument("--gap", type=float, default=240)

    d = sub.add_parser("distributed")
    d.add_argument("--per-source", type=int, default=4)
    d.add_argument("--sources", required=True, help="comma-separated IPs")
    d.add_argument("--gap", type=float, default=1.0)

    for p in (f, s, d):
        p.add_argument("--user", default="nurse")
        p.add_argument("--server", default="172.30.0.10")
        p.add_argument("--source", default=None, help="bind to this local IP")

    a = ap.parse_args()
    {"fast": run_fast, "slow": run_slow, "distributed": run_distributed}[a.mode](a)


if __name__ == "__main__":
    main()
