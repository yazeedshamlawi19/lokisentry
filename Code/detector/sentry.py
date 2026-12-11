#!/usr/bin/env python3
"""LokiSentry main loop.

Every scan_interval it reads recent SSH events from Loki, runs the three
detectors, prints an explained alert for anything it finds, and (if enabled)
blocks the offending IPs for a while. Ctrl-C to stop.

Usage:
    python3 sentry.py [--once] [--config config.yml] [--no-block]
"""
from __future__ import annotations

import argparse
import os
import sys
import time

import yaml

sys.path.insert(0, os.path.dirname(__file__))
import detect          # noqa: E402
import loki_client     # noqa: E402
from responder import Responder   # noqa: E402

RESET, RED, YEL, GRN, DIM = "\033[0m", "\033[31m", "\033[33m", "\033[32m", "\033[2m"


def load_cfg(path):
    with open(path) as f:
        return yaml.safe_load(f)


def print_alert(a):
    color = RED if a.severity == "high" else YEL
    print(f"{color}[ALERT:{a.kind.upper()}] {a.severity.upper()}{RESET}  "
          f"{a.reason}")
    print(f"       {DIM}sources: {', '.join(a.sources[:8])}"
          f"{' ...' if len(a.sources) > 8 else ''}{RESET}")


def scan(cfg, responder, now=None):
    now = now if now is not None else time.time()
    events = loki_client.fetch_events(
        cfg["loki"]["url"], cfg["loki"]["job"],
        cfg["loki"]["lookback_seconds"], now)

    alerts = (detect.detect_fast(events, cfg, now)
              + detect.detect_slow(events, cfg, now)
              + detect.detect_distributed(events, cfg, now))

    scores = detect.score_ips(events, cfg, now)
    for a in alerts:
        print_alert(a)
        if responder:
            for ip in a.sources:
                if responder.block(ip):
                    print(f"       {GRN}→ blocked {ip} for "
                          f"{cfg['response']['block_seconds']}s{RESET}")
    return alerts, scores


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(
        os.path.dirname(__file__), "config.yml"))
    ap.add_argument("--once", action="store_true", help="scan once and exit")
    ap.add_argument("--no-block", action="store_true", help="detect only")
    args = ap.parse_args()

    cfg = load_cfg(args.config)
    responder = None if args.no_block else Responder(cfg)
    interval = cfg["loki"]["scan_interval_seconds"]

    print(f"LokiSentry watching {cfg['loki']['url']} "
          f"(job={cfg['loki']['job']}), scan every {interval}s. Ctrl-C to stop.")
    try:
        while True:
            t0 = time.time()
            alerts, scores = scan(cfg, responder)
            if not alerts:
                top = next(iter(scores.items()), None)
                tip = f"  worst IP so far: {top[0]} ({top[1]:.0f})" if top else ""
                print(f"{DIM}[{time.strftime('%H:%M:%S')}] quiet{tip}{RESET}")
            if args.once:
                break
            time.sleep(max(0, interval - (time.time() - t0)))
    except KeyboardInterrupt:
        print("\nstopped.")


if __name__ == "__main__":
    main()
