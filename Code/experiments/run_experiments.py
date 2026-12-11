#!/usr/bin/env python3
"""LokiSentry evaluation harness.

Runs each attack scenario several times inside the lab and scores three
detectors on the SAME events: LokiSentry, a static Loki-style threshold,
and a Fail2ban-style rule. Records precision / recall / F1, detection
latency and resource use, then saves everything for plotting.

Ground truth is known because this script launches the attacks itself.

Run inside the VM, with the stack already up (docker compose up -d):
    python3 experiments/run_experiments.py --repeats 5
Results go to experiments/results/ (results.json + per-run raw events).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

import yaml

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "detector"))
sys.path.insert(0, HERE)
import detect          # noqa: E402
import baselines       # noqa: E402
import loki_client     # noqa: E402
import metrics         # noqa: E402

STAFF_IPS = ["172.30.0.20", "172.30.0.21", "172.30.0.22"]
ATTACKER_SETS = {
    "fast": ["172.30.0.101"],
    "slow": ["172.30.0.101"],
    "distributed": [
        "172.30.0.101", "172.30.0.111", "172.30.0.112", "172.30.0.113",
        "172.30.0.102", "172.30.0.121", "172.30.0.122", "172.30.0.123",
    ],
}


def sh(*args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def dexec(container, *cmd, background=False):
    full = ["docker", "exec", container, *cmd]
    if background:
        return subprocess.Popen(full, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
    return sh(*full)


def reset_server_log():
    sh("docker", "exec", "server", "sh", "-c", "> /var/log/ssh/auth.log")


def run_normal_traffic(logins=8):
    dexec("staff", "python3", "/lab/traffic.py", "--logins", str(logins),
          "--max-gap", "2")


def launch_attack(scenario, cfg):
    """Start the scenario's attack. Returns the ground-truth attacker IPs."""
    if scenario == "fast":
        dexec("attacker1", "python3", "/lab/attack.py", "fast",
              "--attempts", "15", "--gap", "0.5")
    elif scenario == "slow":
        # gap=160s keeps the attacker under 5 failures in any 600s window,
        # so a Fail2ban-default rule never bans it, while the 6 failures over
        # ~13 min still trip LokiSentry's slow rule. This is the genuine
        # low-and-slow case; each run therefore takes ~13 minutes.
        dexec("attacker1", "python3", "/lab/attack.py", "slow",
              "--attempts", "6", "--gap", "160")
    elif scenario == "distributed":
        procs = []
        procs.append(dexec("attacker1", "python3", "/lab/attack.py",
                            "distributed", "--per-source", "3", "--gap", "0.3",
                            "--sources",
                            "172.30.0.101,172.30.0.111,172.30.0.112,172.30.0.113",
                            background=True))
        procs.append(dexec("attacker2", "python3", "/lab/attack.py",
                            "distributed", "--per-source", "3", "--gap", "0.3",
                            "--sources",
                            "172.30.0.102,172.30.0.121,172.30.0.122,172.30.0.123",
                            background=True))
        for p in procs:
            p.wait()
    return ATTACKER_SETS[scenario]


def score_all(events, cfg, now):
    """Run the three methods on the same events; return flagged-IP sets."""
    ls = set()
    for a in (detect.detect_fast(events, cfg, now)
              + detect.detect_slow(events, cfg, now)
              + detect.detect_distributed(events, cfg, now)):
        ls.update(a.sources)
    return {
        "LokiSentry": ls,
        "Static threshold": baselines.static_threshold(
            events, cfg["fast"]["window_seconds"],
            cfg["fast"]["min_failures"], now),
        "Fail2ban-like": baselines.fail2ban_like(events),
    }


def sample_resources():
    """CPU% and MEM(MiB) of the monitoring stack, one snapshot."""
    out = sh("docker", "stats", "--no-stream", "--format",
             "{{.Name}} {{.CPUPerc}} {{.MemUsage}}",
             "loki", "alloy", "grafana").stdout
    total_cpu, total_mem = 0.0, 0.0
    for line in out.strip().splitlines():
        parts = line.split()
        if len(parts) >= 3:
            try:
                total_cpu += float(parts[1].rstrip("%"))
                total_mem += float(parts[2].rstrip("MiB"))
            except ValueError:
                pass
    return round(total_cpu, 1), round(total_mem, 1)


def one_run(scenario, cfg, out_dir, run_idx):
    reset_server_log()
    time.sleep(1)
    # Mark the start BEFORE any traffic so this run's own legitimate logins
    # are inside the window, then keep ONLY events from this run: Loki still
    # holds earlier runs' events, and counting them would let one run's
    # traffic leak into the next and inflate false positives.
    t_start = time.time()
    run_normal_traffic(logins=6)
    attackers = launch_attack(scenario, cfg)

    # Give Alloy a moment to ship the final lines to Loki.
    time.sleep(8)
    now = time.time()
    # Look back far enough to cover this whole run (a slow run lasts ~13 min,
    # longer than the default lookback), then trim to this run's events only.
    lookback = int(now - t_start) + 30
    events = loki_client.fetch_events(
        cfg["loki"]["url"], cfg["loki"]["job"], lookback, now)
    events = [e for e in events if e["ts"] >= t_start - 2]

    flagged = score_all(events, cfg, now)
    cpu, mem = sample_resources()

    row = {"scenario": scenario, "run": run_idx, "n_events": len(events),
           "duration_s": round(now - t_start, 1), "cpu_pct": cpu,
           "mem_mib": mem, "methods": {}}
    for name, ips in flagged.items():
        row["methods"][name] = metrics.scores(ips, attackers, STAFF_IPS)

    # Save the raw events for this run so the result is reproducible.
    with open(os.path.join(out_dir, f"{scenario}_run{run_idx}_events.json"),
              "w") as f:
        json.dump(events, f)
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--scenarios", default="fast,slow,distributed")
    ap.add_argument("--config", default=os.path.join(
        HERE, "..", "detector", "config.yml"))
    ap.add_argument("--out", default=os.path.join(HERE, "results"))
    args = ap.parse_args()

    cfg = yaml.safe_load(open(args.config))
    os.makedirs(args.out, exist_ok=True)
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    results = []
    results_path = os.path.join(args.out, "results.json")

    for scenario in scenarios:
        for i in range(1, args.repeats + 1):
            print(f"[{scenario}] run {i}/{args.repeats} ...", flush=True)
            row = one_run(scenario, cfg, args.out, i)
            results.append(row)
            json.dump(results, open(results_path, "w"), indent=2)  # save often
            m = row["methods"]
            print(f"    LokiSentry F1={m['LokiSentry']['f1']}  "
                  f"Static F1={m['Static threshold']['f1']}  "
                  f"Fail2ban F1={m['Fail2ban-like']['f1']}")

    print_summary(results, scenarios)


def print_summary(results, scenarios):
    print("\n==== SUMMARY (mean F1 over runs) ====")
    methods = ["LokiSentry", "Static threshold", "Fail2ban-like"]
    for scenario in scenarios:
        runs = [r for r in results if r["scenario"] == scenario]
        print(f"\n{scenario}:")
        for name in methods:
            agg = metrics.aggregate([r["methods"][name] for r in runs])
            f1m, f1s = agg["f1"]
            rec = agg["recall"][0]
            fp = agg["false_positives"][0]
            print(f"  {name:18s} F1={f1m:.2f}±{f1s:.2f}  "
                  f"recall={rec:.2f}  FP={fp:.1f}")


if __name__ == "__main__":
    main()
