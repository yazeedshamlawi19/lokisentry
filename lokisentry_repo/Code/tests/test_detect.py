"""Unit tests for the detection logic. Run: python3 -m pytest tests -q
Each test builds a small synthetic log and checks the right rule fires
(and, just as important, that quiet traffic does NOT raise an alert).
"""
import os
import sys

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "detector"))
import detect  # noqa: E402

NOW = 1_000_000.0


def cfg():
    path = os.path.join(os.path.dirname(__file__), "..", "detector", "config.yml")
    with open(path) as f:
        return yaml.safe_load(f)


def ev(ip, dt, status="Failed", user="nurse", invalid=False):
    """One event dt seconds before NOW."""
    return {"ts": NOW - dt, "src_ip": ip, "user": user,
            "status": status, "invalid": invalid}


# ---------- fast ----------
def test_fast_fires_on_burst():
    evs = [ev("10.0.0.1", i) for i in range(10)]        # 10 fails in 10s
    alerts = detect.detect_fast(evs, cfg(), NOW)
    assert len(alerts) == 1 and alerts[0].sources == ["10.0.0.1"]


def test_fast_ignores_a_few_failures():
    evs = [ev("10.0.0.1", i) for i in range(3)]          # only 3 fails
    assert detect.detect_fast(evs, cfg(), NOW) == []


def test_fast_ignores_a_normal_user_typo():
    # Employee mistypes twice then logs in: must stay silent.
    evs = [ev("172.30.0.20", 5), ev("172.30.0.20", 3),
           ev("172.30.0.20", 1, status="Accepted")]
    assert detect.detect_fast(evs, cfg(), NOW) == []


# ---------- slow ----------
def test_slow_fires_below_fast_limit():
    # 6 failures, one every ~4 min: never 8-in-120s, but sustained.
    evs = [ev("10.0.0.9", i * 240) for i in range(6)]
    alerts = detect.detect_slow(evs, cfg(), NOW)
    assert len(alerts) == 1 and alerts[0].kind == "slow"


def test_slow_does_not_double_report_a_fast_burst():
    # A fast burst is spread=0; slow must not also claim it.
    evs = [ev("10.0.0.1", i) for i in range(10)]
    assert detect.detect_slow(evs, cfg(), NOW) == []


# ---------- distributed ----------
def test_distributed_fires_on_many_low_sources():
    evs = []
    for k in range(8):                                   # 8 IPs, 3 fails each
        evs += [ev(f"10.0.1.{k}", i * 20) for i in range(3)]
    alerts = detect.detect_distributed(evs, cfg(), NOW)
    assert len(alerts) == 1 and alerts[0].evidence["sources"] == 8


def test_distributed_ignores_one_noisy_ip():
    evs = [ev("10.0.0.1", i) for i in range(12)]         # one IP only
    assert detect.detect_distributed(evs, cfg(), NOW) == []


# ---------- scoring ----------
def test_score_ranks_worst_ip_first():
    evs = [ev("10.0.0.1", 1) for _ in range(5)] + [ev("10.0.0.2", 1)]
    ranked = list(detect.score_ips(evs, cfg(), NOW))
    assert ranked[0] == "10.0.0.1"


def test_score_decays_with_age():
    cf = cfg()
    fresh = detect.score_ips([ev("10.0.0.1", 1)], cf, NOW)["10.0.0.1"]
    old = detect.score_ips([ev("10.0.0.1", 3600)], cf, NOW)["10.0.0.1"]
    assert old < fresh


# ---------- false positives from a legitimate user ----------
def test_distributed_excludes_an_ip_that_logged_in():
    # 7 attacker IPs (3 fails each) + one employee who mistyped then succeeded.
    evs = []
    for k in range(7):
        evs += [ev(f"10.0.1.{k}", i * 20) for i in range(3)]
    evs += [ev("172.30.0.20", 30), ev("172.30.0.20", 10, status="Accepted")]
    alerts = detect.detect_distributed(evs, cfg(), NOW)
    assert len(alerts) == 1
    assert "172.30.0.20" not in alerts[0].sources   # employee not swept in


def test_slow_excludes_an_ip_that_logged_in():
    # Employee: several failures over time but ultimately authenticates.
    evs = [ev("172.30.0.20", i * 240) for i in range(6)]
    evs.append(ev("172.30.0.20", 5, status="Accepted"))
    assert detect.detect_slow(evs, cfg(), NOW) == []
