"""Scoring for the evaluation.

Given the set of IPs a method flagged and the ground-truth set of attacker
IPs, compute the usual detection metrics. Used identically for LokiSentry
and for both baselines, so every method is judged the same way.
"""
from __future__ import annotations


def confusion(flagged, attackers, benign):
    """Return (tp, fp, fn, tn) over the known IPs only."""
    flagged, attackers, benign = set(flagged), set(attackers), set(benign)
    tp = len(flagged & attackers)
    fp = len(flagged & benign)
    fn = len(attackers - flagged)
    tn = len(benign - flagged)
    return tp, fp, fn, tn


def scores(flagged, attackers, benign):
    tp, fp, fn, tn = confusion(flagged, attackers, benign)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) else 0.0)
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "detection_rate": round(recall, 4),
        "false_positives": fp,
    }


def mean_std(values):
    n = len(values)
    if n == 0:
        return 0.0, 0.0
    mean = sum(values) / n
    var = sum((v - mean) ** 2 for v in values) / n
    return mean, var ** 0.5


def aggregate(runs):
    """runs: list of per-run score dicts -> {metric: (mean, std)}."""
    out = {}
    for key in ("precision", "recall", "f1", "false_positives"):
        out[key] = mean_std([r[key] for r in runs])
    return out
