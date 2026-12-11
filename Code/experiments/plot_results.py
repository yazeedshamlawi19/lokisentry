#!/usr/bin/env python3
"""Turn results.json into the paper's figures.

Produces, in Figures/:
  fig_recall.pdf        detection rate per method per scenario   (headline)
  fig_f1.pdf            F1-score per method per scenario, with +/- std
  fig_resources.pdf     CPU and memory used by the monitoring stack

Colours are a colourblind-safe trio, validated with the dataviz palette
checker; bars also carry value labels, so identity never rests on colour
alone. Run after run_experiments.py.
"""
from __future__ import annotations

import argparse
import json
import os
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt   # noqa: E402

METHODS = ["LokiSentry", "Static threshold", "Fail2ban-like"]
COLORS = {"LokiSentry": "#2e7ebb", "Static threshold": "#d9700a",
          "Fail2ban-like": "#b03a5b"}
SCEN_LABEL = {"fast": "Fast", "slow": "Slow\n(low-and-slow)",
              "distributed": "Distributed"}

plt.rcParams.update({
    "font.family": "serif", "font.size": 9, "axes.linewidth": 0.6,
    "axes.spines.top": False, "axes.spines.right": False,
    "figure.dpi": 150,
})


def load(path):
    rows = json.load(open(path))
    scen = []
    for r in rows:
        if r["scenario"] not in scen:
            scen.append(r["scenario"])
    return rows, scen


def mean_std(vals):
    n = len(vals)
    if not n:
        return 0.0, 0.0
    m = sum(vals) / n
    return m, (sum((v - m) ** 2 for v in vals) / n) ** 0.5


def collect(rows, scen, metric):
    """metric per (scenario, method) -> (mean, std)."""
    out = defaultdict(dict)
    for s in scen:
        for m in METHODS:
            vals = [r["methods"][m][metric] for r in rows if r["scenario"] == s]
            out[s][m] = mean_std(vals)
    return out


def grouped_bar(data, scen, ylabel, title, path, err=False, ymax=1.08):
    fig, ax = plt.subplots(figsize=(5.0, 2.7))
    x = range(len(scen))
    w = 0.26
    for i, m in enumerate(METHODS):
        means = [data[s][m][0] for s in scen]
        stds = [data[s][m][1] for s in scen] if err else None
        xs = [p + (i - 1) * w for p in x]
        ax.bar(xs, means, w, yerr=stds, capsize=2.5, label=m,
               color=COLORS[m], edgecolor="white", linewidth=0.5,
               error_kw={"elinewidth": 0.7})
        for xi, mv in zip(xs, means):
            ax.text(xi, mv + 0.02, f"{mv:.2f}", ha="center", va="bottom",
                    fontsize=6.5)
    ax.set_xticks(list(x))
    ax.set_xticklabels([SCEN_LABEL.get(s, s) for s in scen])
    ax.set_ylabel(ylabel)
    ax.set_ylim(0, ymax)
    ax.set_title(title, fontsize=9)
    ax.legend(frameon=False, fontsize=7, ncol=3, loc="upper center",
              bbox_to_anchor=(0.5, -0.16))
    ax.grid(axis="y", linewidth=0.3, alpha=0.4)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    fig.savefig(path.replace(".pdf", ".png"), bbox_inches="tight", dpi=300)
    plt.close(fig)
    print("wrote", path)


def resources(rows, path):
    # Two panels: CPU and memory have different units, so never one y-axis.
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(5.0, 2.5))
    cpu = [r["cpu_pct"] for r in rows if r.get("cpu_pct") is not None]
    mem = [r["mem_mib"] for r in rows if r.get("mem_mib") is not None]
    cm, cs = mean_std(cpu)
    mm, ms = mean_std(mem)

    for ax, (label, val, std, color, top) in zip(
            (ax1, ax2),
            [("CPU utilisation (%)", cm, cs, "#2e7ebb", max(10, cm * 1.6)),
             ("Memory (MiB)", mm, ms, "#4a9c5d", max(320, mm * 1.3))]):
        b = ax.bar([0], [val], yerr=[std], capsize=4, color=color, width=0.5,
                   edgecolor="white")
        ax.text(0, val + top * 0.03, f"{val:.1f}", ha="center", va="bottom",
                fontsize=9)
        ax.set_xticks([0])
        ax.set_xticklabels([label], fontsize=8)
        ax.set_ylim(0, top)
        ax.grid(axis="y", linewidth=0.3, alpha=0.4)
    fig.suptitle("Monitoring stack resource use (Loki + Alloy + Grafana)",
                 fontsize=8.5)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    fig.savefig(path.replace(".pdf", ".png"), bbox_inches="tight", dpi=300)
    plt.close(fig)
    print("wrote", path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(
        os.path.dirname(__file__), "results", "results.json"))
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(__file__), "..", "..", "Figures"))
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    rows, scen = load(args.results)

    recall = collect(rows, scen, "recall")
    grouped_bar(recall, scen, "Detection rate (recall)",
                "Detection rate by attack type",
                os.path.join(args.out, "fig_recall.pdf"))

    f1 = collect(rows, scen, "f1")
    grouped_bar(f1, scen, "F1-score",
                "F1-score by attack type (mean ± std)",
                os.path.join(args.out, "fig_f1.pdf"), err=True)

    resources(rows, os.path.join(args.out, "fig_resources.pdf"))


if __name__ == "__main__":
    main()
