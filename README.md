# LokiSentry

**Explainable detection of fast, slow, and distributed SSH brute-force attacks on Grafana Loki.**

![Graphical abstract](Figures/graphical_abstract.png)

> **Course project** — Systems and Networks Administration, An-Najah National University
> **Student:** Yazeed Moayed Shamlawi (12429535) · **Instructor:** Dr. Jehad Hamamreh
> 📄 [Paper (PDF)](Final/LokiSentry_paper.pdf) · 🖥️ [Slides](Final/LokiSentry_Presentation.pptx)

Small organizations such as clinics, schools, and municipal offices run
Internet-facing SSH servers but rarely have a security team. Their logs record
every attack, yet nobody reads them, and a fixed-threshold tool such as
Fail2ban only bans a loud, single-source attacker. **LokiSentry** reads the
same logs through Grafana Loki and adds three complementary detectors — *fast*,
*low-and-slow*, and *distributed* — explaining every alert and blocking the
source, so an attacker evading a fixed threshold in either direction is still
caught. Built on top of the open-source [grafana/loki](https://github.com/grafana/loki)
project.

---

## Results at a glance

| Scenario | **LokiSentry** | Static threshold | Fail2ban-like |
|---|:--:|:--:|:--:|
| Fast | **F1 = 1.00** | 1.00 | 1.00 |
| Low-and-slow | **F1 = 1.00** | 0.00 | 0.00 |
| Distributed | **F1 = 1.00** | 0.00 | 0.00 |

All three methods catch the fast attack; **only LokiSentry** catches the slow
and distributed attacks, with **zero false positives** against legitimate
users, using about **3% CPU** and **~300 MiB** of RAM for the whole stack.
On the slow attack the Fail2ban-style rule did the worst thing possible — it
*missed the attacker and blocked a real employee at the same time*; LokiSentry
did neither.

![Detection rate by attack type](Figures/fig_recall.png)

---

## Live lab

```
 attackers / employees ──SSH──▶ server ──auth.log──▶ Alloy ──push──▶ Loki
                                                                       │
                                        Grafana (dashboard) ◀──query───┤
                                                                       │
                                   LokiSentry detector ◀──query────────┘
                                   detect → explain → block (nftables)
```

The whole environment is nine Docker containers on one VM: the monitoring
stack (Loki + Alloy + Grafana), a real SSH server, legitimate users, and
attackers presenting up to 16 source IPs on an isolated network with no
Internet route.

![Grafana dashboard during a distributed attack](Screenshots/S4.png)

---

## Quick start

```bash
cd Code
bash scripts/run_all.sh          # build + start the stack, then verify it
```

Open Grafana at <http://localhost:3000> → **Dashboards → LokiSentry — SSH Monitoring**.

Watch for attacks live, or run the ~3-minute demo:

```bash
python3 detector/sentry.py       # scan every 10s, detect AND block
bash scripts/demo.sh             # guided demo: normal login → attack → alert → block
```

## Reproduce the experiments

```bash
python3 experiments/run_experiments.py --repeats 3
python3 experiments/plot_results.py       # regenerates the figures
python3 -m pytest tests -q                # 11 unit tests on the detection logic
```

---

## How it works

1. **Collect** — the SSH server logs every attempt; Alloy parses each line and
   pushes it to Loki (Alloy replaces Promtail, which reached end of life in
   March 2026).
2. **Detect** — three rules query Loki: *fast* (one IP, many quick failures),
   *low-and-slow* (one IP under the limit but persistent), and *distributed*
   (many low-profile IPs, abnormal together).
3. **Explain** — every alert states the rule, the sources, and the evidence, so
   a non-expert can act on it. An IP that logs in successfully is treated as a
   real user and never flagged.
4. **Block** — confirmed attackers are dropped for a while with a temporary
   `nftables` rule, then automatically released.

---

## Project structure

| Path | Contents |
|---|---|
| `Code/` | implementation: `docker-compose.yml`, configs, detector, baselines, experiments, tests |
| `Figures/` | architecture diagram, flowchart, result charts, graphical abstract |
| `Screenshots/` | proof-of-execution screenshots (containers, logs, alert, dashboard, block) |
| `Results/` | experiment output (`results.json`) |
| `LaTeX/` | the paper source |
| `Final/` | the final paper PDF and the presentation |

---

## Limitations

Laboratory traffic rather than a production capture; rule-based, so a
sufficiently patient attacker who stays below every rule could still evade; SSH
only, though the pipeline applies to any logged service; a course-scale study.

## Related work

Detecting stealthy and distributed SSH brute-forcing was studied by Javed and
Paxson (ACM CCS 2013); the tooling and anatomy of such campaigns have been
characterized since. Log-based anomaly detection with machine learning (e.g.
DeepLog) is powerful but needs training data and expertise these organizations
lack. Recent work evaluated open-source SIEM stacks (e.g. Wazuh + Grafana) for
budget-limited organizations. LokiSentry targets the same audience with a
lightweight, explainable, Loki-based approach. Full citations are in the paper.

## License

Released under the MIT License — see [LICENSE](LICENSE).
