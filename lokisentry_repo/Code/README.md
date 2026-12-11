# LokiSentry — code

Detects fast, slow and distributed SSH brute-force attacks from logs
collected by Grafana Loki, explains each alert, and blocks the source.

## Run the lab
    bash scripts/run_all.sh        # build + start + verify (waits for Loki)
    # Grafana: http://localhost:3000   (dashboard: LokiSentry — SSH Monitoring)

## Watch for attacks
    python3 detector/sentry.py             # scan every 10s, detect + block
    python3 detector/sentry.py --no-block  # detect only

## Live demo (≈3 min)
    bash scripts/demo.sh

## Reproduce the experiments and figures
    python3 experiments/run_experiments.py --repeats 5
    python3 experiments/plot_results.py

## Tests
    python3 -m pytest tests -q

## Layout
    config/      Loki, Alloy, Grafana configs + dashboard
    server/      protected SSH server image
    client/      traffic + attack generators
    detector/    detection logic, Loki client, responder, main loop
    experiments/ evaluation harness, metrics, plotting
    tests/       unit tests for the detection logic
