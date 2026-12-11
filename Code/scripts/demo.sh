#!/bin/bash
# LokiSentry live demo — about 3 minutes, no internet needed.
# Walks through: normal login (no alert) -> fast attack (alert + reason)
# -> automatic block -> attacker locked out.  Good for the viva and for
# capturing screenshots S3 and S5.
set -u
cd "$(dirname "$0")/.." || exit 1
B=$(tput bold 2>/dev/null); N=$(tput sgr0 2>/dev/null)
pause() { echo; read -rp "   (press Enter to continue)"; echo; }
nurse_pw=$(grep '^nurse:' server/users.txt | cut -d: -f2)

echo "${B}== LokiSentry demo ==${N}"
echo "Protected server: clinic-server (172.30.0.10)"
pause

echo "${B}1) A normal employee logs in.${N} LokiSentry should stay silent."
docker exec staff python3 /lab/ssh_try.py nurse "$nurse_pw"
python3 detector/sentry.py --once --no-block
pause

echo "${B}2) An attacker (172.30.0.101) launches a fast brute-force.${N}"
docker exec attacker1 python3 /lab/attack.py fast --attempts 15 --gap 0.4
echo "   ...attack done. Now LokiSentry scans the logs:"
echo "   ${B}>>> capture screenshot S3 here (alert + reason) <<<${N}"
python3 detector/sentry.py --once          # detects AND blocks
pause

echo "${B}3) The attacker tries again — now blocked at the firewall.${N}"
echo "   nftables drop set on the server:"
docker exec server nft list set inet lokisentry blocked 2>/dev/null | grep -A2 elements
echo "   attacker attempt after the block:"
docker exec attacker1 python3 /lab/ssh_try.py nurse "$nurse_pw" || true
echo "   ${B}>>> capture screenshot S5 here (blocked + failed retry) <<<${N}"
pause

echo "${B}Done.${N} Open Grafana (http://localhost:3000) for the dashboard (S4)."
