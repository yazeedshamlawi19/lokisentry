#!/bin/bash
# Verifies the whole path: SSH server -> auth.log -> Alloy -> Loki -> Grafana
cd "$(dirname "$0")/.." || exit 1
fails=0
check() {  # check "description" "expected" "actual"
  if [[ "$3" == *"$2"* ]]; then echo "[ OK ] $1"
  else echo "[FAIL] $1 (expected: $2, got: ${3:0:150})"; fails=$((fails + 1)); fi
}
count() {  # count LINES_MATCHING_A_LOGQL_QUERY
  curl -sG http://127.0.0.1:3100/loki/api/v1/query \
    --data-urlencode "query=sum(count_over_time($1 [10m]))" |
    python3 -c 'import sys,json
try:
    r = json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else 0)
except Exception: print("error")'
}

echo "Waiting for Loki and Grafana (up to 2 minutes)..."
for _ in $(seq 60); do
  l=$(curl -s http://127.0.0.1:3100/ready)
  g=$(curl -s http://127.0.0.1:3000/api/health)
  [[ "$l" == *ready* && "$l" != *not* && "$g" == *ok* ]] && break
  sleep 2
done
check "Containers running" "9" "$(docker compose ps --status running -q | wc -l)"
check "Loki is ready" "ready" "$l"
check "Grafana is healthy" "ok" "$g"

pass=$(grep '^nurse:' server/users.txt | cut -d: -f2)
check "Employee login works" "accepted" "$(docker exec staff python3 /lab/ssh_try.py nurse "$pass")"
check "Wrong password is rejected" "rejected" "$(docker exec attacker1 python3 /lab/ssh_try.py nurse wrong-password)"
check "Lab network has no internet" "blocked" \
  "$(docker exec attacker1 timeout 4 bash -c 'echo > /dev/tcp/1.1.1.1/443' 2>/dev/null && echo open || echo blocked)"

echo "Waiting for the logs to reach Loki..."
for _ in $(seq 20); do
  a=$(count '{job="sshd", status="Accepted"} | src_ip="172.30.0.20"')
  f=$(count '{job="sshd", status="Failed"} | src_ip="172.30.0.101"')
  [[ "$a" =~ ^[1-9] && "$f" =~ ^[1-9] ]] && break
  sleep 2
done
[[ "$a" =~ ^[1-9] ]] && r=found || r="$a"
check "Loki stored the employee login" "found" "$r"
[[ "$f" =~ ^[1-9] ]] && r=found || r="$f"
check "Loki stored the failed login with its IP" "found" "$r"

echo
if [[ $fails -eq 0 ]]; then echo "ALL CHECKS PASSED"; else echo "$fails CHECK(S) FAILED"; exit 1; fi
