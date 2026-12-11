#!/bin/bash
# Give this machine any extra lab IPs it was assigned, then idle.
# Used by the distributed scenario so a few containers act as many sources.
for ip in $EXTRA_IPS; do
  ip addr add "$ip/24" dev eth0 2>/dev/null
done
exec sleep infinity
