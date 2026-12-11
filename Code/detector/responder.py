"""Temporary IP blocking on the protected server.

When the detector is sure, it drops an attacker's traffic for a while and
then releases it automatically, so a passing false positive is not a
permanent lockout. Blocking is done with nftables inside the server
container; the whitelist is never blocked.
"""
from __future__ import annotations

import subprocess
import time

TABLE = "lokisentry"
SET = "blocked"


def _nft(server, *args):
    return subprocess.run(["docker", "exec", server, "nft", *args],
                          capture_output=True, text=True)


def ensure_table(server="server"):
    """Create the drop table once (idempotent)."""
    script = (
        f"add table inet {TABLE}; "
        f"add set inet {TABLE} {SET} {{ type ipv4_addr; flags timeout; }}; "
        f"add chain inet {TABLE} input {{ type filter hook input priority -10; }}; "
        f"add rule inet {TABLE} input ip saddr @{SET} drop"
    )
    _nft(server, "-f", "-", ).stdout  # noqa  (kept for symmetry)
    return subprocess.run(["docker", "exec", "-i", server, "nft", "-f", "-"],
                          input=script, capture_output=True, text=True)


class Responder:
    def __init__(self, cfg, server="server"):
        self.enabled = cfg["response"]["enabled"]
        self.block_s = cfg["response"]["block_seconds"]
        self.whitelist = set(cfg["response"].get("whitelist", []))
        self.server = server
        self.blocked = {}            # ip -> unblock epoch
        if self.enabled:
            ensure_table(server)

    def block(self, ip):
        """Block ip for block_seconds. Returns True if newly blocked."""
        if not self.enabled or ip in self.whitelist:
            return False
        if ip in self.blocked and self.blocked[ip] > time.time():
            return False             # already blocked
        r = _nft(self.server, "add", "element", "inet", TABLE, SET,
                 f"{{ {ip} timeout {self.block_s}s }}")
        if r.returncode != 0:
            return False             # don't claim a block that didn't apply
        self.blocked[ip] = time.time() + self.block_s
        return True

    def is_blocked(self, ip):
        return ip in self.blocked and self.blocked[ip] > time.time()
