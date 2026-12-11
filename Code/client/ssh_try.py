#!/usr/bin/env python3
"""One SSH login attempt against the lab server.

Shared helper for both traffic.py (normal logins) and attack.py (test
attacks). `src` lets a client bind to one of its extra lab IPs so the
distributed scenario shows several sources. Lab-only: the server sits on
an isolated Docker network with no internet route.

Usage: ssh_try.py USER PASSWORD [HOST] [SRC_IP]
"""
import logging
import socket
import sys
import warnings

warnings.filterwarnings("ignore")   # hide library deprecation notices
import paramiko  # noqa: E402

logging.getLogger("paramiko").setLevel(logging.CRITICAL)


def try_login(user, password, host="172.30.0.10", port=22, timeout=8, src=None):
    """Return 'accepted', 'rejected' or 'unreachable'."""
    sock = None
    if src:                         # bind to a specific source IP
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.bind((src, 0))
            sock.connect((host, port))
        except OSError:
            sock.close()
            return "unreachable"

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=port, username=user, password=password,
                       timeout=timeout, banner_timeout=timeout,
                       auth_timeout=timeout, look_for_keys=False,
                       allow_agent=False, sock=sock)
        return "accepted"
    except paramiko.AuthenticationException:
        return "rejected"
    except (paramiko.SSHException, OSError, EOFError):
        return "unreachable"
    finally:
        client.close()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    host = sys.argv[3] if len(sys.argv) > 3 else "172.30.0.10"
    src = sys.argv[4] if len(sys.argv) > 4 else None
    print(try_login(sys.argv[1], sys.argv[2], host, src=src))
