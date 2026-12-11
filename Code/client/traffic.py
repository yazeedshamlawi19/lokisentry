#!/usr/bin/env python3
"""Generate NORMAL employee SSH traffic inside the lab.

This is the control group for the experiment: real staff logging in, with
the odd mistyped password before they get it right. A good detector must
leave all of this alone (zero false positives). Runs from a client
container over the isolated lab network.

Usage: traffic.py [--server IP] [--logins N] [--typo-rate 0.3]
"""
import argparse
import random
import time

from ssh_try import try_login

USERS = ["reception", "nurse", "doctor", "pharmacy", "itadmin"]
PASSWORDS = {
    "reception": "Lab-Reception-71", "nurse": "Lab-Nurse-82",
    "doctor": "Lab-Doctor-93", "pharmacy": "Lab-Pharmacy-64",
    "itadmin": "Lab-ItAdmin-55",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="172.30.0.10")
    ap.add_argument("--logins", type=int, default=20)
    ap.add_argument("--typo-rate", type=float, default=0.3)
    ap.add_argument("--max-gap", type=float, default=6.0)
    a = ap.parse_args()

    for i in range(a.logins):
        user = random.choice(USERS)
        # Sometimes fumble the password once or twice, then succeed.
        if random.random() < a.typo_rate:
            for _ in range(random.randint(1, 2)):
                try_login(user, "wrong" + str(random.randint(1, 99)), a.server)
                time.sleep(random.uniform(0.5, 2))
        res = try_login(user, PASSWORDS[user], a.server)
        print(f"[{i + 1}/{a.logins}] {user}: {res}")
        time.sleep(random.uniform(1, a.max_gap))


if __name__ == "__main__":
    main()
