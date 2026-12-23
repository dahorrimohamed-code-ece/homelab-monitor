"""Send synthetic firewall and SSH syslog messages to a local monitor (documentation IP ranges)."""
import argparse
import random
import socket
import time


def message(rng):
    if rng.random() < 0.08:
        return f"<36>sshd[900]: Failed password for root from 198.51.100.7 port {rng.randint(1024, 65000)} ssh2"
    blocked = rng.random() < 0.35
    src = rng.choice(["198.51.100.7", "203.0.113.9", "203.0.113.44"] if blocked else ["192.0.2.10", "192.0.2.11", "192.0.2.12"])
    dst = rng.choice(["192.0.2.80", "192.0.2.53", "192.0.2.200"])
    port = rng.choice([22, 23, 3389, 445] if blocked else [443, 53, 80])
    return (f"<134>kernel: [UFW {'BLOCK' if blocked else 'ALLOW'}] IN=eth0 SRC={src} DST={dst} "
            f"PROTO=TCP SPT={rng.randint(1024, 65000)} DPT={port}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=5514)
    parser.add_argument("--count", type=int, default=300)
    parser.add_argument("--delay", type=float, default=0.2)
    args = parser.parse_args()
    rng = random.Random()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(args.count):
            s.sendto(message(rng).encode(), ("127.0.0.1", args.port))
            time.sleep(args.delay)
