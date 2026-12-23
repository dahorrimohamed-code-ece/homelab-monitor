# homelab-monitor

A lightweight, self-hosted monitor for a home lab: it receives syslog from your devices, checks that they are reachable and shows firewall traffic live in the browser. Python standard library only.

![Dashboard with synthetic data](docs/dashboard.png)

[Short video of the live dashboard](docs/demo.mp4) (synthetic traffic)

## Features

- Syslog collector (UDP) with netfilter firewall log parsing (iptables, nftables, UFW)
- Live flow view of allowed and blocked traffic, top blocked sources, failed SSH logins
- TCP up/down checks for listed devices
- SQLite history, capped at 20,000 events

## Try it

```bash
python3 -m monitor                  # dashboard on http://127.0.0.1:8080
python3 simulate.py                 # in a second terminal: synthetic traffic
python3 -m unittest -v
```

With your own devices: `python3 -m monitor --bind 0.0.0.0 --devices devices.json` (see `devices.example.json`), then point their remote syslog at this machine, UDP port 5514.

## Security

The dashboard has **no authentication or TLS**, and UDP syslog senders can be spoofed. It listens on localhost by default. Only use `--bind 0.0.0.0` on a trusted network, and never expose it to the internet.

## Not yet done

SNMP polling and traps, email or push notifications, long-term graphs, authentication.
