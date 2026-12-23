"""Parse syslog messages, extracting firewall fields from netfilter (iptables/nftables) logs."""
import ipaddress
import re

PRIORITY = re.compile(r"^<(\d{1,3})>")
FIELD = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT)=(\S+)")
ACTION = re.compile(r"\b(DROP|BLOCK|REJECT|ACCEPT|ALLOW)\b", re.I)
SEVERITIES = ("emergency", "alert", "critical", "error", "warning", "notice", "info", "debug")


def _address(text):
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def parse(message):
    """Return a dict describing one syslog message."""
    message = message.strip()[:2048]
    severity = "info"
    match = PRIORITY.match(message)
    if match:
        severity = SEVERITIES[int(match[1]) % 8]
        message = message[match.end():]
    event = {"severity": severity, "category": "system", "action": None, "src": None,
             "dst": None, "proto": None, "dport": None, "message": message}
    fields = dict(FIELD.findall(message))
    src, dst = _address(fields.get("SRC", "")), _address(fields.get("DST", ""))
    if src and dst:
        action = ACTION.search(message.split("SRC=")[0])
        word = action[1].upper() if action else "LOG"
        event.update(category="firewall", src=src, dst=dst, proto=fields.get("PROTO"),
                     action="block" if word in ("DROP", "BLOCK", "REJECT") else "allow" if word != "LOG" else "log")
        if fields.get("DPT", "").isdigit():
            event["dport"] = int(fields["DPT"])
    elif "sshd" in message and "Failed password" in message:
        event["category"] = "auth_failure"
    return event
