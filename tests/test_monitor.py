import unittest

from monitor.parser import parse
from monitor.store import Store

BLOCK = "<134>kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.7 DST=192.0.2.80 PROTO=TCP SPT=5000 DPT=22"


class MonitorTests(unittest.TestCase):
    def test_firewall_line(self):
        e = parse(BLOCK)
        self.assertEqual((e["category"], e["action"], e["src"], e["dport"], e["severity"]),
                         ("firewall", "block", "198.51.100.7", 22, "info"))

    def test_invalid_address_is_not_treated_as_firewall(self):
        self.assertEqual(parse("x SRC=<script> DST=1.2.3.4")["category"], "system")

    def test_snapshot_and_retention(self):
        store = Store(keep=3)
        for _ in range(5):
            store.add("192.0.2.1", parse(BLOCK))
        snapshot = store.snapshot()
        self.assertEqual((snapshot["total"], snapshot["blocked"]), (3, 3))
        self.assertEqual(snapshot["top_blocked"], [("198.51.100.7", 3)])


if __name__ == "__main__":
    unittest.main()
