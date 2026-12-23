"""Thread-safe SQLite storage and the queries the dashboard needs."""
import sqlite3
import threading
import time

COLUMNS = ("time", "device", "severity", "category", "action", "src", "dst", "proto", "dport", "message")


class Store:
    def __init__(self, path=":memory:", keep=20000):
        self.keep = keep
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, %s)" % ", ".join(COLUMNS))

    def add(self, device, event):
        row = dict(event, time=time.time(), device=device)
        with self.lock, self.db:
            cursor = self.db.execute(
                "INSERT INTO events (%s) VALUES (%s)" % (", ".join(COLUMNS), ", ".join(":" + c for c in COLUMNS)), row)
            self.db.execute("DELETE FROM events WHERE id <= ?", (cursor.lastrowid - self.keep,))

    def _query(self, sql, *args):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def snapshot(self, window=300):
        since = time.time() - window
        recent = self._query("SELECT %s FROM events ORDER BY id DESC LIMIT 25" % ", ".join(COLUMNS))
        return {
            "total": self._query("SELECT COUNT(*) FROM events WHERE time > ?", since)[0][0],
            "blocked": self._query("SELECT COUNT(*) FROM events WHERE time > ? AND action = 'block'", since)[0][0],
            "auth_failures": self._query(
                "SELECT COUNT(*) FROM events WHERE time > ? AND category = 'auth_failure'", since)[0][0],
            "top_blocked": self._query(
                "SELECT src, COUNT(*) FROM events WHERE time > ? AND action = 'block' "
                "GROUP BY src ORDER BY 2 DESC LIMIT 5", since),
            "flows": self._query(
                "SELECT src, dst, action, COUNT(*) FROM events WHERE time > ? AND category = 'firewall' "
                "GROUP BY src, dst, action ORDER BY 4 DESC LIMIT 12", since),
            "recent": [dict(zip(COLUMNS, row)) for row in recent],
        }
