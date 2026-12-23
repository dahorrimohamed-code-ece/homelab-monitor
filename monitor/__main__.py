"""Run the syslog collector, device checks and web dashboard."""
import argparse
import json
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .parser import parse
from .store import Store

PAGE = Path(__file__).with_name("dashboard.html")


def check_devices(devices, status, interval=10):
    """Mark each device up or down with a TCP connection to one of its ports."""
    while True:
        for d in devices:
            try:
                with socket.create_connection((d["host"], d["port"]), timeout=2):
                    status[d["name"]] = "up"
            except OSError:
                status[d["name"]] = "down"
        time.sleep(interval)


def syslog_server(address, store):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            store.add(self.client_address[0], parse(self.request[0].decode("utf-8", "replace")))

    return socketserver.UDPServer(address, Handler)


def web_server(address, store, status):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                body, kind = PAGE.read_bytes(), "text/html; charset=utf-8"
            elif self.path == "/api/state":
                body = json.dumps(dict(store.snapshot(), devices=dict(status))).encode()
                kind = "application/json"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(address, Handler)


def main():
    parser = argparse.ArgumentParser(prog="monitor")
    parser.add_argument("--bind", default="127.0.0.1", help="use 0.0.0.0 to accept logs from other devices")
    parser.add_argument("--syslog-port", type=int, default=5514)
    parser.add_argument("--web-port", type=int, default=8080)
    parser.add_argument("--devices", help="JSON list of {name, host, port}")
    parser.add_argument("--db", default="monitor.db")
    args = parser.parse_args()
    store, status = Store(args.db), {}
    if args.devices:
        devices = json.loads(Path(args.devices).read_text())
        threading.Thread(target=check_devices, args=(devices, status), daemon=True).start()
    syslog = syslog_server((args.bind, args.syslog_port), store)
    threading.Thread(target=syslog.serve_forever, daemon=True).start()
    print(f"Dashboard http://{args.bind}:{args.web_port}  |  syslog UDP {args.syslog_port}", flush=True)
    try:
        web_server((args.bind, args.web_port), store, status).serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
