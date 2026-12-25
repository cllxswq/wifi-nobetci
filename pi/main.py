"""WiFi Sentinel - Raspberry Pi hub.

  python3 main.py --sim     try it without boards
  python3 main.py --learn   learn your own network's access points
  python3 main.py           start watching
"""
import argparse
import json
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from devices import SerialHub, SimHub
from engine import DEFAULTS, Engine

BASE = Path(__file__).resolve().parent
CONFIG = BASE / "config.json"
LEARN_SECONDS = 60


class Store:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS events "
                        "(id INTEGER PRIMARY KEY, time REAL, level INTEGER, title TEXT, detail TEXT)")
        self.db.commit()

    def add(self, e):
        print(f"[ALARM {e['level']}] {e['title']} - {e['detail']}")
        with self.lock:
            self.db.execute("INSERT INTO events (time, level, title, detail) VALUES (?,?,?,?)",
                            (e["time"], e["level"], e["title"], e["detail"]))
            self.db.commit()

    def recent(self, limit=100):
        with self.lock:
            rows = self.db.execute("SELECT time, level, title, detail FROM events "
                                   "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(zip(("time", "level", "title", "detail"), r)) for r in rows]


def make_handler(engine, hub, store, sim):
    page = (BASE / "index.html").read_bytes()

    class Handler(BaseHTTPRequestHandler):   # Read only: settings cannot be changed from the dashboard
        def do_GET(self):
            if self.path == "/":
                self._reply(page, "text/html; charset=utf-8")
            elif self.path == "/api/state":
                state = {**engine.snapshot(), "devices": hub.list(),
                         "events": store.recent(), "sim": sim}
                self._reply(json.dumps(state).encode(), "application/json")
            else:
                self.send_error(404)

        def _reply(self, body, ctype):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


def learn(config):
    if not config.get("my_ssid"):
        sys.exit("First set my_ssid (your network name) in config.json.")
    engine = Engine({**config, "trusted_bssids": []})
    SerialHub(engine.handle).start()
    print(f"Listening for '{config['my_ssid']}' for {LEARN_SECONDS} s...")
    time.sleep(LEARN_SECONDS)
    found = sorted((a for a in engine.snapshot()["aps"] if a["ssid"] == config["my_ssid"]),
                   key=lambda a: a["bssid"])
    if not found:
        sys.exit("Network not found. Is a sensor plugged in, is the network 2.4 GHz, is the name correct?")
    for a in found:
        print(f"  {a['bssid']}  channel {a['channel']}  {a['enc']}  {a['rssi']} dBm")
    if input("Are all of these your own router/repeaters? (y/n) ").strip().lower() != "y":
        sys.exit("Not saved. Fill in the trusted_bssids list in config.json by hand.")
    config["trusted_bssids"] = sorted({a["bssid"] for a in found})
    CONFIG.write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")
    print("Saved. Now run: python3 main.py")


def main():
    parser = argparse.ArgumentParser(description="WiFi Sentinel")
    parser.add_argument("--sim", action="store_true", help="simulation without boards")
    parser.add_argument("--learn", action="store_true", help="learn your own access points")
    args = parser.parse_args()
    sys.stdout.reconfigure(errors="replace")   # An emoji in a network name must not stop the program

    config = json.loads(CONFIG.read_text(encoding="utf-8")) if CONFIG.exists() else {}
    if args.learn:
        return learn(config)
    if args.sim:
        config = {"my_ssid": SimHub.SSID, "trusted_bssids": [SimHub.HOME], "http_host": "127.0.0.1"}
    elif not config.get("my_ssid"):
        print("[!] config.json is missing or my_ssid is empty: fake network detection is off.")

    store = Store(":memory:" if args.sim else BASE / "events.db")
    engine = Engine(config, on_event=store.add)
    hub = (SimHub if args.sim else SerialHub)(engine.handle)
    hub.start()

    host = engine.cfg.get("http_host", DEFAULTS["http_host"])
    port = engine.cfg["http_port"]
    server = ThreadingHTTPServer((host, port), make_handler(engine, hub, store, args.sim))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"Dashboard: http://{'localhost' if args.sim else '<pi-address>'}:{port}")
    try:
        while True:
            engine.tick()
            hub.control(engine.level(), engine.home_channel())
            time.sleep(1)
    except KeyboardInterrupt:
        print("Watch ended.")


if __name__ == "__main__":
    main()
