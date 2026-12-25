"""Detection engine: takes sensor messages and raises alerts. Hardware independent."""
import threading
import time
from collections import OrderedDict, deque

SAFE, WARN, ATTACK = 0, 1, 2
OPEN = "open"

DEFAULTS = {
    "my_ssid": "",
    "trusted_bssids": [],
    "deauth_threshold": 10,   # this many deauths within the window = attack
    "window_s": 10,
    "flood_threshold": 30,    # this many NEW networks within the window = beacon flood
    "warmup_s": 60,           # everything is "new" at startup, skip flood checks for this long
    "alarm_hold_s": 30,       # how long the alarm lasts after the last sign
    "ap_timeout_s": 120,
    "http_host": "0.0.0.0",
    "http_port": 8080,
}


class Engine:
    def __init__(self, config=None, on_event=None, clock=time.time):
        self.cfg = {**DEFAULTS, **(config or {})}
        self.trusted = {b.lower() for b in self.cfg["trusted_bssids"]}
        self.on_event = on_event or (lambda event: None)
        self.clock = clock
        self.started = clock()
        self.lock = threading.RLock()
        self.aps = {}                 # (bssid, ssid, enc) -> info
        self.known = OrderedDict()    # BSSIDs already seen, for flood detection
        self.new_aps = deque()
        self.kicks = {}               # (sensor, bssid) -> deque[(time, count)]
        self.active = {}              # alert key -> event
        self.total_kicks = 0

    # --- input ---
    def handle(self, sensor, msg):
        with self.lock:
            if msg.get("t") == "ap":
                self._ap(msg)
            elif msg.get("t") == "kick":
                self._kick(sensor, msg)

    def _ap(self, m):
        now = self.clock()
        bssid = str(m["b"]).lower()
        ssid = bytes.fromhex(m["s"]).decode("utf-8", "replace").strip("\0")
        # An attacker can choose the network name: strip terminal control characters
        ssid = "".join(c if c.isprintable() else "?" for c in ssid)
        enc = str(m["e"])
        self.aps[(bssid, ssid, enc)] = {
            "bssid": bssid, "ssid": ssid, "enc": enc,
            "channel": int(m["c"]), "rssi": int(m["r"]), "seen": now,
        }
        self._check_flood(bssid, now)
        if self.cfg["my_ssid"] and ssid == self.cfg["my_ssid"]:
            self._check_twin(bssid, enc, now)

    def _check_twin(self, bssid, enc, now):
        if self.trusted:
            if bssid not in self.trusted:
                self._alert(f"twin:{bssid}", ATTACK, "Fake network (evil twin)",
                            f"An unknown device is broadcasting your network name: {bssid} ({enc})")
                return
        same = [a for a in self.aps.values() if a["ssid"] == self.cfg["my_ssid"]
                and now - a["seen"] <= self.cfg["ap_timeout_s"]]
        if any(a["enc"] == OPEN for a in same) and any(a["enc"] != OPEN for a in same):
            self._alert("twin-open", ATTACK, "Open copy of your network",
                        "Both an encrypted and an open version of your network are on air")

    def _check_flood(self, bssid, now):
        if bssid in self.known:
            self.known.move_to_end(bssid)
            return
        self.known[bssid] = True
        if len(self.known) > 5000:
            self.known.popitem(last=False)
        if now - self.started < self.cfg["warmup_s"]:
            return
        self.new_aps.append(now)
        while self.new_aps and now - self.new_aps[0] > self.cfg["window_s"]:
            self.new_aps.popleft()
        if len(self.new_aps) >= self.cfg["flood_threshold"]:
            self._alert("flood", WARN, "Fake network flood (beacon flood)",
                        f"{len(self.new_aps)} new networks appeared in {self.cfg['window_s']} seconds")

    def _kick(self, sensor, m):
        now = self.clock()
        bssid, n = str(m["b"]).lower(), int(m["n"])
        self.total_kicks += n
        # Count per sensor: don't count a packet twice when two sensors hear it
        q = self.kicks.setdefault((sensor, bssid), deque())
        q.append((now, n))
        while q and now - q[0][0] > self.cfg["window_s"]:
            q.popleft()
        count = sum(c for _, c in q)
        if count < self.cfg["deauth_threshold"]:
            return
        name = next((a["ssid"] for a in self.aps.values() if a["bssid"] == bssid), "")
        mine = bssid in self.trusted or bool(name and name == self.cfg["my_ssid"])
        target = "everyone" if m["d"] == "ff:ff:ff:ff:ff:ff" else m["d"]
        self._alert(f"deauth:{bssid}", ATTACK if mine else WARN,
                    "Deauth attack" + (" (YOUR NETWORK)" if mine else ""),
                    f"Network: {name or bssid}, target: {target}, "
                    f"{count} packets in {self.cfg['window_s']} seconds")

    # --- alerts ---
    def _alert(self, key, level, title, detail):
        now = self.clock()
        old = self.active.get(key)
        if old and now - old["last"] <= self.cfg["alarm_hold_s"]:
            old["last"] = now       # Ongoing attack: don't create a new entry
            old["detail"] = detail
            return
        event = {"time": now, "last": now, "level": level, "title": title, "detail": detail}
        self.active[key] = event
        self.on_event(dict(event))

    def tick(self):
        """Clears out old entries."""
        with self.lock:
            now = self.clock()
            self.active = {k: e for k, e in self.active.items()
                           if now - e["last"] <= self.cfg["alarm_hold_s"]}
            self.aps = {k: a for k, a in self.aps.items()
                        if now - a["seen"] <= self.cfg["ap_timeout_s"]}
            self.kicks = {k: q for k, q in self.kicks.items()
                          if q and now - q[-1][0] <= self.cfg["window_s"]}

    def level(self):
        with self.lock:
            now = self.clock()
            return max((e["level"] for e in self.active.values()
                        if now - e["last"] <= self.cfg["alarm_hold_s"]), default=SAFE)

    def home_channel(self):
        """Our own network's channel; uses only the trusted list when there is one."""
        with self.lock:
            own = [a for a in self.aps.values()
                   if a["bssid"] in self.trusted
                   or (not self.trusted and self.cfg["my_ssid"] and a["ssid"] == self.cfg["my_ssid"])]
            return max(own, key=lambda a: a["rssi"])["channel"] if own else None

    def snapshot(self):
        with self.lock:
            now = self.clock()
            aps = [{**a, "age": round(now - a["seen"]),
                    "mine": a["bssid"] in self.trusted} for a in self.aps.values()]
            return {
                "level": self.level(),
                "my_ssid": self.cfg["my_ssid"],
                "trusted_set": bool(self.trusted),
                "home_channel": self.home_channel(),
                "total_kicks": self.total_kicks,
                "active": [dict(e) for e in self.active.values()],
                "aps": sorted(aps, key=lambda a: -a["rssi"])[:200],
            }
