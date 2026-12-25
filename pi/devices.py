"""Finds, reads and commands boards plugged in over USB. Also includes a simulated board."""
import json
import random
import threading
import time


class SerialHub:
    """Opens every connected USB serial board; each board identifies itself with 'hello'."""

    def __init__(self, on_message):
        self.on_message = on_message
        self.devices = {}   # port -> {"serial", "hello", "seen"}
        self.lock = threading.Lock()

    def start(self):
        threading.Thread(target=self._scan, daemon=True).start()

    def _scan(self):
        import serial
        from serial.tools import list_ports
        while True:
            for info in list_ports.comports():
                with self.lock:
                    busy = info.device in self.devices
                if info.vid is None or busy:
                    continue
                try:
                    port = serial.Serial(info.device, 115200, timeout=1, write_timeout=1)
                except (serial.SerialException, OSError) as e:
                    print(f"[!] {info.device} could not be opened: {e}")
                    continue
                with self.lock:
                    self.devices[info.device] = {"serial": port, "hello": {}, "seen": 0}
                print(f"[+] {info.device} connected")
                threading.Thread(target=self._read, args=(info.device, port), daemon=True).start()
            time.sleep(3)

    def _read(self, name, port):
        buf = b""
        try:
            while True:
                buf += port.read(max(1, port.in_waiting))
                *lines, buf = buf.split(b"\n")
                buf = buf[-1024:]
                for line in lines:
                    self._line(name, line)
        except OSError:   # SerialException is an OSError too
            print(f"[-] {name} disconnected")
        finally:
            with self.lock:
                self.devices.pop(name, None)
            port.close()

    def _line(self, name, line):
        try:
            msg = json.loads(line)
            if not isinstance(msg, dict):
                return
            if msg.get("t") == "hello":
                with self.lock:
                    self.devices[name].update(hello=msg, seen=time.time())
            else:
                self.on_message(name, msg)
        except (ValueError, KeyError, TypeError):
            pass   # Board boot messages or a partial line

    def _send(self, name, text):
        with self.lock:
            dev = self.devices.get(name)
        if dev:
            try:
                dev["serial"].write(text.encode())
            except OSError:
                pass

    def list(self):
        with self.lock:
            return [{"port": n, **d["hello"], "online": time.time() - d["seen"] < 10}
                    for n, d in self.devices.items() if d["hello"]]

    def control(self, level, home_channel):
        """Update the alarm; with two sensors, pin one to our own network's channel."""
        devs = [d for d in self.list() if d["online"]]
        sensors = [d for d in devs if d.get("dev") == "sensor"]
        # Prefer the C3 as the fixed guard, let the other one hop
        guard = sorted(sensors, key=lambda d: "C3" not in str(d.get("chip")))[:1]
        for d in devs:
            if d.get("dev") == "alarm":
                self._send(d["port"], f"L{level}\n")
        for d in sensors:
            fixed = home_channel and len(sensors) > 1 and d in guard
            self._send(d["port"], f"CH {home_channel}\n" if fixed else "HOP\n")


class SimHub:
    """For trying without boards: generates fake networks and a cycle of fake attacks."""
    SSID = "HomeWiFi"
    HOME = "a4:2b:b0:11:22:33"
    OTHERS = [("Cafe_Guest", "10:20:30:40:50:01", 1, "open"),
              ("Neighbor-2G", "10:20:30:40:50:02", 6, "wpa2+"),
              ("FiberNet_4F2A", "10:20:30:40:50:03", 11, "wpa2+"),
              ("Printer-Direct", "10:20:30:40:50:04", 6, "wpa2+")]

    def __init__(self, on_message):
        self.on_message = on_message

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def _ap(self, ssid, bssid, ch, enc, rssi):
        self.on_message("SIM-ESP32", {"t": "ap", "b": bssid, "s": ssid.encode().hex(), "c": ch,
                                      "r": rssi + random.randint(-4, 4), "e": enc})

    def _run(self):
        step = 0
        while True:
            phase = step % 150
            self._ap(self.SSID, self.HOME, 6, "wpa2+", -42)
            for i, (ssid, bssid, ch, enc) in enumerate(self.OTHERS):
                self._ap(ssid, bssid, ch, enc, -58 - i * 7)
            if 10 <= phase < 20:
                self.on_message("SIM-C3", {"t": "kick", "k": "deauth", "b": self.HOME,
                                           "d": "ff:ff:ff:ff:ff:ff", "n": random.randint(8, 25),
                                           "c": 6, "r": -50})
            elif 60 <= phase < 70:
                self._ap(self.SSID, "de:ad:be:ef:00:01", 6, "open", -35)
            elif 110 <= phase < 115:
                for _ in range(10):
                    mac = "02:" + ":".join(f"{random.randrange(256):02x}" for _ in range(5))
                    self._ap(f"Free WiFi {random.randrange(1000)}", mac, 1, "open", -45)
            step += 1
            time.sleep(1)

    def list(self):
        return [{"port": "SIM-ESP32", "dev": "sensor", "chip": "ESP32", "hop": True, "online": True},
                {"port": "SIM-C3", "dev": "sensor", "chip": "ESP32-C3", "hop": False, "c": 6, "online": True},
                {"port": "SIM-UNO", "dev": "alarm", "online": True}]

    def control(self, level, home_channel):
        pass
