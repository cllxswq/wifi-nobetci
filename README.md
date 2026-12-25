![WiFi Sentinel: a Raspberry Pi and three microcontroller boards on a dark desk](docs/cover.jpg)

# WiFi Sentinel

A mini cybersecurity station built with a Raspberry Pi, ESP32, ESP32-C3 and Arduino.
It listens to WiFi management packets in the air and warns you on a web dashboard and with LEDs and a buzzer when it sees signs of an attack.

**Listen only.** It sends no packets, performs no attacks and never reads the contents of internet traffic.

> **Status: in active development.** The detection engine and web dashboard work in simulation. Testing with real boards is next.

[Try it without boards](#try-it-without-boards) · [Setup](#setup) · [Limitations](#limitations)

![WiFi signals over a city at night, one of them red](docs/city.jpg)

## What does it catch?

| Event | How does it know? | Level |
|---|---|---|
| Deauth attack | 10+ "disconnect" packets in 10 seconds | Red if it's your network, yellow otherwise |
| Fake network (evil twin) | An unknown device is broadcasting your network name | Red |
| Open copy of your network | Both encrypted and open versions of your network are on air | Red |
| Fake network flood | 30+ new networks in 10 seconds | Yellow |

## System

![Diagram of how the boards are connected](docs/system.svg)

The boards connect over USB, and the Pi works out which one is which. It also runs with a single ESP or without the Arduino.
You need a full-size Raspberry Pi (one that runs Linux); a Pico won't work. A computer can also be used instead of the Pi.

## Try it without boards

```
cd pi
python3 main.py --sim
```

On Windows: `py main.py --sim`. Then open <http://localhost:8080>. The first fake attack starts after 10 seconds.

![Web dashboard with simulated data](docs/panel.png)

## Setup

### 1. ESP32 and ESP32-C3
1. Arduino IDE > Preferences > additional boards manager URL: `https://espressif.github.io/arduino-esp32/package_esp32_index.json`
2. Install the **esp32** (Espressif) package from the boards manager.
3. Upload `firmware/sensor/sensor.ino` to both boards.
4. If USB is wired directly to the chip on your ESP32-C3 (most mini boards), select **USB CDC On Boot: Enabled** before uploading.

### 2. Arduino
Upload `firmware/alarm/alarm.ino`. The parts are optional; with none of them, the board's own LED signals the alarm.

| Pin | Part |
|---|---|
| 4 | Green LED + 220 Ω resistor > GND |
| 5 | Yellow LED + 220 Ω resistor > GND |
| 6 | Red LED + 220 Ω resistor > GND |
| 8 | Passive buzzer > GND |
| 7 | Button > GND (mutes the alarm) |

### 3. Raspberry Pi
```
cd pi
sudo apt install python3-serial
cp config.example.json config.json
nano config.json            # my_ssid: your own network name
python3 main.py --learn     # teach it your own router
python3 main.py
```
Dashboard: `http://<pi-address>:8080`. If you see "Permission denied": `sudo usermod -aG dialout $USER`, then log out and back in.

The dashboard has no password, so anyone on the same network can see it. To open it only from the Pi, add `"http_host": "127.0.0.1"` to the config.

## Limitations
- The ESP32 and C3 only listen on **2.4 GHz**; they can't see 5 GHz attacks.
- The hopping sensor is on one channel at a time and can miss short attacks. That's why the C3 stays fixed on your channel.
- It can't tell apart a fake network that copies the name, the BSSID and the encryption type.
- A fake network that is on air during `--learn` may be taken as trusted; compare the list with the label on your router.
- The thresholds are starting values; in crowded places you may need to tune them in `config.json`.

## Test
```
cd pi && python3 -m unittest -v
```

---

The cover and city images were generated with AI. The dashboard screenshot was taken from the program itself in simulation mode.
