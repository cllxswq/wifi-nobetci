import unittest

from engine import ATTACK, SAFE, WARN, Engine

HOME, OTHER, ALL = "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb", "ff:ff:ff:ff:ff:ff"


def ap(bssid, ssid="Home", enc="wpa2+", ch=6):
    return {"t": "ap", "b": bssid, "s": ssid.encode().hex(), "c": ch, "r": -50, "e": enc}


def kick(bssid, n):
    return {"t": "kick", "k": "deauth", "b": bssid, "d": ALL, "n": n, "c": 6, "r": -50}


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.events = []
        self.e = self.make({"my_ssid": "Home", "trusted_bssids": [HOME.upper()]})

    def make(self, cfg):
        return Engine(cfg, self.events.append, lambda: self.now)

    def test_normal_traffic_is_safe(self):
        self.e.handle("s", ap(HOME))
        self.e.handle("s", ap(OTHER, "Neighbor"))
        self.e.handle("s", kick(HOME, 3))
        self.assertEqual((self.e.level(), self.events), (SAFE, []))

    def test_deauth_on_my_network(self):
        self.e.handle("s", kick(HOME, 6))
        self.now += 2
        self.e.handle("s", kick(HOME, 6))
        self.assertEqual(self.e.level(), ATTACK)

    def test_deauth_on_other_network_is_warning(self):
        self.e.handle("s", kick(OTHER, 50))
        self.assertEqual(self.e.level(), WARN)

    def test_slow_deauth_is_ignored(self):
        for _ in range(20):
            self.e.handle("s", kick(HOME, 1))
            self.now += 5
        self.assertEqual(self.events, [])

    def test_two_sensors_do_not_double_count(self):
        self.e.handle("s1", kick(HOME, 6))
        self.e.handle("s2", kick(HOME, 6))
        self.assertEqual(self.events, [])

    def test_evil_twin(self):
        self.e.handle("s", ap(OTHER))
        self.assertEqual(self.e.level(), ATTACK)

    def test_open_copy_with_cloned_bssid(self):
        self.e.handle("s", ap(HOME))
        self.e.handle("s", ap(HOME, enc="open"))
        self.assertEqual(self.e.level(), ATTACK)

    def test_open_copy_without_trusted_list(self):
        e = self.make({"my_ssid": "Home"})
        e.handle("s", ap(HOME))
        self.assertEqual(e.level(), SAFE)
        e.handle("s", ap(OTHER, enc="open"))
        self.assertEqual(e.level(), ATTACK)

    def test_beacon_flood_only_after_warmup(self):
        for i in range(40):
            self.e.handle("s", ap(f"02:00:00:00:00:{i:02x}", f"x{i}"))
        self.assertEqual(self.e.level(), SAFE)
        self.now += 61
        for i in range(40):
            self.e.handle("s", ap(f"02:00:00:00:01:{i:02x}", f"y{i}"))
        self.assertEqual(self.e.level(), WARN)

    def test_ongoing_attack_is_one_event_then_clears(self):
        for _ in range(30):
            self.e.handle("s", kick(HOME, 20))
            self.now += 1
        self.assertEqual(len(self.events), 1)
        self.now += 31
        self.e.tick()
        self.assertEqual(self.e.level(), SAFE)

    def test_control_characters_in_ssid_are_removed(self):
        self.e.handle("s", ap(OTHER, "a\x1b[2Jb"))
        self.assertEqual(self.e.snapshot()["aps"][0]["ssid"], "a?[2Jb")

    def test_home_channel_ignores_twin(self):
        self.e.handle("s", ap(HOME, ch=11))
        self.e.handle("s", ap(OTHER, ch=1))
        self.assertEqual(self.e.home_channel(), 11)


if __name__ == "__main__":
    unittest.main()
