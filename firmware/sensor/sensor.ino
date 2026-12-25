/*
 * WiFi Sentinel - sensor (same code for ESP32 and ESP32-C3)
 *
 * LISTEN ONLY, never transmits. Captures management frames (beacon,
 * deauth, disassoc) and sends them over USB serial as JSON lines.
 *
 * Commands from the Raspberry Pi:
 *   HOP    -> hop through channels 1-13
 *   CH <n> -> stay on channel n
 */
#include <WiFi.h>
#include <esp_wifi.h>

const uint8_t MAX_CHANNEL = 13;
const uint32_t HOP_MS = 250;
const uint32_t HELLO_MS = 3000;
const uint32_t AP_REPEAT_MS = 5000;  // Report the same network at most every 5 s

struct ApInfo {
  uint8_t bssid[6];
  uint8_t ssid[32];
  uint8_t ssidLen;
  uint8_t channel;
  int8_t rssi;
  uint8_t enc;  // 0 open, 1 WEP, 2 WPA, 3 WPA2/WPA3
};

struct KickInfo {
  uint8_t bssid[6];
  uint8_t dst[6];
  uint8_t channel;
  int8_t rssi;
  bool disassoc;
  uint16_t count;
};

struct ApSeen {
  uint8_t bssid[6];
  uint32_t ssidHash;
  uint8_t enc;
  uint32_t at;
  bool used;
};

const char *ENC_NAMES[] = {"open", "wep", "wpa", "wpa2+"};

QueueHandle_t apQueue;
QueueHandle_t kickQueue;  // Separate queue: heavy beacon traffic must not hide an attack
volatile uint32_t dropped = 0;

ApSeen seen[128];
uint8_t seenNext = 0;
KickInfo kicks[16];
uint8_t kickCount = 0;

bool hopping = true;
uint8_t channel = 1;
uint32_t lastHop = 0, lastHello = 0, lastFlush = 0;
char cmd[16];
uint8_t cmdLen = 0;

// Runs in the WiFi task: keep it short, do not use Serial here.
void onPacket(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
  const uint8_t *p = pkt->payload;
  int len = (int)pkt->rx_ctrl.sig_len - 4;  // The last 4 bytes are the FCS
  if (len < 24) return;

  if (p[0] == 0xC0 || p[0] == 0xA0) {
    KickInfo k = {};
    memcpy(k.dst, p + 4, 6);
    memcpy(k.bssid, p + 16, 6);
    k.channel = pkt->rx_ctrl.channel;
    k.rssi = pkt->rx_ctrl.rssi;
    k.disassoc = p[0] == 0xA0;
    k.count = 1;
    if (xQueueSend(kickQueue, &k, 0) != pdTRUE) dropped = dropped + 1;
    return;
  }

  if (p[0] != 0x80 || len < 36) return;
  ApInfo a = {};
  memcpy(a.bssid, p + 16, 6);
  a.channel = pkt->rx_ctrl.channel;
  a.rssi = pkt->rx_ctrl.rssi;
  a.enc = (p[34] & 0x10) ? 1 : 0;

  // Tagged fields: [id][length][data]. Lengths are untrusted, bound them.
  int i = 36;
  while (i + 2 <= len) {
    uint8_t id = p[i], n = p[i + 1];
    const uint8_t *d = p + i + 2;
    if (i + 2 + n > len) break;
    if (id == 0 && n <= 32) {
      memcpy(a.ssid, d, n);
      a.ssidLen = n;
    } else if (id == 3 && n == 1) {
      a.channel = d[0];  // The real channel, even if it leaked in from a neighbouring one
    } else if (id == 48) {
      a.enc = 3;
    } else if (id == 221 && n >= 4 && a.enc < 2 &&
               d[0] == 0x00 && d[1] == 0x50 && d[2] == 0xF2 && d[3] == 0x01) {
      a.enc = 2;
    }
    i += 2 + n;
  }
  if (xQueueSend(apQueue, &a, 0) != pdTRUE) dropped = dropped + 1;
}

uint32_t hashSsid(const ApInfo &a) {
  uint32_t h = 2166136261u;
  for (uint8_t i = 0; i < a.ssidLen; i++) h = (h ^ a.ssid[i]) * 16777619u;
  return h;
}

bool shouldReport(const ApInfo &a) {
  uint32_t now = millis(), h = hashSsid(a);
  for (ApSeen &s : seen) {
    if (s.used && s.ssidHash == h && s.enc == a.enc && !memcmp(s.bssid, a.bssid, 6)) {
      if (now - s.at < AP_REPEAT_MS) return false;
      s.at = now;
      return true;
    }
  }
  ApSeen &s = seen[seenNext];
  seenNext = (seenNext + 1) % 128;
  memcpy(s.bssid, a.bssid, 6);
  s.ssidHash = h;
  s.enc = a.enc;
  s.at = now;
  s.used = true;
  return true;
}

void macStr(const uint8_t *m, char *out) {
  sprintf(out, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

void sendAp(const ApInfo &a) {
  char mac[18], hex[65] = "";
  macStr(a.bssid, mac);
  // Send the SSID as hex: quotes or newlines in a name cannot break the JSON
  for (uint8_t i = 0; i < a.ssidLen; i++) sprintf(hex + i * 2, "%02x", a.ssid[i]);
  Serial.printf("{\"t\":\"ap\",\"b\":\"%s\",\"s\":\"%s\",\"c\":%u,\"r\":%d,\"e\":\"%s\"}\n",
                mac, hex, a.channel, a.rssi, ENC_NAMES[a.enc]);
}

void flushKicks() {
  for (uint8_t i = 0; i < kickCount; i++) {
    char b[18], d[18];
    macStr(kicks[i].bssid, b);
    macStr(kicks[i].dst, d);
    Serial.printf("{\"t\":\"kick\",\"k\":\"%s\",\"b\":\"%s\",\"d\":\"%s\",\"n\":%u,\"c\":%u,\"r\":%d}\n",
                  kicks[i].disassoc ? "disassoc" : "deauth", b, d,
                  kicks[i].count, kicks[i].channel, kicks[i].rssi);
  }
  kickCount = 0;
}

void addKick(const KickInfo &k) {
  for (uint8_t i = 0; i < kickCount; i++) {
    KickInfo &e = kicks[i];
    if (e.disassoc == k.disassoc && !memcmp(e.bssid, k.bssid, 6) && !memcmp(e.dst, k.dst, 6)) {
      if (e.count < 65535) e.count++;
      e.rssi = k.rssi;
      return;
    }
  }
  if (kickCount == 16) flushKicks();
  kicks[kickCount++] = k;
}

void handleCommand() {
  if (!strcmp(cmd, "HOP")) {
    hopping = true;
  } else if (!strncmp(cmd, "CH ", 3)) {
    int c = atoi(cmd + 3);
    if (c >= 1 && c <= MAX_CHANNEL) {
      hopping = false;
      channel = c;
      esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
    }
  }
}

void setup() {
  Serial.begin(115200);
  apQueue = xQueueCreate(48, sizeof(ApInfo));
  kickQueue = xQueueCreate(128, sizeof(KickInfo));

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  wifi_country_t country = {};
  memcpy(country.cc, "TR", 3);
  country.schan = 1;
  country.nchan = MAX_CHANNEL;
  country.policy = WIFI_COUNTRY_POLICY_MANUAL;
  esp_wifi_set_country(&country);

  wifi_promiscuous_filter_t filter = {};
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(onPacket);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
}

void loop() {
  uint32_t now = millis();

  KickInfo k;
  while (xQueueReceive(kickQueue, &k, 0) == pdTRUE) addKick(k);
  ApInfo a;
  if (xQueueReceive(apQueue, &a, 0) == pdTRUE && shouldReport(a)) sendAp(a);

  if (now - lastFlush >= 1000) {
    lastFlush = now;
    flushKicks();
  }
  if (now - lastHello >= HELLO_MS) {
    lastHello = now;
    Serial.printf("{\"t\":\"hello\",\"dev\":\"sensor\",\"chip\":\"%s\",\"c\":%u,\"hop\":%s,\"drop\":%lu}\n",
                  ESP.getChipModel(), channel, hopping ? "true" : "false", (unsigned long)dropped);
  }
  if (hopping && now - lastHop >= HOP_MS) {
    lastHop = now;
    channel = channel % MAX_CHANNEL + 1;
    esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
  }

  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n') {
      cmd[cmdLen] = 0;
      handleCommand();
      cmdLen = 0;
    } else if (c != '\r' && cmdLen < sizeof(cmd) - 1) {
      cmd[cmdLen++] = c;
    }
  }
  delay(1);
}
