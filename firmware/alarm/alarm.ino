/*
 * WiFi Sentinel - alarm unit (Arduino Uno/Nano/Mega)
 *
 * Commands from the Pi: L0 safe, L1 suspicious, L2 attack
 * If the Pi is silent for 10 s, the yellow LED blinks slowly.
 * Even with no parts attached, the on-board LED (13) blinks during an alarm.
 */
const uint8_t PIN_GREEN = 4;
const uint8_t PIN_YELLOW = 5;
const uint8_t PIN_RED = 6;
const uint8_t PIN_BUZZER = 8;
const uint8_t PIN_BUTTON = 7;  // Other end to GND: press to mute this alarm

uint8_t level = 0;
bool muted = false;
bool everHeard = false;
char prev = 0;
unsigned long lastCmd = 0, lastHello = 0;

void setup() {
  Serial.begin(115200);
  pinMode(PIN_GREEN, OUTPUT);
  pinMode(PIN_YELLOW, OUTPUT);
  pinMode(PIN_RED, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  pinMode(LED_BUILTIN, OUTPUT);
  pinMode(PIN_BUTTON, INPUT_PULLUP);
}

void loop() {
  unsigned long now = millis();

  while (Serial.available()) {
    char c = Serial.read();
    if (prev == 'L' && c >= '0' && c <= '2') {
      level = c - '0';
      if (level < 2) muted = false;  // Sound again on the next attack
      lastCmd = now;
      everHeard = true;
    }
    prev = c;
  }

  if (now - lastHello >= 3000) {
    lastHello = now;
    Serial.println(F("{\"t\":\"hello\",\"dev\":\"alarm\"}"));
  }
  if (level == 2 && digitalRead(PIN_BUTTON) == LOW) muted = true;

  bool online = everHeard && now - lastCmd < 10000;
  bool fast = (now / 200) % 2;
  bool slow = (now / 1000) % 2;

  digitalWrite(PIN_GREEN, online && level == 0);
  digitalWrite(PIN_YELLOW, online ? level == 1 : slow);
  digitalWrite(PIN_RED, online && level == 2 && fast);
  digitalWrite(LED_BUILTIN, online && level > 0 && (level == 2 ? fast : slow));

  if (online && level == 2 && !muted) tone(PIN_BUZZER, fast ? 2000 : 1400);
  else noTone(PIN_BUZZER);
}
