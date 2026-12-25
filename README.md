![WiFi Nöbetçi: karanlık bir masada Raspberry Pi ve üç mikrodenetleyici kart](docs/kapak.jpg)

# WiFi Nöbetçi

Raspberry Pi, ESP32, ESP32-C3 ve Arduino ile çalışan mini siber güvenlik istasyonu.
Havadaki WiFi yönetim paketlerini dinler, saldırı belirtisi görünce web panelinde ve LED/buzzer ile uyarır.

**Yalnızca dinler.** Paket göndermez, saldırı yapmaz, internet trafiğinin içeriğini okumaz.

> **Durum: aktif geliştiriliyor.** Tespit motoru ve web paneli simülasyonda çalışıyor. Gerçek kartlarla deneme sırada.

[Kartsız dene](#kartsız-dene) · [Kurulum](#kurulum) · [Sınırlar](#sınırlar)

![Gece şehir üzerinde WiFi sinyalleri, biri kırmızı](docs/sehir.jpg)

## Neleri yakalar?

| Olay | Nasıl anlar? | Seviye |
|---|---|---|
| Deauth saldırısı | 10 saniyede 10+ "bağlantıyı kes" paketi | Senin ağınsa kırmızı, değilse sarı |
| Sahte ağ (evil twin) | Ağ adını, tanınmayan bir cihaz yayınlıyor | Kırmızı |
| Şifresiz kopya ağ | Ağının hem şifreli hem şifresiz hâli yayında | Kırmızı |
| Sahte ağ yağmuru | 10 saniyede 30+ yeni ağ | Sarı |

## Sistem

![Kartlar arasındaki bağlantı şeması](docs/sistem.svg)

Kartlar USB ile bağlanır; Pi hangisinin ne olduğunu kendisi bulur. Tek ESP ile veya Arduino olmadan da çalışır.
Tam boy bir Raspberry Pi (Linux çalıştıran) gerekir; Pico olmaz. Pi yerine bilgisayar da kullanılabilir.

## Kartsız dene

```
cd pi
python3 main.py --sim
```

Windows'ta `py main.py --sim`. Sonra <http://localhost:8080> adresini aç. İlk sahte saldırı 10 saniye sonra başlar.

![Web paneli, simülasyon verisiyle](docs/panel.png)

## Kurulum

### 1. ESP32 ve ESP32-C3
1. Arduino IDE > Tercihler > ek kart adresi: `https://espressif.github.io/arduino-esp32/package_esp32_index.json`
2. Kart yöneticisinden **esp32** (Espressif) paketini kur.
3. `firmware/sensor/sensor.ino` dosyasını iki karta da yükle.
4. ESP32-C3'te USB doğrudan çipe bağlıysa (çoğu mini kart) yüklemeden önce **USB CDC On Boot: Enabled** seç.

### 2. Arduino
`firmware/alarm/alarm.ino` dosyasını yükle. Parçalar isteğe bağlıdır; hiçbiri yoksa kartın kendi LED'i alarm verir.

| Pin | Parça |
|---|---|
| 4 | Yeşil LED + 220 Ω direnç > GND |
| 5 | Sarı LED + 220 Ω direnç > GND |
| 6 | Kırmızı LED + 220 Ω direnç > GND |
| 8 | Pasif buzzer > GND |
| 7 | Buton > GND (alarmı susturur) |

### 3. Raspberry Pi
```
cd pi
sudo apt install python3-serial
cp config.example.json config.json
nano config.json            # my_ssid: kendi ağının adı
python3 main.py --learn     # kendi modemini tanıt
python3 main.py
```
Panel: `http://<pi-adresi>:8080`. "Permission denied" görürsen: `sudo usermod -aG dialout $USER`, sonra oturumu kapatıp aç.

Panelin şifresi yoktur, aynı ağdaki herkes görebilir. Yalnızca Pi'den açılsın istersen config'e `"http_host": "127.0.0.1"` ekle.

## Sınırlar
- ESP32 ve C3 yalnızca **2.4 GHz** dinler; 5 GHz saldırılarını görmez.
- Gezen sensör her an tek kanaldadır, kısa saldırıları kaçırabilir. C3 bu yüzden senin kanalında sabit bekler.
- Hem adını hem BSSID'ini hem şifreleme türünü kopyalayan sahte ağı ayırt edemez.
- `--learn` sırasında yayında olan sahte ağ güvenilir sanılabilir; listeyi modemin etiketiyle karşılaştır.
- Eşikler başlangıç değeridir; kalabalık yerlerde `config.json` ile ayarlamak gerekebilir.

## Test
```
cd pi && python3 -m unittest -v
```

---

Kapak ve şehir görselleri yapay zekâ ile üretildi. Panel görüntüsü programın kendisinden, simülasyon modunda alındı.
