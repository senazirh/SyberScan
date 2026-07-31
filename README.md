# SyberScan

> Yerel ağdaki cihazları IP üzerinden keşfeden, servis tespiti, port taraması ve zafiyet tespiti yapan Python tabanlı bir ağ güvenlik aracı.

> ⚠️ **Not:** SyberScan henüz geliştirme aşamasındadır. Özellikler ve komut yapısı değişebilir.

## İçindekiler

- [Özellikler](#özellikler)
- [Gereksinimler](#gereksinimler)
- [Kurulum](#kurulum)
- [Kullanım](#kullanım)
- [Örnek Çıktı](#örnek-çıktı)
- [Yol Haritası](#yol-haritası)
- [Yasal Uyarı](#yasal-uyarı)
- [Katkıda Bulunma](#katkıda-bulunma)
- [Lisans](#lisans)

## Özellikler

- 🔍 **Cihaz Keşfi** — Yerel ağdaki aktif cihazları IP adresleri üzerinden tespit eder.
- 🛠️ **Servis Tespiti** — Açık portlarda çalışan servisleri belirler.
- 🚪 **Port Taraması** — Hedef cihazlardaki açık/kapalı portları tarar.
- 🛡️ **Zafiyet Tespiti** — Tespit edilen servis ve portlar üzerinden olası güvenlik açıklarını raporlar.

## Gereksinimler

- Python 3.8 veya üzeri
- Yerel ağa erişim
- (Bazı işlemler için) yönetici / root yetkisi gerekebilir

## Kurulum

Depoyu klonlayın:

```bash
git clone https://github.com/kullanici-adi/syberscan.git
cd syberscan
```

Gerekli bağımlılıkları yükleyin:

```bash
pip install -r requirements.txt
```

> Not: Henüz bir `requirements.txt` dosyanız yoksa, kullandığınız kütüphaneleri (ör. `scapy`, `python-nmap`, `socket`) bu dosyaya eklemeniz önerilir.

## Kullanım

Aracı çalıştırmak için (örnek):

```bash
python syberscan.py -t 192.168.1.0/24
```

> Not: Yukarıdaki komut örnektir. Kendi argüman yapınıza göre bu bölümü güncelleyin.

Örnek parametreler:

| Parametre | Açıklama |
|-----------|----------|
| `-t`, `--target` | Taranacak hedef IP veya IP aralığı |
| `-p`, `--ports` | Taranacak port aralığı (ör. `1-1000`) |
| `-o`, `--output` | Sonuçların kaydedileceği dosya |

## Örnek Çıktı

```
[*] Yerel ağ taranıyor: 192.168.1.0/24
[+] Aktif cihaz bulundu: 192.168.1.5
    ├─ Port 22   (açık)  → SSH
    ├─ Port 80   (açık)  → HTTP
    └─ Port 443  (açık)  → HTTPS
[!] Olası zafiyet: 192.168.1.5 üzerinde eski SSH sürümü tespit edildi.
```

## Yol Haritası

- [ ] Zafiyet veritabanı (CVE) entegrasyonu
- [ ] Tarama sonuçlarını dosyaya (JSON / HTML) aktarma
- [ ] Çok iş parçacıklı (multithreading) hızlı tarama
- [ ] Grafiksel arayüz (GUI) veya web paneli

## Yasal Uyarı

⚠️ SyberScan yalnızca **kendi ağınızda** veya **açıkça izin verilen sistemlerde** eğitim ve güvenlik testi amaçlı kullanılmalıdır. İzinsiz ağ taraması birçok ülkede yasa dışıdır. Bu aracın kötüye kullanımından doğacak sorumluluk tamamen kullanıcıya aittir.

## Katkıda Bulunma

Katkılarınızı bekliyorum! Hata bildirimleri ve öneriler için bir *issue* açabilir, geliştirmeler için *pull request* gönderebilirsiniz.

## Lisans

Bu proje MIT Lisansı ile lisanslanmıştır. Detaylar için `LICENSE` dosyasına bakınız.
