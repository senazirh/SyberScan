"""Donma Kayıt Mekanizması (Teşhis Aracı)

Arayüz penceresinin Windows mesaj döngüsünü düzenli olarak yoklar. Pencere
belirlenen süre boyunca yanıt vermezse, O ANDA çalışan BÜTÜN thread'lerin
yığın izlerini bir rapor dosyasına yazar.

Amaç: "Yanıt vermiyor" anında uygulamanın tam olarak nerede takıldığını
kaydetmek. Sentetik testlerde yeniden üretilemeyen donmalar için tek
güvenilir yöntem budur.

Kapatmak için: start_gui() içindeki start_watchdog() satırını silin.
"""

import ctypes
import ctypes.wintypes as wt
import os
import sys
import threading
import time
import traceback
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAPOR_DOSYASI = os.path.join(BASE_DIR, "donma_raporu.txt")
# Sürekli zaman çizelgesi: eşiğe takılmasa bile her saniye bir satır yazar.
# Donma anında dosyaya bakmaya gerek yok; sonradan boşluğu ararız.
GUNLUK_DOSYASI = os.path.join(BASE_DIR, "donma_gunlugu.txt")

# Windows API
_user32 = ctypes.windll.user32
_user32.IsHungAppWindow.argtypes = [wt.HWND]
_user32.IsHungAppWindow.restype = wt.BOOL
_user32.GetWindowTextLengthW.argtypes = [wt.HWND]
_user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
_user32.IsWindow.argtypes = [wt.HWND]
_user32.IsWindow.restype = wt.BOOL

SMTO_ABORTIFHUNG = 0x0002
WM_NULL = 0x0000

# Bu süreden uzun yanıt vermezse rapor yazılır (saniye)
ESIK_SANIYE = 2.0
# Aynı donma için tekrar tekrar yazmamak adına bekleme (saniye)
TEKRAR_BEKLEME = 20.0
# Uygulama açılışındaki geçici takılmaları yok saymak için bekleme (saniye)
BASLANGIC_TOLERANSI = 10.0


def _pencere_bul(baslik_parcasi):
    """Bu sürece ait, başlığında verilen metni içeren pencereyi bulur"""
    bulunan = []
    bizim_pid = os.getpid()

    @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def _geri_cagir(hwnd, _):
        pid = wt.DWORD()
        _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value != bizim_pid:
            return True
        uzunluk = _user32.GetWindowTextLengthW(hwnd)
        if uzunluk:
            tampon = ctypes.create_unicode_buffer(uzunluk + 1)
            _user32.GetWindowTextW(hwnd, tampon, uzunluk + 1)
            if baslik_parcasi in tampon.value:
                bulunan.append(hwnd)
        return True

    _user32.EnumWindows(_geri_cagir, 0)
    return bulunan[0] if bulunan else None


def _yigin_gruplarini_yaz(dosya):
    """Çalışan thread'lerin yığın izlerini gruplayarak rapora yazar.

    200 worker thread'in hepsini tek tek yazmak yerine aynı yerde bekleyenleri
    tek başlık altında topluyoruz.
    """
    thread_adlari = {t.ident: t.name for t in threading.enumerate()}
    gruplar = {}
    for thread_id, kare in sys._current_frames().items():
        iz = "".join(traceback.format_stack(kare))
        gruplar.setdefault(iz, []).append(thread_adlari.get(thread_id, f"id-{thread_id}"))

    for iz, adlar in sorted(gruplar.items(), key=lambda x: -len(x[1])):
        dosya.write(f"\n--- {len(adlar)} thread aynı yerde: {', '.join(adlar[:4])}"
                    f"{' ...' if len(adlar) > 4 else ''}\n")
        dosya.write(iz)


def _yigin_izlerini_yaz(dosya, gecikme, sebep):
    """Pencere mesaj döngüsü tıkandığında rapor yazar"""
    dosya.write(f"\n{'=' * 78}\n")
    dosya.write(f"PENCERE DONMASI — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    dosya.write(f"Tetikleyen: {sebep}\n")
    dosya.write(f"Mesaj yanıt süresi: {gecikme:.2f} saniye\n")
    dosya.write(f"Toplam thread sayısı: {threading.active_count()}\n")
    dosya.write(f"{'=' * 78}\n")
    _yigin_gruplarini_yaz(dosya)
    dosya.write(f"\n{'=' * 78}\n\n")


def sayfa_donmasini_kaydet(gecikme_ms, baglam_json=""):
    """Arayüz kendi donmasını bildirdiğinde kaydeder.

    WebView2 çizim süreci tıkandığında Windows pencereyi hâlâ sağlıklı görür,
    bu yüzden bu donma türünü yalnızca sayfanın kendisi fark edebilir.

    Sayfa yalnızca arka planda kaldıysa (ana thread bloklu değilse) bu bir
    donma değildir; yığın izi dökmeden sadece zaman çizelgesine not düşeriz.
    """
    arka_plan = False
    try:
        import json as _json
        arka_plan = bool(_json.loads(baglam_json or "{}").get("arkaPlanMi"))
    except Exception:
        pass

    if arka_plan:
        _gunluk_yaz(f"{datetime.now():%H:%M:%S}  |      --- |  --- |    --- | "
                    f"sayfa {int(gecikme_ms)} ms çizim yapmadı — ARKA PLANDAYDI "
                    f"(donma değil)")
        return True

    _gunluk_yaz(f"{datetime.now():%H:%M:%S}  |      --- |  --- |    --- | "
                f"<<< SAYFA DONMASI {int(gecikme_ms)} ms — ayrıntı: donma_raporu.txt")
    try:
        with open(RAPOR_DOSYASI, "a", encoding="utf-8") as dosya:
            dosya.write(f"\n{'=' * 78}\n")
            dosya.write(f"SAYFA DONMASI — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            dosya.write(f"Sayfa {int(gecikme_ms)} ms boyunca çizim yapamadı "
                        f"(bu sürede tıklamalar yanıtsız kalır).\n")
            if baglam_json:
                dosya.write(f"Arayüz durumu: {baglam_json}\n")
            dosya.write(f"Toplam thread sayısı: {threading.active_count()}\n")
            dosya.write(f"{'=' * 78}\n")
            _yigin_gruplarini_yaz(dosya)
            dosya.write(f"\n{'=' * 78}\n\n")
        return True
    except Exception as hata:
        print(f"[watchdog] Rapor yazılamadı: {hata}")
        return False


def _gunluk_yaz(satir):
    try:
        with open(GUNLUK_DOSYASI, "a", encoding="utf-8") as dosya:
            dosya.write(satir + "\n")
    except Exception:
        pass


def _pencere_basligi(hwnd):
    uzunluk = _user32.GetWindowTextLengthW(hwnd)
    tampon = ctypes.create_unicode_buffer(uzunluk + 1)
    _user32.GetWindowTextW(hwnd, tampon, uzunluk + 1)
    return tampon.value


def self_test():
    """İzleyicinin yazma yolunu sınar: rapor dosyası gerçekten oluşuyor mu?

    Kullanımı (proje klasöründe):  python -c "from core.watchdog import self_test; self_test()"
    """
    ok = sayfa_donmasini_kaydet(9999, '{"kaynak":"self_test - GERCEK DONMA DEGIL"}')
    if ok and os.path.exists(RAPOR_DOSYASI):
        boyut = os.path.getsize(RAPOR_DOSYASI)
        print(f"[watchdog] Self-test BASARILI. Rapor yazıldı ({boyut} bayt):")
        print(f"           {RAPOR_DOSYASI}")
        print("           Bu satırları silebilirsiniz; gerçek bir donma kaydı değil.")
    else:
        print(f"[watchdog] Self-test BASARISIZ — dosyaya yazılamıyor: {RAPOR_DOSYASI}")
    return ok


def start_watchdog(baslik_parcasi="SyberScan"):
    """Donma izleyicisini arka planda başlatır"""

    def izle():
        # Pencerenin oluşmasını bekle
        hwnd = None
        for _ in range(60):
            hwnd = _pencere_bul(baslik_parcasi)
            if hwnd:
                break
            time.sleep(0.5)
        if not hwnd:
            print("[watchdog] Pencere bulunamadı, izleme başlatılamadı.")
            return

        baslik = _pencere_basligi(hwnd)
        print(f"[watchdog] Aktif. İzlenen pencere: {baslik!r}")
        print(f"[watchdog] Sürekli günlük (her saniye bir satır): {GUNLUK_DOSYASI}")
        print(f"[watchdog] Donma anında ayrıntılı rapor: {RAPOR_DOSYASI}")
        print("[watchdog] NOT: Donma sırasında klasöre BAKMAYIN — uygulamadan")
        print("[watchdog]       çıkmak donmayı bitirir ve kanıtı bozar. Sadece")
        print("[watchdog]       bekleyin, günlük her şeyi kendisi kaydeder.")

        _gunluk_yaz(f"\n===== OTURUM BAŞLADI {datetime.now():%Y-%m-%d %H:%M:%S} "
                    f"— pencere: {baslik} =====")
        _gunluk_yaz("zaman     | yanit_ms | hung | thread | not")

        son_rapor = 0.0

        # Açılışta pencere ve WebView2 daha kuruluyor; bu geçici takılmalar
        # aradığımız hata değil. Gürültüyü rapora sokmamak için bekliyoruz.
        time.sleep(BASLANGIC_TOLERANSI)

        # Sayaç bekleme SONRASI başlatılmalı; yoksa ilk tur, tolerans süresini
        # "izleyici duraksadı" sanıp hatalı bir satır yazıyor.
        onceki_tik = time.time()

        while True:
            sonuc = wt.DWORD()
            baslangic = time.time()
            yanit = _user32.SendMessageTimeoutW(
                hwnd, WM_NULL, 0, 0, SMTO_ABORTIFHUNG,
                int(ESIK_SANIYE * 1000), ctypes.byref(sonuc)
            )
            gecikme = time.time() - baslangic

            # Pencere kapandıysa/geçersizse izlemeyi bitir
            if not _user32.IsWindow(hwnd):
                _gunluk_yaz(f"{datetime.now():%H:%M:%S}  | "
                            f"     --- |  --- |    --- | pencere kapandı, izleme bitti")
                return

            # --- Sürekli zaman çizelgesi ---
            # Bu döngünün kendi turları arasındaki gecikme de kaydedilir:
            # Python tarafı bloklandıysa burada BOŞLUK olarak görünür.
            hung = 1 if _user32.IsHungAppWindow(hwnd) else 0
            tur_araligi = time.time() - onceki_tik
            onceki_tik = time.time()
            not_metni = ""
            if tur_araligi > 2.0:
                not_metni = f"<<< İZLEYİCİ {tur_araligi:.1f} sn duraksadı (Python bloklandı?)"
            elif hung:
                not_metni = "<<< Windows 'Yanıt vermiyor' diyor"
            elif gecikme > 0.5:
                not_metni = "<<< pencere yavaş yanıt verdi"

            _gunluk_yaz(f"{datetime.now():%H:%M:%S}  | {gecikme * 1000:8.0f} | "
                        f"{hung:4} | {threading.active_count():6} | {not_metni}")

            # SendMessageTimeout ANINDA başarısız dönebilir (pencere henüz
            # hazır değil, tutamaç değişmiş vb.). Bunu donma sanmamak için
            # gerçekten süre dolmuş olmasını şart koşuyoruz.
            if yanit == 0 and gecikme >= ESIK_SANIYE * 0.8:
                sebep = f"mesaj döngüsü {ESIK_SANIYE:.0f} sn içinde yanıt vermedi"
            elif _user32.IsHungAppWindow(hwnd):
                sebep = "Windows pencereyi 'Yanıt vermiyor' olarak işaretledi"
            else:
                sebep = None

            if sebep and (time.time() - son_rapor) > TEKRAR_BEKLEME:
                son_rapor = time.time()
                try:
                    with open(RAPOR_DOSYASI, "a", encoding="utf-8") as dosya:
                        _yigin_izlerini_yaz(dosya, gecikme, sebep)
                    print(f"[watchdog] PENCERE DONMASI KAYDEDİLDİ ({sebep}) -> {RAPOR_DOSYASI}")
                except Exception as hata:
                    print(f"[watchdog] Rapor yazılamadı: {hata}")

            # Günlükte saniyede yaklaşık bir satır olsun
            kalan = 1.0 - (time.time() - baslangic)
            if kalan > 0:
                time.sleep(kalan)

    threading.Thread(target=izle, daemon=True, name="watchdog").start()
