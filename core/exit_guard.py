"""Çıkış Muhafızı — pencere kapandığında sürecin gerçekten sonlanmasını sağlar.

SORUN: Pencere kapatıldığında pywebview bazı durumlarda geri dönmüyor ve
Python süreci arka planda yaşamaya devam ediyor (ölçülen bir örnek: bir
saatten uzun). Kullanıcı uygulamayı kapattığını sanıp yeniden açtığında iki
kopya aynı anda çalışıyor; yeni kopya ağır açılıyor ve ilk tarama sırasında
"Yanıt vermiyor" hatası alınıyor.

pywebview'ın closing/closed olayları bu durumda güvenilir tetiklenmediği
için pencerenin varlığını doğrudan Windows'a soruyoruz.

NOT: Bu, teşhis aracı olan core/watchdog.py'den farklı olarak KALICI bir
düzeltmedir; sorun çözüldüğünde kaldırılmamalıdır.
"""

import ctypes
import ctypes.wintypes as wt
import os
import threading
import time

_user32 = ctypes.windll.user32
_user32.IsWindow.argtypes = [wt.HWND]
_user32.IsWindow.restype = wt.BOOL
_user32.GetWindowTextLengthW.argtypes = [wt.HWND]
_user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]

# Pencere kaybolduktan sonra düzgün kapanışa tanınan süre
NEZAKET_SURESI = 6.0


def _kendi_penceremizi_bul(baslik_parcasi):
    """Bu sürece ait, başlığında verilen metni içeren pencereyi döndürür"""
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


def start_exit_guard(baslik_parcasi="SyberScan", on_close=None, kapaniyor_mu=None):
    """Pencere yok olduğunda süreci kesin olarak sonlandıran muhafızı başlatır.

    on_close     : pencere kapandığı anda çağrılacak isteğe bağlı geri çağırma
                   (tarama thread'lerine durma işareti göndermek için).
    kapaniyor_mu : kapanışın başladığını bildiren isteğe bağlı yüklem. Tarama
                   sürerken pencerenin fiilen yok olması uzun sürebildiği için
                   bu ikinci tetikleyici geri sayımı erken başlatır.
    """

    def muhafiz():
        # Pencerenin oluşmasını bekle
        hwnd = None
        for _ in range(120):
            hwnd = _kendi_penceremizi_bul(baslik_parcasi)
            if hwnd:
                break
            time.sleep(0.5)
        if not hwnd:
            return  # Pencere hiç bulunamadıysa müdahale etme

        # Pencere yok olana YA DA kapanış başlayana kadar bekle
        while _user32.IsWindow(hwnd):
            if kapaniyor_mu is not None:
                try:
                    if kapaniyor_mu():
                        break
                except Exception:
                    pass
            time.sleep(0.5)

        if on_close:
            try:
                on_close()
            except Exception:
                pass

        # Düzgün kapanışa şans tanı; süreç kendiliğinden biterse buraya
        # zaten hiç ulaşılmaz.
        time.sleep(NEZAKET_SURESI)

        # Tarama sonuçları veri tabanına anında yazıldığı için bekleyen veri
        # yoktur; süreci kesin olarak sonlandırmak güvenlidir.
        os._exit(0)

    threading.Thread(target=muhafiz, daemon=True, name="cikis-muhafizi").start()
