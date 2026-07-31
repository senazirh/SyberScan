import os
import json
import threading
import time
from datetime import datetime
from queue import Queue
import webview
import logging

# Logları susturuyoruz
logging.getLogger('pywebview').setLevel(logging.CRITICAL)

# Çekirdek tarama motoru, raporlama ve veri tabanı modülleri
from core.scanner import (
    estimate_os, get_service_banner, get_severity, resolve_target,
    banner_kanit_mi, detect_wildcard_responder,
    BANNER_NONE, PORT_DB, CRITICAL_PORTS,
)
from reports.pdf_generator import generate_pdf_report
from core.db_manager import (
    init_db, add_scan_to_db, add_findings_to_db, get_all_scans,
    get_scan_by_id, get_scan_findings, get_previous_scan,
)
from core.comparison import (
    compare_findings, summarize, risk_direction, ports_to_ranges, ranges_to_ports,
)

def _ortak_portlar(onceki_kayit, simdiki_portlar, onceki_bulgular=None):
    """İki taramada da BAKILMIŞ olan portları döndürür.

    Karşılaştırmanın yalnızca bu portlar üzerinden yapılması şart: aksi halde
    port listesi genişletildiğinde daha önce hiç bakılmamış portlar "yeni
    açıldı" gibi görünüp yanlış alarm üretir.

    Eski kayıtlarda hangi portlara bakıldığı saklanmıyordu. O durumda yalnızca
    önceki taramada AÇIK bulunan portlarla kıyaslıyoruz — bunların taranmış
    olduğu kesindir. Bunun bedeli, o kayıtlar için "yeni açılan port"
    tespitinin yapılamamasıdır; yanlış alarm üretmekten iyidir.
    """
    onceki_metin = (onceki_kayit or {}).get('scanned_ports')

    if not onceki_metin:
        return {
            int(f['port']) for f in (onceki_bulgular or [])
            if f.get('port') is not None
        }

    onceki_set = ranges_to_ports(onceki_metin)
    if not simdiki_portlar:
        return onceki_set
    return onceki_set & ranges_to_ports(simdiki_portlar)


class ApiBridge:
    def __init__(self):
        self.window = None
        self.open_ports_data = []
        self.detected_os = ""
        self.scan_time_str = ""
        self.duration_str = ""
        self.subnet_found = 0
        self.print_lock = threading.Lock()
        # Çalışan taramayı iptal etmek için ortak durdurma bayrağı
        self.stop_event = threading.Event()
        self.scan_stopped = False
        # Son taramanın önceki taramayla karşılaştırma sonucu (PDF'e de girer)
        self.last_comparison = None
        # Bellekte raporlanabilir bir tarama sonucu var mı? Uygulama yeni
        # açıldığında yoktur; bu bayrak olmadan üstteki PDF butonu boş
        # veriden "0 açık port" raporu üretiyordu.
        self.has_scan_data = False
        # Pencere kapandıktan sonra JS çağrısı yapmayı engeller
        self.window_closed = False
        # Hedef doğrulama / erişilebilirlik durumu
        self.gecersiz_hedef = False
        self.ping_yaniti = False
        # TCP bağlantısı kurulan ama servis varlığı KANITLANAMAYAN portlar.
        # Bunlar "açık" sayılmaz; ağdaki bir vekil/güvenlik cihazı olabilir.
        self.dogrulanmayan_portlar = []
        # Son taramada bakılan portların kompakt gösterimi ("80-82,443")
        self.son_taranan_portlar = ""

    def set_window(self, window):
        self.window = window

    def _js(self, code):
        """Tüm JS çağrılarını güvene alır.

        pywebview 6.x'te evaluate_js, tarayıcı tarafında bir JS hatası olursa
        JavascriptException fırlatır. Bu istisna arka plan thread'ini öldürdüğü
        için tarama yarıda kalır ve 'finishScan' hiç çağrılmaz. Burada yakalıyoruz.

        Ayrıca pencere kapandıysa hiç çağrı yapmıyoruz: kapanmış bir pencerede
        evaluate_js, pywebview içinde 20 saniyelik bir beklemeye giriyor ve
        uygulamanın kapanması dakikalarca uzayabiliyordu.
        """
        if self.window_closed:
            return None
        try:
            return self.window.evaluate_js(code)
        except Exception as e:
            print(f"[JS HATASI] {code[:80]} -> {e}")
            return None

    def _notify(self, title, message):
        """Kullanıcıya mesaj gösterir.

        pywebview 6.x'te Window.show_message() BULUNMUYOR; çağrılırsa
        AttributeError fırlatır ve uyarı sessizce kaybolur. Bu yüzden
        bildirimleri arayüzdeki modal üzerinden veriyoruz.
        """
        self._js(f"showAppMessage({json.dumps(title)}, {json.dumps(message)});")

    def py_report_freeze(self, gap_ms, context_json):
        """Sayfa kendi donmasını bildirdiğinde çağrılır (teşhis aracı).

        Arayüz tarafı toparladığı anda buraya haber verir; biz de o sırada
        Python tarafında ne olup bittiğini yığın izleriyle kaydederiz.
        """
        try:
            from core.watchdog import sayfa_donmasini_kaydet
            sayfa_donmasini_kaydet(gap_ms, context_json)
            print(f"[watchdog] SAYFA DONMASI: {gap_ms} ms — raporlandı")
        except Exception as e:
            print(f"[watchdog] Sayfa donması kaydedilemedi: {e}")

    def py_stop_scan(self):
        """Çalışan taramayı/ağ keşfini iptal eder"""
        self.stop_event.set()
        self._js("updateStatus('Tarama durduruluyor...');")

    def py_start_scan(self, target_ip, target_ports="", auto_discover=True):
        self.stop_event.clear()
        self.scan_stopped = False
        self.has_scan_data = False
        threading.Thread(
            target=self._run_scan_thread,
            args=(target_ip, target_ports, auto_discover),
            daemon=True,
        ).start()
   
    def py_start_subnet_scan(self, subnet_cidr):
        """Ağ keşfi işlemini arka plan thread'inde başlatır"""
        threading.Thread(target=self._run_subnet_scan_thread, args=(subnet_cidr,), daemon=True).start()

    def _run_subnet_scan_thread(self, subnet_cidr):
        """Ağ keşfini çalıştırır ve her koşulda arayüzü serbest bırakır"""
        self.subnet_found = 0
        try:
            self._do_subnet_scan(subnet_cidr)
        except Exception as e:
            import traceback
            traceback.print_exc()
            self._js(f"updateStatus({json.dumps('Ağ keşfi hatası: ' + str(e))});")
        finally:
            self._js(f"finishSubnetScan({self.subnet_found});")

    def _do_subnet_scan(self, subnet_cidr):
        import ipaddress
        from core.scanner import discover_network_worker

        # Keşif elle de otomatik de tetiklenebildiği için buton durumunu
        # ve ağ bloğu kutusunu her iki yolda da buradan güncelliyoruz.
        self._js("beginSubnetScan();")
        self._js(f"setSubnetInput({json.dumps(str(subnet_cidr).strip())});")
        self._js("clearAssetsTable();")
        self._js(f"updateStatus({json.dumps('Ağ Keşfi: ' + str(subnet_cidr).strip() + ' taranıyor...')});")

        try:
            net = ipaddress.ip_network(subnet_cidr.strip(), strict=False)
            hosts = [str(h) for h in net.hosts()]
        except Exception:
            self._js("updateStatus('Geçersiz CIDR Formatı!');")
            return

        if not hosts:
            return

        queue = Queue()
        for h in hosts:
            queue.put(h)

        lock = threading.Lock()

        # Bulunan cihazı anında HTML arayüzüne gönderen iç fonksiyon
        def on_device_found(ip, os_info, status):
            with lock:
                self.subnet_found += 1
                js_code = f"addAssetToTable({json.dumps(ip)}, {json.dumps(os_info)}, {json.dumps(status)});"
                self._js(js_code)

        def worker():
            while not queue.empty():
                if self.stop_event.is_set():
                    break
                try:
                    ip = queue.get_nowait()
                except Exception:
                    break

                try:
                    discover_network_worker(ip, on_device_found)
                except Exception:
                    pass
                finally:
                    queue.task_done()

        # Her host için ping_host sırayla birkaç port deniyor; bu yüzden tek
        # host ~2 sn sürebiliyor. Bir /24 bloğunun makul sürede bitmesi için
        # thread sayısını yükseltiyoruz (işlem tamamen G/Ç beklemeli).
        thread_count = min(120, len(hosts))
        threads = []
        for _ in range(thread_count):
            t = threading.Thread(target=worker, daemon=True)
            threads.append(t)
            t.start()

        # queue.join() yerine thread'leri bekliyoruz: bir worker beklenmedik
        # şekilde ölse bile burada sonsuza kadar takılıp kalmayız.
        for t in threads:
            t.join()

        if self.stop_event.is_set():
            self._js(f"updateStatus({json.dumps(f'Ağ keşfi durduruldu — {self.subnet_found} cihaz bulunmuştu')});")
        else:
            self._js(f"updateStatus({json.dumps(f'Ağ Keşfi Tamamlandı — {self.subnet_found} aktif cihaz bulundu')});")

    def _run_scan_thread(self, target_ip, target_ports="", auto_discover=True):
        """Taramayı çalıştırır ve NE OLURSA OLSUN arayüzü serbest bırakır.

        Beklenmedik bir hata çıksa bile 'finishScan' finally bloğunda çağrılır;
        böylece buton 'Taranıyor...' konumunda kilitli kalmaz.
        """
        self.duration_str = "0.00"
        self.gecersiz_hedef = False
        self.ping_yaniti = False
        self.dogrulanmayan_portlar = []
        try:
            self._do_scan(target_ip, target_ports)
        except Exception as e:
            import traceback
            traceback.print_exc()
            self._js(f"updateStatus({json.dumps('Tarama hatası: ' + str(e))});")
        finally:
            self._js(f"finishScan('{self.duration_str}', {len(self.open_ports_data)}, "
                     f"{json.dumps(self.has_scan_data)});")

        # Port taraması bittikten sonra, hedefin bulunduğu yerel ağdaki aktif
        # cihazları da otomatik olarak tespit et. Port sonuçları geciktirmemek
        # için keşif taramadan SONRA çalışır. Kullanıcı taramayı durdurduysa
        # keşif de başlatılmaz.
        if auto_discover and not self.stop_event.is_set() and not self.gecersiz_hedef:
            self._auto_discover(target_ip)

    def _auto_discover(self, target_ip):
        """Hedefin ağ bloğunu bulup varlık keşfini otomatik başlatır"""
        from core.scanner import derive_subnet

        subnet = derive_subnet(target_ip)
        if not subnet:
            self._js("updateStatus('Tarama Tamamlandı! (Hedef yerel ağda "
                     "olmadığı için ağ keşfi atlandı)');")
            return

        self._run_subnet_scan_thread(subnet)

    def _do_scan(self, target_ip, target_ports=""):
        self.open_ports_data.clear()
        self.scan_time_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Hedefi taramadan ÖNCE doğrula. Geçersiz bir adres eskiden tüm
        # portlarda sessizce başarısız oluyor ve tarama "açık port
        # bulunamadı" ile tamamlanıyordu; yani yazım hatası "temiz" bir
        # güvenlik raporu üretiyordu.
        cozulen_ip, hedef_hatasi = resolve_target(target_ip)
        if hedef_hatasi:
            self._js("updateStatus('Geçersiz hedef adresi');")
            self._notify("Hedef adresi geçersiz", hedef_hatasi)
            self.gecersiz_hedef = True
            return

        if cozulen_ip != str(target_ip).strip():
            self._js(f"updateStatus({json.dumps(f'{target_ip} -> {cozulen_ip} olarak çözümlendi')});")
        target_ip = cozulen_ip

        self._js("updateStatus('İşletim Sistemi Tahmin Ediliyor...');")
        self._js("clearPortsTable();")

        time.sleep(0.1)

        try:
            self.detected_os = estimate_os(target_ip)
        except Exception:
            self.detected_os = "Tespit Edilemedi"

        # Hedeften herhangi bir yanıt alabildik mi? Bu bilgi, taramanın
        # "temiz" mi yoksa "ulaşılamadı" mı olduğunu ayırt etmek için gerekli.
        self.ping_yaniti = self.detected_os != "Tespit Edilemedi"

        # Hedef, kapalı olması gereken portlara da yanıt veriyor mu? Veriyorsa
        # o taramanın hiçbir sonucuna güvenilemez; taramaya hiç başlamıyoruz.
        self._js("updateStatus('Hedef doğrulanıyor...');")
        wildcard, denenen, yanit_sayisi = detect_wildcard_responder(target_ip)
        if wildcard:
            self._js("updateStatus('Hedef her porta yanıt veriyor — sonuçlar güvenilmez');")
            self._notify(
                "Tarama güvenilir sonuç veremez",
                f"{target_ip} adresi, kapalı olması gereken rastgele portlara da "
                f"yanıt verdi ({yanit_sayisi}/{len(denenen)} deneme: {denenen}).\n\n"
                f"Bu, hedefin kendisinin ya da aradaki bir güvenlik cihazının "
                f"TÜM bağlantıları karşıladığı anlamına gelir. Böyle bir ortamda "
                f"her port 'açık' görünür ve tarama sonucu anlamsız olur.\n\n"
                f"Yanıltıcı bir rapor üretmemek için tarama durduruldu."
            )
            self.gecersiz_hedef = True
            return
            
        self._js(f"setOsInfo({json.dumps(self.detected_os)});")
        self._js("updateStatus('Portlar Hazırlanıyor...');")

        ports_to_scan = []
        target_ports = target_ports.strip()

        if target_ports:
            try:
                parts = target_ports.split(",")
                for part in parts:
                    part = part.strip()
                    if "-" in part:
                        start_p, end_p = map(int, part.split("-"))
                        start_p = max(1, min(65535, start_p))
                        end_p = max(1, min(65535, end_p))
                        if start_p <= end_p:
                            ports_to_scan.extend(range(start_p, end_p + 1))
                    else:
                        p_num = int(part)
                        if 1 <= p_num <= 65535:
                            ports_to_scan.append(p_num)
                
                ports_to_scan = sorted(list(set(ports_to_scan)))
            except Exception as e:
                print(f"Port çözümleme hatası: {e}.")
                ports_to_scan = CRITICAL_PORTS
        
        if not ports_to_scan:
            ports_to_scan = CRITICAL_PORTS

        self._js("updateStatus('Portlar Taranıyor...');")

        start_time = datetime.now()
        queue = Queue()
        for port in ports_to_scan:
            queue.put(port)

        total_ports = len(ports_to_scan)
        # Thread sayısı port adedine göre ölçeklenir. Sabit 15 thread ile
        # 1-65535 aralığı yarım saati aşıyordu; bu şekilde birkaç dakikaya iner.
        thread_count = min(200, max(15, total_ports // 10))
        thread_count = min(thread_count, total_ports)
        threads = []
        found_queue = Queue()

        for _ in range(thread_count):
            t = threading.Thread(target=self._custom_scan_worker, args=(target_ip, queue, found_queue))
            t.daemon = True
            threads.append(t)
            t.start()

        # evaluate_js'i SADECE bu thread çağırıyor; worker'lar artık UI'a hiç dokunmuyor
        while any(t.is_alive() for t in threads):
            self._drain_found_queue(found_queue)
            completed = total_ports - queue.qsize()
            percentage = int((completed / total_ports) * 100) if total_ports else 100
            self._js(f"updateProgress({percentage}, {len(self.open_ports_data)}, {total_ports});")
            time.sleep(0.15)

        for t in threads:
            t.join(timeout=5)

        self._drain_found_queue(found_queue)
        end_time = datetime.now()

        duration_seconds = (end_time - start_time).total_seconds()
        self.duration_str = f"{duration_seconds:.2f}"

        if self.stop_event.is_set():
            # Yarım kalan tarama veri tabanına YAZILMAZ. Yazılsaydı, taranmamış
            # portlar sonraki karşılaştırmada "kapanmış" gibi görünür ve
            # değişim raporu yanlış olurdu.
            self.scan_stopped = True
            self.has_scan_data = True
            taranan = total_ports - queue.qsize()
            self._js(f"updateProgress({int(taranan / total_ports * 100) if total_ports else 0}, "
                     f"{len(self.open_ports_data)}, {total_ports});")
            self._js(f"updateStatus({json.dumps(f'Tarama durduruldu — {total_ports} porttan {taranan} tanesi tarandı (kısmi sonuç, geçmişe kaydedilmedi)')});")
            return

        self._js(f"updateProgress(100, {len(self.open_ports_data)}, {total_ports});")

        # --- "Temiz" mi, yoksa "ulaşılamadı" mı? ---
        # Bu ikisi çok farklı sonuçlardır: birincisi hedefin güvenli olduğunu,
        # ikincisi hedefe hiç temas edilemediğini söyler. Ayırt edemezsek
        # kapalı/olmayan bir sistem için "temiz" rapor üretmiş oluruz.
        gercek_banner_var = any(
            (f.get("banner") or "") not in ("", "-", BANNER_NONE)
            for f in self.open_ports_data
        )
        ulasildi = self.ping_yaniti or gercek_banner_var

        if not self.open_ports_data and not ulasildi:
            self._js("updateStatus('Hedefe ulaşılamadı');")
            self._notify(
                "Hedefe ulaşılamadı",
                f"{target_ip} adresinden hiçbir yanıt alınamadı: ne ICMP (ping) "
                f"yanıtı, ne de açık bir port.\n\n"
                f"Bu sonuç hedefin GÜVENLİ olduğu anlamına GELMEZ; büyük "
                f"olasılıkla sistem kapalı, adres yanlış veya araya bir güvenlik "
                f"duvarı giriyor.\n\n"
                f"Yanıltıcı olmaması için bu tarama geçmişe kaydedilmedi."
            )
            return

        # TCP bağlantısı kurulan ama servis kanıtı bulunamayan portlar varsa
        # kullanıcıyı bilgilendir. Bunlar rapora "açık port" olarak GİRMEZ.
        if self.dogrulanmayan_portlar:
            liste = ", ".join(str(p) for p in sorted(self.dogrulanmayan_portlar)[:12])
            if len(self.dogrulanmayan_portlar) > 12:
                liste += " …"
            self._js(f"showUnverified({json.dumps(sorted(self.dogrulanmayan_portlar))});")
            self._notify(
                "Doğrulanamayan bağlantılar",
                f"Şu portlarda TCP bağlantısı kuruldu ancak hiçbir servis yanıtı "
                f"alınamadı: {liste}\n\n"
                f"Bunlar açık port olarak RAPORLANMADI. Sebebi büyük olasılıkla "
                f"ağınızdaki bir vekil sunucu veya güvenlik cihazının bağlantıları "
                f"hedef yerine kendisinin karşılaması.\n\n"
                f"(Ölçüm: bu ağda, ulaşılması imkânsız olan 192.0.2.1 adresinde "
                f"bile 80/tcp bağlantı kabul ediyor.)"
            )

        # Kalıcı veri tabanına kaydetme: künye + bulguların tamamı
        self.son_taranan_portlar = ports_to_ranges(ports_to_scan)
        scan_id = add_scan_to_db(
            self.scan_time_str, target_ip, len(self.open_ports_data),
            self.detected_os, self.duration_str,
            scanned_ports=self.son_taranan_portlar,
        )
        add_findings_to_db(scan_id, self.open_ports_data)

        # Önceki taramayla karşılaştır
        self._run_comparison(target_ip, scan_id)

        # Geçmiş tablosunu veri tabanından tazele; böylece yeni satır da
        # kendi scan_id'siyle gelir ve raporu yeniden üretilebilir olur.
        self.py_load_history()

        self.has_scan_data = True
        self._js("updateStatus('Tarama Tamamlandı!');")
        # finishScan çağrısı _run_scan_thread'in finally bloğunda yapılır.

    def _run_comparison(self, target_ip, scan_id):
        """Bu taramayı aynı hedefin önceki taramasıyla karşılaştırır"""
        self.last_comparison = None
        if not scan_id:
            return

        previous = get_previous_scan(target_ip, scan_id)
        if not previous:
            self._js("showComparison(null);")
            return

        onceki_bulgular = get_scan_findings(previous['id'])
        fark = compare_findings(
            onceki_bulgular, self.open_ports_data,
            ortak_portlar=_ortak_portlar(previous, self.son_taranan_portlar, onceki_bulgular))
        fark['previous_date'] = previous['scan_date']
        fark['summary'] = summarize(fark, previous['scan_date'])
        fark['direction'] = risk_direction(fark)

        self.last_comparison = fark
        self._js(f"showComparison({json.dumps(fark, ensure_ascii=False)});")

    def _drain_found_queue(self, found_queue):
        while True:
            try:
                port_data = found_queue.get_nowait()
            except Exception:
                break
            js_code = (
                f"addPortToTable({port_data['port']}, {json.dumps(port_data['service'])}, "
                f"{json.dumps(port_data['banner'])}, {json.dumps(port_data['desc'])}, "
                f"{json.dumps(port_data['vuln'])}, {json.dumps(port_data['solution'])}, "
                f"{json.dumps(port_data['severity'])});"
            )
            self._js(js_code)

    def _custom_scan_worker(self, target, queue, found_queue):
        import socket

        while not queue.empty():
            if self.stop_event.is_set():
                break
            try:
                port = queue.get_nowait()
            except Exception:
                break

            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.4)
                result = s.connect_ex((target, port))

                if result == 0:
                    real_banner = get_service_banner(target, port)

                    # TCP el sıkışmasının başarılı olması bir servisin VARLIĞINI
                    # kanıtlamaz: ağdaki şeffaf vekil sunucular ve güvenlik
                    # cihazları, hedef hiç var olmasa bile bağlantıyı kendileri
                    # karşılayabiliyor. Bu yüzden portu "açık" saymadan önce
                    # servisin protokol sorgumuza yanıt vermesini şart koşuyoruz.
                    if not banner_kanit_mi(real_banner):
                        with self.print_lock:
                            self.dogrulanmayan_portlar.append(port)
                        continue

                    port_info = PORT_DB.get(port, {
                        "service": "Bilinmeyen",
                        "desc": "Tanımlanamayan Servis",
                        "vuln": "Özel analiz gerektiriyor.",
                        "solution": "Servis yapılandırmasını inceleyin ve gereksizse portu kapatın."
                    })

                    port_data = {
                        "port": port,
                        "service": port_info["service"],
                        "desc": port_info["desc"],
                        "vuln": port_info["vuln"],
                        "solution": port_info.get("solution", "Gerekli güvenlik önlemlerini alın."),
                        "banner": real_banner,
                        # Önem derecesi tek kaynaktan (core/scanner.py) gelir;
                        # arayüz, PDF ve veri tabanı hep aynı değeri kullanır.
                        "severity": get_severity(port),
                    }

                    with self.print_lock:
                        self.open_ports_data.append(port_data)
                    found_queue.put(port_data)

            except Exception:
                pass
            finally:
                if s is not None:
                    s.close()
                queue.task_done()

    def py_generate_pdf(self, target_ip):
        # Bellekte tarama sonucu yokken rapor üretmek, gerçekte hiç taranmamış
        # bir sistem için "açık port bulunamadı" diyen yanıltıcı bir belge
        # oluşturur. Uygulama yeni açıldığında tam olarak bu oluyordu.
        if not self.has_scan_data:
            self._notify(
                "Rapor üretilemiyor",
                "Şu anda raporlanacak bir tarama sonucu yok.\n\n"
                "Önce bir tarama başlatın ya da İŞLEMLER sekmesinden geçmiş bir "
                "taramanın 'Detay' butonuna basarak sonuçlarını yükleyin."
            )
            return

        file_path = self.window.create_file_dialog(
            webview.SAVE_DIALOG, 
            directory=os.path.expanduser("~"), 
            save_filename="Sizma_Testi_Zafiyet_Raporu.pdf"
        )
        if not file_path:
            return
        if isinstance(file_path, list) or isinstance(file_path, tuple):
            file_path = file_path[0]

        success = generate_pdf_report(
            file_path, target_ip, self.detected_os, self.scan_time_str,
            f"{self.duration_str} saniye", self.open_ports_data,
            comparison=self.last_comparison,
            scan_status=("Kullanıcı tarafından durduruldu — KISMİ SONUÇ, "
                         "taranmamış portlar olabilir" if self.scan_stopped else None),
            unverified_ports=self.dogrulanmayan_portlar,
        )
        if success:
            self._notify("Başarılı", f"Sızma testi raporu başarıyla oluşturuldu:\n{file_path}")
        else:
            self._notify("Hata", "Rapor oluşturulurken bir hata meydana geldi.")

    def py_load_history(self):
        """Veri tabanındaki taramaları geçmiş tablosuna basar.

        Tüm satırlar tek bir JS çağrısında gönderilir; geçmiş her taramadan
        sonra tazelendiği için satır başına ayrı çağrı yapmak kayıt sayısı
        arttıkça yavaşlardı.
        """
        rows = [
            {
                "id": scan_id, "date": scan_date, "ip": target_ip,
                "count": port_count, "os": detected_os, "duration": duration,
                # Bulgu tablosu eklenmeden önceki taramalarda bulgu kaydı yok.
                # Arayüz bu bilgiyle "0 açık" gösteren yanıltıcı rapor üretmeyi
                # engelleyip kullanıcıya yeniden tarama seçeneği sunar.
                "hasDetails": bool(findings_count),
            }
            for scan_id, scan_date, target_ip, port_count, detected_os, duration, findings_count
            in get_all_scans()
        ]
        self._js(f"loadHistoryRows({json.dumps(rows, ensure_ascii=False)});")

    def _legacy_scan_message(self, scan):
        """Bulgusu kaydedilmemiş eski kayıtlar için açıklama metni"""
        return (
            f"Bu tarama ({scan['scan_date']}) bulgular kaydedilmeye başlanmadan önce "
            f"yapılmış. Kayıtta yalnızca '{scan['port_count']} açık port' özeti var; "
            f"hangi portlar olduğu saklanmamış.\n\n"
            f"Doğru bir rapor için {scan['target_ip']} adresini yeniden tarayın."
        )

    def py_show_scan_details(self, scan_id):
        """Geçmişteki bir taramanın bulgularını arayüze geri yükler"""
        scan = get_scan_by_id(scan_id)
        findings = get_scan_findings(scan_id)
        if not scan:
            return

        # Özette port var ama bulgu kaydı yoksa boş tablo göstermek yanıltıcı olur
        if scan['port_count'] and not findings:
            self._notify("Bulgu kaydı yok", self._legacy_scan_message(scan))
            return

        self._js("clearPortsTable();")
        self._js(f"setOsInfo({json.dumps(scan['detected_os'] or '-')});")
        for item in findings:
            self._js(
                f"addPortToTable({item['port']}, {json.dumps(item['service'] or '-')}, "
                f"{json.dumps(item['banner'] or '-')}, {json.dumps(item['desc'] or '-')}, "
                f"{json.dumps(item['vuln'] or '-')}, {json.dumps(item['solution'] or '-')}, "
                f"{json.dumps(item['severity'] or '')});"
            )

        # Bu taramayı "geçerli" hale getir ki PDF butonu da onu üretsin
        self.open_ports_data = findings
        self.detected_os = scan['detected_os'] or ''
        self.scan_time_str = scan['scan_date'] or ''
        self.duration_str = str(scan['duration'] or '0.00')
        self.scan_stopped = False
        self.has_scan_data = True

        # Geçmiş tarama da kendinden önceki taramayla karşılaştırılsın
        onceki = get_previous_scan(scan['target_ip'], scan_id)
        if onceki:
            _onceki_bulgular = get_scan_findings(onceki['id'])
            fark = compare_findings(
                _onceki_bulgular, findings,
                ortak_portlar=_ortak_portlar(onceki, scan.get('scanned_ports'), _onceki_bulgular))
            fark['previous_date'] = onceki['scan_date']
            fark['summary'] = summarize(fark, onceki['scan_date'])
            fark['direction'] = risk_direction(fark)
            self.last_comparison = fark
            self._js(f"showComparison({json.dumps(fark, ensure_ascii=False)});")
        else:
            self.last_comparison = None
            self._js("showComparison(null);")

        self._js(f"updateProgress(100, {len(findings)}, {max(len(findings), 1)});")
        self._js(f"updateStatus({json.dumps('Geçmiş tarama görüntüleniyor: ' + str(scan['target_ip']))});")
        self._js(f"setTargetIp({json.dumps(scan['target_ip'] or '')});")
        self._js("enablePdfButton();")
        self._js("switchTab('analiz-paneli');")

    def py_generate_pdf_from_history(self, scan_id):
        """Geçmiş bir taramanın PDF raporunu kayıtlı bulgulardan yeniden üretir"""
        scan = get_scan_by_id(scan_id)
        if not scan:
            self._notify("Hata", "Tarama kaydı bulunamadı.")
            return

        findings = get_scan_findings(scan_id)

        # "19 port açık" yazan bir kayıttan 0 bulgulu rapor üretmeyi reddet
        if scan['port_count'] and not findings:
            self._notify("Rapor üretilemiyor", self._legacy_scan_message(scan))
            return

        safe_ip = str(scan['target_ip'] or 'hedef').replace('.', '_').replace(':', '_')
        file_path = self.window.create_file_dialog(
            webview.SAVE_DIALOG,
            directory=os.path.expanduser("~"),
            save_filename=f"SyberScan_Rapor_{safe_ip}.pdf"
        )
        if not file_path:
            return
        if isinstance(file_path, (list, tuple)):
            file_path = file_path[0]

        # Geçmiş rapor da kendinden önceki taramayla karşılaştırılır
        onceki = get_previous_scan(scan['target_ip'], scan_id)
        karsilastirma = None
        if onceki:
            _onceki_bulgular = get_scan_findings(onceki['id'])
            karsilastirma = compare_findings(
                _onceki_bulgular, findings,
                ortak_portlar=_ortak_portlar(onceki, scan.get('scanned_ports'), _onceki_bulgular))
            karsilastirma['summary'] = summarize(karsilastirma, onceki['scan_date'])
            karsilastirma['direction'] = risk_direction(karsilastirma)

        success = generate_pdf_report(
            file_path, scan['target_ip'], scan['detected_os'], scan['scan_date'],
            f"{scan['duration']} saniye", findings, comparison=karsilastirma
        )
        if success:
            self._notify("Başarılı", f"Rapor oluşturuldu:\n{file_path}")
        else:
            self._notify("Hata", "Rapor oluşturulurken bir hata meydana geldi.")

# DİKKAT: Bağımsız fonksiyon sıfıra sıfır en soldan başlıyor!
def start_gui():
    """Uygulamayı başlatan ana GUI fonksiyonu"""
    init_db()
    api = ApiBridge()
    html_path = os.path.join(os.path.dirname(__file__), "..", "templates", "index.html")
    window = webview.create_window(
        title="SyberScan - Güvenlik Operasyonları Kontrol Paneli (SOC)",
        url=html_path,
        js_api=api,
        width=1200,
        height=800,
        resizable=True,
        # Üst şeritteki kontroller bu genişliğin altında sığmıyor; pencereyi
        # daha fazla daraltmaya izin vermeyerek PDF butonunun kaybolmasını
        # tamamen engelliyoruz.
        min_size=(900, 650)
    )
    api.set_window(window)

    # Pencere kapanırken çalışan tarama/keşif thread'lerini derhal durdur ve
    # sürecin gerçekten sonlanmasını garantiye al.
    #
    # Aksi halde pencere kapansa bile süreç arka planda yaşamaya devam
    # ediyordu (ölçülen bir örnek: bir saatten uzun). Uygulamayı kapatıp
    # yeniden açtığınızda eski süreç hâlâ ayakta olduğu için yeni kopya
    # ağır açılıyor ve ilk tarama sırasında "Yanıt vermiyor" alınıyordu.
    def _kapanirken():
        api.stop_event.set()
        api.window_closed = True

    window.events.closing += _kapanirken
    window.events.closed += _kapanirken

    # pywebview'ın kapanış olayları her durumda tetiklenmiyor; bu yüzden
    # pencerenin varlığını doğrudan Windows'a soran bir muhafız da
    # çalıştırıyoruz. Süreç arka planda asılı kalmıyor.
    from core.exit_guard import start_exit_guard
    start_exit_guard(
        "SyberScan",
        on_close=_kapanirken,
        kapaniyor_mu=lambda: api.window_closed,
    )

    # TEŞHİS ARACI: Arayüz donarsa o anki tüm thread yığınlarını
    # donma_raporu.txt dosyasına yazar. Sorun çözülünce bu iki satır silinebilir.
    from core.watchdog import start_watchdog
    start_watchdog("SyberScan")

    webview.start()