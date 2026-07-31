import socket
import threading
import subprocess
import platform
import ipaddress
from queue import Queue

# Kritik Port Veritabanı
# Kritik Port Veritabanı (20 Port - Eksiksiz Risk ve Çözüm Haritası)
PORT_DB = {
    21: {
        "service": "FTP", 
        "desc": "Dosya Transferi", 
        "vuln": "Şifresiz veri iletimi. VSFTPD 2.3.4 arka kapı zafiyeti içerebilir.",
        "solution": "SFTP/FTPS protokollerine geçiş yapın ve anonim erişimi kapatın."
    },
    22: {
        "service": "SSH", 
        "desc": "Güvenli Kabuk", 
        "vuln": "Kaba kuvvet (brute-force) saldırılarına ve yetkisiz erişim denemelerine açık.",
        "solution": "Parola ile girişi kapatıp SSH anahtar doğrulaması ve Fail2ban kullanın."
    },
    23: {
        "service": "Telnet", 
        "desc": "Şifresiz Uzak Bağlantı", 
        "vuln": "Çok tehlikelidir. Tüm trafik şifresiz akar, ağ koklama ile şifreler çalınabilir.",
        "solution": "Telnet servisini tamamen kapatın ve yerine SSH kullanın."
    },
    25: {
        "service": "SMTP", 
        "desc": "E-Posta Gönderim", 
        "vuln": "Spam mail gönderimi veya kullanıcı adlarının ifşa edilmesi zafiyeti.",
        "solution": "Açık röle (open relay) özelliğini kapatın ve SMTP AUTH zorunluluğu getirin."
    },
    53: {
        "service": "DNS", 
        "desc": "Alan Adı Sistemi", 
        "vuln": "DNS önbellek zehirlenmesi veya amplifikasyon DDoS saldırılarına aracılık riski.",
        "solution": "DNSSEC yapılandırın ve dışa açık özyinelemeli (recursive) sorguları sınırlandırın."
    },
    80: {
        "service": "HTTP", 
        "desc": "Web Sunucusu (Apache)", 
        "vuln": "XSS, SQL Injection ve eski Apache versiyonlarında zafiyetler.",
        "solution": "SSL/TLS sertifikası yükleyerek trafiği HTTPS (Port 443) protokolüne yönlendirin."
    },
    111: {
        "service": "RPCBind", 
        "desc": "Portmap Servisi", 
        "vuln": "Sistem hakkında hassas bilgi sızdırma ve DDoS saldırılarına aracılık etme riski.",
        "solution": "Gerekli değilse servisi durdurun veya güvenlik duvarı üzerinden erişimi kısıtlayın."
    },
    139: {
        "service": "NetBIOS", 
        "desc": "Samba Paylaşımı", 
        "vuln": "Ağ üzerinden paylaşılan klasörlere sızma ve kimlik bilgisi toplama riski.",
        "solution": "İnternete açık ağ arayüzlerinde NetBIOS over TCP/IP özelliğini kapatın."
    },
    445: {
        "service": "Samba (SMB)", 
        "desc": "Samba Paylaşımı", 
        "vuln": "Kritik! EternalBlue ve SambaCry gibi uzaktan kod yürütme zafiyetleri barındırır.",
        "solution": "SMBv1 protokolünü tamamen devre dışı bırakın ve en son güvenlik yamalarını uygulayın."
    },
    512: {
        "service": "rexec", 
        "desc": "Uzak Komut Çalıştırma", 
        "vuln": "Güvenlik açıkları ve şifresiz kimlik doğrulama riskleri barındırır.",
        "solution": "Bu eski R-servisini kaldırın ve uzaktan komut için SSH kullanın."
    },
    513: {
        "service": "rlogin", 
        "desc": "Uzak Oturum Açma", 
        "vuln": "Güvenli olmayan şifresiz uzaktan oturum açma protokolü.",
        "solution": "Servisi tamamen devre dışı bırakın ve SSH erişimine yönlendirin."
    },
    514: {
        "service": "shell/syslog", 
        "desc": "Sistem Günlükleri", 
        "vuln": "Log verilerinin şifresiz iletimi veya uzaktan izinsiz komut yürütme.",
        "solution": "Log iletiminde Syslog-ng/RSyslog üzerinden TLS şifrelemesi kullanın."
    },
    1099: {
        "service": "RMI Registry", 
        "desc": "Java RMI", 
        "vuln": "Java deserialization açıkları üzerinden uzaktan kod çalıştırma riski.",
        "solution": "Java RMI servisini dış ağlara kapatın ve uygulama kütüphanelerini güncelleyin."
    },
    1524: {
        "service": "Ingreslock", 
        "desc": "Arka Kapı (Backdoor)", 
        "vuln": "Kritik! Doğrudan root yetkisiyle çalışan eski bir arka kapı zafiyetidir.",
        "solution": "Sistemde zararlı yazılım taraması yapın ve çalışan şüpheli süreçleri derhal sonlandırın."
    },
    2049: {
        "service": "NFS", 
        "desc": "Network File System", 
        "vuln": "Yanlış yapılandırılmış paylaşım izinleri ile uzak dosya sistemi erişimi.",
        "solution": "`/etc/exports` dosyasında `root_squash` seçeneğini etkinleştirin ve IP kısıtlaması koyun."
    },
    2121: {
        "service": "FTP-Proxy", 
        "desc": "Alternatif FTP", 
        "vuln": "Sürüm açıkları ve kaba kuvvet saldırısı riskleri.",
        "solution": "Varsayılan portları değiştirin veya SFTP kullanımına geçiş yapın."
    },
    3306: {
        "service": "MySQL", 
        "desc": "MySQL Veritabanı", 
        "vuln": "Varsayılan zayıf şifreler nedeniyle uzaktan veritabanı ele geçirme riski.",
        "solution": "MySQL'i sadece yerel sunucuya (`bind-address = 127.0.0.1`) bağlayın ve root parolasını güçlendirin."
    },
    5432: {
        "service": "PostgreSQL", 
        "desc": "PostgreSQL Veritabanı", 
        "vuln": "Konfigürasyon hataları nedeniyle yetkisiz uzaktan erişim imkanı.",
        "solution": "`pg_hba.conf` dosyasından yalnızca izin verilen IP adreslerine bağlantı hakkı tanıyın."
    },
    5900: {
        "service": "VNC", 
        "desc": "Uzak Masaüstü", 
        "vuln": "Zayıf şifreleme veya şifresiz erişim açıkları ile masaüstü kontrolünün kaybedilmesi.",
        "solution": "VNC bağlantılarını SSH tünelleme üzerinden gerçekleştirin ve karmaşık şifre belirleyin."
    },
    8080: {
        "service": "HTTP-Proxy", 
        "desc": "Alternatif Web", 
        "vuln": "Eski Apache Tomcat açıkları ve varsayılan yönetici paneli erişimleri.",
        "solution": "Yönetici panellerinin (`/manager/html`) şifrelerini değiştirin ve IP erişim kuralı koyun."
    }
}

# ---------------------------------------------------------------------------
# Genişletilmiş Servis Veri Tabanı
#
# Yukarıdaki 20 port ilk sürümün çekirdek listesiydi. Aşağıdakiler sahada en
# sık karşılaşılan ve güvenlik açısından anlamlı servisleri ekler. Bu liste
# olmadan, bu portlarda bulunan servisler raporda "Tanımlanamayan Servis"
# olarak jenerik risk metniyle çıkıyordu.
# ---------------------------------------------------------------------------
PORT_DB.update({
    # --- Web ve uygulama sunucuları ---
    443: {
        "service": "HTTPS",
        "desc": "Şifreli Web Sunucusu",
        "vuln": "Eski TLS sürümleri (1.0/1.1), zayıf şifre paketleri veya süresi dolmuş sertifika kullanımı.",
        "solution": "TLS 1.2 ve üzerini zorunlu kılın, zayıf şifre paketlerini kapatın ve HSTS başlığını etkinleştirin."
    },
    8443: {
        "service": "HTTPS-Alt",
        "desc": "Alternatif Şifreli Web",
        "vuln": "Genellikle yönetim panelleri barındırır; varsayılan kimlik bilgileri ve zayıf TLS yapılandırması riski.",
        "solution": "Yönetim panelini internete kapatın, IP kısıtlaması koyun ve varsayılan parolaları değiştirin."
    },
    8000: {
        "service": "HTTP-Alt",
        "desc": "Alternatif Web Sunucusu",
        "vuln": "Sıklıkla geliştirme sunucusu olarak açık bırakılır; hata ayıklama çıktıları bilgi sızdırabilir.",
        "solution": "Üretim ortamında geliştirme sunucusu çalıştırmayın; gerekmiyorsa portu kapatın."
    },
    8081: {
        "service": "HTTP-Alt",
        "desc": "Alternatif Web / Yönetim",
        "vuln": "Nexus, Jenkins gibi araçların varsayılan portu; kimlik doğrulamasız erişim riski.",
        "solution": "Kimlik doğrulamayı zorunlu kılın ve erişimi kurum ağıyla sınırlayın."
    },
    8888: {
        "service": "HTTP-Alt",
        "desc": "Alternatif Web / Jupyter",
        "vuln": "Jupyter Notebook varsayılan portu; token'sız erişimde uzaktan kod çalıştırma imkânı verir.",
        "solution": "Jupyter için parola/token zorunlu kılın ve yalnızca yerel arayüze bağlayın."
    },
    3000: {
        "service": "Node.js / Grafana",
        "desc": "Uygulama veya İzleme Paneli",
        "vuln": "Grafana varsayılan admin/admin kimlik bilgileriyle gelir; eski sürümlerde dosya okuma açığı bulunur.",
        "solution": "Varsayılan yönetici parolasını değiştirin ve Grafana'yı güncel sürüme yükseltin."
    },
    5000: {
        "service": "Flask / UPnP",
        "desc": "Geliştirme Sunucusu",
        "vuln": "Hata ayıklama (debug) modu açık bırakılmış bir Flask sunucusu uzaktan kod çalıştırmaya izin verir.",
        "solution": "Üretimde debug modunu kapatın ve uygulamayı WSGI sunucusu arkasında çalıştırın."
    },
    9000: {
        "service": "SonarQube / PHP-FPM",
        "desc": "Uygulama Servisi",
        "vuln": "PHP-FPM dışa açıksa uzaktan kod çalıştırma; SonarQube'de varsayılan admin parolası riski.",
        "solution": "PHP-FPM'i yalnızca yerel arayüze bağlayın; SonarQube yönetici parolasını değiştirin."
    },
    8009: {
        "service": "AJP (Tomcat)",
        "desc": "Tomcat Bağlayıcı",
        "vuln": "Kritik! Ghostcat (CVE-2020-1938) açığı ile yapılandırma dosyaları okunabilir ve kod çalıştırılabilir.",
        "solution": "AJP bağlayıcısını kapatın veya secretRequired ayarını etkinleştirip erişimi kısıtlayın."
    },
    5601: {
        "service": "Kibana",
        "desc": "Elasticsearch Arayüzü",
        "vuln": "Kimlik doğrulamasız erişimde tüm günlük verisi görüntülenebilir; eski sürümlerde kod çalıştırma açığı var.",
        "solution": "X-Pack/OpenSearch kimlik doğrulamasını etkinleştirin ve erişimi kurum ağıyla sınırlayın."
    },

    # --- Veri tabanları ---
    1433: {
        "service": "MSSQL",
        "desc": "Microsoft SQL Server",
        "vuln": "Zayıf 'sa' parolası ve etkin xp_cmdshell yordamı ile sunucu üzerinde komut çalıştırılabilir.",
        "solution": "Güçlü parola belirleyin, xp_cmdshell'i devre dışı bırakın ve sunucuyu internete kapatın."
    },
    1521: {
        "service": "Oracle TNS",
        "desc": "Oracle Veritabanı Dinleyicisi",
        "vuln": "Varsayılan SID/kullanıcı hesapları ve TNS zehirlenmesi ile yetkisiz veritabanı erişimi.",
        "solution": "Dinleyiciye parola koyun, varsayılan hesapları kapatın ve güncel yamaları uygulayın."
    },
    6379: {
        "service": "Redis",
        "desc": "Bellek İçi Veri Deposu",
        "vuln": "Kritik! Redis varsayılan olarak KİMLİK DOĞRULAMASIZ gelir; saldırgan SSH anahtarı yazarak sunucuyu ele geçirebilir.",
        "solution": "requirepass ile parola belirleyin, protected-mode'u açın ve yalnızca 127.0.0.1'e bağlayın."
    },
    27017: {
        "service": "MongoDB",
        "desc": "Belge Veritabanı",
        "vuln": "Kritik! Kimlik doğrulaması kapalıysa tüm veri tabanı okunabilir, değiştirilebilir veya silinebilir.",
        "solution": "Kimlik doğrulamayı (--auth) etkinleştirin ve bind_ip ile erişimi sınırlayın."
    },
    5984: {
        "service": "CouchDB",
        "desc": "Belge Veritabanı",
        "vuln": "CVE-2017-12635 ile yetkisiz yönetici hesabı oluşturulabilir ve kod çalıştırılabilir.",
        "solution": "Güncel sürüme yükseltin, yönetici hesabı tanımlayın ve dışa açık bağlantıyı kapatın."
    },
    9042: {
        "service": "Cassandra",
        "desc": "Dağıtık Veritabanı",
        "vuln": "Varsayılan cassandra/cassandra kimlik bilgileri ve şifresiz istemci bağlantısı.",
        "solution": "Kimlik doğrulayıcıyı PasswordAuthenticator yapın ve istemci şifrelemesini açın."
    },
    11211: {
        "service": "Memcached",
        "desc": "Önbellek Servisi",
        "vuln": "Kritik! Kimlik doğrulaması yoktur; önbellekteki veriler okunabilir ve amplifikasyon DDoS'ta kullanılır.",
        "solution": "Yalnızca 127.0.0.1'e bağlayın, UDP'yi kapatın ve güvenlik duvarıyla erişimi engelleyin."
    },
    9200: {
        "service": "Elasticsearch",
        "desc": "Arama ve Analiz Motoru",
        "vuln": "Kritik! Varsayılan kurulumda kimlik doğrulaması yoktur; tüm indeksler okunabilir ve silinebilir.",
        "solution": "Güvenlik özelliklerini (xpack.security) etkinleştirin ve dışa açık erişimi kapatın."
    },
    9300: {
        "service": "Elasticsearch Düğüm",
        "desc": "Küme İçi İletişim",
        "vuln": "Kümeye yetkisiz düğüm eklenerek veri sızdırılabilir; eski sürümlerde deserialization açığı bulunur.",
        "solution": "Düğümler arası trafiği TLS ile şifreleyin ve portu yalnızca küme ağına açın."
    },

    # --- Dizin ve kimlik servisleri ---
    389: {
        "service": "LDAP",
        "desc": "Dizin Servisi",
        "vuln": "Şifresiz bind işlemi kimlik bilgilerini açığa çıkarır; anonim sorgu ile kullanıcı listesi toplanabilir.",
        "solution": "LDAPS (636) kullanın, anonim bind'ı kapatın ve sorgu yetkilerini sınırlandırın."
    },
    636: {
        "service": "LDAPS",
        "desc": "Şifreli Dizin Servisi",
        "vuln": "Zayıf TLS yapılandırması veya geçersiz sertifika kullanımı.",
        "solution": "Geçerli sertifika kullanın ve TLS 1.2 altındaki sürümleri kapatın."
    },
    88: {
        "service": "Kerberos",
        "desc": "Kimlik Doğrulama Servisi",
        "vuln": "AS-REP Roasting ve Kerberoasting saldırılarıyla hesap parolaları çevrimdışı kırılabilir.",
        "solution": "Ön kimlik doğrulamayı zorunlu kılın, servis hesaplarına uzun ve karmaşık parolalar verin."
    },
    3268: {
        "service": "Global Catalog",
        "desc": "Active Directory Kataloğu",
        "vuln": "Anonim veya düşük yetkili sorgularla tüm orman genelinde kullanıcı/grup bilgisi toplanabilir.",
        "solution": "Anonim erişimi kapatın ve dizin sorgularını yalnızca kurum ağıyla sınırlayın."
    },

    # --- E-posta servisleri ---
    110: {
        "service": "POP3",
        "desc": "E-Posta Alma (Şifresiz)",
        "vuln": "Kimlik bilgileri ve posta içeriği şifresiz iletilir; ağ dinlemeyle ele geçirilebilir.",
        "solution": "POP3S (995) kullanın veya STARTTLS'i zorunlu kılın."
    },
    143: {
        "service": "IMAP",
        "desc": "E-Posta Erişimi (Şifresiz)",
        "vuln": "Kimlik bilgileri şifresiz iletilir; posta kutusu içeriği ağ üzerinden okunabilir.",
        "solution": "IMAPS (993) kullanın veya STARTTLS'i zorunlu kılın."
    },
    465: {
        "service": "SMTPS",
        "desc": "Şifreli E-Posta Gönderimi",
        "vuln": "Açık röle yapılandırması spam gönderimine aracılık edebilir.",
        "solution": "Kimlik doğrulamayı zorunlu kılın ve açık röleyi kapatın."
    },
    587: {
        "service": "SMTP Submission",
        "desc": "İstemci E-Posta Gönderimi",
        "vuln": "Kimlik doğrulaması zayıfsa hesaplar spam gönderimi için kötüye kullanılabilir.",
        "solution": "STARTTLS ve SMTP AUTH'u zorunlu kılın, gönderim hız sınırı uygulayın."
    },
    993: {
        "service": "IMAPS",
        "desc": "Şifreli E-Posta Erişimi",
        "vuln": "Zayıf TLS yapılandırması; kaba kuvvet saldırılarına açık kimlik doğrulama.",
        "solution": "TLS 1.2+ kullanın ve başarısız giriş denemelerini sınırlandırın."
    },
    995: {
        "service": "POP3S",
        "desc": "Şifreli E-Posta Alma",
        "vuln": "Zayıf TLS yapılandırması; kaba kuvvet saldırılarına açık kimlik doğrulama.",
        "solution": "TLS 1.2+ kullanın ve başarısız giriş denemelerini sınırlandırın."
    },

    # --- Uzaktan yönetim ---
    3389: {
        "service": "RDP",
        "desc": "Uzak Masaüstü",
        "vuln": "Kritik! BlueKeep (CVE-2019-0708) gibi solucan yayılımına açık zafiyetler; NLA kapalıysa kaba kuvvet riski.",
        "solution": "Ağ Düzeyinde Kimlik Doğrulamayı (NLA) açın, güncel yamaları uygulayın ve VPN arkasına alın."
    },
    5985: {
        "service": "WinRM (HTTP)",
        "desc": "Windows Uzaktan Yönetim",
        "vuln": "Yönetim trafiği şifresiz taşınır; ele geçirilen kimlik bilgileriyle uzaktan komut çalıştırılabilir.",
        "solution": "HTTPS dinleyicisine (5986) geçin ve erişimi yönetim ağıyla sınırlayın."
    },
    5986: {
        "service": "WinRM (HTTPS)",
        "desc": "Şifreli Uzaktan Yönetim",
        "vuln": "Zayıf sertifika veya geniş erişim yetkisi tanımlanmış olabilir.",
        "solution": "Geçerli sertifika kullanın ve yalnızca yetkili yönetim istasyonlarına izin verin."
    },
    5901: {
        "service": "VNC (Ekran 1)",
        "desc": "Uzak Masaüstü",
        "vuln": "Zayıf veya hiç parola olmayan yapılandırmada masaüstü kontrolü tamamen ele geçirilebilir.",
        "solution": "Güçlü parola belirleyin ve VNC'yi SSH tüneli üzerinden kullanın."
    },
    623: {
        "service": "IPMI / BMC",
        "desc": "Donanım Yönetim Arayüzü",
        "vuln": "Kritik! Cipher Zero açığı ve parola özeti sızıntısı ile sunucu donanımı tamamen ele geçirilebilir.",
        "solution": "IPMI'yi ayrı bir yönetim ağına alın, cipher 0'ı kapatın ve üretici yamalarını uygulayın."
    },
    161: {
        "service": "SNMP",
        "desc": "Ağ Yönetim Protokolü",
        "vuln": "Varsayılan 'public' community dizesiyle cihaz yapılandırması, arayüzler ve kullanıcı bilgileri okunabilir.",
        "solution": "SNMPv3'e geçip kimlik doğrulama/şifreleme kullanın; varsayılan community dizelerini değiştirin."
    },

    # --- Dosya ve paylaşım ---
    20: {
        "service": "FTP-Data",
        "desc": "FTP Veri Kanalı",
        "vuln": "Aktarılan dosya içerikleri şifresiz taşınır.",
        "solution": "SFTP veya FTPS kullanın."
    },
    69: {
        "service": "TFTP",
        "desc": "Basit Dosya Transferi",
        "vuln": "Kritik! Kimlik doğrulaması YOKTUR; yapılandırma dosyaları okunabilir ve değiştirilebilir.",
        "solution": "TFTP'yi kapatın; zorunluysa yalnızca yönetim ağına açın ve dizin erişimini kısıtlayın."
    },
    873: {
        "service": "rsync",
        "desc": "Dosya Eşitleme",
        "vuln": "Anonim erişime açık modüllerde tüm dosya sistemi okunabilir veya yazılabilir.",
        "solution": "Modüllere kimlik doğrulama ekleyin, 'read only' yapın ve hosts allow ile IP kısıtlayın."
    },
    135: {
        "service": "MSRPC",
        "desc": "Windows RPC Uç Nokta Eşleyici",
        "vuln": "Sistem hakkında bilgi ifşası ve yanal hareket için kullanılan servislerin keşfi.",
        "solution": "İnternete açık arayüzlerde 135/tcp'yi güvenlik duvarıyla engelleyin."
    },
    137: {
        "service": "NetBIOS Ad Servisi",
        "desc": "Windows Ad Çözümleme",
        "vuln": "Bilgisayar adı, çalışma grubu ve oturum açmış kullanıcı bilgileri sızdırılabilir.",
        "solution": "NetBIOS over TCP/IP'yi kapatın ve dış arayüzlerde engelleyin."
    },
    138: {
        "service": "NetBIOS Datagram",
        "desc": "Windows Ağ Yayını",
        "vuln": "Ağ yayın trafiğiyle bilgi toplama ve isim zehirleme saldırılarına zemin hazırlar.",
        "solution": "NetBIOS'u kapatın; LLMNR/NBT-NS zehirlenmesine karşı grup ilkesi uygulayın."
    },

    # --- Konteyner ve orkestrasyon ---
    2375: {
        "service": "Docker API (Şifresiz)",
        "desc": "Konteyner Yönetim API'si",
        "vuln": "Kritik! Kimlik doğrulaması YOKTUR; API'ye erişen herkes ana makinede root yetkisiyle konteyner çalıştırabilir.",
        "solution": "2375'i derhal kapatın. Uzaktan erişim gerekiyorsa TLS'li 2376'yı istemci sertifikasıyla kullanın."
    },
    2376: {
        "service": "Docker API (TLS)",
        "desc": "Şifreli Konteyner API'si",
        "vuln": "İstemci sertifikası doğrulaması kapalıysa yetkisiz konteyner yönetimi mümkündür.",
        "solution": "Karşılıklı TLS (mTLS) zorunlu kılın ve erişimi yönetim ağıyla sınırlayın."
    },
    2379: {
        "service": "etcd İstemci",
        "desc": "Küme Yapılandırma Deposu",
        "vuln": "Kritik! Kimlik doğrulamasız erişimde Kubernetes sırları ve tüm küme yapılandırması okunabilir.",
        "solution": "İstemci sertifikası doğrulamasını açın ve etcd'yi yalnızca kontrol düzlemi ağına bağlayın."
    },
    2380: {
        "service": "etcd Eş İletişimi",
        "desc": "Küme Düğüm İletişimi",
        "vuln": "Şifrelenmemiş eş trafiği dinlenerek küme verisi ele geçirilebilir.",
        "solution": "Eşler arası TLS'i etkinleştirin ve portu yalnızca küme düğümlerine açın."
    },
    6443: {
        "service": "Kubernetes API",
        "desc": "Küme Yönetim Arayüzü",
        "vuln": "Anonim erişim veya aşırı geniş RBAC yetkileriyle küme tamamen ele geçirilebilir.",
        "solution": "Anonim kimlik doğrulamayı kapatın, RBAC'ı en az yetki ilkesine göre yapılandırın."
    },
    10250: {
        "service": "kubelet API",
        "desc": "Kubernetes Düğüm Arayüzü",
        "vuln": "Kritik! Kimlik doğrulaması kapalıysa düğümdeki tüm konteynerlerde komut çalıştırılabilir.",
        "solution": "Webhook kimlik doğrulama/yetkilendirmeyi açın ve anonim erişimi kapatın."
    },

    # --- Mesaj kuyrukları ---
    5672: {
        "service": "AMQP / RabbitMQ",
        "desc": "Mesaj Kuyruğu",
        "vuln": "Varsayılan guest/guest hesabıyla kuyruklara erişilebilir ve mesajlar okunabilir.",
        "solution": "Varsayılan hesabı silin, TLS kullanın ve erişimi uygulama sunucularıyla sınırlayın."
    },
    15672: {
        "service": "RabbitMQ Yönetim",
        "desc": "Kuyruk Yönetim Paneli",
        "vuln": "Varsayılan kimlik bilgileriyle tüm kuyruk altyapısı yönetilebilir.",
        "solution": "Yönetim panelini dışa kapatın ve güçlü kimlik bilgileri tanımlayın."
    },
    9092: {
        "service": "Apache Kafka",
        "desc": "Akış Platformu",
        "vuln": "Kimlik doğrulaması yapılandırılmamışsa tüm konulardaki veriler okunabilir ve yazılabilir.",
        "solution": "SASL kimlik doğrulaması ve TLS şifrelemesi etkinleştirin, ACL tanımlayın."
    },

    # --- Diğer riskli servisler ---
    4444: {
        "service": "Şüpheli / Metasploit",
        "desc": "Yaygın Arka Kapı Portu",
        "vuln": "Kritik! Metasploit'in varsayılan dinleyici portudur; açıksa aktif bir arka kapı göstergesi olabilir.",
        "solution": "Bu portu dinleyen süreci derhal inceleyin ve sistemde zararlı yazılım taraması yapın."
    },
    6000: {
        "service": "X11",
        "desc": "Grafik Arayüz Sunucusu",
        "vuln": "Kritik! Erişim denetimi kapalıysa ekran görüntüsü alınabilir ve klavye girişleri dinlenebilir.",
        "solution": "X11'i ağa açmayın; uzak grafik erişimi için SSH X11 yönlendirmesi kullanın."
    },
    9418: {
        "service": "Git Daemon",
        "desc": "Git Protokolü",
        "vuln": "Kimlik doğrulamasız protokoldür; depo içeriği ve geçmişi herkes tarafından okunabilir.",
        "solution": "Git erişimini SSH veya HTTPS üzerinden kimlik doğrulamalı olarak sağlayın."
    },
    1900: {
        "service": "SSDP / UPnP",
        "desc": "Cihaz Keşif Protokolü",
        "vuln": "Amplifikasyon DDoS saldırılarında kullanılır; UPnP ile güvenlik duvarı kuralları atlatılabilir.",
        "solution": "İnternete açık arayüzlerde UPnP'yi kapatın."
    },
    5060: {
        "service": "SIP",
        "desc": "IP Telefon Sinyalleşmesi",
        "vuln": "Dahili numara taraması ve zayıf parolalarla ücretli arama dolandırıcılığı (toll fraud) riski.",
        "solution": "Güçlü SIP parolaları kullanın, kayıt denemelerini sınırlandırın ve TLS/SRTP etkinleştirin."
    },
})

CRITICAL_PORTS = list(PORT_DB.keys())

# ---------------------------------------------------------------------------
# Önem Derecesi — TEK KAYNAK
#
# Bir portun önem derecesi yalnızca burada tanımlanır. Arayüz (index.html),
# PDF raporu ve veri tabanı hep bu haritayı kullanır; böylece ekranda "Kritik"
# görünen bir bulgu raporda "Yüksek" çıkamaz.
# ---------------------------------------------------------------------------
SEVERITY_ORDER = ['Kritik', 'Yüksek', 'Orta', 'Düşük']
DEFAULT_SEVERITY = 'Orta'

PORT_SEVERITY = {
    # Kritik: doğrudan uzaktan kod çalıştırma, arka kapı veya şifresiz oturum
    23: 'Kritik',    # Telnet - tüm trafik şifresiz
    445: 'Kritik',   # SMB - EternalBlue / SambaCry
    512: 'Kritik',   # rexec - şifresiz uzaktan komut
    513: 'Kritik',   # rlogin - şifresiz oturum açma
    1099: 'Kritik',  # Java RMI - deserialization RCE
    1524: 'Kritik',  # Ingreslock - bilinen arka kapı

    # Yüksek: kimlik bilgisi/veri ifşası veya yetkisiz erişim riski
    21: 'Yüksek',    # FTP
    111: 'Yüksek',   # RPCBind
    139: 'Yüksek',   # NetBIOS
    514: 'Yüksek',   # shell/syslog
    2049: 'Yüksek',  # NFS
    2121: 'Yüksek',  # Alternatif FTP
    3306: 'Yüksek',  # MySQL
    5432: 'Yüksek',  # PostgreSQL
    5900: 'Yüksek',  # VNC

    # Orta: yaygın ve genelde gerekli servisler
    22: 'Orta',      # SSH
    25: 'Orta',      # SMTP
    53: 'Orta',      # DNS
    80: 'Orta',      # HTTP
    8080: 'Orta',    # HTTP-Proxy

    # --- Genişletilmiş liste ---
    # Kritik: doğrudan sistem ele geçirme veya kimlik doğrulamasız tam erişim
    2375: 'Kritik',   # Docker API şifresiz - ana makinede root
    6379: 'Kritik',   # Redis - varsayılan kimlik doğrulaması yok
    27017: 'Kritik',  # MongoDB - kimlik doğrulaması kapalı olabilir
    11211: 'Kritik',  # Memcached - kimlik doğrulaması yok
    9200: 'Kritik',   # Elasticsearch - varsayılan kimlik doğrulaması yok
    623: 'Kritik',    # IPMI/BMC - donanım seviyesinde ele geçirme
    10250: 'Kritik',  # kubelet - konteynerlerde komut çalıştırma
    2379: 'Kritik',   # etcd - küme sırları
    69: 'Kritik',     # TFTP - kimlik doğrulaması yok
    6000: 'Kritik',   # X11 - ekran/klavye dinleme
    8009: 'Kritik',   # AJP - Ghostcat RCE
    4444: 'Kritik',   # Yaygın arka kapı portu
    3389: 'Kritik',   # RDP - BlueKeep sınıfı zafiyetler

    # Yüksek: kimlik bilgisi/veri ifşası veya yetkisiz erişim
    1433: 'Yüksek',   # MSSQL
    1521: 'Yüksek',   # Oracle
    5984: 'Yüksek',   # CouchDB
    9042: 'Yüksek',   # Cassandra
    9300: 'Yüksek',   # Elasticsearch düğüm
    389: 'Yüksek',    # LDAP şifresiz
    88: 'Yüksek',     # Kerberos
    3268: 'Yüksek',   # Global Catalog
    110: 'Yüksek',    # POP3 şifresiz
    143: 'Yüksek',    # IMAP şifresiz
    5985: 'Yüksek',   # WinRM şifresiz
    5901: 'Yüksek',   # VNC
    161: 'Yüksek',    # SNMP
    873: 'Yüksek',    # rsync
    135: 'Yüksek',    # MSRPC
    137: 'Yüksek',    # NetBIOS ad
    138: 'Yüksek',    # NetBIOS datagram
    2376: 'Yüksek',   # Docker API TLS
    2380: 'Yüksek',   # etcd eş
    6443: 'Yüksek',   # Kubernetes API
    5672: 'Yüksek',   # RabbitMQ
    15672: 'Yüksek',  # RabbitMQ yönetim
    9092: 'Yüksek',   # Kafka
    9418: 'Yüksek',   # Git daemon
    5601: 'Yüksek',   # Kibana

    # Orta: yapılandırmaya bağlı risk taşıyan yaygın servisler
    443: 'Orta',      # HTTPS
    8443: 'Orta',     # HTTPS-Alt
    8000: 'Orta',
    8081: 'Orta',
    8888: 'Orta',
    3000: 'Orta',
    5000: 'Orta',
    9000: 'Orta',
    636: 'Orta',      # LDAPS
    465: 'Orta',      # SMTPS
    587: 'Orta',      # SMTP Submission
    993: 'Orta',      # IMAPS
    995: 'Orta',      # POP3S
    5986: 'Orta',     # WinRM HTTPS
    20: 'Orta',       # FTP-Data
    1900: 'Orta',     # SSDP
    5060: 'Orta',     # SIP
}


def get_severity(port):
    """Bir portun önem derecesini döndürür (bilinmeyen portlar için varsayılan)"""
    try:
        return PORT_SEVERITY.get(int(port), DEFAULT_SEVERITY)
    except (TypeError, ValueError):
        return DEFAULT_SEVERITY

def estimate_os(target):
    """Hedef IP adresine ping atarak TTL değerinden işletim sistemi tahmini yapar."""
    try:
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        command = ['ping', param, '1', target]
        output = subprocess.check_output(command, timeout=1.0).decode('utf-8', errors='ignore')
        for line in output.split("\n"):
            if "TTL=" in line.upper():
                parts = line.upper().split("TTL=")
                ttl_val = int(parts[1].split()[0])
                if ttl_val <= 64:
                    return f"Linux / Unix (TTL: {ttl_val})"
                elif ttl_val <= 128:
                    return f"Windows OS (TTL: {ttl_val})"
                else:
                    return f"Cisco / Network Device (TTL: {ttl_val})"
    except Exception:
        pass
    return "Tespit Edilemedi"

# ---------------------------------------------------------------------------
# Servis Banner Toplama
#
# Protokollerin bir kısmında sunucu bağlantı kurulur kurulmaz konuşur
# (FTP, SSH, SMTP, POP3, MySQL, VNC...). Bir kısmında ise ÖNCE İSTEMCİ
# konuşmak zorundadır (HTTP, PostgreSQL, SMB, DNS, RDP). İkinci grupta
# sadece dinlemek her zaman boş sonuç verir; bu yüzden porta uygun bir
# "probe" paketi gönderip yanıtı yorumluyoruz.
# ---------------------------------------------------------------------------

# TLS ile sarmalanmış servisler
TLS_PORTS = {
    443, 465, 563, 636, 989, 990, 993, 995, 8443, 9443, 5986,
    # Konteyner/orkestrasyon API'leri TLS ile konuşur
    2376, 6443, 10250,
}

# Düz metin HTTP konuşan portlar (REST API'ler dahil)
HTTP_PORTS = {
    80, 81, 591, 3128, 5985, 8000, 8008, 8080, 8081, 8088, 8090, 8888, 9090,
    # Uygulama ve yönetim arayüzleri
    3000, 5000, 9000, 5601, 15672,
    # HTTP tabanlı API'ler
    9200, 2375, 2379,
}

# Sunucunun kendiliğinden konuştuğu (ya da HTTP konuşmadığı bilinen) portlar.
# Bunlarda pasif dinleme boş dönerse HTTP denemesi zaman kaybıdır.
SERVER_FIRST_PORTS = {
    20, 21, 22, 23, 25, 79, 110, 111, 113, 119, 135, 137, 138, 143, 194, 220,
    512, 513, 514, 587, 1099, 1433, 1521, 1524, 2049, 2121, 3306, 5900, 5901,
    6000, 6667, 9100, 27017,
    # Genişletilmiş liste: HTTP konuşmayan, kendi ikili protokolü olan servisler
    88, 389, 623, 873, 1900, 2380, 3268, 5060, 5672, 5984, 9042, 9092, 9300,
    9418, 4444,
}

BANNER_NONE = "Servis banner yayınlamıyor"


def _recv(sock, wait, limit=4096):
    """Sokete verilen süre kadar okumayı dener, hata durumunda boş döner"""
    try:
        sock.settimeout(wait)
        return sock.recv(limit)
    except Exception:
        return b""


def _clean_text(raw, max_len=110):
    """Ham baytlardan okunabilir ilk anlamlı satırı çıkarır"""
    text = "".join(chr(b) for b in raw if 32 <= b <= 126 or b in (9, 10, 13))
    lines = [ln.strip() for ln in text.replace('\r', '\n').split('\n') if ln.strip()]
    if not lines:
        return ""
    out = lines[0]
    return out[:max_len] + "…" if len(out) > max_len else out


def _http_request(host):
    return (
        f"GET / HTTP/1.1\r\nHost: {host}\r\n"
        "User-Agent: SyberScan/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    ).encode('latin-1', 'ignore')


def _parse_http(raw):
    """HTTP yanıtından Server başlığını ve durum kodunu çıkarır"""
    text = raw.decode('latin-1', 'ignore')
    head = text.split('\r\n\r\n', 1)[0]
    lines = head.split('\r\n')
    status = lines[0].strip() if lines else ''

    server = powered = None
    for line in lines[1:]:
        low = line.lower()
        if low.startswith('server:'):
            server = line.split(':', 1)[1].strip()
        elif low.startswith('x-powered-by:'):
            powered = line.split(':', 1)[1].strip()

    parts = []
    if server:
        parts.append(server)
    if powered:
        parts.append(powered)
    if status:
        parts.append(status.replace('HTTP/1.1 ', 'HTTP ').replace('HTTP/1.0 ', 'HTTP '))

    if not parts:
        return ""
    if not server and not powered:
        # Sunucu kendini gizlemiş ama HTTP konuştuğu kesin
        return f"HTTP servisi aktif (Server başlığı gizli) · {parts[0]}"
    return " · ".join(parts)


def _parse_mysql(raw):
    """MySQL/MariaDB el sıkışma paketinden sürüm bilgisini okur"""
    if b'is not allowed to connect' in raw or b'Host ' in raw[:60]:
        return f"MySQL/MariaDB aktif · {_clean_text(raw)}"
    # [3 bayt uzunluk][1 bayt sıra][1 bayt protokol=10][null ile biten sürüm]
    if len(raw) > 6 and raw[4] == 10:
        end = raw.find(b'\x00', 5)
        if end > 5:
            version = raw[5:end].decode('latin-1', 'ignore').strip()
            if version:
                return f"MySQL/MariaDB {version}"
    return ""


def _probe_postgres(sock):
    """PostgreSQL SSLRequest gönderir; 'S'/'N' yanıtı servisi doğrular"""
    sock.sendall(b'\x00\x00\x00\x08\x04\xd2\x16\x2f')
    resp = _recv(sock, 1.0, 1)
    if resp == b'S':
        return "PostgreSQL aktif · SSL/TLS destekleniyor"
    if resp == b'N':
        return "PostgreSQL aktif · SSL/TLS KAPALI (şifresiz bağlantı)"
    return ""


def _smb_negotiate_packet():
    """SMB1 Negotiate Protocol Request paketi (SMB2 lehçeleri dahil)"""
    dialects = [b"NT LM 0.12", b"SMB 2.002", b"SMB 2.???"]
    body = b"".join(b"\x02" + d + b"\x00" for d in dialects)
    smb = (
        b"\xffSMB"                          # Protokol imzası
        + b"\x72"                           # Komut: Negotiate
        + b"\x00\x00\x00\x00"               # NT Status
        + b"\x18"                           # Flags
        + b"\x01\x28"                       # Flags2
        + b"\x00\x00"                       # PIDHigh
        + b"\x00" * 8                       # Security Signature
        + b"\x00\x00"                       # Reserved
        + b"\x00\x00"                       # TID
        + b"\xff\xfe"                       # PID
        + b"\x00\x00"                       # UID
        + b"\x00\x00"                       # MID
        + b"\x00"                           # WordCount
        + len(body).to_bytes(2, 'little') + body
    )
    return b"\x00" + len(smb).to_bytes(3, 'big') + smb


def _probe_smb(sock):
    """SMB sürümünü tespit eder; SMBv1 açıksa bu başlı başına bir bulgudur"""
    sock.sendall(_smb_negotiate_packet())
    resp = _recv(sock, 1.2)
    if len(resp) < 8:
        return ""
    magic = resp[4:8]
    if magic == b'\xfeSMB':
        return "SMB2/SMB3 protokolü aktif"
    if magic == b'\xffSMB':
        return "SMB1 (NT LM 0.12) aktif · SMBv1 ETKİN"
    return ""


def _probe_dns(sock):
    """version.bind CHAOS TXT sorgusu ile DNS sunucu sürümünü dener"""
    query = (
        b'\x13\x37'          # İşlem kimliği
        b'\x01\x00'          # Standart sorgu, özyineleme isteniyor
        b'\x00\x01\x00\x00\x00\x00\x00\x00'
        b'\x07version\x04bind\x00'
        b'\x00\x10'          # TXT
        b'\x00\x03'          # CHAOS sınıfı
    )
    sock.sendall(len(query).to_bytes(2, 'big') + query)
    resp = _recv(sock, 1.2)
    if len(resp) < 14:
        return ""
    answers = int.from_bytes(resp[8:10], 'big')
    if answers:
        text = _clean_text(resp[14:])
        # Sorgunun kendisi yanıtta tekrarlandığı için onu ayıklıyoruz
        text = text.replace('version', ' ').replace('bind', ' ').strip()
        if len(text) > 2:
            return f"DNS aktif · Sürüm: {text}"
    return "DNS servisi aktif (sürüm bilgisi gizli)"


def _probe_redis(sock):
    """Redis'e PING gönderir. Yanıt, kimlik doğrulamasının açık olup
    olmadığını da söyler — bu, portun en kritik güvenlik bilgisidir."""
    sock.sendall(b"PING\r\n")
    resp = _recv(sock, 1.0)
    if not resp:
        return ""

    if resp.startswith(b"+PONG"):
        # Kimlik doğrulaması yok: sürüm bilgisini de alabiliyoruz
        surum = ""
        try:
            sock.sendall(b"INFO server\r\n")
            bilgi = _recv(sock, 1.0).decode('latin-1', 'ignore')
            for satir in bilgi.split("\n"):
                if satir.startswith("redis_version:"):
                    surum = " " + satir.split(":", 1)[1].strip()
                    break
        except Exception:
            pass
        return f"Redis{surum} · KİMLİK DOĞRULAMASI YOK (kritik)"

    if b"NOAUTH" in resp or b"-ERR" in resp or b"-DENIED" in resp:
        return "Redis aktif · parola korumalı"

    return _clean_text(resp)


def _probe_memcached(sock):
    """Memcached'e version komutu gönderir"""
    sock.sendall(b"version\r\n")
    resp = _recv(sock, 1.0)
    if resp.upper().startswith(b"VERSION"):
        return (f"Memcached {_clean_text(resp).split(' ', 1)[-1]} · "
                f"KİMLİK DOĞRULAMASI YOK (kritik)")
    if resp:
        return _clean_text(resp)
    return ""


def _probe_rdp(sock):
    """X.224 bağlantı isteği ile RDP servisini doğrular"""
    packet = (
        b'\x03\x00\x00\x13'          # TPKT başlığı
        b'\x0e\xe0\x00\x00\x00\x00\x00'
        b'\x01\x00\x08\x00\x03\x00\x00\x00'
    )
    sock.sendall(packet)
    resp = _recv(sock, 1.2)
    if resp[:2] == b'\x03\x00':
        return "RDP (Uzak Masaüstü) aktif · X.224 yanıtı alındı"
    return ""


def _tls_banner(target, port, timeout):
    """TLS ile sarmalanmış servislerde protokol sürümü ve HTTP başlığını alır"""
    import ssl

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((target, port), timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=target) as tls:
                tls.settimeout(timeout)
                version = tls.version() or "TLS"
                cipher = tls.cipher()
                detail = f"{version}"
                if cipher and cipher[0]:
                    detail += f" / {cipher[0]}"

                # HTTPS ise sunucu başlığını da almayı dene
                try:
                    tls.sendall(_http_request(target))
                    data = _recv(tls, timeout)
                    if data.startswith(b'HTTP/'):
                        parsed = _parse_http(data)
                        if parsed:
                            return f"{detail} · {parsed}"
                except Exception:
                    pass
                return f"Şifreli servis · {detail}"
    except ssl.SSLError:
        return "TLS el sıkışması reddedildi (istemci sertifikası gerekli olabilir)"
    except Exception:
        return ""


def get_service_banner(target, port, timeout=1.2):
    """Hedef porttan servis/sürüm bilgisini protokole uygun yöntemle toplar"""
    if port in TLS_PORTS:
        result = _tls_banner(target, port, timeout)
        if result:
            return result

    sock = None
    try:
        sock = socket.create_connection((target, port), timeout)

        # 1) İstemcinin önce konuşması gereken protokoller
        if port in HTTP_PORTS:
            sock.sendall(_http_request(target))
            raw = _recv(sock, timeout)
        elif port == 5432:
            return _probe_postgres(sock) or BANNER_NONE
        elif port in (139, 445):
            return _probe_smb(sock) or "SMB servisi aktif (sürüm bilgisi alınamadı)"
        elif port == 53:
            return _probe_dns(sock) or BANNER_NONE
        elif port == 3389:
            return _probe_rdp(sock) or BANNER_NONE
        elif port == 6379:
            return _probe_redis(sock) or BANNER_NONE
        elif port == 11211:
            return _probe_memcached(sock) or BANNER_NONE
        else:
            # 2) Sunucunun önce konuştuğu protokoller: pasif dinle
            raw = _recv(sock, timeout)

            if not raw and port == 23:
                sock.sendall(b"\r\n")
                raw = _recv(sock, timeout)

            # 3) Bilinmeyen bir port hâlâ sessizse son çare olarak HTTP dene.
            #    (Bilinen protokollerde bu deneme sadece zaman kaybı olurdu.)
            if not raw and port not in SERVER_FIRST_PORTS:
                try:
                    sock.sendall(_http_request(target))
                    raw = _recv(sock, timeout)
                except Exception:
                    raw = b""

        if not raw:
            return BANNER_NONE

        if raw.startswith(b'HTTP/'):
            return _parse_http(raw) or _clean_text(raw) or BANNER_NONE

        if port == 3306 or (len(raw) > 5 and raw[4] == 10 and b'\x00' in raw[5:]):
            parsed = _parse_mysql(raw)
            if parsed:
                return parsed

        if raw[:1] == b'\xff' and port == 23:
            return "Telnet aktif · IAC seçenek anlaşması yapılıyor"

        cleaned = _clean_text(raw)
        if len(cleaned) < 3:
            return BANNER_NONE
        return cleaned

    except socket.timeout:
        return "Bağlantı zaman aşımına uğradı"
    except Exception:
        return BANNER_NONE
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


import socket
import subprocess
import platform

def ping_host(ip, timeout=0.2):
    """Belirtilen IP adresinin aktif olup olmadığını kontrol eder"""
    ip_str = str(ip)
    
    # 1. Hızlı Soket Kontrolü (Sık kullanılan yerel ağ portları)
    common_ports = [135, 139, 445, 80, 443, 22, 8080, 53, 62078]
    for check_port in common_ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            res = s.connect_ex((ip_str, check_port))
            s.close()
            if res == 0:
                return True
        except Exception:
            pass

    # 2. Ping Kontrolü
    try:
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        # Windows için milisaniye cinsinden timeout (-w 200)
        command = ['ping', param, '1', '-w', '200', ip_str]
        output = subprocess.check_output(command, stderr=subprocess.DEVNULL, timeout=0.4).decode('utf-8', errors='ignore')
        if "TTL=" in output.upper():
            return True
    except Exception:
        pass
        
    return False

def discover_network_worker(target_ip, callback):
    """Tek bir IP adresini kontrol edip sonucu callback ile bildirir"""
    if ping_host(target_ip):
        os_type = estimate_os(target_ip)
        callback(target_ip, os_type, "Çevrimiçi")


# Servis varlığına dair KANIT sayılmayan banner sonuçları
BANNER_KANITSIZ = {BANNER_NONE, "Bağlantı zaman aşımına uğradı", "", "-"}


def banner_kanit_mi(banner):
    """Banner, portun ardında gerçek bir servis olduğunu kanıtlıyor mu?

    TCP el sıkışmasının başarılı olması tek başına yeterli değildir: ağdaki
    şeffaf vekil sunucular ve güvenlik cihazları, hedef hiç var olmasa bile
    bağlantıyı kendileri karşılayabilir (ölçüldü: ulaşılamaz 192.0.2.1
    adresinde 80/tcp 'açık' görünüyor). Gerçek bir servis ise protokol
    sorgumuza yanıt verir.
    """
    return bool(banner) and str(banner).strip() not in BANNER_KANITSIZ


def detect_wildcard_responder(target, timeout=0.6, deneme=3):
    """Hedef, KAPALI olması gereken portlara da yanıt veriyor mu?

    Rastgele yüksek portlar denenir; bunların açık olma ihtimali yok
    denecek kadar azdır. Yanıt geliyorsa hedefin kendisi ya da aradaki bir
    cihaz her bağlantıyı karşılıyor demektir; o taramanın tüm 'açık' port
    sonuçları şüphelidir.

    Döner: (wildcard_mi, denenen_portlar, yanit_veren_sayisi)
    """
    import random

    denenen, yanit = [], 0
    for _ in range(deneme):
        port = random.randint(50000, 65000)
        denenen.append(port)
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex((target, port)) == 0:
                yanit += 1
        except Exception:
            pass
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass

    # Tek bir yanıt tesadüf olabilir; çoğunluk yanıt veriyorsa kesindir.
    return (yanit >= 2), denenen, yanit


def resolve_target(target):
    """Hedefi doğrular ve taranabilir bir IP adresine çevirir.

    Döner: (ip, hata_mesaji). Hata varsa ip None olur.

    Bu kontrol olmadan, yanlış yazılmış bir adres (örn. '10.0.0.322') tüm
    portlarda sessizce başarısız oluyor ve tarama "açık port bulunamadı"
    sonucuyla tamamlanıyordu — yani hiç temas edilmemiş bir sistem için
    "temiz" güvenlik raporu üretiliyordu.
    """
    metin = str(target or "").strip()
    if not metin:
        return None, "Hedef adresi boş. Taramak istediğiniz IP adresini girin."

    # Doğrudan IP adresi mi?
    try:
        adres = ipaddress.ip_address(metin)
        # Tarayıcı yalnızca IPv4 soketi (AF_INET) kullanıyor. IPv6 adresini
        # kabul edip taramak, tüm portların kapalı görünmesine ve kullanıcıya
        # "hedefe ulaşılamadı" gibi YANLIŞ bir sebep bildirilmesine yol açardı.
        if adres.version == 6:
            return None, (
                f"'{metin}' bir IPv6 adresi. Bu sürüm yalnızca IPv4 taraması "
                f"yapabiliyor.\n\nLütfen hedefin IPv4 adresini girin."
            )
        return metin, None
    except ValueError:
        pass

    # Alan adı olabilir; çözümlemeyi dene
    try:
        return socket.gethostbyname(metin), None
    except Exception:
        return None, (
            f"'{metin}' geçerli bir IP adresi değil ve alan adı olarak da "
            f"çözümlenemedi.\n\nAdresi kontrol edip tekrar deneyin "
            f"(örnek: 192.168.1.10)."
        )


def derive_subnet(target, prefix=24):
    """Hedef adresten otomatik ağ keşfi için taranacak ağ bloğunu çıkarır.

    Yalnızca özel (yerel ağ) adresleri için blok döndürür. Genel internet
    adreslerinde None döner: tek bir hedefe yapılan taramanın kendiliğinden
    254 adreslik bir taramaya dönüşmesi, kullanıcının istemediği üçüncü taraf
    sistemlere dokunmak anlamına gelirdi. O durumda ağ keşfi elle başlatılır.
    """
    ip_str = str(target).strip()
    if not ip_str:
        return None

    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        # Alan adı girilmişse önce çözümlemeyi dene
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(ip_str))
        except Exception:
            return None

    if ip.version != 4 or ip.is_loopback or not ip.is_private:
        return None

    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))