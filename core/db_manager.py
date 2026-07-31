import sqlite3
import os

# Dosya yolunu kesinleştirmek için abspath kullanıyoruz
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "history.db")


def _connect():
    """Yabancı anahtar desteği açık bir bağlantı döndürür"""
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    """Veri tabanını, tarama geçmişi ve bulgu tablolarını oluşturur"""
    conn = _connect()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_date TEXT,
            target_ip TEXT,
            port_count INTEGER,
            detected_os TEXT,
            duration TEXT
        )
    ''')
    # Taramada bulunan portların tamamı burada saklanır. Eskiden yalnızca
    # port ADEDİ tutuluyordu; bu yüzden geçmiş bir taramanın detayına
    # bakmak ya da raporunu yeniden üretmek mümkün değildi.
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scan_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            port INTEGER,
            service TEXT,
            severity TEXT,
            description TEXT,
            vulnerability TEXT,
            solution TEXT,
            banner TEXT,
            FOREIGN KEY (scan_id) REFERENCES scan_history(id) ON DELETE CASCADE
        )
    ''')
    cursor.execute(
        'CREATE INDEX IF NOT EXISTS idx_findings_scan ON scan_findings(scan_id)'
    )

    # Taramada HANGİ portlara bakıldığı ("80-82,443" biçiminde).
    # Bu bilgi olmadan, varsayılan port listesi genişletildiğinde daha önce
    # hiç taranmamış portlar karşılaştırmada "yeni açıldı" gibi görünüp
    # yanlış alarm üretiyordu. Eski kayıtlarda boş kalır.
    cursor.execute("PRAGMA table_info(scan_history)")
    sutunlar = {satir[1] for satir in cursor.fetchall()}
    if 'scanned_ports' not in sutunlar:
        cursor.execute('ALTER TABLE scan_history ADD COLUMN scanned_ports TEXT')

    conn.commit()
    conn.close()


def add_scan_to_db(scan_date, target_ip, port_count, detected_os, duration,
                   scanned_ports=None):
    """Yeni bir tarama kaydı ekler ve kaydın id'sini döndürür.

    scanned_ports: taranan portların kompakt gösterimi ("80-82,443").
    """
    try:
        conn = _connect()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO scan_history
                (scan_date, target_ip, port_count, detected_os, duration, scanned_ports)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (scan_date, target_ip, port_count, detected_os, duration, scanned_ports))
        scan_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return scan_id
    except Exception as e:
        print(f"Veri tabanına yazma hatası: {e}")
        return None


def add_findings_to_db(scan_id, findings):
    """Bir taramanın bulgularını (açık portların tamamını) kaydeder"""
    if not scan_id or not findings:
        return False
    try:
        conn = _connect()
        cursor = conn.cursor()
        cursor.executemany('''
            INSERT INTO scan_findings
                (scan_id, port, service, severity, description, vulnerability, solution, banner)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', [
            (
                scan_id,
                item.get('port'),
                item.get('service'),
                item.get('severity'),
                item.get('desc'),
                item.get('vuln'),
                item.get('solution'),
                item.get('banner'),
            )
            for item in findings
        ])
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"Bulgu kaydetme hatası: {e}")
        return False


def get_all_scans():
    """Tüm tarama geçmişini en yeniden eskiye döndürür.

    Son sütun (findings_count) o kayıt için saklanan bulgu sayısıdır.
    Bulgu tablosu eklenmeden önce yapılmış eski taramalarda bu değer 0'dır;
    arayüz bu sayede o kayıtlar için detay/rapor sunmayı reddedebilir.
    """
    try:
        conn = _connect()
        cursor = conn.cursor()
        cursor.execute('''
            SELECT h.id, h.scan_date, h.target_ip, h.port_count, h.detected_os, h.duration,
                   (SELECT COUNT(*) FROM scan_findings f WHERE f.scan_id = h.id)
            FROM scan_history h ORDER BY h.id DESC
        ''')
        rows = cursor.fetchall()
        conn.close()
        return rows
    except Exception as e:
        print(f"Veri tabanından okuma hatası: {e}")
        return []


def get_previous_scan(target_ip, before_id):
    """Aynı hedef için, verilen kayıttan önceki en son BULGULU taramayı döndürür.

    Bulgusu olmayan (eski veya boş) kayıtlar atlanır; aksi halde karşılaştırma
    "tüm portlar kapanmış" gibi yanlış bir sonuç üretirdi.
    """
    try:
        conn = _connect()
        cursor = conn.cursor()
        cursor.execute('''
            SELECT h.id, h.scan_date, h.target_ip, h.port_count, h.detected_os,
                   h.duration, h.scanned_ports
            FROM scan_history h
            WHERE h.target_ip = ? AND h.id < ?
              AND EXISTS (SELECT 1 FROM scan_findings f WHERE f.scan_id = h.id)
            ORDER BY h.id DESC LIMIT 1
        ''', (target_ip, before_id))
        row = cursor.fetchone()
        conn.close()
        if not row:
            return None
        return {
            'id': row[0], 'scan_date': row[1], 'target_ip': row[2],
            'port_count': row[3], 'detected_os': row[4], 'duration': row[5],
            'scanned_ports': row[6],
        }
    except Exception as e:
        print(f"Önceki tarama okuma hatası: {e}")
        return None


def count_findings(scan_id):
    """Bir taramanın kayıtlı bulgu sayısını döndürür"""
    try:
        conn = _connect()
        cursor = conn.cursor()
        cursor.execute('SELECT COUNT(*) FROM scan_findings WHERE scan_id = ?', (scan_id,))
        n = cursor.fetchone()[0]
        conn.close()
        return n
    except Exception:
        return 0


def get_scan_by_id(scan_id):
    """Tek bir taramanın künye bilgilerini sözlük olarak döndürür"""
    try:
        conn = _connect()
        cursor = conn.cursor()
        cursor.execute('''
            SELECT id, scan_date, target_ip, port_count, detected_os, duration,
                   scanned_ports
            FROM scan_history WHERE id = ?
        ''', (scan_id,))
        row = cursor.fetchone()
        conn.close()
        if not row:
            return None
        return {
            'id': row[0], 'scan_date': row[1], 'target_ip': row[2],
            'port_count': row[3], 'detected_os': row[4], 'duration': row[5],
            'scanned_ports': row[6],
        }
    except Exception as e:
        print(f"Tarama okuma hatası: {e}")
        return None


def get_scan_findings(scan_id):
    """Bir taramanın bulgularını, rapor üreticinin beklediği biçimde döndürür"""
    try:
        conn = _connect()
        cursor = conn.cursor()
        cursor.execute('''
            SELECT port, service, severity, description, vulnerability, solution, banner
            FROM scan_findings WHERE scan_id = ? ORDER BY port
        ''', (scan_id,))
        rows = cursor.fetchall()
        conn.close()
        return [
            {
                'port': r[0], 'service': r[1], 'severity': r[2], 'desc': r[3],
                'vuln': r[4], 'solution': r[5], 'banner': r[6],
            }
            for r in rows
        ]
    except Exception as e:
        print(f"Bulgu okuma hatası: {e}")
        return []
