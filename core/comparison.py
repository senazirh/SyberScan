"""İki tarama arasındaki farkı çıkaran karşılaştırma mantığı.

"Şu an 12 port açık" bilgisi tek başına yorum gerektirir; "dün kapalıydı,
bugün açık" ise doğrudan eyleme dönük bir sinyaldir. Bu modül iki taramanın
bulgu listesini alıp aradaki değişimi üretir.
"""

from core.scanner import SEVERITY_ORDER, get_severity


def _severity_of(finding):
    """Bulgunun önem derecesi (kayıtlı değer yoksa porttan hesaplanır)"""
    kayitli = finding.get('severity')
    if kayitli in SEVERITY_ORDER:
        return kayitli
    return get_severity(finding.get('port'))


def _by_port(findings):
    """Bulgu listesini port numarasına göre sözlüğe çevirir"""
    result = {}
    for item in findings or []:
        try:
            result[int(item.get('port'))] = item
        except (TypeError, ValueError):
            continue
    return result


def _sort_key(finding):
    """Önce en kritik, sonra port numarasına göre sırala"""
    sev = _severity_of(finding)
    order = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)
    return (order, finding.get('port', 0))


def ports_to_ranges(ports):
    """Port listesini kompakt metne çevirir: [80,81,82,443] -> '80-82,443'"""
    sirali = sorted({int(p) for p in ports or []})
    if not sirali:
        return ""
    parcalar, bas, onceki = [], sirali[0], sirali[0]
    for p in sirali[1:]:
        if p == onceki + 1:
            onceki = p
            continue
        parcalar.append(f"{bas}-{onceki}" if bas != onceki else str(bas))
        bas = onceki = p
    parcalar.append(f"{bas}-{onceki}" if bas != onceki else str(bas))
    return ",".join(parcalar)


def ranges_to_ports(metin):
    """'80-82,443' -> {80,81,82,443}"""
    portlar = set()
    for parca in str(metin or "").split(","):
        parca = parca.strip()
        if not parca:
            continue
        try:
            if "-" in parca:
                a, b = parca.split("-", 1)
                portlar.update(range(int(a), int(b) + 1))
            else:
                portlar.add(int(parca))
        except ValueError:
            continue
    return portlar


def compare_findings(previous, current, ortak_portlar=None):
    """İki bulgu listesini karşılaştırır.

    ortak_portlar: her iki taramada da TARANMIŞ portlar. Verilirse yalnızca
        bunlar kıyaslanır. Bu olmadan, tarama listesi genişletildiğinde
        (örn. varsayılan set 20 porttan 75'e çıktığında) daha önce hiç
        bakılmamış portlar "yeni açıldı" gibi görünüp yanlış alarm üretirdi.

    Döndürülen sözlük:
        opened   : önceki taramada olmayan, şimdi açık olan portlar
        closed   : önceki taramada açık olan, şimdi kapalı portlar
        changed  : açık kalmış ama servis banner'ı değişmiş portlar
        stable   : değişmeden açık kalan port sayısı
        has_changes : yukarıdakilerden herhangi biri var mı
    """
    prev_map = _by_port(previous)
    curr_map = _by_port(current)

    if ortak_portlar is not None:
        kapsam = {int(p) for p in ortak_portlar}
        prev_map = {p: v for p, v in prev_map.items() if p in kapsam}
        curr_map = {p: v for p, v in curr_map.items() if p in kapsam}

    opened, closed, changed = [], [], []

    for port, item in curr_map.items():
        if port not in prev_map:
            opened.append(item)

    for port, item in prev_map.items():
        if port not in curr_map:
            closed.append(item)

    stable = 0
    for port, item in curr_map.items():
        if port not in prev_map:
            continue
        onceki = (prev_map[port].get('banner') or '').strip()
        simdiki = (item.get('banner') or '').strip()
        if onceki != simdiki:
            changed.append({
                'port': port,
                'service': item.get('service'),
                'severity': _severity_of(item),
                'before': onceki or '-',
                'after': simdiki or '-',
            })
        else:
            stable += 1

    opened.sort(key=_sort_key)
    closed.sort(key=_sort_key)
    changed.sort(key=lambda c: (SEVERITY_ORDER.index(c['severity'])
                                if c['severity'] in SEVERITY_ORDER else 9, c['port']))

    return {
        'opened': opened,
        'closed': closed,
        'changed': changed,
        'stable': stable,
        'has_changes': bool(opened or closed or changed),
    }


def risk_direction(comparison):
    """Değişimin yönünü belirler: kötüleşti / iyileşti / değişmedi / karışık"""
    yeni_kritik = sum(
        1 for f in comparison['opened']
        if _severity_of(f) in ('Kritik', 'Yüksek')
    )
    acilan = len(comparison['opened'])
    kapanan = len(comparison['closed'])

    if yeni_kritik:
        return 'kotulesti'
    if acilan and kapanan:
        return 'karisik'
    if acilan:
        return 'kotulesti'
    if kapanan:
        return 'iyilesti'
    # Port sayısı aynı ama servis sürümü değişmişse bu da bir değişimdir;
    # "değişiklik yok" demek özetle çelişirdi.
    if comparison['changed']:
        return 'karisik'
    return 'degismedi'


def summarize(comparison, previous_date):
    """Karşılaştırmayı tek cümlelik Türkçe özete çevirir"""
    if not comparison['has_changes']:
        return f"{previous_date} tarihli önceki taramaya göre değişiklik yok."

    parcalar = []
    if comparison['opened']:
        portlar = ", ".join(str(f.get('port')) for f in comparison['opened'][:5])
        if len(comparison['opened']) > 5:
            portlar += "…"
        parcalar.append(f"{len(comparison['opened'])} yeni açılan port ({portlar})")
    if comparison['closed']:
        portlar = ", ".join(str(f.get('port')) for f in comparison['closed'][:5])
        if len(comparison['closed']) > 5:
            portlar += "…"
        parcalar.append(f"{len(comparison['closed'])} kapanan port ({portlar})")
    if comparison['changed']:
        parcalar.append(f"{len(comparison['changed'])} serviste sürüm/banner değişikliği")

    return (f"{previous_date} tarihli önceki taramaya göre: "
            + ", ".join(parcalar) + ".")
