import os
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as _canvas
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

# Önem dereceleri core/scanner.py içinde TEK yerde tanımlıdır.
from core.scanner import SEVERITY_ORDER as SEV_ORDER, get_severity

# ---------------------------------------------------------------------------
# Kurumsal Renk Paleti
# ---------------------------------------------------------------------------
NAVY = colors.HexColor('#0B2239')   # Ana başlık bandı
ACCENT = colors.HexColor('#00B3C4')   # Vurgu (SyberScan kimliği)
INK = colors.HexColor('#1B2733')   # Gövde metni
MUTED = colors.HexColor('#64748B')   # İkincil metin
LINE = colors.HexColor('#DDE3EA')   # Çizgi / kenarlık
BG_SOFT = colors.HexColor('#F4F7FA')   # Açık zemin
BG_RISK = colors.HexColor('#FDF2F2')   # Risk kutusu zemini
BG_FIX = colors.HexColor('#F0FAF4')   # Çözüm kutusu zemini
OK_GREEN = colors.HexColor('#1E8E5A')

# Önem derecesi renkleri
SEV_COLORS = {
    'Kritik': colors.HexColor('#C1121F'),
    'Yüksek': colors.HexColor('#E4572E'),
    'Orta': colors.HexColor('#C98A00'),
    'Düşük': colors.HexColor('#2A7DE1'),
}
# Risk skoru ağırlıkları (raporlamaya özgü)
SEV_WEIGHT = {'Kritik': 25, 'Yüksek': 15, 'Orta': 8, 'Düşük': 3}

PAGE_W, PAGE_H = A4
MARGIN = 18 * mm
CONTENT_W = PAGE_W - 2 * MARGIN


def _e(value):
    """Her türlü veriyi PDF'e gömülebilecek güvenli metne çevirir"""
    if value is None:
        return "-"
    return escape(str(value))


def _upper_tr(text):
    """Türkçe uyumlu büyük harf ('Kritik' -> 'KRİTİK', 'KRITIK' değil)"""
    return str(text).replace('i', 'İ').replace('ı', 'I').upper()


def _severity(item):
    """Bulgunun önem derecesi.

    Kayıtlı bir değer varsa (veri tabanından gelen eski taramalar) o kullanılır;
    yoksa port numarasından hesaplanır. Böylece geçmiş bir taramanın raporu,
    o gün geçerli olan derecelendirmeyle yeniden üretilebilir.
    """
    if isinstance(item, dict):
        kayitli = item.get('severity')
        if kayitli in SEV_ORDER:
            return kayitli
        return get_severity(item.get('port'))
    return get_severity(item)


def _register_fonts():
    """Sistemdeki en modern Türkçe uyumlu font setini seçer"""
    candidates = [
        ('SyberSans', 'SyberSans-Bold', 'segoeui.ttf', 'segoeuib.ttf'),
        ('SyberSans', 'SyberSans-Bold', 'calibri.ttf', 'calibrib.ttf'),
        ('SyberSans', 'SyberSans-Bold', 'arial.ttf', 'arialbd.ttf'),
    ]
    fonts_dir = os.path.join(os.environ.get('WINDIR', r'C:\Windows'), 'Fonts')

    regular, bold = 'Helvetica', 'Helvetica-Bold'
    for name, bold_name, file_r, file_b in candidates:
        path_r = os.path.join(fonts_dir, file_r)
        path_b = os.path.join(fonts_dir, file_b)
        if os.path.exists(path_r) and os.path.exists(path_b):
            try:
                pdfmetrics.registerFont(TTFont(name, path_r))
                pdfmetrics.registerFont(TTFont(bold_name, path_b))
                regular, bold = name, bold_name
                break
            except Exception:
                continue

    # Banner / teknik çıktı için eşit genişlikli font
    mono = 'Courier'
    mono_path = os.path.join(fonts_dir, 'consola.ttf')
    if os.path.exists(mono_path):
        try:
            pdfmetrics.registerFont(TTFont('SyberMono', mono_path))
            mono = 'SyberMono'
        except Exception:
            pass

    return regular, bold, mono


def _build_styles(font_r, font_b, font_m):
    base = getSampleStyleSheet()
    s = {}

    s['h2'] = ParagraphStyle(
        'h2', parent=base['Heading2'], fontName=font_b, fontSize=12.5,
        textColor=NAVY, spaceBefore=2, spaceAfter=2, leading=15,
    )
    s['body'] = ParagraphStyle(
        'body', parent=base['BodyText'], fontName=font_r, fontSize=9.5,
        textColor=INK, leading=14, spaceAfter=0, alignment=TA_JUSTIFY,
    )
    s['muted'] = ParagraphStyle(
        'muted', parent=s['body'], fontSize=8.5, textColor=MUTED,
        leading=12, alignment=0,
    )
    s['cell'] = ParagraphStyle(
        'cell', parent=s['body'], fontSize=8.5, leading=11.5, alignment=0,
    )
    s['cell_head'] = ParagraphStyle(
        'cell_head', parent=s['cell'], fontName=font_b, fontSize=8,
        textColor=colors.white,
    )
    s['cell_center'] = ParagraphStyle(
        'cell_center', parent=s['cell'], fontName=font_b,
        textColor=colors.white, alignment=TA_CENTER, fontSize=8,
    )
    s['mono'] = ParagraphStyle(
        'mono', parent=s['cell'], fontName=font_m, fontSize=7.8,
        textColor=colors.HexColor('#334155'), leading=10.5,
    )
    s['kpi_value'] = ParagraphStyle(
        'kpi_value', parent=s['body'], fontName=font_b, fontSize=17,
        leading=20, alignment=TA_CENTER, spaceAfter=0,
    )
    s['kpi_label'] = ParagraphStyle(
        'kpi_label', parent=s['body'], fontName=font_r, fontSize=7,
        textColor=MUTED, alignment=TA_CENTER, leading=9,
    )
    s['card_title'] = ParagraphStyle(
        'card_title', parent=s['body'], fontName=font_b, fontSize=10.5,
        textColor=NAVY, leading=13, alignment=0,
    )
    s['chip'] = ParagraphStyle(
        'chip', parent=s['body'], fontName=font_b, fontSize=7.5,
        textColor=colors.white, alignment=TA_CENTER, leading=9,
    )
    s['label'] = ParagraphStyle(
        'label', parent=s['body'], fontName=font_b, fontSize=7.5,
        textColor=MUTED, leading=10, alignment=0,
    )
    return s


def _kpi_card(value, label, value_color, styles):
    """Yönetici özetindeki tekil metrik kutusu"""
    val = Paragraph(value, ParagraphStyle(
        'kpi_v', parent=styles['kpi_value'], textColor=value_color
    ))
    card = Table([[val], [Paragraph(label, styles['kpi_label'])]])
    card.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), BG_SOFT),
        ('BOX', (0, 0), (-1, -1), 0.75, LINE),
        ('LINEABOVE', (0, 0), (-1, 0), 2.2, value_color),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ('TOPPADDING', (0, 0), (-1, 0), 9),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 1),
        ('TOPPADDING', (0, 1), (-1, 1), 0),
        ('BOTTOMPADDING', (0, 1), (-1, 1), 9),
    ]))
    return card


def _severity_bar(counts, total):
    """Bulguların önem derecesine göre oransal dağılım şeridi"""
    widths, cmds, row = [], [], []
    idx = 0
    for sev in SEV_ORDER:
        n = counts.get(sev, 0)
        if not n:
            continue
        widths.append(max(8.0, CONTENT_W * n / total))
        row.append('')
        cmds.append(('BACKGROUND', (idx, 0), (idx, 0), SEV_COLORS[sev]))
        idx += 1

    # Toplam genişliği sayfaya tam oturt
    scale = CONTENT_W / sum(widths)
    widths = [w * scale for w in widths]

    bar = Table([row], colWidths=widths, rowHeights=[9])
    cmds += [
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 0),
        ('TOPPADDING', (0, 0), (-1, -1), 0),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
    ]
    bar.setStyle(TableStyle(cmds))
    return bar


def _severity_legend(counts, styles):
    """Şeridin altındaki 'Kritik 3 / Yüksek 1 ...' rozet satırı"""
    cells, cmds, widths = [], [], []
    col = 0
    for sev in SEV_ORDER:
        n = counts.get(sev, 0)
        color = SEV_COLORS[sev] if n else colors.HexColor('#94A3B8')
        cells.append(Paragraph(f'{_upper_tr(sev)} &nbsp;&nbsp;{n}', styles['chip']))
        cmds.append(('BACKGROUND', (col, 0), (col, 0), color))
        widths.append((CONTENT_W - 3 * 6) / 4)
        if col < 3:
            cells.append('')
            widths.append(6)
            col += 1
        col += 1

    legend = Table([cells], colWidths=widths)
    cmds += [
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 0),
    ]
    legend.setStyle(TableStyle(cmds))
    return legend


def _finding_card(idx, item, styles):
    """Tek bir bulgunun detay kartı (sol kenarı önem rengiyle şeritli)"""
    port = item.get('port', '-')
    sev = _severity(item)
    sev_color = SEV_COLORS[sev]

    title = Paragraph(
        f"BULGU {idx:02d} &nbsp;·&nbsp; Port {_e(port)} — {_e(item.get('service'))}",
        styles['card_title'],
    )
    chip = Table([[Paragraph(_upper_tr(sev), styles['chip'])]], colWidths=[52])
    chip.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), sev_color),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 0),
    ]))

    inner_w = CONTENT_W - 3.5 - 20  # şerit + iç boşluklar
    head = Table([[title, chip]], colWidths=[inner_w - 52, 52])
    head.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 0),
        ('TOPPADDING', (0, 0), (-1, -1), 0),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]))

    def _box(label, text, bg, border):
        inner = Table([
            [Paragraph(label, styles['label'])],
            [Paragraph(_e(text), styles['cell'])],
        ], colWidths=[inner_w])
        inner.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), bg),
            ('LINEBEFORE', (0, 0), (0, -1), 2, border),
            ('LEFTPADDING', (0, 0), (-1, -1), 7),
            ('RIGHTPADDING', (0, 0), (-1, -1), 7),
            ('TOPPADDING', (0, 0), (-1, 0), 5),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 0),
            ('TOPPADDING', (0, 1), (-1, 1), 1),
            ('BOTTOMPADDING', (0, 1), (-1, 1), 5),
        ]))
        return inner

    banner = Table([
        [Paragraph('SERVİS BANNER', styles['label'])],
        [Paragraph(_e(item.get('banner')), styles['mono'])],
    ], colWidths=[inner_w])
    banner.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F1F5F9')),
        ('LEFTPADDING', (0, 0), (-1, -1), 7),
        ('RIGHTPADDING', (0, 0), (-1, -1), 7),
        ('TOPPADDING', (0, 0), (-1, 0), 5),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 0),
        ('TOPPADDING', (0, 1), (-1, 1), 1),
        ('BOTTOMPADDING', (0, 1), (-1, 1), 5),
    ]))

    body = [
        [head],
        [Paragraph(f"<b>Servis Tanımı:</b> {_e(item.get('desc'))}", styles['cell'])],
        [Spacer(1, 6)],
        [banner],
        [Spacer(1, 5)],
        [_box('TESPİT EDİLEN RİSK', item.get('vuln'), BG_RISK, SEV_COLORS['Kritik'])],
        [Spacer(1, 5)],
        [_box('ÖNERİLEN ÇÖZÜM',
              item.get('solution', 'Gerekli güvenlik önlemlerini alın.'),
              BG_FIX, OK_GREEN)],
    ]
    content = Table(body, colWidths=[inner_w])
    content.setStyle(TableStyle([
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 0),
        ('TOPPADDING', (0, 0), (-1, -1), 0),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
    ]))

    card = Table([['', content]], colWidths=[3.5, CONTENT_W - 3.5])
    card.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), sev_color),
        ('BACKGROUND', (1, 0), (1, -1), colors.white),
        ('BOX', (0, 0), (-1, -1), 0.75, LINE),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 0), (0, -1), 0),
        ('RIGHTPADDING', (0, 0), (0, -1), 0),
        ('LEFTPADDING', (1, 0), (1, -1), 10),
        ('RIGHTPADDING', (1, 0), (1, -1), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 9),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 9),
    ]))
    return card


def _make_canvas_class(font_r, font_b, target):
    """Sayfa altlığını 'Sayfa X / Y' şeklinde yazabilmek için iki geçişli canvas"""

    class NumberedCanvas(_canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_states = []

        def showPage(self):
            self._saved_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._saved_states)
            for state in self._saved_states:
                self.__dict__.update(state)
                self._draw_footer(total)
                super().showPage()
            super().save()

        def _draw_footer(self, total):
            self.saveState()
            self.setStrokeColor(LINE)
            self.setLineWidth(0.6)
            self.line(MARGIN, 13 * mm, PAGE_W - MARGIN, 13 * mm)

            self.setFont(font_r, 7.5)
            self.setFillColor(MUTED)
            self.drawString(MARGIN, 9 * mm, f"SyberScan · Gizlilik Derecesi: GİZLİ · Hedef: {target}")
            self.setFont(font_b, 7.5)
            self.drawRightString(
                PAGE_W - MARGIN, 9 * mm, f"Sayfa {self._pageNumber} / {total}"
            )
            self.restoreState()

    return NumberedCanvas


def _comparison_block(comparison, styles, font_b):
    """Önceki taramaya göre değişimleri gösteren tablo"""
    yon_renkleri = {
        'kotulesti': (SEV_COLORS['Kritik'], 'RİSK ARTTI'),
        'karisik': (SEV_COLORS['Orta'], 'DEĞİŞİKLİK VAR'),
        'iyilesti': (OK_GREEN, 'RİSK AZALDI'),
        'degismedi': (MUTED, 'DEĞİŞİKLİK YOK'),
    }
    renk, etiket = yon_renkleri.get(comparison.get('direction'), (MUTED, 'DEĞİŞİKLİK YOK'))

    ozet = Table([[
        Paragraph(etiket, ParagraphStyle('cmp_b', parent=styles['chip'])),
        Paragraph(_e(comparison.get('summary')), styles['cell']),
    ]], colWidths=[92, CONTENT_W - 92])
    ozet.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, 0), renk),
        ('BACKGROUND', (1, 0), (1, 0), BG_SOFT),
        ('BOX', (0, 0), (-1, -1), 0.75, LINE),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('LEFTPADDING', (0, 0), (0, 0), 4),
        ('RIGHTPADDING', (0, 0), (0, 0), 4),
        ('LEFTPADDING', (1, 0), (1, 0), 9),
        ('RIGHTPADDING', (1, 0), (1, 0), 9),
        ('TOPPADDING', (0, 0), (-1, -1), 7),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 7),
    ]))

    satirlar = [[
        Paragraph('Değişim', styles['cell_head']),
        Paragraph('Port', styles['cell_head']),
        Paragraph('Servis', styles['cell_head']),
        Paragraph('Ayrıntı', styles['cell_head']),
    ]]
    stil = [
        ('BACKGROUND', (0, 0), (-1, 0), NAVY),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, BG_SOFT]),
        ('BOX', (0, 0), (-1, -1), 0.75, LINE),
        ('LINEBELOW', (0, 0), (-1, -1), 0.4, LINE),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('LEFTPADDING', (0, 0), (-1, -1), 7),
        ('RIGHTPADDING', (0, 0), (-1, -1), 7),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
    ]

    idx = 1
    for item in comparison.get('opened', []):
        satirlar.append([
            Paragraph('YENİ AÇILDI', styles['cell_center']),
            Paragraph(f"<b>{_e(item.get('port'))}</b>", styles['cell']),
            Paragraph(_e(item.get('service')), styles['cell']),
            Paragraph(f"Önem: {_e(_severity(item))} · {_e(item.get('banner'))}", styles['cell']),
        ])
        stil.append(('BACKGROUND', (0, idx), (0, idx), SEV_COLORS['Kritik']))
        idx += 1

    for item in comparison.get('closed', []):
        satirlar.append([
            Paragraph('KAPANDI', styles['cell_center']),
            Paragraph(f"<b>{_e(item.get('port'))}</b>", styles['cell']),
            Paragraph(_e(item.get('service')), styles['cell']),
            Paragraph('Bu port önceki taramada açıktı, artık kapalı.', styles['cell']),
        ])
        stil.append(('BACKGROUND', (0, idx), (0, idx), OK_GREEN))
        idx += 1

    for item in comparison.get('changed', []):
        satirlar.append([
            Paragraph('SÜRÜM DEĞİŞTİ', styles['cell_center']),
            Paragraph(f"<b>{_e(item.get('port'))}</b>", styles['cell']),
            Paragraph(_e(item.get('service')), styles['cell']),
            Paragraph(f"Önce: {_e(item.get('before'))}<br/>Şimdi: {_e(item.get('after'))}", styles['mono']),
        ])
        stil.append(('BACKGROUND', (0, idx), (0, idx), SEV_COLORS['Orta']))
        idx += 1

    if idx == 1:
        return [ozet]

    tablo = Table(satirlar, colWidths=[CONTENT_W * w for w in (0.17, 0.09, 0.20, 0.54)], repeatRows=1)
    tablo.setStyle(TableStyle(stil))
    return [ozet, Spacer(1, 8), tablo]


def generate_pdf_report(file_path, target, os_info, scan_time, duration, open_ports_data,
                        comparison=None, scan_status=None, unverified_ports=None):
    """Bulgu verilerini alıp modern, kurumsal formatta Sızma Testi Raporu üretir."""
    try:
        font_r, font_b, font_m = _register_fonts()
        styles = _build_styles(font_r, font_b, font_m)
        findings = list(open_ports_data or [])

        # --- Risk metriklerini hesapla -------------------------------------
        counts = {sev: 0 for sev in SEV_ORDER}
        for item in findings:
            counts[_severity(item)] += 1

        score = min(100, sum(SEV_WEIGHT[s] * n for s, n in counts.items()))

        # Skorun yanı sıra kritik bulgu sayısı da bir alt sınır belirler:
        # tek bir kritik bulgu bile genel riski "düşük" gösteremez.
        if counts['Kritik'] >= 2 or score >= 85:
            risk_label, risk_color = 'KRİTİK', SEV_COLORS['Kritik']
        elif counts['Kritik'] == 1 or score >= 60:
            risk_label, risk_color = 'YÜKSEK', SEV_COLORS['Yüksek']
        elif score >= 30:
            risk_label, risk_color = 'ORTA', SEV_COLORS['Orta']
        elif score > 0:
            risk_label, risk_color = 'DÜŞÜK', SEV_COLORS['Düşük']
        else:
            risk_label, risk_color = 'TEMİZ', OK_GREEN

        # --- Sayfa başlığı ve altlığı --------------------------------------
        def draw_header(canvas, doc, first_page):
            canvas.saveState()
            band_h = 30 * mm if first_page else 15 * mm
            canvas.setFillColor(NAVY)
            canvas.rect(0, PAGE_H - band_h, PAGE_W, band_h, stroke=0, fill=1)
            canvas.setFillColor(ACCENT)
            canvas.rect(0, PAGE_H - band_h, PAGE_W, 2.2, stroke=0, fill=1)

            if first_page:
                canvas.setFillColor(ACCENT)
                canvas.setFont(font_b, 8.5)
                canvas.drawString(MARGIN, PAGE_H - 11 * mm, "SYBERSCAN  ·  GÜVENLİK OPERASYONLARI")
                canvas.setFillColor(colors.white)
                canvas.setFont(font_b, 19)
                canvas.drawString(MARGIN, PAGE_H - 19 * mm, "Sızma Testi ve Zafiyet Analiz Raporu")
                canvas.setFillColor(colors.HexColor('#9FB3C8'))
                canvas.setFont(font_r, 8.5)
                canvas.drawString(
                    MARGIN, PAGE_H - 25 * mm,
                    f"Rapor Tarihi: {datetime.now().strftime('%d.%m.%Y %H:%M')}"
                    f"   |   Hedef Sistem: {target}"
                )
            else:
                canvas.setFillColor(colors.white)
                canvas.setFont(font_b, 9)
                canvas.drawString(MARGIN, PAGE_H - 10 * mm, "Sızma Testi ve Zafiyet Analiz Raporu")
                canvas.setFillColor(colors.HexColor('#9FB3C8'))
                canvas.setFont(font_r, 8)
                canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - 10 * mm, f"Hedef: {target}")
            canvas.restoreState()

        # İlk sayfa büyük başlık bandı, sonraki sayfalar ince bant kullandığı
        # için iki ayrı sayfa şablonu tanımlıyoruz; böylece devam sayfalarının
        # üstünde boşa giden alan kalmıyor.
        doc = BaseDocTemplate(
            file_path,
            pagesize=A4,
            leftMargin=MARGIN,
            rightMargin=MARGIN,
            topMargin=36 * mm,
            bottomMargin=20 * mm,
            title=f"SyberScan Zafiyet Raporu - {target}",
            author="SyberScan",
            subject="Sızma Testi ve Zafiyet Analizi",
        )
        bottom = 20 * mm
        frame_kw = dict(leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
        doc.addPageTemplates([
            PageTemplate(
                id='first',
                frames=[Frame(MARGIN, bottom, CONTENT_W, PAGE_H - 36 * mm - bottom,
                              id='f1', **frame_kw)],
                onPage=lambda c, d: draw_header(c, d, True),
            ),
            PageTemplate(
                id='later',
                frames=[Frame(MARGIN, bottom, CONTENT_W, PAGE_H - 23 * mm - bottom,
                              id='f2', **frame_kw)],
                onPage=lambda c, d: draw_header(c, d, False),
            ),
        ])

        story = [NextPageTemplate('later')]
        section_no = [0]

        def section(text):
            """Sol tarafı vurgu renginde şeritli, otomatik numaralı bölüm başlığı"""
            section_no[0] += 1
            t = Table([['', Paragraph(f"{section_no[0]}. {text}", styles['h2'])]],
                      colWidths=[3, CONTENT_W - 3])
            t.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), ACCENT),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (0, -1), 0),
                ('RIGHTPADDING', (0, 0), (0, -1), 0),
                ('LEFTPADDING', (1, 0), (1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 3),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
            ]))
            return t

        # ---------------- 1. Yönetici Özeti --------------------------------
        story.append(section("Yönetici Özeti"))
        story.append(Spacer(1, 9))

        gap = 6
        card_w = (CONTENT_W - 3 * gap) / 4
        kpis = [
            _kpi_card(str(len(findings)), 'AÇIK PORT', NAVY, styles),
            _kpi_card(str(counts['Kritik']), 'KRİTİK BULGU',
                      SEV_COLORS['Kritik'] if counts['Kritik'] else OK_GREEN, styles),
            _kpi_card(risk_label, 'GENEL RİSK', risk_color, styles),
            _kpi_card(str(duration).replace(' saniye', ' sn'), 'TARAMA SÜRESİ', ACCENT, styles),
        ]
        kpi_row = Table(
            [[kpis[0], '', kpis[1], '', kpis[2], '', kpis[3]]],
            colWidths=[card_w, gap, card_w, gap, card_w, gap, card_w],
        )
        kpi_row.setStyle(TableStyle([
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('LEFTPADDING', (0, 0), (-1, -1), 0),
            ('RIGHTPADDING', (0, 0), (-1, -1), 0),
            ('TOPPADDING', (0, 0), (-1, -1), 0),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
        ]))
        story.append(kpi_row)
        story.append(Spacer(1, 12))

        if findings:
            summary_text = (
                f"<b>{target}</b> adresli hedef sistem üzerinde gerçekleştirilen port taraması sonucunda "
                f"toplam <b>{len(findings)} adet açık port</b> tespit edilmiştir. Bulguların "
                f"<b>{counts['Kritik']} tanesi kritik</b>, {counts['Yüksek']} tanesi yüksek, "
                f"{counts['Orta']} tanesi orta ve {counts['Düşük']} tanesi düşük önem derecesindedir. "
                f"Hesaplanan risk skoru <b>{score}/100</b> olup sistemin genel güvenlik durumu "
                f"<b>{risk_label}</b> seviyesindedir. Aşağıdaki bölümlerde her bulgunun teknik detayı ve "
                f"uygulanması önerilen çözüm adımları yer almaktadır."
            )
        else:
            summary_text = (
                f"<b>{target}</b> adresli hedef sistem üzerinde gerçekleştirilen tarama sonucunda "
                f"taranan port aralığında <b>açık port tespit edilmemiştir</b>. Bu sonuç, hedef sistemin "
                f"ilgili portlarının kapalı olduğunu veya bir güvenlik duvarı tarafından filtrelendiğini "
                f"göstermektedir. Farklı port aralıkları ile taramanın tekrarlanması önerilir."
            )
        story.append(Paragraph(summary_text, styles['body']))
        story.append(Spacer(1, 12))

        if findings:
            story.append(_severity_bar(counts, len(findings)))
            story.append(Spacer(1, 3))
            story.append(_severity_legend(counts, styles))
            story.append(Spacer(1, 14))

        # ---------------- 2. Tarama Künyesi --------------------------------
        # ---------------- Önceki Taramaya Göre Değişim ---------------------
        if comparison:
            story.append(section("Önceki Taramaya Göre Değişim"))
            story.append(Spacer(1, 9))
            for parca in _comparison_block(comparison, styles, font_b):
                story.append(parca)
            story.append(Spacer(1, 16))

        story.append(section("Tarama Künyesi"))
        story.append(Spacer(1, 9))

        info_rows = []
        if scan_status:
            info_rows.append(('Tarama Durumu', scan_status))
        info_rows += [
            ('Hedef Sistem', target),
            ('Tespit Edilen İşletim Sistemi', os_info),
            ('Tarama Başlangıcı', scan_time),
            ('Toplam Tarama Süresi', duration),
            ('Kullanılan Yöntem', 'TCP Connect taraması, servis banner toplama ve TTL tabanlı OS tahmini'),
            ('Rapor Oluşturma Zamanı', datetime.now().strftime('%d.%m.%Y %H:%M:%S')),
        ]

        # TCP bağlantısı kurulan ama servis varlığı kanıtlanamayan portlar.
        # Açık port olarak sayılmadıkları için burada ayrıca belirtiliyor;
        # aksi halde raporu okuyan kişi bu bilgiden habersiz kalırdı.
        if unverified_ports:
            _liste = ", ".join(str(p) for p in sorted(unverified_ports)[:20])
            if len(unverified_ports) > 20:
                _liste += " …"
            info_rows.append((
                'Doğrulanamayan Bağlantılar',
                f"{_liste} — bu portlarda TCP bağlantısı kuruldu ancak servis "
                f"yanıtı alınamadı. Açık port olarak SAYILMADILAR; ağdaki bir "
                f"vekil sunucu veya güvenlik cihazı bağlantıyı karşılıyor olabilir."
            ))
        info_data = [
            [Paragraph(label, ParagraphStyle('il', parent=styles['cell'], fontName=font_b, textColor=NAVY)),
             Paragraph(_e(value), styles['cell'])]
            for label, value in info_rows
        ]
        info_table = Table(info_data, colWidths=[CONTENT_W * 0.34, CONTENT_W * 0.66])
        info_table.setStyle(TableStyle([
            ('ROWBACKGROUNDS', (0, 0), (-1, -1), [colors.white, BG_SOFT]),
            ('BOX', (0, 0), (-1, -1), 0.75, LINE),
            ('LINEBELOW', (0, 0), (-1, -2), 0.4, LINE),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 9),
            ('RIGHTPADDING', (0, 0), (-1, -1), 9),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ]))
        story.append(info_table)
        story.append(Spacer(1, 16))

        # ---------------- 3. Bulgular Tablosu ------------------------------
        story.append(section("Bulgular Özet Tablosu"))
        story.append(Spacer(1, 9))

        if findings:
            head = ['Port', 'Servis', 'Önem', 'Açıklama', 'Servis Banner']
            table_data = [[Paragraph(h, styles['cell_head']) for h in head]]

            sorted_findings = sorted(
                findings, key=lambda i: (SEV_ORDER.index(_severity(i)), i.get('port', 0))
            )
            for item in sorted_findings:
                sev = _severity(item)
                banner = str(item.get('banner') or '-')
                if len(banner) > 58:
                    banner = banner[:58] + '…'
                table_data.append([
                    Paragraph(f"<b>{_e(item.get('port'))}</b>", styles['cell']),
                    Paragraph(_e(item.get('service')), styles['cell']),
                    Paragraph(_upper_tr(sev), styles['cell_center']),
                    Paragraph(_e(item.get('desc')), styles['cell']),
                    Paragraph(_e(banner), styles['mono']),
                ])

            col_w = [CONTENT_W * w for w in (0.09, 0.17, 0.13, 0.29, 0.32)]
            summary_table = Table(table_data, colWidths=col_w, repeatRows=1)
            cmds = [
                ('BACKGROUND', (0, 0), (-1, 0), NAVY),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, BG_SOFT]),
                ('BOX', (0, 0), (-1, -1), 0.75, LINE),
                ('LINEBELOW', (0, 0), (-1, -1), 0.4, LINE),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 7),
                ('RIGHTPADDING', (0, 0), (-1, -1), 7),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ]
            # Önem sütununu satır bazında renklendir
            for row_idx, item in enumerate(sorted_findings, start=1):
                cmds.append(
                    ('BACKGROUND', (2, row_idx), (2, row_idx),
                     SEV_COLORS[_severity(item)])
                )
            summary_table.setStyle(TableStyle(cmds))
            story.append(summary_table)
        else:
            empty = Table([[Paragraph(
                "Taranan port aralığında açık port tespit edilmedi.", styles['cell']
            )]], colWidths=[CONTENT_W])
            empty.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), BG_FIX),
                ('LINEBEFORE', (0, 0), (0, -1), 2.5, OK_GREEN),
                ('BOX', (0, 0), (-1, -1), 0.75, LINE),
                ('LEFTPADDING', (0, 0), (-1, -1), 10),
                ('TOPPADDING', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 9),
            ]))
            story.append(empty)

        story.append(Spacer(1, 16))

        # ---------------- 4. Detaylı Bulgu Analizleri ----------------------
        if findings:
            story.append(section("Detaylı Bulgu Analizleri ve Çözüm Önerileri"))
            story.append(Spacer(1, 9))

            for idx, item in enumerate(sorted_findings, 1):
                story.append(KeepTogether(_finding_card(idx, item, styles)))
                story.append(Spacer(1, 8))

            story.append(Spacer(1, 8))

        # ---------------- 5. Kapsam ve Yasal Uyarı -------------------------
        story.append(section("Kapsam ve Yasal Uyarı"))
        story.append(Spacer(1, 9))
        story.append(Paragraph(
            "Bu rapor SyberScan tarafından otomatik olarak üretilmiştir ve yalnızca yukarıda belirtilen "
            "hedef sistem üzerinde, rapor tarihinde geçerli olan durumu yansıtmaktadır. Tarama; TCP "
            "bağlantı denemesi ve servis banner bilgisi toplama yöntemleriyle sınırlıdır, sömürü "
            "(exploitation) işlemi içermez. Bu nedenle listelenen bulgular potansiyel risk alanlarını "
            "gösterir; her bulgunun istismar edilebilirliği manuel doğrulama gerektirir. Raporun içeriği "
            "gizlidir ve yalnızca yetkili personel ile paylaşılmalıdır. Tarama işlemleri yalnızca sahibi "
            "olduğunuz veya yazılı izin aldığınız sistemler üzerinde gerçekleştirilmelidir.",
            styles['muted'],
        ))

        canvas_class = _make_canvas_class(font_r, font_b, str(target))
        doc.build(story, canvasmaker=canvas_class)
        return True
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"Rapor hatası: {e}")
        return False
