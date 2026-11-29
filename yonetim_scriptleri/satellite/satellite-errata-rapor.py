#!/usr/bin/env python3
# =============================================================================
# satellite-errata-rapor.py
# =============================================================================
# Satellite'a kayıtlı host'ların errata durumunu (güvenlik, hata düzeltme,
# geliştirme ve diğer güncellemeler) ayrıntılı olarak raporlar. Rapor bir
# LibreOffice tablosudur (ODS): özet, grafikler, host listesi, host-errata
# ayrıntısı, errata listesi, uygulama listesi, Content View eksikleri ve bilgi
# sayfası içerir.
#
# Script yalnızca OKUMA yapar. Satellite'ta ve host'larda hiçbir değişiklik
# yapmaz. Rapordaki komutlar yalnızca öneridir, script bunları çalıştırmaz.
#
# Terimler:
#   errata       : Red Hat'in yayınladığı güncelleme bildirimi (RHSA, RHBA, RHEA).
#   uygulanabilir: Errata host'u ilgilendiriyor (host'ta eski paket var).
#   kurulabilir  : Errata host'un Content View'unda (CV) var, hemen kurulabilir.
#                  Uygulanabilir ama kurulabilir olmayan errata, CV'nin yeni
#                  sürümü publish/promote edilmeden kurulamaz.
#
# Veri kaynakları (--kaynak):
#   api    : Satellite REST API (https://SATELLITE/api). Host başına errata
#            bilgisi alınır. ssh gerekmez.
#   sablon : Satellite'ın hazır "Host - Available Errata" rapor şablonu, REST
#            API ile çalıştırılır. Büyük ortamlarda en hızlı yoldur. ssh gerekmez.
#   hammer : Satellite üzerindeki hammer komutu. Script Satellite'ta çalışıyorsa
#            doğrudan, değilse --ssh ile verilen hedef üzerinden çalışır.
#
# Kullanım:
#   satellite-errata-rapor.py [SEÇENEKLER]
#   satellite-errata-rapor.py --help          (tüm seçenekler ve örnekler)
#
# Örnekler:
#   # Tüm errata (parametresiz), API ile, iç adres ve Katello CA ile:
#   SAT_USER=rapor SAT_PASSWORD=... ./satellite-errata-rapor.py \
#       --url https://sat.lab.akyuz.tech --ip 172.16.211.155 --ca katello-server-ca.crt
#   # Yalnızca kritik güvenlik errata'sı, hammer ile ssh üzerinden:
#   ./satellite-errata-rapor.py --kaynak hammer --ssh root@172.16.211.155 \
#       --tip guvenlik --onem kritik
#
# Çıkış kodları:
#   0  Rapor oluşturuldu.
#   1  Beklenmeyen hata (log dosyasına bakın).
#   2  Gerekli araç veya ortam eksik (nasıl kurulacağı ekrana yazılır).
#   3  Parametre hatası.
#   4  Bağlantı, sertifika, kimlik doğrulama veya yetki sorunu.
#   5  Satellite'tan beklenmeyen veri (arama hatası, şablon yok, bozuk cevap).
#   6  Rapor dosyası yazılamadı.
#   7  Rapor oluşturuldu ama bazı host'ların errata bilgisi alınamadı
#      (raporun "Bilgi" sayfasındaki uyarılara bakın).
#
# Gereksinim: Python 3.9 veya üstü. Yalnızca Python'un kendi kütüphanesi
# kullanılır, ek Python paketi gerekmez.
#
# Remzi AKYUZ - 2026.11.29
# =============================================================================

import argparse
import base64
import concurrent.futures
import datetime
import getpass
import http.client
import json
import netrc
import os
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import zipfile
from xml.sax.saxutils import escape as _xml_escape

# =============================================================================
# 1. SABİTLER
# =============================================================================

SURUM = "1.0.0"
PY_MIN = (3, 9)

CIKIS_TAMAM = 0
CIKIS_BEKLENMEYEN = 1
CIKIS_ARAC_EKSIK = 2
CIKIS_PARAMETRE = 3
CIKIS_BAGLANTI = 4
CIKIS_VERI = 5
CIKIS_YAZMA = 6
CIKIS_KISMI = 7

VARSAYILAN_URL = "https://sat.lab.akyuz.tech"
SABLON_ADI = "Host - Available Errata"
SAYFA_BOYUTU = 1000
HTTP_ZAMAN_ASIMI = 180
HTTP_DENEME = 3
SABLON_BEKLEME = 900
VARSAYILAN_ESKI_GUN = 7
VARSAYILAN_PARALEL = 4

TIPLER = ("security", "bugfix", "enhancement", "other")
TIP_ADI = {
    "security": "Güvenlik",
    "bugfix": "Hata düzeltme",
    "enhancement": "Geliştirme",
    "other": "Diğer",
}
ONEMLER = ("Critical", "Important", "Moderate", "Low")
ONEM_ADI = {
    "Critical": "Critical (kritik)",
    "Important": "Important (önemli)",
    "Moderate": "Moderate (orta)",
    "Low": "Low (düşük)",
    "": "-",
}
TIP_ESANLAM = {
    "security": "security", "guvenlik": "security", "güvenlik": "security",
    "bugfix": "bugfix", "hata": "bugfix", "hata-duzeltme": "bugfix",
    "enhancement": "enhancement", "gelistirme": "enhancement",
    "geliştirme": "enhancement",
    "other": "other", "diger": "other", "diğer": "other",
}
ONEM_ESANLAM = {
    "critical": "Critical", "kritik": "Critical",
    "important": "Important", "onemli": "Important", "önemli": "Important",
    "moderate": "Moderate", "orta": "Moderate",
    "low": "Low", "dusuk": "Low", "düşük": "Low",
}

# Rapor renkleri (arka plan, yazı).
RENK_KOYU = "#1F3864"
RENK_BASLIK = "#2F5597"
RENK_ONEM = {
    "Critical": ("#C00000", "#FFFFFF"),
    "Important": ("#F4B183", "#000000"),
    "Moderate": ("#FFE699", "#000000"),
    "Low": ("#BDD7EE", "#000000"),
    "": ("#EDEDED", "#000000"),
}
RENK_SAYI = {
    "Critical": ("#F8CBAD", "#C00000"),
    "Important": ("#FCE4D6", "#843C0C"),
    "Moderate": ("#FFF2CC", "#7F6000"),
    "Low": ("#DDEBF7", "#1F3864"),
}
RENK_TIP = {
    "security": "#C00000",
    "bugfix": "#2F5597",
    "enhancement": "#70AD47",
    "other": "#A5A5A5",
}
RENK_GRAFIK_KURULABILIR = "#70AD47"
RENK_GRAFIK_KURULAMAZ = "#C00000"


# =============================================================================
# 2. HATA SINIFI VE KAYIT (LOG)
# =============================================================================

class RaporHatasi(Exception):
    """Scriptin bilinen bir nedenle durması. kod: çıkış kodu."""

    def __init__(self, mesaj, kod=CIKIS_BEKLENMEYEN, cozum=None):
        super().__init__(mesaj)
        self.kod = kod
        self.cozum = cozum or []


class Kayit:
    """Ekrana ve log dosyasına aynı anda yazar. Log dosyası açılmadan önceki
    satırlar bellekte tutulur ve dosya açılınca yazılır."""

    def __init__(self):
        self._dosya = None
        self._bekleyen = []
        self.sessiz = False

    def dosya_ac(self, yol):
        dizin = os.path.dirname(os.path.abspath(yol))
        os.makedirs(dizin, exist_ok=True)
        self._dosya = open(yol, "a", encoding="utf-8")
        for satir in self._bekleyen:
            self._dosya.write(satir + "\n")
        self._bekleyen = []
        self._dosya.flush()

    def kapat(self):
        if self._dosya:
            self._dosya.close()
            self._dosya = None

    def yaz(self, etiket, mesaj):
        zaman = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        satirlar = str(mesaj).splitlines() or [""]
        for parca in satirlar:
            satir = "%s [%s] %s" % (zaman, etiket, parca)
            if not self.sessiz:
                hedef = sys.stderr if etiket in ("SORUN", "UYARI") else sys.stdout
                print("[%s] %s" % (etiket, parca), file=hedef, flush=True)
            if self._dosya:
                self._dosya.write(satir + "\n")
                self._dosya.flush()
            else:
                self._bekleyen.append(satir)

    def bilgi(self, m):
        self.yaz("BILGI", m)

    def tamam(self, m):
        self.yaz("TAMAM", m)

    def atla(self, m):
        self.yaz("ATLANDI", m)

    def uyari(self, m):
        self.yaz("UYARI", m)

    def sorun(self, m):
        self.yaz("SORUN", m)


LOG = Kayit()


# =============================================================================
# 3. YARDIMCI FONKSİYONLAR
# =============================================================================

def tip_normallestir(tip):
    """Satellite'ın errata tipini 4 gruptan birine çevirir.
    EPEL'in 'unspecified', 'newpackage' gibi tipleri 'other' olur."""
    deger = (tip or "").strip().lower()
    if deger in ("security", "bugfix", "enhancement"):
        return deger
    return "other"


def onem_normallestir(onem):
    """Severity değerini Critical/Important/Moderate/Low veya boş yapar."""
    deger = (onem or "").strip().capitalize()
    if deger in ONEMLER:
        return deger
    return ""


def tarih_coz(metin):
    """Satellite tarih metnini datetime'a çevirir. Çözemezse None döner.
    Örnekler: '2026-11-29 07:59:31 UTC', '2026-11-29T07:59:31Z', '2026-11-25'."""
    if not metin:
        return None
    deger = str(metin).strip()
    bicimler = (
        ("%Y-%m-%d %H:%M:%S UTC", True),
        ("%Y-%m-%dT%H:%M:%SZ", True),
        ("%Y-%m-%dT%H:%M:%S.%fZ", True),
        ("%Y-%m-%d %H:%M:%S", True),
        ("%Y-%m-%d", False),
    )
    for bicim, utc in bicimler:
        try:
            sonuc = datetime.datetime.strptime(deger, bicim)
        except ValueError:
            continue
        if utc:
            sonuc = sonuc.replace(tzinfo=datetime.timezone.utc)
        return sonuc
    # '2026-11-29T07:59:31+03:00' gibi biçimler
    try:
        return datetime.datetime.fromisoformat(deger.replace("Z", "+00:00"))
    except ValueError:
        return None


def yerel_saat(zaman):
    """UTC zamanı bu makinenin saat dilimine çevirir (saat dilimi bilgisi atılır)."""
    if zaman is None:
        return None
    if zaman.tzinfo is None:
        return zaman
    return zaman.astimezone().replace(tzinfo=None)


def liste_coz(metin, esanlam, ad):
    """'guvenlik,bugfix' gibi virgüllü listeyi doğrular ve normal değerlere çevirir."""
    if not metin:
        return []
    sonuc = []
    for parca in str(metin).split(","):
        anahtar = parca.strip().lower()
        if not anahtar:
            continue
        if anahtar not in esanlam:
            gecerli = ", ".join(sorted(esanlam))
            raise RaporHatasi(
                "%s için geçersiz değer: '%s'. Geçerli değerler: %s" % (ad, parca.strip(), gecerli),
                CIKIS_PARAMETRE)
        deger = esanlam[anahtar]
        if deger not in sonuc:
            sonuc.append(deger)
    return sonuc


def bin_ayir(sayi):
    """9206 -> '9.206' (Türkçe binlik ayracı)."""
    return "{:,}".format(int(sayi)).replace(",", ".")


def errata_baglantisi(errata_id):
    """Errata için açıklama sayfası adresi. Bilinmeyen biçimde boş döner."""
    if errata_id.startswith(("RHSA-", "RHBA-", "RHEA-")):
        return "https://access.redhat.com/errata/" + errata_id
    if errata_id.startswith("FEDORA-"):
        return "https://bodhi.fedoraproject.org/updates/" + errata_id
    return ""


def errata_arama_ifadesi(tipler, onemler):
    """Satellite errata araması için ifade üretir. Filtre yoksa boş döner.
    'other' tipi aramayla ifade edilemediği için o durumda boş döner;
    filtre her durumda script içinde de ayrıca uygulanır."""
    if onemler:
        parca = " or ".join("severity = %s" % o for o in onemler)
        return "type = security and (%s)" % parca
    standart = [t for t in tipler if t != "other"]
    if tipler and "other" not in tipler and len(standart) < 3:
        return "(%s)" % " or ".join("type = %s" % t for t in standart)
    return ""


# =============================================================================
# 4. PARAMETRELER
# =============================================================================

class _Ayristirici(argparse.ArgumentParser):
    """argparse kendi hatalarında 2 koduyla çıkar; bu scriptte 2 'araç eksik' demek.
    Parametre hataları 3 koduyla bildirilsin diye hata yöntemi değiştirildi."""

    def error(self, message):
        raise RaporHatasi("Parametre hatası: %s (yardım için --help)" % message, CIKIS_PARAMETRE)


def parametreleri_al(argv):
    aciklama = (
        "Satellite'a kayıtlı host'ların errata (güvenlik, hata düzeltme, geliştirme) "
        "durumunu LibreOffice tablosu (ODS) olarak raporlar. Yalnızca okuma yapar.")
    ornek = """
Örnekler:
  # Tüm errata, API ile (iç adres + Katello CA):
  SAT_USER=rapor SAT_PASSWORD=... %(prog)s --url https://sat.lab.akyuz.tech \\
      --ip 172.16.211.155 --ca /etc/pki/katello-server-ca.crt

  # Yalnızca kritik güvenlik errata'sı:
  %(prog)s --tip guvenlik --onem kritik

  # hammer ile, ssh üzerinden:
  %(prog)s --kaynak hammer --ssh root@172.16.211.155

  # Yalnızca ön kontrolleri çalıştır:
  %(prog)s --kontrol

Şifre şu sırayla aranır: SAT_PASSWORD ortam değişkeni, --parola-dosyasi,
~/.netrc, en son ekrandan sorulur. Şifre komut satırında verilmez.

Tip değerleri : security|guvenlik, bugfix|hata, enhancement|gelistirme, other|diger
Önem değerleri: critical|kritik, important|onemli, moderate|orta, low|dusuk
--onem verilirse yalnızca güvenlik (security) errata'sı raporlanır.

Çıkış kodları: 0 tamam, 1 beklenmeyen hata, 2 araç eksik, 3 parametre hatası,
4 bağlantı/yetki, 5 Satellite verisi hatalı, 6 rapor yazılamadı,
7 rapor oluştu ama bazı host'ların bilgisi alınamadı.
"""
    p = _Ayristirici(
        prog=os.path.basename(sys.argv[0]),
        description=aciklama, epilog=ornek,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    g = p.add_argument_group("Veri kaynağı")
    g.add_argument("--kaynak", choices=("api", "sablon", "hammer"), default="api",
                   help="Veri kaynağı (varsayılan: api).")
    g.add_argument("--url", default=os.environ.get("SAT_URL", VARSAYILAN_URL),
                   help="Satellite adresi (varsayılan: SAT_URL veya %s)." % VARSAYILAN_URL)
    g.add_argument("--ip", default=os.environ.get("SAT_IP"),
                   help="Bağlantının yapılacağı IP. Sertifika kontrolünde --url'deki ad kullanılır "
                        "(ad, istemcide başka bir IP'ye çözülüyorsa).")
    g.add_argument("--ca", default=os.environ.get("SAT_CA"),
                   help="Satellite'ın CA sertifikası (katello-server-ca.crt). Verilmezse sistemin "
                        "güvendiği sertifikalar kullanılır.")
    g.add_argument("--insecure", action="store_true",
                   help="Sertifika doğrulamasını kapatır. Yalnızca deneme için kullanın.")
    g.add_argument("--kullanici", default=os.environ.get("SAT_USER"),
                   help="API kullanıcısı (varsayılan: SAT_USER ortam değişkeni).")
    g.add_argument("--parola-dosyasi",
                   help="Şifrenin tek satır olarak yazılı olduğu dosya (izni 600 olmalı).")
    g.add_argument("--ssh", dest="ssh_hedef", default=os.environ.get("SAT_SSH"),
                   help="hammer kaynağı için ssh hedefi, örnek: root@172.16.211.155. "
                        "Verilmezse hammer bu makinede çalıştırılır.")
    g.add_argument("--organizasyon", help="Yalnızca bu organizasyondaki host'lar.")
    f = p.add_argument_group("Filtre")
    f.add_argument("--tip", help="Raporlanacak errata tipleri, virgülle ayrılmış. "
                                 "Verilmezse tümü raporlanır.")
    f.add_argument("--onem", help="Güvenlik önem dereceleri, virgülle ayrılmış. "
                                  "Verilirse yalnızca güvenlik errata'sı raporlanır.")
    f.add_argument("--host-ara", help="Satellite host araması, örnek: 'hostgroup = web'.")
    f.add_argument("--kapsam", choices=("applicable", "installable"), default="applicable",
                   help="applicable: uygulanabilir tüm errata (kurulabilir olanlar ayrıca "
                        "işaretlenir). installable: yalnızca kurulabilir olanlar. "
                        "(varsayılan: applicable)")
    o = p.add_argument_group("Çıktı")
    o.add_argument("--cikti", help="Rapor dosyası (.ods). Varsayılan: "
                                   "./satellite-errata-raporu-YYYYAAGG-SSDD.ods")
    o.add_argument("--log", help="Log dosyası. Varsayılan: rapor dosyasıyla aynı ad, .log uzantılı.")
    o.add_argument("--json", dest="json_yol",
                   help="Toplanan veriyi ayrıca bu JSON dosyasına yazar (karşılaştırma için).")
    o.add_argument("--force", action="store_true",
                   help="Rapor dosyası varsa üzerine yazar (eski dosya .yedek-ZAMAN olarak saklanır).")
    d = p.add_argument_group("Diğer")
    d.add_argument("--eski-gun", type=int, default=VARSAYILAN_ESKI_GUN,
                   help="Bu kadar gündür Satellite'a bağlanmayan host 'eski bilgi' olarak "
                        "işaretlenir (varsayılan: %d)." % VARSAYILAN_ESKI_GUN)
    d.add_argument("--paralel", type=int, default=VARSAYILAN_PARALEL,
                   help="api kaynağında aynı anda sorgulanan host sayısı (varsayılan: %d)."
                        % VARSAYILAN_PARALEL)
    d.add_argument("--zaman-asimi", type=int, default=HTTP_ZAMAN_ASIMI,
                   help="Tek bir istek için en uzun bekleme, saniye (varsayılan: %d)."
                        % HTTP_ZAMAN_ASIMI)
    d.add_argument("--kontrol", action="store_true",
                   help="Yalnızca ön kontrolleri yapar, rapor oluşturmaz.")
    d.add_argument("--version", action="version", version="%(prog)s " + SURUM)
    args = p.parse_args(argv)

    args.tipler = liste_coz(args.tip, TIP_ESANLAM, "--tip")
    args.onemler = liste_coz(args.onem, ONEM_ESANLAM, "--onem")
    if args.onemler and args.tipler and "security" not in args.tipler:
        raise RaporHatasi("--onem yalnızca güvenlik (security) errata'sı için geçerlidir; "
                          "--tip içinde security olmalı.", CIKIS_PARAMETRE)
    if args.onemler:
        args.tipler = ["security"]
    if args.eski_gun < 1:
        raise RaporHatasi("--eski-gun en az 1 olmalı.", CIKIS_PARAMETRE)
    if not 1 <= args.paralel <= 16:
        raise RaporHatasi("--paralel 1 ile 16 arasında olmalı.", CIKIS_PARAMETRE)
    if args.zaman_asimi < 10:
        raise RaporHatasi("--zaman-asimi en az 10 saniye olmalı.", CIKIS_PARAMETRE)
    url = urllib.parse.urlparse(args.url)
    if url.scheme != "https" or not url.hostname:
        raise RaporHatasi("--url https:// ile başlayan bir adres olmalı: %s" % args.url,
                          CIKIS_PARAMETRE)
    args.sat_ad = url.hostname
    args.sat_port = url.port or 443
    args.url = "https://%s%s" % (url.hostname, "" if args.sat_port == 443 else ":%d" % args.sat_port)
    if args.ca and args.insecure:
        raise RaporHatasi("--ca ve --insecure birlikte kullanılamaz.", CIKIS_PARAMETRE)
    if args.ssh_hedef and args.kaynak != "hammer":
        LOG.uyari("--ssh yalnızca hammer kaynağında kullanılır; %s kaynağında dikkate alınmıyor."
                  % args.kaynak)
    if not args.cikti:
        args.cikti = "satellite-errata-raporu-%s.ods" % datetime.datetime.now().strftime("%Y%m%d-%H%M")
    if not args.cikti.lower().endswith(".ods"):
        raise RaporHatasi("--cikti .ods uzantılı olmalı: %s" % args.cikti, CIKIS_PARAMETRE)
    args.cikti = os.path.abspath(args.cikti)
    if not args.log:
        args.log = args.cikti[:-4] + ".log"
    return args


def filtre_metni(args):
    """Rapora yazılacak filtre açıklaması."""
    parcalar = []
    if args.tipler:
        parcalar.append("Tip: " + ", ".join(TIP_ADI[t] for t in args.tipler))
    else:
        parcalar.append("Tip: tümü")
    if args.onemler:
        parcalar.append("Önem: " + ", ".join(args.onemler))
    if args.host_ara:
        parcalar.append("Host araması: " + args.host_ara)
    if args.organizasyon:
        parcalar.append("Organizasyon: " + args.organizasyon)
    parcalar.append("Kapsam: " + ("uygulanabilir (kurulabilir olanlar işaretli)"
                                  if args.kapsam == "applicable" else "yalnızca kurulabilir"))
    return " | ".join(parcalar)


# =============================================================================
# 5. KİMLİK BİLGİSİ
# =============================================================================

def parola_al(args):
    """Şifreyi ortam değişkeni, parola dosyası veya ~/.netrc'den alır.
    Bulamazsa None döner (ekrandan sorma işi kimlik_al'dadır)."""
    if os.environ.get("SAT_PASSWORD"):
        LOG.bilgi("Şifre SAT_PASSWORD ortam değişkeninden alındı.")
        return os.environ["SAT_PASSWORD"]
    if args.parola_dosyasi:
        yol = os.path.expanduser(args.parola_dosyasi)
        try:
            durum = os.stat(yol)
        except OSError as hata:
            raise RaporHatasi("Parola dosyası okunamadı: %s (%s)" % (yol, hata.strerror),
                              CIKIS_PARAMETRE) from None
        if durum.st_mode & 0o077:
            LOG.uyari("Parola dosyasını başka kullanıcılar da okuyabiliyor. Düzeltmek için: "
                      "chmod 600 %s" % yol)
        with open(yol, encoding="utf-8") as dosya:
            parola = dosya.readline().rstrip("\r\n")
        if not parola:
            raise RaporHatasi("Parola dosyası boş: %s" % yol, CIKIS_PARAMETRE)
        LOG.bilgi("Şifre parola dosyasından alındı: %s" % yol)
        return parola
    try:
        kayit = netrc.netrc().authenticators(args.sat_ad)
    except (OSError, netrc.NetrcParseError):
        kayit = None
    if kayit and kayit[2]:
        if not args.kullanici:
            args.kullanici = kayit[0]
        LOG.bilgi("Kullanıcı/şifre ~/.netrc dosyasından alındı.")
        return kayit[2]
    return None


def kimlik_al(args):
    """(kullanıcı, şifre) döner. Eksik bilgi yalnızca terminal varsa sorulur."""
    parola = parola_al(args)
    etkilesimli = sys.stdin.isatty()
    if not args.kullanici:
        if not etkilesimli:
            raise RaporHatasi("API kullanıcısı verilmedi.", CIKIS_PARAMETRE,
                              ["--kullanici, SAT_USER ortam değişkeni veya ~/.netrc ile verin."])
        args.kullanici = input("Satellite kullanıcısı: ").strip()
        if not args.kullanici:
            raise RaporHatasi("API kullanıcısı boş bırakıldı.", CIKIS_PARAMETRE)
    if parola is None:
        if not etkilesimli:
            raise RaporHatasi(
                "Satellite şifresi bulunamadı.", CIKIS_PARAMETRE,
                ["Şifreyi SAT_PASSWORD ortam değişkeniyle, --parola-dosyasi ile veya ~/.netrc "
                 "dosyasıyla verin. Örnek ~/.netrc satırı:",
                 "  machine %s login KULLANICI password SIFRE   (dosya izni: chmod 600 ~/.netrc)"
                 % args.sat_ad])
        parola = getpass.getpass("Satellite şifresi (%s): " % args.kullanici)
    return args.kullanici, parola


# =============================================================================
# 6. SATELLITE REST API İSTEMCİSİ
# =============================================================================

class _IpHttpsBaglanti(http.client.HTTPSConnection):
    """Belirtilen IP'ye bağlanır, sertifika kontrolünde ise asıl adı kullanır."""

    def __init__(self, host, ip, port, context, timeout):
        super().__init__(host, port=port, context=context, timeout=timeout)
        self._hedef_ip = ip
        self._ssl_baglam = context

    def connect(self):
        soket = socket.create_connection((self._hedef_ip, self.port), self.timeout)
        self.sock = self._ssl_baglam.wrap_socket(soket, server_hostname=self.host)


class SatelliteApi:
    """Satellite REST API'sine yalnızca okuma amaçlı istek gönderir
    (rapor şablonu çalıştırma isteği hariç; o da yalnızca rapor üretir)."""

    def __init__(self, args, kullanici, parola):
        self.ad = args.sat_ad
        self.port = args.sat_port
        self.ip = args.ip
        self.zaman_asimi = args.zaman_asimi
        if args.insecure:
            baglam = ssl.create_default_context()
            baglam.check_hostname = False
            baglam.verify_mode = ssl.CERT_NONE
        elif args.ca:
            baglam = ssl.create_default_context(cafile=args.ca)
            # Python 3.13 ve üstü VERIFY_X509_STRICT ile CA'da 'Basic Constraints'
            # uzantısının kritik işaretli olmasını ister. Katello'nun ürettiği CA'da
            # bu işaret yok ve doğrulama başarısız olur (Satellite 6.19.6'da denendi).
            # Kullanıcının açıkça verdiği CA için yalnızca bu katı kontrol kapatılır;
            # zincir ve ad doğrulaması yapılmaya devam eder.
            baglam.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        else:
            baglam = ssl.create_default_context()
        self.baglam = baglam
        kimlik = base64.b64encode(("%s:%s" % (kullanici, parola)).encode("utf-8")).decode("ascii")
        self.basliklar = {
            "Authorization": "Basic " + kimlik,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "satellite-errata-rapor/" + SURUM,
        }

    def _baglanti(self):
        if self.ip:
            return _IpHttpsBaglanti(self.ad, self.ip, self.port, self.baglam, self.zaman_asimi)
        return http.client.HTTPSConnection(self.ad, port=self.port, context=self.baglam,
                                           timeout=self.zaman_asimi)

    def istek(self, yontem, yol, parametreler=None, govde=None, kabul=(200,)):
        """Tek istek gönderir. (durum_kodu, json_veya_None) döner.
        Geçici hatalarda (zaman aşımı, 502/503/504) HTTP_DENEME kez dener."""
        if parametreler:
            yol = yol + "?" + urllib.parse.urlencode(parametreler)
        veri = json.dumps(govde).encode("utf-8") if govde is not None else None
        son_hata = None
        for deneme in range(1, HTTP_DENEME + 1):
            baglanti = self._baglanti()
            try:
                baglanti.request(yontem, yol, body=veri, headers=self.basliklar)
                cevap = baglanti.getresponse()
                ham = cevap.read()
                kod = cevap.status
            except ssl.SSLCertVerificationError as hata:
                raise RaporHatasi(
                    "Sertifika doğrulanamadı (%s): %s" % (self.ad, hata.verify_message),
                    CIKIS_BAGLANTI,
                    ["Satellite'ın CA sertifikasını indirip --ca ile verin:",
                     "  curl -o katello-server-ca.crt http://%s/pub/katello-server-ca.crt"
                     % (self.ip or self.ad),
                     "Sertifikanın doğru olduğunu Satellite yöneticisiyle doğrulayın."]) from None
            except (socket.timeout, TimeoutError):
                son_hata = "zaman aşımı (%s sn)" % self.zaman_asimi
                LOG.uyari("İstek zaman aşımına uğradı (%d/%d): %s" % (deneme, HTTP_DENEME, yol[:120]))
                time.sleep(2 * deneme)
                continue
            except (OSError, http.client.HTTPException) as hata:
                son_hata = str(hata)
                if deneme == HTTP_DENEME:
                    break
                LOG.uyari("Bağlantı hatası (%d/%d): %s" % (deneme, HTTP_DENEME, hata))
                time.sleep(2 * deneme)
                continue
            finally:
                baglanti.close()
            if kod in (502, 503, 504) and deneme < HTTP_DENEME:
                LOG.uyari("Satellite geçici hata verdi (HTTP %d), tekrar deneniyor." % kod)
                time.sleep(3 * deneme)
                continue
            return kod, self._json_coz(kod, ham, yol, kabul)
        raise RaporHatasi(
            "Satellite'a bağlanılamadı (%s:%s): %s" % (self.ip or self.ad, self.port, son_hata),
            CIKIS_BAGLANTI,
            ["Ağ bağlantısını (VPN, güvenlik duvarı) ve adresin doğru olduğunu kontrol edin.",
             "Ad başka bir IP'ye çözülüyorsa --ip ile Satellite'ın IP'sini verin."])

    def _json_coz(self, kod, ham, yol, kabul):
        metin = ham.decode("utf-8", errors="replace")
        if kod == 401:
            raise RaporHatasi("Kimlik doğrulama başarısız (HTTP 401). Kullanıcı adı veya şifre hatalı.",
                              CIKIS_BAGLANTI)
        if kod == 403:
            raise RaporHatasi(
                "Yetki yok (HTTP 403): %s" % yol.split("?")[0], CIKIS_BAGLANTI,
                ["Kullanıcıya en az 'Viewer' rolü ve rapor şablonu için 'Reports Manager' "
                 "veya 'view_report_templates, generate_report_templates' izinleri verilmeli."])
        if kod not in kabul:
            ozet = metin[:300].replace("\n", " ")
            raise RaporHatasi("Satellite beklenmeyen cevap verdi (HTTP %d) %s: %s"
                              % (kod, yol.split("?")[0], ozet), CIKIS_VERI)
        if not metin.strip():
            return None
        try:
            veri = json.loads(metin)
        except ValueError:
            raise RaporHatasi("Satellite cevabı JSON değil: %s ..." % metin[:200], CIKIS_VERI) from None
        if isinstance(veri, dict) and veri.get("error"):
            raise RaporHatasi("Satellite arama hatası: %s" % veri["error"], CIKIS_VERI)
        return veri

    def get(self, yol, parametreler=None):
        return self.istek("GET", yol, parametreler)[1]

    def sayfali_get(self, yol, parametreler=None):
        """Tüm sayfaları okuyup 'results' listesini birleştirir."""
        parametreler = dict(parametreler or {})
        parametreler["per_page"] = SAYFA_BOYUTU
        sonuc = []
        sayfa = 1
        while True:
            parametreler["page"] = sayfa
            veri = self.get(yol, parametreler)
            if not isinstance(veri, dict) or "results" not in veri:
                raise RaporHatasi("Beklenmeyen liste cevabı: %s" % yol, CIKIS_VERI)
            kayitlar = veri["results"] or []
            sonuc.extend(kayitlar)
            toplam = veri.get("subtotal")
            if toplam is None:
                toplam = veri.get("total") or 0
            if not kayitlar or len(sonuc) >= toplam:
                break
            sayfa += 1
        return sonuc


# =============================================================================
# 7. HAMMER ÇALIŞTIRICI
# =============================================================================

class Hammer:
    """hammer komutunu yerelde veya ssh üzerinden çalıştırır."""

    def __init__(self, ssh_hedef, zaman_asimi):
        self.ssh_hedef = ssh_hedef
        self.zaman_asimi = zaman_asimi

    def _komut(self, uzak):
        if self.ssh_hedef:
            return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
                    self.ssh_hedef, " ".join(shlex.quote(x) for x in uzak)]
        return uzak

    def calistir(self, parcalar, json_bekle=True, zaman_asimi=None):
        """hammer'ı çalıştırır, JSON çıktıyı çözer. Hata durumunda RaporHatasi."""
        komut = self._komut(parcalar)
        try:
            sonuc = subprocess.run(komut, capture_output=True, stdin=subprocess.DEVNULL,
                                   timeout=zaman_asimi or self.zaman_asimi * 4)
        except subprocess.TimeoutExpired:
            raise RaporHatasi("Komut zaman aşımına uğradı: %s" % " ".join(parcalar[:4]),
                              CIKIS_BAGLANTI) from None
        except OSError as hata:
            raise RaporHatasi("Komut çalıştırılamadı (%s): %s" % (komut[0], hata.strerror),
                              CIKIS_ARAC_EKSIK) from None
        cikti = sonuc.stdout.decode("utf-8", errors="replace")
        hata_metni = sonuc.stderr.decode("utf-8", errors="replace").strip()
        if sonuc.returncode == 255 and self.ssh_hedef:
            raise RaporHatasi("ssh bağlantısı kurulamadı (%s): %s" % (self.ssh_hedef, hata_metni),
                              CIKIS_BAGLANTI,
                              ["Anahtarla şifresiz bağlantı gerekir: ssh-copy-id %s" % self.ssh_hedef])
        if sonuc.returncode != 0:
            metin = (hata_metni or cikti).strip()[:400]
            kod = CIKIS_VERI
            # Gerçek hammer 3.18: yanlış şifrede "Access denied ... Missing one of the
            # required permissions" yazar ve 77 koduyla çıkar.
            if sonuc.returncode == 77 or re.search(
                    r"(?i)access denied|invalid username or password|unable to authenticate|"
                    r"missing one of the required permissions", metin):
                kod = CIKIS_BAGLANTI
            raise RaporHatasi("hammer hata verdi (rc=%d): %s\nKomut: hammer %s"
                              % (sonuc.returncode, metin, " ".join(parcalar[1:6])), kod)
        if not json_bekle:
            return cikti
        try:
            return json.loads(cikti) if cikti.strip() else []
        except ValueError:
            raise RaporHatasi("hammer çıktısı JSON değil: %s ..." % cikti[:200], CIKIS_VERI) from None

    def json(self, *parcalar, zaman_asimi=None):
        return self.calistir(["hammer", "--output", "json"] + list(parcalar),
                             zaman_asimi=zaman_asimi)


# =============================================================================
# 8. ÖN KONTROLLER
# =============================================================================

def kontrol_python():
    if sys.version_info < PY_MIN:
        raise RaporHatasi(
            "Python %d.%d veya üstü gerekir, bu makinede %d.%d var."
            % (PY_MIN + sys.version_info[:2]), CIKIS_ARAC_EKSIK,
            ["RHEL 8 : sudo dnf install python39   (sonra: python3.9 %s ...)" % sys.argv[0],
             "RHEL 9/10, Fedora: sudo dnf install python3"])
    LOG.tamam("Python %s uygun." % sys.version.split()[0])
    # Python'un kendi modülleri; RHEL'de python3 paketiyle gelir.
    eksik = []
    for modul in ("ssl", "zipfile", "json", "netrc", "concurrent.futures", "xml.sax.saxutils"):
        try:
            __import__(modul)
        except ImportError:
            eksik.append(modul)
    if eksik:
        raise RaporHatasi("Python modülleri eksik: %s" % ", ".join(eksik), CIKIS_ARAC_EKSIK,
                          ["sudo dnf install python3 python3-libs openssl-libs"])
    LOG.tamam("Gerekli Python modülleri var (ek paket gerekmez).")


def kontrol_cikti(args):
    dizin = os.path.dirname(args.cikti)
    if not os.path.isdir(dizin):
        raise RaporHatasi("Çıktı dizini yok: %s" % dizin, CIKIS_PARAMETRE,
                          ["Dizini oluşturun: mkdir -p %s" % shlex.quote(dizin)])
    if not os.access(dizin, os.W_OK):
        raise RaporHatasi("Çıktı dizinine yazma izni yok: %s" % dizin, CIKIS_YAZMA)
    if os.path.exists(args.cikti):
        if not args.force:
            raise RaporHatasi("Rapor dosyası zaten var: %s" % args.cikti, CIKIS_PARAMETRE,
                              ["Başka bir ad verin (--cikti) veya üzerine yazmak için --force kullanın."])
        LOG.uyari("Rapor dosyası var; --force verildiği için yedeklenip yeniden yazılacak.")
    LOG.tamam("Çıktı dizini yazılabilir: %s" % dizin)


def kontrol_api(args):
    """Ağ, sertifika, kimlik ve yetki kontrolü. SatelliteApi nesnesi döner."""
    if args.ca:
        if not os.path.isfile(args.ca) or not os.access(args.ca, os.R_OK):
            raise RaporHatasi("CA dosyası okunamıyor: %s" % args.ca, CIKIS_PARAMETRE,
                              ["İndirmek için: curl -o katello-server-ca.crt "
                               "http://%s/pub/katello-server-ca.crt" % (args.ip or args.sat_ad)])
        LOG.tamam("CA dosyası okunabilir: %s" % args.ca)
    elif args.insecure:
        LOG.uyari("Sertifika doğrulaması KAPALI (--insecure). Yalnızca deneme için kullanın.")
    else:
        LOG.bilgi("--ca verilmedi; sistemin güvendiği sertifikalar kullanılacak.")
    hedef = args.ip or args.sat_ad
    try:
        adres = socket.getaddrinfo(hedef, args.sat_port, proto=socket.IPPROTO_TCP)[0][4][0]
    except socket.gaierror as hata:
        raise RaporHatasi("Ad çözülemedi: %s (%s)" % (hedef, hata.strerror), CIKIS_BAGLANTI,
                          ["DNS veya /etc/hosts ayarını kontrol edin ya da --ip ile IP verin."]) from None
    try:
        socket.create_connection((adres, args.sat_port), timeout=10).close()
    except OSError as hata:
        raise RaporHatasi("Satellite'ın %s portuna ulaşılamıyor (%s): %s"
                          % (args.sat_port, adres, hata.strerror or hata), CIKIS_BAGLANTI,
                          ["VPN ve güvenlik duvarını kontrol edin."]) from None
    LOG.tamam("Ağ erişimi var: %s -> %s:%s" % (args.sat_ad, adres, args.sat_port))
    kullanici, parola = kimlik_al(args)
    api = SatelliteApi(args, kullanici, parola)
    durum = api.get("/api/status")
    args.satellite_surum = (durum or {}).get("satellite_version") or (durum or {}).get("version") or "?"
    LOG.tamam("Sertifika ve kimlik doğrulandı. Satellite sürümü: %s" % args.satellite_surum)
    api.get("/api/v2/hosts", {"per_page": 1})
    LOG.tamam("Kullanıcının host listesini okuma yetkisi var.")
    if args.kaynak == "sablon":
        args.sablon_id = sablon_id_bul(api)
    return api


def sablon_id_bul(api):
    veri = api.get("/api/report_templates", {"search": 'name = "%s"' % SABLON_ADI})
    kayitlar = (veri or {}).get("results") or []
    if not kayitlar:
        raise RaporHatasi("Rapor şablonu bulunamadı: %s" % SABLON_ADI, CIKIS_VERI,
                          ["Şablon Satellite ile birlikte gelir. Kullanıcının şablonu görme yetkisini ve "
                           "şablonun organizasyon/konum atamasını kontrol edin."])
    LOG.tamam("Rapor şablonu bulundu: %s (id %s)" % (SABLON_ADI, kayitlar[0]["id"]))
    return kayitlar[0]["id"]


def kontrol_hammer(args):
    """ssh ve hammer kontrolü. Hammer nesnesi döner."""
    if args.ssh_hedef:
        if not shutil.which("ssh"):
            raise RaporHatasi("ssh komutu bu makinede yok.", CIKIS_ARAC_EKSIK,
                              ["Kurulum: sudo dnf install openssh-clients"])
        LOG.tamam("ssh komutu var: %s" % shutil.which("ssh"))
        hammer = Hammer(args.ssh_hedef, args.zaman_asimi)
        cikti = hammer.calistir(["sh", "-c", "command -v hammer || echo HAMMER_YOK"],
                                json_bekle=False, zaman_asimi=60).strip()
        if "HAMMER_YOK" in cikti:
            raise RaporHatasi("Hedef makinede (%s) hammer yok." % args.ssh_hedef, CIKIS_ARAC_EKSIK,
                              ["Satellite sunucusunda kurulum: satellite-maintain packages install satellite-cli",
                               "veya --kaynak api / --kaynak sablon kullanın (ssh gerekmez)."])
        LOG.tamam("ssh bağlantısı çalışıyor, hedefte hammer var: %s:%s" % (args.ssh_hedef, cikti))
    else:
        yol = shutil.which("hammer")
        if not yol:
            raise RaporHatasi("hammer bu makinede yok.", CIKIS_ARAC_EKSIK,
                              ["Satellite sunucusunda: satellite-maintain packages install satellite-cli",
                               "Başka bir makineden çalıştırıyorsanız --ssh root@SATELLITE verin",
                               "veya --kaynak api / --kaynak sablon kullanın (ssh gerekmez)."])
        LOG.tamam("hammer bu makinede var: %s" % yol)
        hammer = Hammer(None, args.zaman_asimi)
    hammer.json("organization", "list", "--per-page", "1", zaman_asimi=120)
    LOG.tamam("hammer kimlik bilgisi çalışıyor (~/.hammer/cli.modules.d/foreman.yml).")
    surum = hammer.calistir(["sh", "-c", "rpm -q --qf '%{VERSION}' satellite 2>/dev/null || true"],
                            json_bekle=False, zaman_asimi=60).strip()
    args.satellite_surum = surum if re.match(r"^\d", surum) else "?"
    LOG.bilgi("Satellite sürümü: %s" % args.satellite_surum)
    return hammer


def on_kontroller(args):
    LOG.bilgi("Ön kontroller başlıyor (kaynak: %s)." % args.kaynak)
    kontrol_python()
    kontrol_cikti(args)
    if args.kaynak == "hammer":
        istemci = kontrol_hammer(args)
    else:
        istemci = kontrol_api(args)
    LOG.tamam("Ön kontroller tamamlandı.")
    return istemci


# =============================================================================
# 9. VERİ DÖNÜŞTÜRME (kaynaktan bağımsız ortak veri modeli)
# =============================================================================
# Ortak model:
#   hostlar   : [{id, ad, ip, isletim_sistemi, organizasyon, konum, host_grubu,
#                 ortamlar:[{cv_id, cv_adi, lce_id, lce_adi, library, composite}],
#                 son_baglanti (ISO metin veya None), icerik_kaydi, errata_alindi}]
#   errata    : {errata_id: {tip, tip_ham, onem, baslik, yayin, guncelleme, reboot,
#                            cveler:[], paketler:[]}}
#   eslesmeler: [{host, errata, kurulabilir}]

def bos_veri(kaynak, url, surum):
    return {"kaynak": kaynak, "url": url, "satellite_surum": surum,
            "hostlar": [], "errata": {}, "eslesmeler": [], "uyarilar": []}


def api_host_donustur(kayit):
    """/api/v2/hosts kaydını ortak modele çevirir."""
    cf = kayit.get("content_facet_attributes") or {}
    sf = kayit.get("subscription_facet_attributes") or {}
    ortamlar = []
    for ortam in cf.get("content_view_environments") or []:
        cv = ortam.get("content_view") or {}
        lce = ortam.get("lifecycle_environment") or {}
        ortamlar.append({
            "cv_id": cv.get("id"), "cv_adi": cv.get("name") or "",
            "lce_id": lce.get("id"), "lce_adi": lce.get("name") or "",
            "library": bool(lce.get("lifecycle_environment_library")),
            "composite": bool(cv.get("composite")),
        })
    if not ortamlar and cf.get("content_view"):
        cv = cf.get("content_view") or {}
        lce = cf.get("lifecycle_environment") or {}
        ortamlar.append({
            "cv_id": cv.get("id"), "cv_adi": cv.get("name") or "",
            "lce_id": lce.get("id"), "lce_adi": lce.get("name") or "",
            "library": bool(cf.get("lifecycle_environment_library?")),
            "composite": bool(cv.get("composite")),
        })
    son = tarih_coz(sf.get("last_checkin"))
    return {
        "id": kayit.get("id"),
        "ad": kayit.get("name") or "",
        "ip": kayit.get("ip") or "",
        "isletim_sistemi": kayit.get("operatingsystem_name") or "",
        "organizasyon": kayit.get("organization_name") or "",
        "konum": kayit.get("location_name") or "",
        "host_grubu": kayit.get("hostgroup_title") or "",
        "ortamlar": ortamlar,
        "son_baglanti": son.isoformat() if son else None,
        "icerik_kaydi": bool(cf) and bool(ortamlar or cf.get("uuid")),
        "errata_alindi": False,
    }


def paket_adi(nevra):
    """'rsync-3.2.7-4.el9_9.x86_64' -> 'rsync'. Biçim uymazsa metin aynen döner.
    API tüm mimarileri sürümüyle verir; şablon yalnızca paket adını verir.
    Rapor kaynaktan bağımsız aynı olsun diye ada indirilir."""
    parcalar = str(nevra).rsplit("-", 2)
    if len(parcalar) == 3 and "." in parcalar[2]:
        return parcalar[0]
    return str(nevra)


def api_errata_donustur(kayit):
    """/api/hosts/ID/errata kaydını ortak errata modeline çevirir."""
    return {
        "tip": tip_normallestir(kayit.get("type")),
        "tip_ham": kayit.get("type") or "",
        "onem": onem_normallestir(kayit.get("severity")),
        "baslik": kayit.get("title") or "",
        "yayin": kayit.get("issued") or "",
        "guncelleme": kayit.get("updated") or "",
        "reboot": bool(kayit.get("reboot_suggested")),
        "cveler": sorted({c.get("cve_id") for c in kayit.get("cves") or [] if c.get("cve_id")}),
        "paketler": sorted({paket_adi(p) for p in kayit.get("packages") or []}),
    }


def api_verisi_olustur(url, surum, ham_hostlar, host_errata, kapsam):
    """API'den gelen ham veriyi ortak modele çevirir.
    host_errata: {host_id(str veya int): [errata kaydı, ...]} ; alınamayan host yok sayılır."""
    veri = bos_veri("api", url, surum)
    errata_haritasi = {str(k): v for k, v in (host_errata or {}).items()}
    for kayit in ham_hostlar:
        host = api_host_donustur(kayit)
        liste = errata_haritasi.get(str(host["id"]))
        if liste is not None:
            host["errata_alindi"] = True
            for e in liste:
                eid = e.get("errata_id")
                if not eid:
                    continue
                if eid not in veri["errata"]:
                    veri["errata"][eid] = api_errata_donustur(e)
                kurulabilir = bool(e.get("installable", True)) if kapsam == "applicable" else True
                veri["eslesmeler"].append({"host": host["ad"], "errata": eid,
                                           "kurulabilir": kurulabilir})
        veri["hostlar"].append(host)
    return veri


def hammer_host_donustur(kayit, cv_etiketleri, lce_etiketleri):
    """'hammer host list --fields ALL' kaydını ortak modele çevirir.
    'Content View Environments' metni 'lce_etiketi/cv_etiketi,...' biçimindedir."""
    ortamlar = []
    metin = kayit.get("Content View Environments") or ""
    for parca in [p.strip() for p in metin.split(",") if p.strip()]:
        lce_et, _, cv_et = parca.partition("/")
        cv = cv_etiketleri.get(cv_et, {})
        lce = lce_etiketleri.get(lce_et, {})
        ortamlar.append({
            "cv_id": cv.get("id"), "cv_adi": cv.get("ad") or cv_et,
            "lce_id": lce.get("id"), "lce_adi": lce.get("ad") or lce_et,
            "library": lce_et == "Library",
            "composite": bool(cv.get("composite")),
        })
    son = tarih_coz(kayit.get("Last Checkin"))

    def ad(alan):
        deger = kayit.get(alan)
        if isinstance(deger, dict):
            return deger.get("Name") or ""
        return deger or ""

    return {
        "id": kayit.get("Id"),
        "ad": kayit.get("Name") or "",
        "ip": kayit.get("IP") or "",
        "isletim_sistemi": ad("Operating System"),
        "organizasyon": ad("Organization"),
        "konum": ad("Location"),
        "host_grubu": ad("Host Group"),
        "ortamlar": ortamlar,
        "son_baglanti": son.isoformat() if son else None,
        "icerik_kaydi": bool(ortamlar),
        "errata_alindi": False,
    }


def sablon_verisi_olustur(kaynak, url, surum, hostlar, satirlar_uyg, satirlar_kur,
                          errata_listesi, kapsam):
    """'Host - Available Errata' şablonunun satırlarını ortak modele çevirir.
    hostlar      : ortak modeldeki host listesi (host filtresi bununla uygulanır).
    satirlar_uyg : Installability=applicable çıktısı (kapsam installable ise None).
    satirlar_kur : Installability=installable çıktısı.
    errata_listesi: başlık ve tarihler için errata listesi
                   ([{errata_id, title, issued, updated, type}])."""
    veri = bos_veri(kaynak, url, surum)
    veri["hostlar"] = hostlar
    host_adlari = {h["ad"] for h in hostlar}
    basliklar = {}
    for e in errata_listesi or []:
        eid = e.get("errata_id") or e.get("Errata ID")
        if eid:
            basliklar[eid] = e
    kurulabilir_ciftler = set()
    for satir in satirlar_kur or []:
        kurulabilir_ciftler.add((satir.get("Host"), satir.get("Erratum")))
    kaynak_satirlar = satirlar_uyg if kapsam == "applicable" else satirlar_kur
    gorulen = set()
    for satir in kaynak_satirlar or []:
        host_ad = satir.get("Host")
        eid = satir.get("Erratum")
        if not eid or host_ad not in host_adlari or (host_ad, eid) in gorulen:
            continue
        gorulen.add((host_ad, eid))
        if eid not in veri["errata"]:
            b = basliklar.get(eid, {})
            cveler = satir.get("CVEs") or []
            if isinstance(cveler, str):
                cveler = [c.strip() for c in cveler.split(",") if c.strip()]
            paketler = satir.get("Packages") or []
            if isinstance(paketler, str):
                paketler = [p.strip() for p in paketler.split(",") if p.strip()]
            veri["errata"][eid] = {
                "tip": tip_normallestir(satir.get("Type")),
                "tip_ham": satir.get("Type") or "",
                "onem": onem_normallestir(satir.get("Severity")),
                "baslik": b.get("title") or b.get("Title") or "",
                "yayin": satir.get("Published") or b.get("issued") or b.get("Issued") or "",
                "guncelleme": b.get("updated") or b.get("Updated") or "",
                "reboot": str(satir.get("Reboot suggested")).lower() in ("true", "yes", "1"),
                "cveler": sorted(set(cveler)),
                "paketler": sorted(set(paketler)),
            }
        veri["eslesmeler"].append({"host": host_ad, "errata": eid,
                                   "kurulabilir": (host_ad, eid) in kurulabilir_ciftler})
    for host in hostlar:
        host["errata_alindi"] = host["icerik_kaydi"]
    return veri


def filtre_uygula(veri, tipler, onemler):
    """Tip ve önem filtresini uygular (filtre yoksa veri aynen kalır)."""
    if not tipler and not onemler:
        return veri

    def uygun(e):
        if tipler and e["tip"] not in tipler:
            return False
        if onemler and e["onem"] not in onemler:
            return False
        return True

    kalan = {eid: e for eid, e in veri["errata"].items() if uygun(e)}
    veri["errata"] = kalan
    veri["eslesmeler"] = [m for m in veri["eslesmeler"] if m["errata"] in kalan]
    return veri


# =============================================================================
# 10. VERİ TOPLAMA (kaynaklara göre)
# =============================================================================

def organizasyon_id_bul(api, ad):
    veri = api.get("/katello/api/organizations", {"search": 'name = "%s"' % ad})
    kayitlar = (veri or {}).get("results") or []
    if not kayitlar:
        raise RaporHatasi("Organizasyon bulunamadı: %s" % ad, CIKIS_PARAMETRE)
    return kayitlar[0]["id"]


def api_hostlari_al(api, args):
    parametre = {}
    if args.host_ara:
        parametre["search"] = args.host_ara
    if args.organizasyon:
        parametre["organization_id"] = organizasyon_id_bul(api, args.organizasyon)
    try:
        hostlar = api.sayfali_get("/api/v2/hosts", parametre)
    except RaporHatasi as hata:
        if args.host_ara and hata.kod == CIKIS_VERI:
            raise RaporHatasi("Host araması hatalı: '%s' (%s)" % (args.host_ara, hata),
                              CIKIS_PARAMETRE) from None
        raise
    LOG.tamam("%d host alındı." % len(hostlar))
    return hostlar


def topla_api(api, args):
    ham_hostlar = api_hostlari_al(api, args)
    arama = errata_arama_ifadesi(args.tipler, args.onemler)
    uyarilar = []
    host_errata = {}
    hedefler = []
    for kayit in ham_hostlar:
        h = api_host_donustur(kayit)
        if h["icerik_kaydi"]:
            hedefler.append((kayit["id"], h["ad"]))
        else:
            LOG.atla("%s: içerik kaydı yok (Content View atanmamış), errata sorgulanmadı." % h["ad"])

    def tek_host(hid):
        parametre = {"include_applicable": "true" if args.kapsam == "applicable" else "false"}
        if arama:
            parametre["search"] = arama
        return api.sayfali_get("/api/hosts/%s/errata" % hid, parametre)

    LOG.bilgi("%d host için errata sorgulanıyor (aynı anda %d)." % (len(hedefler), args.paralel))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.paralel) as havuz:
        isler = {havuz.submit(tek_host, hid): (hid, ad) for hid, ad in hedefler}
        sira = 0
        for is_ in concurrent.futures.as_completed(isler):
            hid, ad = isler[is_]
            sira += 1
            try:
                liste = is_.result()
            except RaporHatasi as hata:
                if hata.kod == CIKIS_BAGLANTI and "401" in str(hata):
                    raise
                mesaj = "%s: errata bilgisi alınamadı: %s" % (ad, hata)
                LOG.sorun(mesaj)
                uyarilar.append(mesaj)
                continue
            host_errata[hid] = liste
            kur = sum(1 for e in liste if e.get("installable", True))
            LOG.tamam("[%3d/%d] %s: %d errata (%d kurulabilir)." % (sira, len(hedefler), ad,
                                                                     len(liste), kur))
    veri = api_verisi_olustur(args.url, args.satellite_surum, ham_hostlar, host_errata, args.kapsam)
    veri["uyarilar"].extend(uyarilar)
    return veri


def sablon_calistir(api, sablon_id, kurulabilirlik):
    """Rapor şablonunu Satellite'ta çalıştırır ve sonucu bekler (satır listesi döner)."""
    govde = {"input_values": {"Installability": kurulabilirlik}, "report_format": "json"}
    _, cevap = api.istek("POST", "/api/report_templates/%s/schedule_report" % sablon_id, govde=govde)
    is_id = (cevap or {}).get("job_id")
    if not is_id:
        raise RaporHatasi("Şablon çalıştırılamadı, iş numarası dönmedi: %s" % cevap, CIKIS_VERI)
    LOG.bilgi("Şablon çalıştırıldı (%s), iş: %s. Sonuç bekleniyor." % (kurulabilirlik, is_id))
    baslangic = time.time()
    bekleme = 2
    while time.time() - baslangic < SABLON_BEKLEME:
        kod, veri = api.istek("GET", "/api/report_templates/%s/report_data/%s" % (sablon_id, is_id),
                              kabul=(200, 204))
        if kod == 200:
            if not isinstance(veri, list):
                raise RaporHatasi("Şablon sonucu beklenen biçimde değil.", CIKIS_VERI)
            LOG.tamam("Şablon sonucu alındı (%s): %d satır, %d sn."
                      % (kurulabilirlik, len(veri), time.time() - baslangic))
            return veri
        time.sleep(bekleme)
        bekleme = min(bekleme + 1, 10)
    raise RaporHatasi("Şablon sonucu %d saniyede gelmedi (iş: %s)." % (SABLON_BEKLEME, is_id),
                      CIKIS_VERI, ["Satellite'ta Monitor > Recurring Logics / Tasks altında işi kontrol edin."])


def topla_sablon(api, args):
    sablon_id = getattr(args, "sablon_id", None) or sablon_id_bul(api)
    hostlar = [api_host_donustur(k) for k in api_hostlari_al(api, args)]
    for h in hostlar:
        if not h["icerik_kaydi"]:
            LOG.atla("%s: içerik kaydı yok (Content View atanmamış)." % h["ad"])
    satirlar_kur = sablon_calistir(api, sablon_id, "installable")
    satirlar_uyg = None
    if args.kapsam == "applicable":
        satirlar_uyg = sablon_calistir(api, sablon_id, "applicable")
    errata_listesi = api.sayfali_get("/katello/api/errata", {"errata_restrict_applicable": "true"})
    LOG.tamam("Errata başlıkları alındı: %d errata." % len(errata_listesi))
    return sablon_verisi_olustur("sablon", args.url, args.satellite_surum, hostlar,
                                 satirlar_uyg, satirlar_kur, errata_listesi, args.kapsam)


def hammer_etiket_haritalari(cv_listesi, lce_bilgileri):
    """'hammer content-view list --fields ALL' ve 'hammer lifecycle-environment info'
    çıktılarından etiket -> (numara, ad) haritaları üretir (yan etkisi yok)."""
    cv_etiketleri = {}
    for cv in cv_listesi or []:
        cv_etiketleri[cv.get("Label")] = {"id": cv.get("Content View ID"), "ad": cv.get("Name"),
                                          "composite": cv.get("Composite")}
    lce_etiketleri = {"Library": {"id": None, "ad": "Library"}}
    for lce in lce_bilgileri or []:
        if not isinstance(lce, dict):
            continue
        lce_etiketleri[lce.get("Label") or lce.get("Name")] = {"id": lce.get("Id"), "ad": lce.get("Name")}
    return cv_etiketleri, lce_etiketleri


def hammer_etiketleri(hammer, args):
    """CV ve LCE etiketlerini ad ve numaraya çevirmek için harita oluşturur."""
    org = ["--organization", args.organizasyon] if args.organizasyon else []
    cv_listesi = hammer.json("content-view", "list", "--per-page", "10000", "--fields", "ALL", *org)
    lce_bilgileri = [hammer.json("lifecycle-environment", "info", "--id", str(lce.get("Id")))
                     for lce in hammer.json("lifecycle-environment", "list", "--per-page", "10000", *org)]
    cv_etiketleri, lce_etiketleri = hammer_etiket_haritalari(cv_listesi, lce_bilgileri)
    LOG.tamam("%d Content View ve %d ortam bilgisi alındı." % (len(cv_etiketleri), len(lce_etiketleri) - 1))
    return cv_etiketleri, lce_etiketleri


def hammer_sablon(hammer, kurulabilirlik):
    """hammer ile şablon çalıştırır. Not: hammer --inputs için JSON biçimini yok sayıyor
    (hammer 3.18'de denendi), bu yüzden yalnızca virgülsüz 'anahtar=değer' kullanılır."""
    baslangic = time.time()
    satirlar = hammer.calistir(["hammer", "report-template", "generate", "--name", SABLON_ADI,
                                "--inputs", "Installability=%s" % kurulabilirlik,
                                "--report-format", "json"], zaman_asimi=SABLON_BEKLEME)
    if not isinstance(satirlar, list):
        raise RaporHatasi("hammer şablon çıktısı beklenen biçimde değil.", CIKIS_VERI)
    LOG.tamam("Şablon sonucu alındı (%s): %d satır, %d sn."
              % (kurulabilirlik, len(satirlar), time.time() - baslangic))
    return satirlar


def topla_hammer(hammer, args):
    cv_etiketleri, lce_etiketleri = hammer_etiketleri(hammer, args)
    parcalar = ["host", "list", "--per-page", "all", "--fields", "ALL"]
    if args.host_ara:
        parcalar += ["--search", args.host_ara]
    if args.organizasyon:
        parcalar += ["--organization", args.organizasyon]
    try:
        ham = hammer.json(*parcalar)
    except RaporHatasi as hata:
        if args.host_ara:
            raise RaporHatasi("Host araması hatalı: '%s' (%s)" % (args.host_ara, hata), CIKIS_PARAMETRE) from None
        raise
    hostlar = [hammer_host_donustur(k, cv_etiketleri, lce_etiketleri) for k in ham]
    LOG.tamam("%d host alındı." % len(hostlar))
    for h in hostlar:
        if not h["icerik_kaydi"]:
            LOG.atla("%s: içerik kaydı yok (Content View atanmamış)." % h["ad"])
    satirlar_kur = hammer_sablon(hammer, "installable")
    satirlar_uyg = hammer_sablon(hammer, "applicable") if args.kapsam == "applicable" else None
    org = ["--organization", args.organizasyon] if args.organizasyon else []
    errata_listesi = hammer.json("erratum", "list", "--errata-restrict-applicable", "true",
                                 "--per-page", "100000", "--fields",
                                 "Errata ID,Title,Type,Issued,Updated", *org)
    LOG.tamam("Errata başlıkları alındı: %d errata." % len(errata_listesi))
    return sablon_verisi_olustur("hammer", args.url, args.satellite_surum, hostlar,
                                 satirlar_uyg, satirlar_kur, errata_listesi, args.kapsam)


# =============================================================================
# 11. ANALİZ (özet sayılar, sıralamalar, uygulama listesi)
# =============================================================================

def ortam_metni(host):
    if not host["ortamlar"]:
        return "-"
    return ", ".join("%s / %s" % (o["lce_adi"], o["cv_adi"]) for o in host["ortamlar"])


def host_durumu(host, simdi, eski_gun):
    """(durum_kodu, açıklama). Kodlar: kayit_yok, alinamadi, hic, eski, guncel."""
    if not host["icerik_kaydi"]:
        return "kayit_yok", "İçerik kaydı yok"
    if not host.get("errata_alindi"):
        return "alinamadi", "Errata bilgisi alınamadı"
    son = tarih_coz(host["son_baglanti"])
    if son is None:
        return "hic", "Hiç bağlanmadı"
    gun = (simdi - son).days
    if gun >= eski_gun:
        return "eski", "Eski bilgi (%d gündür bağlanmadı)" % gun
    return "guncel", "Güncel"


def analiz_yap(veri, eski_gun, filtre):
    """Rapor sayfaları için tüm sayıları ve listeleri hazırlar."""
    simdi = datetime.datetime.now(datetime.timezone.utc)
    errata = veri["errata"]
    host_map = {h["ad"]: h for h in veri["hostlar"]}
    hs = {}
    for h in veri["hostlar"]:
        durum, durum_metni = host_durumu(h, simdi, eski_gun)
        hs[h["ad"]] = {
            "host": h, "durum": durum, "durum_metni": durum_metni,
            "tip": {t: 0 for t in TIPLER}, "onem": {o: 0 for o in ONEMLER},
            "toplam": 0, "kurulabilir": 0, "kurulamaz": 0, "reboot": 0,
            "kur_idler": [], "kurulamaz_idler": [], "kritik_kur": [], "kritik_kurulamaz": [],
        }
    tip_ozet = {t: {"errata": set(), "eslesme": 0, "kur": 0, "kurulamaz": 0, "host": set()}
                for t in TIPLER}
    onem_ozet = {o: {"errata": set(), "eslesme": 0, "kur": 0, "kurulamaz": 0, "host": set()}
                 for o in ONEMLER}
    errata_ozet = {eid: {"host": 0, "kur": 0, "kurulamaz": 0} for eid in errata}
    for m in veri["eslesmeler"]:
        e = errata[m["errata"]]
        s = hs.get(m["host"])
        if s is None:
            continue
        s["toplam"] += 1
        s["tip"][e["tip"]] += 1
        if e["tip"] == "security" and e["onem"]:
            s["onem"][e["onem"]] += 1
        t = tip_ozet[e["tip"]]
        t["errata"].add(m["errata"])
        t["eslesme"] += 1
        t["host"].add(m["host"])
        eo = errata_ozet[m["errata"]]
        eo["host"] += 1
        o = onem_ozet.get(e["onem"]) if e["tip"] == "security" else None
        if o is not None:
            o["errata"].add(m["errata"])
            o["eslesme"] += 1
            o["host"].add(m["host"])
        kritik = e["tip"] == "security" and e["onem"] == "Critical"
        if m["kurulabilir"]:
            s["kurulabilir"] += 1
            s["kur_idler"].append(m["errata"])
            t["kur"] += 1
            eo["kur"] += 1
            if o is not None:
                o["kur"] += 1
            if e["reboot"]:
                s["reboot"] += 1
            if kritik:
                s["kritik_kur"].append(m["errata"])
        else:
            s["kurulamaz"] += 1
            s["kurulamaz_idler"].append(m["errata"])
            t["kurulamaz"] += 1
            eo["kurulamaz"] += 1
            if o is not None:
                o["kurulamaz"] += 1
            if kritik:
                s["kritik_kurulamaz"].append(m["errata"])

    def errata_sirala(liste):
        sira = {"Critical": 0, "Important": 1, "Moderate": 2, "Low": 3, "": 4}
        tsira = {"security": 0, "bugfix": 1, "enhancement": 2, "other": 3}
        return sorted(set(liste), key=lambda i: (tsira[errata[i]["tip"]], sira[errata[i]["onem"]], i))

    for s in hs.values():
        for alan in ("kur_idler", "kurulamaz_idler", "kritik_kur", "kritik_kurulamaz"):
            s[alan] = errata_sirala(s[alan])

    # Content View / ortam bazında kurulamayan errata
    cv_eksik = {}
    for s in hs.values():
        if not s["kurulamaz_idler"]:
            continue
        h = s["host"]
        anahtar = ortam_metni(h)
        k = cv_eksik.setdefault(anahtar, {"ortamlar": h["ortamlar"], "hostlar": [], "errata": set(),
                                          "organizasyon": h["organizasyon"]})
        k["hostlar"].append(h["ad"])
        k["errata"].update(s["kurulamaz_idler"])
    for k in cv_eksik.values():
        k["errata"] = errata_sirala(k["errata"])
        k["kritik"] = [i for i in k["errata"]
                       if errata[i]["tip"] == "security" and errata[i]["onem"] == "Critical"]

    acikli = [s for s in hs.values() if s["toplam"] > 0]
    en_cok = sorted(acikli, key=lambda s: (-sum(s["onem"].values()), -s["toplam"],
                                           s["host"]["ad"]))[:10]
    kritik_eslesme = sum(s["onem"]["Critical"] for s in hs.values())
    kritik_kurulamaz = sum(len(s["kritik_kurulamaz"]) for s in hs.values())
    return {
        "simdi": simdi, "filtre": filtre, "eski_gun": eski_gun, "host_map": host_map,
        "hs": hs, "tip_ozet": tip_ozet, "onem_ozet": onem_ozet, "errata_ozet": errata_ozet,
        "cv_eksik": cv_eksik, "en_cok": en_cok,
        "kpi": {
            "host_toplam": len(hs),
            "host_kayitli": sum(1 for s in hs.values() if s["host"]["icerik_kaydi"]),
            "host_acikli": len(acikli),
            "errata_tekil": len(errata),
            "eslesme": len(veri["eslesmeler"]),
            "kurulabilir": sum(s["kurulabilir"] for s in hs.values()),
            "kurulamaz": sum(s["kurulamaz"] for s in hs.values()),
            "kritik_eslesme": kritik_eslesme,
            "kritik_kurulamaz": kritik_kurulamaz,
            "reboot_host": sum(1 for s in hs.values() if s["reboot"] > 0),
            "eski_host": sum(1 for s in hs.values() if s["durum"] in ("eski", "hic")),
        },
    }


# =============================================================================
# 12. ODS YAZICI (LibreOffice tablosu, yalnızca Python kütüphanesiyle)
# =============================================================================
# ODS dosyası, içinde XML dosyaları olan bir zip arşividir. Grafikler ayrı
# "Object N" dizinlerinde, tablo hücrelerine bağlı olarak durur.

_GECERSIZ_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")

NS = (
    'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
    'xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" '
    'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
    'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
    'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" '
    'xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" '
    'xmlns:xlink="http://www.w3.org/1999/xlink" '
    'xmlns:dc="http://purl.org/dc/elements/1.1/" '
    'xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" '
    'xmlns:number="urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0" '
    'xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" '
    'xmlns:chart="urn:oasis:names:tc:opendocument:xmlns:chart:1.0" '
    'xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0" '
    'xmlns:of="urn:oasis:names:tc:opendocument:xmlns:of:1.2" '
    'office:version="1.3"')


def xe(metin):
    """XML için kaçış; XML'de geçersiz kontrol karakterleri silinir."""
    return _xml_escape(_GECERSIZ_XML.sub("", str(metin)), {'"': "&quot;"})


def sutun_harfi(n):
    """0 -> A, 25 -> Z, 26 -> AA"""
    harf = ""
    n += 1
    while n:
        n, kalan = divmod(n - 1, 26)
        harf = chr(65 + kalan) + harf
    return harf


def adres(sayfa, satir, sutun):
    """ODF hücre adresi, örnek: 'Özet'.$B$5 (satir, sutun 0 tabanlı)."""
    return "'%s'.$%s$%d" % (sayfa.replace("'", "''"), sutun_harfi(sutun), satir + 1)


def aralik(sayfa, s1, c1, s2, c2):
    return "%s:%s" % (adres(sayfa, s1, c1), adres(sayfa, s2, c2))


# Hücre oluşturucular. Hücre: dict(t=tür, v=değer, s=stil, ...)
def H(v, s="td", birlestir=1):
    if v is None or v == "":
        return {"t": "bos", "s": s, "b": birlestir}
    if isinstance(v, bool):
        return {"t": "m", "v": "Evet" if v else "Hayır", "s": s, "b": birlestir}
    if isinstance(v, (int, float)):
        return {"t": "n", "v": v, "s": s, "b": birlestir}
    return {"t": "m", "v": str(v), "s": s, "b": birlestir}


def HT(zaman, s="td_tarih"):
    """Tarih veya tarih-saat hücresi."""
    if zaman is None:
        return H("-", "td_orta")
    if isinstance(zaman, datetime.datetime):
        return {"t": "dt", "v": zaman.strftime("%Y-%m-%dT%H:%M:%S"), "g": zaman.strftime("%d.%m.%Y %H:%M"),
                "s": "td_tarihsaat", "b": 1}
    return {"t": "d", "v": zaman.strftime("%Y-%m-%d"), "g": zaman.strftime("%d.%m.%Y"), "s": s, "b": 1}


def HL(metin, url, s="td_link"):
    if not url:
        return H(metin, "td")
    return {"t": "link", "v": metin, "u": url, "s": s, "b": 1}


def stil_tanimlari():
    """Hücre stilleri: ad -> (arka plan, yazı rengi, kalın, punto, hizalama, satır kaydırma,
    kenarlık, veri biçimi, yazı tipi)."""
    ince = "0.5pt solid #BFBFBF"
    st = {
        "baslik": (None, RENK_KOYU, True, 16, "start", False, None, None, None),
        "altbaslik": (None, "#404040", False, 10, "start", False, None, None, None),
        "bolum": (None, RENK_KOYU, True, 13, "start", False, "bottom", None, None),
        "aciklama": (None, "#404040", False, 10, "start", True, None, None, None),
        "th": (RENK_BASLIK, "#FFFFFF", True, 10, "center", True, ince, None, None),
        "td": (None, "#000000", False, 10, "start", False, ince, None, None),
        "td_kalin": (None, "#000000", True, 10, "start", False, ince, None, None),
        "td_kalin_kaydir": (None, "#000000", True, 10, "start", True, ince, None, None),
        "td_kaydir": (None, "#000000", False, 10, "start", True, ince, None, None),
        "td_orta": (None, "#000000", False, 10, "center", False, ince, None, None),
        "td_sayi": (None, "#000000", False, 10, "center", False, ince, "sayi", None),
        "td_sifir": (None, "#A6A6A6", False, 10, "center", False, ince, "sayi", None),
        "td_toplam": ("#D9E1F2", "#000000", True, 10, "center", False, ince, "sayi", None),
        "td_toplam_m": ("#D9E1F2", "#000000", True, 10, "start", False, ince, None, None),
        "td_tarih": (None, "#000000", False, 10, "center", False, ince, "tarih", None),
        "td_tarihsaat": (None, "#000000", False, 10, "center", False, ince, "tarihsaat", None),
        "td_link": (None, "#0563C1", False, 10, "start", False, ince, None, None),
        "kod": ("#F2F2F2", "#000000", False, 10, "start", True, ince, None, "Liberation Mono"),
        "kod_tek": ("#F2F2F2", "#000000", False, 10, "start", False, ince, None, "Liberation Mono"),
        "kpi_etiket": (RENK_BASLIK, "#FFFFFF", True, 10, "center", True, ince, None, None),
        "kpi": ("#DEEBF7", RENK_KOYU, True, 16, "center", False, ince, "sayi", None),
        "kpi_kirmizi": ("#F8CBAD", "#C00000", True, 16, "center", False, ince, "sayi", None),
        "kpi_turuncu": ("#FCE4D6", "#843C0C", True, 16, "center", False, ince, "sayi", None),
        "kpi_yesil": ("#E2EFDA", "#375623", True, 16, "center", False, ince, "sayi", None),
        "evet": ("#E2EFDA", "#375623", True, 10, "center", False, ince, None, None),
        "hayir": ("#FCE4D6", "#C00000", True, 10, "center", False, ince, None, None),
        "durum_guncel": ("#E2EFDA", "#375623", False, 10, "start", True, ince, None, None),
        "durum_eski": ("#FCE4D6", "#843C0C", True, 10, "start", True, ince, None, None),
        "durum_yok": ("#EDEDED", "#595959", False, 10, "start", True, ince, None, None),
        "uyari": ("#FFF2CC", "#000000", False, 10, "start", True, ince, None, None),
        "not": ("#F2F2F2", "#000000", False, 10, "start", True, ince, None, None),
    }
    for onem, (bg, fg) in RENK_ONEM.items():
        st["on_" + (onem or "yok")] = (bg, fg, onem in ("Critical",), 10, "center", False, ince, None, None)
    for onem, (bg, fg) in RENK_SAYI.items():
        st["say_" + onem] = (bg, fg, True, 10, "center", False, ince, "sayi", None)
    for tip, renk in RENK_TIP.items():
        st["tip_" + tip] = (None, renk, True, 10, "start", False, ince, None, None)
    return st


class OdsYazici:
    """Basit ODS üreticisi: sayfalar, hücre stilleri, birleştirme, dondurma,
    otomatik filtre, köprü ve grafik."""

    def __init__(self, baslik):
        self.baslik = baslik
        self.sayfalar = []
        self.grafikler = []
        self.stiller = stil_tanimlari()

    def sayfa(self, ad, genislikler, dondur_satir=0, dondur_sutun=0):
        s = {"ad": ad, "genislik": genislikler, "satirlar": [], "dondur": (dondur_satir, dondur_sutun),
             "filtre": None, "grafik": {}, "baslik_satiri": None, "yukseklik": {}}
        self.sayfalar.append(s)
        return s

    @staticmethod
    def satir_ekle(sayfa, hucreler, yukseklik=None):
        sayfa["satirlar"].append(hucreler)
        if yukseklik:
            sayfa["yukseklik"][len(sayfa["satirlar"]) - 1] = yukseklik
        return len(sayfa["satirlar"]) - 1

    def grafik_ekle(self, sayfa, satir, sutun, grafik):
        """grafik: dict(tur: pasta|sutun|cubuk, baslik, kategori: (s1, c, s2),
        seriler: [(etiket_satir, etiket_sutun, (s1, c, s2), renk)], nokta_renkleri,
        yigin, genislik, yukseklik, kat_degerleri, seri_degerleri)"""
        grafik["no"] = len(self.grafikler) + 1
        grafik["sayfa"] = sayfa["ad"]
        grafik.setdefault("y", 0.1)
        grafik.setdefault("x", 0.1)
        self.grafikler.append(grafik)
        sayfa["grafik"].setdefault((satir, sutun), []).append(grafik)

    # ---- XML parçaları ----
    def _stil_xml(self):
        parcalar = [
            '<number:number-style style:name="sayi" number:language="tr" number:country="TR">'
            '<number:number number:decimal-places="0" number:min-integer-digits="1" number:grouping="true"/>'
            '</number:number-style>',
            '<number:date-style style:name="tarih"><number:day number:style="long"/><number:text>.</number:text>'
            '<number:month number:style="long"/><number:text>.</number:text><number:year number:style="long"/>'
            '</number:date-style>',
            '<number:date-style style:name="tarihsaat"><number:day number:style="long"/><number:text>.</number:text>'
            '<number:month number:style="long"/><number:text>.</number:text><number:year number:style="long"/>'
            '<number:text> </number:text><number:hours number:style="long"/><number:text>:</number:text>'
            '<number:minutes number:style="long"/></number:date-style>',
            '<style:style style:name="ta1" style:family="table" style:master-page-name="Yatay">'
            '<style:table-properties table:display="true" style:writing-mode="lr-tb"/></style:style>',
            '<style:style style:name="ro_otomatik" style:family="table-row"><style:table-row-properties '
            'style:use-optimal-row-height="true" fo:break-before="auto"/></style:style>',
            '<style:style style:name="gr1" style:family="graphic"><style:graphic-properties '
            'draw:stroke="none" draw:fill="none"/></style:style>',
        ]
        for ad, (bg, fg, kalin, punto, hiza, kaydir, kenar, bicim, yazi) in sorted(self.stiller.items()):
            orta = ad in ("th", "baslik", "altbaslik", "bolum") or ad.startswith("kpi")
            hp = ['style:vertical-align="%s"' % ("middle" if orta else "top")]
            if bg:
                hp.append('fo:background-color="%s"' % bg)
            if kaydir:
                hp.append('fo:wrap-option="wrap"')
            if kenar == "bottom":
                hp.append('fo:border-bottom="1.5pt solid %s"' % RENK_KOYU)
            elif kenar:
                hp.append('fo:border="%s"' % kenar)
            hp.append('fo:padding="0.05cm"')
            tp = ['fo:font-size="%dpt"' % punto, 'fo:color="%s"' % fg,
                  'style:font-size-asian="%dpt"' % punto, 'style:font-size-complex="%dpt"' % punto]
            if kalin:
                tp += ['fo:font-weight="bold"', 'style:font-weight-asian="bold"',
                       'style:font-weight-complex="bold"']
            if yazi:
                tp.append('style:font-name="%s"' % yazi)
            if ad == "td_link":
                tp += ['style:text-underline-style="solid"', 'style:text-underline-width="auto"',
                       'style:text-underline-color="font-color"']
            veri_bicimi = ' style:data-style-name="%s"' % bicim if bicim else ""
            parcalar.append(
                '<style:style style:name="%s" style:family="table-cell" style:parent-style-name="Default"%s>'
                '<style:table-cell-properties %s/><style:paragraph-properties fo:text-align="%s"/>'
                '<style:text-properties %s/></style:style>'
                % (ad, veri_bicimi, " ".join(hp), hiza, " ".join(tp)))
        genislikler = sorted({g for s in self.sayfalar for g in s["genislik"]})
        for g in genislikler:
            parcalar.append('<style:style style:name="%s" style:family="table-column">'
                            '<style:table-column-properties fo:break-before="auto" style:column-width="%.2fcm"/>'
                            '</style:style>' % (self._sutun_stil(g), g))
        yukseklikler = sorted({y for s in self.sayfalar for y in s["yukseklik"].values()})
        for y in yukseklikler:
            parcalar.append('<style:style style:name="%s" style:family="table-row"><style:table-row-properties '
                            'style:row-height="%.2fcm" style:use-optimal-row-height="false" '
                            'fo:break-before="auto"/></style:style>' % (self._satir_stil(y), y))
        return "".join(parcalar)

    @staticmethod
    def _sutun_stil(g):
        return "co_%d" % int(round(g * 100))

    @staticmethod
    def _satir_stil(y):
        return "ro_%d" % int(round(y * 100))

    def _hucre_xml(self, h, grafikler=None):
        stil = ' table:style-name="%s"' % h["s"] if h.get("s") else ""
        birlestir = ' table:number-columns-spanned="%d"' % h["b"] if h.get("b", 1) > 1 else ""
        ic = "".join(self._grafik_cerceve_xml(g) for g in grafikler or [])
        t = h["t"]
        if t == "bos":
            hucre = "<table:table-cell%s%s>%s</table:table-cell>" % (stil, birlestir, ic)
        elif t == "n":
            hucre = ('<table:table-cell%s%s office:value-type="float" office:value="%s">%s<text:p>%s</text:p>'
                     '</table:table-cell>' % (stil, birlestir, h["v"], ic, h["v"]))
        elif t == "d":
            hucre = ('<table:table-cell%s%s office:value-type="date" office:date-value="%s">%s<text:p>%s</text:p>'
                     '</table:table-cell>' % (stil, birlestir, h["v"], ic, h["g"]))
        elif t == "dt":
            hucre = ('<table:table-cell%s%s office:value-type="date" office:date-value="%s">%s<text:p>%s</text:p>'
                     '</table:table-cell>' % (stil, birlestir, h["v"], ic, h["g"]))
        elif t == "link":
            hucre = ('<table:table-cell%s%s office:value-type="string">%s<text:p><text:a xlink:href="%s" '
                     'xlink:type="simple">%s</text:a></text:p></table:table-cell>'
                     % (stil, birlestir, ic, xe(h["u"]), xe(h["v"])))
        else:
            satirlar = "".join("<text:p>%s</text:p>" % xe(p) for p in str(h["v"]).split("\n"))
            hucre = ('<table:table-cell%s%s office:value-type="string">%s%s</table:table-cell>'
                     % (stil, birlestir, ic, satirlar))
        if h.get("b", 1) > 1:
            hucre += "<table:covered-table-cell/>" * (h["b"] - 1)
        return hucre

    def _tablo_xml(self, s):
        parcalar = ['<table:table table:name="%s" table:style-name="ta1">' % xe(s["ad"])]
        for g in s["genislik"]:
            parcalar.append('<table:table-column table:style-name="%s" '
                            'table:default-cell-style-name="Default"/>' % self._sutun_stil(g))
        baslik_satiri = s.get("baslik_satiri")
        for i, satir in enumerate(s["satirlar"]):
            if baslik_satiri is not None and i == baslik_satiri:
                parcalar.append("<table:table-header-rows>")
            yuk = s["yukseklik"].get(i)
            rs = self._satir_stil(yuk) if yuk else "ro_otomatik"
            parcalar.append('<table:table-row table:style-name="%s">' % rs)
            sutun = 0
            for h in satir:
                parcalar.append(self._hucre_xml(h, s["grafik"].get((i, sutun))))
                sutun += h.get("b", 1)
            # Satırdan sonra gelen grafik çapaları (boş hücreye)
            for (gs, gc), gl in sorted(s["grafik"].items()):
                if gs == i and gc >= sutun:
                    while sutun < gc:
                        parcalar.append("<table:table-cell/>")
                        sutun += 1
                    parcalar.append("<table:table-cell>%s</table:table-cell>"
                                    % "".join(self._grafik_cerceve_xml(g) for g in gl))
                    sutun += 1
            parcalar.append("</table:table-row>")
            if baslik_satiri is not None and i == baslik_satiri:
                parcalar.append("</table:table-header-rows>")
        # Grafik çapası, satır sayısından aşağıda kalırsa boş satır ekle
        en_alt = max([gs for gs, _ in s["grafik"]] or [-1])
        for i in range(len(s["satirlar"]), en_alt + 1):
            parcalar.append('<table:table-row table:style-name="ro_otomatik">')
            sutun = 0
            for (gs, gc), gl in sorted(s["grafik"].items()):
                if gs == i:
                    while sutun < gc:
                        parcalar.append("<table:table-cell/>")
                        sutun += 1
                    parcalar.append("<table:table-cell>%s</table:table-cell>"
                                    % "".join(self._grafik_cerceve_xml(g) for g in gl))
                    sutun += 1
            if sutun == 0:
                parcalar.append("<table:table-cell/>")
            parcalar.append("</table:table-row>")
        parcalar.append("</table:table>")
        return "".join(parcalar)

    def _grafik_cerceve_xml(self, g):
        aralik_listesi = [aralik(g["sayfa"], g["kategori"][0], g["kategori"][1], g["kategori"][2],
                                 g["kategori"][1])]
        for _, _, (s1, c, s2), _ in g["seriler"]:
            aralik_listesi.append(aralik(g["sayfa"], s1, c, s2, c))
        return ('<draw:frame draw:z-index="%d" draw:name="Grafik %d" draw:style-name="gr1" '
                'svg:width="%.2fcm" svg:height="%.2fcm" svg:x="%.2fcm" svg:y="%.2fcm">'
                '<draw:object draw:notify-on-update-of-ranges="%s" xlink:href="./Object %d" '
                'xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/></draw:frame>'
                % (g["no"], g["no"], g["genislik"], g["yukseklik"], g["x"], g["y"], xe(" ".join(aralik_listesi)),
                   g["no"]))

    def _grafik_icerik_xml(self, g):
        sayfa = g["sayfa"]
        s1, kc, s2 = g["kategori"]
        sinif = "chart:circle" if g["tur"] == "pasta" else "chart:bar"
        dikey = "true" if g["tur"] == "cubuk" else "false"
        stiller = [
            '<style:style style:name="ch_ana" style:family="chart"><style:graphic-properties '
            'draw:stroke="none" draw:fill-color="#FFFFFF"/></style:style>',
            '<style:style style:name="ch_baslik" style:family="chart"><style:text-properties '
            'fo:font-size="12pt" fo:font-weight="bold" fo:color="%s"/></style:style>' % RENK_KOYU,
            '<style:style style:name="ch_lejant" style:family="chart"><style:text-properties '
            'fo:font-size="10pt"/></style:style>',
            '<style:style style:name="ch_alan" style:family="chart"><style:chart-properties '
            'chart:vertical="%s" chart:stacked="%s" chart:overlap="%s" chart:gap-width="60" '
            'chart:include-hidden-cells="false" chart:auto-position="true" chart:auto-size="true"/>'
            '</style:style>' % (dikey, "true" if g.get("yigin") else "false",
                                "100" if g.get("yigin") else "0"),
            '<style:style style:name="ch_eksen" style:family="chart"><style:chart-properties '
            'chart:display-label="true" chart:reverse-direction="%s" chart:text-overlap="false" '
            'chart:link-data-style-to-source="true"/><style:text-properties fo:font-size="10pt"/>'
            '</style:style>' % ("true" if g["tur"] == "cubuk" else "false"),
            '<style:style style:name="ch_eksen_y" style:family="chart"><style:chart-properties '
            'chart:display-label="true" chart:minimum="0" chart:link-data-style-to-source="true"/>'
            '<style:text-properties fo:font-size="10pt"/></style:style>',
            '<style:style style:name="ch_izgara" style:family="chart"><style:graphic-properties '
            'svg:stroke-color="#D9D9D9"/></style:style>',
            '<style:style style:name="ch_duvar" style:family="chart"><style:graphic-properties '
            'draw:stroke="none" draw:fill="none"/></style:style>',
            # Sıfır değerli etiketler boş görünsün diye koşullu sayı biçimleri
            '<number:number-style style:name="N_bos"><number:text/></number:number-style>',
            '<number:number-style style:name="N_sifirsiz"><number:number number:decimal-places="0" '
            'number:min-integer-digits="1"/><style:map style:condition="value()=0" '
            'style:apply-style-name="N_bos"/></number:number-style>',
            '<number:percentage-style style:name="P_sifirsiz"><number:number number:decimal-places="0" '
            'number:min-integer-digits="1"/><number:text>%</number:text><style:map style:condition="value()=0" '
            'style:apply-style-name="N_bos"/></number:percentage-style>',
        ]
        seri_xml = []
        for i, (es, ec, (vs1, vc, vs2), renk) in enumerate(g["seriler"]):
            etiket = "percentage" if g["tur"] == "pasta" else "value"
            stiller.append(
                '<style:style style:name="ch_seri%d" style:family="chart" style:data-style-name="N_sifirsiz" '
                'style:percentage-data-style-name="P_sifirsiz"><style:chart-properties '
                'chart:data-label-number="%s" chart:label-position="%s" chart:link-data-style-to-source="false"/>'
                '<style:graphic-properties draw:fill-color="%s" draw:stroke="none"/>'
                '<style:text-properties fo:font-size="10pt"/></style:style>'
                % (i, etiket, "outside" if g["tur"] == "pasta" else "center", renk or "#2F5597"))
            noktalar = ""
            if g.get("nokta_renkleri"):
                for j, nr in enumerate(g["nokta_renkleri"]):
                    stiller.append(
                        '<style:style style:name="ch_nokta%d_%d" style:family="chart" '
                        'style:percentage-data-style-name="P_sifirsiz"><style:chart-properties '
                        'chart:data-label-number="percentage" chart:link-data-style-to-source="false"/>'
                        '<style:graphic-properties draw:fill-color="%s" draw:stroke-color="#FFFFFF"/>'
                        '<style:text-properties fo:font-size="10pt"/></style:style>' % (i, j, nr))
                    noktalar += '<chart:data-point chart:style-name="ch_nokta%d_%d"/>' % (i, j)
            seri_xml.append(
                '<chart:series chart:style-name="ch_seri%d" chart:values-cell-range-address="%s" '
                'chart:label-cell-address="%s" chart:class="%s">%s</chart:series>'
                % (i, xe(aralik(sayfa, vs1, vc, vs2, vc)), xe(adres(sayfa, es, ec)), sinif, noktalar))
        tum_aralik = aralik(sayfa, s1 - 1, kc, s2, max(c for _, _, (_, c, _), _ in g["seriler"]))
        eksen = ('<chart:axis chart:dimension="x" chart:name="primary-x" chart:style-name="ch_eksen">'
                 '<chart:categories table:cell-range-address="%s"/></chart:axis>'
                 % xe(aralik(sayfa, s1, kc, s2, kc)))
        if g["tur"] != "pasta":
            eksen += ('<chart:axis chart:dimension="y" chart:name="primary-y" chart:style-name="ch_eksen_y">'
                      '<chart:grid chart:style-name="ch_izgara" chart:class="major"/></chart:axis>')
        lejant = "bottom"
        yerel = self._yerel_tablo_xml(g)
        return ('<?xml version="1.0" encoding="UTF-8"?><office:document-content %s>'
                '<office:automatic-styles>%s</office:automatic-styles><office:body><office:chart>'
                '<chart:chart svg:width="%.2fcm" svg:height="%.2fcm" chart:class="%s" chart:style-name="ch_ana">'
                '<chart:title chart:style-name="ch_baslik"><text:p>%s</text:p></chart:title>'
                '<chart:legend chart:legend-position="%s" style:legend-expansion="high" chart:style-name="ch_lejant"/>'
                '<chart:plot-area chart:style-name="ch_alan" table:cell-range-address="%s" '
                'chart:data-source-has-labels="both">%s%s<chart:wall chart:style-name="ch_duvar"/>'
                '<chart:floor chart:style-name="ch_duvar"/></chart:plot-area>%s</chart:chart>'
                '</office:chart></office:body></office:document-content>'
                % (NS, "".join(stiller), g["genislik"], g["yukseklik"], sinif, xe(g["baslik"]), lejant,
                   xe(tum_aralik), eksen, "".join(seri_xml), yerel))

    @staticmethod
    def _yerel_tablo_xml(g):
        """Grafiğin kendi veri kopyası (LibreOffice asıl veriyi hücrelerden okur)."""
        kat = g.get("kat_degerleri") or []
        seriler = g.get("seri_degerleri") or []
        basliklar = "".join('<table:table-cell office:value-type="string"><text:p>%s</text:p></table:table-cell>'
                            % xe(ad) for ad, _ in seriler)
        satirlar = []
        for i, k in enumerate(kat):
            hucreler = "".join('<table:table-cell office:value-type="float" office:value="%s"><text:p>%s</text:p>'
                               '</table:table-cell>' % (d[i], d[i]) for _, d in seriler)
            satirlar.append('<table:table-row><table:table-cell office:value-type="string"><text:p>%s</text:p>'
                            '</table:table-cell>%s</table:table-row>' % (xe(k), hucreler))
        return ('<table:table table:name="local-table"><table:table-header-columns><table:table-column/>'
                '</table:table-header-columns><table:table-columns><table:table-column '
                'table:number-columns-repeated="%d"/></table:table-columns><table:table-header-rows>'
                '<table:table-row><table:table-cell><text:p/></table:table-cell>%s</table:table-row>'
                '</table:table-header-rows><table:table-rows>%s</table:table-rows></table:table>'
                % (max(len(seriler), 1), basliklar, "".join(satirlar)))

    def _content_xml(self):
        tablolar = "".join(self._tablo_xml(s) for s in self.sayfalar)
        filtreler = []
        for i, s in enumerate(self.sayfalar):
            if s["filtre"]:
                s1, s2, c2 = s["filtre"]
                filtreler.append('<table:database-range table:name="__Anonymous_Sheet_DB__%d" '
                                 'table:target-range-address="%s" table:display-filter-buttons="true"/>'
                                 % (i, xe(aralik(s["ad"], s1, 0, max(s2, s1 + 1), c2))))
        db = "<table:database-ranges>%s</table:database-ranges>" % "".join(filtreler) if filtreler else ""
        return ('<?xml version="1.0" encoding="UTF-8"?><office:document-content %s>'
                '<office:font-face-decls><style:font-face style:name="Liberation Sans" '
                'svg:font-family="&apos;Liberation Sans&apos;" style:font-family-generic="swiss"/>'
                '<style:font-face style:name="Liberation Mono" svg:font-family="&apos;Liberation Mono&apos;" '
                'style:font-family-generic="modern" style:font-pitch="fixed"/></office:font-face-decls>'
                '<office:automatic-styles>%s</office:automatic-styles><office:body><office:spreadsheet>'
                '%s%s</office:spreadsheet></office:body></office:document-content>'
                % (NS, self._stil_xml(), tablolar, db))

    def _styles_xml(self):
        return ('<?xml version="1.0" encoding="UTF-8"?><office:document-styles %s>'
                '<office:font-face-decls><style:font-face style:name="Liberation Sans" '
                'svg:font-family="&apos;Liberation Sans&apos;" style:font-family-generic="swiss"/>'
                '</office:font-face-decls><office:styles>'
                '<style:default-style style:family="table-cell"><style:paragraph-properties '
                'style:tab-stop-distance="1.25cm"/><style:text-properties style:font-name="Liberation Sans" '
                'fo:font-size="10pt" fo:language="tr" fo:country="TR" style:font-size-asian="10pt" '
                'style:font-size-complex="10pt"/></style:default-style>'
                '<style:style style:name="Default" style:family="table-cell"><style:text-properties '
                'style:font-name="Liberation Sans" fo:font-size="10pt"/></style:style>'
                '</office:styles><office:automatic-styles>'
                '<style:page-layout style:name="pm1"><style:page-layout-properties fo:page-width="29.7cm" '
                'fo:page-height="21cm" style:print-orientation="landscape" fo:margin-top="1cm" '
                'fo:margin-bottom="1cm" fo:margin-left="1cm" fo:margin-right="1cm" '
                'style:print-page-order="ttb"/>'
                '<style:footer-style><style:header-footer-properties fo:min-height="0.6cm" '
                'fo:margin-top="0.2cm"/></style:footer-style></style:page-layout>'
                '<style:style style:name="fp1" style:family="paragraph"><style:paragraph-properties '
                'fo:text-align="center"/><style:text-properties fo:font-size="10pt"/></style:style>'
                '</office:automatic-styles><office:master-styles>'
                '<style:master-page style:name="Yatay" style:page-layout-name="pm1">'
                '<style:header style:display="false"/><style:footer><text:p text:style-name="fp1">'
                '%s - <text:sheet-name>???</text:sheet-name> - Sayfa <text:page-number>1</text:page-number>'
                '</text:p></style:footer></style:master-page>'
                '<style:master-page style:name="Default" style:page-layout-name="pm1"/>'
                '</office:master-styles></office:document-styles>' % (NS, xe(self.baslik)))

    def _settings_xml(self):
        tablolar = []
        for s in self.sayfalar:
            satir, sutun = s["dondur"]
            ogeler = [
                ("HorizontalSplitMode", "short", 2 if sutun else 0),
                ("VerticalSplitMode", "short", 2 if satir else 0),
                ("HorizontalSplitPosition", "int", sutun),
                ("VerticalSplitPosition", "int", satir),
                ("ActiveSplitRange", "short", 2 if satir and not sutun else (3 if satir else 0)),
                ("PositionLeft", "int", 0), ("PositionRight", "int", sutun),
                ("PositionTop", "int", 0), ("PositionBottom", "int", satir),
                ("CursorPositionX", "int", 0), ("CursorPositionY", "int", satir),
            ]
            tablolar.append('<config:config-item-map-entry config:name="%s">%s</config:config-item-map-entry>'
                            % (xe(s["ad"]), "".join('<config:config-item config:name="%s" config:type="%s">%s'
                                                     '</config:config-item>' % o for o in ogeler)))
        return ('<?xml version="1.0" encoding="UTF-8"?><office:document-settings %s><office:settings>'
                '<config:config-item-set config:name="ooo:view-settings"><config:config-item-map-indexed '
                'config:name="Views"><config:config-item-map-entry><config:config-item config:name="ViewId" '
                'config:type="string">view1</config:config-item><config:config-item-map-named config:name="Tables">'
                '%s</config:config-item-map-named><config:config-item config:name="ActiveTable" config:type="string">'
                '%s</config:config-item><config:config-item config:name="ShowGrid" config:type="boolean">true'
                '</config:config-item></config:config-item-map-entry></config:config-item-map-indexed>'
                '</config:config-item-set></office:settings></office:document-settings>'
                % (NS, "".join(tablolar), xe(self.sayfalar[0]["ad"]) if self.sayfalar else ""))

    def _meta_xml(self):
        zaman = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        return ('<?xml version="1.0" encoding="UTF-8"?><office:document-meta %s><office:meta>'
                '<meta:generator>satellite-errata-rapor/%s</meta:generator><dc:title>%s</dc:title>'
                '<meta:creation-date>%s</meta:creation-date><dc:date>%s</dc:date></office:meta>'
                '</office:document-meta>' % (NS, SURUM, xe(self.baslik), zaman, zaman))

    def _manifest_xml(self):
        girdiler = [
            ("/", "application/vnd.oasis.opendocument.spreadsheet"),
            ("content.xml", "text/xml"), ("styles.xml", "text/xml"),
            ("settings.xml", "text/xml"), ("meta.xml", "text/xml"),
        ]
        for g in self.grafikler:
            girdiler.append(("Object %d/" % g["no"], "application/vnd.oasis.opendocument.chart"))
            girdiler.append(("Object %d/content.xml" % g["no"], "text/xml"))
        ic = "".join('<manifest:file-entry manifest:full-path="%s" manifest:media-type="%s"%s/>'
                     % (xe(yol), tur, ' manifest:version="1.3"' if yol == "/" else "")
                     for yol, tur in girdiler)
        return ('<?xml version="1.0" encoding="UTF-8"?><manifest:manifest '
                'xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3">'
                '%s</manifest:manifest>' % ic)

    def kaydet(self, yol):
        """Önce geçici dosyaya yazar, sonra yerine taşır (yarım dosya kalmaz)."""
        gecici = yol + ".yaziliyor"
        with zipfile.ZipFile(gecici, "w") as z:
            z.writestr(zipfile.ZipInfo("mimetype"), "application/vnd.oasis.opendocument.spreadsheet",
                       compress_type=zipfile.ZIP_STORED)
            z.writestr("content.xml", self._content_xml(), compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("styles.xml", self._styles_xml(), compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("settings.xml", self._settings_xml(), compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("meta.xml", self._meta_xml(), compress_type=zipfile.ZIP_DEFLATED)
            for g in self.grafikler:
                z.writestr("Object %d/content.xml" % g["no"], self._grafik_icerik_xml(g),
                           compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("META-INF/manifest.xml", self._manifest_xml(), compress_type=zipfile.ZIP_DEFLATED)
        os.replace(gecici, yol)


# =============================================================================
# 13. RAPOR SAYFALARI
# =============================================================================

def sayi_hucresi(n, onem=None):
    if not n:
        return H(0, "td_sifir")
    if onem:
        return H(n, "say_" + onem)
    return H(n, "td_sayi")


def durum_stili(durum):
    if durum == "guncel":
        return "durum_guncel"
    if durum in ("eski", "hic", "alinamadi"):
        return "durum_eski"
    return "durum_yok"


def sayfa_ozet(ods, veri, a, args):
    k = a["kpi"]
    # Toplam genişlik 26.6 cm: A4 yatay yazdırma alanına (27.7 cm) sığar. Grafikler G'de biter.
    s = ods.sayfa("Özet", [6.6, 3.2, 3.2, 3.2, 3.2, 3.2, 4.0])
    ods.satir_ekle(s, [H("Satellite Errata Raporu", "baslik", 7)], 0.9)
    ods.satir_ekle(s, [H("Satellite: %s (sürüm %s)  |  Kaynak: %s  |  Oluşturma: %s"
                         % (veri["url"], veri["satellite_surum"], veri["kaynak"],
                            datetime.datetime.now().strftime("%d.%m.%Y %H:%M")), "altbaslik", 7)])
    ods.satir_ekle(s, [H("Filtre: " + a["filtre"], "altbaslik", 7)])
    ods.satir_ekle(s, [])
    etiketler = ["Toplam host", "Açığı olan host", "Errata (tekil)", "Host-errata eşleşmesi",
                 "Kritik güvenlik eşleşmesi", "Henüz kurulamaz (CV'de yok)", "Reboot gerekebilecek host"]
    degerler = [(k["host_toplam"], "kpi"), (k["host_acikli"], "kpi_turuncu"), (k["errata_tekil"], "kpi"),
                (k["eslesme"], "kpi"), (k["kritik_eslesme"], "kpi_kirmizi" if k["kritik_eslesme"] else "kpi_yesil"),
                (k["kurulamaz"], "kpi_kirmizi" if k["kurulamaz"] else "kpi_yesil"), (k["reboot_host"], "kpi")]
    ods.satir_ekle(s, [H(e, "kpi_etiket") for e in etiketler], 1.3)
    ods.satir_ekle(s, [H(d, st) for d, st in degerler], 1.1)
    ods.satir_ekle(s, [H("Kurulabilir: %s eşleşme  |  Kritik ve henüz kurulamaz: %s  |  "
                         "Eski bilgili host: %d  |  İçerik kaydı olan host: %d"
                         % (bin_ayir(k["kurulabilir"]), bin_ayir(k["kritik_kurulamaz"]), k["eski_host"],
                            k["host_kayitli"]),
                         "altbaslik", 7)])
    # Grafikler bu satıra yan yana yerleşir (yazdırınca A4 yatay genişliğine sığar)
    grafik_satiri = ods.satir_ekle(s, [], 8.4)

    # Tipe göre tablo
    ods.satir_ekle(s, [H("Errata tipine göre", "bolum", 7)])
    tb = ["Tip", "Errata (tekil)", "Eşleşme", "Kurulabilir", "Henüz kurulamaz", "Etkilenen host"]
    ods.satir_ekle(s, [H(x, "th") for x in tb], 0.9)
    tip_bas = len(s["satirlar"])
    for t in TIPLER:
        o = a["tip_ozet"][t]
        ods.satir_ekle(s, [H(TIP_ADI[t], "tip_" + t), sayi_hucresi(len(o["errata"])),
                           sayi_hucresi(o["eslesme"]), sayi_hucresi(o["kur"]),
                           sayi_hucresi(o["kurulamaz"], "Critical" if o["kurulamaz"] else None),
                           sayi_hucresi(len(o["host"]))])
    tip_son = len(s["satirlar"]) - 1
    ods.satir_ekle(s, [H("Toplam", "td_toplam_m"), H(k["errata_tekil"], "td_toplam"), H(k["eslesme"], "td_toplam"),
                       H(k["kurulabilir"], "td_toplam"), H(k["kurulamaz"], "td_toplam"),
                       H(k["host_acikli"], "td_toplam")])
    ods.satir_ekle(s, [])

    # Önem derecesine göre tablo
    ods.satir_ekle(s, [H("Güvenlik errata'sı - önem derecesine göre", "bolum", 7)])
    ods.satir_ekle(s, [H(x, "th") for x in ["Önem", "Errata (tekil)", "Eşleşme", "Kurulabilir",
                                            "Henüz kurulamaz", "Etkilenen host"]], 0.9)
    onem_bas = len(s["satirlar"])
    for on in ONEMLER:
        o = a["onem_ozet"][on]
        ods.satir_ekle(s, [H(on, "on_" + on), sayi_hucresi(len(o["errata"])), sayi_hucresi(o["eslesme"]),
                           sayi_hucresi(o["kur"]),
                           sayi_hucresi(o["kurulamaz"], "Critical" if o["kurulamaz"] else None),
                           sayi_hucresi(len(o["host"]))])
    onem_son = len(s["satirlar"]) - 1
    ods.satir_ekle(s, [])

    # En çok güvenlik açığı olan 10 host
    ods.satir_ekle(s, [H("En çok güvenlik açığı olan host'lar (ilk 10)", "bolum", 7)])
    ods.satir_ekle(s, [H(x, "th") for x in ["Host", "Critical", "Important", "Moderate", "Low",
                                            "Diğer tipler", "Henüz kurulamaz"]], 0.9)
    host_bas = len(s["satirlar"])
    for hs in a["en_cok"]:
        diger = hs["toplam"] - sum(hs["onem"].values())
        ods.satir_ekle(s, [H(hs["host"]["ad"], "td")] +
                       [sayi_hucresi(hs["onem"][on], on) for on in ONEMLER] +
                       [sayi_hucresi(diger), sayi_hucresi(hs["kurulamaz"], "Critical" if hs["kurulamaz"] else None)])
    if not a["en_cok"]:
        ods.satir_ekle(s, [H("Filtreye uyan errata yok.", "td", 7)])
    host_son = len(s["satirlar"]) - 1
    ods.satir_ekle(s, [])

    # Content View bazında
    ods.satir_ekle(s, [H("Content View / ortam bazında henüz kurulamayan errata", "bolum", 7)])
    ods.satir_ekle(s, [H(x, "th") for x in ["Ortam / Content View", "Host sayısı", "Errata (tekil)",
                                            "Bunlardan kritik", "", "", ""]], 0.9)
    if a["cv_eksik"]:
        for ad, kayit in sorted(a["cv_eksik"].items()):
            ods.satir_ekle(s, [H(ad, "td_kaydir"), sayi_hucresi(len(kayit["hostlar"])),
                               sayi_hucresi(len(kayit["errata"]), "Important"),
                               sayi_hucresi(len(kayit["kritik"]), "Critical"),
                               H("Ayrıntı: 'CV eksikleri' sayfası", "aciklama", 3)])
    else:
        ods.satir_ekle(s, [H("Tüm uygulanabilir errata host'ların Content View'larında var.", "td", 7)])
    ods.satir_ekle(s, [])
    ods.satir_ekle(s, [H("Not: 'Eşleşme' bir errata'nın bir host'u ilgilendirmesidir. Aynı errata 10 host'u "
                         "ilgilendiriyorsa 1 errata, 10 eşleşme sayılır. Terimler ve renkler 'Bilgi' sayfasında.",
                         "aciklama", 7)], 0.9)

    # Grafikler (KPI satırının altında, yan yana)
    if any(a["tip_ozet"][t]["eslesme"] for t in TIPLER):
        ods.grafik_ekle(s, grafik_satiri, 0, {"x": 0.0, "y": 0.2,
            "tur": "pasta", "baslik": "Tipe göre eşleşme",
            "kategori": (tip_bas, 0, tip_son), "seriler": [(tip_bas - 1, 2, (tip_bas, 2, tip_son), None)],
            "nokta_renkleri": [RENK_TIP[t] for t in TIPLER], "genislik": 7.6, "yukseklik": 8.0,
            "kat_degerleri": [TIP_ADI[t] for t in TIPLER],
            "seri_degerleri": [("Eşleşme", [a["tip_ozet"][t]["eslesme"] for t in TIPLER])]})
    ods.grafik_ekle(s, grafik_satiri, 0, {"x": 7.8, "y": 0.2,
        "tur": "sutun", "baslik": "Güvenlik: önem derecesi",
        "kategori": (onem_bas, 0, onem_son),
        "seriler": [(onem_bas - 1, 3, (onem_bas, 3, onem_son), RENK_GRAFIK_KURULABILIR),
                    (onem_bas - 1, 4, (onem_bas, 4, onem_son), RENK_GRAFIK_KURULAMAZ)],
        "yigin": True, "genislik": 8.2, "yukseklik": 8.0, "kat_degerleri": list(ONEMLER),
        "seri_degerleri": [("Kurulabilir", [a["onem_ozet"][o]["kur"] for o in ONEMLER]),
                           ("Henüz kurulamaz", [a["onem_ozet"][o]["kurulamaz"] for o in ONEMLER])]})
    if a["en_cok"]:
        ods.grafik_ekle(s, grafik_satiri, 0, {"x": 16.2, "y": 0.2,
            "tur": "cubuk", "baslik": "En çok güvenlik açığı olan host'lar",
            "kategori": (host_bas, 0, host_son),
            "seriler": [(host_bas - 1, 1 + i, (host_bas, 1 + i, host_son), RENK_ONEM[on][0])
                        for i, on in enumerate(ONEMLER)],
            "yigin": True, "genislik": 10.3, "yukseklik": 8.0,
            "kat_degerleri": [h["host"]["ad"] for h in a["en_cok"]],
            "seri_degerleri": [(on, [h["onem"][on] for h in a["en_cok"]]) for on in ONEMLER]})


def sayfa_hostlar(ods, veri, a):
    basliklar = ["Host", "IP", "İşletim sistemi", "Organizasyon", "Konum", "Host grubu",
                 "Ortam / Content View", "Son bağlantı", "Bilgi durumu", "Toplam", "Güvenlik",
                 "Critical", "Important", "Moderate", "Low", "Hata düzeltme", "Geliştirme", "Diğer",
                 "Kurulabilir", "Henüz kurulamaz", "Reboot gerektiren"]
    s = ods.sayfa("Hostlar", [6.5, 2.8, 3, 3, 2.5, 3.2, 6, 3.2, 4.5] + [2.2] * 12, 1, 1)
    s["baslik_satiri"] = ods.satir_ekle(s, [H(x, "th") for x in basliklar], 1.0)
    sirali = sorted(a["hs"].values(), key=lambda x: (-x["onem"]["Critical"], -x["tip"]["security"],
                                                     -x["toplam"], x["host"]["ad"]))
    for hs in sirali:
        h = hs["host"]
        son = yerel_saat(tarih_coz(h["son_baglanti"]))
        ods.satir_ekle(s, [
            H(h["ad"], "td_kalin"), H(h["ip"]), H(h["isletim_sistemi"]), H(h["organizasyon"]),
            H(h["konum"]), H(h["host_grubu"]), H(ortam_metni(h), "td_kaydir"), HT(son),
            H(hs["durum_metni"], durum_stili(hs["durum"])), sayi_hucresi(hs["toplam"]),
            sayi_hucresi(hs["tip"]["security"])] +
            [sayi_hucresi(hs["onem"][on], on) for on in ONEMLER] +
            [sayi_hucresi(hs["tip"]["bugfix"]), sayi_hucresi(hs["tip"]["enhancement"]),
             sayi_hucresi(hs["tip"]["other"]), sayi_hucresi(hs["kurulabilir"]),
             sayi_hucresi(hs["kurulamaz"], "Critical" if hs["kurulamaz"] else None),
             sayi_hucresi(hs["reboot"])])
    s["filtre"] = (0, len(s["satirlar"]) - 1, len(basliklar) - 1)


def sayfa_detay(ods, veri, a):
    basliklar = ["Host", "Errata ID", "Tip", "Önem", "Başlık", "Yayın tarihi", "Kurulabilir",
                 "Reboot", "CVE", "Paketler", "Ortam / Content View"]
    s = ods.sayfa("Detay", [6, 4.2, 3, 3.3, 11, 2.6, 2.4, 2, 5, 8, 6], 1, 2)
    s["baslik_satiri"] = ods.satir_ekle(s, [H(x, "th") for x in basliklar], 1.0)
    errata = veri["errata"]
    osira = {"Critical": 0, "Important": 1, "Moderate": 2, "Low": 3, "": 4}
    tsira = {"security": 0, "bugfix": 1, "enhancement": 2, "other": 3}
    sirali = sorted(veri["eslesmeler"], key=lambda m: (m["host"], tsira[errata[m["errata"]]["tip"]],
                                                       osira[errata[m["errata"]]["onem"]], m["errata"]))
    for m in sirali:
        e = errata[m["errata"]]
        h = a["host_map"].get(m["host"])
        yayin = tarih_coz(e["yayin"])
        ods.satir_ekle(s, [
            H(m["host"]), HL(m["errata"], errata_baglantisi(m["errata"])),
            H(TIP_ADI[e["tip"]], "tip_" + e["tip"]), H(ONEM_ADI[e["onem"]], "on_" + (e["onem"] or "yok")),
            H(e["baslik"]), HT(yayin.date() if yayin else None),
            H("Evet" if m["kurulabilir"] else "Hayır", "evet" if m["kurulabilir"] else "hayir"),
            H("Evet" if e["reboot"] else "-", "td_orta"), H(", ".join(e["cveler"]) or "-"),
            H(", ".join(e["paketler"]) or "-"), H(ortam_metni(h) if h else "-")])
    if not sirali:
        ods.satir_ekle(s, [H("Filtreye uyan errata yok.", "td", len(basliklar))])
    s["filtre"] = (0, len(s["satirlar"]) - 1, len(basliklar) - 1)


def sayfa_errata(ods, veri, a):
    basliklar = ["Errata ID", "Tip", "Önem", "Başlık", "Yayın tarihi", "Güncelleme", "Etkilenen host",
                 "Kurulabilir host", "Henüz kurulamaz host", "Reboot", "CVE sayısı", "CVE", "Paketler"]
    s = ods.sayfa("Errata", [4.2, 3, 3.3, 11, 2.6, 2.6, 2.4, 2.4, 2.6, 2, 2, 6, 9], 1, 1)
    s["baslik_satiri"] = ods.satir_ekle(s, [H(x, "th") for x in basliklar], 1.0)
    osira = {"Critical": 0, "Important": 1, "Moderate": 2, "Low": 3, "": 4}
    tsira = {"security": 0, "bugfix": 1, "enhancement": 2, "other": 3}
    sirali = sorted(veri["errata"].items(), key=lambda x: (tsira[x[1]["tip"]], osira[x[1]["onem"]],
                                                           -a["errata_ozet"][x[0]]["host"], x[0]))
    for eid, e in sirali:
        o = a["errata_ozet"][eid]
        yayin = tarih_coz(e["yayin"])
        guncel = tarih_coz(e["guncelleme"])
        ods.satir_ekle(s, [
            HL(eid, errata_baglantisi(eid)), H(TIP_ADI[e["tip"]], "tip_" + e["tip"]),
            H(ONEM_ADI[e["onem"]], "on_" + (e["onem"] or "yok")), H(e["baslik"]),
            HT(yayin.date() if yayin else None), HT(guncel.date() if guncel else None),
            sayi_hucresi(o["host"]), sayi_hucresi(o["kur"]),
            sayi_hucresi(o["kurulamaz"], "Critical" if o["kurulamaz"] else None),
            H("Evet" if e["reboot"] else "-", "td_orta"), sayi_hucresi(len(e["cveler"])),
            H(", ".join(e["cveler"]) or "-"), H(", ".join(e["paketler"]) or "-")])
    if not sirali:
        ods.satir_ekle(s, [H("Filtreye uyan errata yok.", "td", len(basliklar))])
    s["filtre"] = (0, len(s["satirlar"]) - 1, len(basliklar) - 1)


def rex_arama_ifadesi(idler, args):
    """Remote Execution 'Errata search query' girdisi. Filtre varsa filtre ifadesi
    kullanılır (kısa ve rapordakiyle aynı errata seçilir), yoksa ID listesi."""
    ifade = errata_arama_ifadesi(args.tipler, args.onemler)
    if ifade:
        return ifade
    return " or ".join("errata_id = %s" % i for i in idler)


def yapilacak_metni(hs, a):
    """Uygulama listesindeki 'Yapılması gereken' açıklaması."""
    satirlar = []
    h = hs["host"]
    if hs["durum"] == "kayit_yok":
        return "Host'un içerik kaydı yok (Content View atanmamış). Host'u bir activation key ile yeniden kaydedin."
    if hs["durum"] == "alinamadi":
        return "Bu host'un errata bilgisi alınamadı. Log dosyasına bakın ve raporu yeniden çalıştırın."
    if hs["durum"] in ("eski", "hic"):
        satirlar.append("Host %s. Bilgi güncel olmayabilir. Önce host'ta 'subscription-manager refresh' ve "
                        "'dnf uploadprofile --force-upload' çalıştırın, sonra raporu yenileyin."
                        % ("hiç bağlanmamış" if hs["durum"] == "hic" else "%d+ gündür Satellite'a bağlanmadı"
                           % a["eski_gun"]))
    if hs["kur_idler"]:
        satirlar.append("%d errata hemen kurulabilir (komutlar yandaki sütunlarda)." % len(hs["kur_idler"]))
        if hs["kritik_kur"]:
            satirlar.append("ÖNCELİK: %d kritik güvenlik errata'sı kurulabilir durumda." % len(hs["kritik_kur"]))
        if hs["reboot"]:
            satirlar.append("%d errata reboot önerir; bakım zamanı planlayın." % hs["reboot"])
    if hs["kurulamaz_idler"]:
        ortamlar = h["ortamlar"]
        ortam = ", ".join("'%s' CV (%s ortamı)" % (o["cv_adi"], o["lce_adi"]) for o in ortamlar) or "Content View"
        satirlar.append("%d errata host'un Content View'unda yok, şu an kurulamaz. %s için yeni sürüm publish "
                        "edilip host'un ortamına promote edilmeli. CV'de errata'yı dışlayan filtre varsa o da "
                        "gözden geçirilmeli. Ayrıntı: 'CV eksikleri' sayfası." % (len(hs["kurulamaz_idler"]), ortam))
        if hs["kritik_kurulamaz"]:
            satirlar.append("DİKKAT: %d KRİTİK güvenlik errata'sı CV'de olmadığı için kurulamıyor."
                            % len(hs["kritik_kurulamaz"]))
    if not satirlar:
        satirlar.append("Filtreye uyan açık errata yok.")
    return "\n".join(satirlar)


def sayfa_uygulama(ods, veri, a, args):
    basliklar = ["Host", "Ortam / Content View", "Bilgi durumu", "Kurulabilir errata", "Kritik (kurulabilir)",
                 "Reboot önerilen", "Henüz kurulamaz", "Kritik (kurulamaz)", "Yapılması gereken",
                 "Kurulabilir errata ID'leri", "Host üzerinde komut (dnf)", "Satellite'tan komut (Remote Execution)",
                 "Kritik errata komutu (dnf)", "Henüz kurulamayan errata ID'leri"]
    s = ods.sayfa("Uygulama", [6, 5.5, 4, 2.4, 2.4, 2.4, 2.4, 2.4, 11, 9, 12, 14, 10, 9], 1, 1)
    s["baslik_satiri"] = ods.satir_ekle(s, [H(x, "th") for x in basliklar], 1.0)
    sirali = sorted(a["hs"].values(), key=lambda x: (-len(x["kritik_kur"]) - len(x["kritik_kurulamaz"]),
                                                     -x["toplam"], x["host"]["ad"]))
    for hs in sirali:
        h = hs["host"]
        kur = hs["kur_idler"]
        dnf = "dnf upgrade --advisory=%s" % ",".join(kur) if kur else "-"
        rex = "-"
        if kur:
            rex = ('hammer job-invocation create --feature katello_errata_install_by_search '
                   '--inputs "Errata search query=%s" --search-query "name = %s"'
                   % (rex_arama_ifadesi(kur, args), h["ad"]))
        kritik = "dnf upgrade --advisory=%s" % ",".join(hs["kritik_kur"]) if hs["kritik_kur"] else "-"
        ods.satir_ekle(s, [
            H(h["ad"], "td_kalin"), H(ortam_metni(h), "td_kaydir"),
            H(hs["durum_metni"], durum_stili(hs["durum"])), sayi_hucresi(len(kur)),
            sayi_hucresi(len(hs["kritik_kur"]), "Critical"), sayi_hucresi(hs["reboot"]),
            sayi_hucresi(len(hs["kurulamaz_idler"]), "Important"),
            sayi_hucresi(len(hs["kritik_kurulamaz"]), "Critical"),
            H(yapilacak_metni(hs, a), "uyari" if hs["kritik_kurulamaz"] or hs["durum"] != "guncel" else "td_kaydir"),
            H(", ".join(kur) or "-", "td"), H(dnf, "kod_tek"), H(rex, "kod_tek"), H(kritik, "kod_tek"),
            H(", ".join(hs["kurulamaz_idler"]) or "-", "td")])
    s["filtre"] = (0, len(s["satirlar"]) - 1, len(basliklar) - 1)
    ods.satir_ekle(s, [])
    notlar = [
        "Komutlar yalnızca öneridir; bu script hiçbir komutu çalıştırmaz. Çalıştırmadan önce gözden geçirin.",
        "dnf komutu host üzerinde root olarak çalıştırılır. Yalnızca o host'ta kurulabilir olan errata listelenir.",
        "Remote Execution komutu Satellite üzerinde (hammer) çalıştırılır; 'Katello: Install errata by search query' "
        "özelliğini kullanır ve yalnızca host'ta kurulabilir errata'yı kurar.",
        "Tüm kritik güvenlik güncellemeleri için genel komut (host'ta): dnf upgrade --security --sec-severity=Critical",
    ]
    for n in notlar:
        ods.satir_ekle(s, [H(n, "not", 8)], 0.95)


def sayfa_cv(ods, veri, a):
    basliklar = ["Ortam / Content View", "Organizasyon", "Etkilenen host sayısı", "Etkilenen host'lar",
                 "Kurulamayan errata", "Bunlardan kritik", "Kritik errata ID'leri", "Tüm errata ID'leri",
                 "Yapılacak işlem", "Öneri komut (Satellite'ta, gözden geçirerek)"]
    s = ods.sayfa("CV eksikleri", [6, 3.5, 2.6, 8, 2.6, 2.4, 7, 9, 11, 14], 1, 1)
    s["baslik_satiri"] = ods.satir_ekle(s, [H(x, "th") for x in basliklar], 1.0)
    errata = veri["errata"]
    for ad, k in sorted(a["cv_eksik"].items()):
        komutlar = []
        islemler = []
        for o in k["ortamlar"]:
            org = ' --organization "%s"' % k["organizasyon"] if k["organizasyon"] else ""
            cv_sec = "--id %s" % o["cv_id"] if o["cv_id"] else '--name "%s"' % o["cv_adi"]
            if o["library"]:
                komutlar.append("hammer content-view publish %s%s" % (cv_sec, org))
                islemler.append("'%s' CV'sinin yeni sürümünü publish edin (host Library ortamında)." % o["cv_adi"])
            else:
                lce_sec = (" --lifecycle-environment-ids %s" % o["lce_id"] if o["lce_id"]
                           else ' --lifecycle-environments "%s"' % o["lce_adi"])
                komutlar.append("hammer content-view publish %s%s%s" % (cv_sec, lce_sec, org))
                islemler.append("'%s' CV'sinin yeni sürümünü publish edip '%s' ortamına promote edin."
                                % (o["cv_adi"], o["lce_adi"]))
            if o["composite"]:
                islemler.append("'%s' composite CV: önce bileşen CV'leri publish edin." % o["cv_adi"])
        islemler.append("CV'de errata'yı dışlayan filtre varsa (ör. tarih filtresi) filtreyi gözden geçirin. "
                        "Publish sonrası host'larda errata 'kurulabilir' olur.")
        ods.satir_ekle(s, [
            H(ad, "td_kalin_kaydir"), H(k["organizasyon"]), sayi_hucresi(len(k["hostlar"])),
            H(", ".join(sorted(k["hostlar"])), "td_kaydir"), sayi_hucresi(len(k["errata"]), "Important"),
            sayi_hucresi(len(k["kritik"]), "Critical"), H(", ".join(k["kritik"]) or "-", "td_kaydir"),
            H(", ".join(k["errata"]), "td"), H("\n".join(islemler), "uyari" if k["kritik"] else "td_kaydir"),
            H("\n".join(komutlar), "kod")])
    if not a["cv_eksik"]:
        ods.satir_ekle(s, [H("Henüz kurulamayan errata yok: tüm uygulanabilir errata host'ların "
                             "Content View'larında var.", "td", len(basliklar))])
    s["filtre"] = (0, max(len(s["satirlar"]) - 1, 1), len(basliklar) - 1)
    ods.satir_ekle(s, [])
    ods.satir_ekle(s, [H("Not: Kritik errata için yalnızca bu errata'yı içeren bir CV sürümü gerekiyorsa, "
                         "CV'ye errata ID'siyle 'include' filtresi eklenerek yalnızca bu errata'lar "
                         "yayınlanabilir. Publish ve promote işlemleri bu script tarafından yapılmaz.",
                         "not", 6)], 1.4)
    _ = errata


def sayfa_bilgi(ods, veri, a, args, sure):
    s = ods.sayfa("Bilgi", [6.0, 20.5])
    ods.satir_ekle(s, [H("Rapor bilgisi", "bolum", 2)])
    bilgiler = [
        ("Oluşturma zamanı", datetime.datetime.now().strftime("%d.%m.%Y %H:%M:%S")),
        ("Satellite", "%s (sürüm %s)" % (veri["url"], veri["satellite_surum"])),
        ("Veri kaynağı", {"api": "REST API (host başına errata)",
                          "sablon": "REST API ile '%s' rapor şablonu" % SABLON_ADI,
                          "hammer": "hammer (%s) ile '%s' rapor şablonu"
                                    % (args.ssh_hedef or "yerel", SABLON_ADI)}[veri["kaynak"]]),
        ("Filtre", a["filtre"]),
        ("Eski bilgi sınırı", "%d gün" % a["eski_gun"]),
        ("Veri toplama süresi", "%d saniye" % sure),
        ("Script", "satellite-errata-rapor.py sürüm %s" % SURUM),
    ]
    for ad, deger in bilgiler:
        ods.satir_ekle(s, [H(ad, "td_kalin"), H(deger, "td_kaydir")])
    ods.satir_ekle(s, [])
    ods.satir_ekle(s, [H("Uyarılar", "bolum", 2)])
    uyarilar = list(veri["uyarilar"])
    for hs in sorted(a["hs"].values(), key=lambda x: x["host"]["ad"]):
        if hs["durum"] != "guncel":
            uyarilar.append("%s: %s" % (hs["host"]["ad"], hs["durum_metni"]))
    if uyarilar:
        for u in uyarilar:
            ods.satir_ekle(s, [H("Uyarı", "durum_eski"), H(u, "uyari")])
    else:
        ods.satir_ekle(s, [H("-", "td"), H("Uyarı yok.", "td")])
    ods.satir_ekle(s, [])
    ods.satir_ekle(s, [H("Terimler", "bolum", 2)])
    terimler = [
        ("Errata", "Red Hat'in yayınladığı güncelleme bildirimi. RHSA: güvenlik, RHBA: hata düzeltme, "
                   "RHEA: geliştirme. EPEL gibi diğer depoların bildirimleri 'Diğer' tipindedir."),
        ("Uygulanabilir", "Errata host'u ilgilendiriyor: host'ta bu errata ile güncellenecek eski paket var."),
        ("Kurulabilir", "Errata host'un Content View'unda (CV) var; host'ta hemen kurulabilir."),
        ("Henüz kurulamaz", "Errata uygulanabilir ama host'un CV'sinde yok. CV'nin yeni sürümü publish edilip "
                            "host'un ortamına promote edilmeden kurulamaz."),
        ("Eşleşme", "Bir errata'nın bir host'u ilgilendirmesi. 1 errata 10 host'u ilgilendiriyorsa 10 eşleşmedir."),
        ("Önem (severity)", "Yalnızca güvenlik errata'sında anlamlıdır: Critical (kritik), Important (önemli), "
                            "Moderate (orta), Low (düşük)."),
        ("Bilgi durumu", "Host %d gün veya daha uzun süredir Satellite'a bağlanmadıysa 'Eski bilgi' yazılır; "
                         "bu host'un errata listesi güncel olmayabilir." % a["eski_gun"]),
        ("Reboot", "Errata kurulduktan sonra yeniden başlatma öneriliyor (ör. kernel güncellemesi)."),
    ]
    for ad, deger in terimler:
        ods.satir_ekle(s, [H(ad, "td_kalin"), H(deger, "td_kaydir")])
    ods.satir_ekle(s, [])
    ods.satir_ekle(s, [H("Renkler", "bolum", 2)])
    for on in ONEMLER:
        ods.satir_ekle(s, [H(on, "on_" + on), H(ONEM_ADI[on] + " önem derecesi", "td")])
    ods.satir_ekle(s, [H("Evet", "evet"), H("Kurulabilir", "td")])
    ods.satir_ekle(s, [H("Hayır", "hayir"), H("Henüz kurulamaz (CV'de yok)", "td")])
    ods.satir_ekle(s, [H("Eski bilgi", "durum_eski"), H("Host uzun süredir bağlanmadı veya bilgisi alınamadı", "td")])
    ods.satir_ekle(s, [])
    ods.satir_ekle(s, [H("Sayfalar", "bolum", 2)])
    sayfalar = [
        ("Özet", "Genel sayılar, tablolar ve grafikler."),
        ("Hostlar", "Her host için bir satır: ortam, son bağlantı, tip ve önem bazında sayılar."),
        ("Detay", "Her host-errata eşleşmesi için bir satır."),
        ("Errata", "Her errata bir kez; etkilediği host sayısı, CVE ve paketler."),
        ("Uygulama", "Her host için kurulacak errata listesi, hazır komutlar ve yapılması gerekenler."),
        ("CV eksikleri", "Content View'da olmadığı için kurulamayan errata ve yapılacak publish/promote işlemi."),
    ]
    for ad, deger in sayfalar:
        ods.satir_ekle(s, [H(ad, "td_kalin"), H(deger, "td_kaydir")])


def rapor_yaz(veri, a, args, sure):
    ods = OdsYazici("Satellite Errata Raporu")
    sayfa_ozet(ods, veri, a, args)
    sayfa_hostlar(ods, veri, a)
    sayfa_uygulama(ods, veri, a, args)
    sayfa_cv(ods, veri, a)
    sayfa_errata(ods, veri, a)
    sayfa_detay(ods, veri, a)
    sayfa_bilgi(ods, veri, a, args, sure)
    if os.path.exists(args.cikti):
        yedek = "%s.yedek-%s" % (args.cikti, datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
        os.replace(args.cikti, yedek)
        LOG.bilgi("Eski rapor yedeklendi: %s" % yedek)
    try:
        ods.kaydet(args.cikti)
    except OSError as hata:
        raise RaporHatasi("Rapor yazılamadı: %s (%s)" % (args.cikti, hata.strerror), CIKIS_YAZMA) from None


def json_yaz(veri, yol):
    gecici = yol + ".yaziliyor"
    with open(gecici, "w", encoding="utf-8") as dosya:
        json.dump(veri, dosya, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(gecici, yol)


# =============================================================================
# 14. ANA AKIŞ
# =============================================================================

def rapor_uret(veri, args, sure):
    """Filtre, analiz ve ODS yazma. Script ve Ansible modülü bunu ortak kullanır.
    args'ta gereken alanlar: tipler, onemler, kapsam, host_ara, organizasyon,
    eski_gun, cikti, json_yol, ssh_hedef. Özet sayıları (kpi) döner."""
    veri = filtre_uygula(veri, args.tipler, args.onemler)
    LOG.tamam("Veri toplandı: %d host, %d errata, %d eşleşme (%d sn)."
              % (len(veri["hostlar"]), len(veri["errata"]), len(veri["eslesmeler"]), sure))
    if args.json_yol:
        json_yaz(veri, os.path.abspath(args.json_yol))
        LOG.tamam("Veri JSON olarak yazıldı: %s" % os.path.abspath(args.json_yol))
    a = analiz_yap(veri, args.eski_gun, filtre_metni(args))
    rapor_yaz(veri, a, args, sure)
    return a["kpi"]


def calis(argv):
    """Script'in ana işi. Çıkış kodunu döner."""
    args = parametreleri_al(argv)
    LOG.dosya_ac(args.log)
    LOG.bilgi("satellite-errata-rapor %s başladı. Log: %s" % (SURUM, args.log))
    LOG.bilgi("Filtre: %s" % filtre_metni(args))
    istemci = on_kontroller(args)
    if args.kontrol:
        LOG.tamam("--kontrol verildi; rapor oluşturulmadı.")
        return CIKIS_TAMAM
    baslangic = time.time()
    if args.kaynak == "api":
        veri = topla_api(istemci, args)
    elif args.kaynak == "sablon":
        veri = topla_sablon(istemci, args)
    else:
        veri = topla_hammer(istemci, args)
    sure = time.time() - baslangic
    k = rapor_uret(veri, args, sure)
    LOG.tamam("Rapor yazıldı: %s" % args.cikti)
    LOG.bilgi("Özet: %d host (%d açıklı), %d errata, %d eşleşme, %d kurulabilir, %d henüz kurulamaz, "
              "%d kritik güvenlik eşleşmesi (%d kurulamaz)."
              % (k["host_toplam"], k["host_acikli"], k["errata_tekil"], k["eslesme"], k["kurulabilir"],
                 k["kurulamaz"], k["kritik_eslesme"], k["kritik_kurulamaz"]))
    if veri["uyarilar"]:
        LOG.uyari("%d uyarı var; raporun 'Bilgi' sayfasına bakın." % len(veri["uyarilar"]))
        return CIKIS_KISMI
    return CIKIS_TAMAM


def main():
    try:
        kod = calis(sys.argv[1:])
    except RaporHatasi as hata:
        LOG.sorun(str(hata))
        for satir in hata.cozum:
            LOG.sorun("  Çözüm: " + satir if not satir.startswith("  ") else satir)
        kod = hata.kod
    except KeyboardInterrupt:
        LOG.sorun("Kullanıcı tarafından durduruldu.")
        kod = CIKIS_BEKLENMEYEN
    except Exception as hata:  # noqa: BLE001 - beklenmeyen her hata log'a yazılır
        import traceback
        LOG.sorun("Beklenmeyen hata: %s" % hata)
        LOG.yaz("SORUN", traceback.format_exc())
        kod = CIKIS_BEKLENMEYEN
    LOG.bilgi("Çıkış kodu: %d" % kod)
    LOG.kapat()
    return kod


if __name__ == "__main__":
    sys.exit(main())
