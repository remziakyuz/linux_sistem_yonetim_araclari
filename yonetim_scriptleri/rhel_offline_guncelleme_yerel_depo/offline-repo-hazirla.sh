#!/usr/bin/env bash
# =============================================================================
# offline-repo-hazirla.sh  (surum 5.2)
#
# Amac:
#   Red Hat depolarina erisebilen bir RHEL 9 repo sunucusunda calisir. TEK bir
#   hedef sunucunun paket listesine gore guvenlik guncellemelerini indirir ve
#   dizini createrepo_c ile offline depoya cevirir. Dizin elle hedef sunucuya
#   tasinir; hedefte duz "yum update" veya "yum update PAKET" ile guncelleme
#   yapilir.
#
# Nasil calisir:
#   1. Hedefin paket listesindeki (yum list installed ciktisi) her paket icin,
#      secilen onem derecesindeki (varsayilan: Critical) guvenlik duyurularina
#      bakilir. Her duyuru icin hedefte kurulu surumden yeni olan en dusuk
#      duzeltme surumu, birden fazla duyuru varsa hepsini kapatan surum secilir
#      (dnf "upgrade-minimal" ile ayni mantik).
#   2. Module stream paketlerinde (ornek: php:8.2) yalnizca hedefte kurulu
#      paketin ait oldugu stream'den surum secilir. Stream bilgisi deponun modul
#      bilgisinden (modules.yaml) okunur.
#   3. TAKLIT HEDEF: Hedefin paket listesinden, gecici bir dizinde hedefin rpm
#      veritabaninin kopyasi olusturulur (paket bilgileri depolardan alinir;
#      hicbir paket kurulmaz, bu sunucunun kendi rpm veritabanina dokunulmaz).
#   4. COZUM: Secilen guncellemeler bu taklit hedefte dnf'in kendi cozucusuyle
#      (libsolv) cozulur. Bagimliliklar, yerine gecen paketler ve cakismalar
#      hedefteki gercek dnf ile ayni sekilde hesaplanir. En dusuk duzeltme
#      surumleri birbiriyle tutarsizsa cozucu yalnizca gereken paketlerde daha
#      yeni surum secer; bu durum uyari olarak yazilir.
#   4a. DOGRULAMA: Taklit hedefte, yalnizca depoya girecek paketler gorunurken
#      "yum update" denenir; sonuc cozumle bire bir ayni degilse script hicbir
#      sey indirmeden durur. Depo olustuktan sonra ayni deneme gercek depo ile
#      ve secilen her paket icin tek tek "yum update PAKET" olarak tekrarlanir.
#   5. Paketler indirilir, imzalari kontrol edilir, createrepo_c ile depo
#      olusturulur. Depoya modul bilgisi (modules.yaml) ve duyuru bilgisi
#      (updateinfo.xml) eklenir.
#   6. Olusan depo okunur ve icindeki paketlerin beklenen listeyle bire bir ayni
#      oldugu kontrol edilir (ardindan 4a'daki denemeler gercek depo ile yapilir).
#
# Kurallar:
#   - Her hedef sunucu icin AYRI dizin kullanilir (-d). Bir depo yalnizca
#     listesi verilen hedef icindir.
#   - Liste alindiktan sonra hedefte paket kurulur veya guncellenirse liste
#     yeniden alinmali ve depo yeniden hazirlanmalidir. Depoya konan
#     hedef-kontrol.sh bunu hedef sunucuda kontrol eder.
#   - Hedef listesindeki bir Red Hat paketinin surumu depolarda bulunamazsa
#     script durur (bagimliliklar guvenle cozulemez).
#   - Depolarda hic bulunmayan paketler varsa script DURUR ve adaylari
#     ucuncu-taraf-adaylari.txt dosyasina yazar. Bunlarin hepsi gercekten ucuncu
#     taraf (Red Hat disi: ajanlar vb.) ise dosya incelenip --ucuncu-taraf ile
#     verilir. Ucuncu taraf paketlerin bagimliliklari kontrol EDILEMEZ; bu
#     yuzden hedefteki onizleme adimi (OKUBENI adim 4) atlanmamalidir.
#   - Kaynak depolarin hepsinde duyuru bilgisi (updateinfo) olmalidir; yoksa
#     script durur ("guncelleme yok" sonucu guvenilmez olurdu).
#   - Indirilen her paket YALNIZCA Red Hat imza anahtariyla dogrulanir.
#   - Depo dizininde calisma surerken ve dogrulama gecmediyse KULLANMAYIN.txt
#     bulunur; depo tanimi ve OKUBENI yalnizca butun dogrulamalar gecince yazilir.
#   - Benzetim, hedefte dnf ayarlarinin RHEL varsayilani oldugunu varsayar
#     (best=True, exclude satiri yok, surum kilidi yok).
#   - Taklit hedef /var/lib/offline-repo-taklit.XXXXXX altinda olusturulur ve
#     script bitince silinir (SELinux, rpmdb programinin baska yere yazmasina
#     izin vermez).
#   - Script'in uretecegi depo bu sunucuda tanimliysa kaynak olarak kullanilmaz.
#   - Dizinde bu calismada gerekmeyen eski paketler silinmez, DIZIN-eski/ altina
#     tasinir.
#
# Kullanim:
#   offline-repo-hazirla.sh -l HEDEF_LISTESI [-d DIZIN] [--kaynak-depo DESENLER]
#                           [--ucuncu-taraf DOSYA]
#                           [--seviye Critical[,Important,...]] [--onizleme] [-h]
#
#   -l, --liste DOSYA  Hedef sunucunun "yum list installed" ciktisi (zorunlu, tek).
#   -d, --dizin DIZIN  Offline depo dizini (varsayilan: /var/offline_update_repo)
#   --kaynak-depo DESENLER  Kaynak olarak kullanilacak depo kimlikleri (virgulle, joker
#                      karakterli olabilir; ornek: 'rhel-9-*'). Verilmezse bu sunucudaki
#                      butun etkin depolar kaynaktir. Guvenlik duyurusu bilgisi olmayan
#                      depolar (ornek: pgdg, couchbase) kaynak olamaz; onlari disarida
#                      birakmak icin bu secenek kullanilir. Disarida kalan depolardan
#                      gelen hedef paketleri "ucuncu taraf" sayilir.
#   --ucuncu-taraf DOSYA  Hedefte kurulu olup depolarda bulunmayan, ucuncu taraf
#                      oldugu onaylanan paketler (satir basina ad.mimari; script'in
#                      yazdigi ucuncu-taraf-adaylari.txt incelenip verilebilir).
#   --seviye LISTE     Onem dereceleri, virgulle (Critical, Important, Moderate,
#                      Low). Varsayilan: Critical
#   --onizleme         Hicbir sey indirmez, depo olusturmaz, depo dizinine dokunmaz.
#                      Secim, cozum ve indirme oncesi dogrulama yapilir. (dnf depo
#                      bilgisi tazelenir; kayit dizini ve gecici taklit hedef olusur.)
#   -h, --help         Bu yardimi gosterir.
#
# Hedef listesi hedef sunucuda soyle alinir:
#   yum list installed > $(hostname)-yumlist.txt
#
# Olusan dizin:
#   DIZIN/Packages/*.rpm             paketler
#   DIZIN/repodata/                  depo bilgisi
#   DIZIN/offline-update.repo        hedef sunucu icin depo tanimi
#   DIZIN/OKUBENI.txt                hedef sunucuda yapilacaklar
#   DIZIN/hedef-kontrol.sh           hedefin listeyle ayni olup olmadigini kontrol eder
#   DIZIN/hedef-paketler.txt         deponun hazirlandigi paket listesi
#   DIZIN/secilen-guncellemeler.txt  hangi paketin hangi duyuru icin secildigi
#   DIZIN/paket-nedenleri.txt        depodaki her paketin neden eklendigi
#   DIZIN/kaldirilacak-paketler.txt  guncellemede hedeften kaldirilacak paketler (varsa)
#
# Kayitlar:
#   /var/log/offline-repo/<tarih-saat>/offline-repo-hazirla.log ve ara dosyalar
#
# Cikis kodlari:
#   0  Basarili (veya hedef icin guncelleme yok)
#   1  Kullanim hatasi
#   2  Ortam sorunu (root degil, arac eksik, RHEL 9 degil, script zaten calisiyor)
#      veya kaynak depolar uygun degil (duyuru bilgisi yok, kaynak depo kalmadi)
#   3  Hedef listesi okunamadi, gecersiz, depolarla uyumsuz veya onaylanmamis
#      ucuncu taraf paket var
#   4  dnf / depo bilgisi hatasi veya bagimlilik cozulemedi
#   5  Paket indirme hatasi veya imza kontrolu basarisiz
#   6  Depo olusturma hatasi (createrepo_c, modifyrepo_c, modul/duyuru bilgisi)
#   7  Dogrulama basarisiz ("yum update" benzetimi veya olusan deponun kontrolu)
# =============================================================================

set -uo pipefail

# ----------------------------------------------------------------------------
# Sabitler
# ----------------------------------------------------------------------------
readonly SCRIPT_ADI="offline-repo-hazirla"
readonly SCRIPT_SURUMU="5.2"
readonly VARSAYILAN_DIZIN="/var/offline_update_repo"
readonly LOG_KOK="/var/log/offline-repo"
readonly KILIT_DOSYASI="/run/offline-repo-hazirla.lock"
readonly REPO_ID="offline-update"
readonly GECERLI_SEVIYELER="Critical Important Moderate Low"
readonly TEMEL_ARACLAR=(dnf rpm python3 awk sort comm flock install sha256sum date tee grep sed cut find mktemp cmp tr mv cp cat wc basename hostname rpmdb rpmkeys head tail rm chmod)
readonly REPO_ARACLARI=(createrepo_c modifyrepo_c)
# Repo sunucusunda etkin olmayan module stream'lerin paketleri de gorulebilsin
readonly DNF_MODUL_AYARI='--setopt=*.module_hotfixes=1'

readonly EC_OK=0
readonly EC_KULLANIM=1
readonly EC_ORTAM=2
readonly EC_LISTE=3
readonly EC_DNF=4
readonly EC_INDIRME=5
readonly EC_REPO=6
readonly EC_KONTROL=7

export LC_ALL=C

# ----------------------------------------------------------------------------
# Genel degiskenler
# ----------------------------------------------------------------------------
LISTE=""
HEDEF_DIZIN="${VARSAYILAN_DIZIN}"
SEVIYE="Critical"
ONIZLEME=0
DNF_HARIC=()        # script'in kendi deposunu kaynak olarak kapatan dnf secenekleri
HARIC_IDLER=""      # ayni depolarin kimlikleri (virgulle), python icin
CALISMA_DIZINI=""
LOG_DOSYASI=""
YARDIMCI=""         # yardimci python dosyasi (calisma dizinine yazilir)
TAKLIT_KOK=""       # taklit hedefin kok dizini
readonly TAKLIT_ONEK="/var/lib/offline-repo-taklit"
readonly RH_ANAHTAR="/etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release"
KAYNAK_DEPO=""      # kaynak depo kimlik desenleri (virgulle); bos: butun etkin depolar
UCUNCU_TARAF=""     # onaylanmis ucuncu taraf paket listesi (dosya)

# ----------------------------------------------------------------------------
# Kayit fonksiyonlari
# ----------------------------------------------------------------------------
log() {
    local satir
    satir="$(date '+%Y-%m-%d %H:%M:%S') [$1] ${*:2}"
    # Once dosyaya, sonra ekrana: ekran (ssh) kapansa da kayit eksik kalmaz
    if [[ -n "${LOG_DOSYASI}" ]]; then
        printf '%s\n' "${satir}" >> "${LOG_DOSYASI}"
    fi
    printf '%s\n' "${satir}" 2>/dev/null || true
}
bilgi()  { log "BILGI  " "$@"; }
yapildi(){ log "YAPILDI" "$@"; }
atlandi(){ log "ATLANDI" "$@"; }
uyari()  { log "UYARI  " "$@"; }
hata()   { log "HATA   " "$@"; }

# shellcheck disable=SC2329  # trap ile cagrilir
temizle() {
    # Yalnizca bu script'in olusturdugu taklit hedef dizini silinir
    if [[ -n "${TAKLIT_KOK}" && "${TAKLIT_KOK}" == "${TAKLIT_ONEK}."* && -d "${TAKLIT_KOK}" ]]; then
        rm -rf "${TAKLIT_KOK}"
    fi
}

cik() {
    local kod="$1"; shift
    if [[ $# -gt 0 ]]; then
        if [[ "${kod}" -eq 0 ]]; then bilgi "$*"; else hata "$*"; fi
    fi
    bilgi "Cikis kodu: ${kod}"
    if [[ -n "${CALISMA_DIZINI}" ]]; then bilgi "Kayitlar: ${CALISMA_DIZINI}"; fi
    exit "${kod}"
}

yardim() {
    sed -n '2,/^# =====/p' "$0" | sed 's/^# \{0,1\}//; /^=====/d'
}

# ----------------------------------------------------------------------------
# Secenekler
# ----------------------------------------------------------------------------
secenekleri_oku() {
    local s
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -l|--liste|-d|--dizin|--seviye|--ucuncu-taraf|--kaynak-depo)
                if [[ $# -lt 2 || -z "$2" ]]; then
                    echo "HATA: $1 bir deger ister." >&2; exit "${EC_KULLANIM}"
                fi
                case "$1" in
                    -l|--liste)
                        if [[ -n "${LISTE}" ]]; then
                            echo "HATA: yalnizca bir hedef listesi verilebilir. Her hedef icin ayri dizinle (-d) ayri calistirin." >&2
                            exit "${EC_KULLANIM}"
                        fi
                        LISTE="$2" ;;
                    -d|--dizin) HEDEF_DIZIN="${2%/}" ;;
                    --seviye)   SEVIYE="$2" ;;
                    --ucuncu-taraf) UCUNCU_TARAF="$2" ;;
                    --kaynak-depo)  KAYNAK_DEPO="$2" ;;
                esac
                shift 2 ;;
            --onizleme) ONIZLEME=1; shift ;;
            -h|--help)  yardim; exit "${EC_OK}" ;;
            *) echo "HATA: bilinmeyen secenek: $1 (yardim icin -h)" >&2; exit "${EC_KULLANIM}" ;;
        esac
    done
    if [[ -z "${LISTE}" ]]; then
        echo "HATA: hedef listesi (-l) verilmeli. Yardim icin -h" >&2
        exit "${EC_KULLANIM}"
    fi
    if [[ ! "${HEDEF_DIZIN}" =~ ^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+$ || "${HEDEF_DIZIN}" == *..* ]]; then
        echo "HATA: dizin tam yol olmali, en az iki seviye derinlikte olmali (ornek /var/offline_update_repo)" >&2
        echo "      ve yalnizca harf, rakam, nokta, alt cizgi, tire icermeli: ${HEDEF_DIZIN}" >&2
        exit "${EC_KULLANIM}"
    fi
    if [[ -n "${KAYNAK_DEPO}" && ! "${KAYNAK_DEPO}" =~ ^[A-Za-z0-9._*?,-]+$ ]]; then
        echo "HATA: --kaynak-depo yalnizca depo kimlikleri, virgul ve joker (* ?) icerebilir: ${KAYNAK_DEPO}" >&2
        exit "${EC_KULLANIM}"
    fi
    if [[ -n "${UCUNCU_TARAF}" && ( ! -f "${UCUNCU_TARAF}" || ! -r "${UCUNCU_TARAF}" ) ]]; then
        echo "HATA: ucuncu taraf dosyasi okunamadi: ${UCUNCU_TARAF}" >&2; exit "${EC_KULLANIM}"
    fi
    if [[ -z "${SEVIYE}" || "${SEVIYE}" == ,* || "${SEVIYE}" == *, || "${SEVIYE}" == *,,* ]]; then
        echo "HATA: gecersiz onem derecesi listesi: ${SEVIYE}" >&2; exit "${EC_KULLANIM}"
    fi
    for s in ${SEVIYE//,/ }; do
        if [[ " ${GECERLI_SEVIYELER} " != *" ${s} "* ]]; then
            echo "HATA: gecersiz onem derecesi: ${s} (gecerli: ${GECERLI_SEVIYELER})" >&2
            exit "${EC_KULLANIM}"
        fi
    done
}

# ----------------------------------------------------------------------------
# Ortam kontrolleri
# ----------------------------------------------------------------------------
root_kontrol() {
    if [[ "${EUID}" -ne 0 ]]; then
        echo "HATA: script root olarak calistirilmali." >&2; exit "${EC_ORTAM}"
    fi
}

arac_kontrol() {
    local arac eksik=()
    for arac in "${TEMEL_ARACLAR[@]}"; do
        command -v "${arac}" >/dev/null 2>&1 || eksik+=("${arac}")
    done
    if [[ "${ONIZLEME}" -eq 0 ]]; then
        for arac in "${REPO_ARACLARI[@]}"; do
            command -v "${arac}" >/dev/null 2>&1 || eksik+=("${arac}")
        done
    fi
    if [[ ${#eksik[@]} -gt 0 ]]; then
        echo "HATA: gerekli araclar yok: ${eksik[*]}" >&2
        if [[ " ${eksik[*]} " == *" createrepo_c "* || " ${eksik[*]} " == *" modifyrepo_c "* ]]; then
            echo "      createrepo_c ve modifyrepo_c icin: dnf install createrepo_c" >&2
        fi
        exit "${EC_ORTAM}"
    fi
    if ! dnf download --help >/dev/null 2>&1; then
        echo "HATA: 'dnf download' komutu yok (dnf-plugins-core paketi gerekli)." >&2; exit "${EC_ORTAM}"
    fi
    if ! python3 -I -c 'import dnf, hawkey, rpm' 2>/dev/null; then
        echo "HATA: python3 dnf modulu yuklenemedi (python3-dnf)." >&2; exit "${EC_ORTAM}"
    fi
    if ! python3 -I -c 'import gi; gi.require_version("Modulemd", "2.0"); from gi.repository import Modulemd' 2>/dev/null; then
        echo "HATA: Modulemd python baglantisi yok (python3-gobject-base ve libmodulemd gerekli)." >&2
        exit "${EC_ORTAM}"
    fi
}

kilit_al() {
    exec 9>"${KILIT_DOSYASI}" || { echo "HATA: kilit dosyasi acilamadi: ${KILIT_DOSYASI}" >&2; exit "${EC_ORTAM}"; }
    if ! flock -n 9; then
        echo "HATA: script zaten calisiyor (kilit: ${KILIT_DOSYASI})." >&2; exit "${EC_ORTAM}"
    fi
}

calisma_dizini_hazirla() {
    CALISMA_DIZINI="${LOG_KOK}/$(date '+%Y%m%d-%H%M%S')"
    if ! install -d -m 0700 "${CALISMA_DIZINI}"; then
        echo "HATA: kayit dizini olusturulamadi: ${CALISMA_DIZINI}" >&2; exit "${EC_ORTAM}"
    fi
    LOG_DOSYASI="${CALISMA_DIZINI}/${SCRIPT_ADI}.log"
    : > "${LOG_DOSYASI}"
}

isletim_sistemi_kontrol() {
    if [[ ! -r /etc/redhat-release ]] || ! grep -q 'release 9' /etc/redhat-release; then
        cik "${EC_ORTAM}" "Bu script RHEL 9 icindir. /etc/redhat-release: $(cat /etc/redhat-release 2>/dev/null || echo yok)"
    fi
    bilgi "Repo sunucusu: $(hostname) | $(cat /etc/redhat-release)"
}

hedef_dizin_hazirla() {
    local d
    for d in "${HEDEF_DIZIN}" "${HEDEF_DIZIN}/Packages"; do
        if [[ -d "${d}" ]]; then
            atlandi "Dizin zaten var: ${d}"
        elif [[ "${ONIZLEME}" -eq 1 ]]; then
            bilgi "ONIZLEME: dizin olusturulacakti: ${d}"
        elif install -d -m 0755 "${d}"; then
            yapildi "Dizin olusturuldu: ${d}"
        else
            cik "${EC_ORTAM}" "Dizin olusturulamadi: ${d}"
        fi
    done
}

# ----------------------------------------------------------------------------
# Script'in uretecegi depo bu sunucuda tanimliysa (ornek: offline-update.repo
# kopyalanmis) kaynak olarak kullanilmamali; kimlikleri bulunur ve kapatilir.
# ----------------------------------------------------------------------------
haric_depolari_bul() {
    local cikti="${CALISMA_DIZINI}/haric-depolar.tsv" id neden
    if ! python3 -I "${YARDIMCI}" haric "${HEDEF_DIZIN}" "${KAYNAK_DEPO}" > "${cikti}" 2>> "${LOG_DOSYASI}"; then
        cik "${EC_ORTAM}" "Kaynak depolar belirlenemedi veya kaynak olarak kullanilacak etkin depo kalmadi (--kaynak-depo: ${KAYNAK_DEPO:-verilmedi}). Ayrinti: ${LOG_DOSYASI}"
    fi
    if [[ ! -s "${cikti}" ]]; then
        bilgi "Bu sunucudaki butun etkin depolar kaynak olarak kullanilacak."
        return 0
    fi
    while IFS=$'\t' read -r id neden; do
        DNF_HARIC+=("--disablerepo=${id}")
        uyari "Depo '${id}' kaynak olarak KULLANILMAYACAK (${neden})."
    done < "${cikti}"
    HARIC_IDLER="$(cut -f1 "${cikti}" | tr '\n' ',' | sed 's/,*$//')"
}

# ----------------------------------------------------------------------------
# Hedef listesini okuma
# Cikti (hedef.tsv): ad.mimari <TAB> epoch:surum-ek
# yum, uzun paket adlarinda satiri ikiye bolebilir; bu durum da birlestirilir.
# ----------------------------------------------------------------------------
listeyi_oku() {
    local cikti="${CALISMA_DIZINI}/hedef.tsv" atlanan="${CALISMA_DIZINI}/liste-atlanan-satirlar.txt" satir
    if [[ ! -f "${LISTE}" || ! -r "${LISTE}" ]]; then
        cik "${EC_LISTE}" "Hedef listesi okunamadi: ${LISTE}"
    fi
    cp -p "${LISTE}" "${CALISMA_DIZINI}/hedef-listesi-kopyasi.txt"
    : > "${atlanan}"
    if ! awk -v OFS='\t' -v atlanan="${atlanan}" '
        function yaz(ad_mimari, surum, depo) {
            if (ad_mimari !~ /^[^ ]+\.[A-Za-z0-9_]+$/ || surum !~ /^[0-9A-Za-z:._+~^-]+$/) {
                print "gecersiz: " ad_mimari " " surum >> atlanan
                return
            }
            if (surum !~ /:/) surum = "0:" surum
            sub(/^@/, "", depo)
            print ad_mimari, surum, depo
        }
        function yarim() { if (b != "") { print "yarim kalan satir: " b >> atlanan; b = "" } }
        { sub(/\r$/, "") }
        /^(Installed Packages|Available Packages|Updating Subscription|Last metadata|Unable to read consumer|This system is not registered|Loaded plugins)/ { yarim(); next }
        NF == 0 { next }
        b != "" && NF == 2 && $2 ~ /^@/ { yaz(b, $1, $2); b = ""; next }
        NF == 1 && $1 ~ /\./ { yarim(); b = $1; next }
        NF == 3 && $3 ~ /^@/ { yarim(); yaz($1, $2, $3); next }
        { yarim(); print "taninmayan: " $0 >> atlanan }
        END { yarim() }
    ' "${LISTE}" | sort -u > "${cikti}"; then
        cik "${EC_LISTE}" "Hedef listesi ayristirilamadi: ${LISTE}"
    fi
    if [[ ! -s "${cikti}" ]]; then
        cik "${EC_LISTE}" "Hedef listesinde gecerli paket satiri bulunamadi: ${LISTE}"
    fi
    if [[ -s "${atlanan}" ]]; then
        while IFS= read -r satir; do hata "  ${satir}"; done < <(head -n 10 "${atlanan}")
        cik "${EC_LISTE}" "Hedef listesinde anlasilmayan $(wc -l < "${atlanan}") satir var. Liste 'yum list installed' ciktisi olmali. Ayrinti: liste-atlanan-satirlar.txt"
    fi
    if ! grep -q '^glibc\.' "${cikti}"; then
        cik "${EC_LISTE}" "Hedef listesinde glibc yok; liste eksik veya yanlis dosya: ${LISTE}"
    fi
    bilgi "Hedef listesi: ${LISTE} | paket (ad.mimari + surum): $(wc -l < "${cikti}") | sha256: $(sha256sum < "${LISTE}" | cut -c1-16)"
}

# ----------------------------------------------------------------------------
# Depo bilgisini yenileme (her zaman tazelenir; eski bilgiyle secim yapilmaz)
# ----------------------------------------------------------------------------
depo_bilgisi_yenile() {
    if dnf -q makecache --refresh "${DNF_HARIC[@]}" >> "${LOG_DOSYASI}" 2>&1; then
        yapildi "Depo bilgisi tazelendi (dnf makecache --refresh)."
    else
        cik "${EC_DNF}" "dnf makecache basarisiz. Depolara erisimi kontrol edin. Ayrinti: ${LOG_DOSYASI}"
    fi
}

# ----------------------------------------------------------------------------
# Depo dizinini "kullanilamaz" olarak isaretleme. Depo dizinine ilk yazmadan once
# cagrilir; isaret yalnizca butun dogrulamalar gecince kaldirilir.
# ----------------------------------------------------------------------------
kullanmayin_yaz() {
    rm -f "${HEDEF_DIZIN}/offline-update.repo" "${HEDEF_DIZIN}/OKUBENI.txt"
    if ! printf '%s\n%s\n' "BU DEPO HAZIR DEGIL VEYA DOGRULAMADAN GECMEDI. KULLANMAYIN." "$1 Kayit: ${CALISMA_DIZINI}" \
            > "${HEDEF_DIZIN}/KULLANMAYIN.txt"; then
        cik "${EC_ORTAM}" "Depo dizinine yazilamadi: ${HEDEF_DIZIN}"
    fi
}

# ----------------------------------------------------------------------------
# Yardimci python cagrilari
# ----------------------------------------------------------------------------
yardimci_calistir() {
    # $1: adim adi, digerleri: yardimci argumanlari. Cikti adim dosyasina ve kayda yazilir.
    local adim="$1" kod; shift
    python3 -I "${YARDIMCI}" "$@" > "${CALISMA_DIZINI}/yardimci-${adim}.txt" 2>&1
    kod=$?
    cat "${CALISMA_DIZINI}/yardimci-${adim}.txt" >> "${LOG_DOSYASI}"
    return "${kod}"
}

uyari_sorun_goster() {
    # Yardimcinin yazdigi uyari ve sorunlari gosterir, toplu dosyalara ekler
    local d="${CALISMA_DIZINI}" satir
    if [[ -s "${d}/uyarilar.txt" ]]; then
        while IFS= read -r satir; do uyari "${satir}"; done < "${d}/uyarilar.txt"
        cat "${d}/uyarilar.txt" >> "${d}/tum-uyarilar.txt"
    fi
    if [[ -s "${d}/sorunlar.txt" ]]; then
        while IFS= read -r satir; do hata "  ${satir}"; done < "${d}/sorunlar.txt"
        cat "${d}/sorunlar.txt" >> "${d}/tum-sorunlar.txt"
    fi
    : > "${d}/uyarilar.txt"
    : > "${d}/sorunlar.txt"
}

yardimci_sonucu() {
    # $1: yardimcinin cikis kodu, $2: adim aciklamasi
    local kod="$1" adim="$2"
    uyari_sorun_goster
    case "${kod}" in
        0) return 0 ;;
        3) cik "${EC_DNF}" "${adim}: dnf cozucusu hedef icin tutarli bir cozum bulamadi. Hedef listesi guncel mi? Ayrinti: tum-sorunlar.txt" ;;
        4) cik "${EC_LISTE}" "${adim}: hedef listesi depolarla uyumsuz. Liste dogru sunucudan ve yeni mi? Ayrinti: tum-sorunlar.txt" ;;
        5) cik "${EC_KONTROL}" "${adim}: dogrulama basarisiz. Ayrinti: tum-sorunlar.txt" ;;
        6) cik "${EC_ORTAM}" "${adim}: kaynak depolar uygun degil (yukaridaki satirlara bakin). Ayrinti: tum-sorunlar.txt" ;;
        *) cik "${EC_DNF}" "${adim}: beklenmeyen hata (dnf/python, kod ${kod}). Ayrinti: ${LOG_DOSYASI}" ;;
    esac
}

# ----------------------------------------------------------------------------
# Guncelleme secimi
# Cikti (secilen.tsv): paket-surum-ek.mimari <TAB> ad.mimari <TAB> hedefteki surum
#                      <TAB> en dusuk duzeltme surumu <TAB> duyurular <TAB> tam ad
# ----------------------------------------------------------------------------
guncellemeleri_sec() {
    local d="${CALISMA_DIZINI}" cikti="${CALISMA_DIZINI}/secilen.tsv" kod duyuru
    : > "${d}/uyarilar.txt"; : > "${d}/sorunlar.txt"; : > "${d}/tum-uyarilar.txt"; : > "${d}/tum-sorunlar.txt"
    yardimci_calistir sec sec "${SEVIYE}" "${d}/hedef.tsv" "${d}" "${HARIC_IDLER}" "${UCUNCU_TARAF}"
    kod=$?
    if [[ -s "${d}/ucuncu-taraf-adaylari.txt" ]]; then
        hata "Depolarda bulunmayan paketler var. Inceleyin: ${d}/ucuncu-taraf-adaylari.txt"
        hata "Hepsi ucuncu taraf ise ayni komutu '--ucuncu-taraf ${d}/ucuncu-taraf-adaylari.txt' ekleyerek calistirin."
    fi
    yardimci_sonucu "${kod}" "Guncelleme secimi"
    if [[ ! -f "${cikti}" || ! -s "${d}/hedef-basliklar.bin" || ! -s "${d}/hedef-nevra.txt" ]]; then
        cik "${EC_DNF}" "Guncelleme secimi cikti uretmedi. Ayrinti: ${LOG_DOSYASI}"
    fi
    if [[ ! -s "${cikti}" ]]; then
        if [[ "${ONIZLEME}" -eq 0 && -d "${HEDEF_DIZIN}/repodata" ]]; then
            kullanmayin_yaz "Bu dizindeki depo ONCEKI bir calismadan kalmistir; son calismada hedef icin guncelleme bulunmadi."
            uyari "Dizinde onceki calismadan kalan bir depo var; KULLANMAYIN.txt yazildi, depo tanimi kaldirildi: ${HEDEF_DIZIN}"
        fi
        cik "${EC_OK}" "Hedef icin ${SEVIYE} onem derecesinde guvenlik guncellemesi yok. Hicbir sey indirilmedi."
    fi
    bilgi "Secilen guncellemeler (${SEVIYE}): $(wc -l < "${cikti}") paket, $(cut -f5 "${cikti}" | tr ',' '\n' | sort -u | wc -l) duyuru"
    while IFS= read -r duyuru; do
        bilgi "  duyuru: ${duyuru} -> $(awk -F'\t' -v d="${duyuru}" 'index(","$5",", ","d",") {print $2}' "${cikti}" | tr '\n' ' ')"
    done < <(cut -f5 "${cikti}" | tr ',' '\n' | sort -u)
    awk -F'\t' '{ printf "%-45s %s  ->  en az %s  (%s)\n", $2, $3, $4, $5 }' "${cikti}" > "${d}/secilen-guncellemeler.txt"
}

# ----------------------------------------------------------------------------
# Taklit hedef: hedefin rpm veritabaninin gecici kopyasi
# ----------------------------------------------------------------------------
taklit_hedef_kur() {
    local d="${CALISMA_DIZINI}" beklenen sayi
    TAKLIT_KOK="$(mktemp -d "${TAKLIT_ONEK}.XXXXXX")" || cik "${EC_ORTAM}" "Taklit hedef dizini olusturulamadi (${TAKLIT_ONEK}.XXXXXX)."
    if ! install -d -m 0755 "${TAKLIT_KOK}/var/lib/rpm" "${TAKLIT_KOK}/etc/dnf/modules.d"; then
        cik "${EC_ORTAM}" "Taklit hedef dizinleri olusturulamadi: ${TAKLIT_KOK}"
    fi
    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
        # SELinux: rpmdb programi yalnizca rpm_var_lib_t etiketli dizine yazabilir
        if ! chcon -t rpm_var_lib_t "${TAKLIT_KOK}/var/lib/rpm" 2>> "${LOG_DOSYASI}"; then
            cik "${EC_ORTAM}" "SELinux etiketi verilemedi (chcon -t rpm_var_lib_t): ${TAKLIT_KOK}/var/lib/rpm"
        fi
    fi
    if ! rpmdb --root "${TAKLIT_KOK}" --initdb >> "${LOG_DOSYASI}" 2>&1; then
        cik "${EC_ORTAM}" "Taklit rpm veritabani olusturulamadi (rpmdb --initdb). Ayrinti: ${LOG_DOSYASI}"
    fi
    if ! rpmdb --root "${TAKLIT_KOK}" --importdb < "${d}/hedef-basliklar.bin" >> "${LOG_DOSYASI}" 2>&1; then
        cik "${EC_ORTAM}" "Taklit rpm veritabanina paket bilgileri yazilamadi (rpmdb --importdb). Ayrinti: ${LOG_DOSYASI}"
    fi
    beklenen="$(wc -l < "${d}/hedef-nevra.txt")"
    sayi="$(rpm --root "${TAKLIT_KOK}" -qa 2>> "${LOG_DOSYASI}" | wc -l)"
    if [[ "${sayi}" -ne "${beklenen}" ]]; then
        cik "${EC_KONTROL}" "Taklit hedefteki paket sayisi (${sayi}) hedef listesiyle (${beklenen}) ayni degil."
    fi
    yapildi "Taklit hedef olusturuldu: ${sayi} paket (${TAKLIT_KOK}, script bitince silinir)."
}

# ----------------------------------------------------------------------------
# Cozum (dnf cozucusu, taklit hedefte) ve indirme oncesi dogrulama
# Cikti (gereken.tsv): paket-surum-ek.mimari <TAB> neden <TAB> tam ad
# ----------------------------------------------------------------------------
cozumle() {
    local d="${CALISMA_DIZINI}" kod
    yardimci_calistir coz coz "${TAKLIT_KOK}" "${d}" "${HARIC_IDLER}"
    kod=$?
    yardimci_sonucu "${kod}" "Cozum"
    if [[ ! -s "${d}/gereken.tsv" ]]; then
        cik "${EC_DNF}" "Cozum cikti uretmedi. Ayrinti: ${LOG_DOSYASI}"
    fi
    yapildi "dnf cozucusu taklit hedefte cozdu: $(tail -n 1 "${d}/yardimci-coz.txt")"
}

on_dogrulama() {
    local d="${CALISMA_DIZINI}" kod
    yardimci_calistir dene-once dene "${TAKLIT_KOK}" "${d}" "${HARIC_IDLER}"
    kod=$?
    yardimci_sonucu "${kod}" "Indirme oncesi 'yum update' benzetimi"
    yapildi "Indirme oncesi dogrulama: $(grep -F "benzetimi:" "${d}/yardimci-dene-once.txt" | tail -n 1)"
}

# ----------------------------------------------------------------------------
# Depoya girecek paket listesi
# ----------------------------------------------------------------------------
gerekenleri_bul() {
    local d="${CALISMA_DIZINI}"
    cut -f1 "${d}/gereken.tsv" | sed 's/$/.rpm/' | sort -u > "${d}/gereken-dosya.txt"
    if [[ ! -s "${d}/gereken-dosya.txt" ]]; then
        cik "${EC_DNF}" "Indirilecek paket listesi bos geldi."
    fi
    # Secilen her paketin cozumde en az istenen surumde bulundugu (ya da yerine baska paket
    # gectigi) cozum adiminda denetlendi.
    bilgi "Depoya girecek paket: $(wc -l < "${d}/gereken-dosya.txt") (duyuru icin: $(grep -c $'\tduyuru:' "${d}/gereken.tsv" || true) | bagimlilik olarak: $(grep -c $'\tbagimlilik:' "${d}/gereken.tsv" || true) | cozucunun daha yeni surum sectigi: $(grep -c 'daha yeni surum secti' "${d}/gereken.tsv" || true))"
    awk -F'\t' '{ printf "%-70s %s\n", $1, $2 }' "${d}/gereken.tsv" > "${d}/paket-nedenleri.txt"
    if [[ -s "${d}/kaldirilacak.tsv" ]]; then
        cut -f1 "${d}/kaldirilacak.tsv" > "${d}/kaldirilacak-paketler.txt"
    else
        echo "(guncellemede hedeften kaldirilacak paket yok)" > "${d}/kaldirilacak-paketler.txt"
    fi
}

dizini_karsilastir() {
    local d="${CALISMA_DIZINI}"
    find "${HEDEF_DIZIN}/Packages" -maxdepth 1 -type f -name '*.rpm' -printf '%f\n' 2>/dev/null \
        | sort -u > "${d}/mevcut-dosya.txt"
    comm -12 "${d}/gereken-dosya.txt" "${d}/mevcut-dosya.txt" > "${d}/zaten-var.txt"
    comm -23 "${d}/gereken-dosya.txt" "${d}/mevcut-dosya.txt" > "${d}/indirilecek.txt"
    comm -13 "${d}/gereken-dosya.txt" "${d}/mevcut-dosya.txt" > "${d}/fazla.txt"
    bilgi "Dizinde zaten var: $(wc -l < "${d}/zaten-var.txt") (atlanacak) | indirilecek: $(wc -l < "${d}/indirilecek.txt")"
    if [[ -s "${d}/fazla.txt" ]]; then
        uyari "Dizinde bu hedef icin gerekmeyen $(wc -l < "${d}/fazla.txt") paket var; $([[ ${ONIZLEME} -eq 1 ]] && echo "ONIZLEME: tasinmayacak" || echo "depo disina tasinacak"). Liste: fazla.txt"
    fi
}

dizini_tasi() {
    local d="${CALISMA_DIZINI}" yedek f
    if [[ ! -s "${d}/fazla.txt" ]]; then
        return 0
    fi
    yedek="${HEDEF_DIZIN}-eski/$(basename "${CALISMA_DIZINI}")"
    install -d -m 0755 "${yedek}" || cik "${EC_ORTAM}" "Yedek dizini olusturulamadi: ${yedek}"
    while IFS= read -r f; do
        mv -f "${HEDEF_DIZIN}/Packages/${f}" "${yedek}/" || cik "${EC_ORTAM}" "Tasinamadi: ${f}"
    done < "${d}/fazla.txt"
    yapildi "Bu hedef icin gerekmeyen $(wc -l < "${d}/fazla.txt") paket depo disina tasindi: ${yedek} (silinmedi)"
}

# ----------------------------------------------------------------------------
# Indirme ve paket butunluk kontrolu
# ----------------------------------------------------------------------------
indir() {
    local d="${CALISMA_DIZINI}" paketler=() eksik
    if [[ ! -s "${d}/indirilecek.txt" ]]; then
        atlandi "Indirilecek paket yok; gereken butun paketler dizinde var."
        return 0
    fi
    mapfile -t paketler < <(sed 's/\.rpm$//' "${d}/indirilecek.txt")
    bilgi "Indirme basliyor: ${#paketler[@]} paket -> ${HEDEF_DIZIN}/Packages"
    if ! dnf download "${DNF_MODUL_AYARI}" "${DNF_HARIC[@]}" --destdir "${HEDEF_DIZIN}/Packages" "${paketler[@]}" \
            > "${d}/dnf-indirme.txt" 2>&1; then
        tail -n 20 "${d}/dnf-indirme.txt" | tee -a "${LOG_DOSYASI}"
        cik "${EC_INDIRME}" "dnf download hata verdi. Ayrinti: dnf-indirme.txt"
    fi
    eksik="$(find "${HEDEF_DIZIN}/Packages" -maxdepth 1 -type f -name '*.rpm' -printf '%f\n' | sort -u \
             | comm -13 - "${d}/gereken-dosya.txt")"
    if [[ -n "${eksik}" ]]; then
        hata "Indirildikten sonra dizinde olmayan paketler: ${eksik}"
        cik "${EC_INDIRME}" "Bazi paketler indirilemedi."
    fi
    yapildi "${#paketler[@]} paket indirildi."
}

butunluk_kontrol() {
    local d="${CALISMA_DIZINI}" dosyalar=() fazla anahtar_db bozuk satir f
    # Dizinde yalnizca gereken paketler olmali
    fazla="$(find "${HEDEF_DIZIN}/Packages" -maxdepth 1 -type f -name '*.rpm' -printf '%f\n' | sort -u \
             | comm -23 - "${d}/gereken-dosya.txt")"
    if [[ -n "${fazla}" ]]; then
        hata "Dizinde beklenmeyen paketler var: ${fazla}"
        cik "${EC_INDIRME}" "Paket dizini beklenen listeyle ayni degil."
    fi
    # Packages/ disinda (alt dizinler dahil) rpm dosyasi olmamali
    fazla="$(find "${HEDEF_DIZIN}" -name '*.rpm' ! -path "${HEDEF_DIZIN}/Packages/*.rpm" -print | head -n 5)"
    if [[ -n "${fazla}" ]] || [[ -n "$(find "${HEDEF_DIZIN}/Packages" -mindepth 1 ! -type f -print | head -n 1)" ]]; then
        hata "Depo dizininde beklenmeyen rpm dosyasi, alt dizin veya bag var: ${fazla}"
        cik "${EC_INDIRME}" "Depo dizini temiz degil: ${HEDEF_DIZIN}"
    fi
    mapfile -t dosyalar < <(sed "s|^|${HEDEF_DIZIN}/Packages/|" "${d}/gereken-dosya.txt")
    # Imza kontrolu, icinde YALNIZCA Red Hat anahtari olan gecici bir anahtar deposuyla yapilir
    if [[ ! -r "${RH_ANAHTAR}" ]]; then
        cik "${EC_INDIRME}" "Red Hat imza anahtari dosyasi yok: ${RH_ANAHTAR}"
    fi
    anahtar_db="${TAKLIT_KOK}/imza-db"
    if ! install -d -m 0755 "${anahtar_db}"; then
        cik "${EC_ORTAM}" "Anahtar deposu dizini olusturulamadi: ${anahtar_db}"
    fi
    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
        chcon -t rpm_var_lib_t "${anahtar_db}" 2>> "${LOG_DOSYASI}" || cik "${EC_ORTAM}" "SELinux etiketi verilemedi: ${anahtar_db}"
    fi
    if ! rpmdb --dbpath "${anahtar_db}" --initdb >> "${LOG_DOSYASI}" 2>&1 \
       || ! rpmkeys --dbpath "${anahtar_db}" --import "${RH_ANAHTAR}" >> "${LOG_DOSYASI}" 2>&1; then
        cik "${EC_ORTAM}" "Gecici anahtar deposu olusturulamadi. Ayrinti: ${LOG_DOSYASI}"
    fi
    rpmkeys --dbpath "${anahtar_db}" -K "${dosyalar[@]}" > "${d}/rpm-K.txt" 2>&1 || true
    # Her paket icin tek satir beklenir: "<dosya>: digests signatures OK"
    grep -v ': digests signatures OK$' "${d}/rpm-K.txt" > "${d}/rpm-K-sorunlu.txt" || true
    if [[ -s "${d}/rpm-K-sorunlu.txt" || "$(grep -c ': digests signatures OK$' "${d}/rpm-K.txt")" -ne "${#dosyalar[@]}" ]]; then
        while IFS= read -r satir; do hata "  ${satir}"; done < <(head -n 20 "${d}/rpm-K-sorunlu.txt")
        # Sorunlu dosyalar depo disina alinir ki sonraki calismada yeniden indirilsin
        bozuk="${HEDEF_DIZIN}-eski/$(basename "${CALISMA_DIZINI}")-imza-sorunlu"
        install -d -m 0755 "${bozuk}" && while IFS= read -r satir; do
            f="${satir%%:*}"
            if [[ "${f}" == "${HEDEF_DIZIN}/Packages/"*.rpm && -f "${f}" ]]; then mv -f "${f}" "${bozuk}/"; fi
        done < "${d}/rpm-K-sorunlu.txt"
        cik "${EC_INDIRME}" "Red Hat imzasi veya ozet kontrolu basarisiz paketler var; depo disina alindi: ${bozuk}. Ayrinti: rpm-K.txt"
    fi
    yapildi "Red Hat imzasi ve ozet kontrolu: ${#dosyalar[@]} paket OK."
}

# ----------------------------------------------------------------------------
# Modul ve duyuru bilgisi (python + dnf API + Modulemd)
# Dizindeki paketlere ait module stream'ler ve duyurular ayiklanir.
# ----------------------------------------------------------------------------
ek_bilgileri_hazirla() {
    local d="${CALISMA_DIZINI}"
    if ! yardimci_calistir ekbilgi ekbilgi "${HEDEF_DIZIN}/Packages" "${d}/modules.yaml" "${d}/updateinfo.xml" "${HARIC_IDLER}"; then
        cik "${EC_REPO}" "Modul ve duyuru bilgisi hazirlanamadi. Ayrinti: ${LOG_DOSYASI}"
    fi
    bilgi "Modul bilgisi: $(grep -c '^document: modulemd$' "${d}/modules.yaml" || true) stream | Duyuru bilgisi: $(grep -c '<update ' "${d}/updateinfo.xml" || true) duyuru"
}

# ----------------------------------------------------------------------------
# Depo olusturma
# Paket listesi ve ek bilgiler degismediyse depo bilgisi yeniden uretilmez.
# ----------------------------------------------------------------------------
depo_olustur() {
    local d="${CALISMA_DIZINI}" durum_dosyasi="${HEDEF_DIZIN}/.offline-repo-durum" yeni_durum
    yeni_durum="$( { find "${HEDEF_DIZIN}/Packages" -maxdepth 1 -type f -name '*.rpm' -printf '%f %s\n' | sort;
                     sha256sum < "${d}/modules.yaml"; sha256sum < "${d}/updateinfo.xml"; } | sha256sum | cut -d' ' -f1)"
    if [[ -f "${HEDEF_DIZIN}/repodata/repomd.xml" && -f "${durum_dosyasi}" \
          && "$(cat "${durum_dosyasi}")" == "${yeni_durum}" ]]; then
        atlandi "Depo bilgisi zaten guncel (paketler ve ek bilgiler degismedi)."
        return 0
    fi
    rm -f "${durum_dosyasi}"
    sed 's|^|Packages/|' "${d}/gereken-dosya.txt" > "${d}/pkglist.txt"
    if ! createrepo_c --workers 4 --pkglist "${d}/pkglist.txt" "${HEDEF_DIZIN}" > "${d}/createrepo.txt" 2>&1; then
        tail -n 20 "${d}/createrepo.txt" | tee -a "${LOG_DOSYASI}"
        cik "${EC_REPO}" "createrepo_c hata verdi. Ayrinti: createrepo.txt"
    fi
    yapildi "createrepo_c ile depo bilgisi olusturuldu."
    if [[ -s "${d}/modules.yaml" ]]; then
        if modifyrepo_c --mdtype=modules "${d}/modules.yaml" "${HEDEF_DIZIN}/repodata" >> "${d}/createrepo.txt" 2>&1; then
            yapildi "Modul bilgisi (modules.yaml) depoya eklendi."
        else
            cik "${EC_REPO}" "modules.yaml depoya eklenemedi. Ayrinti: createrepo.txt"
        fi
    else
        atlandi "Depoda module stream paketi yok; modul bilgisi eklenmedi."
    fi
    if modifyrepo_c --mdtype=updateinfo "${d}/updateinfo.xml" "${HEDEF_DIZIN}/repodata" >> "${d}/createrepo.txt" 2>&1; then
        yapildi "Duyuru bilgisi (updateinfo.xml) depoya eklendi."
    else
        cik "${EC_REPO}" "updateinfo.xml depoya eklenemedi. Ayrinti: createrepo.txt"
    fi
    printf '%s\n' "${yeni_durum}" > "${durum_dosyasi}"
}

# ----------------------------------------------------------------------------
# Olusan deponun kontrolu (yalnizca bu depo, hedefteki depo tanimiyla ayni ayarlar)
# ----------------------------------------------------------------------------
depo_kontrol() {
    local d="${CALISMA_DIZINI}" eksik
    # --repo yalnizca bu depoyu acar (--disablerepo ile birlikte kullanilamaz)
    local dnf_test=(dnf -q "--repofrompath=${REPO_ID}-test,${HEDEF_DIZIN}" "--repo=${REPO_ID}-test"
                    "--setopt=${REPO_ID}-test.module_hotfixes=1" "--setopt=${REPO_ID}-test.gpgcheck=0"
                    "--setopt=cachedir=${d}/dnf-cache")
    if ! "${dnf_test[@]}" repoquery --qf '%{name}-%{version}-%{release}.%{arch}.rpm' \
            > "${d}/depo-paketleri.ham" 2>> "${LOG_DOSYASI}"; then
        cik "${EC_KONTROL}" "Olusan depo dnf ile okunamadi. Ayrinti: ${LOG_DOSYASI}"
    fi
    sort -u "${d}/depo-paketleri.ham" > "${d}/depo-paketleri.txt"
    if ! cmp -s "${d}/depo-paketleri.txt" "${d}/gereken-dosya.txt"; then
        comm -3 "${d}/depo-paketleri.txt" "${d}/gereken-dosya.txt" | head -n 20 | tee -a "${LOG_DOSYASI}"
        cik "${EC_KONTROL}" "Depodaki paketler beklenen listeyle ayni degil (depo: $(wc -l < "${d}/depo-paketleri.txt"), beklenen: $(wc -l < "${d}/gereken-dosya.txt"))."
    fi
    yapildi "Depo okunabiliyor; icindeki $(wc -l < "${d}/depo-paketleri.txt") paket beklenen listeyle bire bir ayni."

    if ! "${dnf_test[@]}" updateinfo list --all > "${d}/depo-duyurulari.txt" 2>> "${LOG_DOSYASI}"; then
        cik "${EC_KONTROL}" "Depodaki duyuru bilgisi okunamadi."
    fi
    # Bir duyuru, daha yeni bir surumle kapatildiysa kendi kaydi depoda bulunmaz; bu normaldir.
    eksik="$(cut -f5 "${d}/secilen.tsv" | tr ',' '\n' | sort -u | while IFS= read -r duyuru; do
                 grep -qF "${duyuru} " "${d}/depo-duyurulari.txt" || printf '%s ' "${duyuru}"
             done)"
    yapildi "Depodaki duyuru bilgisi okunabiliyor: $(awk '{print $1}' "${d}/depo-duyurulari.txt" | sort -u | wc -l) duyuru."
    if [[ -n "${eksik}" ]]; then
        bilgi "Daha yeni surumle kapatildigi icin depoda kendi kaydi olmayan duyurular: ${eksik}"
    fi
    rm -rf "${d}/dnf-cache"
}

# ----------------------------------------------------------------------------
# Son dogrulama: taklit hedefte, YALNIZCA olusan depo ile "yum update" ve
# secilen her paket icin tek tek "yum update PAKET" denenir.
# Depo tanimi ve OKUBENI ancak bu adim gecerse yazilir.
# ----------------------------------------------------------------------------
son_dogrulama() {
    local d="${CALISMA_DIZINI}" kod satir
    yardimci_calistir dene-depo dene "${TAKLIT_KOK}" "${d}" "${HARIC_IDLER}" "${HEDEF_DIZIN}"
    kod=$?
    if [[ "${kod}" -ne 0 ]]; then
        kullanmayin_yaz "Olusan depo ile yapilan 'yum update' benzetimi BASARISIZ."
    fi
    yardimci_sonucu "${kod}" "Olusan depo ile 'yum update' benzetimi"
    while IFS= read -r satir; do yapildi "Son dogrulama: ${satir}"; done < <(grep -F "benzetimi:" "${d}/yardimci-dene-depo.txt")
}

# ----------------------------------------------------------------------------
# Hedef sunucu icin dosyalar
# ----------------------------------------------------------------------------
dosya_yaz() {
    # $1: hedef dosya. Icerik stdin'den. Ayni ise dokunmaz; farkli ise eski hali
    # kayit dizinine kopyalanir, yenisi gecici dosya uzerinden yerine konur.
    local hedef="$1" gecici
    gecici="$(mktemp "${hedef}.XXXXXX")" || cik "${EC_REPO}" "Gecici dosya olusturulamadi: ${hedef}"
    if ! cat > "${gecici}"; then
        rm -f "${gecici}"
        cik "${EC_REPO}" "Yazilamadi: ${hedef}"
    fi
    if [[ -f "${hedef}" ]] && cmp -s "${gecici}" "${hedef}"; then
        rm -f "${gecici}"
        atlandi "Dosya zaten guncel: ${hedef}"
        return 0
    fi
    if [[ -f "${hedef}" ]]; then
        cp -p "${hedef}" "${CALISMA_DIZINI}/$(basename "${hedef}").onceki"
    fi
    chmod 0644 "${gecici}"
    if ! mv -f "${gecici}" "${hedef}"; then
        rm -f "${gecici}"
        cik "${EC_REPO}" "Yazilamadi: ${hedef}"
    fi
    yapildi "Yazildi: ${hedef}"
}

hedef_kontrol_scripti_yaz() {
    dosya_yaz "${HEDEF_DIZIN}/hedef-paketler.txt" < <(cut -f1,2 "${CALISMA_DIZINI}/hedef.tsv")
    dosya_yaz "${HEDEF_DIZIN}/hedef-kontrol.sh" <<'KONTROLEOF'
#!/usr/bin/env bash
# =============================================================================
# hedef-kontrol.sh
#
# Amac:
#   Offline depo, hedef-paketler.txt dosyasindaki paket listesine gore
#   hazirlandi. Bu script, calistigi sunucunun kurulu paketlerinin o listeyle
#   ayni olup olmadigini ve dnf ayarlarinin (exclude, best, obsoletes,
#   installonly_limit, surum kilidi) varsayilan olup olmadigini kontrol eder.
#   HICBIR DEGISIKLIK YAPMAZ.
#   Fark varsa depo bu sunucu icin eksik veya yanlis olabilir; paket listesi
#   yeniden alinip depo yeniden hazirlanmalidir.
#
# Kullanim:  bash hedef-kontrol.sh
#
# Cikis kodlari:
#   0  Sunucu listeyle ayni; depo bu sunucu icin kullanilabilir
#   1  Paket farki var (depoyu KULLANMAYIN, listeyi yeniden alip depoyu yeniden
#      hazirlayin) veya dnf ayarlari RHEL varsayilanindan farkli
#   2  Ortam sorunu (rpm yok, liste dosyasi yok)
# =============================================================================
set -uo pipefail
export LC_ALL=C

BURASI="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
readonly BURASI
readonly LISTE="${BURASI}/hedef-paketler.txt"
GECICI=""

# shellcheck disable=SC2329  # trap ile cagrilir
temizle() {
    if [[ -n "${GECICI}" && -d "${GECICI}" ]]; then
        rm -rf "${GECICI}"
    fi
}

main() {
    local arac ayar_farki=0
    for arac in rpm sort comm mktemp wc grep cat hostname tr; do
        if ! command -v "${arac}" >/dev/null 2>&1; then
            echo "HATA: gerekli arac yok: ${arac}" >&2; exit 2
        fi
    done
    if [[ ! -r "${LISTE}" || ! -s "${LISTE}" ]]; then
        echo "HATA: liste dosyasi okunamadi veya bos: ${LISTE}" >&2; exit 2
    fi
    GECICI="$(mktemp -d)" || { echo "HATA: gecici dizin olusturulamadi." >&2; exit 2; }
    trap temizle EXIT

    if ! rpm -qa --qf '%{NAME}.%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' > "${GECICI}/ham"; then
        echo "HATA: rpm -qa calismadi." >&2; exit 2
    fi
    grep -v '^gpg-pubkey\.' "${GECICI}/ham" | sort -u > "${GECICI}/simdi"
    sort -u "${LISTE}" > "${GECICI}/beklenen"
    comm -23 "${GECICI}/beklenen" "${GECICI}/simdi" > "${GECICI}/yalniz-listede"
    comm -13 "${GECICI}/beklenen" "${GECICI}/simdi" > "${GECICI}/yalniz-sunucuda"

    echo "Sunucu           : $(hostname)"
    echo "Listedeki paket  : $(wc -l < "${GECICI}/beklenen")"
    echo "Sunucudaki paket : $(wc -l < "${GECICI}/simdi")"
    echo "dnf / libsolv    : $(rpm -q dnf libsolv 2>/dev/null | tr '\n' ' ')"

    # Depo, dnf ayarlari RHEL varsayilani kabul edilerek dogrulandi. Farkli ayar varsa bildir.
    : > "${GECICI}/ayar"
    if [[ -r /etc/dnf/dnf.conf ]]; then
        {
            grep -iE '^[[:space:]]*(exclude|excludepkgs|includepkgs)[[:space:]]*=[[:space:]]*[^[:space:]]' /etc/dnf/dnf.conf
            grep -iE '^[[:space:]]*best[[:space:]]*=[[:space:]]*(0|false|no|off)' /etc/dnf/dnf.conf
            grep -iE '^[[:space:]]*obsoletes[[:space:]]*=[[:space:]]*(0|false|no|off)' /etc/dnf/dnf.conf
            grep -iE '^[[:space:]]*installonly_limit[[:space:]]*=' /etc/dnf/dnf.conf | grep -vE '=[[:space:]]*3[[:space:]]*$'
        } >> "${GECICI}/ayar"
    fi
    if [[ -r /etc/dnf/plugins/versionlock.list ]] && grep -qvE '^[[:space:]]*(#|$)' /etc/dnf/plugins/versionlock.list; then
        echo "surum kilidi var: /etc/dnf/plugins/versionlock.list" >> "${GECICI}/ayar"
    fi
    if [[ -s "${GECICI}/ayar" ]]; then
        echo "--- dnf ayarlari RHEL varsayilanindan farkli (depo bu ayarlarla dogrulanmadi):"
        cat "${GECICI}/ayar"
        echo "SONUC: AYAR FARKI VAR - depo, varsayilan dnf ayarlariyla dogrulandi. Onizlemeyi (yum update --assumeno)"
        echo "       dikkatle inceleyin; emin degilseniz guncelleme yapmayin."
        ayar_farki=1
    fi
    if [[ ! -s "${GECICI}/yalniz-listede" && ! -s "${GECICI}/yalniz-sunucuda" ]]; then
        if [[ "${ayar_farki}" -eq 1 ]]; then
            echo "SONUC: paketler listeyle ayni, ancak dnf ayar farki var (yukarida)."
            exit 1
        fi
        echo "SONUC: OK - sunucu, deponun hazirlandigi listeyle ayni. Depo kullanilabilir."
        exit 0
    fi
    if [[ -s "${GECICI}/yalniz-listede" ]]; then
        echo "--- Listede olan, sunucuda olmayan (kaldirilmis veya surumu degismis): $(wc -l < "${GECICI}/yalniz-listede")"
        cat "${GECICI}/yalniz-listede"
    fi
    if [[ -s "${GECICI}/yalniz-sunucuda" ]]; then
        echo "--- Sunucuda olan, listede olmayan (sonradan kurulmus veya surumu degismis): $(wc -l < "${GECICI}/yalniz-sunucuda")"
        cat "${GECICI}/yalniz-sunucuda"
    fi
    echo "SONUC: FARK VAR - bu depo bu sunucu icin hazirlanmamis veya liste eskimis."
    echo "       Depoyu kullanmayin. 'yum list installed' ciktisini yeniden alin ve depoyu yeniden hazirlayin."
    exit 1
}

main "$@"
KONTROLEOF
}

talimat_yaz() {
    local d="${CALISMA_DIZINI}"
    dosya_yaz "${HEDEF_DIZIN}/offline-update.repo" <<EOF
[${REPO_ID}]
name=Offline guvenlik guncellemeleri
baseurl=file://${HEDEF_DIZIN}
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release
module_hotfixes=1
metadata_expire=0
EOF
    dosya_yaz "${HEDEF_DIZIN}/secilen-guncellemeler.txt" < "${d}/secilen-guncellemeler.txt"
    dosya_yaz "${HEDEF_DIZIN}/paket-nedenleri.txt" < "${d}/paket-nedenleri.txt"
    dosya_yaz "${HEDEF_DIZIN}/kaldirilacak-paketler.txt" < "${d}/kaldirilacak-paketler.txt"
    hedef_kontrol_scripti_yaz
    dosya_yaz "${HEDEF_DIZIN}/OKUBENI.txt" <<EOF
OFFLINE GUVENLIK GUNCELLEME DEPOSU
==================================
Hazirlandigi sunucu  : $(hostname)
Hazirlayan script    : ${SCRIPT_ADI}.sh surum ${SCRIPT_SURUMU}
Onem derecesi        : ${SEVIYE}
Hedef listesi        : $(basename "${LISTE}") (sha256 $(sha256sum < "${LISTE}" | cut -d' ' -f1))
Depodaki paket sayisi: $(wc -l < "${d}/gereken-dosya.txt")
Secilen guncellemeler: secilen-guncellemeler.txt
Paket nedenleri      : paket-nedenleri.txt
Kaldirilacak paketler: kaldirilacak-paketler.txt ($(grep -vc '^(' "${d}/kaldirilacak-paketler.txt" || true) paket)
Hazirlik uyarilari   : $(grep -vc 'ucuncu taraf' "${d}/tum-uyarilar.txt" || true) (ucuncu taraf paket: $(grep -c 'ucuncu taraf' "${d}/tum-uyarilar.txt" || true))

BU DEPO YALNIZCA LISTESI VERILEN HEDEF SUNUCU ICINDIR.

HEDEF SUNUCUDA YAPILACAKLAR
1. Bu dizini hedef sunucuda ${HEDEF_DIZIN} yoluna kopyalayin
   (ornek: rsync -a --delete ${HEDEF_DIZIN}/ root@HEDEF:${HEDEF_DIZIN}/).
   Baska bir yola koyarsaniz offline-update.repo icindeki baseurl satirini degistirin.
2. Hedefin, deponun hazirlandigi listeyle ayni oldugunu kontrol edin (degisiklik yapmaz):
   bash ${HEDEF_DIZIN}/hedef-kontrol.sh
   "SONUC: OK" yazmiyorsa DEVAM ETMEYIN; listeyi yeniden alip depoyu yeniden hazirlayin.
3. Depo tanimini kopyalayin:
   cp ${HEDEF_DIZIN}/offline-update.repo /etc/yum.repos.d/
4. Onizleme (hicbir sey degismez). Listelenen paketler paket-nedenleri.txt ile, kaldirilan
   paketler kaldirilacak-paketler.txt ile ayni olmali; fark varsa veya hata cikarsa DURUN:
   yum --disablerepo='*' --enablerepo=${REPO_ID} update --assumeno
5. Guncelleme (hepsi):
   yum --disablerepo='*' --enablerepo=${REPO_ID} update
   Tek paket (gereken diger paketler kendiliginden eklenir):
   yum --disablerepo='*' --enablerepo=${REPO_ID} update PAKET_ADI
6. Servisleri yeniden baslatin (ornek: systemctl restart php-fpm httpd). glibc, openssl,
   systemd veya cekirdek guncellendiyse sunucuyu yeniden baslatin.

NOTLAR
- Depoda yalnizca secilen guvenlik guncellemeleri ve dnf cozucusunun gerekli gordugu
  bagimliliklar vardir. Hazirlik sirasinda hedefin rpm veritabaninin kopyasi uzerinde
  "yum update" ve her paket icin "yum update PAKET" denenmis ve basarili olmustur.
- Bu deneme hedefte dnf ayarlarinin RHEL varsayilani oldugunu varsayar. Hedefte
  /etc/dnf/dnf.conf icinde exclude satiri veya surum kilidi (versionlock) varsa sonuc
  farkli olabilir; 4. adimdaki onizleme bunu gosterir.
- paket-nedenleri.txt icinde "cozucu daha yeni surum secti" yazan paketlerde en dusuk
  duzeltme surumu diger paketlerle tutarsizdi; tutarli olan daha yeni surum kondu.
- Cekirdek guncellenirse en eski cekirdek kaldirilabilir (installonly_limit); bu paketler
  kaldirilacak-paketler.txt icindedir.
- Depo taniminda module_hotfixes=1 vardir: PHP gibi module stream paketleri, hedefte
  stream etkin olmasa da gorunur. Depoda yalnizca hedefte kurulu stream'in paketleri vardir.
- Depolarda bulunmayan (ucuncu taraf) paketlerin bagimliliklari kontrol edilemedi
  (ucuncu taraf paket sayisi yukarida). Bu paketler varsa 4. adimdaki onizleme tek
  gercek kontroldur; hata verirse veya liste farkliysa guncelleme yapmayin.
- Hedef en eski cekirdekle calisiyorsa dnf o cekirdegi korur ve baska bir cekirdegi
  kaldirir; kaldirilacak-paketler.txt bu durumda gercekle ayni olmayabilir.
- Benzetim repo sunucusundaki dnf surumuyle yapildi; hedef-kontrol.sh hedefin dnf
  ayarlarini da kontrol eder.
EOF
}

# ----------------------------------------------------------------------------
# Yardimci python dosyasi (calisma dizinine yazilir; script tek dosya kalsin diye
# burada gomuludur)
# ----------------------------------------------------------------------------
yardimci_yaz() {
    YARDIMCI="${CALISMA_DIZINI}/offline_yardimci.py"
    if ! cat > "${YARDIMCI}" <<'YARDIMCIEOF'
"""offline-repo-hazirla.sh icin yardimci (python3 -I ile calisir).

Alt komutlar:
  haric   DIZIN [DESENLER]
          Kaynak olarak kullanilmayacak etkin depolari yazar (kimlik <TAB> neden):
          DIZIN'i kullanan veya bu script'le uretilmis baska bir offline depoyu
          gosterenler; DESENLER (virgulle, ornek rhel-9-*) verildiyse hicbirine
          uymayanlar.
  sec     SEVIYE HEDEF_TSV CALISMA_DIZINI HARIC [UCUNCU_TARAF_DOSYASI]
          Guvenlik guncellemelerini secer; hedefin kurulu paketlerinin
          basliklarini (taklit rpm veritabani icin) yazar.
  coz     KOK CALISMA_DIZINI HARIC
          Taklit hedefte (KOK) secilen guncellemeleri dnf'in cozucusuyle cozer.
  dene    KOK CALISMA_DIZINI HARIC [DEPO_DIZINI]
          Taklit hedefte "yum update" ve tek tek "yum update PAKET" dener.
          DEPO_DIZINI verilmezse kaynak depolar yalnizca cozulen paketlere
          daraltilir; verilirse yalnizca o dizindeki depo kullanilir.
  ekbilgi PAKET_DIZINI MODUL_CIKTI DUYURU_CIKTI HARIC
          Dizindeki paketlere ait modul ve duyuru bilgisini ayiklar.

Cikis kodlari: 0 basarili, 3 cozulemedi, 4 hedef listesi depolarla uyumsuz,
5 dogrulama basarisiz, 6 kaynak depolar uygun degil, diger: beklenmeyen hata.
"""
import bz2
import fnmatch
import functools
import glob
import gzip
import lzma
import os
import subprocess
import sys
import xml.etree.ElementTree as ET

import dnf
import dnf.exceptions
import dnf.rpm
import dnf.selector
import gi
import hawkey
import rpm

gi.require_version("Modulemd", "2.0")
from gi.repository import Modulemd  # noqa: E402

CIKIS_COZULEMEDI = 3
CIKIS_LISTE = 4
CIKIS_DOGRULAMA = 5
CIKIS_KAYNAK = 6

BAYRAK = {"=": 8, "<": 2, ">": 4, "<=": 10, ">=": 12}

sorunlar = []
uyarilar = []
CALISMA = None


def bitir(kod):
    if CALISMA:
        with open(os.path.join(CALISMA, "sorunlar.txt"), "a") as f:
            for s in sorunlar:
                f.write(s + "\n")
        with open(os.path.join(CALISMA, "uyarilar.txt"), "a") as f:
            for s in uyarilar:
                f.write(s + "\n")
    sys.stdout.flush()
    sys.exit(kod)


def nevra(p):
    return "%s-%s:%s-%s.%s" % (p.name, p.epoch, p.version, p.release, p.arch)


def nvra(p):
    return "%s-%s-%s.%s" % (p.name, p.version, p.release, p.arch)


def anahtar_of(p):
    return "%s.%s" % (p.name, p.arch)


def oku(yol):
    with open(yol, "rb") as f:
        bas = f.read(6)
    if bas[:2] == b"\x1f\x8b":
        return gzip.open(yol).read()
    if bas[:6] == b"\xfd7zXZ\x00":
        return lzma.open(yol).read()
    if bas[:3] == b"BZh":
        return bz2.open(yol).read()
    if bas[:4] == b"\x28\xb5\x2f\xfd":
        return subprocess.run(["zstd", "-dc", yol], check=True, stdout=subprocess.PIPE).stdout
    with open(yol, "rb") as f:
        return f.read()


def haric_kumesi(metin):
    return set(filter(None, metin.split(",")))


def kaynak_base(haric, kok=None):
    """Bu sunucunun depolariyla dnf tabani. kok verilirse kurulu paketler
    taklit hedeften (kok) okunur ve hedefte hicbir module stream etkin sayilmaz."""
    b = dnf.Base()
    b.conf.read()
    b.conf.substitutions.update_from_etc("/")
    if not b.conf.substitutions.get("releasever"):
        b.conf.substitutions["releasever"] = dnf.rpm.detect_releasever("/")
    if kok:
        b.conf.installroot = kok
        b.conf.persistdir = os.path.join(kok, "var/lib/dnf")
        b.conf.modulesdir = os.path.join(kok, "etc/dnf/modules.d")
        b.conf.best = True
        b.conf.install_weak_deps = False
        b.conf.obsoletes = True
    b.read_all_repos()
    for repo in list(b.repos.iter_enabled()):
        if repo.id in haric:
            repo.disable()
        else:
            repo.module_hotfixes = True
    b.fill_sack(load_system_repo=bool(kok))
    return b


def depo_base(kok, depo_dizini):
    """Taklit hedef + yalnizca offline depo (hedefteki depo tanimiyla ayni ayarlar)."""
    b = dnf.Base()
    b.conf.substitutions["releasever"] = dnf.rpm.detect_releasever("/")
    b.conf.installroot = kok
    b.conf.persistdir = os.path.join(kok, "var/lib/dnf")
    b.conf.modulesdir = os.path.join(kok, "etc/dnf/modules.d")
    b.conf.cachedir = os.path.join(kok, "var/cache/dnf-dene")
    b.conf.best = True
    b.conf.obsoletes = True
    b.repos.add_new_repo("offline-update", b.conf, baseurl=["file://" + depo_dizini],
                         module_hotfixes=True, metadata_expire=0)
    b.fill_sack(load_system_repo=True)
    return b


def modul_haritasi_oku(base):
    """paket (ad-epoch:surum-ek.mimari) -> (modul, stream)"""
    harita = {}
    for repo in base.repos.iter_enabled():
        try:
            yol = repo.get_metadata_path("modules")
        except Exception:
            yol = ""
        if not yol or not os.path.exists(yol):
            continue
        idx = Modulemd.ModuleIndex.new()
        ok, _hatalar = idx.update_from_string(oku(yol).decode("utf-8"), True)
        if not ok:
            sorunlar.append("modul bilgisi okunamadi: %s" % yol)
            bitir(CIKIS_LISTE)
        for ad in idx.get_module_names():
            for st in idx.get_module(ad).get_all_streams():
                for art in st.get_rpm_artifacts():
                    harita[art] = "%s:%s" % (ad, st.get_stream_name())
    return harita


def satir_oku(yol):
    if not os.path.exists(yol):
        return []
    with open(yol) as f:
        return [s.rstrip("\n") for s in f if s.strip()]


# ---------------------------------------------------------------------------
# haric
# ---------------------------------------------------------------------------
def komut_haric(dizin, desen_metni=""):
    hedef = os.path.realpath(dizin)
    desenler = [d for d in desen_metni.split(",") if d]
    b = dnf.Base()
    b.conf.read()
    b.conf.substitutions.update_from_etc("/")
    b.read_all_repos()
    kalan = 0
    for repo in sorted(b.repos.iter_enabled(), key=lambda r: r.id):
        neden = ""
        for url in list(repo.baseurl or []):
            if url.startswith("file://"):
                yol = os.path.realpath(url[len("file://"):].rstrip("/") or "/")
                if yol == hedef or yol.startswith(hedef + "/") \
                        or os.path.exists(os.path.join(yol, ".offline-repo-durum")) \
                        or os.path.exists(os.path.join(yol, "hedef-paketler.txt")):
                    neden = "bu script'in urettigi bir offline depo"
                    break
        if not neden and desenler and not any(fnmatch.fnmatchcase(repo.id, d) for d in desenler):
            neden = "--kaynak-depo desenlerine uymuyor"
        if neden:
            print("%s\t%s" % (repo.id, neden))
        else:
            kalan += 1
    if kalan == 0:
        sys.stderr.write("kaynak olarak kullanilacak etkin depo kalmadi\n")
        sys.exit(CIKIS_LISTE)


# ---------------------------------------------------------------------------
# sec
# ---------------------------------------------------------------------------
def bagimlilik_yaz(h, etiket, bagimliliklar, ek_adlar=()):
    adlar, bayraklar, surumler = [], [], []
    for d in bagimliliklar:
        s = str(d)
        if s.startswith("rpmlib("):
            continue
        parca = s.split(" ")
        if not s.startswith("(") and len(parca) == 3 and parca[1] in BAYRAK:
            adlar.append(parca[0])
            bayraklar.append(BAYRAK[parca[1]])
            surumler.append(parca[2])
        else:
            adlar.append(s)
            bayraklar.append(0)
            surumler.append("")
    for s in ek_adlar:
        adlar.append(s)
        bayraklar.append(0)
        surumler.append("")
    if adlar:
        h[etiket + "name"] = adlar
        h[etiket + "flags"] = bayraklar
        h[etiket + "version"] = surumler


def baslik_olustur(ad, epoch, surum, ek, mimari, kaynak="", provides=(), requires=(),
                   conflicts=(), obsoletes=(), dosyalar=()):
    h = rpm.hdr()
    h["name"] = ad
    h["version"] = surum
    h["release"] = ek
    h["arch"] = mimari
    h["os"] = "linux"
    if int(epoch):
        h["epoch"] = int(epoch)
    h["sourcerpm"] = kaynak or ""
    h["summary"] = "taklit hedef"
    h["size"] = 0
    h["installtime"] = 1
    bagimlilik_yaz(h, "provide", provides, dosyalar)
    bagimlilik_yaz(h, "require", requires)
    bagimlilik_yaz(h, "conflict", conflicts)
    bagimlilik_yaz(h, "obsolete", obsoletes)
    return h


def komut_sec(seviye_metni, hedef_dosya, calisma, haric_metni, onay_dosyasi=""):
    seviyeler = set(seviye_metni.split(","))
    base = kaynak_base(haric_kumesi(haric_metni))
    sack = base.sack
    av = sack.query().available()
    harita = modul_haritasi_oku(base)
    print("modul haritasi: %d paket" % len(harita))

    # Her kaynak depoda duyuru bilgisi olmali; yoksa "guncelleme yok" sonucu guvenilmez
    etkin_depolar = sorted(r.id for r in base.repos.iter_enabled())
    if not etkin_depolar:
        sorunlar.append("bu sunucuda etkin kaynak depo yok")
    for repo in base.repos.iter_enabled():
        try:
            yol = repo.get_metadata_path("updateinfo")
        except Exception:
            yol = ""
        if not yol or not os.path.exists(yol):
            sorunlar.append("kaynak depoda guvenlik duyurusu bilgisi (updateinfo) yok: %s" % repo.id)
    if sorunlar:
        sorunlar.append("Bu depolar kaynak olamaz. Yalnizca Red Hat depolarini kaynak yapmak icin --kaynak-depo kullanin "
                        "(ornek: --kaynak-depo 'rhel-9-*'). Etkin depolar: %s" % ", ".join(etkin_depolar))
        bitir(CIKIS_KAYNAK)
    print("kaynak depolar: %s" % ", ".join(etkin_depolar))

    hedef = {}
    hedef_deposu = {}
    with open(hedef_dosya) as f:
        for satir in f:
            anahtar, evr, depo = satir.rstrip("\n").split("\t")
            hedef.setdefault(anahtar, []).append(evr)
            hedef_deposu[(anahtar, evr)] = depo
    onayli = set()
    if onay_dosyasi:
        with open(onay_dosyasi) as f:
            onayli = {s.split()[0] for s in f if s.strip() and not s.lstrip().startswith("#")}
    evr_metin_sirasi = functools.cmp_to_key(sack.evr_cmp)
    # Guncelleme karari, kurulu en yeni surume gore verilir (ornek: birden fazla cekirdek)
    hedef_ref = {k: max(v, key=evr_metin_sirasi) for k, v in hedef.items()}
    adlar = sorted({k.rsplit(".", 1)[0] for k in hedef})
    ad_sorgu = av.filter(name=adlar)
    depodaki_adlar = {p.name for p in ad_sorgu}

    dizin = {}
    for p in ad_sorgu:
        dizin.setdefault(nevra(p), p)
    kurulu = {}
    surumu_bilinmeyen, ucuncu_taraf = [], []
    for anahtar in sorted(hedef):
        ad, mimari = anahtar.rsplit(".", 1)
        for evr in hedef[anahtar]:
            p = dizin.get("%s-%s.%s" % (ad, evr, mimari))
            if p is not None:
                kurulu.setdefault(anahtar, []).append(p)
            elif ad in depodaki_adlar:
                surumu_bilinmeyen.append("%s-%s.%s" % (ad, evr, mimari))
            else:
                ucuncu_taraf.append((ad, evr, mimari))
    # Depolarda adi hic gorunmeyen paketler: yalnizca acikca onaylanmissa ucuncu taraf sayilir.
    # Onaysiz kabul edilirse, kapali bir Red Hat deposundan gelen paketler sessizce atlanirdi.
    onaysiz = [(ad, evr, mimari) for ad, evr, mimari in ucuncu_taraf if "%s.%s" % (ad, mimari) not in onayli]
    if onaysiz:
        with open(os.path.join(calisma, "ucuncu-taraf-adaylari.txt"), "w") as f:
            f.write("# Depolarda bulunmayan paketler. Hepsi gercekten ucuncu taraf (Red Hat disi) ise bu dosyayi\n")
            f.write("# --ucuncu-taraf secenegiyle verin. Red Hat paketi varsa ilgili depoyu bu sunucuda acin.\n")
            f.write("# ad.mimari <TAB> surum <TAB> hedefteki kaynak depo\n")
            for ad, evr, mimari in sorted(ucuncu_taraf):
                f.write("%s.%s\t%s\t%s\n" % (ad, mimari, evr, hedef_deposu.get(("%s.%s" % (ad, mimari), evr), "")))
        for ad, evr, mimari in onaysiz:
            sorunlar.append("depolarda yok ve ucuncu taraf olarak onaylanmamis: %s-%s.%s (hedefteki kaynak depo: %s)" % (
                ad, evr, mimari, hedef_deposu.get(("%s.%s" % (ad, mimari), evr), "?")))
        bitir(CIKIS_LISTE)
    for ad, evr, mimari in ucuncu_taraf:
        if "-" not in evr.split(":", 1)[1]:
            sorunlar.append("ucuncu taraf paketin surumu anlasilmadi: %s %s" % (ad, evr))
    if sorunlar:
        bitir(CIKIS_LISTE)
    print("hedef: %d paket | depolarda bulunan: %d | ucuncu taraf: %d | surumu bulunamayan: %d" % (
        sum(len(v) for v in hedef.values()), sum(len(v) for v in kurulu.values()),
        len(ucuncu_taraf), len(surumu_bilinmeyen)))
    for ad, evr, mimari in ucuncu_taraf:
        uyarilar.append("ucuncu taraf (depolarda yok, bagimliliklari kontrol edilemedi): %s-%s.%s" % (ad, evr, mimari))
    if surumu_bilinmeyen:
        for x in surumu_bilinmeyen:
            sorunlar.append("hedefte kurulu surum depolarda yok: %s" % x)
        bitir(CIKIS_LISTE)

    # Hedefte kurulu module stream'ler
    hedef_akislari = set()
    for ps in kurulu.values():
        for p in ps:
            a = harita.get(nevra(p))
            if a:
                hedef_akislari.add(a)
            elif ".module+" in p.release:
                sorunlar.append("hedefteki modul paketinin stream'i depo modul bilgisinde bulunamadi: %s" % nvra(p))
    moduller = {}
    for a in hedef_akislari:
        moduller.setdefault(a.split(":", 1)[0], set()).add(a)
    for ad, akislar in sorted(moduller.items()):
        if len(akislar) > 1:
            sorunlar.append("hedefte ayni modulun birden fazla stream'inden paket var: %s" % ", ".join(sorted(akislar)))
    if sorunlar:
        bitir(CIKIS_LISTE)
    with open(os.path.join(calisma, "hedef-akislari.txt"), "w") as f:
        for a in sorted(hedef_akislari):
            f.write(a + "\n")
    print("hedefte kurulu module stream: %s" % (", ".join(sorted(hedef_akislari)) or "yok"))

    def ayni_akis(aday, kurulu_paket):
        ka = harita.get(nevra(kurulu_paket))
        aa = harita.get(nevra(aday))
        if (ka is None and ".module+" in kurulu_paket.release) or (aa is None and ".module+" in aday.release):
            return False        # modul paketi ama stream'i bilinmiyor: guvenli taraf
        return aa == ka

    # --- guncelleme secimi (dnf upgrade-minimal mantigi)
    evr_sirasi = functools.cmp_to_key(lambda a, b: sack.evr_cmp(a.evr, b.evr))
    duyuru_min = {}
    for pkg in ad_sorgu:
        anahtar = anahtar_of(pkg)
        if anahtar not in kurulu:
            continue
        en_yeni = max(kurulu[anahtar], key=evr_sirasi)
        if sack.evr_cmp(pkg.evr, en_yeni.evr) <= 0 or not ayni_akis(pkg, en_yeni):
            continue
        for adv in pkg.get_advisories(hawkey.EQ):
            if adv.type != hawkey.ADVISORY_SECURITY or adv.severity not in seviyeler:
                continue
            k = (anahtar, adv.id)
            if k not in duyuru_min or sack.evr_cmp(pkg.evr, duyuru_min[k].evr) < 0:
                duyuru_min[k] = pkg
    secim, duyurular = {}, {}
    for (anahtar, adv_id), pkg in duyuru_min.items():
        duyurular.setdefault(anahtar, set()).add(adv_id)
        if anahtar not in secim or sack.evr_cmp(pkg.evr, secim[anahtar].evr) > 0:
            secim[anahtar] = pkg
    with open(os.path.join(calisma, "secilen.tsv"), "w") as out:
        for anahtar in sorted(secim):
            p = secim[anahtar]
            ref = hedef_ref[anahtar]
            out.write("%s\t%s\t%s\t%s\t%s\t%s\n" % (
                nvra(p), anahtar, ref[2:] if ref.startswith("0:") else ref, p.evr,
                ",".join(sorted(duyurular[anahtar])), nevra(p)))
    print("secilen paket: %d | duyuru: %d" % (len(secim), len({a for s in duyurular.values() for a in s})))

    # --- taklit hedef icin basliklar
    yol = os.path.join(calisma, "hedef-basliklar.bin")
    sayi = 0
    dosya_sayisi = 0
    with open(yol, "wb") as out:
        for anahtar in sorted(kurulu):
            for p in kurulu[anahtar]:
                h = baslik_olustur(p.name, p.epoch, p.version, p.release, p.arch, p.sourcerpm,
                                   p.provides, p.requires, p.conflicts, p.obsoletes, p.files)
                dosya_sayisi += len(p.files)
                out.flush()
                h.write(out.fileno())
                sayi += 1
        for ad, evr, mimari in ucuncu_taraf:
            epoch, vr = evr.split(":", 1)
            surum, ek = vr.rsplit("-", 1)
            h = baslik_olustur(ad, epoch, surum, ek, mimari)
            h["providename"] = [ad]
            h["provideflags"] = [8]
            h["provideversion"] = [vr if epoch == "0" else evr]
            out.flush()
            h.write(out.fileno())
            sayi += 1
    with open(os.path.join(calisma, "hedef-nevra.txt"), "w") as f:
        for anahtar in sorted(hedef):
            ad, mimari = anahtar.rsplit(".", 1)
            for evr in hedef[anahtar]:
                f.write("%s-%s.%s\n" % (ad, evr, mimari))
    print("taklit hedef icin baslik yazildi: %d (dosya yolu bilgisi: %d)" % (sayi, dosya_sayisi))
    if dosya_sayisi == 0:
        sorunlar.append("depo bilgisinden paketlerin dosya listeleri okunamadi (filelists); taklit hedef eksik olur")
        bitir(CIKIS_LISTE)
    bitir(0)


# ---------------------------------------------------------------------------
# coz / dene icin ortak
# ---------------------------------------------------------------------------
def kurulu_kontrol(base, calisma):
    beklenen = set(satir_oku(os.path.join(calisma, "hedef-nevra.txt")))
    gorulen = {nevra(p) for p in base.sack.query().installed()}
    if beklenen != gorulen:
        sorunlar.append("taklit hedefteki paketler hedef listesiyle ayni degil: eksik %d, fazla %d (ornek: %s)" % (
            len(beklenen - gorulen), len(gorulen - beklenen),
            ", ".join(sorted(beklenen ^ gorulen)[:5])))
        bitir(CIKIS_DOGRULAMA)
    return len(gorulen)


def akis_disi_gizle(base, calisma):
    """Hedefte kurulu olmayan module stream'lerin paketlerini gizler."""
    harita = modul_haritasi_oku(base)
    izinli = set(satir_oku(os.path.join(calisma, "hedef-akislari.txt")))
    gizlenecek = [n for n, a in harita.items() if a not in izinli]
    if gizlenecek:
        base.sack.add_excludes(base.sack.query().available().filter(nevra_strict=gizlenecek))
    return len(gizlenecek)


def islem_ozeti(base):
    """(kurulacak nevra -> paket, kaldirilacak nevra -> paket)"""
    kur = {nevra(p): p for p in base.transaction.install_set}
    kaldir = {nevra(p): p for p in base.transaction.remove_set}
    return kur, kaldir


def kaynak_adi(p):
    s = p.sourcerpm or ""
    return s.rsplit("-", 2)[0] if s.count("-") >= 2 else ""


def coz_hata(e):
    metin = str(e)
    return [s.strip() for s in metin.replace("\n ", "\n").split("\n") if s.strip()][:40]


# ---------------------------------------------------------------------------
# coz
# ---------------------------------------------------------------------------
def coz_dene(kok, calisma, haric_metni, secilen, kesin):
    """Secilen guncellemeleri taklit hedefte isaretler ve cozer.
    kesin=True : her paket tam olarak secilen (en dusuk) surume yukseltilir.
    kesin=False: her paket "en az secilen surum" kuraliyla, ayni stream icinde
                 yukseltilir; cozucu mumkun olan her pakette yine en dusuk
                 surumu, yalnizca gereken paketlerde daha yenisini secer.
    Donus: (base, hata_satirlari)"""
    base = kaynak_base(haric_kumesi(haric_metni), kok)
    kurulu_kontrol(base, calisma)
    akis_disi_gizle(base, calisma)
    harita = modul_haritasi_oku(base)
    if not kesin:
        base.conf.best = False
    sack = base.sack
    installonly = {p.name for p in sack.query().filter(provides=list(base.conf.installonlypkgs))}
    for alan in secilen:
        n = alan[5]
        q = sack.query().available().filter(nevra_strict=[n])
        if len(q) == 0:
            return base, ["secilen paket depolarda gorunmuyor: %s" % n]
        p = q[0]
        if kesin:
            if p.name in installonly:
                base.package_install(p)
            else:
                base.package_upgrade(p)
            continue
        adaylar = [x for x in sack.query().available().filter(name=p.name, arch=p.arch, evr__gte=p.evr)
                   if harita.get(nevra(x)) == harita.get(n)]
        sltr = dnf.selector.Selector(sack)
        sltr.set(pkg=adaylar)
        if p.name in installonly:
            base._goal.install(select=sltr)
        else:
            base._goal.upgrade(select=sltr)
            # Zayif istek: mumkunse yine en dusuk duzeltme surumu secilsin;
            # cozucu yalnizca tutarsizlik olan paketlerde daha yeni surume cikar.
            base._goal.install(p, optional=True)
    try:
        base.resolve(allow_erasing=False)
    except dnf.exceptions.DepsolveError as e:
        return base, coz_hata(e)
    return base, []


def komut_coz(kok, calisma, haric_metni):
    secilen = [s.split("\t") for s in satir_oku(os.path.join(calisma, "secilen.tsv"))]
    base, hata = coz_dene(kok, calisma, haric_metni, secilen, True)
    asama = "en dusuk surumler"
    if hata:
        print("1. asama (en dusuk surumler) cozulemedi; 2. asama (en az bu surum) deneniyor")
        with open(os.path.join(calisma, "coz-asama1-hata.txt"), "w") as f:
            f.write("\n".join(hata) + "\n")
        base, hata2 = coz_dene(kok, calisma, haric_metni, secilen, False)
        if hata2:
            sorunlar.append("dnf cozucusu secilen guncellemeleri hedefte cozemedi (iki asamada da):")
            sorunlar.extend("  " + s for s in hata2)
            bitir(CIKIS_COZULEMEDI)
        asama = "en az secilen surum"
        uyarilar.append("En dusuk duzeltme surumleri birbiriyle tutarsizdi (ayrinti: coz-asama1-hata.txt); "
                        "cozucu bazi paketlerde daha yeni surum secti. Secilen surumler: paket-nedenleri.txt")
    sack = base.sack
    installonly = {p.name for p in sack.query().filter(provides=list(base.conf.installonlypkgs))}
    kur, kaldir = islem_ozeti(base)
    kur_anahtar = {}
    for n, p in kur.items():
        kur_anahtar.setdefault(anahtar_of(p), []).append(p)
    neden = {}
    for alan in secilen:
        adaylar = kur_anahtar.get(alan[1], [])
        uygun = [p for p in adaylar if sack.evr_cmp(p.evr, alan[3]) >= 0]
        cikanlar = [x for x in kaldir.values() if anahtar_of(x) == alan[1]]
        if not uygun and not adaylar and cikanlar:
            # Paket yukseltilmiyor, kaldiriliyor. Yalnizca AYNI KAYNAK PAKETTEN gelen yeni bir
            # paket yerine geciyorsa (duzeltme o surumde vardir) kabul edilir; degilse durulur.
            kabul = True
            for x in cikanlar:
                xq = sack.query().installed().filter(name=x.name, arch=x.arch)
                yerine = [p for p in kur.values()
                          if kaynak_adi(p) and kaynak_adi(p) == kaynak_adi(x)
                          and len(sack.query().available().filter(pkg=[p]).filter(obsoletes=xq)) > 0]
                if yerine:
                    uyarilar.append("secilen paket yukseltilmek yerine KALDIRILIYOR; yerine ayni kaynaktan %s geciyor: %s" % (
                        ", ".join(sorted(nvra(p) for p in yerine)), nvra(x)))
                else:
                    kabul = False
                    sorunlar.append("secilen guvenlik paketi cozumde kaldiriliyor ve yerine ayni kaynaktan paket gecmiyor: %s" % nvra(x))
            if kabul:
                continue
            continue
        if not uygun:
            sorunlar.append("cozum, secilen paketi en az istenen surumde icermiyor: %s (istenen en az %s)" % (alan[1], alan[3]))
            continue
        for p in uygun:
            if nevra(p) == alan[5]:
                neden[nevra(p)] = "duyuru: %s" % alan[4]
            else:
                neden[nevra(p)] = "duyuru: %s (cozucu daha yeni surum secti; en dusuk duzeltme: %s)" % (alan[4], alan[3])
    if sorunlar:
        bitir(CIKIS_COZULEMEDI)
    kurulu_anahtar = {anahtar_of(p) for p in sack.query().installed()}
    with open(os.path.join(calisma, "gereken.tsv"), "w") as out:
        for n in sorted(kur):
            p = kur[n]
            if n in neden:
                aciklama = neden[n]
            elif anahtar_of(p) in kurulu_anahtar:
                aciklama = "bagimlilik: kurulu paketin uyumlu surumu (dnf cozucusu ekledi)"
            else:
                aciklama = "bagimlilik: YENI paket (dnf cozucusu ekledi)"
                uyarilar.append("hedefe YENI paket kurulacak (bagimlilik): %s" % nvra(p))
            out.write("%s\t%s\t%s\n" % (nvra(p), aciklama, n))
    with open(os.path.join(calisma, "kaldir-tum.txt"), "w") as out:
        for n in sorted(kaldir):
            out.write(n + "\n")
    with open(os.path.join(calisma, "kaldirilacak.tsv"), "w") as out:
        for n in sorted(kaldir):
            p = kaldir[n]
            if anahtar_of(p) in kur_anahtar and p.name not in installonly:
                continue        # yukseltme: eski surum
            out.write("%s\t%s\n" % (nvra(p), n))
            uyarilar.append("hedefte kurulu paket KALDIRILACAK (yeni paket yerine geciyor veya cekirdek sayisi siniri): %s" % nvra(p))
    print("cozum (%s): %d paket kurulacak/yukseltilecek, %d kurulu paket islemden cikacak" % (asama, len(kur), len(kaldir)))
    bitir(0)


# ---------------------------------------------------------------------------
# dene
# ---------------------------------------------------------------------------
def komut_dene(kok, calisma, haric_metni, depo_dizini=None):
    beklenen_kur = {s.split("\t")[2] for s in satir_oku(os.path.join(calisma, "gereken.tsv"))}
    beklenen_kaldir = set(satir_oku(os.path.join(calisma, "kaldir-tum.txt")))
    secilen_adlar = sorted({s.split("\t")[1].rsplit(".", 1)[0] for s in satir_oku(os.path.join(calisma, "secilen.tsv"))})

    def taban():
        if depo_dizini:
            b = depo_base(kok, depo_dizini)
        else:
            b = kaynak_base(haric_kumesi(haric_metni), kok)
            # Kaynak depolardan yalnizca cozulen paketler gorunsun (kurulu paketler gorunur kalir)
            q = b.sack.query().available().filter(nevra_strict=sorted(beklenen_kur))
            b.sack.add_includes(q.union(b.sack.query().installed()))
            b.sack.set_use_includes(True)
        return b

    etiket = "offline depo" if depo_dizini else "kaynak depolar (yalnizca cozulen paketler)"
    # 1) duz "yum update"
    b = taban()
    kurulu_kontrol(b, calisma)
    gorunen = {nevra(p) for p in b.sack.query().available()}
    if gorunen != beklenen_kur:
        sorunlar.append("[%s] gorunen paketler beklenenle ayni degil: eksik %s | fazla %s" % (
            etiket, ", ".join(sorted(beklenen_kur - gorunen)[:10]) or "-",
            ", ".join(sorted(gorunen - beklenen_kur)[:10]) or "-"))
        bitir(CIKIS_DOGRULAMA)
    b.upgrade_all()
    try:
        b.resolve(allow_erasing=False)
    except dnf.exceptions.DepsolveError as e:
        sorunlar.append("[%s] 'yum update' benzetimi HATA verdi:" % etiket)
        sorunlar.extend("  " + s for s in coz_hata(e))
        bitir(CIKIS_DOGRULAMA)
    kur, kaldir = islem_ozeti(b)
    if set(kaldir) != beklenen_kaldir:
        sorunlar.append("[%s] 'yum update' benzetimi beklenenden farkli paket kaldiriyor: eksik %s | fazla %s" % (
            etiket, ", ".join(sorted(beklenen_kaldir - set(kaldir))[:10]) or "-",
            ", ".join(sorted(set(kaldir) - beklenen_kaldir)[:10]) or "-"))
        bitir(CIKIS_DOGRULAMA)
    if set(kur) != beklenen_kur:
        sorunlar.append("[%s] 'yum update' benzetimi beklenenden farkli paket kuruyor: eksik %s | fazla %s" % (
            etiket, ", ".join(sorted(beklenen_kur - set(kur))[:10]) or "-",
            ", ".join(sorted(set(kur) - beklenen_kur)[:10]) or "-"))
        bitir(CIKIS_DOGRULAMA)
    print("[%s] 'yum update' benzetimi: %d paket kurulur/yukseltilir, %d paket islemden cikar; beklenenle ayni" % (etiket, len(kur), len(kaldir)))

    # 2) tek tek "yum update PAKET" (yalnizca offline depo ile; hizli)
    if depo_dizini:
        hatali = 0
        for ad in secilen_adlar:
            b = taban()
            try:
                b.upgrade(ad)
                b.resolve(allow_erasing=False)
            except (dnf.exceptions.DepsolveError, dnf.exceptions.MarkingError) as e:
                hatali += 1
                sorunlar.append("[%s] 'yum update %s' benzetimi HATA verdi:" % (etiket, ad))
                sorunlar.extend("  " + s for s in coz_hata(e)[:8])
                continue
            kur, kaldir = islem_ozeti(b)
            # Beklenen: yalnizca depodaki paketler kurulur, yalnizca tam guncellemede de cikan
            # paketler cikar ve istenen paket ya yukselir ya da (yerine baska paket gectigi icin) kaldirilir.
            yukseldi = any(p.name == ad for p in kur.values())
            yerine_gecildi = any(p.name == ad for p in kaldir.values())
            if not set(kur) <= beklenen_kur or not set(kaldir) <= beklenen_kaldir or not (yukseldi or yerine_gecildi):
                hatali += 1
                sorunlar.append("[%s] 'yum update %s' benzetimi beklenmeyen sonuc verdi (%d paket kurulur, %d paket cikar)" % (
                    etiket, ad, len(kur), len(kaldir)))
        if hatali:
            bitir(CIKIS_DOGRULAMA)
        print("[%s] tek tek 'yum update PAKET' benzetimi: %d paketin hepsi basarili" % (etiket, len(secilen_adlar)))
    bitir(0)


# ---------------------------------------------------------------------------
# ekbilgi
# ---------------------------------------------------------------------------
def komut_ekbilgi(paket_dizini, modul_cikti, duyuru_cikti, haric_metni):
    haric = haric_kumesi(haric_metni)
    ts = rpm.TransactionSet()
    ts.setVSFlags(-1)
    nevralar = set()
    nevra_tuple = set()
    for yol in sorted(glob.glob(os.path.join(paket_dizini, "*.rpm"))):
        fd = os.open(yol, os.O_RDONLY)
        try:
            h = ts.hdrFromFdno(fd)
        finally:
            os.close(fd)
        if h[rpm.RPMTAG_SOURCEPACKAGE]:
            continue
        e = str(h[rpm.RPMTAG_EPOCH] or 0)
        n, v, r, a = (h[t] for t in (rpm.RPMTAG_NAME, rpm.RPMTAG_VERSION, rpm.RPMTAG_RELEASE, rpm.RPMTAG_ARCH))
        nevralar.add("%s-%s:%s-%s.%s" % (n, e, v, r, a))
        nevra_tuple.add((n, e, v, r, a))

    base = dnf.Base()
    base.conf.read()
    base.conf.substitutions.update_from_etc("/")
    base.read_all_repos()
    for repo in list(base.repos.iter_enabled()):
        if repo.id in haric:
            repo.disable()
    base.fill_sack(load_system_repo=False)

    yeni_index = Modulemd.ModuleIndex.new()
    modul_sayisi = 0
    duyurular = {}
    for repo in sorted(base.repos.iter_enabled(), key=lambda r: r.id):
        try:
            yol = repo.get_metadata_path("modules")
        except Exception:
            yol = ""
        if yol and os.path.exists(yol):
            idx = Modulemd.ModuleIndex.new()
            ok, _hatalar = idx.update_from_string(oku(yol).decode("utf-8"), True)
            if not ok:
                raise SystemExit("modules.yaml okunamadi: %s" % yol)
            for ad in sorted(idx.get_module_names()):
                modul = idx.get_module(ad)
                eklendi = False
                for s in modul.get_all_streams():
                    if any(art in nevralar for art in s.get_rpm_artifacts()):
                        yeni_index.add_module_stream(s)
                        modul_sayisi += 1
                        eklendi = True
                if eklendi and modul.get_defaults() is not None:
                    yeni_index.add_defaults(modul.get_defaults())
        try:
            yol = repo.get_metadata_path("updateinfo")
        except Exception:
            yol = ""
        if yol and os.path.exists(yol):
            kok = ET.fromstring(oku(yol))
            for upd in kok.findall("update"):
                ilgili = False
                for p in upd.iter("package"):
                    t = (p.get("name"), p.get("epoch") or "0", p.get("version"), p.get("release"), p.get("arch"))
                    if t in nevra_tuple:
                        ilgili = True
                        break
                if not ilgili:
                    continue
                uid = upd.findtext("id")
                if uid not in duyurular:
                    duyurular[uid] = upd
                else:
                    hedef_kol = duyurular[uid].find("pkglist/collection")
                    kaynak_kol = upd.find("pkglist/collection")
                    if hedef_kol is not None and kaynak_kol is not None:
                        for p in kaynak_kol.findall("package"):
                            hedef_kol.append(p)
    with open(modul_cikti, "w") as f:
        f.write(yeni_index.dump_to_string() if modul_sayisi else "")
    kok = ET.Element("updates")
    for uid in sorted(duyurular):
        kok.append(duyurular[uid])
    ET.ElementTree(kok).write(duyuru_cikti, encoding="UTF-8", xml_declaration=True)
    print("module stream: %d | duyuru: %d" % (modul_sayisi, len(duyurular)))


def main():
    global CALISMA
    komut, arg = sys.argv[1], sys.argv[2:]
    if komut == "haric":
        komut_haric(arg[0], arg[1] if len(arg) > 1 else "")
    elif komut == "sec":
        CALISMA = arg[2]
        komut_sec(arg[0], arg[1], arg[2], arg[3], arg[4] if len(arg) > 4 else "")
    elif komut == "coz":
        CALISMA = arg[1]
        komut_coz(arg[0], arg[1], arg[2])
    elif komut == "dene":
        CALISMA = arg[1]
        komut_dene(arg[0], arg[1], arg[2], arg[3] if len(arg) > 3 else None)
    elif komut == "ekbilgi":
        komut_ekbilgi(arg[0], arg[1], arg[2], arg[3])
    else:
        raise SystemExit("bilinmeyen komut: %s" % komut)


main()
YARDIMCIEOF
    then
        echo "HATA: yardimci dosya yazilamadi: ${YARDIMCI}" >&2; exit "${EC_ORTAM}"
    fi
    if ! python3 -I -m py_compile "${YARDIMCI}" 2>> "${LOG_DOSYASI}"; then
        echo "HATA: yardimci dosya gecersiz: ${YARDIMCI}" >&2; exit "${EC_ORTAM}"
    fi
}

# ----------------------------------------------------------------------------
# Ana akis
# ----------------------------------------------------------------------------
main() {
    secenekleri_oku "$@"
    root_kontrol
    arac_kontrol
    kilit_al
    calisma_dizini_hazirla
    trap temizle EXIT
    yardimci_yaz

    bilgi "===== ${SCRIPT_ADI} surum ${SCRIPT_SURUMU} basladi | kip: $([[ ${ONIZLEME} -eq 1 ]] && echo ONIZLEME || echo INDIRME) | dizin: ${HEDEF_DIZIN} | onem: ${SEVIYE} ====="
    isletim_sistemi_kontrol
    listeyi_oku
    hedef_dizin_hazirla
    haric_depolari_bul
    depo_bilgisi_yenile
    guncellemeleri_sec
    taklit_hedef_kur
    cozumle
    on_dogrulama
    gerekenleri_bul
    dizini_karsilastir

    if [[ "${ONIZLEME}" -eq 1 ]]; then
        cik "${EC_OK}" "ONIZLEME kipi: hicbir sey indirilmedi, depo olusturulmadi. Secim: ${CALISMA_DIZINI}/secilen-guncellemeler.txt | Nedenler: ${CALISMA_DIZINI}/paket-nedenleri.txt"
    fi

    # Buradan sonra depo dizinine yazilir: once "kullanmayin" isareti konur
    kullanmayin_yaz "Depo hazirlaniyor ya da hazirlik yarida kaldi."
    dizini_tasi
    indir
    butunluk_kontrol
    ek_bilgileri_hazirla
    depo_olustur
    depo_kontrol
    son_dogrulama
    talimat_yaz
    rm -f "${HEDEF_DIZIN}/KULLANMAYIN.txt"
    cik "${EC_OK}" "Tamamlandi. Offline depo hazir ve dogrulandi: ${HEDEF_DIZIN}"
}

main "$@"
