#!/usr/bin/env bash
# =============================================================================
# uzak-calistir.sh
#
# Amac:
#   paket-kur.sh script'ini ve paket listesini uzak sunucuya kopyalar, orada
#   calistirir ve sunucudaki kayitlari bu dizindeki kayitlar/ altina geri getirir.
#   Butun adimlar yerel kayit dosyasina da yazilir.
#
# Kullanim:
#   uzak-calistir.sh -s KULLANICI@SUNUCU -l LISTE_DOSYASI [paket-kur.sh secenekleri]
#
#   -s, --sunucu   Baglanilacak sunucu (ornek: root@172.16.210.150)
#   -l, --liste    Yerel paket listesi dosyasi
#   --onizleme, --hic-yukseltme   paket-kur.sh'a aynen iletilir
#   -h, --help     Bu yardimi gosterir
#
# Kayitlar (bu script'in bulundugu dizinde):
#   kayitlar/<sunucu>/uzak-calistir-<tarih-saat>.log   yerel adim kaydi ve sunucu ciktisi
#   kayitlar/<sunucu>/<tarih-saat>/                    sunucudaki kayit dizininin kopyasi
#
# Cikis kodlari:
#   0-9  paket-kur.sh'in cikis kodu aynen dondurulur (anlamlari orada yazili)
#   20   Kullanim hatasi
#   21   Yerel arac eksik veya dosya okunamadi
#   22   Sunucuya baglanilamadi
#   23   Dosyalar sunucuya kopyalanamadi
#   24   Sunucudaki kayitlar geri getirilemedi (kurulum sonucu yine de gosterilir)
# =============================================================================

# Uzak komutlardaki degiskenler bilerek yerel tarafta acilir (yol ve dosya adlari).
# shellcheck disable=SC2029
set -uo pipefail

# ----------------------------------------------------------------------------
# Sabitler
# ----------------------------------------------------------------------------
BURASI="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
readonly BURASI
readonly KUR_SCRIPT="${BURASI}/paket-kur.sh"
readonly UZAK_DIZIN="/root/paket-kur"
readonly SCP_AYAR=(-o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=30)
readonly SSH_AYAR=("${SCP_AYAR[@]}" -x)   # -x: X11 yonlendirmesi kapali (scp bu secenegi kabul etmez)

readonly EC_KULLANIM=20
readonly EC_YEREL=21
readonly EC_BAGLANTI=22
readonly EC_KOPYA=23
readonly EC_KAYIT=24

SUNUCU=""
LISTE=""
ILETILEN=()
YEREL_LOG=""
KAYIT_DIZINI=""
UZAK_KOD=0

# ----------------------------------------------------------------------------
# Kayit fonksiyonlari
# ----------------------------------------------------------------------------
log() {
    local satir
    satir="$(date '+%Y-%m-%d %H:%M:%S') [$1] ${*:2}"
    if [[ -n "${YEREL_LOG}" ]]; then
        printf '%s\n' "${satir}" | tee -a "${YEREL_LOG}"
    else
        printf '%s\n' "${satir}"
    fi
}
bilgi()  { log "BILGI  " "$@"; }
yapildi(){ log "YAPILDI" "$@"; }
atlandi(){ log "ATLANDI" "$@"; }
hata()   { log "HATA   " "$@"; }

cik() {
    local kod="$1"; shift
    if [[ $# -gt 0 ]]; then hata "$*"; fi
    bilgi "Cikis kodu: ${kod}"
    exit "${kod}"
}

yardim() {
    sed -n '2,/^# =====/p' "$0" | sed 's/^# \{0,1\}//; /^=====/d'
}

# ----------------------------------------------------------------------------
# Secenekler ve yerel kontroller
# ----------------------------------------------------------------------------
secenekleri_oku() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -s|--sunucu)
                if [[ $# -lt 2 || -z "$2" ]]; then echo "HATA: $1 bir deger ister." >&2; exit "${EC_KULLANIM}"; fi
                SUNUCU="$2"; shift 2 ;;
            -l|--liste)
                if [[ $# -lt 2 || -z "$2" ]]; then echo "HATA: $1 bir deger ister." >&2; exit "${EC_KULLANIM}"; fi
                LISTE="$2"; shift 2 ;;
            --onizleme|--hic-yukseltme)
                ILETILEN+=("$1"); shift ;;
            -h|--help) yardim; exit 0 ;;
            *) echo "HATA: bilinmeyen secenek: $1 (yardim icin -h)" >&2; exit "${EC_KULLANIM}" ;;
        esac
    done
    if [[ -z "${SUNUCU}" || -z "${LISTE}" ]]; then
        echo "HATA: -s ve -l zorunludur. Yardim icin -h" >&2
        exit "${EC_KULLANIM}"
    fi
}

yerel_kontrol() {
    local arac
    for arac in ssh scp sha256sum tee date; do
        if ! command -v "${arac}" >/dev/null 2>&1; then
            echo "HATA: yerel arac yok: ${arac}" >&2; exit "${EC_YEREL}"
        fi
    done
    if [[ ! -r "${KUR_SCRIPT}" ]]; then
        echo "HATA: ${KUR_SCRIPT} okunamadi." >&2; exit "${EC_YEREL}"
    fi
    if [[ ! -r "${LISTE}" ]]; then
        echo "HATA: liste dosyasi okunamadi: ${LISTE}" >&2; exit "${EC_YEREL}"
    fi
}

yerel_log_hazirla() {
    local hedef_ad
    hedef_ad="${SUNUCU#*@}"
    KAYIT_DIZINI="${BURASI}/kayitlar/${hedef_ad}"
    mkdir -p "${KAYIT_DIZINI}" || { echo "HATA: ${KAYIT_DIZINI} olusturulamadi." >&2; exit "${EC_YEREL}"; }
    YEREL_LOG="${KAYIT_DIZINI}/uzak-calistir-$(date '+%Y%m%d-%H%M%S').log"
    : > "${YEREL_LOG}"
}

# ----------------------------------------------------------------------------
# Uzak islemler
# ----------------------------------------------------------------------------
baglanti_kontrol() {
    if ssh "${SSH_AYAR[@]}" "${SUNUCU}" true 2>>"${YEREL_LOG}"; then
        yapildi "Sunucuya baglanildi: ${SUNUCU}"
    else
        cik "${EC_BAGLANTI}" "Sunucuya baglanilamadi: ${SUNUCU} (anahtar ile giris gerekli)"
    fi
}

dosya_gonder() {
    # $1: yerel dosya, $2: uzak tam yol. Ayni icerik zaten varsa kopyalamaz.
    local yerel="$1" uzak="$2" yerel_ozet uzak_ozet
    yerel_ozet="$(sha256sum "${yerel}" | cut -d' ' -f1)"
    uzak_ozet="$(ssh "${SSH_AYAR[@]}" "${SUNUCU}" "sha256sum '${uzak}' 2>/dev/null | cut -d' ' -f1" 2>>"${YEREL_LOG}")"
    if [[ "${yerel_ozet}" == "${uzak_ozet}" ]]; then
        atlandi "Sunucuda ayni icerik zaten var: ${uzak}"
        return 0
    fi
    if scp -q "${SCP_AYAR[@]}" "${yerel}" "${SUNUCU}:${uzak}" 2>>"${YEREL_LOG}"; then
        yapildi "Kopyalandi: ${yerel} -> ${SUNUCU}:${uzak} (sha256 ${yerel_ozet})"
    else
        cik "${EC_KOPYA}" "Kopyalanamadi: ${yerel}"
    fi
}

dosyalari_hazirla() {
    if ssh "${SSH_AYAR[@]}" "${SUNUCU}" "install -d -m 0700 '${UZAK_DIZIN}'" 2>>"${YEREL_LOG}"; then
        bilgi "Uzak dizin hazir: ${UZAK_DIZIN}"
    else
        cik "${EC_KOPYA}" "Uzak dizin olusturulamadi: ${UZAK_DIZIN}"
    fi
    dosya_gonder "${KUR_SCRIPT}" "${UZAK_DIZIN}/paket-kur.sh"
    dosya_gonder "${LISTE}" "${UZAK_DIZIN}/$(basename "${LISTE}")"
}

uzakta_calistir() {
    local komut kod
    komut="bash '${UZAK_DIZIN}/paket-kur.sh' -l '${UZAK_DIZIN}/$(basename "${LISTE}")'"
    if [[ ${#ILETILEN[@]} -gt 0 ]]; then komut+=" ${ILETILEN[*]}"; fi
    bilgi "Sunucuda calistiriliyor: ${komut}"
    ssh "${SSH_AYAR[@]}" "${SUNUCU}" "${komut}" 2>&1 | tee -a "${YEREL_LOG}"
    kod="${PIPESTATUS[0]}"
    UZAK_KOD="${kod}"
    bilgi "paket-kur.sh cikis kodu: ${kod}"
}

kayitlari_getir() {
    local uzak_kayit
    uzak_kayit="$(grep -o 'Kayitlar: /var/log/paket-kur/[0-9-]*' "${YEREL_LOG}" | tail -n1 | cut -d' ' -f2)"
    if [[ -z "${uzak_kayit}" ]]; then
        hata "Sunucu ciktisinda kayit dizini bulunamadi; kayitlar getirilmedi."
        return 1
    fi
    if scp -q -r "${SCP_AYAR[@]}" "${SUNUCU}:${uzak_kayit}" "${KAYIT_DIZINI}/" 2>>"${YEREL_LOG}"; then
        yapildi "Sunucu kayitlari getirildi: ${KAYIT_DIZINI}/$(basename "${uzak_kayit}")"
    else
        hata "Sunucu kayitlari getirilemedi: ${uzak_kayit}"
        return 1
    fi
}

# ----------------------------------------------------------------------------
# Ana akis
# ----------------------------------------------------------------------------
main() {
    UZAK_KOD=0
    secenekleri_oku "$@"
    yerel_kontrol
    yerel_log_hazirla
    bilgi "===== uzak-calistir basladi | sunucu: ${SUNUCU} | liste: ${LISTE} | secenekler: ${ILETILEN[*]:-yok} ====="
    baglanti_kontrol
    dosyalari_hazirla
    uzakta_calistir
    if ! kayitlari_getir; then
        bilgi "Yerel kayit: ${YEREL_LOG}"
        if [[ "${UZAK_KOD}" -eq 0 ]]; then cik "${EC_KAYIT}"; fi
        cik "${UZAK_KOD}"
    fi
    bilgi "Yerel kayit: ${YEREL_LOG}"
    cik "${UZAK_KOD}"
}

main "$@"
