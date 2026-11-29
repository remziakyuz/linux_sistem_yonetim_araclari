#!/usr/bin/env bash
# =============================================================================
# paket-kur.sh
#
# Amac:
#   "yum list installed" ciktisi olan bir paket listesindeki paketleri, listede
#   yazan SURUMLERIN AYNISI ile bu sunucuya kurar.
#
# Kurallar:
#   - Yalnizca sunucuda HIC kurulu olmayan paketler kurulur.
#   - Sunucuda kurulu olan paketlere dokunulmaz, guncellenmez. Surumu listeden
#     farkli olanlar yalnizca raporlanir.
#   - Her paket tam surumuyle istenir (ad-epoch:surum-surum_eki.mimari).
#     Depodaki daha yeni surumler kurulmaz.
#   - dnf, listedeki bir paketi kurabilmek icin kurulu bir paketi yukseltmek
#     zorundaysa, buna yalnizca yukseltilen surum listedeki surumun aynisi ise
#     izin verilir. --hic-yukseltme secenegi ile bu da yasaklanir.
#   - dnf'in planladigi islemde listede olmayan bir surum, kaldirma, surum
#     dusurme veya yeniden kurma varsa script hicbir sey kurmadan durur.
#   - Depoda bulunmayan paketler (ornegin ucuncu taraf ajanlar) atlanir ve
#     raporlanir.
#   - Listedeki paketler bir module stream'e (ayni paketin farkli surum kolu,
#     ornegin php:8.2) aitse, o stream etkin degilse etkinlestirilir. Baska bir
#     stream etkinse script durur, degistirmez.
#   - Zayif bagimliliklar (onerilen ek paketler) kurulmaz.
#
# Kullanim:
#   paket-kur.sh -l LISTE_DOSYASI [--onizleme] [--hic-yukseltme] [-h]
#
#   -l, --liste DOSYA   "yum list installed" ciktisi (zorunlu)
#   --onizleme          Hicbir degisiklik yapmaz. Ne kurulacagini gosterir.
#   --hic-yukseltme     Kurulu hicbir paketin yukseltilmesine izin verme.
#   -h, --help          Bu yardimi gosterir.
#
# Kayitlar:
#   /var/log/paket-kur/<tarih-saat>/ dizinine yazilir:
#     paket-kur.log            butun adimlar
#     kurulacak.txt            kurulacak paketler (tam surum)
#     zaten-kurulu.txt         ayni surumde zaten kurulu olanlar
#     farkli-surumde-kurulu.txt  kurulu ama surumu listeden farkli (dokunulmadi)
#     depoda-yok.txt           depoda tam surumu bulunmayan (atlandi)
#     dnf-onizleme.txt         dnf islem onizlemesi
#     dnf-plan.tsv             onizlemeden cikarilan islem plani
#     dnf-kurulum.txt          gercek kurulum ciktisi
#     rpm-once.txt / rpm-sonra.txt  kurulumdan once ve sonra paket durumu
#
# Cikis kodlari:
#   0  Basarili (veya yapilacak is yok)
#   1  Kullanim hatasi (eksik veya yanlis secenek)
#   2  Ortam sorunu (root degil, arac eksik, RHEL 9 degil, script zaten calisiyor)
#   3  Liste dosyasi okunamadi veya icinde gecerli satir yok
#   4  dnf islemi cozemedi (bagimlilik hatasi, depo hatasi)
#   5  dnf'in plani kurallara uymuyor (yeni surum, kaldirma, izinsiz yukseltme)
#   6  Module stream cakismasi (baska bir stream etkin)
#   7  dnf kurulumu hata verdi
#   8  Kurulum sonrasi kontrol basarisiz (eksik paket veya beklenmeyen surum)
#   9  Basarili, ancak depoda bulunmadigi icin atlanan paketler var
# =============================================================================

set -uo pipefail

# ----------------------------------------------------------------------------
# Sabitler
# ----------------------------------------------------------------------------
readonly SCRIPT_ADI="paket-kur"
readonly LOG_KOK="/var/log/paket-kur"
readonly KILIT_DOSYASI="/run/paket-kur.lock"
readonly DNF_ORTAK_AYAR=(--setopt=install_weak_deps=False)
readonly GEREKLI_ARACLAR=(dnf rpm awk sort comm join cut flock mktemp tee date grep sed)

readonly EC_OK=0
readonly EC_KULLANIM=1
readonly EC_ORTAM=2
readonly EC_LISTE=3
readonly EC_COZUM=4
readonly EC_KURAL=5
readonly EC_MODUL=6
readonly EC_KURULUM=7
readonly EC_SONRA=8
readonly EC_ATLANAN=9

# dnf ciktisi her zaman ayni dilde ve genis satirlarla gelsin (ayristirma icin)
export LC_ALL=C
export COLUMNS=300

# ----------------------------------------------------------------------------
# Genel degiskenler (main icinde doldurulur)
# ----------------------------------------------------------------------------
LISTE=""
ONIZLEME=0
YUKSELTME_IZNI=1
CALISMA_DIZINI=""
LOG_DOSYASI=""

# ----------------------------------------------------------------------------
# Kayit fonksiyonlari
# ----------------------------------------------------------------------------
log() {
    local seviye="$1"; shift
    local satir
    satir="$(date '+%Y-%m-%d %H:%M:%S') [${seviye}] $*"
    if [[ -n "${LOG_DOSYASI}" ]]; then
        printf '%s\n' "${satir}" | tee -a "${LOG_DOSYASI}"
    else
        printf '%s\n' "${satir}"
    fi
}
bilgi()  { log "BILGI " "$@"; }
yapildi(){ log "YAPILDI" "$@"; }
atlandi(){ log "ATLANDI" "$@"; }
uyari()  { log "UYARI " "$@"; }
hata()   { log "HATA  " "$@"; }

cik() {
    local kod="$1"; shift
    if [[ $# -gt 0 ]]; then
        if [[ "${kod}" -eq 0 || "${kod}" -eq "${EC_ATLANAN}" ]]; then
            bilgi "$*"
        else
            hata "$*"
        fi
    fi
    bilgi "Cikis kodu: ${kod}"
    if [[ -n "${CALISMA_DIZINI}" ]]; then
        bilgi "Kayitlar: ${CALISMA_DIZINI}"
    fi
    exit "${kod}"
}

yardim() {
    sed -n '2,/^# =====/p' "$0" | sed 's/^# \{0,1\}//; /^=====/d'
}

# ----------------------------------------------------------------------------
# Secenekler
# ----------------------------------------------------------------------------
secenekleri_oku() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -l|--liste)
                if [[ $# -lt 2 || -z "$2" ]]; then
                    echo "HATA: $1 secenegi bir dosya adi ister." >&2
                    exit "${EC_KULLANIM}"
                fi
                LISTE="$2"; shift 2 ;;
            --onizleme)      ONIZLEME=1; shift ;;
            --hic-yukseltme) YUKSELTME_IZNI=0; shift ;;
            -h|--help)       yardim; exit "${EC_OK}" ;;
            *)
                echo "HATA: bilinmeyen secenek: $1 (yardim icin -h)" >&2
                exit "${EC_KULLANIM}" ;;
        esac
    done
    if [[ -z "${LISTE}" ]]; then
        echo "HATA: liste dosyasi verilmedi. Kullanim: $0 -l LISTE_DOSYASI [--onizleme]" >&2
        exit "${EC_KULLANIM}"
    fi
}

# ----------------------------------------------------------------------------
# Ortam kontrolleri
# ----------------------------------------------------------------------------
root_kontrol() {
    if [[ "${EUID}" -ne 0 ]]; then
        echo "HATA: script root olarak calistirilmali." >&2
        exit "${EC_ORTAM}"
    fi
}

arac_kontrol() {
    local arac eksik=()
    for arac in "${GEREKLI_ARACLAR[@]}"; do
        if ! command -v "${arac}" >/dev/null 2>&1; then
            eksik+=("${arac}")
        fi
    done
    if [[ ${#eksik[@]} -gt 0 ]]; then
        echo "HATA: gerekli araclar yok: ${eksik[*]}" >&2
        exit "${EC_ORTAM}"
    fi
}

kilit_al() {
    exec 9>"${KILIT_DOSYASI}" || { echo "HATA: kilit dosyasi acilamadi: ${KILIT_DOSYASI}" >&2; exit "${EC_ORTAM}"; }
    if ! flock -n 9; then
        echo "HATA: script zaten calisiyor (kilit: ${KILIT_DOSYASI})." >&2
        exit "${EC_ORTAM}"
    fi
}

calisma_dizini_hazirla() {
    local zaman
    zaman="$(date '+%Y%m%d-%H%M%S')"
    CALISMA_DIZINI="${LOG_KOK}/${zaman}"
    if ! install -d -m 0700 "${CALISMA_DIZINI}"; then
        echo "HATA: kayit dizini olusturulamadi: ${CALISMA_DIZINI}" >&2
        exit "${EC_ORTAM}"
    fi
    LOG_DOSYASI="${CALISMA_DIZINI}/${SCRIPT_ADI}.log"
    : > "${LOG_DOSYASI}"
}

isletim_sistemi_kontrol() {
    local surum
    if [[ ! -r /etc/redhat-release ]]; then
        cik "${EC_ORTAM}" "/etc/redhat-release okunamadi. Script yalnizca RHEL 9 icindir."
    fi
    surum="$(cat /etc/redhat-release)"
    if ! grep -q 'release 9' /etc/redhat-release; then
        cik "${EC_ORTAM}" "Bu sistem RHEL 9 degil: ${surum}"
    fi
    bilgi "Sunucu: $(hostname) | ${surum} | cekirdek $(uname -r)"
}

# ----------------------------------------------------------------------------
# Liste dosyasini ayristirma
# Cikti (istenen.tsv): ad.mimari <TAB> ad-epoch:surum-ek.mimari
# yum, uzun paket adlarinda satiri ikiye bolebilir; bu durum da birlestirilir.
# ----------------------------------------------------------------------------
listeyi_oku() {
    local cikti="${CALISMA_DIZINI}/istenen.tsv"
    if [[ ! -r "${LISTE}" ]]; then
        cik "${EC_LISTE}" "Liste dosyasi okunamadi: ${LISTE}"
    fi
    awk -v OFS='\t' '
        function yaz(ad_mimari, surum,    ad, mimari) {
            if (ad_mimari !~ /^[^ ]+\.[A-Za-z0-9_]+$/) return
            mimari = ad_mimari; sub(/.*\./, "", mimari)
            ad = ad_mimari;     sub(/\.[^.]*$/, "", ad)
            if (surum !~ /:/) surum = "0:" surum
            print ad_mimari, ad "-" surum "." mimari
        }
        /^(Installed Packages|Available Packages|Updating Subscription|Last metadata)/ { bekleyen = ""; next }
        NF == 0 { next }
        bekleyen != "" && NF == 2 && $2 ~ /^@/ { yaz(bekleyen, $1); bekleyen = ""; next }
        NF == 1 && $1 ~ /\./ { bekleyen = $1; next }
        NF == 3 && $3 ~ /^@/ { yaz($1, $2); bekleyen = ""; next }
        { bekleyen = "" }
    ' "${LISTE}" | sort -u > "${cikti}"
    if [[ ! -s "${cikti}" ]]; then
        cik "${EC_LISTE}" "Liste dosyasinda gecerli paket satiri bulunamadi: ${LISTE}"
    fi
    bilgi "Liste: ${LISTE} | gecerli paket satiri: $(wc -l < "${cikti}")"
}

# ----------------------------------------------------------------------------
# Kurulu paketler ile karsilastirma
# ----------------------------------------------------------------------------
rpm_durumu_yaz() {
    # ad.mimari <TAB> ad-epoch:surum-ek.mimari
    rpm -qa --qf '%{NAME}.%{ARCH}\t%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n' \
        | grep -v '^gpg-pubkey\.' | sort -u > "$1"
}

karsilastir() {
    local d="${CALISMA_DIZINI}"
    rpm_durumu_yaz "${d}/rpm-once.txt"
    cut -f2 "${d}/rpm-once.txt" | sort -u > "${d}/kurulu.nevra"
    cut -f1 "${d}/rpm-once.txt" | sort -u > "${d}/kurulu.ad"
    cut -f2 "${d}/istenen.tsv"  | sort -u > "${d}/istenen.nevra"

    # 1) Ayni surumu zaten kurulu olanlar
    comm -12 "${d}/istenen.nevra" "${d}/kurulu.nevra" > "${d}/zaten-kurulu.txt"

    # 2) Tam surumu kurulu olmayanlar -> adi kurulu mu?
    comm -23 "${d}/istenen.nevra" "${d}/kurulu.nevra" > "${d}/eksik.nevra"
    awk -F'\t' 'NR==FNR { eksik[$1]=1; next } ($2 in eksik) { print $1 "\t" $2 }' \
        "${d}/eksik.nevra" "${d}/istenen.tsv" | sort -t$'\t' -k1,1 > "${d}/eksik.tsv"

    join -t$'\t' "${d}/eksik.tsv" "${d}/kurulu.ad" -o 1.2 2>/dev/null | sort -u > "${d}/farkli-surumde-kurulu.nevra" || true
    # Raporu "liste surumu | kurulu surum" biciminde yaz
    awk -F'\t' 'NR==FNR { kurulu[$1] = (kurulu[$1] ? kurulu[$1] " " : "") $2; next }
                { print $2 "  (sunucuda: " kurulu[$1] ")" }' \
        "${d}/rpm-once.txt" <(join -t$'\t' "${d}/eksik.tsv" "${d}/kurulu.ad") \
        > "${d}/farkli-surumde-kurulu.txt" 2>/dev/null || true

    join -t$'\t' -v1 "${d}/eksik.tsv" "${d}/kurulu.ad" | cut -f2 | sort -u > "${d}/kurulacak-aday.nevra"

    bilgi "Ayni surumde zaten kurulu: $(wc -l < "${d}/zaten-kurulu.txt") paket (atlandi)"
    bilgi "Kurulu ama surumu listeden farkli: $(wc -l < "${d}/farkli-surumde-kurulu.nevra") paket (dokunulmadi, rapor: farkli-surumde-kurulu.txt)"
    bilgi "Sunucuda hic kurulu olmayan: $(wc -l < "${d}/kurulacak-aday.nevra") paket"
}

# ----------------------------------------------------------------------------
# Module stream islemleri
# Listede ".module+" iceren paketlerin hangi stream'e ait oldugu dnf'e sorulur.
# Etkin stream bilgisi /etc/dnf/modules.d/<ad>.module dosyasindan okunur.
# ----------------------------------------------------------------------------
modul_ihtiyaci_bul() {
    local d="${CALISMA_DIZINI}"
    : > "${d}/moduller.txt"
    if ! grep -q '\.module+' "${d}/kurulacak-aday.nevra"; then
        bilgi "Kurulacak paketler arasinda module stream paketi yok."
        return 0
    fi
    # Her modul paketi icin modul:stream bilgisini al (tek dnf cagrisi)
    local paketler=()
    mapfile -t paketler < <(grep '\.module+' "${d}/kurulacak-aday.nevra")
    dnf -q module provides "${paketler[@]}" 2>>"${LOG_DOSYASI}" \
        | awk '/^Module[ ]*:/ { split($3, p, ":"); print p[1] ":" p[2] }' \
        | sort -u > "${d}/moduller.txt"
    if [[ ! -s "${d}/moduller.txt" ]]; then
        cik "${EC_COZUM}" "Module paketlerinin hangi stream'e ait oldugu bulunamadi (dnf module provides)."
    fi
    bilgi "Gereken module stream(ler): $(tr '\n' ' ' < "${d}/moduller.txt")"
}

modul_etkin_stream() {
    # $1: modul adi. Etkin stream'i yazar, yoksa bos doner.
    local dosya="/etc/dnf/modules.d/$1.module"
    if [[ -r "${dosya}" ]] && grep -q '^state=enabled' "${dosya}"; then
        sed -n 's/^stream=//p' "${dosya}" | head -n1
    fi
}

modulleri_etkinlestir() {
    local satir ad stream etkin
    while IFS= read -r satir; do
        [[ -z "${satir}" ]] && continue
        ad="${satir%%:*}"; stream="${satir#*:}"
        etkin="$(modul_etkin_stream "${ad}")"
        if [[ "${etkin}" == "${stream}" ]]; then
            atlandi "Module stream ${ad}:${stream} zaten etkin."
            continue
        fi
        if [[ -n "${etkin}" ]]; then
            cik "${EC_MODUL}" "Module ${ad} icin baska bir stream etkin (${etkin}). Liste ${stream} istiyor. Degistirilmedi."
        fi
        if [[ "${ONIZLEME}" -eq 1 ]]; then
            bilgi "ONIZLEME: module stream ${ad}:${stream} etkinlestirilecekti (yapilmadi)."
            continue
        fi
        if dnf -y module enable "${ad}:${stream}" >> "${LOG_DOSYASI}" 2>&1; then
            yapildi "Module stream ${ad}:${stream} etkinlestirildi."
        else
            cik "${EC_MODUL}" "Module stream ${ad}:${stream} etkinlestirilemedi."
        fi
    done < "${CALISMA_DIZINI}/moduller.txt"
}

# Onizleme kipinde stream etkinlestirilmedigi icin, module paketlerini gorebilmek
# amaciyla dnf'e gecici olarak modul filtresini kapatma ayari verilir.
dnf_ek_ayar() {
    if [[ "${ONIZLEME}" -eq 1 && -s "${CALISMA_DIZINI}/moduller.txt" ]]; then
        printf '%s\n' '--setopt=*.module_hotfixes=1'
    fi
}

# ----------------------------------------------------------------------------
# Depoda tam surum var mi?
# ----------------------------------------------------------------------------
depo_kontrol() {
    local d="${CALISMA_DIZINI}"
    local ek=()
    mapfile -t ek < <(dnf_ek_ayar)
    if [[ ! -s "${d}/kurulacak-aday.nevra" ]]; then
        : > "${d}/kurulacak.txt"; : > "${d}/depoda-yok.txt"
        return 0
    fi
    local paketler=()
    mapfile -t paketler < "${d}/kurulacak-aday.nevra"
    if ! dnf -q repoquery --available "${ek[@]}" \
            --qf '%{name}-%{epoch}:%{version}-%{release}.%{arch}' \
            "${paketler[@]}" 2>>"${LOG_DOSYASI}" | sort -u > "${d}/depoda-var.nevra"; then
        cik "${EC_COZUM}" "dnf repoquery calismadi. Depo erisimini kontrol edin."
    fi
    comm -12 "${d}/kurulacak-aday.nevra" "${d}/depoda-var.nevra" > "${d}/kurulacak.txt"
    comm -23 "${d}/kurulacak-aday.nevra" "${d}/depoda-var.nevra" > "${d}/depoda-yok.txt"
    bilgi "Depoda tam surumu bulunan (kurulacak): $(wc -l < "${d}/kurulacak.txt") paket"
    if [[ -s "${d}/depoda-yok.txt" ]]; then
        uyari "Depoda tam surumu bulunmayan $(wc -l < "${d}/depoda-yok.txt") paket ATLANACAK:"
        while IFS= read -r satir; do uyari "  depoda yok: ${satir}"; done < "${d}/depoda-yok.txt"
    fi
}

# ----------------------------------------------------------------------------
# dnf onizlemesi ve plan denetimi
# Cikti (dnf-plan.tsv): bolum <TAB> ad-epoch:surum-ek.mimari
# ----------------------------------------------------------------------------
dnf_onizle() {
    local d="${CALISMA_DIZINI}"
    local ek=()
    mapfile -t ek < <(dnf_ek_ayar)
    # --assumeno: dnf islemi cozer, gosterir ve "hayir" diyerek cikar. Degisiklik yapmaz.
    local paketler=()
    mapfile -t paketler < "${d}/kurulacak.txt"
    dnf install --assumeno "${DNF_ORTAK_AYAR[@]}" "${ek[@]}" "${paketler[@]}" \
        > "${d}/dnf-onizleme.txt" 2>&1 || true

    if grep -qE '^(Error|Problem)' "${d}/dnf-onizleme.txt"; then
        grep -E -A15 '^(Error|Problem)' "${d}/dnf-onizleme.txt" | tee -a "${LOG_DOSYASI}"
        cik "${EC_COZUM}" "dnf islemi cozemedi. Ayrinti: dnf-onizleme.txt"
    fi
    if grep -q '^Nothing to do' "${d}/dnf-onizleme.txt"; then
        : > "${d}/dnf-plan.tsv"
        return 0
    fi
    if ! grep -q '^Transaction Summary' "${d}/dnf-onizleme.txt"; then
        cik "${EC_COZUM}" "dnf onizleme ciktisi beklenen bicimde degil. Ayrinti: dnf-onizleme.txt"
    fi

    awk -v OFS='\t' '
        /^Transaction Summary/ { bolum = ""; next }
        /^[A-Z][A-Za-z ]*:$/   { bolum = $0; sub(/:$/, "", bolum); bekleyen = ""; next }
        bolum == "" || !/^ / || /^=+$/ { next }
        {
            satir = $0
            if (bekleyen != "") { satir = bekleyen " " satir; bekleyen = "" }
            n = split(satir, f, " ")
            if (n == 1) { bekleyen = f[1]; next }
            if (f[1] == "replacing") { print bolum, "REPLACING " f[2] " " f[3]; next }
            if (n < 4) { print bolum, "BILINMEYEN " satir; next }
            surum = f[3]; if (surum !~ /:/) surum = "0:" surum
            print bolum, f[1] "-" surum "." f[2]
        }
    ' "${d}/dnf-onizleme.txt" > "${d}/dnf-plan.tsv"
}

plan_denetle() {
    local d="${CALISMA_DIZINI}"
    local ihlal="${d}/kural-ihlali.txt"
    awk -F'\t' -v izin="${YUKSELTME_IZNI}" '
        NR==FNR { istenen[$1]=1; next }
        {
            b = $1; p = $2
            if (p ~ /^(REPLACING|BILINMEYEN) /)                        { print b ": " p " (izin verilmeyen islem)"; next }
            if (b ~ /^Installing( dependencies| weak dependencies)?$/) {
                if (!(p in istenen)) print b ": " p " (listede bu surum yok)"
                next
            }
            if (b == "Upgrading") {
                if (izin != 1)          { print b ": " p " (yukseltmeye izin verilmedi)"; next }
                if (!(p in istenen))    { print b ": " p " (listede bu surum yok)" }
                next
            }
            print b ": " p " (izin verilmeyen islem)"
        }
    ' "${d}/istenen.nevra" "${d}/dnf-plan.tsv" > "${ihlal}"

    local kur yuk
    kur="$(grep -cE '^Installing' "${d}/dnf-plan.tsv" || true)"
    yuk="$(grep -c '^Upgrading' "${d}/dnf-plan.tsv" || true)"
    bilgi "dnf plani: ${kur} paket kurulacak, ${yuk} kurulu paket listedeki surume yukseltilecek."
    if [[ "${yuk}" -gt 0 ]]; then
        grep '^Upgrading' "${d}/dnf-plan.tsv" | cut -f2 | while IFS= read -r p; do
            bilgi "  listedeki surume yukseltilecek: ${p}"
        done
    fi
    if [[ -s "${ihlal}" ]]; then
        while IFS= read -r satir; do hata "  ${satir}"; done < "${ihlal}"
        cik "${EC_KURAL}" "dnf plani kurallara uymuyor, hicbir sey kurulmadi. Ayrinti: kural-ihlali.txt"
    fi
    yapildi "dnf plani denetlendi: butun paketler listedeki surumde."
}

# ----------------------------------------------------------------------------
# Kurulum ve sonrasi kontrol
# ----------------------------------------------------------------------------
kur() {
    local d="${CALISMA_DIZINI}"
    bilgi "Kurulum basliyor ($(wc -l < "${d}/kurulacak.txt") paket)..."
    local paketler=()
    mapfile -t paketler < "${d}/kurulacak.txt"
    if dnf install -y "${DNF_ORTAK_AYAR[@]}" "${paketler[@]}" > "${d}/dnf-kurulum.txt" 2>&1; then
        yapildi "dnf kurulumu tamamlandi. Ayrinti: dnf-kurulum.txt"
    else
        tail -n 30 "${d}/dnf-kurulum.txt" | tee -a "${LOG_DOSYASI}"
        cik "${EC_KURULUM}" "dnf kurulumu hata verdi. Ayrinti: dnf-kurulum.txt"
    fi
}

sonra_kontrol() {
    local d="${CALISMA_DIZINI}"
    local sorun=0 p
    rpm_durumu_yaz "${d}/rpm-sonra.txt"
    cut -f2 "${d}/rpm-sonra.txt" | sort -u > "${d}/sonra.nevra"

    # Kurulmasi gereken her paket tam surumuyle kurulu mu?
    comm -23 "${d}/kurulacak.txt" "${d}/sonra.nevra" > "${d}/kurulamayan.txt"
    if [[ -s "${d}/kurulamayan.txt" ]]; then
        while IFS= read -r p; do hata "  kurulu degil: ${p}"; done < "${d}/kurulamayan.txt"
        sorun=1
    fi

    # Yeni gelen veya surumu degisen her paket listedeki surumde mi?
    comm -13 "${d}/kurulu.nevra" "${d}/sonra.nevra" > "${d}/yeni-gelen.txt"
    comm -23 "${d}/yeni-gelen.txt" "${d}/istenen.nevra" > "${d}/beklenmeyen.txt"
    if [[ -s "${d}/beklenmeyen.txt" ]]; then
        while IFS= read -r p; do hata "  listede olmayan surum kuruldu: ${p}"; done < "${d}/beklenmeyen.txt"
        sorun=1
    fi

    if [[ "${sorun}" -ne 0 ]]; then
        cik "${EC_SONRA}" "Kurulum sonrasi kontrol basarisiz."
    fi
    yapildi "Kurulum sonrasi kontrol: $(wc -l < "${d}/yeni-gelen.txt") paket listedeki surumde kuruldu/yukseltildi, listede olmayan surum yok."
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

    bilgi "===== ${SCRIPT_ADI} basladi | kip: $([[ ${ONIZLEME} -eq 1 ]] && echo ONIZLEME || echo KURULUM) | kurulu paket yukseltme izni: $([[ ${YUKSELTME_IZNI} -eq 1 ]] && echo 'yalnizca liste surumune' || echo yok) ====="
    isletim_sistemi_kontrol
    cp -p "${LISTE}" "${CALISMA_DIZINI}/liste-kopyasi.txt"
    listeyi_oku
    karsilastir

    if [[ ! -s "${CALISMA_DIZINI}/kurulacak-aday.nevra" ]]; then
        cik "${EC_OK}" "Kurulacak paket yok. Listedeki butun paketler sunucuda kurulu (bazilari farkli surumde olabilir)."
    fi

    modul_ihtiyaci_bul
    modulleri_etkinlestir
    depo_kontrol

    if [[ ! -s "${CALISMA_DIZINI}/kurulacak.txt" ]]; then
        cik "${EC_ATLANAN}" "Depoda bulunan kurulacak paket yok. Atlananlar: depoda-yok.txt"
    fi

    dnf_onizle
    plan_denetle

    if [[ "${ONIZLEME}" -eq 1 ]]; then
        bilgi "ONIZLEME kipi: hicbir degisiklik yapilmadi."
    else
        kur
        sonra_kontrol
    fi

    if [[ -s "${CALISMA_DIZINI}/depoda-yok.txt" ]]; then
        cik "${EC_ATLANAN}" "Tamamlandi. Depoda bulunmayan $(wc -l < "${CALISMA_DIZINI}/depoda-yok.txt") paket atlandi (depoda-yok.txt)."
    fi
    cik "${EC_OK}" "Tamamlandi."
}

main "$@"
