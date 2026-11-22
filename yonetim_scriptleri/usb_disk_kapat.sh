#!/usr/bin/env bash
# ==============================================================================
# usb_disk_kapat.sh - Bir USB diski guvenli bicimde serbest birakir ve gucunu
# keser. Yazilma tarihi: 22.11.2026
#
# "Serbest birakmak": diski kullanan her katmani en usttekinden baslayarak
# kapatmak. Script diskin uzerindeki katmanlari lsblk ile okur ve sirayla
# sunlari yapar:
#   1. Bagli dosya sistemlerini cikarir (umount).
#   2. Takas alanini (swap) kapatir (swapoff).
#   3. ZFS havuzunu disari aktarir (zpool export).
#   4. LVM birim grubunu (VG) kapatir (vgchange -an). --vgexport verilirse
#      ayrica disari aktarir (vgexport).
#   5. LUKS sifreli bolumu kapatir (cryptsetup close).
#   6. mdadm RAID dizisini durdurur (mdadm --stop).
# Katmanlar ic ice olabilir (ornegin LUKS uzerinde LVM). Script once en ustteki
# katmani, sonra altindakini kapatir.
# Sonunda diskte hicbir sey kalmadigini tekrar kontrol eder ve gucu keser:
#   - Varsayilan yol: udisksctl power-off. Once bekleyen yazmalari diske
#     gonderir, sonra USB aygitini sistemden cikarir ve USB portunun gucunu
#     keser.
#   - --sysfs verilirse ya da udisks calismiyorsa: sdparm ile diske "onbellegi
#     bosalt" ve "dur" komutlari gonderilir, sonra USB aygiti sysfs uzerinden
#     sistemden cikarilir (udisks'in yaptigi isin aynisi).
#
# Her adimdan once durum kontrol edilir; zaten yapilmis adim atlanir.
# Bir adim basarisiz olursa script durur ve gucu kesmez. O ana kadar yapilan
# isler (ornegin cikarilan dosya sistemleri) geri alinmaz; ekranda ve logda
# hangi adimin yapildigi yazar.
#
# Script su durumlarda hicbir sey yapmadan durur (guvenlik):
#   - Disk USB disk degilse ya da bolum verildiyse (/dev/sdb1 gibi).
#   - Diskte /, /boot, /usr, /var, /home gibi sistem dizinleri bagliysa.
#   - LVM grubu, RAID dizisi ya da ZFS havuzu baska bir diske de yayiliyorsa
#     (kapatmak o diski de etkiler).
#   - Bagli bir dizinin altinda baska bir diskin dosya sistemi bagliysa.
#   - Script'in tanimadigi bir katman varsa (ornegin multipath).
#   - Ayni USB kutusunda baska bir aygit varsa ve o aygit kullaniliyorsa
#     (cift yuvali kutu, kart okuyucu). Gucu kesmek o aygiti de kapatir.
#     --guc-kesme ile yalnizca serbest birakma yapilabilir. O aygit
#     kullanilmiyorsa (ornegin Zalman kutularindaki bos "Virtual CD" surucusu
#     sr0) yalnizca uyari verilir ve devam edilir.
#
# Kullanim:
#   sudo ./usb_disk_kapat.sh [komut] [secenekler] DISK
#
# Komutlar:
#   durum   Hicbir seyi degistirmez; yapilacaklari listeler (komut verilmezse bu).
#   kapat   Yapilacaklari listeler, onay ister, sonra uygular.
#
# Secenekler:
#   --evet        (kapat) Onay sormaz. Script terminalden calismiyorsa gereklidir.
#   --vgexport    (kapat) LVM grubunu kapattiktan sonra disari da aktarir.
#                 Disk baska makineye takilacaksa kullanilir. Geri almak icin:
#                 vgimport <vg_adi>
#   --guc-kesme   (kapat) Yalnizca serbest birakir, gucu kesmez.
#   --sysfs       (kapat) Gucu udisksctl yerine sdparm + sysfs ile keser.
#   -h, --help    Bu yardimi gosterir.
#   DISK          /dev/sdb gibi, diskin kendisi. Zorunludur.
#
# Ornekler:
#   sudo ./usb_disk_kapat.sh /dev/sdb
#   sudo ./usb_disk_kapat.sh kapat /dev/sdb
#   sudo ./usb_disk_kapat.sh kapat --vgexport --evet /dev/sdb
#
# Tekrar calistirma: --force secenegi yoktur, cunku tekrar yapilacak bir is
# kalmaz. Gucu kesilmis disk sistemde gorunmez; script bunu soyler ve 3 ile
# cikar. Diski yeniden acmak icin kabloyu cikarip takin.
#
# Cikis kodlari:
#   0  Basarili. durum: disk guvenle kapatilabilir. kapat: her adim yapildi ya
#      da zaten yapilmis oldugu icin atlandi.
#   1  Kullanim hatasi (bilinmeyen komut ya da secenek, disk verilmedi, onay
#      verilmedi).
#   2  On kosul yok (root degil, gerekli arac kurulu degil).
#   3  Disk sistemde yok (cikarilmis ya da gucu zaten kesilmis).
#   4  Bir adim basarisiz oldu; guc kesilmedi.
#   5  Guvenlik icin durduruldu (yukaridaki liste ya da script zaten calisiyor).
#
# Log dosyasi: /var/log/usb_disk_kapat.log
#
# Yalnizca deneme icin: USB_DISK_KAPAT_TEST_LOOP=1 ortam degiskeni verilirse
# /dev/loopN aygitlari da kabul edilir ve guc kesme adimi yapilmaz. Gercek
# kullanimda bu degisken verilmez.
# ==============================================================================
set -uo pipefail

# ------------------------------------------------------------------ sabitler ---
readonly SCRIPT_ADI="usb_disk_kapat.sh"
readonly LOG_DOSYASI="/var/log/usb_disk_kapat.log"
readonly KILIT_DOSYASI="/run/usb_disk_kapat.lock"
readonly GEREKLI_ARACLAR="lsblk jq findmnt mountpoint umount swapon swapoff flock sync"
readonly SISTEM_DIZINLERI="/ /boot /boot/efi /efi /usr /var /home /opt /srv /etc"
readonly KAPANMA_BEKLEME_SN=15
readonly AYRAC=$'\x1f'

readonly CIKIS_TAMAM=0
readonly CIKIS_KULLANIM=1
readonly CIKIS_ONKOSUL=2
readonly CIKIS_DISK_YOK=3
readonly CIKIS_ADIM_HATASI=4
readonly CIKIS_GUVENLIK=5

# Calisma sirasinda dolan degiskenler
KOMUT="durum"
SECENEK_EVET=0
SECENEK_VGEXPORT=0
SECENEK_GUC_KESME=0
SECENEK_SYSFS=0
TEST_LOOP=0
DISK=""
DISK_ADI=""
SORUN_SAYISI=0
ENGEL_SAYISI=0
YAPILACAK_SAYISI=0
# Diskin uzerindeki katmanlar, en ustteki once (lsblk agacinin tersten sirasi)
D_YOL=()
D_TUR=()
D_FS=()
D_ETIKET=()
declare -A PLANDA=()   # plan icinde yazilmis isler, ayni is iki kez yazilmasin

# --------------------------------------------------------- cikti ve kayit ---
zaman()     { date '+%H:%M:%S'; }
adim()      { printf '\n%s === %s ===\n' "$(zaman)" "$*"; }
bilgi()     { printf '%s   %s\n' "$(zaman)" "$*"; }
yapildi()   { printf '%s   YAPILDI: %s\n' "$(zaman)" "$*"; }
atlandi()   { printf '%s   ATLANDI: %s\n' "$(zaman)" "$*"; }
yapilacak() {
  if [[ -n ${PLANDA[$*]:-} ]]; then
    return 0
  fi
  PLANDA[$*]=1
  printf '%s   YAPILACAK: %s\n' "$(zaman)" "$*"
  YAPILACAK_SAYISI=$((YAPILACAK_SAYISI + 1))
}
uyari()     { printf '%s   UYARI: %s\n' "$(zaman)" "$*"; }
sorun()     { printf '%s   SORUN: %s\n' "$(zaman)" "$*"; SORUN_SAYISI=$((SORUN_SAYISI + 1)); }
engel()     { printf '%s   ENGEL: %s\n' "$(zaman)" "$*"; ENGEL_SAYISI=$((ENGEL_SAYISI + 1)); }
olumcul()   { printf '%s HATA: %s\n' "$(zaman)" "$1" >&2; exit "$2"; }

calistir() {
  printf '%s   CALISTIRILIYOR: %s\n' "$(zaman)" "$*"
  # 9 numarali dosya tanimlayicisi kilit dosyasidir; alt komutlara gecmesin
  # (LVM komutlari bunu gorunce uyari verir).
  "$@" 9>&-
}

yardim_goster() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

arac_var() {
  command -v "$1" >/dev/null 2>&1
}

# Bas ve sondaki bosluklari siler.
kirp() {
  local s=$1
  s=${s#"${s%%[![:space:]]*}"}
  s=${s%"${s##*[![:space:]]}"}
  printf '%s' "$s"
}

# ----------------------------------------------------------- on kontroller ---
secenekleri_oku() {
  local arg
  for arg in "$@"; do
    case "$arg" in
      durum|kapat) KOMUT=$arg ;;
      --evet) SECENEK_EVET=1 ;;
      --vgexport) SECENEK_VGEXPORT=1 ;;
      --guc-kesme) SECENEK_GUC_KESME=1 ;;
      --sysfs) SECENEK_SYSFS=1 ;;
      -h|--help) yardim_goster; exit "$CIKIS_TAMAM" ;;
      /dev/*)
        if [[ -n $DISK ]]; then
          olumcul "Yalnizca bir disk verilebilir ($DISK ve $arg verildi)." "$CIKIS_KULLANIM"
        fi
        DISK=$arg
        ;;
      *) olumcul "Bilinmeyen komut ya da secenek: $arg (yardim icin --help)" "$CIKIS_KULLANIM" ;;
    esac
  done
  if [[ -z $DISK ]]; then
    olumcul "Disk verilmedi. Ornek: sudo $0 kapat /dev/sdb (yardim icin --help)" "$CIKIS_KULLANIM"
  fi
  if [[ $KOMUT != kapat ]] && (( SECENEK_EVET + SECENEK_VGEXPORT + SECENEK_GUC_KESME + SECENEK_SYSFS > 0 )); then
    olumcul "--evet, --vgexport, --guc-kesme ve --sysfs yalnizca 'kapat' komutuyla kullanilir." "$CIKIS_KULLANIM"
  fi
  if (( SECENEK_GUC_KESME == 1 && SECENEK_SYSFS == 1 )); then
    olumcul "--guc-kesme ile --sysfs birlikte kullanilmaz (--sysfs gucu kesme yolunu secer)." "$CIKIS_KULLANIM"
  fi
  if [[ ${USB_DISK_KAPAT_TEST_LOOP:-0} == 1 ]]; then
    TEST_LOOP=1
  fi
}

onkosullari_kontrol_et() {
  local arac eksik=""
  if [[ $(id -u) != 0 ]]; then
    olumcul "Root olarak calistirin: sudo $0 $*" "$CIKIS_ONKOSUL"
  fi
  for arac in $GEREKLI_ARACLAR; do
    if ! arac_var "$arac"; then
      eksik="$eksik $arac"
    fi
  done
  if [[ -n $eksik ]]; then
    olumcul "Gerekli araclar kurulu degil:$eksik" "$CIKIS_ONKOSUL"
  fi
}

kilit_al() {
  exec 9>"$KILIT_DOSYASI" || olumcul "Kilit dosyasi acilamadi: $KILIT_DOSYASI" "$CIKIS_ONKOSUL"
  if ! flock -n 9; then
    olumcul "Script zaten calisiyor (kilit: $KILIT_DOSYASI)." "$CIKIS_GUVENLIK"
  fi
}

kayit_baslat() {
  if ! touch "$LOG_DOSYASI" 2>/dev/null; then
    uyari "Log dosyasina yazilamiyor: $LOG_DOSYASI. Yalnizca ekrana yazilacak."
    return 0
  fi
  chmod 0640 "$LOG_DOSYASI"
  exec > >(tee -a "$LOG_DOSYASI") 2>&1
  printf '\n######## %s %s %s ########\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$SCRIPT_ADI" "$*"
}

# Verilen aygitin bir USB disk (ya da deneme modunda loop) oldugunu dogrular.
diski_dogrula() {
  local tur tran
  if [[ ! -e $DISK ]]; then
    bilgi "$DISK sistemde yok. Disk cikarilmis ya da gucu zaten kesilmis olabilir."
    exit "$CIKIS_DISK_YOK"
  fi
  if [[ ! -b $DISK ]]; then
    olumcul "$DISK bir blok aygiti degil." "$CIKIS_GUVENLIK"
  fi
  DISK=$(readlink -f "$DISK")
  DISK_ADI=${DISK##*/}
  tur=$(lsblk -dno TYPE "$DISK" 2>/dev/null)
  tran=$(lsblk -dno TRAN "$DISK" 2>/dev/null)
  tur=$(kirp "$tur")
  tran=$(kirp "$tran")
  if (( TEST_LOOP == 1 )) && [[ $tur == loop ]]; then
    uyari "Deneme modu (USB_DISK_KAPAT_TEST_LOOP=1): $DISK loop aygiti, guc kesilmeyecek."
    SECENEK_GUC_KESME=1
    return 0
  fi
  if [[ $tur != disk || $tran != usb ]]; then
    olumcul "$DISK bir USB disk degil (TYPE=$tur, TRAN=$tran). Bolum degil, diskin kendisini verin (/dev/sdb gibi)." "$CIKIS_GUVENLIK"
  fi
}

# --------------------------------------------------------- bilgi toplama ---
# Diskin uzerindeki katmanlari en ustteki once olacak sekilde D_* dizilerine
# yazar. Ayni katman birden fazla alt katmana dayaniyorsa (iki bolume yayilan
# LV gibi) birden fazla kez gelebilir; her adim islemden once guncel durumu
# kontrol ettigi icin bu sorun olmaz.
katmanlari_oku() {
  local json satir yol tur fs etiket
  # NAME sutunu olmazsa lsblk agac yerine duz liste verir; sira bozulur.
  if ! json=$(lsblk -J -p -o NAME,PATH,TYPE,FSTYPE,LABEL "$DISK" 2>&1); then
    olumcul "lsblk $DISK okunamadi: $json" "$CIKIS_ADIM_HATASI"
  fi
  D_YOL=(); D_TUR=(); D_FS=(); D_ETIKET=()
  while IFS= read -r satir; do
    IFS=$AYRAC read -r yol tur fs etiket <<<"$satir"
    D_YOL+=("$yol"); D_TUR+=("$tur"); D_FS+=("$fs"); D_ETIKET+=("$etiket")
  done < <(jq -r --arg ayrac "$AYRAC" '
      def ters_sira: ((.children // []) | map(ters_sira) | add // [])
                     + [[.path, .type, (.fstype // ""), (.label // "")]];
      .blockdevices[] | ters_sira[] | map(tostring) | join($ayrac)' <<<"$json")
  if (( ${#D_YOL[@]} == 0 )); then
    olumcul "$DISK icin lsblk bos cikti verdi." "$CIKIS_ADIM_HATASI"
  fi
}

# Bir aygitin dayandigi en alttaki diskleri (disk ya da loop) yazar.
alt_diskler() {
  lsblk -s -nlp -o PATH,TYPE "$1" 2>/dev/null | awk '$2 == "disk" || $2 == "loop" { print $1 }' | sort -u
}

# Verilen aygitlarin hepsi bu diske mi dayaniyor? Disari tasan ilkini yazar.
hepsi_bu_diskte() {
  local aygit d
  for aygit in "$@"; do
    while IFS= read -r d; do
      if [[ -n $d && $d != "$DISK" ]]; then
        printf '%s (%s uzerinde)' "$aygit" "$d"
        return 1
      fi
    done < <(alt_diskler "$aygit")
  done
  return 0
}

# Bir aygitin bagli oldugu dizinler, en derindeki once.
bagli_dizinler() {
  findmnt -n -l -o TARGET -S "$1" 2>/dev/null | awk '{ print length($0) "\t" $0 }' | sort -rn | cut -f2-
}

vg_adi() {
  local vg
  vg=$(pvs --noheadings -o vg_name "$1" 2>/dev/null)
  kirp "$vg"
}

# VG'de etkin (acik) LV var mi? lv_attr'in 5. harfi 'a' ise etkin.
vg_etkin_mi() {
  lvs --noheadings -o lv_attr "$1" 2>/dev/null | awk 'substr($1, 5, 1) == "a" { bulundu = 1 } END { exit !bulundu }'
}

# VG disari aktarilmis mi? vg_attr'in 3. harfi 'x' ise aktarilmis.
vg_aktarilmis_mi() {
  vgs --noheadings -o vg_attr "$1" 2>/dev/null | awk 'substr($1, 3, 1) == "x" { bulundu = 1 } END { exit !bulundu }'
}

zfs_havuzu_acik_mi() {
  arac_var zpool && zpool list -H -o name "$1" >/dev/null 2>&1
}

swap_acik_mi() {
  local ad hedef
  hedef=$(readlink -f "$1")
  while IFS= read -r ad; do
    if [[ $(readlink -f "$ad") == "$hedef" ]]; then
      return 0
    fi
  done < <(swapon --show=NAME --noheadings --raw 2>/dev/null)
  return 1
}

md_calisiyor_mu() {
  local ad
  ad=$(basename "$(readlink -f "$1")")
  [[ -e /sys/block/$ad/md ]]
}

# Device-mapper aygitini acik tutan program sayisi (bilinmiyorsa bos).
dm_acik_sayisi() {
  local n
  if ! arac_var dmsetup; then
    return 0
  fi
  n=$(dmsetup info -c --noheadings -o open "$1" 2>/dev/null)
  kirp "$n"
}

# Bir dm aygitinin ustunde baska katman var mi (/sys/block/dm-N/holders).
ustunde_katman_var_mi() {
  local ad
  ad=$(basename "$(readlink -f "$1")")
  compgen -G "/sys/block/$ad/holders/*" >/dev/null
}

# Diskin bagli oldugu USB aygit dizini (/sys/devices/.../usb2/2-1 gibi).
usb_dizini() {
  local p
  p=$(readlink -f "/sys/block/$DISK_ADI/device")
  while [[ $p != / && -n $p ]]; do
    if [[ -f $p/idVendor && -f $p/idProduct ]]; then
      printf '%s\n' "$p"
      return 0
    fi
    p=$(dirname "$p")
  done
  return 1
}

# Ayni USB aygitina bagli baska diskler (cift yuvali kutu, kart okuyucu).
usb_kardes_diskler() {
  local usb=$1 b yol
  for b in /sys/block/*; do
    if [[ ${b##*/} == "$DISK_ADI" || ! -e $b/device ]]; then
      continue
    fi
    yol=$(readlink -f "$b/device")
    if [[ $yol == "$usb"/* ]]; then
      printf '/dev/%s\n' "${b##*/}"
    fi
  done
}

# Aygit ya da bolumlerinden biri kullaniliyor mu? Kullaniliyorsa nedenini
# yazar ve 0 dondurur; kullanilmiyorsa 1 dondurur. Bakilanlar: bagli dosya
# sistemi, ustunde katman (LVM, LUKS, RAID), takas alani, aygiti acik tutan
# program (fuser kuruluysa).
aygit_kullaniliyor_mu() {
  local ad=${1##*/} b yol
  for b in /sys/block/"$ad" /sys/block/"$ad"/"$ad"*; do
    [[ -d $b ]] || continue
    yol=/dev/${b##*/}
    if [[ -n $(bagli_dizinler "$yol") ]]; then
      printf '%s bagli: %s' "$yol" "$(bagli_dizinler "$yol" | tr '\n' ' ')"
      return 0
    fi
    if compgen -G "$b/holders/*" >/dev/null; then
      printf '%s ustunde katman var: %s' "$yol" "$(cd "$b/holders" && printf '%s ' *)"
      return 0
    fi
    if swap_acik_mi "$yol"; then
      printf '%s takas alani olarak acik' "$yol"
      return 0
    fi
    if arac_var fuser && fuser -s "$yol" 2>/dev/null; then
      printf '%s bir program tarafindan acik tutuluyor' "$yol"
      return 0
    fi
  done
  return 1
}

# ------------------------------------------------------- guvenlik kontrolu ---
# Hicbir seyi degistirmez. Script'in devam etmesine engel olan durumlari bulur.
engelleri_bul() {
  local i yol tur fs hedef alt kaynak vg pvler tasan s usb kardes neden
  local -A bakilan_vg=() bakilan_havuz=()
  adim "Guvenlik kontrolu: $DISK"
  for i in "${!D_YOL[@]}"; do
    yol=${D_YOL[$i]}; tur=${D_TUR[$i]}; fs=${D_FS[$i]}

    case "$tur" in
      disk|part|lvm|crypt|raid*) ;;
      loop) if [[ $yol != "$DISK" ]]; then engel "$yol bir loop aygiti; script bu katmani taniyamaz."; fi ;;
      *) engel "$yol tanimadigim bir katman (TYPE=$tur). Elle kapatin, sonra tekrar calistirin." ;;
    esac

    while IFS= read -r hedef; do
      [[ -z $hedef ]] && continue
      for s in $SISTEM_DIZINLERI; do
        if [[ $hedef == "$s" ]]; then
          engel "$yol sistem dizinine bagli: $hedef. Bu disk kapatilamaz."
        fi
      done
      # Bu dizinin altina baska bir diskten bagli dosya sistemi var mi?
      # SOURCE bosluk icermez, TARGET icerebilir; bu yuzden SOURCE once gelir.
      # Alt dizin baglamalarinda SOURCE "/dev/sdb1[/alt]" bicimindedir.
      while read -r kaynak alt; do
        kaynak=${kaynak%%\[*}
        if [[ -z $alt || $alt == "$hedef" || $kaynak != /dev/* ]]; then
          continue
        fi
        if ! hepsi_bu_diskte "$kaynak" >/dev/null; then
          engel "$hedef altinda baska bir diskin dosya sistemi bagli: $alt ($kaynak). Once onu cikarin."
        fi
      done < <(findmnt -R -n -l -o SOURCE,TARGET "$hedef" 2>/dev/null)
    done < <(bagli_dizinler "$yol")

    if [[ $fs == LVM2_member ]]; then
      vg=""
      if arac_var pvs; then
        vg=$(vg_adi "$yol")
      else
        engel "$yol bir LVM fiziksel birimi ama LVM araclari (lvm2) kurulu degil."
      fi
      if [[ -n $vg && -z ${bakilan_vg[$vg]:-} ]]; then
        bakilan_vg[$vg]=1
        mapfile -t pvler < <(pvs --noheadings -o pv_name -S "vg_name=$vg" 2>/dev/null | awk '{ print $1 }')
        if ! tasan=$(hepsi_bu_diskte "${pvler[@]}"); then
          engel "LVM grubu $vg baska bir diske de yayiliyor: $tasan. Kapatmak o diski de etkiler."
        fi
      fi
    fi

    if [[ $fs == zfs_member ]]; then
      vg=${D_ETIKET[$i]}
      if [[ -n $vg && -z ${bakilan_havuz[$vg]:-} ]]; then
        bakilan_havuz[$vg]=1
        if [[ -d /sys/module/zfs ]] && ! arac_var zpool; then
          engel "$yol bir ZFS havuzu uyesi ($vg) ama zpool komutu yok."
        elif zfs_havuzu_acik_mi "$vg"; then
          mapfile -t pvler < <(zpool list -H -v -P -L "$vg" 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\/dev\//) print $i }')
          if ! tasan=$(hepsi_bu_diskte "${pvler[@]}"); then
            engel "ZFS havuzu $vg baska bir diske de yayiliyor: $tasan."
          fi
        fi
      fi
    fi

    if [[ $tur == raid* ]]; then
      if ! arac_var mdadm; then
        engel "$yol bir RAID dizisi ama mdadm kurulu degil."
      fi
      mapfile -t pvler < <(for s in /sys/block/"$(basename "$(readlink -f "$yol")")"/slaves/*; do [[ -e $s ]] && printf '/dev/%s\n' "${s##*/}"; done)
      if ! tasan=$(hepsi_bu_diskte "${pvler[@]}"); then
        engel "RAID dizisi $yol baska bir diske de yayiliyor: $tasan. Durdurmak diziyi bozar."
      fi
    fi

    if [[ $tur == crypt ]] && ! arac_var cryptsetup; then
      engel "$yol bir LUKS bolumu ama cryptsetup kurulu degil."
    fi
  done

  if (( SECENEK_GUC_KESME == 0 )); then
    if usb=$(usb_dizini); then
      while IFS= read -r kardes; do
        [[ -z $kardes ]] && continue
        if neden=$(aygit_kullaniliyor_mu "$kardes"); then
          engel "Ayni USB kutusunda kullanilan baska aygit var: $kardes ($neden). Gucu kesmek onu da kapatir. Once onu serbest birakin ya da yalnizca serbest birakmak icin --guc-kesme kullanin."
        else
          uyari "Ayni USB kutusunda $kardes de var ($(kirp "$(cat "/sys/block/${kardes##*/}/device/model" 2>/dev/null)")). Kullanilmiyor; guc kesilince o da kapanacak."
        fi
      done < <(usb_kardes_diskler "$usb")
    else
      engel "$DISK icin USB aygit dizini bulunamadi; guc kesilemez. Yalnizca serbest birakmak icin --guc-kesme kullanin."
    fi
  fi

  if (( ENGEL_SAYISI == 0 )); then
    bilgi "Engel yok."
  fi
}

# --------------------------------------------------------- katman islemleri ---
# Her islev MOD=plan ise yalnizca ne yapilacagini yazar, MOD=uygula ise yapar.
# Basarisizlikta 1 dondurur.

dosya_sistemlerini_cikar() {
  local mod=$1 yol=$2 hedef sonuc=0
  while IFS= read -r hedef; do
    [[ -z $hedef ]] && continue
    if [[ $mod == plan ]]; then
      yapilacak "umount $hedef ($yol)"
      continue
    fi
    if ! mountpoint -q -- "$hedef"; then
      atlandi "$hedef zaten bagli degil."
      continue
    fi
    if calistir umount -- "$hedef"; then
      yapildi "$hedef cikarildi."
      if findmnt -n -M "$hedef" -t autofs >/dev/null 2>&1; then
        uyari "$hedef icin otomatik baglama (autofs, fstab'da x-systemd.automount) var. Bu dizine erisilirse disk yeniden baglanmaya calisilir."
      fi
    else
      sorun "$hedef cikarilamadi. Kullanan programlar:"
      if arac_var fuser; then
        fuser -vm "$hedef" 2>&1 | sed 's/^/             /'
      fi
      sonuc=1
      break
    fi
  done < <(bagli_dizinler "$yol")
  return "$sonuc"
}

swap_kapat() {
  local mod=$1 yol=$2
  if ! swap_acik_mi "$yol"; then
    if [[ $mod == uygula ]]; then atlandi "$yol takas alani zaten kapali."; fi
    return 0
  fi
  if [[ $mod == plan ]]; then
    yapilacak "swapoff $yol"
    return 0
  fi
  if calistir swapoff "$yol"; then
    yapildi "$yol takas alani kapatildi."
    return 0
  fi
  sorun "$yol takas alani kapatilamadi (bellek yetmiyor olabilir)."
  return 1
}

zfs_havuzunu_aktar() {
  local mod=$1 havuz=$2
  if [[ -z $havuz ]] || ! zfs_havuzu_acik_mi "$havuz"; then
    if [[ $mod == uygula && -n $havuz ]]; then atlandi "ZFS havuzu $havuz zaten acik degil."; fi
    return 0
  fi
  if [[ $mod == plan ]]; then
    yapilacak "zpool export $havuz"
    return 0
  fi
  if calistir zpool export "$havuz"; then
    yapildi "ZFS havuzu $havuz disari aktarildi."
    return 0
  fi
  sorun "ZFS havuzu $havuz disari aktarilamadi (kullanilan bir veri kumesi olabilir)."
  return 1
}

lvm_grubunu_kapat() {
  local mod=$1 yol=$2 vg
  vg=$(vg_adi "$yol")
  if [[ -z $vg ]]; then
    if [[ $mod == uygula ]]; then atlandi "$yol bir LVM grubuna ait degil."; fi
    return 0
  fi
  if vg_etkin_mi "$vg"; then
    if [[ $mod == plan ]]; then
      yapilacak "vgchange -an $vg"
    elif calistir vgchange -an "$vg"; then
      yapildi "LVM grubu $vg kapatildi."
    else
      sorun "LVM grubu $vg kapatilamadi. Bir LV'yi bir program (ornegin sanal makine) kullaniyor olabilir."
      return 1
    fi
  elif [[ $mod == uygula ]]; then
    atlandi "LVM grubu $vg zaten kapali."
  fi
  if (( SECENEK_VGEXPORT == 0 )); then
    return 0
  fi
  if vg_aktarilmis_mi "$vg"; then
    if [[ $mod == uygula ]]; then atlandi "LVM grubu $vg zaten disari aktarilmis."; fi
    return 0
  fi
  if [[ $mod == plan ]]; then
    yapilacak "vgexport $vg"
    return 0
  fi
  if calistir vgexport "$vg"; then
    yapildi "LVM grubu $vg disari aktarildi (geri almak icin: vgimport $vg)."
    return 0
  fi
  sorun "LVM grubu $vg disari aktarilamadi."
  return 1
}

luks_kapat() {
  local mod=$1 yol=$2
  if [[ ! -b $yol ]]; then
    if [[ $mod == uygula ]]; then atlandi "$yol zaten kapali."; fi
    return 0
  fi
  if [[ $mod == plan ]]; then
    yapilacak "cryptsetup close $yol"
    return 0
  fi
  if calistir cryptsetup close "$yol"; then
    yapildi "$yol kapatildi."
    return 0
  fi
  sorun "$yol kapatilamadi (hala kullaniliyor olabilir)."
  return 1
}

raid_durdur() {
  local mod=$1 yol=$2
  if ! md_calisiyor_mu "$yol"; then
    if [[ $mod == uygula ]]; then atlandi "$yol zaten durmus."; fi
    return 0
  fi
  if [[ $mod == plan ]]; then
    yapilacak "mdadm --stop $yol"
    return 0
  fi
  if calistir mdadm --stop "$yol"; then
    yapildi "$yol durduruldu."
    return 0
  fi
  sorun "$yol durdurulamadi (hala kullaniliyor olabilir)."
  return 1
}

# Bir katmani kapatir: once bagli dosya sistemleri, sonra katmanin kendisi.
katmani_kapat() {
  local mod=$1 i=$2 yol tur fs acik
  yol=${D_YOL[$i]}; tur=${D_TUR[$i]}; fs=${D_FS[$i]}

  dosya_sistemlerini_cikar "$mod" "$yol" || return 1
  if [[ $fs == swap ]]; then swap_kapat "$mod" "$yol" || return 1; fi
  if [[ $fs == zfs_member ]]; then zfs_havuzunu_aktar "$mod" "${D_ETIKET[$i]}" || return 1; fi
  if [[ $fs == LVM2_member ]]; then lvm_grubunu_kapat "$mod" "$yol" || return 1; fi

  # Bagli olmayan ve ustunde katman olmayan acik dm aygiti: onu bir program
  # dogrudan kullaniyor (ornegin sanal makine diski). Kapatma adimi basarisiz olur.
  if [[ $mod == plan && ( $tur == lvm || $tur == crypt ) && -b $yol ]]; then
    acik=$(dm_acik_sayisi "$yol")
    if [[ -n $acik && $acik != 0 ]] && [[ -z $(bagli_dizinler "$yol") ]] && ! ustunde_katman_var_mi "$yol" && [[ $fs != swap ]]; then
      uyari "$yol bagli degil ama $acik program tarafindan acik tutuluyor (ornegin sanal makine). Kapatma basarisiz olur; once o programi durdurun."
    fi
  fi

  case "$tur" in
    crypt) luks_kapat "$mod" "$yol" || return 1 ;;
    raid*) raid_durdur "$mod" "$yol" || return 1 ;;
  esac
  return 0
}

tum_katmanlari_kapat() {
  local mod=$1 i
  for i in "${!D_YOL[@]}"; do
    katmani_kapat "$mod" "$i" || return 1
  done
  return 0
}

# Diskte ve bolumlerinde hicbir sey kalmadi mi? Kalan her seyi yazar.
disk_bos_mu() {
  local b yol bos=0
  for b in /sys/block/"$DISK_ADI" /sys/block/"$DISK_ADI"/"$DISK_ADI"*; do
    [[ -d $b ]] || continue
    yol=/dev/${b##*/}
    if compgen -G "$b/holders/*" >/dev/null; then
      sorun "$yol hala kullaniliyor (ustunde: $(cd "$b/holders" && printf '%s ' *))."
      bos=1
    fi
    if [[ -n $(bagli_dizinler "$yol") ]]; then
      sorun "$yol hala bagli: $(bagli_dizinler "$yol" | tr '\n' ' ')"
      bos=1
    fi
    if swap_acik_mi "$yol"; then
      sorun "$yol takas alani olarak acik."
      bos=1
    fi
  done
  return "$bos"
}

# ------------------------------------------------------------- guc kesme ---
disk_gitti_mi() {
  local n=0
  while (( n < KAPANMA_BEKLEME_SN )); do
    if [[ ! -e /sys/block/$DISK_ADI ]]; then
      return 0
    fi
    sleep 1
    n=$((n + 1))
  done
  return 1
}

udisks_kullanilabilir_mi() {
  if ! arac_var udisksctl; then
    uyari "udisksctl kurulu degil; sysfs yolu kullanilacak."
    return 1
  fi
  if arac_var systemctl && ! systemctl is-active --quiet udisks2; then
    uyari "udisks2 servisi calismiyor; sysfs yolu kullanilacak."
    return 1
  fi
  return 0
}

guc_kes_udisks() {
  calistir udisksctl power-off --no-user-interaction -b "$DISK"
}

guc_kes_sysfs() {
  local usb
  if ! usb=$(usb_dizini); then
    sorun "$DISK icin USB aygit dizini bulunamadi."
    return 1
  fi
  if arac_var sdparm; then
    calistir sdparm --command=sync "$DISK" || uyari "Onbellek bosaltma komutu (SYNCHRONIZE CACHE) basarisiz; kutu desteklemiyor olabilir. Devam ediliyor."
    calistir sdparm --command=stop "$DISK" || uyari "Dur komutu (START STOP UNIT) basarisiz; kutu desteklemiyor olabilir. Devam ediliyor."
  else
    uyari "sdparm kurulu degil; diske dur komutu gonderilmeden USB aygiti cikarilacak."
  fi
  printf '%s   CALISTIRILIYOR: echo 1 > %s/remove\n' "$(zaman)" "$usb"
  if ! printf '1' > "$usb/remove"; then
    sorun "$usb/remove dosyasina yazilamadi."
    return 1
  fi
  return 0
}

guc_kes() {
  local usb urun=""
  adim "Guc kesme: $DISK"
  if (( SECENEK_GUC_KESME == 1 )); then
    atlandi "Guc kesme istenmedi (--guc-kesme ya da deneme modu). Disk serbest, kablo cikarilabilir."
    return 0
  fi
  if usb=$(usb_dizini) && [[ -r $usb/product ]]; then
    urun=$(kirp "$(cat "$usb/product")")
  fi
  bilgi "USB aygiti: ${usb:-?} ${urun:+($urun)}"
  calistir sync

  if (( SECENEK_SYSFS == 0 )) && udisks_kullanilabilir_mi; then
    if ! guc_kes_udisks; then
      sorun "udisksctl power-off basarisiz. Disk serbest birakildi ama guc kesilmedi. Tekrar denemek icin: sudo $0 kapat --sysfs $DISK"
      return 1
    fi
  else
    guc_kes_sysfs || return 1
  fi

  if disk_gitti_mi; then
    yapildi "$DISK sistemden cikti, USB portu kapatildi. Kablo cikarilabilir."
    bilgi "Kutunun isigi hala yaniyorsa kutu kendi adaptoruyle besleniyordur. Disk yine de durdu; kablo cikarilabilir."
    return 0
  fi
  sorun "$DISK $KAPANMA_BEKLEME_SN saniye icinde sistemden cikmadi."
  return 1
}

# ---------------------------------------------------------------- komutlar ---
katmanlari_goster() {
  adim "Diskin katmanlari: $DISK"
  lsblk -o NAME,TYPE,FSTYPE,LABEL,SIZE,MOUNTPOINTS "$DISK" 2>&1 | sed 's/^/           /'
}

plani_goster() {
  adim "Yapilacaklar: $DISK"
  YAPILACAK_SAYISI=0
  tum_katmanlari_kapat plan
  if (( YAPILACAK_SAYISI == 0 )); then
    bilgi "Serbest birakmak icin yapilacak is yok (disk zaten bos)."
  fi
  if (( SECENEK_GUC_KESME == 0 )); then
    if (( SECENEK_SYSFS == 1 )); then
      yapilacak "sync, sdparm sync/stop, USB aygitini sysfs ile cikarma"
    else
      yapilacak "sync, udisksctl power-off -b $DISK"
    fi
  fi
}

onay_al() {
  local cevap
  if (( SECENEK_EVET == 1 )); then
    bilgi "Onay --evet ile verildi."
    return 0
  fi
  if [[ ! -t 0 ]]; then
    olumcul "Terminal yok, onay sorulamiyor. Onaylamak icin --evet ekleyin." "$CIKIS_KULLANIM"
  fi
  printf '\nYukaridaki islemler uygulanacak. Devam etmek icin "evet" yazin: '
  read -r cevap
  bilgi "Cevap: $cevap"
  if [[ $cevap != evet ]]; then
    olumcul "Onay verilmedi; hicbir sey yapilmadi." "$CIKIS_KULLANIM"
  fi
}

komut_durum() {
  katmanlari_goster
  engelleri_bul
  plani_goster
  if (( ENGEL_SAYISI > 0 )); then
    bilgi "Engel var; 'kapat' komutu calismaz. Once yukaridaki ENGEL satirlarini giderin."
    return "$CIKIS_GUVENLIK"
  fi
  bilgi "Kapatmak icin: sudo $0 kapat $DISK"
  return "$CIKIS_TAMAM"
}

komut_kapat() {
  katmanlari_goster
  engelleri_bul
  if (( ENGEL_SAYISI > 0 )); then
    bilgi "Engel var; hicbir sey yapilmadi."
    return "$CIKIS_GUVENLIK"
  fi
  plani_goster
  onay_al

  adim "Serbest birakma: $DISK"
  if ! tum_katmanlari_kapat uygula; then
    bilgi "Bir adim basarisiz oldu; durduruldu, guc kesilmedi."
    return "$CIKIS_ADIM_HATASI"
  fi

  adim "Son kontrol: $DISK bos mu"
  if ! disk_bos_mu; then
    bilgi "Disk hala kullaniliyor; guc kesilmedi."
    return "$CIKIS_ADIM_HATASI"
  fi
  bilgi "Diskte bagli ya da acik hicbir sey kalmadi."

  if ! guc_kes; then
    return "$CIKIS_ADIM_HATASI"
  fi
  return "$CIKIS_TAMAM"
}

# ----------------------------------------------------------------------- main ---
main() {
  local sonuc
  secenekleri_oku "$@"
  onkosullari_kontrol_et "$@"
  kilit_al
  kayit_baslat "$@"
  diski_dogrula
  katmanlari_oku

  case "$KOMUT" in
    durum) komut_durum ;;
    kapat) komut_kapat ;;
  esac
  sonuc=$?

  adim "Bitti: $KOMUT"
  bilgi "Engel: $ENGEL_SAYISI, sorun: $SORUN_SAYISI"
  bilgi "Sonuc: cikis kodu $sonuc. Log: $LOG_DOSYASI"
  return "$sonuc"
}

main "$@"
exit $?
