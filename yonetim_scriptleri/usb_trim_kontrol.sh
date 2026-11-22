#!/usr/bin/env bash
# ==============================================================================
# usb_trim_kontrol.sh - USB kutulardaki SSD'lerde TRIM'in kullanilip
# kullanilamayacagini kontrol eder; kutu destekliyorsa TRIM'i acar.
# Yazilma tarihi: 09.11.2026
#
# TRIM: SSD'ye hangi alanlarin bos oldugunu bildiren komut. USB kutularda bu
# komutun adi UNMAP'tir. Kutunun icindeki kopru yongasi (USB ile disk arasinda
# ceviri yapan yonga) komutu iletmezse TRIM calismaz.
#
# Script her diski su siniflardan birine koyar:
#   ACIK            TRIM zaten acik. Bir sey yapilmaz.
#   ACILABILIR      Kutu UNMAP'i destekledigini soyluyor (LBPU=1 ve en buyuk
#                   UNMAP boyu 0'dan buyuk), ama cekirdek TRIM'i kapatmis
#                   (provisioning_mode=full). Bazi kutular kendileriyle celisen
#                   bilgi verdigi icin olur (Realtek RTL9210, JMicron JMS583).
#                   "etkinlestir" bunu acar.
#   DESTEKLEMIYOR   Kutu UNMAP'i acikca reddediyor (LBPU=0 ya da "command not
#                   implemented"). TRIM acilamaz; script bu diske dokunmaz.
#   BELIRLENEMEDI   Kutunun bilgisi okunamadi. Script bu diske dokunmaz.
#
# Kullanim:
#   sudo ./usb_trim_kontrol.sh [komut] [secenekler] [DISK ...]
#
# Komutlar:
#   durum        Hicbir seyi degistirmeden durumu gosterir (komut verilmezse bu).
#   etkinlestir  ACILABILIR siniftaki disklerde TRIM'i acar ve kutunun USB
#                kimligi icin kalici udev kurali yazar (yoksa).
#
# Secenekler:
#   --fstrim     (etkinlestir) TRIM acildiktan sonra diskin bagli dosya
#                sistemlerinde fstrim calistirir. Cekirdek gunlugunde o diskle
#                ilgili hata cikarsa yapilan her sey geri alinir.
#   --force      (etkinlestir) Bu script'in yazdigi kural dosyasi ayni olsa bile
#                yeniden yazilir.
#   -h, --help   Bu yardimi gosterir.
#   DISK         /dev/sda gibi. Verilmezse takili tum USB diskler incelenir.
#
# Ornekler:
#   sudo ./usb_trim_kontrol.sh
#   sudo ./usb_trim_kontrol.sh etkinlestir --fstrim /dev/sdb
#
# Cikis kodlari:
#   0  Basarili. durum: tum USB disklerde TRIM acik. etkinlestir: her adim
#      yapildi ya da zaten yapilmis oldugu icin atlandi.
#   1  Kullanim hatasi (bilinmeyen komut ya da secenek).
#   2  On kosul yok (root degil, gerekli arac kurulu degil).
#   3  Incelenecek USB disk bulunamadi.
#   4  Bir adim basarisiz oldu, ya da durum: acilabilecek ama kapali disk var.
#   5  Guvenlik icin durduruldu (verilen aygit USB disk degil, script zaten
#      calisiyor).
#   6  En az bir diskte kutu TRIM'i desteklemiyor (BELIRLENEMEDI dahil) ve
#      baska sorun yok.
#
# Log dosyasi: /var/log/usb_trim_kontrol.log
# Kural yedekleri: /var/backups/usb_trim_kontrol/
# ==============================================================================
set -uo pipefail

# ------------------------------------------------------------------ sabitler ---
readonly SCRIPT_ADI="usb_trim_kontrol.sh"
readonly KURAL_DIZINI="/etc/udev/rules.d"
readonly LOG_DOSYASI="/var/log/usb_trim_kontrol.log"
readonly YEDEK_DIZINI="/var/backups/usb_trim_kontrol"
readonly KILIT_DOSYASI="/run/usb_trim_kontrol.lock"
readonly GEREKLI_ARACLAR="sg_vpd sg_readcap python3 lsblk udevadm findmnt fstrim journalctl flock cmp install"

readonly CIKIS_TAMAM=0
readonly CIKIS_KULLANIM=1
readonly CIKIS_ONKOSUL=2
readonly CIKIS_DISK_YOK=3
readonly CIKIS_ADIM_HATASI=4
readonly CIKIS_GUVENLIK=5
readonly CIKIS_DESTEK_YOK=6

# Calisma sirasinda dolan degiskenler
KOMUT="durum"
SECENEK_FSTRIM=0
SECENEK_FORCE=0
SORUN_SAYISI=0
ACILABILIR_SAYISI=0
DESTEKSIZ_SAYISI=0
DISKLER=()
declare -A BU_CALISMADA_YAZILAN=()   # [vid:pid]=bu calismada yazilan kural dosyasi
declare -A BILGI=()                  # [disk]=sinif, [disk.vidpid], [disk.urun], [disk.kural], [disk.lbpme]

# --------------------------------------------------------- cikti ve kayit ---
zaman()   { date '+%H:%M:%S'; }
adim()    { printf '\n%s === %s ===\n' "$(zaman)" "$*"; }
bilgi()   { printf '%s   %s\n' "$(zaman)" "$*"; }
yapildi() { printf '%s   YAPILDI: %s\n' "$(zaman)" "$*"; }
atlandi() { printf '%s   ATLANDI: %s\n' "$(zaman)" "$*"; }
uyari()   { printf '%s   UYARI: %s\n' "$(zaman)" "$*"; }
sorun()   { printf '%s   SORUN: %s\n' "$(zaman)" "$*"; SORUN_SAYISI=$((SORUN_SAYISI + 1)); }
olumcul() { printf '%s HATA: %s\n' "$(zaman)" "$1" >&2; exit "$2"; }

calistir() {
  printf '%s   CALISTIRILIYOR: %s\n' "$(zaman)" "$*"
  "$@"
}

yardim_goster() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

# ----------------------------------------------------------- on kontroller ---
secenekleri_oku() {
  local arg
  for arg in "$@"; do
    case "$arg" in
      durum|etkinlestir) KOMUT=$arg ;;
      --fstrim) SECENEK_FSTRIM=1 ;;
      --force) SECENEK_FORCE=1 ;;
      -h|--help) yardim_goster; exit "$CIKIS_TAMAM" ;;
      /dev/*) DISKLER+=("$arg") ;;
      *) olumcul "Bilinmeyen komut ya da secenek: $arg (yardim icin --help)" "$CIKIS_KULLANIM" ;;
    esac
  done
  if [[ $KOMUT != etkinlestir ]] && (( SECENEK_FSTRIM == 1 || SECENEK_FORCE == 1 )); then
    olumcul "--fstrim ve --force yalnizca 'etkinlestir' komutuyla kullanilir." "$CIKIS_KULLANIM"
  fi
}

onkosullari_kontrol_et() {
  local arac eksik=""
  if [[ $(id -u) != 0 ]]; then
    olumcul "Root olarak calistirin: sudo $0 $*" "$CIKIS_ONKOSUL"
  fi
  for arac in $GEREKLI_ARACLAR; do
    if ! command -v "$arac" >/dev/null 2>&1; then
      eksik="$eksik $arac"
    fi
  done
  if [[ -n $eksik ]]; then
    olumcul "Gerekli araclar kurulu degil:$eksik (sg_vpd ve sg_readcap: sg3_utils paketi)" "$CIKIS_ONKOSUL"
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

# Incelenecek diskleri belirler. Disk verilmediyse takili tum USB diskler.
diskleri_belirle() {
  local d ad tran tur
  if (( ${#DISKLER[@]} == 0 )); then
    while read -r ad tran tur; do
      if [[ $tran == usb && $tur == disk ]]; then
        DISKLER+=("/dev/$ad")
      fi
    done < <(lsblk -dno NAME,TRAN,TYPE)
    return 0
  fi
  for d in "${DISKLER[@]}"; do
    if [[ ! -b $d ]]; then
      olumcul "$d bir blok aygiti degil." "$CIKIS_GUVENLIK"
    fi
    tran=$(lsblk -dno TRAN "$d" 2>/dev/null)
    tur=$(lsblk -dno TYPE "$d" 2>/dev/null)
    if [[ $tran != usb || $tur != disk ]]; then
      olumcul "$d bir USB disk degil (TRAN=$tran, TYPE=$tur). Bolum degil, diskin kendisini verin." "$CIKIS_GUVENLIK"
    fi
  done
}

# --------------------------------------------------------- bilgi toplama ---
# Diskin bagli oldugu USB aygit dizini (/sys/bus/usb/devices/2-1 gibi).
usb_dizini() {
  local p
  p=$(readlink -f "/sys/block/$1/device")
  while [[ $p != / ]]; do
    if [[ -f $p/idVendor && -f $p/idProduct ]]; then
      printf '%s\n' "$p"
      return 0
    fi
    p=$(dirname "$p")
  done
  return 1
}

provisioning_dosyasi() {
  local f
  for f in /sys/block/"$1"/device/scsi_disk/*/provisioning_mode; do
    if [[ -e $f ]]; then
      printf '%s\n' "$f"
      return 0
    fi
  done
  return 1
}

# sg_vpd / sg_readcap JSON ciktisindan "LBPU EN_BUYUK_UNMAP LBPME" yazar.
# Okunamayan deger "?" olur. En buyuk UNMAP: "command not implemented" ise 0,
# "unlimited" ise 4294967295. sg3_utils bu degeri bazen duz sayi, bazen
# {"i": sayi, "meaning": "..."} olarak yazar; ikisi de islenir.
kutu_bilgisi() {
  local disk=$1 lbpv bl rc
  lbpv=$(sg_vpd -p lbpv -j "$disk" 2>/dev/null)
  bl=$(sg_vpd -p bl -j "$disk" 2>/dev/null)
  rc=$(sg_readcap -l -j "$disk" 2>/dev/null)
  python3 -I -c '
import json, sys

def oku(metin):
    try:
        return json.loads(metin)
    except ValueError:
        return {}

def sayfa(d, parca):
    for k, v in d.items():
        if parca in k and isinstance(v, dict):
            return v
    return {}

lbpv, bl, rc = (oku(x) for x in sys.argv[1:4])
lbpu = sayfa(lbpv, "provisioning").get("lbpu", "?")
deger = sayfa(bl, "block_limits").get("maximum_unmap_lba_count", "?")
if isinstance(deger, dict):
    anlam = str(deger.get("meaning", ""))
    deger = 0 if "not implemented" in anlam else deger.get("i", "?")
lbpme = sayfa(rc, "read_capacity").get("lbpme", "?")
print(lbpu, deger, lbpme)
' "$lbpv" "$bl" "$rc"
}

# Bu USB kimligi icin provisioning_mode yazan bir kural dosyasi varsa yolunu yazar.
kural_bul() {
  local vid=$1 pid=$2 f
  for f in "$KURAL_DIZINI"/*.rules; do
    [[ -f $f ]] || continue
    if grep -q "ATTRS{idVendor}==\"$vid\"" "$f" && grep -q "ATTRS{idProduct}==\"$pid\"" "$f" \
       && grep -q 'provisioning_mode' "$f"; then
      printf '%s\n' "$f"
      return 0
    fi
  done
  return 1
}

# Disk icin sinif yazar: ACIK | ACILABILIR | DESTEKLEMIYOR | BELIRLENEMEDI
siniflandir() {
  local mod=$1 discmax=$2 lbpu=$3 unmap=$4
  if [[ $mod != full && $discmax != 0 ]]; then
    printf 'ACIK\n'
  elif [[ $lbpu == 1 && $unmap =~ ^[0-9]+$ ]] && (( unmap > 0 )); then
    printf 'ACILABILIR\n'
  elif [[ $lbpu == 0 || $unmap == 0 ]]; then
    printf 'DESTEKLEMIYOR\n'
  else
    printf 'BELIRLENEMEDI\n'
  fi
}

# Diskin altindaki (bolum, LVM vb.) bagli dosya sistemlerini yazar.
bagli_dizinler() {
  lsblk -nrpo MOUNTPOINTS "$1" 2>/dev/null | grep -v '^$' | sort -u
}

# Diskin altindaki, TRIM siniri 0 kalan LVM birimlerini yeniler.
lvm_yenile() {
  local disk=$1 ad tur dmax vglv
  while read -r ad tur dmax; do
    [[ $tur == lvm ]] || continue
    if [[ $dmax != 0B ]]; then
      atlandi "$ad TRIM sinirlarini almis ($dmax)."
      continue
    fi
    vglv=$(lvs --noheadings -o vg_name,lv_name "$ad" 2>/dev/null | awk '{print $1 "/" $2}')
    if [[ -z $vglv || $vglv == / ]]; then
      sorun "$ad icin LVM birim adi bulunamadi; tablo yenilenmedi."
      continue
    fi
    if calistir lvchange --refresh "$vglv"; then
      yapildi "$vglv tablosu yenilendi (DISC-MAX: $(lsblk -dno DISC-MAX "$ad" | tr -d ' '))."
    else
      sorun "lvchange --refresh $vglv basarisiz oldu."
    fi
  done < <(lsblk -nrpo NAME,TYPE,DISC-MAX "$disk" | tail -n +2)
}

# ------------------------------------------------------------ udev kurali ---
kural_icerigi() {
  local vid=$1 pid=$2 urun=$3
  cat <<EOF
# USB kutu (USB kimligi ${vid}:${pid}, "${urun}") icin TRIM acma kurali.
# Bu dosyayi tools/${SCRIPT_ADI} yazar ($(date '+%d.%m.%Y')).
#
# Sorun: Kutu UNMAP (TRIM'in SCSI karsiligi) komutunu destekledigini soyluyor,
# ama READ CAPACITY(16) yanitinda lbpme=0 bildiriyor. Cekirdek bu yuzden TRIM'i
# kapatiyor (provisioning_mode=full).
# Cozum: Disk eklendiginde provisioning_mode degeri unmap yapilir.
# Neden "block" olayi: Cekirdek, "scsi_disk" olayindan sonra diski yeniden okuyup
# degeri tekrar full yapiyor. "block" olayi bu okumadan sonra gelir. Bolumler ve
# LVM bu olay bittikten sonra islenir; LVM birimleri TRIM'i dogru alir.
ACTION=="add|change", SUBSYSTEM=="block", ENV{DEVTYPE}=="disk", ATTRS{idVendor}=="${vid}", ATTRS{idProduct}=="${pid}", RUN+="/bin/sh -c 'for f in /sys%p/device/scsi_disk/*/provisioning_mode; do if [ -w \$\$f ]; then echo unmap > \$\$f; fi; done'"
EOF
}

# Kural dosyasini yazar. Donus: 0 yazildi, 1 sorun, 2 zaten ayni (atlandi).
# Tarih satiri her gun degistigi icin karsilastirma tarih satiri disinda yapilir.
kural_yaz() {
  local hedef=$1 vid=$2 pid=$3 urun=$4 gecici yeni yedek
  gecici=$(mktemp) || { sorun "Gecici dosya olusturulamadi."; return 1; }
  kural_icerigi "$vid" "$pid" "$urun" >"$gecici"
  if [[ -f $hedef && $SECENEK_FORCE == 0 ]] \
     && cmp -s <(grep -v 'yazar (' "$gecici") <(grep -v 'yazar (' "$hedef"); then
    rm -f "$gecici"
    atlandi "$hedef zaten dogru."
    return 2
  fi
  if ! udevadm verify --no-style "$gecici" >/dev/null 2>&1; then
    rm -f "$gecici"
    sorun "Yeni kural udevadm verify kontrolunden gecmedi; yazilmadi."
    return 1
  fi
  if [[ -f $hedef ]]; then
    install -d -m 0700 "$YEDEK_DIZINI" || { rm -f "$gecici"; sorun "Yedek dizini olusturulamadi."; return 1; }
    yedek="$YEDEK_DIZINI/$(basename "$hedef").$(date +%Y%m%d-%H%M%S)"
    calistir cp -a "$hedef" "$yedek" || { rm -f "$gecici"; sorun "Yedek alinamadi; $hedef degistirilmedi."; return 1; }
  fi
  # Ayni dizinde gecici dosyaya yazilip mv ile tasinir; udev yarim dosya gormez.
  yeni="$hedef.yeni.$$"
  if ! calistir install -o root -g root -m 0644 "$gecici" "$yeni" || ! calistir mv -f "$yeni" "$hedef"; then
    rm -f "$gecici" "$yeni"
    sorun "$hedef yazilamadi."
    return 1
  fi
  rm -f "$gecici"
  yapildi "$hedef yazildi."
  return 0
}

# Bu calismada yazilan kurali kaldirir ve TRIM'i kapatir (fstrim hata verince).
geri_al() {
  local disk=$1 vidpid=$2 f kural
  f=$(provisioning_dosyasi "$(basename "$disk")")
  if [[ -n $f ]]; then
    printf 'full\n' >"$f" && yapildi "$disk TRIM yeniden kapatildi (full)."
  fi
  kural=${BU_CALISMADA_YAZILAN[$vidpid]:-}
  if [[ -z $kural ]]; then
    uyari "Bu kutunun kurali bu calismada yazilmadi; dokunulmadi. Kutu yeniden takilinca TRIM yine acilacak."
    uyari "Kalici olarak kapatmak icin kural dosyasini elle kaldirin: $(kural_bul "${vidpid%:*}" "${vidpid#*:}")"
  elif [[ -f $kural ]]; then
    install -d -m 0700 "$YEDEK_DIZINI"
    if calistir mv "$kural" "$YEDEK_DIZINI/$(basename "$kural").geri-alindi.$(date +%Y%m%d-%H%M%S)"; then
      udevadm control --reload
      yapildi "Bu calismada yazilan kural kaldirildi: $kural"
    fi
  fi
}

# --------------------------------------------------------------- komutlar ---
# Tek disk icin bilgi toplar ve yazar; sonuclari BILGI dizisine koyar.
disk_incele() {
  local disk=$1 ad usb vid pid urun model mod discmax lbpu unmap lbpme sinif kural f
  ad=$(basename "$disk")
  if ! usb=$(usb_dizini "$ad"); then
    sorun "$disk icin USB aygiti bulunamadi."
    BILGI[$disk]="BELIRLENEMEDI"
    return
  fi
  vid=$(<"$usb/idVendor")
  pid=$(<"$usb/idProduct")
  urun=$(cat "$usb/product" 2>/dev/null)
  model=$(lsblk -dno MODEL "$disk" | sed 's/ *$//')
  f=$(provisioning_dosyasi "$ad") || f=""
  mod="?"
  if [[ -n $f ]]; then mod=$(<"$f"); fi
  discmax=$(cat "/sys/block/$ad/queue/discard_max_bytes" 2>/dev/null || echo "?")
  read -r lbpu unmap lbpme < <(kutu_bilgisi "$disk")
  sinif=$(siniflandir "$mod" "$discmax" "$lbpu" "$unmap")
  kural=$(kural_bul "$vid" "$pid") || kural="yok"
  BILGI[$disk]="$sinif"
  BILGI[$disk.vidpid]="$vid:$pid"
  BILGI[$disk.urun]="$urun"
  BILGI[$disk.kural]="$kural"
  BILGI[$disk.lbpme]="$lbpme"

  bilgi "$disk: $model"
  bilgi "  kutu: $vid:$pid \"$urun\", surucu $(basename "$(readlink -f "$usb"/*:1.0/driver)" 2>/dev/null), $(cat "$usb/speed") Mbit/s"
  bilgi "  kutunun soyledigi: LBPU=$lbpu, en buyuk UNMAP=$unmap, lbpme=$lbpme"
  bilgi "  cekirdek: provisioning_mode=$mod, discard_max_bytes=$discmax"
  bilgi "  bu kutu icin kalici kural: $kural"
  case "$sinif" in
    ACIK)          bilgi "  SONUC: TRIM ACIK." ;;
    ACILABILIR)    bilgi "  SONUC: ACILABILIR. Kutu destekliyor, cekirdek kapatmis. Cozum: $0 etkinlestir $disk"
                   ACILABILIR_SAYISI=$((ACILABILIR_SAYISI + 1)) ;;
    DESTEKLEMIYOR) bilgi "  SONUC: DESTEKLEMIYOR. Kutu UNMAP'i reddediyor; bu kutuda TRIM acilamaz."
                   DESTEKSIZ_SAYISI=$((DESTEKSIZ_SAYISI + 1)) ;;
    *)             bilgi "  SONUC: BELIRLENEMEDI. Kutunun bilgisi okunamadi; dokunulmadi."
                   DESTEKSIZ_SAYISI=$((DESTEKSIZ_SAYISI + 1)) ;;
  esac
  if [[ $sinif == ACIK && $kural == yok && $mod == unmap ]]; then
    uyari "  TRIM acik ama bu kutu icin kalici kural yok; kutu yeniden takilinca kapanabilir. Cozum: $0 etkinlestir $disk"
  fi
}

komut_durum() {
  local disk
  for disk in "${DISKLER[@]}"; do
    adim "Disk: $disk"
    disk_incele "$disk"
  done
}

# fstrim dener; o diskle ilgili cekirdek hatasi olursa 1 dondurur.
fstrim_dene() {
  local disk=$1 ad dizin t0 hatalar basarili=0
  local -a dizinler
  ad=$(basename "$disk")
  t0=$(date +%s)
  mapfile -t dizinler < <(bagli_dizinler "$disk")
  if (( ${#dizinler[@]} == 0 )); then
    atlandi "$disk uzerinde bagli dosya sistemi yok; fstrim denenmedi."
    return 0
  fi
  for dizin in "${dizinler[@]}"; do
    if calistir fstrim -v "$dizin"; then
      basarili=1
    else
      sorun "fstrim $dizin basarisiz oldu."
    fi
  done
  sleep 2
  hatalar=$(journalctl -k --no-pager --since "@$t0" 2>/dev/null \
    | grep -E "\[$ad\]|I/O error|DID_ERROR|uas_eh|reset.*USB" || true)
  if [[ -n $hatalar ]]; then
    sorun "fstrim sirasinda cekirdek gunlugunde hata var:"
    printf '%s\n' "$hatalar" | sed 's/^/      /'
    return 1
  fi
  if (( basarili == 0 )); then
    return 1
  fi
  bilgi "fstrim sirasinda cekirdek gunlugunde hata yok."
  return 0
}

disk_etkinlestir() {
  local disk=$1 ad sinif vidpid vid pid urun kural hedef f sonuc
  ad=$(basename "$disk")
  sinif=${BILGI[$disk]}
  case "$sinif" in
    ACIK)
      if [[ ${BILGI[$disk.lbpme]} == 1 ]]; then
        atlandi "$disk TRIM'i cekirdek kendisi acmis (lbpme=1); kural gerekmez."
        return 0
      fi
      atlandi "$disk TRIM zaten acik; kalici kural kontrol ediliyor." ;;
    DESTEKLEMIYOR|BELIRLENEMEDI)
      atlandi "$disk sinifi $sinif; bu diske dokunulmadi."
      return 0 ;;
  esac
  vidpid=${BILGI[$disk.vidpid]}
  vid=${vidpid%:*}
  pid=${vidpid#*:}
  urun=${BILGI[$disk.urun]}
  kural=${BILGI[$disk.kural]}

  # 1) Kalici kural
  if [[ $kural != yok && $kural != "$KURAL_DIZINI/50-usb-trim-$vid-$pid.rules" ]]; then
    atlandi "Bu kutu icin baska bir kural zaten var: $kural"
  else
    hedef="$KURAL_DIZINI/50-usb-trim-$vid-$pid.rules"
    if [[ -n ${BU_CALISMADA_YAZILAN[$vidpid]:-} ]]; then
      atlandi "$hedef bu calismada zaten yazildi (ayni kutudaki baska disk)."
    else
      kural_yaz "$hedef" "$vid" "$pid" "$urun"
      sonuc=$?
      if (( sonuc == 1 )); then
        return 1
      fi
      if (( sonuc == 0 )); then
        BU_CALISMADA_YAZILAN[$vidpid]=$hedef
        if calistir udevadm control --reload; then
          yapildi "udev kurallari yeniden okundu."
        else
          sorun "udevadm control --reload basarisiz oldu."
        fi
      fi
    fi
  fi

  # 2) Kurali simdi calistir (change olayi) ve sonucu kontrol et
  f=$(provisioning_dosyasi "$ad") || { sorun "$disk icin provisioning_mode dosyasi yok."; return 1; }
  if [[ $sinif == ACILABILIR ]]; then
    calistir udevadm trigger --action=change --settle "/sys/block/$ad"
    if [[ $(<"$f") == unmap ]]; then
      yapildi "$disk TRIM kural ile acildi (provisioning_mode=unmap, DISC-MAX: $(lsblk -dno DISC-MAX "$disk" | tr -d ' '))."
    else
      sorun "Kural calistirildi ama $disk hala $(<"$f"); kural bu kutuda ise yaramiyor."
      return 1
    fi
  fi

  # 3) LVM birimleri
  lvm_yenile "$disk"

  # 4) Istege bagli fstrim denemesi
  if (( SECENEK_FSTRIM == 1 )); then
    if ! fstrim_dene "$disk"; then
      uyari "$disk icin yapilan degisiklikler geri aliniyor."
      geri_al "$disk" "$vidpid"
      return 1
    fi
  fi
  return 0
}

komut_etkinlestir() {
  local disk
  for disk in "${DISKLER[@]}"; do
    adim "Disk: $disk (inceleme)"
    disk_incele "$disk"
  done
  for disk in "${DISKLER[@]}"; do
    adim "Disk: $disk (etkinlestirme)"
    disk_etkinlestir "$disk" || true
  done
  # Etkinlestirme sonrasi son durum
  ACILABILIR_SAYISI=0
  DESTEKSIZ_SAYISI=0
  for disk in "${DISKLER[@]}"; do
    adim "Disk: $disk (son durum)"
    disk_incele "$disk"
  done
}

# ----------------------------------------------------------------------- main ---
main() {
  local sonuc
  secenekleri_oku "$@"
  onkosullari_kontrol_et "$@"
  kilit_al
  kayit_baslat "$@"
  diskleri_belirle
  if (( ${#DISKLER[@]} == 0 )); then
    bilgi "Takili USB disk yok."
    exit "$CIKIS_DISK_YOK"
  fi

  case "$KOMUT" in
    durum)       komut_durum ;;
    etkinlestir) komut_etkinlestir ;;
  esac

  adim "Bitti: $KOMUT"
  if (( SORUN_SAYISI > 0 || ACILABILIR_SAYISI > 0 )); then
    sonuc=$CIKIS_ADIM_HATASI
  elif (( DESTEKSIZ_SAYISI > 0 )); then
    sonuc=$CIKIS_DESTEK_YOK
  else
    sonuc=$CIKIS_TAMAM
  fi
  bilgi "Diskler: ${#DISKLER[@]}, acilabilir ama kapali: $ACILABILIR_SAYISI, desteklemeyen/belirlenemeyen: $DESTEKSIZ_SAYISI, sorun: $SORUN_SAYISI"
  bilgi "Sonuc: cikis kodu $sonuc. Log: $LOG_DOSYASI"
  return "$sonuc"
}

main "$@"
exit $?
