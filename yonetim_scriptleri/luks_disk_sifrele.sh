#!/usr/bin/env bash
# Bir diski LUKS2 ile sifreler ve kullanima hazirlar. Debian 13 icin yazildi.
# LUKS: Linux'un standart disk sifreleme bicimi. Sifre girilmeden diskteki
# veri okunamaz.
#
# Yaptigi isler (sirasiyla):
#   1. Diskin dogru ve bos (kullanilmiyor) oldugunu kontrol eder.
#   2. Eksik paketleri kurar (cryptsetup, systemd-cryptsetup, xfsprogs).
#   3. Diski LUKS2 ile sifreler. Diskteki her sey silinir. Sifre burada belirlenir.
#   4. KEYFILE verildiyse anahtar dosyasi olusturur ve diske ekler. Anahtar
#      dosyasi: sifre yerine kullanilan, rastgele icerikli dosya. Acilista sifre
#      sorulmamasini saglar.
#   5. Sifreli diski acar. Acilmis hali /dev/mapper/NAME olur.
#   6. Acilmis diskte dosya sistemi olusturur (ext4 veya xfs).
#   7. Dosya sistemini MOUNTPOINT dizinine baglar.
#   8. /etc/crypttab ve /etc/fstab'a satir ekler. Boylece disk her acilista
#      acilir ve baglanir. KEYFILE yoksa acilista sifre sorulur.
#   9. LUKS baslik yedegini alir. Baslik: diskin basinda sifreleme bilgilerinin
#      tutuldugu alan. Bozulursa veriler kurtarilamaz.
#
# Her adim once mevcut durumu kontrol eder. Zaten yapilmissa atlar.
# Script defalarca calistirilabilir; ikinci calistirmada bir sey degistirmez.
# Veri silen bir islem gerekirse once onay sorar.
#
# Kullanim:
#   sudo ./luks_disk_sifrele.sh           Eksik adimlari yapar.
#   sudo ./luks_disk_sifrele.sh --yes     Bu scriptin onay sorusunu sormaz.
#                                         Sifre yine sorulur.
#   sudo ./luks_disk_sifrele.sh --force   Disk zaten sifreli olsa bile silip
#                                         bastan sifreler. Diskteki veri gider.
#
# Ayarlar ortam degiskeni ile degistirilebilir. Ornek:
#   sudo DISK=/dev/disk/by-id/ata-XXXX FS=xfs MOUNTPOINT=/data ./luks_disk_sifrele.sh
#   sudo KEYFILE=/root/sdb.key ./luks_disk_sifrele.sh
#
# Not: /dev/sdb gibi adlar acilista degisebilir. DISK icin /dev/disk/by-id/...
# yolunu vermek daha guvenlidir. Bu yolu gormek icin: ls -l /dev/disk/by-id/
set -euo pipefail

# ---------------------------------------------------------------- ayarlar ---
DISK="${DISK:-/dev/sdb}"            # Sifrelenecek disk (ya da bolum)
NAME="${NAME:-sdb_crypt}"           # Acilmis diskin adi: /dev/mapper/NAME
FS="${FS:-ext4}"                    # Dosya sistemi: ext4 veya xfs
LABEL="${LABEL:-veri}"              # Dosya sistemi etiketi (xfs icin en fazla 12 karakter)
MOUNTPOINT="${MOUNTPOINT:-/mnt/veri}"
MOUNT_OPTS="${MOUNT_OPTS:-defaults,nofail}"
                                    #   nofail: disk acilamazsa sistem acilisi durmaz
KEYFILE="${KEYFILE:-}"              # Anahtar dosyasi yolu. Bossa 4. adim atlanir ve
                                    # acilista sifre sorulur.
AUTO="${AUTO:-1}"                   # 1: crypttab/fstab ayarlanir. 0: 8. adim atlanir.
HEADER_BACKUP="${HEADER_BACKUP:-/root/$NAME-luks-baslik.img}"

FORCE=0
YES=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --yes)   YES=1 ;;
    -h|--help) awk 'NR>1 && /^#/ {sub(/^# ?/, ""); print; next} NR>1 {exit}' "$0"; exit 0 ;;
    *) echo "HATA: bilinmeyen secenek: $arg (yardim icin --help)" >&2; exit 1 ;;
  esac
done

# -------------------------------------------------------- yardimci islevler ---
adim()     { echo; echo "=== $* ==="; }
bilgi()    { echo "  $*"; }
atlandi()  { echo "  ATLANDI (zaten yapilmis): $*"; }
uyari()    { echo "  UYARI: $*"; }
hata()     { echo "HATA: $*" >&2; exit 1; }
calistir() { echo "  CALISTIRILIYOR: $*"; "$@"; }

# Bir aygittaki imzalar (bolum tablosu, dosya sistemi, LUKS, LVM). Yoksa bos.
imzalar() { wipefs "$1" 2>/dev/null | tail -n +2 || true; }

# NAME adli acik eslemenin kullandigi disk (gercek yol). Esleme yoksa bos.
esleme_diski() {
  local d
  d=$(cryptsetup status "$NAME" 2>/dev/null | awk '$1 == "device:" {print $2}') || true
  [ -n "$d" ] && readlink -f "$d"
  return 0
}

# Dosyayi yedekleyip yerine yeni icerigi koyar. $1: hedef, $2: yeni icerikli gecici dosya
dosya_degistir() {
  local hedef=$1 yeni=$2
  if [ -f "$hedef" ]; then
    calistir cp -a "$hedef" "$hedef.yedek.$(date +%Y%m%d-%H%M%S)"
    chmod --reference="$hedef" "$yeni"
    chown --reference="$hedef" "$yeni"
  else
    chmod 644 "$yeni"
  fi
  calistir mv "$yeni" "$hedef"
}

# Tablo dosyasinda (crypttab, fstab) ilk sutunu $2 olan satiri $3 yapar.
# Satir yoksa ekler, ayniysa dokunmaz, farkliysa yedek alip degistirir.
DEGISTI=0
satir_ayarla() {
  local dosya=$1 anahtar=$2 istenen mevcut sayi yeni
  istenen=$(printf '%s\n' "$3" | awk '{$1 = $1; print}')   # bosluklari tek bosluk yapar
  mevcut=""
  [ -f "$dosya" ] && mevcut=$(awk -v k="$anahtar" '$1 !~ /^#/ && $1 == k {$1 = $1; print}' "$dosya")
  if [ "$mevcut" = "$istenen" ]; then
    atlandi "$dosya: satir zaten dogru: $istenen"
    return 0
  fi
  sayi=$(printf '%s' "$mevcut" | grep -c . || true)
  [ "$sayi" -le 1 ] || hata "$dosya icinde '$anahtar' icin birden fazla satir var. Elle duzeltin."
  yeni=$(mktemp "$dosya.XXXXXX")
  if [ -z "$mevcut" ]; then
    if [ -s "$dosya" ]; then
      cat "$dosya" >"$yeni"
      [ -z "$(tail -c1 "$dosya")" ] || echo >>"$yeni"   # son satir sonunda satir sonu yoksa ekle
    fi
    printf '%s\n' "$istenen" >>"$yeni"
    bilgi "$dosya: satir ekleniyor: $istenen"
  else
    awk -v k="$anahtar" -v s="$istenen" '$1 !~ /^#/ && $1 == k {print s; next} {print}' \
      "$dosya" >"$yeni"
    bilgi "$dosya: eski satir: $mevcut"
    bilgi "$dosya: yeni satir: $istenen"
  fi
  dosya_degistir "$dosya" "$yeni"
  DEGISTI=1
}

ONAY_ALINDI=0
onay_al() {
  [ "$ONAY_ALINDI" = 1 ] && return 0
  echo
  echo "  !!! VERI SILINECEK: $1"
  echo "  Ilgili disk:"
  lsblk -o NAME,SIZE,TYPE,FSTYPE,MODEL "$GERCEK" | sed 's/^/    /'
  local imza
  imza=$(imzalar "$GERCEK")
  if [ -n "$imza" ]; then
    echo "  Diskte bulunan imzalar (bolum tablosu, dosya sistemi vb.):"
    echo "$imza" | sed 's/^/    /'
  fi
  if [ "$YES" = 1 ]; then
    bilgi "--yes verildi, onay sorulmadi."
  else
    read -r -p "  Devam etmek icin EVET yazin: " cevap
    [ "$cevap" = "EVET" ] || hata "Onay verilmedi, hicbir sey silinmedi."
  fi
  ONAY_ALINDI=1
}

# Disk ya da bolumleri kullaniliyorsa durur (bagli, takas alani, ust aygit).
kullanim_kontrolu() {
  local p pn h
  for p in "$GERCEK" "$GERCEK"[0-9]* "$GERCEK"p[0-9]*; do
    [ -b "$p" ] || continue
    findmnt -rn -S "$p" >/dev/null && hata "$p bagli (mount). Once ayirin."
    swapon --noheadings --show=NAME | grep -qx "$p" && hata "$p takas alani olarak kullaniliyor."
    pn=$(basename "$p")
    for h in /sys/class/block/"$pn"/holders/*; do
      [ -e "$h" ] || continue
      hata "$p baska bir aygit tarafindan kullaniliyor: $(basename "$h") (LVM, RAID, acik LUKS vb.)"
    done
  done
  return 0
}

# ---------------------------------------------------------- on kontroller ---
[ "$(id -u)" = 0 ] || hata "Root olarak calistirin (sudo)."

case "$FS" in ext4|xfs) ;; *) hata "FS yalnizca ext4 veya xfs olabilir: $FS" ;; esac
case "$AUTO" in 0|1) ;; *) hata "AUTO yalnizca 0 veya 1 olabilir: $AUTO" ;; esac
if [ "$FS" = xfs ] && [ "${#LABEL}" -gt 12 ]; then hata "xfs etiketi en fazla 12 karakter olabilir: $LABEL"; fi
case "$MOUNTPOINT" in /*) ;; *) hata "MOUNTPOINT tam yol olmali (/ ile baslamali): $MOUNTPOINT" ;; esac
if [ -n "$KEYFILE" ]; then
  case "$KEYFILE" in /*) ;; *) hata "KEYFILE tam yol olmali (/ ile baslamali): $KEYFILE" ;; esac
fi
ESLEME="/dev/mapper/$NAME"

# ------------------------------------------------------ 1. disk kontrolu ---
adim "1. Disk kontrolu: $DISK"
[ -b "$DISK" ] || hata "$DISK bulunamadi ya da bir disk degil."
GERCEK=$(readlink -f "$DISK")
TUR=$(lsblk -dno TYPE "$GERCEK")
case "$TUR" in
  disk|part) ;;
  *) hata "$GERCEK bir disk ya da bolum degil (turu: $TUR)." ;;
esac
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS,MODEL "$GERCEK" | sed 's/^/    /'

# Sistemin kendi diski (/ dosya sisteminin bulundugu disk) olmamali
KOK=$(findmnt -nvo SOURCE /)
if lsblk -nso KNAME "$KOK" 2>/dev/null | grep -qx "$(lsblk -dno KNAME "$GERCEK")"; then
  hata "$GERCEK sistemin kendi diski (/ bunun uzerinde). Bu disk sifrelenemez."
fi
bilgi "Disk bulundu ve sistem diski degil."

# --------------------------------------------------------- 2. paketler ---
adim "2. Paketler"
paketler="cryptsetup"
[ "$FS" = xfs ] && paketler="$paketler xfsprogs"
[ "$FS" = ext4 ] && paketler="$paketler e2fsprogs"
[ "$AUTO" = 1 ] && paketler="$paketler systemd-cryptsetup"   # crypttab'i acilista okuyan parca
eksik=""
for p in $paketler; do
  if dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed"; then
    atlandi "$p kurulu."
  else
    eksik="$eksik $p"
  fi
done
if [ -n "$eksik" ]; then
  calistir apt-get update
  # shellcheck disable=SC2086
  calistir apt-get install -y $eksik
fi

# ----------------------------------------------------- 3. LUKS sifreleme ---
adim "3. LUKS2 sifreleme"
if cryptsetup isLuks "$GERCEK" && [ "$FORCE" = 0 ]; then
  atlandi "$GERCEK zaten LUKS ile sifreli (UUID $(cryptsetup luksUUID "$GERCEK"))."
else
  if cryptsetup isLuks "$GERCEK"; then
    onay_al "--force verildi. $GERCEK bastan sifrelenecek. Diskteki tum veri kalici olarak silinir."
    if [ "$(esleme_diski)" = "$GERCEK" ]; then
      for mp in $(findmnt -rn -o TARGET -S "$ESLEME" || true); do calistir umount "$mp"; done
      calistir cryptsetup close "$NAME"
    fi
  else
    onay_al "$GERCEK sifrelenecek. Diskteki tum veri kalici olarak silinir."
  fi
  kullanim_kontrolu
  bilgi "Simdi diskin sifresini belirleyeceksiniz. Bu sifre kaybolursa veriye ulasilamaz."
  if [ "$YES" = 1 ]; then
    calistir cryptsetup luksFormat --type luks2 --batch-mode --verify-passphrase "$GERCEK"
  else
    calistir cryptsetup luksFormat --type luks2 "$GERCEK"
  fi
  udevadm settle
fi
LUKS_UUID=$(cryptsetup luksUUID "$GERCEK")

# --------------------------------------------------- 4. anahtar dosyasi ---
adim "4. Anahtar dosyasi"
if [ -z "$KEYFILE" ]; then
  atlandi "KEYFILE verilmedi. Acilista sifre sorulacak."
else
  if [ -f "$KEYFILE" ]; then
    [ -s "$KEYFILE" ] || hata "$KEYFILE var ama bos. Silin ya da baska bir yol verin."
    atlandi "$KEYFILE zaten var."
  else
    calistir mkdir -p "$(dirname "$KEYFILE")"
    yeni=$(mktemp "$KEYFILE.XXXXXX")
    chmod 400 "$yeni"
    dd if=/dev/urandom of="$yeni" bs=512 count=1 status=none
    calistir mv "$yeni" "$KEYFILE"
  fi
  if [ "$(stat -c '%a %U %G' "$KEYFILE")" = "400 root root" ]; then
    atlandi "$KEYFILE izinleri dogru (400 root:root)."
  else
    calistir chown root:root "$KEYFILE"
    calistir chmod 400 "$KEYFILE"
  fi
  if cryptsetup open --test-passphrase --key-file "$KEYFILE" "$GERCEK" 2>/dev/null; then
    atlandi "Anahtar dosyasi zaten diske ekli."
  else
    bilgi "Diskin mevcut sifresi sorulacak."
    calistir cryptsetup luksAddKey "$GERCEK" "$KEYFILE"
  fi
  uyari "Anahtar dosyasi sistem diskinde duruyor. Sistem diski sifreli degilse, bu"
  uyari "disk bilgisayarla birlikte calinirsa veri okunabilir."
fi

# ------------------------------------------------------ 5. diski acma ---
adim "5. Sifreli diski acma: $ESLEME"
acik=$(esleme_diski)
if [ -n "$acik" ]; then
  [ "$acik" = "$GERCEK" ] || hata "$NAME adi baska bir disk icin kullaniliyor ($acik). NAME= ile baska ad verin."
  atlandi "$ESLEME zaten acik."
else
  if [ -n "$KEYFILE" ]; then
    calistir cryptsetup open --key-file "$KEYFILE" "$GERCEK" "$NAME"
  else
    bilgi "Diskin sifresi sorulacak."
    calistir cryptsetup open "$GERCEK" "$NAME"
  fi
  udevadm settle
fi

# --------------------------------------------------- 6. dosya sistemi ---
adim "6. Dosya sistemi: $FS"
mevcut_fs=$(blkid -p -o value -s TYPE "$ESLEME" 2>/dev/null || true)
if [ -z "$mevcut_fs" ]; then
  if [ "$FS" = ext4 ]; then
    calistir mkfs.ext4 -L "$LABEL" "$ESLEME"
  else
    calistir mkfs.xfs -L "$LABEL" "$ESLEME"
  fi
  udevadm settle
elif [ "$mevcut_fs" = "$FS" ]; then
  atlandi "$ESLEME uzerinde zaten $FS var."
else
  hata "$ESLEME uzerinde baska bir dosya sistemi var ($mevcut_fs), istenen: $FS. Bastan kurmak icin --force kullanin."
fi

# ----------------------------------------------------------- 7. baglama ---
adim "7. Baglama: $MOUNTPOINT"
if [ -d "$MOUNTPOINT" ]; then
  atlandi "$MOUNTPOINT dizini var."
else
  calistir mkdir -p "$MOUNTPOINT"
fi
kaynak=$(findmnt -rn -o SOURCE --mountpoint "$MOUNTPOINT" || true)
if [ -n "$kaynak" ]; then
  [ "$(readlink -f "$kaynak")" = "$(readlink -f "$ESLEME")" ] \
    || hata "$MOUNTPOINT baska bir aygit icin kullaniliyor: $kaynak"
  atlandi "$ESLEME zaten $MOUNTPOINT dizinine bagli."
else
  baska=$(findmnt -rn -o TARGET -S "$ESLEME" | head -n1 || true)
  [ -z "$baska" ] || hata "$ESLEME zaten baska bir dizine bagli: $baska. Once ayirin ya da MOUNTPOINT=$baska verin."
  if [ -n "$(ls -A "$MOUNTPOINT")" ]; then
    uyari "$MOUNTPOINT bos degil. Baglama sonrasi icindeki dosyalar gorunmez olur (silinmez)."
  fi
  calistir mount "$ESLEME" "$MOUNTPOINT"
fi

# ----------------------------------------------- 8. crypttab ve fstab ---
adim "8. Acilista otomatik acma ve baglama (/etc/crypttab, /etc/fstab)"
if [ "$AUTO" = 0 ]; then
  atlandi "AUTO=0 verildi, dosyalara dokunulmadi."
else
  # Ayni diski ya da ayni dizini kullanan baska bir satir varsa durur
  if [ -f /etc/crypttab ]; then
    diger=$(awk -v n="$NAME" -v u="UUID=$LUKS_UUID" '$1 !~ /^#/ && $1 != n && $2 == u' /etc/crypttab)
    [ -z "$diger" ] || hata "/etc/crypttab'da bu disk baska bir adla var: $diger. Elle duzeltin ya da NAME= verin."
  fi
  diger=$(awk -v s="$ESLEME" -v m="$MOUNTPOINT" '$1 !~ /^#/ && $1 != s && $2 == m' /etc/fstab)
  [ -z "$diger" ] || hata "/etc/fstab'da $MOUNTPOINT icin baska bir satir var: $diger. Elle duzeltin."

  satir_ayarla /etc/crypttab "$NAME" "$NAME UUID=$LUKS_UUID ${KEYFILE:-none} luks,nofail"
  if [ "$FS" = ext4 ]; then gecis=2; else gecis=0; fi   # acilista fsck: ext4 evet, xfs gerekmez
  satir_ayarla /etc/fstab "$ESLEME" "$ESLEME $MOUNTPOINT $FS $MOUNT_OPTS 0 $gecis"

  if [ "$DEGISTI" = 1 ]; then
    calistir systemctl daemon-reload
  else
    atlandi "Dosyalar degismedi, systemctl daemon-reload gerekmedi."
  fi
  if ! findmnt --verify --tab-file /etc/fstab >/dev/null 2>&1; then
    uyari "findmnt --verify /etc/fstab icinde sorun buldu. Ayrinti: findmnt --verify"
  fi
fi

# --------------------------------------------------- 9. baslik yedegi ---
adim "9. LUKS baslik yedegi: $HEADER_BACKUP"
calistir mkdir -p "$(dirname "$HEADER_BACKUP")"
yeni=$(mktemp -u "$HEADER_BACKUP.XXXXXX")   # luksHeaderBackup var olan dosyaya yazmaz
cryptsetup luksHeaderBackup "$GERCEK" --header-backup-file "$yeni"
chmod 400 "$yeni"
if [ -f "$HEADER_BACKUP" ] && cmp -s "$yeni" "$HEADER_BACKUP"; then
  rm -f "$yeni"
  atlandi "Yedek zaten guncel."
else
  if [ -f "$HEADER_BACKUP" ]; then
    calistir mv "$HEADER_BACKUP" "$HEADER_BACKUP.eski.$(date +%Y%m%d-%H%M%S)"
  fi
  calistir mv "$yeni" "$HEADER_BACKUP"
fi
uyari "Bu yedegi baska bir diske ya da USB bellege kopyalayin. Yedek bu diskte"
uyari "kalirsa disk bozuldugunda ise yaramaz."

# --------------------------------------------------------------- ozet ---
adim "Ozet"
cryptsetup status "$NAME" | sed 's/^/  /'
echo
df -h "$MOUNTPOINT" | sed 's/^/  /'
echo
bilgi "Elle kapatmak icin: umount $MOUNTPOINT && cryptsetup close $NAME"
bilgi "Elle acmak icin   : cryptsetup open $DISK $NAME && mount $ESLEME $MOUNTPOINT"
