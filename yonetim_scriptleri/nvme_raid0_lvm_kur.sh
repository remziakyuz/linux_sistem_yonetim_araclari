#!/usr/bin/env bash
# Iki NVMe diski en yuksek performans icin hazirlar.
# VERI GUVENLIGI YOKTUR: RAID0'da disklerden biri bozulursa butun veri gider.
#
# Yaptigi isler (sirasiyla):
#   1. Diskleri 4K sektor formatina gecirir (nvme format). Diskteki her sey silinir.
#   2. Her diskte, 1 MiB'den baslayip diskin sonuna kadar giden tek bir bolum acar.
#   3. Bu bolumlerle RAID0 dizisi kurar (md). RAID0: veri parcalara bolunur,
#      parcalar disklere sirayla yazilir.
#   4. Diziyi mdadm.conf dosyasina yazar ve initramfs'i yeniler. Boylece dizi
#      acilista hep ayni adla (/dev/md0) gelir. initramfs: acilista kullanilan
#      ilk dosya sistemi.
#   5. Dizi uzerinde PV olusturur (LVM'in kullanacagi fiziksel alan).
#   6. VG olusturur (PV'lerden olusan alan havuzu).
#   7. LV olusturur (havuzdan ayrilan, disk gibi kullanilan alan). Duz (linear)
#      ve thick olur; thin pool ve LVM seritleme kullanilmaz.
#   8. LV uzerinde dosya sistemi acar (xfs veya ext4). RAID yapisi mkfs'e
#      elle verilir.
#   9. MOUNTPOINT verildiyse dosya sistemini baglar ve /etc/fstab'a ekler.
#  10. fstrim.timer'i acar. Bu, SSD'ye bosalan alanlari haftada bir bildirir.
#
# Her adim once mevcut durumu kontrol eder. Zaten yapilmissa atlar.
# Script defalarca calistirilabilir; ikinci calistirmada bir sey degistirmez.
# Veri silen bir islem gerekirse once onay sorar.
#
# Kullanim:
#   sudo ./nvme_raid0_lvm_kur.sh           Eksik adimlari yapar.
#   sudo ./nvme_raid0_lvm_kur.sh --yes     Onay sormaz.
#   sudo ./nvme_raid0_lvm_kur.sh --force   Yapilmis olsa bile her seyi silip
#                                          bastan kurar. Disklerdeki LVM de silinir.
#
# Ayarlar ortam degiskeni ile degistirilebilir. Ornek:
#   sudo CHUNK_KB=512 FS=ext4 MOUNTPOINT=/data ./nvme_raid0_lvm_kur.sh
set -euo pipefail

# ---------------------------------------------------------------- ayarlar ---
DISKS="${DISKS:-nvme2n1 nvme0n1}"   # Kullanilacak diskler. Sira, RAID'deki siradir.
MD_DEV="${MD_DEV:-/dev/md0}"        # RAID dizisinin adi
CHUNK_KB="${CHUNK_KB:-64}"          # Chunk: bir diske tek seferde yazilan parca (KB).
                                    #   64  : kucuk, rastgele okuma/yazma (veritabani, VM diski)
                                    #   512 : buyuk dosyalarin sirayla okunup yazilmasi
VG="${VG:-vg_nvme}"                 # VG adi
LV="${LV:-lv_data}"                 # LV adi
FS="${FS:-xfs}"                     # Dosya sistemi: xfs veya ext4
MOUNTPOINT="${MOUNTPOINT:-}"        # Baglama noktasi. Bossa 9. adim atlanir.
MOUNT_OPTS="${MOUNT_OPTS:-defaults,noatime,nofail}"
                                    #   noatime: dosya okununca erisim zamani yazilmaz
                                    #   nofail : dizi gelmezse sistem acilisi durmaz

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

# Bir blok aygitini kullanan ust aygitlar (or. nvme0n1p1 -> md0)
kullananlar() { ls "/sys/class/block/$1/holders" 2>/dev/null || true; }

# Bir aygittaki imzalar (bolum tablosu, dosya sistemi, md, LVM). Yoksa bos.
imzalar() { wipefs "$1" 2>/dev/null | tail -n +2 || true; }

# Diskin 4K sektor, metadata 0 bayt olan LBA format numarasi. Yoksa bos.
lbaf_4k() {
  nvme id-ns -H "/dev/$1" \
    | awk '/^LBA Format/ && /Metadata Size: 0 / && /Data Size: 4096 bytes/ {print $3; exit}'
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
  if command -v restorecon >/dev/null; then restorecon "$hedef"; fi
}

ONAY_ALINDI=0
onay_al() {
  [ "$ONAY_ALINDI" = 1 ] && return 0
  echo
  echo "  !!! VERI SILINECEK: $1"
  echo "  Ilgili diskler:"
  for d in $DISKS; do echo "    $(lsblk -dno NAME,SIZE,MODEL "/dev/$d")"; done
  if [ "$YES" = 1 ]; then
    bilgi "--yes verildi, onay sorulmadi."
  else
    read -r -p "  Devam etmek icin EVET yazin: " cevap
    [ "$cevap" = "EVET" ] || hata "Onay verilmedi, hicbir sey silinmedi."
  fi
  ONAY_ALINDI=1
}

# md dizisi istenen ayarlarda mi: RAID0, disk sayisi, chunk, uyeler
md_dogru_mu() {
  local m=$1 d
  [ "$(cat "/sys/block/$m/md/level" 2>/dev/null)" = raid0 ] || return 1
  [ "$(cat "/sys/block/$m/md/raid_disks")" = "$NDISK" ] || return 1
  [ "$(cat "/sys/block/$m/md/chunk_size")" = $((CHUNK_KB * 1024)) ] || return 1
  for d in $DISKS; do [ -e "/sys/block/$m/slaves/${d}p1" ] || return 1; done
  return 0
}

# Diskler bu script disinda bir sey tarafindan kullaniliyorsa durur.
# Izin verilen tek kullanim: yalnizca bu diskleri kullanan bir md dizisi ve
# (--force ile) o dizinin uzerindeki, baska PV'si olmayan bir VG.
guvenlik_kontrolu() {
  local d p pn h s uye d2 x vg
  for d in $DISKS; do
    for p in "/dev/$d" "/dev/$d"p*; do
      [ -b "$p" ] || continue
      findmnt -rn -S "$p" >/dev/null && hata "$p bagli (mount). Once ayirin."
      swapon --noheadings --show=NAME | grep -qx "$p" && hata "$p takas alani olarak kullaniliyor."
      pn=$(basename "$p")
      for h in $(kullananlar "$pn"); do
        case "$h" in
          md*)
            for s in /sys/block/"$h"/slaves/*; do
              uye=0
              for d2 in $DISKS; do case "$(basename "$s")" in "$d2"p*) uye=1 ;; esac; done
              [ "$uye" = 1 ] || hata "/dev/$h baska bir diski de kullaniyor: $(basename "$s")"
            done
            findmnt -rn -S "/dev/$h" >/dev/null && hata "/dev/$h dogrudan bagli (mount). Once ayirin."
            if [ -n "$(kullananlar "$h")" ]; then
              [ "$FORCE" = 1 ] || hata "/dev/$h uzerinde LVM var. Silip bastan kurmak icin --force kullanin."
              for x in $(kullananlar "$h"); do
                case "$x" in dm-*) ;; *) hata "/dev/$h uzerinde LVM disinda bir sey var: $x" ;; esac
              done
              vg=$(pvs --noheadings -o vg_name "/dev/$h" 2>/dev/null | tr -d ' ')
              if [ -n "$vg" ] && [ "$(vgs --noheadings -o pv_count "$vg" | tr -d ' ')" != 1 ]; then
                hata "VG $vg baska PV'ler de iceriyor. Elle kaldirin."
              fi
            fi
            ;;
          *) hata "$p baska bir aygit tarafindan kullaniliyor: $h" ;;
        esac
      done
    done
  done
}

# Disklerdeki mevcut yapiyi kaldirir: baglantilar (umount), LVM, md dizisi, md imzasi.
ESKI_UUIDLER=""
mevcut_yapiyi_kaldir() {
  local d p m mdler="" vg lv mp
  for d in $DISKS; do
    for p in /sys/block/"$d"/"$d"p*; do
      [ -e "$p" ] || continue
      for m in $(kullananlar "$(basename "$p")"); do mdler="$mdler $m"; done
    done
  done
  # shellcheck disable=SC2086
  for m in $(printf '%s\n' $mdler | sort -u); do
    ESKI_UUIDLER="$ESKI_UUIDLER $(mdadm --detail --export "/dev/$m" 2>/dev/null | sed -n 's/^MD_UUID=//p')"
    vg=$(pvs --noheadings -o vg_name "/dev/$m" 2>/dev/null | tr -d ' ')
    if [ -n "$vg" ]; then
      for lv in $(lvs --noheadings -o lv_path "$vg" | tr -d ' '); do
        for mp in $(findmnt -rn -o TARGET -S "$lv" || true); do
          calistir umount "$mp"
          if awk -v mp="$mp" '$1 !~ /^#/ && $2 == mp {f=1} END {exit !f}' /etc/fstab; then
            uyari "/etc/fstab'da $mp icin satir var. MOUNTPOINT=$mp verilmezse bu satiri elle duzeltin."
          fi
        done
      done
      calistir vgchange -an "$vg"
      calistir vgremove -ff -y "$vg"
    fi
    if pvs "/dev/$m" >/dev/null 2>&1; then calistir pvremove -ff -y "/dev/$m"; fi
    calistir mdadm --stop "/dev/$m"
  done
  for d in $DISKS; do
    for p in "/dev/$d"p*; do
      [ -b "$p" ] || continue
      if mdadm --examine "$p" >/dev/null 2>&1; then calistir mdadm --zero-superblock "$p"; fi
    done
  done
  udevadm settle
}

# ---------------------------------------------------------- on kontroller ---
[ "$(id -u)" = 0 ] || hata "Root olarak calistirin (sudo)."

case "$FS" in xfs|ext4) ;; *) hata "FS yalnizca xfs veya ext4 olabilir: $FS" ;; esac
if ! [[ "$CHUNK_KB" =~ ^[0-9]+$ ]] || (( CHUNK_KB < 4 || (CHUNK_KB & (CHUNK_KB - 1)) != 0 )); then
  hata "CHUNK_KB 2'nin kuvveti ve en az 4 olmali: $CHUNK_KB"
fi

eksik=""
for k in nvme:nvme-cli mdadm:mdadm parted:parted wipefs:util-linux findmnt:util-linux \
         blockdev:util-linux lsblk:util-linux udevadm:systemd/udev pvcreate:lvm2 \
         "mkfs.$FS:$([ "$FS" = xfs ] && echo xfsprogs || echo e2fsprogs)"; do
  command -v "${k%%:*}" >/dev/null || eksik="$eksik ${k%%:*}(${k#*:})"
done
[ -z "$eksik" ] || hata "Eksik komutlar (paket adi parantez icinde):$eksik"

NDISK=0
for d in $DISKS; do
  [[ "$d" == nvme*n* ]] || hata "Disk adi bir NVMe namespace olmali (or. nvme0n1): $d"
  [ -e "/sys/block/$d" ] || hata "Disk bulunamadi: /dev/$d"
  NDISK=$((NDISK + 1))
done
(( NDISK >= 2 )) || hata "En az 2 disk gerekli: $DISKS"

STRIPE_KB=$((CHUNK_KB * NDISK))   # Tam serit: tum disklere birer chunk
MDN=$(basename "$MD_DEV")
PARCALAR=""
for d in $DISKS; do PARCALAR="$PARCALAR /dev/${d}p1"; done
# shellcheck disable=SC2086
ILK_PARCA="$(set -- $DISKS; echo "$1")p1"

echo "Ayarlar: diskler=[$DISKS] md=$MD_DEV chunk=${CHUNK_KB}K serit=${STRIPE_KB}K"
echo "         vg=$VG lv=$LV fs=$FS mountpoint=${MOUNTPOINT:-(yok)} force=$FORCE"

# ------------------------------------------------------ 1. 4K sektor format ---
adim "1/10 Sektor boyutu (4K)"
declare -A LBAF
FORMATLANACAK=""
for d in $DISKS; do
  lbs=$(cat "/sys/block/$d/queue/logical_block_size")
  if [ "$FORCE" = 1 ]; then
    bilgi "$d: --force verildi, yeniden formatlanacak (su an $lbs bayt)."
    FORMATLANACAK="$FORMATLANACAK $d"
  elif [ "$lbs" = 4096 ]; then
    atlandi "$d zaten 4K"
  else
    bilgi "$d: su an $lbs bayt, 4K'ya gecirilecek."
    FORMATLANACAK="$FORMATLANACAK $d"
  fi
done

if [ -n "$FORMATLANACAK" ]; then
  for d in $FORMATLANACAK; do
    LBAF[$d]=$(lbaf_4k "$d")
    [ -n "${LBAF[$d]}" ] || hata "$d 4K sektor formatini desteklemiyor."
    bilgi "$d: 4K formatin numarasi ${LBAF[$d]}"
  done
  guvenlik_kontrolu
  onay_al "Diskler formatlanacak. Uzerlerindeki bolumler, RAID ve LVM silinecek."
  mevcut_yapiyi_kaldir
  nvme_ek=()
  if nvme format --help 2>&1 | grep -q -- '--force'; then nvme_ek=(--force); fi
  for d in $FORMATLANACAK; do
    calistir nvme format "/dev/$d" --lbaf="${LBAF[$d]}" "${nvme_ek[@]}"
    blockdev --rereadpt "/dev/$d" 2>/dev/null || true
    udevadm settle
    lbs=$(cat "/sys/block/$d/queue/logical_block_size")
    [ "$lbs" = 4096 ] || hata "$d formatlandi ama cekirdek hala $lbs bayt goruyor. Sistemi yeniden baslatip scripti tekrar calistirin."
    bilgi "$d: artik 4K."
  done
fi

# --------------------------------------------------------------- 2. bolum ---
adim "2/10 Bolumler (1 MiB hizali, tek bolum)"
for d in $DISKS; do
  p=${d}p1
  if [ -e "/sys/class/block/$p" ]; then
    # sysfs'teki baslangic her zaman 512 bayt birimindedir; 2048 x 512 = 1 MiB
    start=$(cat "/sys/class/block/$p/start")
    (( start % 2048 == 0 )) || hata "/dev/$p 1 MiB sinirinda baslamiyor (start=$start). Bastan kurmak icin --force."
    atlandi "/dev/$p var ve 1 MiB hizali"
  else
    if [ -n "$(imzalar "/dev/$d")" ]; then
      guvenlik_kontrolu
      onay_al "/dev/$d uzerindeki eski imzalar silinecek."
      calistir wipefs -a "/dev/$d"
    fi
    calistir parted -s -a optimal "/dev/$d" mklabel gpt mkpart md 1MiB 100% set 1 raid on
    udevadm settle
    [ -b "/dev/$p" ] || hata "/dev/$p olusmadi."
  fi
done

# ---------------------------------------------------------------- 3. RAID0 ---
adim "3/10 RAID0 dizisi ($MD_DEV, chunk ${CHUNK_KB}K)"
m=$(kullananlar "$ILK_PARCA" | grep '^md' | head -n 1 || true)
if [ -n "$m" ]; then
  md_dogru_mu "$m" || hata "/dev/$m istenen ayarlarda degil (RAID0, $NDISK disk, ${CHUNK_KB}K chunk). Bastan kurmak icin --force."
  if [ "$m" != "$MDN" ]; then
    if [ -z "$(kullananlar "$m")" ] && ! findmnt -rn -S "/dev/$m" >/dev/null && [ ! -e "/sys/block/$MDN/md" ]; then
      bilgi "Dizi /dev/$m adiyla calisiyor, $MD_DEV adiyla yeniden baslatiliyor."
      calistir mdadm --stop "/dev/$m"
      # shellcheck disable=SC2086
      calistir mdadm --assemble "$MD_DEV" $PARCALAR
    else
      hata "Dizi /dev/$m adiyla calisiyor ve kullanimda. Scripti MD_DEV=/dev/$m ile calistirin."
    fi
  else
    atlandi "$MD_DEV dogru ayarlarla calisiyor"
  fi
else
  # Dizi durmus olabilir: tum bolumlerde ayni dizinin imzasi varsa yeniden baslat.
  uuidler=$(for p in $PARCALAR; do mdadm --examine --export "$p" 2>/dev/null | sed -n 's/^MD_UUID=//p'; done)
  if [ "$(printf '%s\n' "$uuidler" | grep -c .)" = "$NDISK" ] && [ "$(printf '%s\n' "$uuidler" | sort -u | wc -l)" = 1 ]; then
    bilgi "Bolumlerde ayni dizinin imzasi var, dizi baslatiliyor."
    # shellcheck disable=SC2086
    calistir mdadm --assemble "$MD_DEV" $PARCALAR
    md_dogru_mu "$MDN" || hata "$MD_DEV istenen ayarlarda degil. Bastan kurmak icin --force."
  else
    if [ -e "/sys/block/$MDN/md" ]; then
      hata "$MD_DEV baska aygitlarla kullaniliyor. Baska bir MD_DEV verin."
    fi
    for p in $PARCALAR; do
      if [ -n "$(imzalar "$p")" ]; then
        guvenlik_kontrolu
        onay_al "$p uzerindeki eski imzalar silinecek."
        calistir wipefs -a "$p"
      fi
    done
    # shellcheck disable=SC2086
    calistir mdadm --create "$MD_DEV" --run --metadata=1.2 --level=0 \
      --raid-devices="$NDISK" --chunk="$CHUNK_KB" $PARCALAR
    udevadm settle
  fi
fi

# ------------------------------------------------- 4. mdadm.conf, initramfs ---
adim "4/10 mdadm.conf ve initramfs"
if [ -d /etc/mdadm ]; then CONF=/etc/mdadm/mdadm.conf; else CONF=/etc/mdadm.conf; fi
MD_UUID=$(mdadm --detail --export "$MD_DEV" | sed -n 's/^MD_UUID=//p')
SATIR=$(mdadm --detail --brief "$MD_DEV")
if [ -f "$CONF" ] && grep -q "UUID=$MD_UUID" "$CONF"; then
  atlandi "$CONF icinde dizi satiri var"
else
  gecici=$(mktemp "$CONF.XXXXXX")
  if [ -f "$CONF" ]; then
    # Ayni ada sahip veya eski (silinmis) dizilere ait ARRAY satirlarini cikar
    awk -v dev="$MD_DEV" -v eski="$ESKI_UUIDLER" '
      BEGIN { n = split(eski, u, " ") }
      $1 == "ARRAY" {
        if ($2 == dev) next
        for (i = 1; i <= n; i++) if (index($0, "UUID=" u[i])) next
      }
      { print }' "$CONF" > "$gecici"
  fi
  echo "$SATIR" >> "$gecici"
  dosya_degistir "$CONF" "$gecici"
  if command -v dracut >/dev/null; then
    calistir dracut -f
  elif command -v update-initramfs >/dev/null; then
    calistir update-initramfs -u
  else
    uyari "dracut veya update-initramfs bulunamadi. initramfs'i elle yenileyin."
  fi
fi

# ------------------------------------------------------------------ 5. PV ---
adim "5/10 PV ($MD_DEV, hizalama ${STRIPE_KB}K)"
if pvs "$MD_DEV" >/dev/null 2>&1; then
  pe_start=$(pvs --noheadings --units k --nosuffix -o pe_start "$MD_DEV" | tr -d ' ')
  pe_start=${pe_start%.*}
  if (( pe_start % STRIPE_KB == 0 )); then
    atlandi "$MD_DEV zaten PV (veri baslangici ${pe_start}K, hizali)"
  else
    uyari "$MD_DEV zaten PV ama veri baslangici (${pe_start}K) ${STRIPE_KB}K'nin kati degil. Duzeltmek icin --force."
  fi
else
  if [ -n "$(imzalar "$MD_DEV")" ]; then
    onay_al "$MD_DEV uzerindeki eski imzalar silinecek."
    calistir wipefs -a "$MD_DEV"
  fi
  calistir pvcreate --dataalignment "${STRIPE_KB}k" "$MD_DEV"
fi

# ------------------------------------------------------------------ 6. VG ---
adim "6/10 VG ($VG)"
pv_vg=$(pvs --noheadings -o vg_name "$MD_DEV" | tr -d ' ')
if [ "$pv_vg" = "$VG" ]; then
  atlandi "VG $VG var ve $MD_DEV uzerinde"
elif [ -n "$pv_vg" ]; then
  hata "$MD_DEV baska bir VG'ye ait: $pv_vg"
elif vgs "$VG" >/dev/null 2>&1; then
  hata "VG $VG var ama $MD_DEV uzerinde degil. Baska bir VG adi verin."
else
  calistir vgcreate -s 4M "$VG" "$MD_DEV"
fi

# ------------------------------------------------------------------ 7. LV ---
adim "7/10 LV ($VG/$LV, linear, tum alan)"
LV_DEV="/dev/$VG/$LV"
if lvs "$VG/$LV" >/dev/null 2>&1; then
  atlandi "LV $VG/$LV var ($(lvs --noheadings -o lv_size "$VG/$LV" | tr -d ' '))"
else
  calistir lvcreate -y -W y -n "$LV" -l 100%FREE "$VG"
  udevadm settle
fi

# ------------------------------------------------------- 8. dosya sistemi ---
adim "8/10 Dosya sistemi ($FS)"
dm=$(basename "$(readlink -f "$LV_DEV")")
io_min=$(cat "/sys/block/$dm/queue/minimum_io_size")
io_opt=$(cat "/sys/block/$dm/queue/optimal_io_size")
if [ "$io_min" = $((CHUNK_KB * 1024)) ] && [ "$io_opt" = $((STRIPE_KB * 1024)) ]; then
  bilgi "RAID yapisi LV'ye dogru aktarilmis (min_io=$io_min, opt_io=$io_opt)."
else
  uyari "LV'nin bildirdigi degerler beklenenden farkli (min_io=$io_min, opt_io=$io_opt). mkfs'e degerler elle verilecek."
fi
fs_tipi=$(blkid -o value -s TYPE "$LV_DEV" || true)
if [ "$fs_tipi" = "$FS" ]; then
  atlandi "$LV_DEV uzerinde zaten $FS var"
elif [ -n "$fs_tipi" ]; then
  hata "$LV_DEV uzerinde baska bir dosya sistemi var: $fs_tipi. Bastan kurmak icin --force."
elif [ "$FS" = xfs ]; then
  calistir mkfs.xfs -d "su=${CHUNK_KB}k,sw=$NDISK" "$LV_DEV"
else
  stride=$((CHUNK_KB / 4))   # 4K blok cinsinden chunk
  calistir mkfs.ext4 -b 4096 -E stride="$stride",stripe_width=$((stride * NDISK)) "$LV_DEV"
fi

# ------------------------------------------------------ 9. mount, fstab ---
adim "9/10 Baglama (mount) ve /etc/fstab"
if [ -z "$MOUNTPOINT" ]; then
  atlandi "MOUNTPOINT verilmedi, bu adim yapilmadi"
else
  if [ -d "$MOUNTPOINT" ]; then atlandi "$MOUNTPOINT dizini var"; else calistir mkdir -p "$MOUNTPOINT"; fi

  FS_UUID=$(blkid -o value -s UUID "$LV_DEV")
  FSTAB_SATIR="UUID=$FS_UUID $MOUNTPOINT $FS $MOUNT_OPTS 0 0"
  mevcut=$(awk -v mp="$MOUNTPOINT" '$1 !~ /^#/ && $2 == mp {print $1, $2, $3, $4, $5, $6}' /etc/fstab)
  if [ "$mevcut" = "$FSTAB_SATIR" ]; then
    atlandi "/etc/fstab satiri dogru"
  else
    [ -n "$mevcut" ] && bilgi "/etc/fstab'daki eski satir degistirilecek: $mevcut"
    gecici=$(mktemp /etc/fstab.XXXXXX)
    awk -v mp="$MOUNTPOINT" '!($1 !~ /^#/ && $2 == mp)' /etc/fstab > "$gecici"
    echo "$FSTAB_SATIR" >> "$gecici"
    dosya_degistir /etc/fstab "$gecici"
    if command -v systemctl >/dev/null; then calistir systemctl daemon-reload; fi
  fi

  if kaynak=$(findmnt -rn -o SOURCE --mountpoint "$MOUNTPOINT"); then
    [ "$(readlink -f "$kaynak")" = "$(readlink -f "$LV_DEV")" ] \
      || hata "$MOUNTPOINT noktasina baska bir aygit bagli: $kaynak"
    atlandi "$LV_DEV zaten $MOUNTPOINT noktasina bagli"
  else
    calistir mount "$MOUNTPOINT"
  fi
fi

# --------------------------------------------------------- 10. fstrim ---
adim "10/10 fstrim.timer"
if ! command -v systemctl >/dev/null; then
  uyari "systemctl yok, fstrim'i elle ayarlayin (or. haftalik cron ile fstrim -a)."
elif systemctl is-enabled --quiet fstrim.timer 2>/dev/null && systemctl is-active --quiet fstrim.timer; then
  atlandi "fstrim.timer acik ve calisiyor"
else
  calistir systemctl enable --now fstrim.timer
fi

# ---------------------------------------------------------------- ozet ---
adim "Ozet"
# shellcheck disable=SC2046
lsblk -o NAME,SIZE,TYPE,LOG-SEC,MIN-IO,OPT-IO,FSTYPE,MOUNTPOINTS $(for d in $DISKS; do echo "/dev/$d"; done)
echo
mdadm --detail --brief "$MD_DEV"
pvs "$MD_DEV"; vgs "$VG"; lvs "$VG"
echo
echo "Bitti."
