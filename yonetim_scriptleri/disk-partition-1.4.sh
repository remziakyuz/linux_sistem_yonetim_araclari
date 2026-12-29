#!/usr/bin/env bash
#==============================================================================
#  İsim          : disk-partition-1.4.sh
#  Açıklama      : Disklere hizalı tek bölümlük GPT (isteğe bağlı LVM bayrağı ve
#                  pvcreate) ya da ad, aralık, bayrak ve dosya sistemi türüyle
#                  tanımlanan çok bölümlü GPT yerleşimi uygular; çok yollu
#                  (multipath) aygıtları destekler. mdadm ile RAID 0/1/5/6/10
#                  dizisi oluşturur, mdadm.conf'a ekler, dosya sistemi oluşturup
#                  bağlar ve fstab'a UUID ile yazar. LVM diski, grubu ve
#                  birimi kurar; LVM grubunu çalışırken yeni diske taşır. Bağlı, swap, LVM/RAID/LUKS
#                  üyesi ya da sistem diskine hiçbir koşulda dokunmaz; dolu
#                  diski yalnızca açık zorlama ile siler; zaten istenen durumda
#                  olan disk, dizi, dosya sistemi ve fstab kaydını atlar.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2018-11-08
#  Güncelleme    : 2026-12-25
#  Sürüm         : 1.4
#  Gereksinimler : bash >= 4.4, parted, util-linux (lsblk, wipefs, findmnt,
#                  blkid); isteğe bağlı gdisk (sgdisk), lvm2, mdadm, kpartx,
#                  xfsprogs/e2fsprogs
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : disk-partition-1.4.sh <komut> [seçenekler]
#                  Yardım: disk-partition-1.4.sh help
#
#  Yerine geçtiği scriptler:
#    disk-partition-1.1.sh, disk-partition-1.2.sh, disk-partition-1.3.sh (önceki sürüm),
#    bolumle.sh, create-raid0.sh, mdadm-raid5-vg_depo.sh,
#    vg_depo-lv-xfs-kurulum.sh, vg_data01_zvol_gecis.sh
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="1.4"
readonly SCRIPT_FIRST_DATE="2018-11-08"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='Güvenli disk bölümleme: tek bölümlük ya da çok bölümlü GPT, LVM PV hazırlığı ve mdadm yazılım RAID kurulumu'

#==============================================================================
# ORTAK ÇEKİRDEK - bütün araçlarda aynıdır (kaynak/ortak.inc)
#==============================================================================

# Cron, systemd ve "env -i" altında eksik kalan ortam tamamlanır.
if [[ -z ${HOME:-} ]]; then
    HOME="$(getent passwd "$EUID" 2>/dev/null | cut -d: -f6)" || HOME=""
    [[ -n $HOME ]] || HOME=/
    export HOME
fi
case ":${PATH:-}:" in
    *:/usr/sbin:*) ;;
    *) export PATH="${PATH:-/usr/local/bin:/usr/bin:/bin}:/usr/local/sbin:/usr/sbin:/sbin" ;;
esac
# Komut çıktıları dile göre değişmesin (ondalık virgül, çevrilmiş iletiler);
# Türkçe harfler doğru sayılsın diye UTF-8 korunur.
unset LANGUAGE
if [[ $(LC_ALL=C.UTF-8 locale charmap 2>/dev/null) == UTF-8 ]]; then export LC_ALL=C.UTF-8; else export LC_ALL=C; fi

# BETIK_ADI: script standart girdiden çalıştırıldığında (self_as_user) kendi adını buradan alır.
readonly SCRIPT_NAME="${BETIK_ADI:-${0##*/}}"
readonly SCRIPT_AUTHOR="Remzi AKYUZ tarafindan tasarlanmistir"
readonly SCRIPT_EMAIL="remzi@akyuz.tech"

# Genel seçenekler (her komutta geçerli)
# shellcheck disable=SC2034  # bazı değişkenleri yalnızca bazı komutlar okur
{
    DRY_RUN=0
    ASSUME_YES=0
    FORCE=0
    QUIET=0
    VERBOSE=0
    LOG_FILE=""
    CHANGED=0
}

# İç durum
_TMP_PATHS=()
_RUNDIR=""
_LOCK_FD=""
_LOG_BUF=()
_LOG_DEFAULT=""
NO_LOG="${BETIK_NO_LOG:-0}"
: "${USAGE_EXIT:=2}"

# shellcheck disable=SC2034
if [[ -t 2 && -z ${NO_COLOR:-} ]]; then
    C_RESET=$'\033[0m' C_BOLD=$'\033[1m' C_RED=$'\033[31m'
    C_YEL=$'\033[33m' C_GRN=$'\033[32m' C_CYN=$'\033[36m'
else
    C_RESET='' C_BOLD='' C_RED='' C_YEL='' C_GRN='' C_CYN=''
fi

#------------------------------------------------------------------------------
# Günlükleme: iletiler stderr'e, veri stdout'a yazılır.
#------------------------------------------------------------------------------
# --log-file verilmediyse günlük, sistemde ilk değişiklik yapıldığında açılır;
# yalnızca okuyan komutlar ve deneme kipi günlük dosyası oluşturmaz.
_log_file_write() {
    local line f=${LOG_FILE:-}
    printf -v line '%(%F %T)T [%s] %s' -1 "$1" "$2"
    if [[ -z $f ]]; then
        if (( NO_LOG || DRY_RUN )) || [[ $1 == AYRINTI ]]; then return 0; fi
        if [[ -z $_RUNDIR || ! -e $_RUNDIR/gunluk ]]; then
            if (( ${#_LOG_BUF[@]} < 200 )); then _LOG_BUF+=("$line"); fi
            return 0
        fi
        f="$(<"$_RUNDIR/gunluk")"
        [[ -n $f ]] || return 0
    fi
    { printf '%s\n' "$line" >>"$f"; } 2>/dev/null || true
}
_log_arm() {
    local dir f size
    if (( NO_LOG || DRY_RUN )) || [[ -n ${LOG_FILE:-} || -z $_RUNDIR || -e $_RUNDIR/gunluk ]]; then return 0; fi
    if (( EUID == 0 )); then dir=/var/log/yonetim-araclari
    else dir="${XDG_STATE_HOME:-$HOME/.local/state}/yonetim-araclari"; fi
    f="$dir/${SCRIPT_NAME%-[0-9]*}.log"
    if ! { install -d -m 0750 "$dir" && : >>"$f"; } 2>/dev/null; then
        : >"$_RUNDIR/gunluk" 2>/dev/null || true
        return 0
    fi
    chmod 0640 "$f" 2>/dev/null || true
    size="$(stat -c %s "$f" 2>/dev/null)" || size=0
    if (( size > 5242880 )); then mv -f -- "$f" "$f.1" 2>/dev/null || true; fi
    printf '%s' "$f" >"$_RUNDIR/gunluk"
    {
        printf '%(%F %T)T [BASLADI] %s %s (pid %s)\n' -1 "$SCRIPT_NAME" "$SCRIPT_VERSION" "$$"
        if (( ${#_LOG_BUF[@]} )); then printf '%s\n' "${_LOG_BUF[@]}"; fi
    } >>"$f" 2>/dev/null || true
    _LOG_BUF=()
}
log() {
    _log_file_write BILGI "$*"
    (( QUIET )) && return 0
    printf '%s[BİLGİ]%s %s\n' "$C_CYN" "$C_RESET" "$*" >&2
}
dbg() {
    (( VERBOSE )) || return 0
    _log_file_write AYRINTI "$*"
    printf '[AYRINTI] %s\n' "$*" >&2
}
warn() {
    _log_file_write UYARI "$*"
    printf '%s[UYARI]%s %s\n' "$C_YEL" "$C_RESET" "$*" >&2
}
err() {
    _log_file_write HATA "$*"
    printf '%s[HATA]%s  %s\n' "$C_RED" "$C_RESET" "$*" >&2
}
step_done() {
    local tag=YAPILDI
    if (( DRY_RUN )); then tag=YAPILACAK; else _log_arm; fi
    _log_file_write "$tag" "$*"
    (( QUIET )) && return 0
    printf '%s[%s]%s %s\n' "$C_GRN" "$tag" "$C_RESET" "$*" >&2
}
step_skip() {
    _log_file_write ATLANDI "$*"
    (( QUIET )) && return 0
    printf '[ATLANDI] %s\n' "$*" >&2
}
section() {
    (( QUIET )) && return 0
    printf '\n%s== %s ==%s\n' "$C_BOLD" "$*" "$C_RESET"
}

# die: çalışma hatası (1); die_usage: kullanım/doğrulama hatası (2).
_mark_handled() {
    if [[ -n $_RUNDIR && -d $_RUNDIR ]]; then : >"$_RUNDIR/handled" 2>/dev/null || true; fi
}
die()       { err "$*"; _mark_handled; exit "${RUNTIME_EXIT:-1}"; }
die_usage() { err "$*"; err "Yardım için: $SCRIPT_NAME help"; _mark_handled; exit "$USAGE_EXIT"; }

_on_err() {
    local rc=$1 line=$2 cmd=$3
    if [[ -n $_RUNDIR && -e $_RUNDIR/handled ]]; then
        rm -f "$_RUNDIR/handled" 2>/dev/null || true
        return 0
    fi
    # Alt kabuktaki ( "$(...)" ) hata sonucu etkiliyorsa üst kabuk ayrıca bildirir.
    if (( BASH_SUBSHELL )); then
        dbg "Alt kabukta hata: satır $line, çıkış kodu $rc, komut: $cmd"
        return 0
    fi
    err "Beklenmeyen hata: satır $line, çıkış kodu $rc, komut: $cmd"
}
_on_exit() {
    local rc=$?
    local p
    trap - ERR
    if [[ -n $_RUNDIR && -s $_RUNDIR/gunluk ]]; then _log_file_write BITTI "çıkış kodu $rc"; fi
    if (( VERBOSE )); then
        if (( ! CHANGED )); then dbg "Sistemde değişiklik yapılmadı."
        elif (( DRY_RUN )); then dbg "Deneme kipi: değişiklik gerekiyor, uygulanmadı."
        else dbg "Sistemde değişiklik yapıldı."; fi
    fi
    # Araca özgü temizlik (ör. bağlı anlık görüntüyü çözmek) geçici dosyalar silinmeden ÖNCE.
    if declare -F cleanup_hook >/dev/null; then cleanup_hook || true; fi
    for p in "${_TMP_PATHS[@]+"${_TMP_PATHS[@]}"}"; do
        if [[ -n $p && -e $p ]]; then rm -rf -- "$p" 2>/dev/null || true; fi
    done
    if [[ -n $_RUNDIR && -d $_RUNDIR ]]; then rm -rf -- "$_RUNDIR" 2>/dev/null || true; fi
    exit "$rc"
}
trap '_on_err $? $LINENO "$BASH_COMMAND"' ERR
trap '_on_exit' EXIT
trap 'err "Kesildi (SIGINT)"; exit 130' INT
trap 'err "Sonlandırıldı (SIGTERM)"; exit 143' TERM

_init_rundir() {
    local base
    for base in "${XDG_RUNTIME_DIR:-}" "${TMPDIR:-/tmp}" /var/tmp; do
        [[ -n $base && -d $base && -w $base ]] || continue
        _RUNDIR="$(mktemp -d "$base/.${SCRIPT_NAME%%.*}.XXXXXX" 2>/dev/null)" && return 0
    done
    _RUNDIR=""
    die "Geçici dizin oluşturulamadı (${TMPDIR:-/tmp} ve /var/tmp dolu ya da yazılamıyor olabilir)."
}

#------------------------------------------------------------------------------
# Yardımcılar
#------------------------------------------------------------------------------
have_cmd() { command -v "$1" >/dev/null 2>&1; }

# Değiştiren komutların gerektirdiği araçlar. Deneme kipinde yalnızca uyarır.
need_cmd() {
    local c missing=()
    for c in "$@"; do have_cmd "$c" || missing+=("$c"); done
    (( ${#missing[@]} == 0 )) && return 0
    if (( DRY_RUN )); then
        warn "Eksik araç (deneme kipinde yok sayıldı): ${missing[*]}"
        return 0
    fi
    die "Gerekli araç bulunamadı: ${missing[*]}"
}

# Okuma için zorunlu araç: deneme kipinde de gereklidir.
need_cmd_ro() {
    local c missing=()
    for c in "$@"; do have_cmd "$c" || missing+=("$c"); done
    (( ${#missing[@]} == 0 )) || die "Gerekli araç bulunamadı: ${missing[*]}"
}

require_root() {
    (( EUID == 0 )) && return 0
    if (( DRY_RUN )); then
        warn "Root yetkisi gerekecek (deneme kipinde yok sayıldı): ${*:-bu işlem}"
        return 0
    fi
    die "Bu işlem root yetkisi gerektiriyor: sudo $SCRIPT_NAME ${*:-}"
}

# Komutu çalıştırır; deneme kipinde yalnızca gösterir.
run() {
    if (( DRY_RUN )); then
        printf '[DENEME] %s (uygulanmadı)\n' "$(_quote "$@")" >&2
        return 0
    fi
    _log_arm
    dbg "Çalıştırılıyor: $(_quote "$@")"
    "$@"
}
# Kabuk ifadesi (boru hattı vb.) çalıştırır; deneme kipinde yalnızca gösterir.
run_sh() {
    if (( DRY_RUN )); then
        printf '[DENEME] %s (uygulanmadı)\n' "$1" >&2
        return 0
    fi
    _log_arm
    dbg "Çalıştırılıyor: $1"
    bash -o pipefail -c "$1"
}
_quote() {
    local out="" a
    for a in "$@"; do
        if [[ $a =~ ^[A-Za-z0-9_./:=,@%+-]+$ ]]; then out+="$a "; else out+="$(printf '%q' "$a") "; fi
    done
    printf '%s' "${out% }"
}

# systemd birim dosyasındaki ExecStart satırı için tırnaklama. _quote burada kullanılmaz:
# systemd kabuk kaçışlarını (ör. \*) tanımaz ve ters bölüyü değerin içinde bırakır.
sd_quote() {
    local a out=""
    for a in "$@"; do
        a=${a//\\/\\\\}; a=${a//\"/\\\"}; a=${a//%/%%}; a=${a//\$/\$\$}
        out+="${out:+ }\"$a\""
    done
    printf '%s' "$out"
}

# self_as_user <kullanıcı> <komut> [seçenek...]: bu scripti o kullanıcının yetkisiyle çalıştırır.
# Kullanıcının ev dizinine root yetkisiyle yazılmaz: kullanıcı oraya, başka bir dosyayı
# gösteren sembolik bağ koymuş olabilir. Script, kullanıcının okuyamadığı bir yerde
# durabileceği için standart girdiden verilir.
self_as_user() {
    local u=$1 h self
    local -a o=(--no-log)
    shift
    h=$(getent passwd "$u" | cut -d: -f6) || h=""
    [[ -n $h ]] || die "Kullanıcının ev dizini bulunamadı: $u"
    self=$(readlink -f -- "$0")
    if (( DRY_RUN )); then o+=(-n); fi
    if (( ASSUME_YES )); then o+=(-y); fi
    if (( FORCE )); then o+=(-f); fi
    if (( QUIET )); then o+=(-q); fi
    if (( VERBOSE )); then o+=(-v); fi
    ( cd / && runuser -u "$u" -- env -u XDG_RUNTIME_DIR -u XDG_STATE_HOME -u XDG_CONFIG_HOME -u TMPDIR \
        HOME="$h" USER="$u" LOGNAME="$u" BETIK_ADI="$SCRIPT_NAME" bash -s -- "${o[@]}" "$@" <"$self" )
}

# Onay: --yes ile atlanır; TTY yoksa ve --yes verilmemişse kullanım hatası.
confirm() {
    local msg="$1" ans=""
    (( ASSUME_YES )) && return 0
    if (( DRY_RUN )); then
        log "Onay gerekecek: $msg"
        return 0
    fi
    [[ -t 0 ]] || die_usage "Onay gerekiyor ama terminal yok: '$msg'. Otomatik kullanım için --yes verin."
    read -r -p "$msg [e/H]: " ans || true
    case "${ans,,}" in
        e|evet|y|yes) return 0 ;;
        *) log "İptal edildi."; exit 1 ;;
    esac
}

# Takip edilen geçici dosya/dizin; ad değişkene yazılır (alt kabuk kullanılmaz).
mktemp_tracked() {
    local __var=$1 __kind=${2:-file} __p
    local __base="${_RUNDIR:-${TMPDIR:-/tmp}}"
    if [[ $__kind == dir ]]; then
        __p="$(mktemp -d "$__base/tmp.XXXXXX")" || die "Geçici dizin oluşturulamadı."
    else
        __p="$(mktemp "$__base/tmp.XXXXXX")" || die "Geçici dosya oluşturulamadı."
    fi
    _TMP_PATHS+=("$__p")
    printf -v "$__var" '%s' "$__p"
}

# Aynı anda tek kopya çalışmasını sağlar. /tmp kullanılmaz.
acquire_lock() {
    local name="${1:-${SCRIPT_NAME%%.*}}" dir f
    (( DRY_RUN )) && return 0
    have_cmd flock || { warn "flock yok; kilit alınmadan devam ediliyor."; return 0; }
    local -a lock_dirs=("${XDG_RUNTIME_DIR:-}" /run/lock "$HOME/.cache")
    # root her zaman aynı yeri kullanır: cron ile elle çalıştırılan kopya birbirini görmelidir.
    if (( EUID == 0 )); then lock_dirs=(/run/lock /run "$HOME/.cache"); fi
    for dir in "${lock_dirs[@]}"; do
        [[ -n $dir && -d $dir && -w $dir ]] && break
        dir=""
    done
    [[ -n $dir ]] || { mkdir -p "$HOME/.cache" && dir="$HOME/.cache"; }
    f="$dir/$name.lock"
    exec {_LOCK_FD}>"$f" || die "Kilit dosyası açılamadı: $f"
    flock -n "$_LOCK_FD" || die "Başka bir kopya çalışıyor (kilit: $f)."
}

# Karakter sayan hizalama (printf %-Ns bayt sayar).
pad() {
    local s="$1" w="$2" n
    n=$(( w - ${#s} )); (( n < 0 )) && n=0
    printf '%s%*s' "$s" "$n" ''
}

timestamp() { printf '%(%Y%m%d-%H%M%S)T' -1; }

# tcp_open <sunucu> <port> [saniye]: TCP bağlantısı kurulabiliyor mu?
tcp_open() {
    # shellcheck disable=SC2016  # $1/$2 iç kabukta genişler
    timeout "${3:-4}" bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$1" "$2" 2>/dev/null
}

#------------------------------------------------------------------------------
# Doğrulayıcılar
#------------------------------------------------------------------------------
is_uint()     { [[ $1 =~ ^[0-9]+$ ]]; }
is_port()     { is_uint "$1" && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
is_ipv4() {
    local ip=$1 o
    [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
}
is_cidr() {
    local ip=${1%/*} pfx=${1##*/}
    [[ $1 == */* ]] && is_ipv4 "$ip" && is_uint "$pfx" && (( 10#$pfx <= 32 ))
}
is_hostname() { [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]; }
# Yalnız rakam ve noktadan oluşan değer ad sayılmaz: 300.1.1.1 hatalı bir IP adresidir.
is_host()     { is_ipv4 "$1" || { [[ ! $1 =~ ^[0-9.]+$ ]] && is_hostname "$1"; }; }
is_name()     { [[ $1 =~ ^[A-Za-z0-9_][A-Za-z0-9_.@-]*$ ]]; }

# Silinmesi, üzerine yazılması ya da toplu izin değişikliği sistemi bozacak dizinler.
# Sembolik bağ, "..", "//" ve sondaki "/" çözülerek karşılaştırılır.
is_system_dir() {
    local p d
    for d in "$(realpath -ms -- "$1")" "$(readlink -m -- "$1")"; do
        [[ -n $d ]] || continue
        p=$d
        [[ $p != /run/media/*/* ]] || continue
        case "$p/" in
            /bin/*|/sbin/*|/lib/*|/lib64/*|/usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib64/*|/usr/libexec/*|\
            /boot/*|/dev/*|/proc/*|/sys/*|/etc/ssh/*|/etc/pam.d/*|/etc/security/*|/etc/selinux/*|/etc/systemd/*|\
            /var/lib/rpm/*|/var/lib/dpkg/*|/var/lib/systemd/*|/var/lib/selinux/*) return 0 ;;
        esac
        # Tek bileşenli yollar ile sistemin ilk düzey dizinleri (/var/www gibi veri dizinleri değil).
        [[ ! $p =~ ^/[^/]*$ && ! $p =~ ^/(usr|run)/[^/]+$ ]] || return 0
        [[ ! $p =~ ^/var/(lib|log|cache|spool|run|lock|mail|db|adm|tmp)$ ]] || return 0
    done
    return 1
}

# Yolun durduğu fiziksel diskler (bölüm, LVM ve şifreli birimin altına kadar iner).
# Ağ dosya sisteminde ya da bilinmiyorsa boş döner.
phys_disks() {
    local src
    src=$(df -P -- "$1" 2>/dev/null | awk 'NR == 2 { print $1 }') || return 0
    [[ $src == /dev/* ]] || return 0
    lsblk -nrso KNAME,TYPE -- "$src" 2>/dev/null | awk '$2 == "disk" { print $1 }' | sort -u || true
}

# Bir hesabın ev dizininin kendisi mi?
is_home_dir() {
    awk -F: -v d="$(readlink -m -- "$1")" '$6 == d { f = 1 } END { exit !f }' /etc/passwd
}

# Bu oturum SSH ile açıldıysa SSH_PEER_IP, SSH_LOCAL_IP ve SSH_LOCAL_PORT dolar ve 0 döner.
# sudo SSH_CONNECTION değişkenini siler; bu yüzden üst süreçlerin ortamına da bakılır.
# shellcheck disable=SC2034  # her araç bu değerlerin hepsini kullanmaz
SSH_PEER_IP="" SSH_LOCAL_IP="" SSH_LOCAL_PORT=""
ssh_session() {
    local c=${SSH_CONNECTION:-} pid=$PPID
    while [[ -z $c && $pid -gt 1 ]]; do
        c=$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null | sed -n 's/^SSH_CONNECTION=//p' | head -n1) || c=""
        pid=$(awk '/^PPid:/ { print $2 }' "/proc/$pid/status" 2>/dev/null) || break
        [[ -n $pid ]] || break
    done
    [[ -n $c ]] || return 1
    # shellcheck disable=SC2034
    read -r SSH_PEER_IP _ SSH_LOCAL_IP SSH_LOCAL_PORT <<<"$c"
    SSH_PEER_IP=${SSH_PEER_IP#::ffff:} SSH_LOCAL_IP=${SSH_LOCAL_IP#::ffff:}
}

# Değer bekleyen seçeneğin değerini doğrular: optval "$1" "${2-}"
optval() {
    [[ $# -ge 2 && -n $2 && $2 != --* ]] || die_usage "'$1' seçeneği bir değer gerektiriyor."
}

# Seçenek ve argüman almayan komutlar için.
no_args() { (( $# == 0 )) || die_usage "Bu komut argüman almaz: $*"; }

#------------------------------------------------------------------------------
# Parola / gizli bilgi: komut satırından asla alınmaz.
#   read_secret VAR "istem" [dosya]
#------------------------------------------------------------------------------
read_secret() {
    local __var=$1 __prompt=$2 __file=${3:-} __val="" __mode
    if [[ -n $__file ]]; then
        [[ -f $__file && -r $__file ]] || die_usage "Parola dosyası okunamıyor: $__file"
        __mode="$(stat -c '%a' "$__file")"
        [[ $__mode =~ ^[46]00$ ]] || die_usage "Parola dosyasının izni 600 veya 400 olmalı (şu an $__mode): $__file"
        IFS= read -r __val <"$__file" || true
    elif [[ -t 0 ]]; then
        IFS= read -r -s -p "$__prompt: " __val || true
        printf '\n' >&2
    else
        IFS= read -r __val || true
    fi
    [[ -n $__val ]] || die_usage "Boş parola kabul edilmez."
    printf -v "$__var" '%s' "$__val"
}

#------------------------------------------------------------------------------
# "Önce kontrol, sonra işlem" yardımcıları. Değişiklik olduğunda CHANGED=1.
#------------------------------------------------------------------------------
_mode_eq() { (( 8#$1 == 8#$2 )); }

# Bu dizinlerdeki her dosya, adı ne olursa olsun okunur ya da çalıştırılır.
# Yedek yanlarına konursa eski ayar da etkin kalır; bu yüzden ayrı yerde durur.
_backup_base() {
    local d="/var/backups/yonetim-araclari"
    case "$1" in
        */.bashrc.d/*)
            d="${XDG_STATE_HOME:-$HOME/.local/state}/yonetim-araclari"
            if (( ! DRY_RUN )); then install -d -m 0700 "$d${1%/*}" || die "Yedek dizini oluşturulamadı: $d${1%/*}"; fi
            printf '%s' "$d$1" ;;
        /etc/logrotate.d/*|/etc/cron.hourly/*|/etc/cron.daily/*|/etc/cron.weekly/*|/etc/cron.monthly/*|\
        /etc/pki/ca-trust/source/*|/etc/pki/trust/anchors/*|/usr/local/share/ca-certificates/*|\
        /etc/systemd/system/*.d/*|/etc/NetworkManager/system-connections/*|\
        /etc/NetworkManager/dispatcher.d/*|/etc/dnsmasq.d/*|/etc/xinetd.d/*|/etc/init.d/*|\
        /etc/pcp/pmlogger/control.d/*|/etc/pcp/pmie/control.d/*|\
        /etc/opt/*/policies/*|/etc/chromium/policies/*|/etc/chromium-browser/policies/*)
            if (( ! DRY_RUN )); then install -d -m 0700 "$d${1%/*}" || die "Yedek dizini oluşturulamadı: $d${1%/*}"; fi
            printf '%s' "$d$1" ;;
        *)  printf '%s' "$1" ;;
    esac
}

backup_file() {
    local f=$1 b base
    [[ -e $f ]] || return 0
    local i=1
    base="$(_backup_base "$f")"
    b="$base.yedek-$(timestamp)"
    # Aynı saniyedeki ikinci yedek ilkini ezmesin.
    while [[ -e $b ]]; do b="$base.yedek-$(timestamp).$i"; i=$(( i + 1 )); done
    run cp -a -- "$f" "$b"
    (( DRY_RUN )) || log "Yedek alındı: $b"
}

# install_if_changed <kaynak> <hedef> [kip] [sahip:grup]
install_if_changed() {
    local src=$1 dest=$2 mode=${3:-0644} owner=${4:-} cur_mode cur_owner tmp
    [[ -d $dest ]] && die "Hedef bir dizin, dosya bekleniyordu: $dest"
    # Hedef sembolik bağ ise bağ korunur, gösterdiği dosya değiştirilir.
    if [[ -L $dest ]]; then dest="$(readlink -f -- "$dest")" || die "Sembolik bağ çözülemedi: $2"; fi
    if [[ -e $dest ]] && (( ! FORCE )); then
        cur_mode="$(stat -c '%a' "$dest")"
        cur_owner="$(stat -c '%U:%G' "$dest")"
        if cmp -s "$src" "$dest"; then
            if _mode_eq "$cur_mode" "$mode" && [[ -z $owner || $owner == "$cur_owner" ]]; then
                step_skip "$dest zaten güncel"
                return 0
            fi
            run chmod "$mode" "$dest"
            [[ -z $owner ]] || run chown "$owner" "$dest"
            step_done "$dest izin/sahiplik düzeltildi"
            CHANGED=1
            return 0
        fi
        if (( VERBOSE )); then
            # Herkesin okuyamadığı dosyada parola olabilir; içeriği ekrana yazılmaz.
            if (( (8#$mode & 4) && (8#$cur_mode & 4) )); then diff -u "$dest" "$src" >&2 || true
            else dbg "$dest gizli bilgi içerebilir; farkı gösterilmedi."; fi
        fi
        backup_file "$dest"
    elif [[ -e $dest ]] && ! cmp -s "$src" "$dest"; then
        # --force ile de olsa farklı içeriğin üzerine yedeksiz yazılmaz.
        backup_file "$dest"
    fi
    # Sahip verilmediyse var olan dosyanın sahibi korunur.
    if [[ -z $owner && -e $dest ]] && (( EUID == 0 )); then owner="$(stat -c '%u:%g' "$dest")"; fi
    # Önce yanına yazılır, sonra tek adımda yerine taşınır: yarım dosya kalmaz.
    if (( DRY_RUN )); then
        run install -D -m "$mode" ${owner:+-o "${owner%%:*}" -g "${owner##*:}"} "$src" "$dest"
    else
        tmp="$dest.yeni.$$"
        _TMP_PATHS+=("$tmp")
        run install -D -m "$mode" ${owner:+-o "${owner%%:*}" -g "${owner##*:}"} "$src" "$tmp"
        run mv -f -- "$tmp" "$dest"
        if have_cmd restorecon && [[ -e /sys/fs/selinux/enforce ]]; then restorecon -F "$dest" 2>/dev/null || true; fi
    fi
    step_done "$dest yazıldı"
    CHANGED=1
}

# write_if_changed <hedef> [kip] [sahip:grup]  (içerik stdin'den)
write_if_changed() {
    local dest=$1 mode=${2:-0644} owner=${3:-} tmp
    mktemp_tracked tmp
    cat >"$tmp"
    # İçeriği üreten komut başarısız olduysa dolu dosya boş dosyayla ezilmesin.
    if [[ ! -s $tmp && -s $dest ]]; then die "Üretilen içerik boş; $dest değiştirilmedi."; fi
    install_if_changed "$tmp" "$dest" "$mode" "$owner"
}

# ensure_line <dosya> <satır>: tam satır yoksa sona ekler.
ensure_line() {
    local f=$1 line=$2
    if [[ -f $f ]] && grep -qxF -- "$line" "$f"; then
        step_skip "$f içinde satır zaten var: $line"
        return 0
    fi
    backup_file "$f"
    if (( DRY_RUN )); then
        printf '[DENEME] %s dosyasına eklenecek: %s (uygulanmadı)\n' "$f" "$line" >&2
    else
        # Son satır satır sonu karakteriyle bitmiyorsa yeni satır ona yapışmasın.
        if [[ -s $f && -n $(tail -c 1 -- "$f") ]]; then printf '\n' >>"$f" || die "Yazılamadı: $f"; fi
        printf '%s\n' "$line" >>"$f" || die "Yazılamadı: $f"
    fi
    step_done "$f dosyasına eklendi: $line"
    CHANGED=1
}

# ensure_dir <dizin> [kip] [sahip:grup]
ensure_dir() {
    local d=$1 mode=${2:-0755} owner=${3:-}
    if [[ -d $d ]]; then
        local fixed=0
        if ! _mode_eq "$(stat -c '%a' "$d")" "$mode"; then run chmod "$mode" "$d"; fixed=1; fi
        if [[ -n $owner && $(stat -c '%U:%G' "$d") != "$owner" && $(stat -c '%u:%g' "$d") != "$owner" ]]; then run chown "$owner" "$d"; fixed=1; fi
        if (( fixed )); then step_done "$d izin/sahiplik düzeltildi"; CHANGED=1; else step_skip "$d zaten var"; fi
        return 0
    fi
    run install -d -m "$mode" ${owner:+-o "${owner%%:*}" -g "${owner##*:}"} "$d"
    step_done "$d oluşturuldu"
    CHANGED=1
}

# ensure_new_dir <dizin> [kip] [sahip:grup]
# Kullanıcının seçtiği dizinler için: yoksa verilen kiple oluşturur, varsa
# iznine ve sahibine dokunmaz (ör. /tmp ya da ortak bir dizin verilmiş olabilir).
ensure_new_dir() {
    if [[ -d $1 ]]; then step_skip "$1 zaten var"; return 0; fi
    ensure_dir "$@"
}

#------------------------------------------------------------------------------
# Paket yönetimi
#------------------------------------------------------------------------------
pkg_manager() {
    local m
    for m in dnf yum apt-get zypper; do have_cmd "$m" && { printf '%s' "$m"; return 0; }; done
    return 1
}
# Paket veritabanı paket yöneticisine göre seçilir: RPM tabanlı sistemlerde
# dpkg de kurulu olabilir ve boş dpkg veritabanı her paketi "yok" gösterir.
pkg_installed() {
    case "$(pkg_manager 2>/dev/null || true)" in
        dnf|yum|zypper) rpm -q --quiet "$1" 2>/dev/null ;;
        apt-get) [[ $(dpkg-query -W -f='${Status}' "$1" 2>/dev/null) == "install ok installed" ]] ;;
        *) return 1 ;;
    esac
}
# ensure_pkgs <paket>... : yalnızca eksikleri kurar; apt'de update yalnızca eksik varsa.
ensure_pkgs() {
    local p missing=() pm bad=0
    for p in "$@"; do pkg_installed "$p" || missing+=("$p"); done
    if (( ${#missing[@]} == 0 )) && (( ! FORCE )); then
        step_skip "Paketler zaten kurulu: $*"
        return 0
    fi
    (( ${#missing[@]} )) || missing=("$@")
    pm="$(pkg_manager)" || die "Paket yöneticisi bulunamadı."
    local extra=()
    case "$pm" in
        dnf|yum)
            if (( FORCE )); then run "$pm" -y reinstall "${missing[@]}" || run "$pm" -y install "${missing[@]}" || bad=1
            else run "$pm" -y install "${missing[@]}" || bad=1; fi ;;
        apt-get)
            if (( FORCE )); then extra=(--reinstall); fi
            run env DEBIAN_FRONTEND=noninteractive apt-get update -q || warn "Paket listesi tam yenilenemedi; var olan listeyle sürdürülüyor."
            run env DEBIAN_FRONTEND=noninteractive apt-get install -y "${extra[@]+"${extra[@]}"}" "${missing[@]}" || bad=1 ;;
        zypper)
            if (( FORCE )); then extra=(--force); fi
            run zypper --non-interactive install "${extra[@]+"${extra[@]}"}" "${missing[@]}" || bad=1 ;;
    esac
    (( bad == 0 )) || die "Paketler kurulamadı: ${missing[*]} (depo ayarını ve paket adlarını denetleyin)."
    step_done "Paketler kuruldu: ${missing[*]}"
    CHANGED=1
}

#------------------------------------------------------------------------------
# systemd
#------------------------------------------------------------------------------
svc_enable_now() {
    local u=$1
    if systemctl is-enabled -q "$u" 2>/dev/null && systemctl is-active -q "$u" 2>/dev/null; then
        step_skip "$u zaten etkin ve çalışıyor"
        return 0
    fi
    run systemctl enable --now "$u"
    step_done "$u etkinleştirildi ve başlatıldı"
}
# svc_restart_if <değişti_mi> <birim>
svc_restart_if() {
    local changed=$1 u=$2
    if (( changed || FORCE )); then
        run systemctl restart "$u"
        step_done "$u yeniden başlatıldı"
    else
        step_skip "$u yapılandırması değişmedi; yeniden başlatılmadı"
    fi
}
daemon_reload_if() {
    if (( $1 )); then run systemctl daemon-reload; step_done "systemd yeniden yüklendi"
    else step_skip "birim dosyaları değişmedi; daemon-reload yapılmadı"; fi
}

#------------------------------------------------------------------------------
# Python bulucu (RHEL 8'de yalnızca platform-python vardır)
#------------------------------------------------------------------------------
find_python() {
    local p
    for p in python3 /usr/libexec/platform-python python3.12 python3.11 python3.9 python3.6; do
        if have_cmd "$p"; then command -v "$p"; return 0; fi
    done
    return 1
}

#------------------------------------------------------------------------------
# Yardım çatısı
#------------------------------------------------------------------------------
_usage_common() {
    cat <<EOF || true

GENEL SEÇENEKLER (her komutla kullanılabilir)
    -n, --dry-run      Değişiklik yapmadan yapılacakları gösterir
    -y, --yes          Onay sorularını evet kabul eder (betik/cron kullanımı)
    -f, --force        Zaten yapılmış olsa bile işlemi yeniden uygular
    -q, --quiet        Bilgi iletilerini gizler (uyarı ve hatalar görünür)
    -v, --verbose      Ayrıntılı çıktı; dosya farklarını gösterir
        --log-file F   Bütün iletileri F dosyasına da ekler
        --no-log       Varsayılan günlük dosyasını yazmaz
    -h, --help         Bu yardımı gösterir
    -V, --version      Sürümü gösterir

DAVRANIŞ
    Değişiklik yapan her adım önce mevcut durumu denetler; işlem zaten
    yapılmışsa [ATLANDI], yapıldıysa [YAPILDI] olarak raporlanır.
    Değiştirilen yapılandırma dosyalarının önce yedeği alınır
    (<dosya>.yedek-YYYYAAGG-SSDDss). Sistemi değiştiren her çalıştırma
    günlüğe yazılır: root ise /var/log/yonetim-araclari/, değilse
    ~/.local/state/yonetim-araclari/ dizinine.

ÇIKIŞ KODLARI
EOF
    if [[ $USAGE_EXIT == 3 ]]; then
        cat <<EOF || true
    0 NORMAL | 1 UYARI | 2 KRİTİK | 3 BİLİNMİYOR/kullanım hatası (Nagios)
EOF
    else
        cat <<EOF || true
    0 başarılı | 1 çalışma hatası | 2 kullanım/doğrulama hatası
EOF
    fi
    cat <<EOF || true

HAKKINDA
    Tasarım      : $SCRIPT_AUTHOR
    E-posta      : $SCRIPT_EMAIL
    İlk sürüm    : $SCRIPT_FIRST_DATE
    Güncelleme   : $SCRIPT_UPDATE_DATE
    Sürüm        : $SCRIPT_VERSION
EOF
}

usage() {
    cat <<EOF || true
$SCRIPT_NAME - $SCRIPT_PURPOSE
EOF
    usage_body
    _usage_common
}

show_version() {
    printf '%s %s\n%s\n%s\nİlk sürüm: %s | Güncelleme: %s\n' \
        "$SCRIPT_NAME" "$SCRIPT_VERSION" "$SCRIPT_AUTHOR" "$SCRIPT_EMAIL" \
        "$SCRIPT_FIRST_DATE" "$SCRIPT_UPDATE_DATE"
}

#------------------------------------------------------------------------------
# Giriş: genel seçenekleri ayıkla, komutu dispatch'e ver.
#------------------------------------------------------------------------------
ARGS=()
_parse_global() {
    ARGS=()
    while (( $# )); do
        case "$1" in
            -n|--dry-run|--deneme)   DRY_RUN=1 ;;
            -y|--yes|--evet)         ASSUME_YES=1 ;;
            -f|--force|--zorla)      FORCE=1 ;;
            -q|--quiet|--sessiz)     QUIET=1 ;;
            -v|--verbose|--ayrintili) VERBOSE=1 ;;
            --log-file)              optval "$@"; LOG_FILE=$2; shift ;;
            --log-file=*)            LOG_FILE=${1#*=} ;;
            -h|--help|--yardim)      usage; exit 0 ;;
            --no-log|--gunluk-yok)   NO_LOG=1 ;;
            -V|--version|--surum)    show_version; exit 0 ;;
            --)                      shift; ARGS+=("$@"); break ;;
            *)                       ARGS+=("$1") ;;
        esac
        shift
    done
    if [[ -n $LOG_FILE ]]; then
        : >>"$LOG_FILE" 2>/dev/null || die_usage "Günlük dosyasına yazılamıyor: $LOG_FILE"
    fi
}

ana() {
    _init_rundir
    _parse_global "$@"
    set -- "${ARGS[@]+"${ARGS[@]}"}"
    # Varsayılan komutu olan araçlarda "arac --secenek" biçimi varsayılan komuta gider.
    if [[ -n ${DEFAULT_CMD:-} && ${1:-} == -* ]]; then set -- "$DEFAULT_CMD" "$@"; fi
    local cmd="${1:-${DEFAULT_CMD:-}}"
    if (( $# )); then shift; fi
    case "$cmd" in
        "")                  usage >&2; exit "$USAGE_EXIT" ;;
        help|yardim|yardım)  usage; exit 0 ;;
        version|surum|sürüm) show_version; exit 0 ;;
    esac
    dispatch "$cmd" "$@"
}

#==============================================================================
# disk-partition - güvenli GPT bölümleme, yazılım RAID, LVM kurma ve taşıma
#==============================================================================
readonly FSTAB="/etc/fstab"

#------------------------------------------------------------------------------
# Güvenlik denetimleri
#------------------------------------------------------------------------------
resolve_disk() {  # yol -> gerçek blok aygıtı (yalnızca disk/mpath/dm/loop)
    local d=$1 real type
    [[ -b $d ]] || die_usage "Blok aygıt değil: $d"
    real=$(readlink -f -- "$d")
    type=$(lsblk -dnro TYPE -- "$real" 2>/dev/null || true)
    [[ $type =~ ^(disk|mpath|loop|dm|lvm)$ ]] || die_usage "$d bir disk değil (tür: ${type:-?}); bölüm üzerinde bölüm oluşturulmaz."
    printf '%s' "$real"
}

root_disks() {  # / ve /boot'un üzerinde durduğu tüm üst aygıtlar
    local m src
    for m in / /boot /boot/efi; do
        src=$(findmnt -nro SOURCE -- "$m" 2>/dev/null || true)
        [[ -n $src && -b $src ]] || continue
        lsblk -nrspo NAME -- "$src" 2>/dev/null || true
    done | sort -u
}

# blk_field PTTYPE|FSTYPE|PARTLABEL AYGIT: önce lsblk (udev kaydı), boşsa blkid
# ile aygıttan okur. RHEL 8'de loop aygıtlarının udev kaydı boştur.
blk_field() {
    local v tag
    v=$(lsblk -dnro "$1" -- "$2" 2>/dev/null || true)
    if [[ -z $v ]]; then
        case "$1" in PTTYPE) tag=PTTYPE ;; FSTYPE) tag=TYPE ;; *) tag=PART_ENTRY_NAME ;; esac
        v=$(blkid -p -s "$tag" -o value -- "$2" 2>/dev/null || true)
    fi
    printf '%s' "$v"
}

# Aygıt ya da altındakilerden biri bağlı, swap, LVM/RAID/LUKS üyesi ya da
# başka bir aygıtın altındaysa kullanımda sayılır.
disk_in_use() {
    local d=$1 name mp fs holders
    if root_disks | grep -qxF -- "$d"; then IN_USE_WHY="sistem (kök/boot) diski"; return 0; fi
    while read -r name fs mp; do
        if [[ -n $mp ]]; then IN_USE_WHY="$name bağlı: $mp"; return 0; fi
        case "$fs" in
            LVM2_member|linux_raid_member|crypto_LUKS|swap|zfs_member|ceph_bluestore)
                IN_USE_WHY="$name $fs içeriyor"; return 0 ;;
        esac
    done < <(lsblk -nrpo NAME -- "$d" 2>/dev/null | while IFS= read -r name; do
        # Sütunlar ayrı okunur: boş FSTYPE bağlama noktasını kaydırıp bağlı
        # aygıtı boş göstermesin.
        fs=$(blk_field FSTYPE "$name"); mp=$(lsblk -dnro MOUNTPOINT -- "$name" 2>/dev/null || true)
        printf '%s %s %s\n' "$name" "${fs:--}" "$mp"
    done)
    holders=$(find "/sys/class/block/${d##*/}/holders" -mindepth 1 -maxdepth 1 -printf '%f ' 2>/dev/null || true)
    if [[ -n $holders ]]; then IN_USE_WHY="üzerinde başka aygıt var: $holders"; return 0; fi
    if grep -qs -- "$d" /proc/swaps; then IN_USE_WHY="swap olarak kullanılıyor"; return 0; fi
    return 1
}

has_data() {  # bölüm tablosu ya da dosya sistemi imzası var mı
    local pt fs
    pt=$(blk_field PTTYPE "$1"); fs=$(blk_field FSTYPE "$1")
    [[ -n $pt || -n $fs ]] && return 0
    [[ -n $(lsblk -nro NAME -- "$1" 2>/dev/null | sed 1d) ]]
}

# Yıkıcı işlemden önce tüm diskleri denetler; sorun varsa hiçbirine dokunmaz.
precheck_disks() {
    local d bad=0
    for d in "$@"; do
        if disk_in_use "$d"; then err "$d KULLANIMDA ($IN_USE_WHY); dokunulmayacak."; bad=1; continue; fi
        if has_data "$d"; then
            if (( FORCE )); then warn "$d üzerinde mevcut bölüm tablosu/imza SİLİNECEK (--force)."
            else err "$d üzerinde bölüm tablosu ya da imza var: $(blk_field PTTYPE "$d") $(blk_field FSTYPE "$d"). Silmek için --force."; bad=1; fi
        fi
    done
    (( bad == 0 )) || exit 1
}

settle() {
    if (( DRY_RUN )); then return 0; fi
    partprobe -- "$1" >/dev/null 2>&1 || true
    if [[ $(lsblk -dnro TYPE -- "$1") == mpath || $1 == /dev/dm-* ]] && have_cmd kpartx; then kpartx -a -- "$1" >/dev/null 2>&1 || true; fi
    udevadm settle --timeout=30 2>/dev/null || sleep 2
}

# RHEL 8'de loop aygıtının bölümleri "part" değil "loop" türünde görünür.
parts_of() {
    lsblk -nrpo NAME,TYPE -- "$1" 2>/dev/null | awk 'NR > 1 && ($2 == "part" || $2 == "dm" || $1 ~ /loop[0-9]+p[0-9]+$/) { print $1 }' || true
}
part_of() {  # disk, n -> n. bölüm aygıtı
    parts_of "$1" | sed -n "${2}p" || true
}

wipe_disk() {
    local p
    # Bölümlerin içindeki imzalar da silinir; yoksa aynı yerden başlayan yeni bölümde eski dosya sistemi görünür.
    for p in $(parts_of "$1"); do run wipefs -a -- "$p" >/dev/null; done
    run wipefs -a -- "$1" >/dev/null
    run sgdisk --zap-all -- "$1" >/dev/null 2>&1 || true
}

#------------------------------------------------------------------------------
# list / status
#------------------------------------------------------------------------------
cmd_list() {
    (( $# == 0 )) || die_usage "list seçenek almaz."
    local roots
    roots=$(root_disks | xargs)
    section "Blok Aygıtlar"
    # RHEL 8'deki lsblk PTTYPE (bölüm tablosu türü) sütununu tanımaz.
    local cols=NAME,TYPE,SIZE,FSTYPE,PTTYPE,PARTLABEL,MOUNTPOINT,MODEL help
    help=$(lsblk --help 2>/dev/null || true)
    if [[ $help != *PTTYPE* ]]; then cols=${cols/PTTYPE,/}; fi
    lsblk -o "$cols" -e 7,11
    section "Boş (bölümlenebilir) diskler"
    local d n=0
    while read -r d; do
        [[ -n $d ]] || continue
        if ! disk_in_use "$d" && ! has_data "$d"; then printf '  %-24s %s\n' "$d" "$(lsblk -dnro SIZE -- "$d")"; n=$(( n + 1 )); fi
    done < <(lsblk -dnpro NAME,TYPE | awk '$2 == "disk" || $2 == "mpath" { print $1 }')
    (( n )) || printf '  (yok)\n'
    printf '\n  Sistem diski: %s\n' "${roots:-?}"
}

cmd_status() {
    (( $# == 0 )) || die_usage "status seçenek almaz."
    section "Yazılım RAID (/proc/mdstat)"
    if [[ -r /proc/mdstat ]]; then cat /proc/mdstat; else printf '  md modülü yüklü değil\n'; fi
    if have_cmd pvs; then section "LVM PV"; pvs 2>/dev/null || printf '  (root gerekebilir)\n'; fi
}

#------------------------------------------------------------------------------
# gpt - diske tek bölümlük GPT
#------------------------------------------------------------------------------
cmd_gpt() {
    local name="" lvm=0 pv=0 d p cur_n cur_name cur_flags
    local -a disks=() todo=()
    while (( $# )); do
        case "$1" in
            --name)     optval "$@"; name=$2; shift 2 ;;
            --lvm)      lvm=1; shift ;;
            --pvcreate) lvm=1; pv=1; shift ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) disks+=("$1"); shift ;;
        esac
    done
    (( ${#disks[@]} )) || die_usage "En az bir disk verin: $SCRIPT_NAME gpt /dev/sdX [/dev/sdY ...]"
    [[ -z $name || $name =~ ^[A-Za-z0-9_.-]{1,36}$ ]] || die_usage "Geçersiz --name (en fazla 36 karakter, harf/rakam/_.-)."
    need_cmd parted lsblk wipefs
    (( ! pv )) || need_cmd pvcreate
    local -a real=()
    for d in "${disks[@]}"; do real+=("$(resolve_disk "$d")"); done
    disks=("${real[@]}")
    require_root "gpt"

    # Zaten istenen biçimde olanları ayıkla
    for d in "${disks[@]}"; do
        cur_n=$(parts_of "$d" | wc -l)
        if [[ $(blk_field PTTYPE "$d") == gpt ]] && (( cur_n == 1 )) && (( ! FORCE )); then
            p=$(part_of "$d" 1)
            cur_name=$(blk_field PARTLABEL "$p")
            cur_flags=$(parted -sm -- "$d" print 2>/dev/null | awk -F: '$1 == "1" { print $7 }' || true)
            if [[ ( -z $name || $cur_name == "$name" ) && ( $lvm -eq 0 || $cur_flags == *lvm* ) ]]; then
                step_skip "$d zaten tek bölümlük GPT ($p${cur_name:+, ad: $cur_name}${cur_flags:+, bayrak: ${cur_flags%;}})"
                if (( pv )); then ensure_pv "$p" sor; fi
                continue
            fi
        fi
        todo+=("$d")
    done
    (( ${#todo[@]} )) || return 0
    precheck_disks "${todo[@]}"
    lsblk -o NAME,SIZE,TYPE,FSTYPE,MODEL -- "${todo[@]}" 2>/dev/null || true
    confirm "${todo[*]} üzerinde YENİ GPT bölüm tablosu oluşturulacak (mevcut veri kaybolur). Sürdürülsün mü?"
    for d in "${todo[@]}"; do
        local -a gcmd=(parted -s -a optimal -- "$d" mklabel gpt mkpart "${name:-${d##*/}}" 0% 100%)
        (( ! lvm )) || gcmd+=(set 1 lvm on)
        if has_data "$d"; then wipe_disk "$d"; fi
        run "${gcmd[@]}"
        settle "$d"
        p=$(part_of "$d" 1)
        step_done "$d bölümlendi${p:+: $p}"
        if (( pv )); then
            if [[ -z $p ]] && (( ! DRY_RUN )); then warn "$d bölüm aygıtı görünmedi; pvcreate atlandı."; continue; fi
            ensure_pv "${p:-${d}1}"
        fi
    done
    if (( ! DRY_RUN && ! QUIET )); then lsblk -o NAME,SIZE,TYPE,PARTLABEL,FSTYPE -- "${todo[@]}"; fi
}

ensure_pv() {  # bölüm [sor]
    if pvs --noheadings -o pv_name 2>/dev/null | awk '{ print $1 }' | grep -qxF -- "$1"; then
        step_skip "$1 zaten LVM PV"
        return 0
    fi
    # "sor": bölüm bu çalıştırmada oluşturulmadı; içinde veri olabilir.
    if [[ ${2:-} == sor ]]; then
        local imza
        imza=$(wipefs -n -- "$1" 2>/dev/null | awk 'NR > 1 { print $(NF >= 4 ? 3 : NF) }' | paste -sd' ' || true)
        # PTTYPE'a bakılmaz: bölümde, üzerinde durduğu diskin tablo türünü gösterir.
        if [[ -z $imza ]]; then imza=$(blk_field FSTYPE "$1"); fi
        if [[ -n $imza ]]; then die "$1 içinde veri var ($imza); LVM PV yapılmadı. Silinmesini istiyorsanız -f verin."; fi
        confirm "$1 bölümü LVM PV yapılsın mı? İçinde tanınmayan veri varsa silinir."
    fi
    # -y: silme onayı alındı; pvcreate ayrıca soru sorup beklememeli.
    run pvcreate -y -- "$1"
    step_done "LVM PV oluşturuldu: $1"
}

#------------------------------------------------------------------------------
# layout - birden çok bölüm
#------------------------------------------------------------------------------
# --part AD:BAŞLANGIÇ:BİTİŞ[:bayrak,bayrak][:dstürü]  (ör. pv1:0%:50%:lvm  data:70%:90%::xfs)
cmd_layout() {
    local d="" spec pname start end flags fstype f i=0 expect
    local -a parts=() pcmd=()
    while (( $# )); do
        case "$1" in
            --part) optval "$@"; parts+=("$2"); shift 2 ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) [[ -z $d ]] || die_usage "Yalnızca bir disk verilebilir."; d=$1; shift ;;
        esac
    done
    [[ -n $d ]] || die_usage "Disk zorunlu: $SCRIPT_NAME layout /dev/sdX --part ..."
    (( ${#parts[@]} )) || die_usage "En az bir --part AD:BAŞLANGIÇ:BİTİŞ[:bayraklar][:dstürü] verin."
    need_cmd parted lsblk wipefs
    d=$(resolve_disk "$d")
    pcmd=(parted -s -a optimal -- "$d" mklabel gpt)
    for spec in "${parts[@]}"; do
        IFS=':' read -r pname start end flags fstype <<<"$spec"
        [[ $pname =~ ^[A-Za-z0-9_.-]{1,36}$ ]] || die_usage "Geçersiz bölüm adı: '$pname' ($spec)"
        [[ $start =~ ^[0-9]+(\.[0-9]+)?(%|MiB|GiB|TiB|MB|GB|TB|s)$ && $end =~ ^([0-9]+(\.[0-9]+)?(%|MiB|GiB|TiB|MB|GB|TB|s)|-1s)$ ]] || die_usage "Geçersiz başlangıç/bitiş: $spec (ör. 0% 50%, 1MiB 20GiB)"
        [[ -z $fstype || $fstype =~ ^(xfs|ext4|ext2|btrfs|fat32|linux-swap|ntfs)$ ]] || die_usage "Geçersiz dosya sistemi türü: $fstype"
        i=$(( i + 1 ))
        pcmd+=(mkpart "$pname" ${fstype:+"$fstype"} "$start" "$end")
        for f in ${flags//,/ }; do
            [[ $f =~ ^(lvm|raid|boot|esp|bios_grub|swap|msftdata|hidden)$ ]] || die_usage "Geçersiz bayrak: $f"
            pcmd+=(set "$i" "$f" on)
        done
    done
    require_root "layout"
    # Idempotent: aynı sayıda ve aynı adlarla bölüm varsa atla.
    expect=$(for spec in "${parts[@]}"; do printf '%s ' "${spec%%:*}"; done)
    if [[ $(blk_field PTTYPE "$d") == gpt ]] && (( ! FORCE )); then
        local cur
        cur=$(parted -sm -- "$d" print 2>/dev/null | awk -F: 'NR > 2 { printf "%s ", $6 }' || true)
        if [[ $cur == "$expect" ]]; then
            step_skip "$d üzerinde bu adlarla bölümler zaten var: $expect"
            log "Boyut, bayrak ve dosya sistemi türü karşılaştırılmadı; var olan yerleşim (yeniden kurmak için -f, veri silinir):"
            parted -s -- "$d" unit MiB print >&2 || true
            return 0
        fi
    fi
    precheck_disks "$d"
    confirm "$d üzerinde YENİ GPT ve ${#parts[@]} bölüm oluşturulacak (mevcut veri kaybolur). Sürdürülsün mü?"
    if has_data "$d"; then wipe_disk "$d"; fi
    run "${pcmd[@]}"
    settle "$d"
    step_done "$d bölümlendi: $expect"
    if (( ! DRY_RUN && ! QUIET )); then parted -s -- "$d" print; fi
}

# mount_fs AYGIT DİZİN TÜR FSTAB SEÇENEKLER
mount_fs() {
    local dev=$1 mnt=$2 fs=$3 opts=$5 uuid src
    src=$(findmnt -nro SOURCE -M "$mnt" 2>/dev/null || true)
    if [[ -z $src ]]; then ensure_new_dir "$mnt" 0755; fi
    if [[ -n $src ]]; then
        if [[ $(readlink -f -- "$src") != "$(readlink -f -- "$dev")" ]]; then die "$mnt dizinine başka bir aygıt bağlı: $src"; fi
        step_skip "$mnt zaten bağlı"
    else run mount -o "$opts" -- "$dev" "$mnt"; step_done "$dev -> $mnt bağlandı"; fi
    if (( ! $4 )); then return 0; fi
    uuid=$(blkid -s UUID -o value -- "$dev" 2>/dev/null || true)
    if (( DRY_RUN )) && [[ -z $uuid ]]; then uuid="<UUID>"; fi
    [[ -n $uuid ]] || die "$dev dosya sistemi UUID'si okunamadı."
    if awk -v m="$mnt" '$1 !~ /^#/ && $2 == m { f = 1 } END { exit !f }' "$FSTAB"; then
        step_skip "$FSTAB içinde $mnt için kayıt zaten var"
        if ! awk -v m="$mnt" -v u="UUID=$uuid" -v d="$dev" '$1 !~ /^#/ && $2 == m && ($1 == u || $1 == d) { f = 1 } END { exit !f }' "$FSTAB"; then warn "$FSTAB içindeki $mnt kaydı bu dosya sistemini göstermiyor; elle bakın."; fi
    else
        ensure_line "$FSTAB" "UUID=$uuid  $mnt  $fs  $opts  0 0"
        (( DRY_RUN )) || systemctl daemon-reload 2>/dev/null || true
    fi
}

#------------------------------------------------------------------------------
# raid - mdadm yazılım RAID
#------------------------------------------------------------------------------
# RAID5/6 varsayılan önbelleği (256 sayfa) ve tek işlemci kullanımı hızlı disklerde dar boğazdır.
tune_raid() {
    local name rule t threads cache=8192
    threads=$(nproc); if (( threads > 8 )); then threads=8; fi
    name=$(readlink -f -- "$1"); name=${name##*/}
    rule="/etc/udev/rules.d/60-md-raid-tune.rules"
    mktemp_tracked t
    printf 'ACTION=="add|change", SUBSYSTEM=="block", KERNEL=="md*", ATTR{md/level}=="raid[56]", ATTR{md/stripe_cache_size}="%s", ATTR{md/group_thread_cnt}="%s"\n' "$cache" "$threads" >"$t"
    CHANGED=0
    install_if_changed "$t" "$rule" 0644 root:root
    if (( CHANGED )); then run udevadm control --reload; fi
    if (( DRY_RUN )); then return 0; fi
    if [[ $(cat "/sys/block/$name/md/stripe_cache_size" 2>/dev/null) == "$cache" && $(cat "/sys/block/$name/md/group_thread_cnt" 2>/dev/null) == "$threads" ]]; then
        step_skip "Önbellek ($cache sayfa) ve $threads iş parçacığı zaten ayarlı"
    else
        printf '%s' "$cache" >"/sys/block/$name/md/stripe_cache_size"
        printf '%s' "$threads" >"/sys/block/$name/md/group_thread_cnt"
        step_done "RAID önbelleği $cache sayfa (disk başına $(( cache * 4 / 1024 )) MB bellek), $threads iş parçacığı"
    fi
}

# Dizi zaten varsa istenenle aynı mı? Farklı bir dizi kullanılmaz ve biçimlendirilmez.
check_existing_md() {  # md düzey üye...
    local md=$1 want=$2 cur d
    local -a have=() ask=()
    shift 2
    cur=$(mdadm --detail --export "$md" 2>/dev/null | sed -n 's/^MD_LEVEL=raid//p')
    [[ -n $cur ]] || die "$md dizisinin RAID düzeyi okunamadı."
    [[ $cur == "$want" ]] || die "$md zaten var ama RAID$cur (istenen RAID$want). Dokunulmadı; başka bir --md adı verin."
    mapfile -t have < <(mdadm --detail --export "$md" 2>/dev/null | sed -n 's/^MD_DEVICE_.*_DEV=//p' | xargs -r readlink -f -- | sort -u)
    for d in "$@"; do ask+=("$(readlink -f -- "$d")"); done
    mapfile -t ask < <(printf '%s\n' "${ask[@]}" | sort -u)
    [[ "${have[*]}" == "${ask[*]}" ]] || die "$md zaten var ama üyeleri farklı: ${have[*]} (istenen: ${ask[*]}). Dokunulmadı."
}

cmd_raid() {
    local level="" devs="" md="" chunk="" fs="" mnt="" fstab=0 d uuid n cfg policy="" tune=0 mail="" chg=0
    local -a members=()
    while (( $# )); do
        case "$1" in
            --level)   optval "$@"; level=$2; shift 2 ;;
            --devices) optval "$@"; devs=$2; shift 2 ;;
            --md)      optval "$@"; md=$2; shift 2 ;;
            --chunk)   optval "$@"; chunk=$2; shift 2 ;;
            --consistency) optval "$@"; policy=$2; shift 2 ;;
            --tune)    tune=1; shift ;;
            --mail)    optval "$@"; mail=$2; shift 2 ;;
            --mkfs)    optval "$@"; fs=$2; shift 2 ;;
            --mount)   optval "$@"; mnt=$2; shift 2 ;;
            --fstab)   fstab=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ $level =~ ^(0|1|5|6|10)$ ]] || die_usage "--level 0|1|5|6|10 zorunlu."
    [[ $md =~ ^/dev/md(/[A-Za-z0-9_-]+|[0-9]+)$ ]] || die_usage "--md /dev/mdN ya da /dev/md/AD zorunlu."
    IFS=',' read -r -a members <<<"$devs"
    n=${#members[@]}
    case "$level" in
        0|1) (( n >= 2 )) ;; 5) (( n >= 3 )) ;; 6|10) (( n >= 4 )) ;;
    esac || die_usage "RAID$level için yetersiz aygıt sayısı: $n"
    [[ -z $chunk || $chunk =~ ^[0-9]+[KM]?$ ]] || die_usage "Geçersiz --chunk (ör. 512K)."
    [[ -z $policy || $policy =~ ^(ppl|bitmap|resync)$ ]] || die_usage "--consistency ppl, bitmap ya da resync olmalı."
    if [[ $policy == ppl && $level != 5 ]]; then die_usage "--consistency ppl yalnız RAID5'te kullanılır."; fi
    if [[ $policy == bitmap && $level == 0 ]]; then die_usage "RAID0'da eşitleme yoktur; --consistency bitmap kullanılamaz."; fi
    if (( tune )) && [[ ! $level =~ ^(5|6)$ ]]; then die_usage "--tune yalnız RAID5 ve RAID6 içindir."; fi
    [[ -z $mail || $mail =~ ^[^[:space:]@]+@[^[:space:]@]+$ ]] || die_usage "Geçersiz e-posta adresi: $mail"
    [[ -z $fs || $fs =~ ^(xfs|ext4)$ ]] || die_usage "--mkfs xfs|ext4 olmalı."
    [[ -z $mnt || ( $mnt == /* && -n $fs ) ]] || die_usage "--mount mutlak yol olmalı ve --mkfs gerektirir."
    (( ! fstab )) || [[ -n $mnt ]] || die_usage "--fstab, --mount gerektirir."
    [[ $mnt != *[[:space:]\\]* ]] || die_usage "--mount yolunda boşluk ya da ters bölü olamaz (fstab satırı bozulur)."
    for d in "${members[@]}"; do [[ -b $d ]] || die_usage "Blok aygıt değil: $d"; done
    require_root "raid"
    ensure_pkgs mdadm

    if [[ -b $md ]] && mdadm --detail "$md" >/dev/null 2>&1; then
        check_existing_md "$md" "$level" "${members[@]}"
        step_skip "$md zaten var ($(mdadm --detail "$md" | awk -F': ' '/Raid Level/ { print $2 }'))"
    else
        for d in "${members[@]}"; do
            if disk_in_use "$(readlink -f -- "$d")"; then die "$d KULLANIMDA ($IN_USE_WHY)."; fi
            if has_data "$(readlink -f -- "$d")" && (( ! FORCE )); then die "$d üzerinde imza var; silmek için --force."; fi
        done
        confirm "${members[*]} ile RAID$level ($md) oluşturulacak; aygıtlardaki veri kaybolur. Sürdürülsün mü?"
        for d in "${members[@]}"; do if has_data "$(readlink -f -- "$d")"; then wipe_disk "$(readlink -f -- "$d")"; fi; done
        local -a c=(mdadm --create "$md" --run --level="$level" --raid-devices="$n")
        [[ -z $chunk ]] || c+=(--chunk="$chunk")
        # ppl, elektrik kesilince yarım kalan yazmada eşlik verisinin bozulmasını önler (RAID5 yazma deliği).
        case "$policy" in
            bitmap) c+=(--bitmap=internal) ;;
            ppl|resync) c+=(--consistency-policy="$policy") ;;
        esac
        run "${c[@]}" "${members[@]}"
        step_done "$md oluşturuldu (RAID$level, $n aygıt)"
        (( DRY_RUN )) || udevadm settle --timeout=30 2>/dev/null || true
    fi

    # mdadm.conf - açılışta aynı adla birleşsin
    cfg=/etc/mdadm.conf
    if [[ -d /etc/mdadm ]]; then cfg=/etc/mdadm/mdadm.conf; fi
    if (( ! DRY_RUN )); then
        local line
        line=$(mdadm --detail --brief "$md" 2>/dev/null | head -n1 || true)
        uuid=$(sed -n 's/.*UUID=\([^ ]*\).*/\1/p' <<<"$line")
        if [[ -n $uuid ]] && grep -qs "UUID=$uuid" "$cfg"; then step_skip "$cfg içinde $md tanımı zaten var"
        elif [[ -n $line ]]; then
            # Aynı adın eski tanımı kalırsa açılışta ad yanlış diziye verilebilir.
            if awk -v m="$md" '$1 == "ARRAY" && $2 == m { f = 1 } END { exit !f }' "$cfg" 2>/dev/null; then
                backup_file "$cfg"
                sed -i "\\|^ARRAY[[:space:]]\\+${md}[[:space:]]|d" "$cfg"
                step_done "$cfg içindeki eski $md tanımı kaldırıldı"
            fi
            ensure_line "$cfg" "$line"; chg=1
        fi
    else
        log "[DENEME] $cfg dosyasına 'mdadm --detail --brief $md' satırı eklenecek"
    fi

    if [[ -n $mail ]]; then
        if [[ -f $cfg ]] && awk -v m="$mail" '$1 == "MAILADDR" && $2 == m { f = 1 } END { exit !f }' "$cfg"; then step_skip "Uyarı e-postası zaten ayarlı: $mail"
        elif grep -qsE '^MAILADDR[[:space:]]' "$cfg"; then
            if (( ! DRY_RUN )); then backup_file "$cfg"; sed -i -E "s/^MAILADDR[[:space:]].*/MAILADDR $mail/" "$cfg"; fi
            step_done "Uyarı e-postası değişti: $mail"
        else ensure_line "$cfg" "MAILADDR $mail"; fi
    fi
    # Debian ailesinde diziyi açılışta initramfs birleştirir; içindeki mdadm.conf eski kalırsa ad md127 olur.
    if (( chg )) && have_cmd update-initramfs; then run update-initramfs -u; step_done "initramfs yenilendi"; fi
    if (( tune )); then tune_raid "$md"; fi

    if [[ -n $fs ]]; then
        local cur_fs
        cur_fs=$(lsblk -dnro FSTYPE -- "$md" 2>/dev/null || true)
        if [[ $cur_fs == "$fs" ]]; then step_skip "$md üzerinde zaten dosya sistemi var: $cur_fs"
        elif [[ -n $cur_fs ]]; then die "$md üzerinde '$cur_fs' var, istenen $fs. Veri silinmedi; gerekiyorsa önce kendiniz temizleyin (wipefs)."
        elif [[ -b $md ]] && has_data "$(readlink -f -- "$md")"; then die "$md üzerinde bölüm tablosu ya da başka bir katman var; dosya sistemi oluşturulmadı."
        else run "mkfs.$fs" -q -- "$md"; step_done "$md üzerinde $fs oluşturuldu"; fi
    fi
    if [[ -n $mnt ]]; then mount_fs "$md" "$mnt" "$fs" "$fstab" defaults,nofail; fi
    if (( ! DRY_RUN && ! QUIET )); then mdadm --detail "$md"; fi
}

#------------------------------------------------------------------------------
# lvm - PV, VG, LV, dosya sistemi ve bağlama
#------------------------------------------------------------------------------
pv_field() { pvs --noheadings --nosuffix -o "$2" -- "$1" 2>/dev/null | xargs || true; }
is_pv()    { pvs --noheadings -o pv_name -- "$1" >/dev/null 2>&1; }

# Aygıtı PV yapar ve VG'ye ekler; başka VG'deyse durur. Dönüş: 0
add_to_vg() {  # vg aygıt
    local vg=$1 d=$2 cur
    if is_pv "$d"; then
        cur=$(pv_field "$d" vg_name)
        if [[ $cur == "$vg" ]]; then step_skip "$d zaten $vg grubunda"; return 0; fi
    else run pvcreate -y -- "$d"; step_done "LVM PV oluşturuldu: $d"; fi
    if vgs -- "$vg" >/dev/null 2>&1; then run vgextend -- "$vg" "$d"; step_done "$d, $vg grubuna eklendi"
    else run vgcreate -- "$vg" "$d"; step_done "LVM grubu kuruldu: $vg"; fi
}
# Hiçbir şey değiştirmeden önce bütün aygıtlara bakar.
check_pv_targets() {  # vg aygıt...
    local vg=$1 d cur
    local -a raw=()
    shift
    for d in "$@"; do
        [[ -b $d ]] || die_usage "Blok aygıt değil: $d"
        if is_pv "$d"; then
            cur=$(pv_field "$d" vg_name)
            if [[ -n $cur && $cur != "$vg" ]]; then die "$d başka bir LVM grubunda: $cur"; fi
        else raw+=("$(readlink -f -- "$d")"); fi
    done
    if (( ${#raw[@]} )); then
        precheck_disks "${raw[@]}"
        confirm "${raw[*]} LVM diski yapılacak; içlerindeki veri kaybolur. Sürdürülsün mü?"
        for d in "${raw[@]}"; do if has_data "$d"; then wipe_disk "$d"; fi; done
    fi
}

cmd_lvm() {
    local vg="" devs="" lv="" size="" pool="" fs="" label="" mnt="" opts=defaults,nofail fstab=0 d dev cur chunk eski_lv=0
    local -a members=() c=()
    while (( $# )); do
        case "$1" in
            --vg)         optval "$@"; vg=$2; shift 2 ;;
            --devices)    optval "$@"; devs=$2; shift 2 ;;
            --lv)         optval "$@"; lv=$2; shift 2 ;;
            --size)       optval "$@"; size=$2; shift 2 ;;
            --thinpool)   optval "$@"; pool=$2; shift 2 ;;
            --mkfs)       optval "$@"; fs=$2; shift 2 ;;
            --label)      optval "$@"; label=$2; shift 2 ;;
            --mount)      optval "$@"; mnt=$2; shift 2 ;;
            --mount-opts) optval "$@"; opts=$2; shift 2 ;;
            --fstab)      fstab=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ $vg =~ ^[A-Za-z0-9_+][A-Za-z0-9_.+-]*$ ]] || die_usage "--vg AD zorunlu."
    if [[ -z $devs && -z $lv && -z $pool ]]; then die_usage "--devices, --lv ya da --thinpool verin."; fi
    for d in "$lv" "$pool"; do [[ -z $d || $d =~ ^[A-Za-z0-9_+][A-Za-z0-9_.+-]*$ ]] || die_usage "Geçersiz ad: $d"; done
    if [[ -n $lv ]]; then
        [[ $size =~ ^[0-9]+(\.[0-9]+)?[MGT]$|^(100|[1-9][0-9]?)%(FREE|VG)$ ]] || die_usage "--size zorunlu (ör. 50G, 80%VG, 100%FREE)."
        if [[ -n $pool && $size == *%* ]]; then die_usage "Thin havuzdaki birimin boyutu yüzde olamaz (ör. 500G)."; fi
    elif [[ -n $size$fs$mnt ]]; then die_usage "--size, --mkfs ve --mount için --lv gerekir."; fi
    [[ -z $fs || $fs =~ ^(xfs|ext4)$ ]] || die_usage "--mkfs xfs ya da ext4 olmalı."
    if [[ -n $mnt && ( $mnt != /* || -z $fs ) ]]; then die_usage "--mount mutlak yol olmalı ve --mkfs gerektirir."; fi
    if (( fstab )) && [[ -z $mnt ]]; then die_usage "--fstab, --mount gerektirir."; fi
    [[ $mnt != *[[:space:]\\]* ]] || die_usage "--mount yolunda boşluk ya da ters bölü olamaz (fstab satırı bozulur)."
    [[ $opts =~ ^[A-Za-z0-9_,.=:-]+$ ]] || die_usage "Geçersiz --mount-opts."
    if (( ${#label} > 12 )); then die_usage "--label en çok 12 karakter olabilir."; fi
    require_root "lvm"
    need_cmd pvs vgs lvs pvcreate vgcreate lvcreate

    if [[ -n $devs ]]; then
        IFS=',' read -r -a members <<<"$devs"
        check_pv_targets "$vg" "${members[@]}"
        for d in "${members[@]}"; do
            if (( DRY_RUN )) && ! vgs -- "$vg" >/dev/null 2>&1 && [[ $d != "${members[0]}" ]]; then run pvcreate -y -- "$d"; run vgextend -- "$vg" "$d"
            else add_to_vg "$vg" "$d"; fi
        done
    elif ! vgs -- "$vg" >/dev/null 2>&1; then die "LVM grubu yok: $vg (kurmak için --devices verin)"; fi

    if [[ -n $pool ]]; then
        if lvs -- "$vg/$pool" >/dev/null 2>&1; then
            if [[ $(lvs --noheadings -o segtype -- "$vg/$pool" | xargs) != thin-pool ]]; then die "$vg/$pool var ama thin havuz değil."; fi
            step_skip "Thin havuz zaten var: $vg/$pool"
        else
            c=(lvcreate -y --type thin-pool -l 95%FREE)
            # RAID üzerinde havuz bloğu tam şerit boyunda olursa her yazma şeridi tam doldurur.
            chunk=0
            if [[ -n $devs ]]; then d=$(readlink -f -- "${members[0]}"); chunk=$(cat "/sys/class/block/${d##*/}/queue/optimal_io_size" 2>/dev/null || printf 0); fi
            if (( chunk >= 65536 && chunk % 65536 == 0 && chunk <= 1073741824 )); then c+=(--chunksize "$(( chunk / 1024 ))k"); fi
            run "${c[@]}" -n "$pool" "$vg"
            step_done "Thin havuz kuruldu: $vg/$pool (boş alanın %95'i; kalanı havuzu büyütmek için)"
        fi
    fi

    if [[ -z $lv ]]; then if (( ! DRY_RUN && ! QUIET )); then vgs -- "$vg"; fi; return 0; fi
    dev="/dev/$vg/$lv"
    if lvs -- "$vg/$lv" >/dev/null 2>&1; then eski_lv=1; step_skip "Mantıksal birim zaten var: $vg/$lv ($(lvs --noheadings -o lv_size -- "$vg/$lv" | xargs))"
    else
        if [[ -n $pool ]]; then c=(lvcreate -y -V "$size" --thinpool "$pool")
        elif [[ $size == *%* ]]; then c=(lvcreate -y -W y -l "$size")
        else c=(lvcreate -y -W y -L "$size"); fi
        run "${c[@]}" -n "$lv" "$vg"
        step_done "Mantıksal birim kuruldu: $vg/$lv ($size)"
        (( DRY_RUN )) || udevadm settle --timeout=30 2>/dev/null || true
    fi
    if [[ -n $fs ]]; then
        cur=""
        if [[ -b $dev ]]; then cur=$(blk_field FSTYPE "$dev"); fi
        if [[ $cur == "$fs" ]]; then step_skip "$dev üzerinde zaten $fs var"
        elif [[ -n $cur ]]; then die "$dev üzerinde başka bir veri var ($cur); dokunulmadı."
        else
            # RAID şerit değerlerini mkfs.xfs ve mkfs.ext4, çekirdeğin bildirdiği G/Ç boyutlarından kendisi alır.
            # Önceden var olan birimde imzasız ham veri (ör. veritabanı) olabilir.
            if (( eski_lv )); then confirm "$dev önceden vardı ve üzerinde tanınan bir dosya sistemi yok; ham veri varsa SİLİNİR. $fs oluşturulsun mu?"; fi
            c=("mkfs.$fs" -q)
            if [[ -n $label ]]; then c+=(-L "$label"); fi
            run "${c[@]}" "$dev"
            step_done "$dev üzerinde $fs oluşturuldu"
        fi
    fi
    if [[ -n $mnt ]]; then mount_fs "$dev" "$mnt" "$fs" "$fstab" "$opts"; fi
}

#------------------------------------------------------------------------------
# pv-move - LVM grubunu çalışırken başka diske taşıma
#------------------------------------------------------------------------------
cmd_pv_move() {
    local vg="" from="" to="" rm=0 need free
    while (( $# )); do
        case "$1" in
            --vg)       optval "$@"; vg=$2; shift 2 ;;
            --from)     optval "$@"; from=$2; shift 2 ;;
            --to)       optval "$@"; to=$2; shift 2 ;;
            --pvremove) rm=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if [[ -z $vg || -z $from || -z $to ]]; then die_usage "--vg, --from ve --to zorunlu."; fi
    if [[ ! -b $from || ! -b $to ]]; then die_usage "--from ve --to blok aygıt olmalı."; fi
    if [[ $(readlink -f -- "$from") == "$(readlink -f -- "$to")" ]]; then die_usage "--from ve --to aynı aygıt."; fi
    require_root "pv-move"
    need_cmd pvs vgs lvs pvmove vgextend vgreduce pvcreate
    vgs -- "$vg" >/dev/null 2>&1 || die "LVM grubu yok: $vg"
    if [[ $(pv_field "$from" vg_name) != "$vg" ]]; then
        if is_pv "$to" && [[ $(pv_field "$to" vg_name) == "$vg" ]]; then step_skip "$from artık $vg grubunda değil; taşıma tamamlanmış"
        else die "$from, $vg grubunda değil; hiçbir şey değiştirilmedi."; fi
    else
        check_pv_targets "$vg" "$to"
        need=$(pv_field "$from" pv_pe_alloc_count)
        if (( ! DRY_RUN )) || is_pv "$to"; then
            add_to_vg "$vg" "$to"
        else run pvcreate -y -- "$to"; run vgextend -- "$vg" "$to"; fi
        if lvs -a --noheadings -o lv_name -- "$vg" 2>/dev/null | awk '/\[pvmove/ { f = 1 } END { exit !f }'; then
            log "Yarım kalan taşıma bulundu; kaldığı yerden sürüyor."
            run pvmove -i 10
        fi
        if (( ! DRY_RUN )); then
            need=$(pv_field "$from" pv_pe_alloc_count)
            free=$(( $(pv_field "$to" pv_pe_count) - $(pv_field "$to" pv_pe_alloc_count) ))
            if (( need > free )); then die "$to küçük: $need parça taşınacak, $free parça boş. $to, $vg grubunda kaldı; çıkarmak için: vgreduce $vg $to"; fi
        fi
        if (( need > 0 )); then
            confirm "$vg grubunun $from üzerindeki verisi $to diskine taşınacak (dosya sistemleri açık kalır). Sürdürülsün mü?"
            # Kesilirse veri kaybolmaz; aynı komut kaldığı yerden sürdürür.
            run pvmove -i 10 -- "$from" "$to" || die "Taşıma yarıda kaldı, veri yerinde. Aynı komutu yeniden çalıştırın; kaldığı yerden sürer."
            if (( ! DRY_RUN )) && [[ $(pv_field "$from" pv_pe_alloc_count) != 0 ]]; then die "Taşıma henüz bitmedi, veri yerinde. Aynı komutu yeniden çalıştırın; kaldığı yerden sürer."; fi
            step_done "Veri taşındı: $from -> $to"
        else step_skip "$from üzerinde taşınacak veri yok"; fi
        run vgreduce -- "$vg" "$from"
        step_done "$from, $vg grubundan çıkarıldı"
    fi
    if (( rm )); then
        if ! is_pv "$from"; then step_skip "$from üzerinde LVM izi yok"
        elif (( ! DRY_RUN )) && [[ -n $(pv_field "$from" vg_name) ]]; then die "$from hâlâ bir gruba ait; LVM izi silinmedi."
        else run pvremove -- "$from"; step_done "LVM izi silindi: $from"; fi
    fi
}

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    list
        Blok aygıtları ve bölümlenebilir (boş, kullanılmayan) diskleri listeler.

    gpt DİSK [DİSK ...] [--name AD] [--lvm] [--pvcreate]
        Her diske tek bölümlük (0%-100%, hizalı) GPT oluşturur. --lvm LVM
        bayrağını koyar; --pvcreate ayrıca bölümü LVM PV yapar. Zaten tek
        bölümlük GPT olan diskler atlanır. Çok yollu (/dev/mapper/...) diskler
        desteklenir.

    layout DİSK --part AD:BAŞLANGIÇ:BİTİŞ[:BAYRAKLAR][:DSTÜRÜ] [--part ...]
        Diske birden çok bölümlü GPT yerleşimi uygular. Bayraklar virgülle:
        lvm, raid, boot, esp, bios_grub, swap. Aynı yerleşim varsa atlanır.

    raid --level 0|1|5|6|10 --devices A,B[,..] --md /dev/mdN [--chunk 512K]
         [--mkfs xfs|ext4] [--mount DİZİN] [--fstab]
         [--consistency ppl|bitmap|resync] [--tune] [--mail ADRES]
        mdadm ile yazılım RAID oluşturur, mdadm.conf'a ekler; isteğe bağlı
        dosya sistemi oluşturur, bağlar ve fstab'a UUID ile (nofail) yazar.
        Var olan dizi, dosya sistemi, bağlama ve fstab kaydı atlanır.
        --consistency ppl  RAID5'te elektrik kesintisine karşı ek koruma.
        --tune   RAID5/6 önbelleğini ve iş parçacığı sayısını artırır, kalıcı
                 udev kuralı yazar.
        --mail   Disk arızası uyarısının gideceği adres (mdadm.conf).

    lvm --vg GRUP [--devices A,B] [--thinpool AD] [--lv AD --size 50G|100%FREE]
        [--mkfs xfs|ext4] [--label AD] [--mount DİZİN] [--mount-opts SEÇENEK]
        [--fstab]
        LVM diski, grubu ve birimini kurar; dosya sistemi oluşturur, bağlar ve
        fstab'a UUID ile yazar. Var olan her adım atlanır. Grup varsa yeni
        diskler ona eklenir. --thinpool ile --size sanal boyuttur.

    pv-move --vg GRUP --from ESKİ --to YENİ [--pvremove]
        LVM grubunu çalışırken yeni diske taşır ve eski diski gruptan çıkarır.
        Yarıda kesilirse aynı komut kaldığı yerden sürdürür.
        --pvremove  Sonunda eski diskteki LVM izini de siler.

    status
        /proc/mdstat ve LVM PV özeti.

GÜVENLİK
    * Bağlı, swap, LVM/RAID/LUKS/ZFS üyesi, üzerinde başka aygıt bulunan ya
      da kök/boot diskine ait aygıtlara HİÇBİR KOŞULDA dokunulmaz.
    * Bölüm tablosu ya da imza taşıyan disk yalnızca -f/--force ile silinir.
    * Birden çok disk verildiğinde biri bile uygunsuzsa hiçbirine dokunulmaz.
    * Her yıkıcı işlem onay ister (-y ile atlanır); -n planı gösterir.

ÖRNEKLER
    $SCRIPT_NAME list
    sudo $SCRIPT_NAME gpt /dev/sdb --name data -n
    sudo $SCRIPT_NAME gpt /dev/mapper/VOL01 /dev/mapper/VOL02 --pvcreate
    sudo $SCRIPT_NAME layout /dev/sdc --part pv1:0%:50%:lvm --part pv2:50%:70%:lvm \\
         --part data:70%:90%::xfs --part swap:90%:100%:swap:linux-swap
    sudo $SCRIPT_NAME raid --level 0 --devices /dev/sdc,/dev/sdd --md /dev/md0 \\
         --chunk 512K --mkfs xfs --mount /mnt/raid0 --fstab
    sudo $SCRIPT_NAME raid --level 5 --devices /dev/sdc1,/dev/sdd1,/dev/sde1 --md /dev/md0 --consistency ppl --tune
    sudo $SCRIPT_NAME lvm --vg vg_depo --devices /dev/md0 --lv depo --size 1T --mkfs xfs --mount /depo --fstab
    sudo $SCRIPT_NAME pv-move --vg vg_depo --from /dev/sdb1 --to /dev/sdf --pvremove
EOF
}

dispatch() {
    local cmd=$1
    shift
    case "$cmd" in
        list|liste)    cmd_list "$@" ;;
        gpt)           cmd_gpt "$@" ;;
        layout)        cmd_layout "$@" ;;
        raid)          cmd_raid "$@" ;;
        lvm)           cmd_lvm "$@" ;;
        pv-move|pv-tasi) cmd_pv_move "$@" ;;
        status|durum)  cmd_status "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
