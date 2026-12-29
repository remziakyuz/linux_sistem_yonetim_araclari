#!/usr/bin/env bash
#==============================================================================
#  İsim          : hardware-health-2.3.sh
#  Açıklama      : Donanım sağlığını denetler: SSD/NVMe kalan ömrü ve SMART
#                  durumu, ZFS havuz sağlığı ve doluluğu, mdadm RAID durumu,
#                  dosya sistemi doluluğu ve sıcaklık sensörleri; eşikler
#                  ayarlanabilir. Tüm bulguları tek bir rapor ve isteğe bağlı
#                  tek bir e-postada toplar; Nagios uyumlu çıkış kodu (0 normal,
#                  1 uyarı, 2 kritik, 3 bilinmiyor) döndürür. Denetlenebilir
#                  diskleri ve kullanılabilir denetimleri listeler; nmon ile
#                  günlük performans kaydı başlatır.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2025-01-21
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.3
#  Gereksinimler : bash >= 4.4, coreutils; isteğe bağlı: smartmontools, nvme-
#                  cli, zfsutils, mdadm, lm_sensors, mailx/s-nail/sendmail, nmon
#  Çıkış kodları : 0 normal | 1 uyarı | 2 kritik | 3 bilinmiyor
#  Kullanım      : hardware-health-2.3.sh <komut> [seçenekler]
#                  Yardım: hardware-health-2.3.sh help
#
#  Yerine geçtiği scriptler:
#    hardware-health-2.1.sh, hardware-health-2.2.sh (önceki sürüm),
#    check-ssd-nvme-disk.sh, check_zfs.sh, hardware-health-1.0.sh,
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.3"
readonly SCRIPT_FIRST_DATE="2025-01-21"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='Donanım sağlık denetimi (SMART/NVMe ömrü, ZFS, mdadm RAID, dosya sistemi doluluğu, sıcaklık), tek özet e-posta ve Nagios uyumlu çıkış; günlük nmon kaydı'
USAGE_EXIT=3
RUNTIME_EXIT=3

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
# hardware-health - komutlar
#==============================================================================
have() { have_cmd "$1"; }
log_done() { if (( DRY_RUN )); then printf '[DENEME] %s (uygulanmadı)\n' "$*"; else step_done "$*"; fi; }

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    check [seçenekler]
        Denetimleri çalıştırır, rapor basar ve gerekirse e-posta gönderir.

        --only smart,zfs,raid,fs,temp   Yalnızca belirtilen denetimleri çalıştır
        --disk /dev/sda                 Belirli disk (tekrarlanabilir; varsayılan: otomatik)
        --smart-warn N                  Kalan ömür uyarı eşiği (varsayılan 20)
        --smart-crit N                  Kalan ömür kritik eşiği (varsayılan 10)
        --fs-warn N                     Dosya sistemi uyarı eşiği (varsayılan 85)
        --fs-crit N                     Dosya sistemi kritik eşiği (varsayılan 95)
        --zfs-usage N                   ZFS havuz doluluk eşiği (varsayılan 90)
        --temp-crit N                   Kritik sıcaklık  C (varsayılan 85)
        --mail-to ADRES                 Uyarı e-postası adresi
        --mail-on problem|always|never  Ne zaman posta atılsın (varsayılan problem)
        -q, --quiet                     Ekrana yazma (yalnızca çıkış kodu ve e-posta)

    list
        Denetlenebilecek diskleri ve hangi denetimlerin kullanılabilir
        olduğunu listeler.

    nmon-record --dir DİZİN [--interval 15] [--count N]
        nmon ile arka planda performans kaydı başlatır (varsayılan bir gün:
        86400/aralık örnek). Bugünün kaydı sürüyorsa ya da dosya varsa atlar.

    version | help

ÇIKIŞ KODLARI (Nagios uyumlu)
    0  normal        1  uyarı        2  kritik        3  bilinmiyor/kullanım hatası

ÖRNEKLER
    $SCRIPT_NAME list
    sudo $SCRIPT_NAME check
    sudo $SCRIPT_NAME check --only smart,fs --smart-warn 30
    sudo $SCRIPT_NAME check --mail-to ops@ornek.com --quiet

CRON ÖRNEĞİ
    # Her sabah 06:00'da denetle, yalnızca sorun varsa posta at
    0 6 * * * root /usr/local/sbin/$SCRIPT_NAME check --quiet --mail-to ops@ornek.com
    # Her gece yarısı günlük nmon kaydı
    0 0 * * * root /usr/local/sbin/$SCRIPT_NAME nmon-record --dir /var/log/nmon

NOTLAR
    * E-posta adresi ARTIK GÖMÜLÜ DEĞİLDİR; --mail-to ile verilir.
    * Tüm bulgular TEK bir e-postada toplanır (eski script her koşul için
      ayrı posta atıyordu).
    * ZFS, lm_sensors ve mdadm kurulu değilse ilgili denetim sessizce atlanır;
      bu bir hata sayılmaz.
    * SMART verisi için root yetkisi gerekir.
EOF
}

# Nagios: çalışma hatası (die) BİLİNMİYOR (3) döner (RUNTIME_EXIT).
readonly EXIT_OK=0 EXIT_WARN=1 EXIT_CRIT=2





# Sonucu global ile döndürür: "$(mktemp_tracked)" alt kabukta çalışacağı için
# TEMP_FILES'a ekleme ana kabuğa ulaşmaz ve dosyalar silinmezdi.

#------------------------------------------------------------------------------
# Bulgu toplama
#------------------------------------------------------------------------------
# Tüm denetimler sonuçlarını buraya yazar; e-posta TEK seferde gönderilir.
# Eski check_zfs.sh her koşul için ayrı e-posta atıyordu.
declare -a FINDINGS_CRIT=()
declare -a FINDINGS_WARN=()
declare -a FINDINGS_OK=()

add_crit() { FINDINGS_CRIT+=("$1"); }
add_warn() { FINDINGS_WARN+=("$1"); }
add_ok()   { FINDINGS_OK+=("$1"); }


#------------------------------------------------------------------------------
# Denetim: SMART / NVMe disk ömrü
#------------------------------------------------------------------------------
check_smart() {
    local warn_pct="$1" crit_pct="$2"
    local -a disks=()

    if (( $# > 2 )); then
        shift 2
        disks=("$@")
    fi

    if ! have_cmd smartctl; then
        add_warn "SMART: smartctl bulunamadı (dnf install smartmontools) - disk ömrü denetlenemedi."
        return 0
    fi

    # Disk listesi verilmediyse gerçek blok aygıtlarını kendimiz bulalım.
    # Eski script listeyi sabit kodluyordu ve makine değiştiğinde sessizce
    # yanlış diskleri denetliyordu.
    if (( ${#disks[@]} == 0 )); then
        local d name
        for d in /sys/block/*; do
            name="${d##*/}"
            case "$name" in
                sd[a-z]*|nvme[0-9]*n[0-9]*|hd[a-z]*) ;;
                *) continue ;;
            esac
            # Bölümleri değil, tüm diski al.
            if [[ -e /dev/$name ]]; then disks+=("/dev/$name"); fi
        done
    fi

    if (( ${#disks[@]} == 0 )); then
        add_warn "SMART: denetlenecek disk bulunamadı."
        return 0
    fi

    (( EUID == 0 )) || add_warn "SMART: root değilsiniz; smartctl çoğu bilgiyi okuyamayabilir."

    local disk out health used life
    for disk in "${disks[@]}"; do
        if [[ ! -b $disk ]]; then
            add_warn "SMART: $disk bir blok aygıt değil, atlandı."
            continue
        fi

        if ! out="$(smartctl -a "$disk" 2>/dev/null)"; then
            # smartctl arıza durumunda da sıfır dışı döner; çıktı varsa devam et.
            [[ -n $out ]] || { add_warn "SMART: $disk okunamadı (yetki veya desteklenmeyen aygıt)."; continue; }
        fi

        # Genel sağlık değerlendirmesi
        health="$(printf '%s' "$out" | awk -F: '/overall-health self-assessment test result|SMART Health Status/ { gsub(/^ +| +$/,"",$2); print $2; exit }')"
        if [[ -n $health ]]; then
            case "${health^^}" in
                PASSED|OK) add_ok "SMART: $disk genel sağlık PASSED" ;;
                *)         add_crit "SMART: $disk genel sağlık '$health' - DİSK ARIZALI" ;;
            esac
        fi

        # Kalan ömür
        life=""
        if [[ $disk == *nvme* ]]; then
            # NVMe 'Percentage Used' TÜKETİLEN ömrü verir.
            used="$(printf '%s' "$out" | awk -F: '/^Percentage Used:/ { gsub(/[ %]/,"",$2); print $2; exit }')"
            if [[ $used =~ ^[0-9]+$ ]]; then life=$(( 100 - used )); fi
        else
            # SATA SSD: normalize edilmiş DEĞER sütunu (9. alan) kalan ömür
            # göstergesidir. Eski script 10. alandaki HAM veriyi kullanıyordu;
            # ham veri üretici bağımlı bir sayaçtır, yüzde değildir.
            life="$(printf '%s' "$out" |
                awk '/Media_Wearout_Indicator|Wear_Leveling_Count|Percent_Lifetime_Remain|SSD_Life_Left/ { print $4; exit }')"
            # 10#: "009" sekizlik sayılmasın; "000" ömrün bittiğini gösterir, boş sayılmaz.
            if [[ $life =~ ^[0-9]+$ ]]; then life=$(( 10#$life )); else life=""; fi
        fi

        if [[ -z $life ]]; then
            # Dönen disklerde ömür göstergesi yoktur; bu bir arıza değildir.
            local rota="/sys/block/${disk##*/}/queue/rotational"
            if [[ -r $rota && $(cat "$rota") == 1 ]]; then
                add_ok "SMART: $disk (döner disk) ömür göstergesi yok - normal"
            else
                add_warn "SMART: $disk ömür bilgisi okunamadı."
            fi
        elif (( life <= crit_pct )); then
            add_crit "SMART: $disk kalan ömür %$life (kritik eşik %$crit_pct) - DİSKİ DEĞİŞTİRİN"
        elif (( life <= warn_pct )); then
            add_warn "SMART: $disk kalan ömür %$life (uyarı eşiği %$warn_pct)"
        else
            add_ok "SMART: $disk kalan ömür %$life"
        fi

        # Yeniden atanmış sektörler kritik bir erken uyarıdır.
        local realloc
        realloc="$(printf '%s' "$out" | awk '/Reallocated_Sector_Ct|Reallocated_Event_Count/ { print $10; exit }')"
        if [[ $realloc =~ ^[0-9]+$ ]] && (( realloc > 0 )); then
            add_warn "SMART: $disk yeniden atanmış sektör sayısı: $realloc (sıfır olmalı)"
        fi
    done
}

#------------------------------------------------------------------------------
# Denetim: ZFS havuzları
#------------------------------------------------------------------------------
check_zfs() {
    local usage_pct="$1"

    if ! have_cmd zpool; then
        # ZFS kurulu değilse bu bir arıza değildir; sessizce atla.
        return 0
    fi

    local pools
    if ! pools="$(zpool list -H -o name 2>&1)"; then
        add_warn "ZFS: havuzlar okunamadı (modül yüklü mü, root yetkisi var mı?): ${pools%%$'\n'*}"
        return 0
    fi
    if [[ -z $pools ]]; then
        add_ok "ZFS: tanımlı havuz yok"
        return 0
    fi

    local status
    status="$(zpool status -x 2>/dev/null || true)"
    if [[ $status == *"all pools are healthy"* ]]; then
        add_ok "ZFS: tüm havuzlar sağlıklı"
    else
        add_crit "ZFS: havuz durumu sorunlu"$'\n'"$status"
    fi

    # Bozuk/erişilemez aygıtlar
    local failed
    failed="$(zpool status 2>/dev/null | grep -iE '(FAULTED|DEGRADED|UNAVAIL|OFFLINE|REMOVED)' || true)"
    if [[ -n $failed ]]; then add_crit "ZFS: sorunlu aygıtlar:"$'\n'"$failed"; fi

    # Doluluk
    local name cap
    while read -r name cap; do
        [[ -n $name ]] || continue
        cap="${cap%\%}"
        [[ $cap =~ ^[0-9]+$ ]] || continue
        if (( cap >= usage_pct )); then
            add_warn "ZFS: '$name' havuzu %$cap dolu (eşik %$usage_pct)"
        else
            add_ok "ZFS: '$name' havuzu %$cap dolu"
        fi
    done < <(zpool list -H -o name,capacity 2>/dev/null || true)

    # Devam eden resilver/scrub bilgi amaçlıdır.
    local resilver
    resilver="$(zpool status 2>/dev/null | grep -iE 'scan: (resilver|scrub) in progress' || true)"
    if [[ -n $resilver ]]; then add_ok "ZFS: devam eden işlem:"$'\n'"$resilver"; fi
}

#------------------------------------------------------------------------------
# Denetim: mdadm RAID
#------------------------------------------------------------------------------
check_raid() {
    [[ -r /proc/mdstat ]] || return 0

    # Tanımlı dizi yoksa /proc/mdstat yalnızca "Personalities" satırını içerir.
    if ! grep -qE '^md[0-9]+' /proc/mdstat 2>/dev/null; then
        return 0
    fi

    local mdstat
    mdstat="$(cat /proc/mdstat)"

    # Çalışmayan dizide [UU] alanı hiç yoktur. BIOS RAID kapsayıcıları (external:imsm/ddf)
    # her zaman "inactive" görünür; bu normaldir.
    local durgun
    durgun="$(awk '/^md[^ ]* : inactive/ { s = $0; if ((getline n) > 0 && n ~ /external:(imsm|ddf)/) next; print s }' <<<"$mdstat")"
    if [[ -n $durgun ]]; then add_crit "RAID: çalışmayan (inactive) dizi var:"$'\n'"$durgun"; fi
    if grep -F '(F)' <<<"$mdstat" >/dev/null; then add_crit "RAID: arızalı (F) işaretli disk var:"$'\n'"$(grep -F '(F)' <<<"$mdstat")"; fi
    # "[UU_]" biçimindeki durum alanında '_' eksik diski gösterir.
    if printf '%s' "$mdstat" | grep -qE '\[[U_]*_[U_]*\]'; then
        add_crit "RAID: bozuk (degraded) dizi var:"$'\n'"$mdstat"
    elif [[ -z $durgun && $mdstat != *'(F)'* ]]; then
        add_ok "RAID: tüm mdadm dizileri sağlam"
    fi

    local recovery
    recovery="$(printf '%s' "$mdstat" | grep -E 'recovery|resync|reshape' || true)"
    if [[ -n $recovery ]]; then add_ok "RAID: devam eden işlem:"$'\n'"$recovery"; fi
}

#------------------------------------------------------------------------------
# Denetim: dosya sistemi doluluğu
#------------------------------------------------------------------------------
check_filesystems() {
    local warn_pct="$1" crit_pct="$2"

    local avail pct target ipct t o
    # Salt okunur bağlamalar (AppImage/squashfs, ISO, ro bağlamalar) doğası
    # gereği %100 görünür; sahte kritik üretmemesi için atlanır.
    local -A ro=()
    while read -r t o; do
        if [[ $o == ro || $o == ro,* ]]; then ro[$t]=1; fi
    done < <(findmnt -rn -o TARGET,OPTIONS 2>/dev/null || true)
    # Kullanılmayan sütunlar "_" ile atılır.
    while read -r _ _ _ _ avail pct target; do
        [[ -n $target && -z ${ro[$target]:-} ]] || continue
        pct="${pct%\%}"
        [[ $pct =~ ^[0-9]+$ ]] || continue

        if (( pct >= crit_pct )); then
            add_crit "Dosya sistemi: $target %$pct dolu (kritik eşik %$crit_pct, boş: $avail)"
        elif (( pct >= warn_pct )); then
            add_warn "Dosya sistemi: $target %$pct dolu (uyarı eşiği %$warn_pct, boş: $avail)"
        fi
    done < <(df -PhT -x tmpfs -x devtmpfs -x squashfs -x overlay -x iso9660 -x udf 2>/dev/null | tail -n +2)

    # inode tükenmesi disk dolu olmadan da hizmeti durdurur.
    while read -r _ _ _ _ ipct target; do
        [[ -n $target && -z ${ro[$target]:-} ]] || continue
        ipct="${ipct%\%}"
        [[ $ipct =~ ^[0-9]+$ ]] || continue
        if (( ipct >= crit_pct )); then add_crit "inode: $target %$ipct dolu - disk boş olsa bile dosya oluşturulamaz"; fi
    done < <(df -PiT -x tmpfs -x devtmpfs -x squashfs -x overlay -x iso9660 -x udf 2>/dev/null | tail -n +2 | awk '{print $1,$3,$4,$5,$6,$7}')

    (( ${#FINDINGS_CRIT[@]} + ${#FINDINGS_WARN[@]} == 0 )) &&
        add_ok "Dosya sistemi: tüm bağlama noktaları eşiklerin altında"
    return 0
}

#------------------------------------------------------------------------------
# Denetim: sıcaklık
#------------------------------------------------------------------------------
check_temperature() {
    local crit_c="$1"

    if ! have_cmd sensors; then
        return 0
    fi

    local line label temp
    while IFS= read -r line; do
        [[ $line =~ ^([A-Za-z0-9_\ ]+):[[:space:]]+\+?([0-9]+)\.[0-9]+[^0-9]*C ]] || continue
        label="${BASH_REMATCH[1]}"
        temp="${BASH_REMATCH[2]}"
        if (( temp >= crit_c )); then
            add_crit "Sıcaklık: $label ${temp} C (kritik eşik ${crit_c} C)"
        fi
    done < <(sensors 2>/dev/null || true)
}

#------------------------------------------------------------------------------
# Rapor ve uyarı
#------------------------------------------------------------------------------
build_report() {
    local host
    host="$(hostname -f 2>/dev/null || hostname)"

    printf '%s Donanım Sağlık Raporu\n' "$host"
    printf 'Tarih : %s\n' "$(date '+%F %T %Z')"
    printf 'Script: %s sürüm %s\n' "$SCRIPT_NAME" "$SCRIPT_VERSION"
    printf '%s\n\n' "======================================================================"

    local item
    if (( ${#FINDINGS_CRIT[@]} )); then
        printf 'KRİTİK (%s)\n' "${#FINDINGS_CRIT[@]}"
        printf '%s\n' "----------------------------------------------------------------------"
        for item in "${FINDINGS_CRIT[@]}"; do printf '  [!] %s\n' "$item"; done
        printf '\n'
    fi
    if (( ${#FINDINGS_WARN[@]} )); then
        printf 'UYARI (%s)\n' "${#FINDINGS_WARN[@]}"
        printf '%s\n' "----------------------------------------------------------------------"
        for item in "${FINDINGS_WARN[@]}"; do printf '  [*] %s\n' "$item"; done
        printf '\n'
    fi
    if (( ${#FINDINGS_OK[@]} )); then
        printf 'NORMAL (%s)\n' "${#FINDINGS_OK[@]}"
        printf '%s\n' "----------------------------------------------------------------------"
        for item in "${FINDINGS_OK[@]}"; do printf '  [+] %s\n' "$item"; done
        printf '\n'
    fi

    if (( ${#FINDINGS_CRIT[@]} == 0 && ${#FINDINGS_WARN[@]} == 0 )); then
        printf 'SONUÇ: Tüm denetimler normal.\n'
    else
        printf 'SONUÇ: %s kritik, %s uyarı.\n' "${#FINDINGS_CRIT[@]}" "${#FINDINGS_WARN[@]}"
    fi
}

send_mail() {
    local to="$1" subject="$2" body_file="$3"
    if (( DRY_RUN )); then printf '[DENEME] E-posta gönderilecek: %s, konu: %s (gönderilmedi)\n' "$to" "$subject"; return 0; fi

    local mailer=""
    for m in mail mailx s-nail sendmail; do
        have "$m" && { mailer="$m"; break; }
    done

    if [[ -z $mailer ]]; then
        warn "E-posta gönderilemedi: mail/mailx/s-nail/sendmail bulunamadı."
        warn "Kurulum: sudo dnf install s-nail"
        return 1
    fi

    if [[ $mailer == sendmail ]]; then
        {
            printf 'To: %s\n' "$to"
            printf 'Subject: %s\n' "$subject"
            printf 'Content-Type: text/plain; charset=UTF-8\n\n'
            cat "$body_file"
        } | sendmail -t && { log "E-posta gönderildi: $to"; return 0; }
    else
        "$mailer" -s "$subject" "$to" < "$body_file" &&
            { log "E-posta gönderildi: $to"; return 0; }
    fi

    warn "E-posta gönderimi başarısız oldu ($mailer)."
    return 1
}

#------------------------------------------------------------------------------
# Komut: check
#------------------------------------------------------------------------------
cmd_check() {
    local mail_to="" quiet=$QUIET
    local smart_warn=20 smart_crit=10
    local fs_warn=85 fs_crit=95
    local zfs_usage=90 temp_crit=85
    local only="" mail_on="problem"
    local -a disks=()

    while (( $# )); do
        case "$1" in
            --mail-to)     optval "$@"; mail_to=$2; shift 2 ;;
            --mail-on)     optval "$@"; mail_on=$2; shift 2 ;;
            --disk)        optval "$@"; disks+=("$2"); shift 2 ;;
            --only)        optval "$@"; only=$2; shift 2 ;;
            --smart-warn)  optval "$@"; smart_warn=$2; shift 2 ;;
            --smart-crit)  optval "$@"; smart_crit=$2; shift 2 ;;
            --fs-warn)     optval "$@"; fs_warn=$2; shift 2 ;;
            --fs-crit)     optval "$@"; fs_crit=$2; shift 2 ;;
            --zfs-usage)   optval "$@"; zfs_usage=$2; shift 2 ;;
            --temp-crit)   optval "$@"; temp_crit=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    # Eşik doğrulaması
    local v
    for v in smart_warn smart_crit fs_warn fs_crit zfs_usage temp_crit; do
        if [[ ! ${!v} =~ ^[0-9]+$ ]]; then
            die_usage "--${v//_/-} sayısal olmalı (verilen: ${!v})"
        fi
    done
    (( smart_crit <= smart_warn )) ||
        die_usage "--smart-crit (%$smart_crit) --smart-warn'dan (%$smart_warn) küçük olmalı: kalan ömür azaldıkça kritikleşir."
    (( fs_crit >= fs_warn )) ||
        die_usage "--fs-crit (%$fs_crit) --fs-warn'dan (%$fs_warn) büyük olmalı."

    case "$mail_on" in
        problem|always|never) ;;
        *) die_usage "--mail-on problem|always|never olmalı." ;;
    esac
    if [[ -n $mail_to && ! $mail_to =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; then
        die_usage "Geçersiz e-posta adresi: $mail_to"
    fi

    # Hangi denetimler çalışacak?
    local -a run_checks=()
    if [[ -z $only ]]; then
        run_checks=(smart zfs raid fs temp)
    else
        IFS=',' read -r -a run_checks <<< "$only"
        local c
        for c in "${run_checks[@]}"; do
            case "$c" in smart|zfs|raid|fs|temp) ;; *) die_usage "Geçersiz denetim: '$c' (smart,zfs,raid,fs,temp)" ;; esac
        done
    fi

    local c
    for c in "${run_checks[@]}"; do
        case "$c" in
            smart) check_smart "$smart_warn" "$smart_crit" "${disks[@]}" ;;
            zfs)   check_zfs "$zfs_usage" ;;
            raid)  check_raid ;;
            fs)    check_filesystems "$fs_warn" "$fs_crit" ;;
            temp)  check_temperature "$temp_crit" ;;
        esac
    done

    local report
    report=""; mktemp_tracked report
    build_report > "$report"

    (( quiet )) || cat "$report"

    # Tek özet e-posta. Eski script her koşul için ayrı posta atıyordu.
    if [[ -n $mail_to ]]; then
        local host subject
        host="$(hostname -s 2>/dev/null || hostname)"
        local should_mail=0
        case "$mail_on" in
            always)  should_mail=1 ;;
            never)   should_mail=0 ;;
            problem) (( ${#FINDINGS_CRIT[@]} || ${#FINDINGS_WARN[@]} )) && should_mail=1 ;;
        esac

        if (( should_mail )); then
            if (( ${#FINDINGS_CRIT[@]} )); then
                subject="[KRİTİK] $host donanım sağlık uyarısı (${#FINDINGS_CRIT[@]} kritik)"
            elif (( ${#FINDINGS_WARN[@]} )); then
                subject="[UYARI] $host donanım sağlık uyarısı (${#FINDINGS_WARN[@]} uyarı)"
            else
                subject="[OK] $host donanım sağlık raporu"
            fi
            send_mail "$mail_to" "$subject" "$report" || true
        fi
    fi

    # Nagios uyumlu çıkış kodu.
    (( ${#FINDINGS_CRIT[@]} )) && exit "$EXIT_CRIT"
    (( ${#FINDINGS_WARN[@]} )) && exit "$EXIT_WARN"
    exit "$EXIT_OK"
}

#------------------------------------------------------------------------------
# Komut: list - denetlenebilecek aygıtları göster
#------------------------------------------------------------------------------
cmd_list() {
    no_args "$@"
    printf '%s== Denetlenebilecek Aygıtlar ==%s\n\n' "$C_BOLD" "$C_RESET"

    printf '%s-- Blok aygıtları --%s\n' "$C_GRN" "$C_RESET"
    local d name rota size model
    for d in /sys/block/*; do
        name="${d##*/}"
        case "$name" in sd[a-z]*|nvme[0-9]*n[0-9]*|hd[a-z]*) ;; *) continue ;; esac
        rota="$(cat "$d/queue/rotational" 2>/dev/null || echo '?')"
        size="$(lsblk -dno SIZE "/dev/$name" 2>/dev/null | tr -d ' ' || echo '?')"
        model="$(cat "$d/device/model" 2>/dev/null | sed 's/ *$//' || echo '-')"
        printf '  %-14s %-8s %-8s %s\n' \
            "/dev/$name" "$size" "$( (( rota == 1 )) && echo döner || echo SSD)" "$model"
    done

    printf '\n%s-- Kullanılabilir denetimler --%s\n' "$C_GRN" "$C_RESET"
    printf '  %-8s %s\n' "smart" "$(have_cmd smartctl && echo 'hazır' || echo 'smartmontools kurulu değil')"
    printf '  %-8s %s\n' "zfs"   "$(have_cmd zpool    && echo 'hazır' || echo 'ZFS kurulu değil (atlanır)')"
    printf '  %-8s %s\n' "raid"  "$([[ -r /proc/mdstat ]] && echo 'hazır' || echo '/proc/mdstat yok')"
    printf '  %-8s %s\n' "fs"    "hazır"
    printf '  %-8s %s\n' "temp"  "$(have_cmd sensors  && echo 'hazır' || echo 'lm_sensors kurulu değil (atlanır)')"

    printf '\n%s-- E-posta --%s\n' "$C_GRN" "$C_RESET"
    local m found=""
    for m in mail mailx s-nail sendmail; do have "$m" && { found="$m"; break; }; done
    printf '  %s\n' "${found:-yok (dnf install s-nail)}"
}

#------------------------------------------------------------------------------

#------------------------------------------------------------------------------
# Komut: nmon-record - günlük nmon performans kaydı (cron için)
#------------------------------------------------------------------------------
cmd_nmon_record() {
    local dir="" interval=15 count=0 file
    while (( $# )); do
        case "$1" in
            --dir)      optval "$@"; dir=$2; shift 2 ;;
            --interval) optval "$@"; interval=$2; shift 2 ;;
            --count)    optval "$@"; count=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ $dir == /* ]] || die_usage "--dir mutlak bir dizin olmalı."
    if ! { is_uint "$interval" && (( interval >= 1 && interval <= 3600 )); }; then die_usage "--interval 1-3600 saniye olmalı."; fi
    is_uint "$count" || die_usage "--count tam sayı olmalı."
    # Varsayılan: bir günü kapsayacak örnek sayısı.
    (( count > 0 )) || count=$(( 86400 / interval ))
    need_cmd nmon
    file="$dir/$(hostname -s).$(date +%Y%m%d).nmon"
    if [[ -e $file ]] && pgrep -f -- "nmon .*-F $file" >/dev/null 2>&1; then step_skip "Bugünün kaydı zaten sürüyor: $file"; return 0; fi
    if [[ -e $file ]] && (( ! FORCE )); then step_skip "Bugünün kayıt dosyası zaten var: $file (yeniden başlatmak için --force)"; return 0; fi
    ensure_new_dir "$dir" 0755
    run nmon -f -F "$file" -s "$interval" -c "$count"
    step_done "nmon kaydı başladı: $file (${interval}s x $count)"
}

dispatch() {
    local cmd=$1; shift
    case "$cmd" in
        check|denetle)                 cmd_check "$@" ;;
        list|listele)                  cmd_list "$@" ;;
        nmon-record|nmon)              cmd_nmon_record "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
