#!/usr/bin/env bash
#==============================================================================
#  İsim          : disk-space-tool-2.4.sh
#  Açıklama      : Disk alanını analiz eder ve güvenli biçimde geri kazanır. En
#                  çok yer kaplayan dizin ve dosyaları, inode kullanımını ve
#                  silinmiş ama açık tutulan dosyaları gösterir; SHA-256 ile
#                  yinelenen dosyaları raporlar (silmez); belirli günden eski
#                  dosyaları ve bir listedeki dizinleri deneme varsayılanlı,
#                  --delete ve onaylı olarak siler, korunan sistem yollarını ve
#                  tek bileşenli yolları reddeder; test amacıyla boş alan
#                  oranına göre dolgu dosyası ve çok sayıda küçük dosya üretir.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2018-05-20
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.4
#  Gereksinimler : bash >= 4.4, coreutils, findutils; isteğe bağlı: lsof
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : disk-space-tool-2.4.sh <komut> [seçenekler]
#                  Yardım: disk-space-tool-2.4.sh help
#
#  Yerine geçtiği scriptler:
#    disk-space-tool-2.1.sh, disk-space-tool-2.2.sh, disk-space-tool-2.3.sh (önceki sürüm),
#    create-random-file.sh, creatfiletmp.sh, disk-space-tool-1.0.sh,
#    duplicate_finder.sh, eski-dosyalari-temizle.sh, gecicidosyaolustur.sh,
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.4"
readonly SCRIPT_FIRST_DATE="2018-05-20"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='Disk alanı analizi ve güvenli geri kazanım: en büyük dizin/dosyalar, yinelenen dosyalar, eski dosya temizliği, liste ile silme, test dolgu ve rastgele dosya üretimi'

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
# disk-space-tool - komutlar
#==============================================================================
have() { have_cmd "$1"; }
log_done() { if (( DRY_RUN )); then printf '[DENEME] %s (uygulanmadı)\n' "$*"; else step_done "$*"; fi; }

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    top --path DIZIN [--count 15] [--depth 2]              (takma ad: buyukler)
        En çok yer kaplayan dizinleri ve dosyaları (yalnızca aynı dosya
        sistemi), inode kullanımını ve silinmiş ama açık tutulan dosyaları
        gösterir. Salt okunurdur.

    dupes --scan DIZIN [--min-size N] [--report DOSYA]     (takma ad: yinelenen)
          [--from-hashlist DOSYA]
        SHA-256 karmasıyla yinelenen dosyaları bulur. Varsayılan alt sınır
        $DEFAULT_MIN_SIZE. --report ile karma listesi dosyaya yazılır;
        --from-hashlist ile daha önce üretilmiş liste yeniden kullanılır.
        Bu komut HİÇBİR ŞEY SİLMEZ; hangisinin kalacağına siz karar verirsiniz.

    reclaim --path DIZIN --older-than GÜN [--pattern DESEN]  (takma ad: temizle)
            [--delete] [-y|--yes]
        Belirtilen günden eski dosyaları listeler. VARSAYILAN DENEME
        MODUDUR; gerçekten silmek için --delete AÇIKÇA verilmelidir ve
        onay istenir.

    fill --path DIZIN (--size N | --ratio N)                (takma ad: dolgu)
        Test amaçlı tek büyük dolgu dosyası üretir. --ratio N, o bölümdeki
        boş alanın 1/N'i kadar yer ayırır. İstenen boyut boş alandan
        büyükse REDDEDİLİR.

    random-files --path DIZIN --count N [--size 4K]         (takma ad: rastgele)
        Test amaçlı çok sayıda küçük dosya üretir (inode/metadata testi).
        --count üst sınırı 100000.

    purge --file LISTE [--delete] [-y|--yes]                (takma ad: sil)
        Satır başına bir yol içeren listedeki dizinleri siler. Her satır
        korunan yol denetiminden geçer. VARSAYILAN DENEME MODUDUR.
        Liste en fazla $MAX_PURGE_LINES satır olabilir.

    version | help

ÇIKIŞ KODLARI
    0  başarılı        1  çalışma hatası        2  kullanım/doğrulama hatası

TÜRKÇE SEÇENEK KARŞILIĞI
    -y|--yes = --evet

BOYUT BİÇİMİ
    512  100K  250M  2G  1T   (B, K/KB/KiB, M, G, T)

GÜVENLİK
    * Silen komutlar VARSAYILAN OLARAK DENEME MODUNDADIR; --delete şarttır.
    * --delete ile onay istenir; TTY yoksa --yes zorunludur (aksi hâlde
      çıkış 2 - sessizce "başarılı" dönmez).
    * Şu yollar hedef olarak REDDEDİLİR: / /bin /boot /dev /etc /home
      /lib /lib64 /opt /proc /root /run /sbin /srv /sys /usr /var /tmp
      /var/tmp /var/log ve ev dizininin kendisi.
    * Tek bileşenli yollar (/veri gibi) reddedilir; en az iki bileşen
      gerekir (/veri/eski). Kazara toplu silme riskine karşıdır.

ÖRNEKLER
    $SCRIPT_NAME top --path /var --count 20
    $SCRIPT_NAME dupes --scan /mnt/depo --min-size 10M --report ~/yinelenen.txt
    $SCRIPT_NAME reclaim --path /var/log/uygulama --older-than 30
    $SCRIPT_NAME reclaim --path /var/log/uygulama --older-than 30 --delete --yes
    $SCRIPT_NAME fill --path /mnt/test --ratio 10
    $SCRIPT_NAME random-files --path /mnt/test --count 5000 --size 4K
    $SCRIPT_NAME purge --file ~/silinecek.txt
EOF
}

readonly DEFAULT_MIN_SIZE="1M"
readonly MAX_PURGE_LINES=1000







# printf '%-20s' BAYT sayar; Türkçe karakterli başlıklarda sütun kayar.

# Seçeneğin değer aldığından emin ol (aksi hâlde 'shift 2' sonsuz döngü yapar).

human_bytes() {
    awk -v b="${1:-0}" 'BEGIN{
        if (b >= 1073741824)   printf "%.2f GiB", b/1073741824
        else if (b >= 1048576) printf "%.1f MiB", b/1048576
        else if (b >= 1024)    printf "%.1f KiB", b/1024
        else                   printf "%d B", b
    }'
}

# "512" | "100K" | "250M" | "2G" | "1T" -> bayt. Biçim hatalıysa 1 döner.
# $( ) içinden çağrıldığı için die ÇAĞIRMAZ.
to_bytes() {
    local up="${1^^}" num unit mult
    if [[ ! $up =~ ^([0-9]+(\.[0-9]+)?)(B|K|KB|KIB|M|MB|MIB|G|GB|GIB|T|TB|TIB)?$ ]]; then
        err "Geçersiz boyut: '$1' (örn: 512, 100K, 250M, 2G, 1T)"
        return 2
    fi
    num="${BASH_REMATCH[1]}"
    unit="${BASH_REMATCH[3]:-B}"
    case "$unit" in
        B)             mult=1 ;;
        K|KB|KIB)      mult=1024 ;;
        M|MB|MIB)      mult=1048576 ;;
        G|GB|GIB)      mult=1073741824 ;;
        T|TB|TIB)      mult=1099511627776 ;;
        *)             err "Bilinmeyen birim: '$unit'"; return 2 ;;
    esac
    awk -v n="$num" -v m="$mult" 'BEGIN{ printf "%.0f", n*m }'
    return 0
}


# Yolu sembolik bağları çözmeden mutlak hâle getirir.
abspath() {
    local p="$1"
    [[ $p == /* ]] || p="$PWD/$p"
    local -a out=() parts=()
    local part IFS='/'
    # Tırnaksız bölme kullanılmaz: kabuk [ ] * ? içeren parçayı başka bir adla değiştirirdi.
    mapfile -t -d / parts < <(printf '%s' "$p")
    for part in "${parts[@]}"; do
        case "$part" in
            ''|.) ;;
            ..) (( ${#out[@]} )) && unset 'out[-1]' ;;
            *) out+=("$part") ;;
        esac
    done
    printf '/%s' "${out[*]}" | sed 's|^//|/|'
    return 0
}

# Silme hedefi olarak kabul edilemeyecek yollar.
readonly -a KORUNAN=(
    / /bin /boot /dev /etc /home /lib /lib64 /opt /proc /root /run
    /sbin /srv /sys /usr /var /tmp /var/tmp /var/log
)

guard_path() {
    local raw="$1" abs
    [[ -n $raw ]] || die_usage "Yol boş olamaz."
    abs="$(abspath "$raw")"

    local k
    for k in "${KORUNAN[@]}"; do
        if [[ $abs == "$k" ]]; then die_usage "'$abs' korunan bir dizin; bu script ile içeriği toplu silinemez."; fi
    done
    if is_system_dir "$abs"; then die_usage "'$abs' bir sistem dizini; bu script ile silinemez."; fi
    if is_home_dir "$abs"; then die_usage "'$abs' bir kullanıcının ev dizini; önce hesabı kaldırın."; fi
    if [[ $abs == "$HOME" ]]; then die_usage "Ev dizininin kendisi hedef olamaz: $abs"; fi

    # Tek bileşenli yol (/var gibi) kazara toplu silme riskidir.
    local rest="${abs#/}"
    if [[ $rest != */* ]]; then
        die_usage "'$abs' en az iki bileşenli olmalı (örn. /var/log/uygulama).
       Tek bileşenli yollar kazara toplu silme riskidir."
    fi
    printf '%s' "$abs"
    return 0
}

#------------------------------------------------------------------------------
# Komut: dupes - yinelenen dosyaları bul
#------------------------------------------------------------------------------
cmd_dupes() {
    local scan_dir="" min_size_raw="$DEFAULT_MIN_SIZE" report="" hashlist=""
    while (( $# )); do
        case "$1" in
            --scan)           optval "$@"; scan_dir=$2;     shift 2 ;;
            --min-size)       optval "$@"; min_size_raw=$2; shift 2 ;;
            --report)         optval "$@"; report=$2;       shift 2 ;;
            --from-hashlist)  optval "$@"; hashlist=$2;     shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    [[ -n $scan_dir || -n $hashlist ]] ||
        die_usage "--scan DIZIN veya --from-hashlist DOSYA zorunlu."

    local min_size
    min_size="$(to_bytes "$min_size_raw")" || exit $?

    local hashes=""
    mktemp_tracked hashes

    if [[ -n $hashlist ]]; then
        [[ -f $hashlist ]] || die_usage "Karma listesi bulunamadı: $hashlist"
        [[ -r $hashlist ]] || die_usage "Karma listesi okunamıyor: $hashlist"
        # --report çıktısı (özet SEKME yol) ile sha256sum çıktısı aynı biçime çevrilir.
        awk -F'\t' 'NF >= 2 && $1 ~ /^[0-9a-f]+$/ { h = $1; sub(/^[^\t]*\t/, ""); sub(/^[0-9a-f]+  /, ""); print h "  " $0; next } { print }' "$hashlist" >"$hashes"
        log "Karma listesi kullanılıyor: $hashlist"
    else
        [[ -d $scan_dir ]] || die_usage "Dizin bulunamadı: $scan_dir"
        [[ -r $scan_dir ]] || die_usage "Dizin okunamıyor: $scan_dir"
        have_cmd sha256sum || die "sha256sum bulunamadı (coreutils)."
        log "Taranıyor: $scan_dir (en az $(human_bytes "$min_size"))"
        # -print0 / -0: boşluklu ve yeni satırlı dosya adları için ZORUNLU.
        find "$scan_dir" -type f -size +"$(( min_size > 0 ? min_size - 1 : 0 ))"c -print0 2>/dev/null |
            xargs -0 -r sha256sum 2>/dev/null > "$hashes" || true
    fi

    local toplam
    toplam="$(grep -c . "$hashes")" || toplam=0
    if (( toplam == 0 )); then
        log "Ölçüte uyan dosya bulunamadı."
        return 0
    fi
    log "$toplam dosya karması alındı."

    local dupes=""
    mktemp_tracked dupes
    # Aynı karmadan birden fazla olanları grupla.
    sort "$hashes" | awk '
        { h=$1; sub(/^[^ ]+  /,""); if (h==ph) { if (!printed) { print ph"\t"pf; printed=1 } print h"\t"$0 }
          else { printed=0 }; ph=h; pf=$0 }' > "$dupes" || true

    local grup=0 israf=0 h f prev="" sz
    if [[ ! -s $dupes ]]; then
        log "Yinelenen dosya yok."
        return 0
    fi

    printf '%s== Yinelenen Dosyalar ==%s\n\n' "$C_BOLD" "$C_RESET"
    while IFS=$'\t' read -r h f; do
        [[ -n ${h:-} ]] || continue
        if [[ $h != "$prev" ]]; then
            printf '\n  %s%s%s\n' "$C_BOLD" "${h:0:16}..." "$C_RESET"
            prev="$h"; grup=$(( grup + 1 ))
        else
            sz="$(stat -c %s -- "$f" 2>/dev/null)" || sz=0
            israf=$(( israf + sz ))
        fi
        printf '    %s\n' "$f"
    done < "$dupes"

    printf '\n  %s %s grup\n' "$(pad 'Yinelenen küme' 26)" "$grup"
    printf '  %s %s\n' "$(pad 'Geri kazanılabilir' 26)" "$(human_bytes "$israf")"

    if [[ -n $report ]]; then
        write_if_changed "$report" 0644 <"$dupes"
    fi
    printf '\n  Bu script yinelenenleri SİLMEZ; hangisinin kalacağına siz karar verin.\n'
    return 0
}

#------------------------------------------------------------------------------
# Komut: reclaim - yaşa/desene göre temizlik
#------------------------------------------------------------------------------
cmd_reclaim() {
    local path="" days="" pattern="" do_delete=0
    while (( $# )); do
        case "$1" in
            --path)        optval "$@"; path=$2;    shift 2 ;;
            --older-than)  optval "$@"; days=$2;    shift 2 ;;
            --pattern)     optval "$@"; pattern=$2; shift 2 ;;
            --delete)      do_delete=1; shift ;;
            -y|--yes|--evet) ASSUME_YES=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    [[ -n $path ]] || die_usage "--path zorunlu."
    [[ -n $days ]] || die_usage "--older-than zorunlu (gün sayısı)."
    if [[ ! $days =~ ^[0-9]+$ ]] || (( 10#$days < 1 )); then
        die_usage "--older-than pozitif tam sayı olmalı (gün): '$days'"
    fi
    days=$(( 10#$days ))

    local abs; abs="$(guard_path "$path")"
    [[ -d $abs ]] || die_usage "Dizin bulunamadı: $abs"

    local -a fargs=("$abs" -type f -mtime +"$days")
    if [[ -n $pattern ]]; then fargs+=(-name "$pattern"); fi

    local liste=""
    mktemp_tracked liste
    find "${fargs[@]}" -print0 2>/dev/null > "$liste" || true

    local n=0 toplam=0 f sz
    while IFS= read -r -d '' f; do
        n=$(( n + 1 ))
        sz="$(stat -c %s -- "$f" 2>/dev/null)" || sz=0
        toplam=$(( toplam + sz ))
    done < "$liste"

    if (( n == 0 )); then
        log "$days günden eski${pattern:+ \"$pattern\" desenine uyan} dosya yok: $abs"
        return 0
    fi

    printf '%s== Temizlik Adayları ==%s\n\n' "$C_BOLD" "$C_RESET"
    printf '  %s %s\n' "$(pad 'Dizin' 22)" "$abs"
    printf '  %s %s günden eski\n' "$(pad 'Ölçüt' 22)" "$days"
    if [[ -n $pattern ]]; then printf '  %s %s\n' "$(pad 'Desen' 22)" "$pattern"; fi
    printf '  %s %s\n' "$(pad 'Dosya sayısı' 22)" "$n"
    printf '  %s %s\n\n' "$(pad 'Toplam boyut' 22)" "$(human_bytes "$toplam")"

    local gosterilen=0
    while IFS= read -r -d '' f; do
        (( gosterilen < 20 )) || break
        printf '    %s\n' "$f"
        gosterilen=$(( gosterilen + 1 ))
    done < "$liste"
    if (( n > 20 )); then printf '    ... (%s dosya daha)\n' "$(( n - 20 ))"; fi

    if (( ! do_delete || DRY_RUN )); then
        printf '\n  %s[DENEME]%s Hiçbir dosya silinmedi. Silmek için --delete verin, -n vermeyin.\n' \
            "$C_GRN" "$C_RESET"
        return 0
    fi

    printf '\n'
    warn "$n dosya ($(human_bytes "$toplam")) KALICI OLARAK silinecek: $abs"
    confirm "Devam edilsin mi?"

    local silinen=0 basarisiz=0
    while IFS= read -r -d '' f; do
        if rm -f -- "$f" 2>/dev/null; then silinen=$(( silinen + 1 ))
        else basarisiz=$(( basarisiz + 1 )); warn "Silinemedi: $f"; fi
    done < "$liste"

    if (( silinen )); then step_done "$abs altında $silinen dosya silindi"; fi
    (( basarisiz )) && { err "Silinemeyen: $basarisiz dosya"; exit 1; }
    return 0
}

#------------------------------------------------------------------------------
# Komut: fill - test amaçlı dolgu dosyası
#------------------------------------------------------------------------------
cmd_fill() {
    local path="" size_raw="" ratio=""
    while (( $# )); do
        case "$1" in
            --path)  optval "$@"; path=$2;     shift 2 ;;
            --size)  optval "$@"; size_raw=$2; shift 2 ;;
            --ratio) optval "$@"; ratio=$2;    shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    [[ -n $path ]] || die_usage "--path zorunlu."
    if [[ -n $size_raw && -n $ratio ]]; then
        die_usage "--size ve --ratio birlikte kullanılamaz."
    fi
    [[ -n $size_raw || -n $ratio ]] || die_usage "--size veya --ratio zorunlu."

    [[ -d $path ]] || die_usage "Dizin bulunamadı: $path"
    [[ -w $path ]] || die_usage "Dizine yazılamıyor: $path"

    local bytes
    if [[ -n $ratio ]]; then
        if [[ ! $ratio =~ ^[0-9]+$ ]] || (( 10#$ratio < 1 )); then
            die_usage "--ratio pozitif tam sayı olmalı (boş alanın 1/N'i): '$ratio'"
        fi
        ratio=$(( 10#$ratio ))
        local avail_kb
        avail_kb="$(df -Pk "$path" | awk 'NR==2{print $4}')" || avail_kb=0
        bytes=$(( avail_kb * 1024 / ratio ))
        if (( bytes <= 0 )); then
            die_usage "Hesaplanan boyut sıfır; daha küçük bir --ratio kullanın."
        fi
    else
        bytes="$(to_bytes "$size_raw")" || exit $?
    fi

    # Hedefte gerçekten yer var mı?
    local avail_b
    avail_b="$(df -Pk "$path" | awk 'NR==2{print $4*1024}')" || avail_b=0
    if (( bytes >= avail_b )); then
        die_usage "İstenen boyut ($(human_bytes "$bytes")) boş alandan ($(human_bytes "$avail_b")) büyük veya eşit."
    fi

    local hedef
    hedef="$path/dolgu-$(date '+%Y%m%d-%H%M%S').dat"
    if (( DRY_RUN )); then step_done "$hedef oluşturulması ($(human_bytes "$bytes"))"; return 0; fi
    log "Oluşturuluyor: $hedef  ($(human_bytes "$bytes"))"
    if ! fallocate -l "$bytes" "$hedef" 2>/dev/null; then
        # fallocate her dosya sisteminde yok; dd ile yedek yol.
        dd if=/dev/zero of="$hedef" bs=1M count=$(( bytes / 1048576 )) status=none 2>/dev/null ||
            { rm -f -- "$hedef"; die "Dolgu dosyası oluşturulamadı."; }
    fi

    local gercek
    gercek="$(stat -c %s -- "$hedef" 2>/dev/null)" || gercek=0
    log "Oluşturuldu: $hedef ($(human_bytes "$gercek"))"
    log "Silmek için: rm -f -- '$hedef'"
    return 0
}

#------------------------------------------------------------------------------
# Komut: random-files - test amaçlı çok sayıda küçük dosya
#------------------------------------------------------------------------------
cmd_random_files() {
    local path="" count="" size_raw="4K"
    while (( $# )); do
        case "$1" in
            --path)  optval "$@"; path=$2;     shift 2 ;;
            --count) optval "$@"; count=$2;    shift 2 ;;
            --size)  optval "$@"; size_raw=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    [[ -n $path ]]  || die_usage "--path zorunlu."
    [[ -n $count ]] || die_usage "--count zorunlu."
    if [[ ! $count =~ ^[0-9]+$ ]] || (( 10#$count < 1 )); then
        die_usage "--count pozitif tam sayı olmalı: '$count'"
    fi
    count=$(( 10#$count ))
    (( count <= 100000 )) || die_usage "--count en fazla 100000 olabilir (verilen: $count)."

    [[ -d $path ]] || die_usage "Dizin bulunamadı: $path"
    [[ -w $path ]] || die_usage "Dizine yazılamıyor: $path"

    local bytes
    bytes="$(to_bytes "$size_raw")" || exit $?

    local hedef
    hedef="$path/rastgele-$(date '+%Y%m%d-%H%M%S')"
    if (( DRY_RUN )); then step_done "$hedef altında $count dosya oluşturulması"; return 0; fi
    mkdir -p "$hedef" || die "Dizin oluşturulamadı: $hedef"

    log "$count dosya x $(human_bytes "$bytes") üretiliyor: $hedef"
    local i
    for (( i = 1; i <= count; i++ )); do
        # /dev/urandom bir okumada en çok 32 MB verir; tek "dd bs=BOY count=1" büyük dosyayı eksik yazar.
        head -c "$bytes" /dev/urandom >"$hedef/d$i.dat" 2>/dev/null ||
            die "Dosya üretilemedi (disk doldu mu?): $hedef/d$i.dat"
    done
    log "Tamamlandı: $hedef ($count dosya)"
    log "Silmek için: rm -rf -- '$hedef'"
    return 0
}

#------------------------------------------------------------------------------
# Komut: purge - listeden toplu dizin silme
#------------------------------------------------------------------------------
cmd_purge() {
    local file="" do_delete=0
    while (( $# )); do
        case "$1" in
            --file)   optval "$@"; file=$2; shift 2 ;;
            --delete) do_delete=1; shift ;;
            -y|--yes|--evet) ASSUME_YES=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    [[ -n $file ]] || die_usage "--file zorunlu (satır başına bir yol; satır başındaki '#' yorum)."
    [[ -f $file ]] || die_usage "Liste dosyası bulunamadı: $file"
    [[ -r $file ]] || die_usage "Liste dosyası okunamıyor: $file"

    local nlines
    nlines="$(grep -c . "$file")" || nlines=0
    if (( nlines > MAX_PURGE_LINES )); then
        die_usage "Dosyada $nlines satır var; üst sınır $MAX_PURGE_LINES.
       Yanlış dosya vermiş olabilirsiniz."
    fi

    local -a hedefler=()
    local line abs
    while IFS= read -r line || [[ -n $line ]]; do
        # Yalnız satır başındaki '#' yorumdur: "/veri/yedek#eski" geçerli bir addır ve
        # kesilirse yanlış dizin ("/veri/yedek") silinir.
        line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
        [[ -n $line && $line != \#* ]] || continue
        # Her satır tek tek korunan yol denetiminden geçer.
        abs="$(guard_path "$line")"
        hedefler+=("$abs")
    done < "$file"

    (( ${#hedefler[@]} )) || die_usage "Listede geçerli yol yok: $file"

    printf '%s== Silinecek Yollar ==%s\n\n' "$C_BOLD" "$C_RESET"
    local h var=0 yok=0 toplam=0 sz
    for h in "${hedefler[@]}"; do
        if [[ -e $h ]]; then
            sz="$(du -sb -- "$h" 2>/dev/null | cut -f1)" || sz=0
            toplam=$(( toplam + sz ))
            printf '    %s%s%s  (%s)\n' "$C_GRN" "$h" "$C_RESET" "$(human_bytes "$sz")"
            var=$(( var + 1 ))
        else
            printf '    %s  (YOK, atlanacak)\n' "$h"
            yok=$(( yok + 1 ))
        fi
    done
    printf '\n  %s %s\n' "$(pad 'Var olan' 22)" "$var"
    printf '  %s %s\n' "$(pad 'Bulunamayan' 22)" "$yok"
    printf '  %s %s\n' "$(pad 'Toplam boyut' 22)" "$(human_bytes "$toplam")"

    if (( var == 0 )); then
        log "Silinecek bir şey yok."
        return 0
    fi

    if (( ! do_delete || DRY_RUN )); then
        printf '\n  %s[DENEME]%s Hiçbir şey silinmedi. Silmek için --delete verin, -n vermeyin.\n' \
            "$C_GRN" "$C_RESET"
        return 0
    fi

    printf '\n'
    warn "$var yol ($(human_bytes "$toplam")) KALICI OLARAK silinecek."
    confirm "Devam edilsin mi?"

    local silinen=0 basarisiz=0
    for h in "${hedefler[@]}"; do
        [[ -e $h ]] || continue
        if rm -rf -- "$h" 2>/dev/null; then
            step_done "Silindi: $h"; silinen=$(( silinen + 1 ))
        else
            warn "Silinemedi: $h"; basarisiz=$(( basarisiz + 1 ))
        fi
    done
    log "Silinen: $silinen yol"
    (( basarisiz )) && { err "Silinemeyen: $basarisiz yol"; exit 1; }
    return 0
}

#------------------------------------------------------------------------------

#------------------------------------------------------------------------------
# Komut: top - en çok yer kaplayan dizin ve dosyalar (salt okunur)
#------------------------------------------------------------------------------
cmd_top() {
    local path="" count=15 depth=2 abs
    while (( $# )); do
        case "$1" in
            --path|--yol)    optval "$@"; path=$2; shift 2 ;;
            --count|--adet)  optval "$@"; count=$2; shift 2 ;;
            --depth|--derinlik) optval "$@"; depth=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $path ]] || die_usage "--path zorunlu."
    [[ -d $path ]] || die_usage "Dizin yok: $path"
    if ! { is_uint "$count" && (( count >= 1 && count <= 1000 )); }; then die_usage "--count 1-1000 olmalı."; fi
    if ! { is_uint "$depth" && (( depth >= 1 && depth <= 10 )); }; then die_usage "--depth 1-10 olmalı."; fi
    abs=$(abspath "$path")
    section "Dosya sistemi"
    df -hT -- "$abs" | sed 's/^/  /'
    df -hi -- "$abs" | awk 'NR == 2 { print "  inode kullanımı: " $5 " (" $3 "/" $2 ")" }'
    section "En büyük dizinler (derinlik $depth, yalnız bu dosya sistemi)"
    du -x -h --max-depth="$depth" -- "$abs" 2>/dev/null | sort -rh | head -n "$count" | sed 's/^/  /' || true
    section "En büyük dosyalar"
    find "$abs" -xdev -type f -printf '%s\t%p\n' 2>/dev/null | sort -rn | head -n "$count" |
        while IFS=$'\t' read -r sz f; do printf '  %10s  %s\n' "$(human_bytes "$sz")" "$f"; done || true
    section "Silinmiş ama açık tutulan dosyalar"
    if have_cmd lsof; then
        lsof -nP +L1 2>/dev/null | BETIK_YOL="$abs" awk 'NR > 1 {
            # Ad 10. alandan başlar, boşluk içerebilir; lsof sonuna " (deleted)" ekler.
            ad = $0; for (i = 1; i < 10; i++) sub(/^[ ]*[^ ]+[ ]+/, "", ad)
            sub(/ \(deleted\)$/, "", ad); p = ENVIRON["BETIK_YOL"]
            if (p == "/" || ad == p || index(ad, p "/") == 1) printf "  %s (pid %s) %s bayt: %s\n", $1, $2, $7, ad }' | head -n "$count" || true
    else
        printf '  (lsof yok)\n'
    fi
    return 0
}

dispatch() {
    local cmd=$1; shift
    case "$cmd" in
        top|buyukler)                  cmd_top "$@" ;;
        dupes|yinelenen)               cmd_dupes "$@" ;;
        reclaim|temizle)               cmd_reclaim "$@" ;;
        fill|dolgu)                    cmd_fill "$@" ;;
        random-files|rastgele)         cmd_random_files "$@" ;;
        purge|sil)                     cmd_purge "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
