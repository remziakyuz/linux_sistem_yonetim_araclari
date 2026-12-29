#!/usr/bin/env bash
#==============================================================================
#  İsim          : couchbase-io-tuning-1.5.sh
#  Açıklama      : RHEL 9 üzerinde Couchbase Server ile FC/DM-Multipath SAN
#                  (Huawei OceanStor Dorado ve benzeri) için blok katmanı, sanal
#                  bellek ve multipath G/Ç ayarlarını yönetir. Salt okunur
#                  envanter çıkarır; neyin değişeceğini planlar; zamanlayıcı,
#                  nr_requests, async_depth, max_sectors_kb ve read_ahead_kb
#                  (dosya sisteminin gerçek aygıtına, LVM'de meta veriye de)
#                  değerlerini, sysctl, THP, udev ve Couchbase sınırlarını
#                  değişmeyeni atlayarak uygular; önyüklemede aynı ayarları
#                  yeniden uygulayan bir systemd birimi kurar; yedek ve geri
#                  alma betiği üretir; hedef değerleri doğrular. nr_requests
#                  değerini donanım tabanı ve gecikme tavanı ölçümüyle hesaplar;
#                  Couchbase kurulmadan önce XFS bağlamalarını uygunluk ve fio
#                  başarımı açısından test eder. Eski rhel9-/ekip-/hp
#                  sürümlerinin yapılandırmasını okur ve çakışan dosyalarını
#                  kaldırır.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2026-08-26
#  Güncelleme    : 2026-12-25
#  Sürüm         : 1.5
#  Gereksinimler : bash >= 4.4, util-linux, coreutils, systemd, udev; isteğe
#                  bağlı: device-mapper-multipath, lvm2, xfsprogs, fio + fio-
#                  engine-libaio, python3
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : couchbase-io-tuning-1.5.sh <komut> [seçenekler]
#                  Yardım: couchbase-io-tuning-1.5.sh help
#
#  Yerine geçtiği scriptler:
#    couchbase-io-tuning-1.1.sh, couchbase-io-tuning-1.2.sh, couchbase-io-tuning-1.3.sh (önceki sürüm),
#    rhel9-couchbase-io-tune.sh
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="1.5"
readonly SCRIPT_FIRST_DATE="2026-08-26"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='Couchbase Server + FC/multipath SAN (Huawei Dorado vb.) I/O ayarları: envanter, plan, uygulama, doğrulama, geri alma, nr_requests ölçümü ve kurulum öncesi disk hazırlık testi'
DEFAULT_CMD=plan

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
# couchbase-io-tuning - Couchbase + FC/multipath SAN I/O ayarları
#==============================================================================

#------------------------------------------------------------------------------
# Sabitler ve varsayılan ayarlar
#------------------------------------------------------------------------------
readonly CONF_FILE="/etc/couchbase-io-tuning.conf"
readonly BACKUP_ROOT="/var/backups/couchbase-io-tuning"
readonly SELF_BIN="/usr/local/sbin/couchbase-io-tuning"
readonly TUNE_SERVICE="couchbase-io-tuning.service"
readonly TUNE_UNIT="/etc/systemd/system/$TUNE_SERVICE"
readonly UDEV_RULE="/etc/udev/rules.d/99-couchbase-io-tuning.rules"
readonly SYSCTL_FILE="/etc/sysctl.d/99-couchbase-io-tuning.conf"
readonly MODPROBE_FILE="/etc/modprobe.d/couchbase-fc-hba.conf"
readonly CB_DROPIN_DIR="/etc/systemd/system/couchbase-server.service.d"
readonly CB_DROPIN="$CB_DROPIN_DIR/couchbase-io-tuning-limits.conf"
readonly MULTIPATH_CONF="/etc/multipath.conf"
readonly MULTIPATH_EK="/etc/multipath/conf.d/couchbase-io-tuning.conf"
# Eski sürümlerin (rhel9-/ekip-/couchbase-hp- önekli) yapılandırma dosyaları
readonly -a LEGACY_CONFS=("/etc/rhel9-couchbase-io.conf:RHEL9" "/etc/ekip-couchbase-io.conf:EKIP" "/etc/couchbase-hp-io.conf:CBHP")

# Yapılandırma anahtarları (dosyada CBIO_<ANAHTAR>="değer")
readonly -a CONF_KEYS=(DATA_PATH INDEX_PATH SCHEDULER NR_REQUESTS MAX_SECTORS_KB RQ_AFFINITY
    ADD_RANDOM WBT_LAT_USEC READ_AHEAD_KB_DATA READ_AHEAD_KB_INDEX ASYNC_DEPTH READ_EXPIRE
    WRITE_EXPIRE WRITES_STARVED FIFO_BATCH SD_QUEUE_DEPTH SD_VENDOR SD_SCHEDULER
    LVM_PIN_READAHEAD THP_SERVICE HBA_QUEUE_DEPTH DIRTY_BACKGROUND_BYTES DIRTY_BYTES
    DIRTY_EXPIRE_CS SWAPPINESS MIN_FREE_KBYTES)

CBIO_DATA_PATH="/opt/couchbase/var/lib/couchbase/data"
CBIO_INDEX_PATH=""
CBIO_SCHEDULER="mq-deadline"
CBIO_NR_REQUESTS=1024
CBIO_MAX_SECTORS_KB=1024
CBIO_RQ_AFFINITY=2
CBIO_ADD_RANDOM=0
CBIO_WBT_LAT_USEC=0
# Saha standardı 4096 (sıralı compaction/warmup ağırlıklı veri LUN'u); index düşük tutulur.
CBIO_READ_AHEAD_KB_DATA=4096
CBIO_READ_AHEAD_KB_INDEX=128
# Boş = nr_requests'in 3/4'ü. RHEL 9'da async_depth nr_requests ile birlikte
# büyümez ve zamanlayıcı yeniden yüklenince sıfırlanır; açıkça yazılır.
CBIO_ASYNC_DEPTH=""
CBIO_READ_EXPIRE=200
CBIO_WRITE_EXPIRE=10000
CBIO_WRITES_STARVED=4
CBIO_FIFO_BATCH=32
# SCSI yolu queue_depth; boş = dokunulmaz (depolama ekibinin port kuyruk sınırı olmadan değiştirmeyin).
CBIO_SD_QUEUE_DEPTH=""
CBIO_SD_VENDOR="HUAWEI"
# SCSI yollarının zamanlayıcısı: none | mq-deadline | keep (dokunma; kurumsal udev kuralı varsa).
CBIO_SD_SCHEDULER="none"
CBIO_LVM_PIN_READAHEAD=1
CBIO_THP_SERVICE="disable-thp"
CBIO_HBA_QUEUE_DEPTH=""
CBIO_DIRTY_BACKGROUND_BYTES=268435456
CBIO_DIRTY_BYTES=1073741824
CBIO_DIRTY_EXPIRE_CS=1500
CBIO_SWAPPINESS=1
CBIO_MIN_FREE_KBYTES=1048576

DO_MULTIPATH=0 DO_SD_QDEPTH=0 DO_HBA=0
DO_SYSCTL=1 DO_THP=1 DO_UDEV=1 DO_SERVICE=1 DO_LIMITS=1
CONF_SOURCE=""
PREV_DATA_PATH=""

#------------------------------------------------------------------------------
# Yardımcılar
#------------------------------------------------------------------------------
sys_read() {
    if [[ -r $1 ]]; then cat -- "$1" 2>/dev/null || printf -- '-'; else printf -- '-'; fi
}

# scheduler dosyası "[mq-deadline] none" biçimindedir; seçili olanı döndürür.
sched_cur() {
    local s
    s=$(sys_read "$1")
    if [[ $s =~ \[([^]]+)\] ]]; then printf '%s' "${BASH_REMATCH[1]}"; else printf '%s' "$s"; fi
}

cur_value() {
    case "$1" in
        */scheduler) sched_cur "$1" ;;
        *) sys_read "$1" ;;
    esac
}

calc_async_depth() {
    if [[ -n $CBIO_ASYNC_DEPTH ]]; then printf '%s' "$CBIO_ASYNC_DEPTH"
    else printf '%s' $(( CBIO_NR_REQUESTS * 3 / 4 )); fi
}

is_conf_key() {
    local k
    for k in "${CONF_KEYS[@]}"; do if [[ $k == "$1" ]]; then return 0; fi; done
    return 1
}

# Yapılandırma dosyasını KAYNAK OLARAK ÇALIŞTIRMADAN okur: yalnızca bilinen
# anahtarlar ve güvenli karakterli değerler kabul edilir.
conf_load() {
    local file=$1 prefix=$2 line key val
    [[ -r $file ]] || return 1
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ ^[[:space:]]*${prefix}_([A-Z0-9_]+)=(.*)$ ]] || continue
        key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
        val=${val%%#*}
        val=${val%"${val##*[![:space:]]}"}
        val=${val#\"}; val=${val%\"}; val=${val#\'}; val=${val%\'}
        if ! is_conf_key "$key"; then warn "$file: bilinmeyen anahtar atlandı: ${prefix}_$key"; continue; fi
        if [[ ! $val =~ ^[A-Za-z0-9_./:@-]*$ ]]; then warn "$file: güvensiz değer atlandı: ${prefix}_$key"; continue; fi
        printf -v "CBIO_$key" '%s' "$val"
    done <"$file"
    return 0
}

load_config() {
    local e f p
    if conf_load "$CONF_FILE" CBIO; then
        CONF_SOURCE=$CONF_FILE
    else
        for e in "${LEGACY_CONFS[@]}"; do
            f=${e%%:*} p=${e##*:}
            if conf_load "$f" "$p"; then CONF_SOURCE=$f; break; fi
        done
    fi
    if [[ -n $CONF_SOURCE ]]; then PREV_DATA_PATH=$CBIO_DATA_PATH; fi
    return 0
}

validate_config() {
    local k v
    for k in NR_REQUESTS MAX_SECTORS_KB RQ_AFFINITY ADD_RANDOM WBT_LAT_USEC READ_AHEAD_KB_DATA \
             READ_AHEAD_KB_INDEX READ_EXPIRE WRITE_EXPIRE WRITES_STARVED FIFO_BATCH LVM_PIN_READAHEAD \
             DIRTY_BACKGROUND_BYTES DIRTY_BYTES DIRTY_EXPIRE_CS SWAPPINESS MIN_FREE_KBYTES; do
        v="CBIO_$k"
        is_uint "${!v}" || die_usage "$k sayısal olmalı (şu an: '${!v}')."
    done
    # Sayısal olmayan bir değer (ör. '--with-hba y') modprobe'a yazılırsa HBA
    # sürücüsü reddeder ve yeniden başlatmadan sonra FC diskleri gelmez.
    for k in ASYNC_DEPTH SD_QUEUE_DEPTH HBA_QUEUE_DEPTH; do
        v="CBIO_$k"
        [[ -z ${!v} ]] || is_uint "${!v}" || die_usage "$k boş ya da sayısal olmalı (şu an: '${!v}')."
    done
    if ! { (( CBIO_NR_REQUESTS >= 4 && CBIO_NR_REQUESTS <= 2048 )); }; then die_usage "NR_REQUESTS 4-2048 aralığında olmalı (çekirdek sınırı)."; fi
    case "$CBIO_SCHEDULER" in mq-deadline|none|kyber|bfq) ;; *) die_usage "SCHEDULER: mq-deadline | none | kyber | bfq" ;; esac
    case "$CBIO_SD_SCHEDULER" in none|mq-deadline|keep) ;; *) die_usage "SD_SCHEDULER: none | mq-deadline | keep" ;; esac
    [[ $CBIO_DATA_PATH == /* ]] || die_usage "DATA_PATH mutlak bir yol olmalı."
    [[ -z $CBIO_INDEX_PATH || $CBIO_INDEX_PATH == /* ]] || die_usage "INDEX_PATH mutlak bir yol olmalı."
    [[ $CBIO_SD_VENDOR =~ ^[A-Za-z0-9_.-]+$ ]] || die_usage "SD_VENDOR geçersiz."
    is_name "$CBIO_THP_SERVICE" || die_usage "THP_SERVICE geçersiz birim adı."
    return 0
}

# plan/apply/verify ortak seçenekleri
parse_tune_opts() {
    while (( $# )); do
        case "$1" in
            --data-path)        optval "$@"; CBIO_DATA_PATH=$2; shift 2 ;;
            --index-path)       optval "$@"; CBIO_INDEX_PATH=$2; shift 2 ;;
            --read-ahead-kb)    optval "$@"; CBIO_READ_AHEAD_KB_DATA=$2; shift 2 ;;
            --read-ahead-kb-index) optval "$@"; CBIO_READ_AHEAD_KB_INDEX=$2; shift 2 ;;
            --nr-requests)      optval "$@"; CBIO_NR_REQUESTS=$2; shift 2 ;;
            --async-depth)      optval "$@"; CBIO_ASYNC_DEPTH=$2; shift 2 ;;
            --max-sectors-kb)   optval "$@"; CBIO_MAX_SECTORS_KB=$2; shift 2 ;;
            --scheduler)        optval "$@"; CBIO_SCHEDULER=$2; shift 2 ;;
            --sd-scheduler)     optval "$@"; CBIO_SD_SCHEDULER=$2; shift 2 ;;
            --sd-vendor)        optval "$@"; CBIO_SD_VENDOR=$2; shift 2 ;;
            --thp-service)      optval "$@"; CBIO_THP_SERVICE=$2; shift 2 ;;
            --with-multipath)   DO_MULTIPATH=1; shift ;;
            --with-queue-depth) optval "$@"; CBIO_SD_QUEUE_DEPTH=$2; DO_SD_QDEPTH=1; shift 2 ;;
            --with-hba)         optval "$@"; CBIO_HBA_QUEUE_DEPTH=$2; DO_HBA=1; shift 2 ;;
            --no-sysctl)        DO_SYSCTL=0; shift ;;
            --no-thp)           DO_THP=0; shift ;;
            --no-udev)          DO_UDEV=0; shift ;;
            --no-service)       DO_SERVICE=0; shift ;;
            --no-limits)        DO_LIMITS=0; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if (( ! DO_SD_QDEPTH )) && [[ -n $CBIO_SD_QUEUE_DEPTH && $CONF_SOURCE != "" ]]; then DO_SD_QDEPTH=1; fi
    validate_config
}

hdr() { section "$*"; }
info() { printf '  %s\n' "$*"; }
dim() { printf '  %s%s%s\n' "$C_CYN" "$*" "$C_RESET"; }

#------------------------------------------------------------------------------
# Keşif (root gerektirmez: /sys üzerinden)
#------------------------------------------------------------------------------
MPATH_DMS=()       # "mpatha:dm-3"
VENDOR_SDS=()
FS_DEV_DATA="" FS_DEV_INDEX=""

queue_dir() {
    local dev=$1 p parent
    [[ -n $dev ]] || return 1
    p="/sys/class/block/$dev"
    if [[ -d $p/queue ]]; then printf '%s' "$p/queue"; return 0; fi
    if [[ -e $p/partition ]]; then
        parent=$(basename "$(dirname "$(readlink -f "$p")")")
        if [[ -d /sys/class/block/$parent/queue ]]; then printf '%s' "/sys/class/block/$parent/queue"; return 0; fi
    fi
    return 1
}

# Bir yolun GERÇEKTEN üzerinde durduğu blok aygıtı. Yol ayrı bir bağlama
# noktası değilse ve kök dosya sistemine düşüyorsa boş döner (yanlış aygıtı
# ayarlamamak için).
fs_top_dev() {
    local p=$1 m src dev
    [[ -n $p && -d $p ]] || return 1
    m=$(findmnt -no TARGET --target "$p" 2>/dev/null | head -n1)
    [[ -n $m ]] || return 1
    if [[ $m == / && $p != / ]]; then return 1; fi
    src=$(findmnt -no SOURCE --target "$m" 2>/dev/null | head -n1)
    [[ -n $src ]] || return 1
    dev=$(basename "$(readlink -f "$src" 2>/dev/null)")
    [[ -b /dev/$dev ]] || return 1
    printf '%s' "$dev"
}

mpaths_under() {
    [[ -n $1 ]] || return 0
    lsblk -s -n -o NAME,TYPE "/dev/$1" 2>/dev/null | awk '$2=="mpath"{print $1}' | sed 's/^[^[:alnum:]]*//' | sort -u
}

discover() {
    local d uuid name
    MPATH_DMS=() VENDOR_SDS=()
    for d in /sys/block/dm-*; do
        [[ -r $d/dm/uuid && -d $d/queue ]] || continue
        uuid=$(sys_read "$d/dm/uuid")
        [[ $uuid == mpath-* ]] || continue
        name=$(sys_read "$d/dm/name")
        MPATH_DMS+=("$name:${d##*/}")
    done
    for d in /sys/block/sd*; do
        [[ -d $d/device ]] || continue
        if grep -qi -- "$CBIO_SD_VENDOR" "$d/device/vendor" 2>/dev/null; then VENDOR_SDS+=("${d##*/}"); fi
    done
    FS_DEV_DATA=$(fs_top_dev "$CBIO_DATA_PATH" || true)
    FS_DEV_INDEX=""
    if [[ -n $CBIO_INDEX_PATH ]]; then FS_DEV_INDEX=$(fs_top_dev "$CBIO_INDEX_PATH" || true); fi
    return 0
}

count_glob() {
    local n=0 f
    for f in "$@"; do if [[ -e $f ]]; then n=$(( n + 1 )); fi; done
    printf '%s' "$n"
}

#------------------------------------------------------------------------------
# Üretilen dosya içerikleri (tarih içermez: aynı ayar = aynı içerik)
#------------------------------------------------------------------------------
gen_conf() {
    local k v
    printf '# couchbase-io-tuning ayarları\n# Bu dosya "%s apply" ile yazılır; önyüklemede %s tarafından okunur.\n\n' "$SCRIPT_NAME" "$TUNE_SERVICE"
    for k in "${CONF_KEYS[@]}"; do
        v="CBIO_$k"
        printf 'CBIO_%s="%s"\n' "$k" "${!v}"
    done
}

# Küçük RAM'li sunucuda ayrılan bellek toplamın %3'ünü geçmez; fazlası belleği tüketip OOM'a yol açar.
calc_min_free() {
    local total cap
    total=$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo 2>/dev/null)
    if ! is_uint "${total:-}"; then printf '%s' "$CBIO_MIN_FREE_KBYTES"; return 0; fi
    cap=$(( total * 3 / 100 ))
    if (( CBIO_MIN_FREE_KBYTES > cap )); then printf '%s' "$cap"; else printf '%s' "$CBIO_MIN_FREE_KBYTES"; fi
}

thp_off() { [[ $(sched_cur /sys/kernel/mm/transparent_hugepage/enabled) == never && $(sched_cur /sys/kernel/mm/transparent_hugepage/defrag) == never ]]; }

gen_sysctl() {
    cat <<EOF
# Couchbase / SAN - sanal bellek katmanı (couchbase-io-tuning)
# ratio yerine mutlak bayt: büyük RAM'de ratio çok yüksek eşik üretir.
vm.dirty_background_bytes = $CBIO_DIRTY_BACKGROUND_BYTES
vm.dirty_bytes = $CBIO_DIRTY_BYTES
vm.dirty_expire_centisecs = $CBIO_DIRTY_EXPIRE_CS
vm.dirty_writeback_centisecs = 500
vm.swappiness = $CBIO_SWAPPINESS
vm.vfs_cache_pressure = 50
vm.min_free_kbytes = $(calc_min_free)
vm.zone_reclaim_mode = 0
vm.max_map_count = 262144
kernel.pid_max = 4194304
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 8192
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
EOF
}

gen_thp_unit() {
    cat <<'EOF'
[Unit]
Description=Couchbase icin Transparent Huge Pages devre disi
DefaultDependencies=no
After=sysinit.target local-fs.target tuned.service
Before=couchbase-server.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'echo never > /sys/kernel/mm/transparent_hugepage/enabled'
ExecStart=/bin/sh -c 'echo never > /sys/kernel/mm/transparent_hugepage/defrag'

[Install]
WantedBy=basic.target
EOF
}

gen_udev() {
    printf '# Couchbase / SAN FC LUN - SCSI yol ayarları (couchbase-io-tuning)\n'
    printf '# dm-multipath ve LV aygıtları udev ile DEĞİL %s ile ayarlanır.\n\n' "$TUNE_SERVICE"
    printf 'ACTION=="add|change", SUBSYSTEM=="block", KERNEL=="sd[a-z]*", ENV{ID_VENDOR}=="%s", \\\n' "$CBIO_SD_VENDOR"
    if [[ $CBIO_SD_SCHEDULER != keep ]]; then printf '  ATTR{queue/scheduler}="%s", \\\n' "$CBIO_SD_SCHEDULER"; fi
    printf '  ATTR{queue/rq_affinity}="%s", \\\n' "$CBIO_RQ_AFFINITY"
    printf '  ATTR{queue/max_sectors_kb}="%s", \\\n' "$CBIO_MAX_SECTORS_KB"
    printf '  ATTR{queue/add_random}="%s", \\\n' "$CBIO_ADD_RANDOM"
    if (( DO_SD_QDEPTH )) && [[ -n $CBIO_SD_QUEUE_DEPTH ]]; then printf '  ATTR{device/queue_depth}="%s", \\\n' "$CBIO_SD_QUEUE_DEPTH"; fi
    printf '  ATTR{queue/rotational}="0"\n'
}

gen_tune_unit() {
    local mu="" p
    for p in "$CBIO_DATA_PATH" "$CBIO_INDEX_PATH"; do
        [[ -n $p ]] || continue
        mu+=" $(systemd-escape -p --suffix=mount "$p" 2>/dev/null || true)"
    done
    cat <<EOF
[Unit]
Description=Couchbase blok katmani ince ayarlari (dm-multipath, SCSI yollari, FS aygiti)
Wants=multipathd.service
Before=couchbase-server.service
# tuned'in throughput-performance ailesi "readahead=>4096" (yalnizca artir)
# uygular; readahead ayarinin kalici olmasi icin tuned'dan SONRA calisir.
After=multipathd.service lvm2-monitor.service tuned.service local-fs.target$mu

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$SELF_BIN tune

[Install]
WantedBy=multi-user.target
EOF
}

gen_dropin() {
    printf '[Service]\nLimitNOFILE=200000\nLimitCORE=infinity\nLimitMEMLOCK=infinity\nLimitNPROC=65536\n'
}

gen_multipath() {
    cat <<'EOF'
# Couchbase / Huawei OceanStor Dorado (HUAWEI/XSG1) - couchbase-io-tuning
#
# RHEL 9 device-mapper-multipath XSG1 icin YERLESIK girdi icerir
# (group_by_prio, failback immediate, no_path_retry 15); global
# varsayilanlar (service-time 0, fast_io_fail_tmo 5, detect_prio/checker on)
# zaten dogrudur. Burada yalnizca bilincli sapmalar vardir; aygita ozel
# devices{} girdisi, prio/path_checker ve dev_loss_tmo BILEREK yazilmamistir.
# Dogrulama: multipath -t | grep -A 25 'product "XSG1"'

defaults {
    user_friendly_names     yes
    max_sectors_kb          1024
}

blacklist {
    devnode "^(ram|zram|raw|loop|fd|md|dm-|sr|scd|st|nvme)[0-9]*"
}
EOF
}

# Var olan ve bu aracın yazmadığı multipath.conf'a dokunulmaz: içindeki alias, istisna ve
# öteki dizilerin ayarları kaybolursa /dev/mapper adları değişebilir. O durumda yalnızca
# gereken tek ayar ek dosyaya yazılır.
mp_hedef() {
    if [[ -e $MULTIPATH_CONF ]] && ! grep -q 'couchbase-io-tuning' "$MULTIPATH_CONF" 2>/dev/null; then printf '%s' "$MULTIPATH_EK"
    else printf '%s' "$MULTIPATH_CONF"; fi
}

gen_multipath_hedef() {  # hedef dosyaya göre içerik
    if [[ $(mp_hedef) == "$MULTIPATH_CONF" ]]; then gen_multipath
    else printf '# couchbase-io-tuning\ndefaults {\n    max_sectors_kb          1024\n}\n'; fi
}

gen_modprobe() {
    if [[ -d /sys/module/lpfc ]]; then printf 'options lpfc lpfc_lun_queue_depth=%s\n' "$CBIO_HBA_QUEUE_DEPTH"; fi
    if [[ -d /sys/module/qla2xxx ]]; then printf 'options qla2xxx ql2xmaxqdepth=%s\n' "$CBIO_HBA_QUEUE_DEPTH"; fi
    return 0
}

thp_unit_path() { printf '/etc/systemd/system/%s.service' "$CBIO_THP_SERVICE"; }

# Eski sürümlerden kalan ve bu script'in işini İKİNCİ kez yapan dosyalar.
legacy_files() {
    local f our_thp
    our_thp=$(thp_unit_path)
    for f in /etc/systemd/system/*couchbase-io-tune.service /etc/systemd/system/couchbase-hp-io-tune.service \
             /etc/systemd/system/rhel9-disable-thp.service /etc/systemd/system/ekip-disable-thp.service \
             /etc/udev/rules.d/99-*couchbase-io*.rules /etc/udev/rules.d/99-*couchbase-hp-io*.rules \
             /etc/sysctl.d/99-*couchbase-io*.conf /etc/sysctl.d/99-*couchbase-hp-io*.conf \
             /etc/modprobe.d/rhel9-fc-hba.conf /etc/modprobe.d/ekip-fc-hba.conf \
             "$CB_DROPIN_DIR"/rhel9-limits.conf "$CB_DROPIN_DIR"/ekip-limits.conf \
             /usr/local/sbin/*couchbase-io-tune.sh /usr/local/sbin/couchbase-hp-io-tune.sh; do
        [[ -e $f ]] || continue
        case "$f" in "$TUNE_UNIT"|"$UDEV_RULE"|"$SYSCTL_FILE"|"$our_thp") continue ;; esac
        printf '%s\n' "$f"
    done
}

#------------------------------------------------------------------------------
# Yedek ve geri alma betiği (ilk gerçek değişiklikte oluşturulur)
#------------------------------------------------------------------------------
BACKUP_DIR="" RESTORE_SH=""
rb_init() {
    [[ -z $BACKUP_DIR ]] || return 0
    (( ! DRY_RUN )) || return 0
    local base i=1
    base="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
    BACKUP_DIR=$base
    install -d -m 0755 "$BACKUP_ROOT" || die "Yedek kök dizini oluşturulamadı: $BACKUP_ROOT"
    # Aynı saniyedeki iki çalıştırma birbirinin yedeğini ezmesin (mkdir atomiktir).
    until mkdir -m 0700 "$BACKUP_DIR" 2>/dev/null; do
        BACKUP_DIR="$base-$i"; i=$(( i + 1 ))
        (( i < 100 )) || die "Yedek dizini oluşturulamadı: $base"
    done
    install -d -m 0700 "$BACKUP_DIR/files" || die "Yedek dizini oluşturulamadı: $BACKUP_DIR"
    RESTORE_SH="$BACKUP_DIR/geri-al.sh"
    # Bir adım başarısız olsa da kalanlar denenir; hata sayılır ve çıkış kodu 1 olur.
    # shellcheck disable=SC2016  # değişkenler geri alma betiğinin kendisine aittir
    printf '#!/bin/bash\n# couchbase-io-tuning apply öncesi durum (%s)\nset -u\nhata=0\ntrap '\''hata=$(( hata + 1 )); printf "BASARISIZ (satir %%s): %%s\\n" "$LINENO" "$BASH_COMMAND" >&2'\'' ERR\ntrap '\''if (( hata )); then exit 1; fi'\'' EXIT\n' "$(date -Is)" >"$RESTORE_SH"
    chmod 0700 "$RESTORE_SH"
    ln -sfn "$BACKUP_DIR" "$BACKUP_ROOT/son"
    if [[ ! -e $BACKUP_ROOT/ilk ]]; then
        ln -sfn "$BACKUP_DIR" "$BACKUP_ROOT/ilk"
        step_done "Yedek dizini: $BACKUP_DIR (İLK yedek olarak işaretlendi)"
    else
        step_done "Yedek dizini: $BACKUP_DIR"
    fi
}

rb_line() { rb_init; if [[ -n $RESTORE_SH ]]; then printf '%s\n' "$*" >>"$RESTORE_SH"; fi; }

rb_save_file() {
    local f=$1 dst
    (( ! DRY_RUN )) || return 0
    rb_init
    if [[ -e $f ]]; then
        dst="$BACKUP_DIR/files/$(printf '%s' "$f" | tr '/' '_')"
        cp -a -- "$f" "$dst"
        rb_line "cp -a -- $(printf '%q' "$dst") $(printf '%q' "$f")"
    else
        rb_line "rm -f -- $(printf '%q' "$f")   # apply öncesi yoktu"
    fi
}

rb_unit_state() {
    local u=$1
    (( ! DRY_RUN )) || return 0
    if systemctl is-enabled -q "$u" 2>/dev/null; then rb_line "systemctl enable $(printf '%q' "$u") >/dev/null 2>&1"
    else
        # Birim dosyası artık yoksa kapatılacak bir şey de yoktur; bu bir hata değildir.
        rb_line "if systemctl cat $(printf '%q' "$u") >/dev/null 2>&1; then systemctl disable $(printf '%q' "$u") >/dev/null 2>&1; fi"
    fi
}

# cb_write HEDEF İZİN [BİRİM]  (stdin) -> değişmişse yedekleyip yazar; FILE_CHANGED=1
FILE_CHANGED=0
cb_write() {
    local dest=$1 mode=$2 tmp
    FILE_CHANGED=0
    mktemp_tracked tmp
    cat >"$tmp"
    if [[ -f $dest ]] && cmp -s "$tmp" "$dest" && _mode_eq "$(stat -c '%a' "$dest")" "$mode" && (( ! FORCE )); then
        step_skip "$dest zaten güncel"
        return 0
    fi
    FILE_CHANGED=1
    if (( DRY_RUN )); then
        step_done "$dest yazılacak"
        if (( VERBOSE )) && [[ -f $dest ]]; then diff -u "$dest" "$tmp" >&2 || true; fi
        return 0
    fi
    # Geri alma betiğinde birim önce devre dışı bırakılır, dosyası sonra silinir;
    # ters sırada "systemctl disable" birimi bulamaz ve bağı geride kalır.
    if [[ -n ${3:-} ]]; then rb_unit_state "$3"; fi
    rb_save_file "$dest"
    install -D -m "$mode" -o root -g root "$tmp" "$dest"
    step_done "$dest yazıldı"
}

cb_remove() {
    local f=$1 u
    if (( DRY_RUN )); then step_done "Eski dosya kaldırılacak: $f"; return 0; fi
    rb_save_file "$f"
    if [[ $f == *.service ]]; then
        u=${f##*/}
        rb_unit_state "$u"
        systemctl disable --now "$u" >/dev/null 2>&1 || true
    fi
    rm -f -- "$f"
    step_done "Eski dosya kaldırıldı: $f"
}

#------------------------------------------------------------------------------
# Çalışma zamanı sysfs ayarları (apply ve önyükleme 'tune' ortak)
#------------------------------------------------------------------------------
TUNE_MODE=0 RECORD=0 N_CHANGED=0 N_FAILED=0 PLAN_CHANGES=0 RA_DONE=""

sysfs_w() {
    local want=$1 path=$2 cur
    [[ -f $path ]] || return 0
    cur=$(cur_value "$path")
    [[ $cur != "$want" ]] || return 0
    if (( DRY_RUN )); then
        step_done "$path: $cur -> $want"
        N_CHANGED=$(( N_CHANGED + 1 ))
        return 0
    fi
    # Zamanlayıcı "none" olunca çekirdek iosched dizinini kaldırır; olmayan dosyaya yazmak hata sayılmaz.
    if (( RECORD )); then rb_line "if [[ -e $(printf '%q' "$path") ]]; then printf '%s\\n' $(printf '%q' "$cur") 2>/dev/null >$(printf '%q' "$path"); fi"; fi
    if printf '%s\n' "$want" >"$path" 2>/dev/null; then
        N_CHANGED=$(( N_CHANGED + 1 ))
        if (( TUNE_MODE )); then printf 'CHANGED: %s: %s -> %s\n' "$path" "$cur" "$want"
        else step_done "$path: $cur -> $want"; fi
    else
        N_FAILED=$(( N_FAILED + 1 ))
        if (( TUNE_MODE )); then printf 'FAILED: %s: %s -> %s\n' "$path" "$cur" "$want"
        else warn "$path YAZILAMADI (mevcut: $cur, hedef: $want)"; fi
    fi
    return 0
}

# LVM her etkinleştirmede kendi "auto" readahead değerini geri yazar; değer
# LVM meta verisinde de sabitlenir (geri almak: lvchange -r auto <lv>).
pin_lvm_ra() {
    local src=$1 kb=$2 lvpath sectors cur
    (( CBIO_LVM_PIN_READAHEAD )) || return 0
    have_cmd lvs || return 0
    lvpath=$(lvs --noheadings -o lv_path "$src" 2>/dev/null | tr -d ' ' || true)
    [[ -n $lvpath ]] || return 0
    sectors=$(( kb * 2 ))
    cur=$(lvs --noheadings -o lv_read_ahead --units s --nosuffix "$lvpath" 2>/dev/null | tr -d ' ' || true)
    [[ $cur != "$sectors" ]] || return 0
    if (( DRY_RUN )); then step_done "lvm:$lvpath read_ahead: $cur -> $sectors sektör"; return 0; fi
    if (( RECORD )); then rb_line "lvchange -r $(printf '%q' "${cur:-auto}") $(printf '%q' "$lvpath") >/dev/null 2>&1"; fi
    if lvchange -r "$sectors" "$lvpath" >/dev/null 2>&1; then
        N_CHANGED=$(( N_CHANGED + 1 ))
        if (( TUNE_MODE )); then printf 'CHANGED: lvm:%s read_ahead: %s -> %s sektor\n' "$lvpath" "$cur" "$sectors"
        else step_done "lvm:$lvpath read_ahead: $cur -> $sectors sektör ($kb KB)"; fi
    else
        N_FAILED=$(( N_FAILED + 1 ))
        if (( TUNE_MODE )); then printf 'FAILED: lvm:%s read_ahead -> %s sektor\n' "$lvpath" "$sectors"
        else warn "lvm:$lvpath read_ahead ayarlanamadı"; fi
    fi
    return 0
}

set_ra() {
    local p=$1 v=$2 dev qd src
    [[ -n $p ]] || return 0
    if ! dev=$(fs_top_dev "$p"); then
        if (( TUNE_MODE )); then printf 'SKIP: %s ayrı bir bağlama noktasına çözülemedi; read_ahead_kb uygulanmadı\n' "$p"
        else warn "$p ayrı bir bağlama noktasına çözülemedi (kök dosya sistemi korunur); read_ahead_kb uygulanmadı."; fi
        return 0
    fi
    case " $RA_DONE " in
        *" $dev "*)
            if (( ! TUNE_MODE )); then warn "$p -> $dev zaten ayarlandı (data ve index aynı dosya sisteminde; ayrı değer için ayrı LUN gerekir)."; fi
            return 0 ;;
    esac
    RA_DONE+=" $dev"
    qd=$(queue_dir "$dev") || return 0
    sysfs_w "$v" "$qd/read_ahead_kb"
    src=$(findmnt -no SOURCE --target "$p" 2>/dev/null | head -n1 || true)
    if [[ -n $src ]]; then pin_lvm_ra "$src" "$v"; fi
    return 0
}

tune_runtime() {
    local pair dm q d
    N_CHANGED=0 N_FAILED=0 RA_DONE=""
    discover
    # 1) SCSI yolları önce: dm'in yığılmış sınırları alttakilerin en küçüğünü alır.
    for d in "${VENDOR_SDS[@]}"; do
        sysfs_w "$CBIO_MAX_SECTORS_KB" "/sys/block/$d/queue/max_sectors_kb"
        if [[ $CBIO_SD_SCHEDULER != keep ]]; then sysfs_w "$CBIO_SD_SCHEDULER" "/sys/block/$d/queue/scheduler"; fi
        sysfs_w "$CBIO_RQ_AFFINITY" "/sys/block/$d/queue/rq_affinity"
        sysfs_w "$CBIO_ADD_RANDOM" "/sys/block/$d/queue/add_random"
        sysfs_w 0 "/sys/block/$d/queue/rotational"
        if (( DO_SD_QDEPTH )) && [[ -n $CBIO_SD_QUEUE_DEPTH ]]; then sysfs_w "$CBIO_SD_QUEUE_DEPTH" "/sys/block/$d/device/queue_depth"; fi
    done
    # 2) dm-multipath. SIRA ÖNEMLİ: zamanlayıcı yazmak nr_requests'i sıfırlar.
    for pair in "${MPATH_DMS[@]}"; do
        dm=${pair##*:} q="/sys/block/$dm/queue"
        sysfs_w "$CBIO_SCHEDULER" "$q/scheduler"
        sysfs_w "$CBIO_NR_REQUESTS" "$q/nr_requests"
        sysfs_w "$CBIO_MAX_SECTORS_KB" "$q/max_sectors_kb"
        sysfs_w "$CBIO_RQ_AFFINITY" "$q/rq_affinity"
        sysfs_w "$CBIO_ADD_RANDOM" "$q/add_random"
        sysfs_w 0 "$q/rotational"
        sysfs_w "$CBIO_WBT_LAT_USEC" "$q/wbt_lat_usec"
        if [[ -d $q/iosched && $CBIO_SCHEDULER == mq-deadline ]]; then
            sysfs_w "$(calc_async_depth)" "$q/iosched/async_depth"
            sysfs_w "$CBIO_READ_EXPIRE" "$q/iosched/read_expire"
            sysfs_w "$CBIO_WRITE_EXPIRE" "$q/iosched/write_expire"
            sysfs_w "$CBIO_WRITES_STARVED" "$q/iosched/writes_starved"
            sysfs_w "$CBIO_FIFO_BATCH" "$q/iosched/fifo_batch"
        fi
    done
    # 3) read_ahead_kb: dosya sisteminin gerçek aygıtına (LVM varsa LV'ye)
    set_ra "$CBIO_DATA_PATH" "$CBIO_READ_AHEAD_KB_DATA"
    set_ra "$CBIO_INDEX_PATH" "$CBIO_READ_AHEAD_KB_INDEX"
    return 0
}

#------------------------------------------------------------------------------
# Komut: tune (önyüklemede birim tarafından çalıştırılır)
#------------------------------------------------------------------------------
cmd_tune() {
    (( $# == 0 )) || die_usage "tune seçenek almaz; ayarlar $CONF_FILE dosyasından okunur."
    validate_config
    if [[ -n $CBIO_SD_QUEUE_DEPTH ]]; then DO_SD_QDEPTH=1; fi
    require_root
    TUNE_MODE=1 RECORD=0
    tune_runtime
    printf 'SUMMARY: changed=%s failed=%s devices=%s paths=%s\n' "$N_CHANGED" "$N_FAILED" "${#MPATH_DMS[@]}" "${#VENDOR_SDS[@]}"
    logger -t couchbase-io-tuning "tamamlandı: ${#MPATH_DMS[@]} multipath, ${#VENDOR_SDS[@]} yol, $N_CHANGED değişiklik, $N_FAILED hata" 2>/dev/null || true
    (( N_FAILED == 0 )) || exit 1
    return 0
}

#------------------------------------------------------------------------------
# Komut: collect (salt okunur envanter)
#------------------------------------------------------------------------------
cmd_collect() {
    local k h r pair mp dm q a d p dev qd pid m n=0
    (( $# == 0 )) || die_usage "collect seçenek almaz."
    discover
    hdr "Sistem"
    info "Sunucu        : $(hostname -f 2>/dev/null || hostname)"
    info "Tarih         : $(date -Is)"
    info "Çekirdek      : $(uname -r)"
    info "Dağıtım       : $(sys_read /etc/redhat-release)"
    info "CPU / RAM     : $(nproc) çekirdek / $(free -g | awk '/^Mem:/{print $2" GB"}')"
    info "multipath rpm : $(rpm -q device-mapper-multipath 2>/dev/null || printf -- '-')"
    info "Yapılandırma  : ${CONF_SOURCE:-yok (varsayılanlar)}"

    hdr "THP / VM"
    info "THP enabled   : $(sys_read /sys/kernel/mm/transparent_hugepage/enabled)"
    info "THP defrag    : $(sys_read /sys/kernel/mm/transparent_hugepage/defrag)"
    for k in vm.swappiness vm.dirty_ratio vm.dirty_background_ratio vm.dirty_bytes vm.dirty_background_bytes \
             vm.dirty_expire_centisecs vm.min_free_kbytes vm.max_map_count vm.vfs_cache_pressure; do
        info "$(pad "$k" 30) = $(sysctl -n "$k" 2>/dev/null || printf -- '-')"
    done
    info "tuned profili : $(tuned-adm active 2>/dev/null | sed 's/^.*: //' || printf -- '-')"

    hdr "FC HBA"
    lspci 2>/dev/null | grep -i 'fibre' | sed 's/^/  /' || dim "FC HBA görünmüyor (ya da lspci yok)"
    for h in /sys/class/fc_host/host*; do
        [[ -d $h ]] || continue
        n=$(( n + 1 ))
        info "$(pad "${h##*/}" 8) speed=$(pad "$(sys_read "$h/speed")" 12) state=$(pad "$(sys_read "$h/port_state")" 10) port_name=$(sys_read "$h/port_name")"
    done
    info "Toplam FC portu: $n"
    for h in /sys/class/scsi_host/host*; do
        if [[ -f $h/lpfc_lun_queue_depth ]]; then info "${h##*/} lpfc_lun_queue_depth=$(sys_read "$h/lpfc_lun_queue_depth") lpfc_hba_queue_depth=$(sys_read "$h/lpfc_hba_queue_depth")"; fi
    done
    if [[ -f /sys/module/qla2xxx/parameters/ql2xmaxqdepth ]]; then info "ql2xmaxqdepth = $(sys_read /sys/module/qla2xxx/parameters/ql2xmaxqdepth)"; fi
    if [[ -f /sys/module/lpfc/parameters/lpfc_lun_queue_depth ]]; then info "lpfc_lun_queue_depth = $(sys_read /sys/module/lpfc/parameters/lpfc_lun_queue_depth)"; fi
    info "dm_mq_queue_depth  = $(sys_read /sys/module/dm_mod/parameters/dm_mq_queue_depth)"
    info "dm_mq_nr_hw_queues = $(sys_read /sys/module/dm_mod/parameters/dm_mq_nr_hw_queues)"

    hdr "Multipath topolojisi"
    if have_cmd multipath; then
        multipath -ll 2>/dev/null | sed 's/^/  /' || dim "multipath -ll okunamadı (root gerekebilir)"
        dim "-- /etc/multipath.conf (yorumsuz) --"
        if [[ -f $MULTIPATH_CONF ]]; then grep -vE '^[[:space:]]*(#|$)' "$MULTIPATH_CONF" | sed 's/^/  /' || true
        else dim "(dosya yok - yerleşik varsayılanlar geçerli)"; fi
    else
        warn "multipath komutu bulunamadı"
    fi

    hdr "FC rport zaman aşımları"
    for r in /sys/class/fc_remote_ports/rport-*; do
        [[ -d $r ]] || continue
        info "$(pad "${r##*/}" 22) dev_loss_tmo=$(pad "$(sys_read "$r/dev_loss_tmo")" 6) fast_io_fail_tmo=$(sys_read "$r/fast_io_fail_tmo")"
    done

    hdr "dm-multipath kuyruk ayarları"
    for pair in "${MPATH_DMS[@]}"; do
        mp=${pair%%:*} dm=${pair##*:} q="/sys/block/$dm/queue"
        printf '  %s--- %s -> %s ---%s\n' "$C_BOLD" "$mp" "$dm" "$C_RESET"
        for a in scheduler nr_requests read_ahead_kb rq_affinity max_sectors_kb max_hw_sectors_kb add_random \
                 nomerges rotational wbt_lat_usec logical_block_size physical_block_size minimum_io_size optimal_io_size; do
            if [[ -f $q/$a ]]; then info "$(pad "$a" 22) = $(sys_read "$q/$a")"; fi
        done
        for a in "$q"/iosched/*; do
            if [[ -f $a ]]; then info "$(pad "iosched/${a##*/}" 22) = $(sys_read "$a")"; fi
        done
        info "$(pad hw_queues 22) = $(count_glob "/sys/block/$dm/mq/"*)"
    done
    if (( ${#MPATH_DMS[@]} == 0 )); then warn "Multipath aygıtı bulunamadı"; fi

    hdr "SCSI yolları ($CBIO_SD_VENDOR)"
    for d in "${VENDOR_SDS[@]}"; do
        info "$(pad "$d" 6) model=$(pad "$(sys_read "/sys/block/$d/device/model" | tr -d ' ')" 12) qdepth=$(pad "$(sys_read "/sys/block/$d/device/queue_depth")" 5) sched=$(pad "$(sched_cur "/sys/block/$d/queue/scheduler")" 12) hwq=$(count_glob "/sys/block/$d/mq/"*)"
    done
    info "Toplam yol: ${#VENDOR_SDS[@]}"
    if (( ${#MPATH_DMS[@]} > 0 && ${#VENDOR_SDS[@]} > 0 )); then info "LUN başına ortalama yol: $(( ${#VENDOR_SDS[@]} / ${#MPATH_DMS[@]} )) (hedef: 8)"; fi

    hdr "Readahead - etkili aygıt zinciri"
    for p in "$CBIO_DATA_PATH" "$CBIO_INDEX_PATH"; do
        [[ -n $p ]] || continue
        printf '  %s--- %s ---%s\n' "$C_BOLD" "$p" "$C_RESET"
        if ! dev=$(fs_top_dev "$p"); then dim "ayrı bir bağlama noktasına çözülemedi"; continue; fi
        qd=$(queue_dir "$dev" || true)
        info "FS aygıtı              = $dev"
        info "read_ahead_kb (ETKİLİ) = $(sys_read "${qd:-/yok}/read_ahead_kb")"
        info "alttaki mpath          = $(mpaths_under "$dev" | tr '\n' ' ')"
        lsblk -s "/dev/$dev" -o NAME,TYPE,RA,MIN-IO,OPT-IO,PHY-SEC,LOG-SEC 2>/dev/null | sed 's/^/    /' || true
    done
    if have_cmd lvs; then
        dim "-- LVM readahead ('auto' değilse LVM değeri ezer) --"
        lvs -o vg_name,lv_name,lv_read_ahead,lv_kernel_read_ahead --noheadings 2>/dev/null | sed 's/^/  /' || true
    fi

    hdr "Dosya sistemleri"
    findmnt -t xfs,ext4 -o TARGET,SOURCE,FSTYPE,OPTIONS 2>/dev/null | sed 's/^/  /' || true

    hdr "Couchbase"
    pid=$(pgrep -f 'bin/memcached' 2>/dev/null | head -n1 || true)
    if [[ -n $pid ]]; then
        info "memcached pid = $pid"
        info "nofile sınırı = $(awk '/Max open files/{print $4" (soft) / "$5" (hard)"}' "/proc/$pid/limits" 2>/dev/null || printf -- '-')"
    else
        dim "memcached çalışmıyor"
    fi
    if systemctl is-active -q couchbase-server 2>/dev/null; then info "couchbase-server: etkin"; else dim "couchbase-server: etkin değil"; fi

    hdr "I/O baskısı ve depolama uyarıları"
    info "$(tr '\n' ' ' 2>/dev/null </proc/pressure/io || printf -- '-')"
    dmesg -T 2>/dev/null | grep -iE 'queue full|task abort|device busy|I/O error|multipath' | tail -n 15 | sed 's/^/  /' || dim "dmesg okunamadı ya da kayıt yok"

    hdr "Kurulu dosyalar"
    for m in "$CONF_FILE" "$SYSCTL_FILE" "$UDEV_RULE" "$SELF_BIN" "$TUNE_UNIT" "$(thp_unit_path)" "$CB_DROPIN" "$MODPROBE_FILE"; do
        if [[ -e $m ]]; then info "var : $m"; else dim "yok : $m"; fi
    done
    while IFS= read -r m; do
        [[ -n $m ]] || continue
        warn "eski sürüm dosyası: $m (apply ile kaldırılır)"
    done < <(legacy_files)
    return 0
}

#------------------------------------------------------------------------------
# Komut: plan
#------------------------------------------------------------------------------
plan_row() {
    local label=$1 path=$2 want=$3 cur mark
    if [[ ! -f $path ]]; then
        printf '  %s %s %s(sysfs yolu yok, atlanacak)%s\n' "$(pad "$label" 16)" "$(pad "${path##*/}" 22)" "$C_CYN" "$C_RESET"
        return 0
    fi
    cur=$(cur_value "$path")
    if [[ $cur == "$want" ]]; then mark="= değişmeyecek"
    else mark="${C_YEL}-> $want${C_RESET}"; PLAN_CHANGES=$(( PLAN_CHANGES + 1 )); fi
    printf '  %s %s %s %s\n' "$(pad "$label" 16)" "$(pad "${path##*/}" 22)" "$(pad "$cur" 14)" "$mark"
}

# İlk SCSI yolu her zaman, ötekiler yalnız değişecekse yazılır.
plan_sd() {
    if [[ $1 == "${VENDOR_SDS[0]}" ]] || { [[ -f $2 ]] && [[ $(cur_value "$2") != "$3" ]]; }; then plan_row "$1" "$2" "$3"; fi
}

plan_file() {
    local path=$1 mode=$2 tmp
    mktemp_tracked tmp
    cat >"$tmp"
    if [[ -f $path ]] && cmp -s "$tmp" "$path"; then
        printf '  %s %s\n' "$(pad güncel 14)" "$path"
    elif [[ -f $path ]]; then
        printf '  %s%s%s %s\n' "$C_YEL" "$(pad değişecek 14)" "$C_RESET" "$path"; PLAN_CHANGES=$(( PLAN_CHANGES + 1 ))
    else
        printf '  %s%s%s %s\n' "$C_YEL" "$(pad oluşturulacak 14)" "$C_RESET" "$path"; PLAN_CHANGES=$(( PLAN_CHANGES + 1 ))
    fi
    : "$mode"
}

show_plan() {
    local pair mp dm q d qd f
    PLAN_CHANGES=0
    discover
    hdr "Plan ($(hostname -s))"
    info "yapılandırma : ${CONF_SOURCE:-yok (varsayılanlar)}"
    info "data yolu    : $CBIO_DATA_PATH -> ${FS_DEV_DATA:-ÇÖZÜLEMEDİ}"
    if [[ -n $CBIO_INDEX_PATH ]]; then info "index yolu   : $CBIO_INDEX_PATH -> ${FS_DEV_INDEX:-ÇÖZÜLEMEDİ}"; fi
    info "mpath aygıtı : ${#MPATH_DMS[@]}   $CBIO_SD_VENDOR yolu: ${#VENDOR_SDS[@]}"

    hdr "Blok katmanı - dm-multipath aygıtları"
    if (( ${#MPATH_DMS[@]} == 0 )); then warn "Multipath aygıtı bulunamadı; blok ayarları atlanacak."; fi
    printf '  %s %s %s %s\n' "$(pad AYGIT 16)" "$(pad AYAR 22)" "$(pad MEVCUT 14)" HEDEF
    for pair in "${MPATH_DMS[@]}"; do
        mp=${pair%%:*} dm=${pair##*:} q="/sys/block/$dm/queue"
        plan_row "$dm($mp)" "$q/scheduler" "$CBIO_SCHEDULER"
        plan_row "$dm" "$q/nr_requests" "$CBIO_NR_REQUESTS"
        plan_row "$dm" "$q/max_sectors_kb" "$CBIO_MAX_SECTORS_KB"
        plan_row "$dm" "$q/rq_affinity" "$CBIO_RQ_AFFINITY"
        plan_row "$dm" "$q/add_random" "$CBIO_ADD_RANDOM"
        plan_row "$dm" "$q/rotational" 0
        if [[ -f $q/wbt_lat_usec ]]; then plan_row "$dm" "$q/wbt_lat_usec" "$CBIO_WBT_LAT_USEC"; fi
        if [[ -d $q/iosched && $CBIO_SCHEDULER == mq-deadline ]]; then
            if [[ -f $q/iosched/async_depth ]]; then plan_row "$dm" "$q/iosched/async_depth" "$(calc_async_depth)"; fi
            plan_row "$dm" "$q/iosched/read_expire" "$CBIO_READ_EXPIRE"
            plan_row "$dm" "$q/iosched/write_expire" "$CBIO_WRITE_EXPIRE"
            plan_row "$dm" "$q/iosched/writes_starved" "$CBIO_WRITES_STARVED"
            plan_row "$dm" "$q/iosched/fifo_batch" "$CBIO_FIFO_BATCH"
        fi
    done

    hdr "read_ahead_kb - dosya sisteminin gerçek aygıtı"
    if [[ -n $FS_DEV_DATA ]] && qd=$(queue_dir "$FS_DEV_DATA"); then plan_row "$FS_DEV_DATA" "$qd/read_ahead_kb" "$CBIO_READ_AHEAD_KB_DATA"
    else warn "data yolu ($CBIO_DATA_PATH) ayrı bir blok aygıtına çözülemedi."; fi
    if [[ -n $FS_DEV_INDEX ]] && qd=$(queue_dir "$FS_DEV_INDEX"); then plan_row "$FS_DEV_INDEX" "$qd/read_ahead_kb" "$CBIO_READ_AHEAD_KB_INDEX"
    elif [[ -n $CBIO_INDEX_PATH ]]; then warn "index yolu ($CBIO_INDEX_PATH) ayrı bir blok aygıtına çözülemedi."; fi

    hdr "SCSI yolları ($CBIO_SD_VENDOR) - ${#VENDOR_SDS[@]} yol"
    if (( ${#VENDOR_SDS[@]} )); then
        dim "(ilk yol tam gösterilir; ötekilerde yalnız hedeften farklı değerler)"
        for d in "${VENDOR_SDS[@]}"; do
            if [[ $CBIO_SD_SCHEDULER != keep ]]; then plan_sd "$d" "/sys/block/$d/queue/scheduler" "$CBIO_SD_SCHEDULER"; fi
            plan_sd "$d" "/sys/block/$d/queue/rq_affinity" "$CBIO_RQ_AFFINITY"
            plan_sd "$d" "/sys/block/$d/queue/max_sectors_kb" "$CBIO_MAX_SECTORS_KB"
            plan_sd "$d" "/sys/block/$d/queue/add_random" "$CBIO_ADD_RANDOM"
            plan_sd "$d" "/sys/block/$d/queue/rotational" 0
            if (( DO_SD_QDEPTH )) && [[ -n $CBIO_SD_QUEUE_DEPTH ]]; then plan_sd "$d" "/sys/block/$d/device/queue_depth" "$CBIO_SD_QUEUE_DEPTH"; fi
        done
        if (( DO_SD_QDEPTH )) && [[ -n $CBIO_SD_QUEUE_DEPTH ]]; then :
        else dim "queue_depth: dokunulmayacak (--with-queue-depth ile açılır)"; fi
    fi

    hdr "Dosyalar"
    plan_file "$CONF_FILE" 0644 < <(gen_conf)
    if (( DO_SYSCTL )); then plan_file "$SYSCTL_FILE" 0644 < <(gen_sysctl); fi
    if (( DO_THP )); then plan_file "$(thp_unit_path)" 0644 < <(gen_thp_unit); fi
    if (( DO_UDEV )); then plan_file "$UDEV_RULE" 0644 < <(gen_udev); fi
    if (( DO_SERVICE )); then
        plan_file "$SELF_BIN" 0755 <"$(readlink -f -- "$0")"
        plan_file "$TUNE_UNIT" 0644 < <(gen_tune_unit)
    fi
    if (( DO_LIMITS )); then
        if systemctl cat couchbase-server.service >/dev/null 2>&1; then plan_file "$CB_DROPIN" 0644 < <(gen_dropin)
        else dim "atlanacak: $CB_DROPIN (couchbase-server birimi yok)"; fi
    fi
    if (( DO_MULTIPATH )); then plan_file "$(mp_hedef)" 0644 < <(gen_multipath_hedef)
    else dim "$MULTIPATH_CONF: dokunulmayacak (--with-multipath ile açılır)"; fi
    if (( DO_HBA )) && [[ -n $CBIO_HBA_QUEUE_DEPTH ]]; then plan_file "$MODPROBE_FILE" 0644 < <(gen_modprobe); fi
    hdr "Servisler ve çalışma zamanı"
    if (( DO_THP )); then
        if systemctl is-enabled -q "$CBIO_THP_SERVICE.service" 2>/dev/null && thp_off; then
            printf '  %s %s\n' "$(pad güncel 14)" "$CBIO_THP_SERVICE.service etkin, THP kapalı"
        else printf '  %s%s%s %s\n' "$C_YEL" "$(pad değişecek 14)" "$C_RESET" "$CBIO_THP_SERVICE.service etkinleştirilecek / THP kapatılacak"; PLAN_CHANGES=$(( PLAN_CHANGES + 1 )); fi
    fi
    if (( DO_SERVICE )); then
        if systemctl is-enabled -q "$TUNE_SERVICE" 2>/dev/null; then printf '  %s %s\n' "$(pad güncel 14)" "$TUNE_SERVICE etkin"
        else printf '  %s%s%s %s\n' "$C_YEL" "$(pad değişecek 14)" "$C_RESET" "$TUNE_SERVICE etkinleştirilecek"; PLAN_CHANGES=$(( PLAN_CHANGES + 1 )); fi
    fi
    if (( DO_SYSCTL )); then
        local k want v drift=0
        while IFS='=' read -r k want; do
            k=${k//[[:space:]]/}; want=${want//[[:space:]]/}
            [[ -n $k && $k != \#* ]] || continue
            v=$(sysctl -n "$k" 2>/dev/null | tr -d '[:space:]' || true)
            if [[ $v != "$want" ]]; then drift=$(( drift + 1 )); fi
        done < <(gen_sysctl)
        if (( drift )); then printf '  %s%s%s %s\n' "$C_YEL" "$(pad değişecek 14)" "$C_RESET" "$drift sysctl değeri hedeften farklı"; PLAN_CHANGES=$(( PLAN_CHANGES + 1 ))
        else printf '  %s %s\n' "$(pad güncel 14)" "sysctl değerleri hedefte"; fi
    fi
    while IFS= read -r f; do
        [[ -n $f ]] || continue
        printf '  %s%s%s %s\n' "$C_YEL" "$(pad kaldırılacak 14)" "$C_RESET" "$f  (eski sürüm)"
        PLAN_CHANGES=$(( PLAN_CHANGES + 1 ))
    done < <(legacy_files)

    hdr "Özet"
    if (( PLAN_CHANGES == 0 )); then info "Değişiklik gerekmiyor."
    else info "$PLAN_CHANGES ayar/dosya değişecek. Uygulamak için: $SCRIPT_NAME apply"; fi
    return 0
}

cmd_plan() {
    parse_tune_opts "$@"
    show_plan
}

#------------------------------------------------------------------------------
# Komut: apply
#------------------------------------------------------------------------------
apply_sysctl() {
    local k v want need=0
    cb_write "$SYSCTL_FILE" 0644 < <(gen_sysctl)
    need=$FILE_CHANGED
    if (( ! need )); then
        while IFS='=' read -r k want; do
            k=${k//[[:space:]]/}; want=${want//[[:space:]]/}
            [[ -n $k && $k != \#* ]] || continue
            v=$(sysctl -n "$k" 2>/dev/null | tr -d '[:space:]' || true)
            if [[ $v != "$want" ]]; then need=1; break; fi
        done < <(gen_sysctl)
    fi
    if (( ! need )); then step_skip "sysctl değerleri zaten etkin"; return 0; fi
    if (( DRY_RUN )); then step_done "sysctl -p $SYSCTL_FILE uygulanacak"; return 0; fi
    # Dosyayı silmek çekirdek değerini geri almaz; çalışma zamanı değerleri kaydedilir.
    local dr
    dr=$(sysctl -n vm.dirty_ratio 2>/dev/null || printf 0)
    if [[ $dr != 0 ]]; then
        rb_line "sysctl -qw vm.dirty_ratio=$dr vm.dirty_background_ratio=$(sysctl -n vm.dirty_background_ratio 2>/dev/null)"
    else
        rb_line "sysctl -qw vm.dirty_bytes=$(sysctl -n vm.dirty_bytes 2>/dev/null) vm.dirty_background_bytes=$(sysctl -n vm.dirty_background_bytes 2>/dev/null)"
    fi
    for k in vm.dirty_expire_centisecs vm.dirty_writeback_centisecs vm.swappiness vm.vfs_cache_pressure \
             vm.min_free_kbytes vm.zone_reclaim_mode vm.max_map_count kernel.pid_max net.core.somaxconn \
             net.ipv4.tcp_max_syn_backlog net.core.rmem_max net.core.wmem_max; do
        v=$(sysctl -n "$k" 2>/dev/null || true)
        if [[ -n $v ]]; then rb_line "sysctl -qw $k=$v"; fi
    done
    if sysctl -p "$SYSCTL_FILE" >/dev/null 2>&1; then step_done "sysctl değerleri uygulandı"
    else warn "sysctl -p hata verdi: $SYSCTL_FILE"; fi
}

apply_thp() {
    local unit ce cd
    unit=$(thp_unit_path)
    cb_write "$unit" 0644 "$CBIO_THP_SERVICE.service" < <(gen_thp_unit)
    UNITS_CHANGED=$(( UNITS_CHANGED + FILE_CHANGED ))
    if { (( FILE_CHANGED )) || ! thp_off; } && (( ! DRY_RUN )); then
        if (( ! FILE_CHANGED )); then rb_unit_state "$CBIO_THP_SERVICE.service"; fi
        ce=$(sched_cur /sys/kernel/mm/transparent_hugepage/enabled)
        cd=$(sched_cur /sys/kernel/mm/transparent_hugepage/defrag)
        rb_line "printf '%s\\n' $(printf '%q' "$ce") 2>/dev/null >/sys/kernel/mm/transparent_hugepage/enabled"
        rb_line "printf '%s\\n' $(printf '%q' "$cd") 2>/dev/null >/sys/kernel/mm/transparent_hugepage/defrag"
    fi
}

apply_udev() {
    cb_write "$UDEV_RULE" 0644 < <(gen_udev)
    if (( FILE_CHANGED )); then
        run udevadm control --reload-rules
        run udevadm trigger --type=devices --action=change --subsystem-match=block
        step_done "udev kuralları yeniden yüklendi"
    fi
}

apply_service() {
    cb_write "$SELF_BIN" 0755 <"$(readlink -f -- "$0")"
    cb_write "$TUNE_UNIT" 0644 "$TUNE_SERVICE" < <(gen_tune_unit)
    UNITS_CHANGED=$(( UNITS_CHANGED + FILE_CHANGED ))
}

apply_limits() {
    if ! systemctl cat couchbase-server.service >/dev/null 2>&1; then step_skip "couchbase-server birimi yok; sınır ek dosyası atlandı"; return 0; fi
    cb_write "$CB_DROPIN" 0644 < <(gen_dropin)
    UNITS_CHANGED=$(( UNITS_CHANGED + FILE_CHANGED ))
    if (( FILE_CHANGED )); then warn "Sınırların etkin olması için couchbase-server uygun bir pencerede yeniden başlatılmalı (şimdi yapılmadı)."; fi
}

apply_multipath() {
    local hedef eski=""
    hedef=$(mp_hedef)
    if [[ -e $hedef ]]; then mktemp_tracked eski; cat -- "$hedef" >"$eski"; fi
    cb_write "$hedef" 0644 < <(gen_multipath_hedef)
    (( FILE_CHANGED )) || return 0
    (( ! DRY_RUN )) || return 0
    if multipath -t >/dev/null 2>&1; then
        if systemctl reload multipathd >/dev/null 2>&1; then step_done "multipathd yeniden yüklendi"
        else warn "multipathd reload başarısız; elle denetleyin."; fi
    else
        if [[ -n $eski ]]; then install -m 0644 -o root -g root -- "$eski" "$hedef"; else rm -f -- "$hedef"; fi
        die "multipath -t hata verdi; yalnızca $hedef eski hâline döndürüldü, öteki ayarlar yerinde. Hepsini geri almak için: $SCRIPT_NAME rollback"
    fi
}

apply_hba() {
    local c
    c=$(gen_modprobe)
    if [[ -z $c ]]; then warn "lpfc/qla2xxx modülü yüklü değil; modprobe dosyası yazılmadı."; return 0; fi
    cb_write "$MODPROBE_FILE" 0644 <<<"$c"
    if (( FILE_CHANGED )); then warn "Etkin olması için: dracut -f && reboot"; fi
}

UNITS_CHANGED=0
cmd_apply() {
    local f thp_bad=0
    parse_tune_opts "$@"
    require_root
    if (( DO_MULTIPATH )); then need_cmd multipath; fi
    show_plan
    if (( DO_MULTIPATH )); then
        warn "$(mp_hedef) yazılacak."
        if [[ $(mp_hedef) != "$MULTIPATH_CONF" ]]; then log "Var olan $MULTIPATH_CONF değiştirilmeyecek."; fi
    fi
    if (( DO_SD_QDEPTH )); then warn "SCSI queue_depth=$CBIO_SD_QUEUE_DEPTH ayarlanacak; depolama ekibiyle teyitli olmalı."; fi
    if (( DO_HBA )); then warn "HBA modprobe ayarı yazılacak; YENİDEN BAŞLATMA gerekecek."; fi
    if [[ -n $PREV_DATA_PATH && $PREV_DATA_PATH != "$CBIO_DATA_PATH" ]]; then
        warn "data yolu DEĞİŞİYOR: $PREV_DATA_PATH -> $CBIO_DATA_PATH"
        warn "Yapılandırma tek bir data yolu tutar; $PREV_DATA_PATH için read_ahead_kb artık yönetilmez."
        warn "İki yolu birden yönetmek için ikincisini index olarak verin: --data-path $PREV_DATA_PATH --index-path $CBIO_DATA_PATH"
    fi
    if (( PLAN_CHANGES == 0 )) && (( ! FORCE )); then step_skip "Tüm ayarlar zaten uygulanmış"; return 0; fi
    confirm "Değişiklikler uygulansın mı?"

    hdr "Uygulanıyor"
    RECORD=1
    cb_write "$CONF_FILE" 0644 < <(gen_conf)
    while IFS= read -r f; do
        [[ -n $f ]] || continue
        cb_remove "$f"
        if [[ $f == *.service ]]; then UNITS_CHANGED=1; fi
    done < <(legacy_files)
    if (( DO_SYSCTL )); then apply_sysctl; fi
    if (( DO_THP )); then apply_thp; fi
    if (( DO_UDEV )); then apply_udev; fi
    if (( DO_SERVICE )); then apply_service; fi
    if (( DO_LIMITS )); then apply_limits; fi
    daemon_reload_if "$UNITS_CHANGED"
    if (( DO_THP )); then
        svc_enable_now "$CBIO_THP_SERVICE.service"
        # Birim "etkin" görünse de sonradan (ör. tuned) yeniden açılmış olabilir; gerçek değer okunur.
        if (( ! DRY_RUN )) && [[ -e /sys/kernel/mm/transparent_hugepage/enabled ]] && ! thp_off; then
            run systemctl restart "$CBIO_THP_SERVICE.service" || true
            if thp_off; then step_done "THP yeniden kapatıldı"; else warn "THP kapatılamadı: /sys/kernel/mm/transparent_hugepage"; thp_bad=1; fi
        fi
    fi
    if (( DO_SERVICE )); then
        if systemctl is-enabled -q "$TUNE_SERVICE" 2>/dev/null; then step_skip "$TUNE_SERVICE zaten etkin"
        else run systemctl enable "$TUNE_SERVICE"; step_done "$TUNE_SERVICE etkinleştirildi"; fi
    fi
    if (( DO_MULTIPATH )); then apply_multipath; fi
    if (( DO_HBA )) && [[ -n $CBIO_HBA_QUEUE_DEPTH ]]; then apply_hba; fi

    hdr "Blok katmanı (çalışma zamanı)"
    TUNE_MODE=0
    tune_runtime
    if (( N_CHANGED == 0 )); then step_skip "sysfs değerleri zaten hedefte"; fi
    if have_cmd lvs; then
        f=$(lvs -o vg_name,lv_name,lv_read_ahead --noheadings 2>/dev/null | grep -v auto | tr -s ' ' || true)
        if [[ -n $f ]] && (( ! CBIO_LVM_PIN_READAHEAD )); then warn "LVM readahead 'auto' değil; yazılan değer ezilebilir:"; printf '      %s\n' "$f"; fi
    fi

    hdr "Tamamlandı"
    if [[ -n $RESTORE_SH ]]; then info "Geri alma betiği: $RESTORE_SH  ($SCRIPT_NAME rollback)"; fi
    info "Doğrulamak için: $SCRIPT_NAME verify"
    warn "SIRADAKİ ADIMLAR: en az 48 saat izleyin (iostat -xmt 10, /proc/pressure/io, cbstats); bir düğümü yeniden başlatıp 'verify' ile kalıcılığı doğrulayın; tek düğümde doğrulamadan kümeye yaymayın."
    (( N_FAILED + thp_bad == 0 )) || die "$(( N_FAILED + thp_bad )) sysfs değeri yazılamadı."
    return 0
}

#------------------------------------------------------------------------------
# Komut: verify
#------------------------------------------------------------------------------
VOK=0 VBAD=0 VNA=0
vcheck() {
    local label=$1 path=$2 want=$3 cur
    if [[ ! -f $path ]]; then printf '  %s %s (yok)\n' "$(pad ATLA 8)" "$path"; return 0; fi
    cur=$(cur_value "$path")
    if [[ $cur == "$want" ]]; then VOK=$(( VOK + 1 )); printf '  %s%s%s %s %s\n' "$C_GRN" "$(pad UYUMLU 8)" "$C_RESET" "$(pad "$label" 44)" "$cur"
    else VBAD=$(( VBAD + 1 )); printf '  %s%s%s %s %s (beklenen: %s)\n' "$C_RED" "$(pad FARKLI 8)" "$C_RESET" "$(pad "$label" 44)" "$cur" "$want"; fi
}

vbool() {
    local ok=$1 label=$2 val=$3
    if (( ok )); then VOK=$(( VOK + 1 )); printf '  %s%s%s %s %s\n' "$C_GRN" "$(pad UYUMLU 8)" "$C_RESET" "$(pad "$label" 44)" "$val"
    else VBAD=$(( VBAD + 1 )); printf '  %s%s%s %s %s\n' "$C_RED" "$(pad FARKLI 8)" "$C_RESET" "$(pad "$label" 44)" "$val"; fi
}

# Veri yolu ayrı bir aygıta çözülemediğinde: yol yoksa sorun sayılır, kök dosya
# sistemindeyse ayar zaten uygulanmaz ve "denetlenemedi" yazılır.
vpath() {  # ad yol
    if [[ ! -d $2 ]]; then vbool 0 "read_ahead_kb ($1)" "dizin yok: $2"
    else VNA=$(( VNA + 1 )); warn "read_ahead_kb ($1) denetlenemedi: $2 ayrı bir disk üzerinde değil."; fi
}

cmd_verify() {
    local pair dm q qd thp k v want u failed ppl qf mpll
    parse_tune_opts "$@"
    discover
    VOK=0 VBAD=0 VNA=0
    hdr "Doğrulama - blok katmanı"
    for pair in "${MPATH_DMS[@]}"; do
        dm=${pair##*:} q="/sys/block/$dm/queue"
        vcheck "$dm scheduler" "$q/scheduler" "$CBIO_SCHEDULER"
        vcheck "$dm nr_requests" "$q/nr_requests" "$CBIO_NR_REQUESTS"
        vcheck "$dm max_sectors_kb" "$q/max_sectors_kb" "$CBIO_MAX_SECTORS_KB"
        vcheck "$dm rq_affinity" "$q/rq_affinity" "$CBIO_RQ_AFFINITY"
        vcheck "$dm add_random" "$q/add_random" "$CBIO_ADD_RANDOM"
        if [[ -d $q/iosched && $CBIO_SCHEDULER == mq-deadline ]]; then
            vcheck "$dm async_depth" "$q/iosched/async_depth" "$(calc_async_depth)"
            vcheck "$dm read_expire" "$q/iosched/read_expire" "$CBIO_READ_EXPIRE"
            vcheck "$dm writes_starved" "$q/iosched/writes_starved" "$CBIO_WRITES_STARVED"
        fi
    done
    if [[ -n $FS_DEV_DATA ]] && qd=$(queue_dir "$FS_DEV_DATA"); then vcheck "$FS_DEV_DATA read_ahead_kb (data)" "$qd/read_ahead_kb" "$CBIO_READ_AHEAD_KB_DATA"; else vpath data "$CBIO_DATA_PATH"; fi
    if [[ -n $FS_DEV_INDEX ]] && qd=$(queue_dir "$FS_DEV_INDEX"); then vcheck "$FS_DEV_INDEX read_ahead_kb (index)" "$qd/read_ahead_kb" "$CBIO_READ_AHEAD_KB_INDEX"
    elif [[ -n $CBIO_INDEX_PATH ]]; then vpath index "$CBIO_INDEX_PATH"; fi

    hdr "Doğrulama - sanal bellek"
    thp=$(sys_read /sys/kernel/mm/transparent_hugepage/enabled)
    if (( ! DO_THP )); then dim "THP: --no-thp verildi, denetlenmedi"
    elif [[ $thp == *'[never]'* ]]; then vbool 1 THP "$thp"; else vbool 0 THP "$thp"; fi
    for k in "vm.swappiness=$CBIO_SWAPPINESS" "vm.dirty_bytes=$CBIO_DIRTY_BYTES" "vm.dirty_background_bytes=$CBIO_DIRTY_BACKGROUND_BYTES"; do
        if (( ! DO_SYSCTL )); then dim "${k%%=*}: --no-sysctl verildi, denetlenmedi"; continue; fi
        want=${k#*=} k=${k%%=*}
        v=$(sysctl -n "$k" 2>/dev/null || printf -- '-')
        if [[ $v == "$want" ]]; then vbool 1 "$k" "$v"; else vbool 0 "$k" "$v (beklenen: $want)"; fi
    done

    hdr "Doğrulama - kalıcılık"
    for u in "$CBIO_THP_SERVICE.service" "$TUNE_SERVICE"; do
        if [[ $u == "$TUNE_SERVICE" ]] && (( ! DO_SERVICE )); then dim "$u: --no-service verildi, denetlenmedi"; continue; fi
        if [[ $u != "$TUNE_SERVICE" ]] && (( ! DO_THP )); then dim "$u: --no-thp verildi, denetlenmedi"; continue; fi
        if systemctl is-enabled -q "$u" 2>/dev/null; then vbool 1 "$u" etkin; else vbool 0 "$u" "ETKİN DEĞİL"; fi
    done

    hdr "Doğrulama - multipath / yollar"
    if have_cmd multipath; then
        if mpll=$(multipath -ll 2>/dev/null); then
            failed=$(grep -cE 'failed|faulty' <<<"$mpll" || true)
            vbool "$(( ${failed:-0} == 0 ))" "Bozuk yol" "${failed:-0}"
        elif (( EUID != 0 || ${#MPATH_DMS[@]} )); then
            vbool 0 "Bozuk yol" "denetlenemedi (multipath -ll çalışmadı; root yetkisi gerekir)"
        fi
        if (( ${#MPATH_DMS[@]} )); then
            ppl=$(( ${#VENDOR_SDS[@]} / ${#MPATH_DMS[@]} ))
            info "LUN başına yol: $ppl"
            if (( ppl > 16 )); then warn "16'dan fazla yol; zoning gözden geçirilmeli (hedef 8)."; fi
        fi
    fi
    qf=$(dmesg -T 2>/dev/null | grep -ciE 'queue full|qfull' || true)
    if (( ${qf:-0} > 0 )); then warn "dmesg'de ${qf} QUEUE_FULL kaydı var; queue_depth çok yüksek olabilir."; else info "dmesg'de QUEUE_FULL yok."; fi
    while IFS= read -r u; do
        [[ -n $u ]] || continue
        VBAD=$(( VBAD + 1 )); warn "Eski sürüm dosyası duruyor (ayarları ikinci kez uygular): $u"
    done < <(legacy_files)

    hdr "Sonuç"
    info "Uyumlu: $VOK   Farklı: $VBAD"
    if (( VBAD )); then warn "Farklı değerler için: $SCRIPT_NAME apply"; exit 1; fi
    if (( VNA )); then warn "Denetlenen değerler geçerli, ancak $VNA ayar denetlenemedi (yukarıdaki satırlara bakın)."; return 0; fi
    info "Tüm hedef değerler geçerli."
    return 0
}

#------------------------------------------------------------------------------
# Komut: rollback
#------------------------------------------------------------------------------
# 1.4 ve öncesinin geri alma betikleri iki zararsız durumu da hata olarak yazar: birim dosyası zaten yok
# (kapatılacak bir şey kalmamış) ve yazılacak /sys dosyası zaten yok. Bu satırlar burada ayıklanır.
gercek_hatalar() {  # stdin: BASARISIZ satırları
    local satir hedef birim
    while IFS= read -r satir; do
        if [[ $satir =~ 'systemctl disable '([^[:space:]]+) ]]; then
            birim=${BASH_REMATCH[1]}
            if ! systemctl cat "$birim" >/dev/null 2>&1; then continue; fi
        elif [[ $satir =~ '>'[[:space:]]*(/sys/[^[:space:]]+)$ ]]; then
            hedef=${BASH_REMATCH[1]}
            if [[ ! -e $hedef ]]; then continue; fi
        fi
        printf '%s\n' "$satir"
    done
}

cmd_rollback() {
    local first=0 list=0 dir="" target sh d
    local -a sh_list=()
    while (( $# )); do
        case "$1" in
            --ilk|--first) first=1; shift ;;
            --list|--liste) list=1; shift ;;
            --dir) optval "$@"; dir=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if (( list )); then
        [[ -d $BACKUP_ROOT ]] || die "Yedek dizini yok: $BACKUP_ROOT"
        hdr "Mevcut yedekler"
        for d in "$BACKUP_ROOT"/*/; do
            [[ -d $d && ! -L ${d%/} ]] || continue
            info "$(pad "$(basename "$d")" 24) $(grep -c '' "$d/geri-al.sh" 2>/dev/null || printf 0) satırlık geri-al.sh"
        done
        if [[ -e $BACKUP_ROOT/ilk ]]; then info "ilk -> $(basename "$(readlink -f "$BACKUP_ROOT/ilk")")"; fi
        if [[ -e $BACKUP_ROOT/son ]]; then info "son -> $(basename "$(readlink -f "$BACKUP_ROOT/son")")"; fi
        return 0
    fi
    if [[ -n $dir ]]; then target=$dir
    elif (( first )); then target="$BACKUP_ROOT/ilk"
    else target="$BACKUP_ROOT/son"; fi
    [[ -d $target ]] || die "Yedek bulunamadı: $target"
    sh="$target/geri-al.sh"
    [[ -f $sh ]] || die "Geri alma betiği yok: $sh"
    [[ $(stat -c '%U' "$sh") == root ]] || die "Geri alma betiği root'a ait değil; çalıştırılmadı: $sh"
    # Her yedek yalnız kendi apply'ının değiştirdiklerini bilir. Özgün duruma dönmek için
    # bütün geri alma betikleri en yeniden en eskiye doğru sırayla çalıştırılır.
    if (( first )) && [[ -z $dir ]]; then
        sh_list=()
        while IFS= read -r d; do
            [[ -f $d/geri-al.sh ]] || continue
            [[ $(stat -c '%U' "$d/geri-al.sh") == root ]] || die "Geri alma betiği root'a ait değil: $d/geri-al.sh"
            sh_list+=("$d/geri-al.sh")
        done < <(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*' | sort -rV)
    fi
    require_root
    hdr "Geri alma"
    info "Yedek: $(readlink -f "$target")"
    if (( ! first )) && [[ -z $dir && -e $BACKUP_ROOT/ilk && $(readlink -f "$BACKUP_ROOT/ilk") != "$(readlink -f "$target")" ]]; then
        warn "Bu YALNIZCA SON apply'ı geri alır; özgün duruma dönmek için: $SCRIPT_NAME rollback --ilk"
    fi
    (( ${#sh_list[@]} )) || sh_list=("$sh")
    if (( ${#sh_list[@]} > 1 )); then info "${#sh_list[@]} yedek en yeniden en eskiye sırayla geri alınacak."; fi
    confirm "${sh_list[*]} çalıştırılsın mı?"
    if (( DRY_RUN )); then sed 's/^/[DENEME] /' "${sh_list[@]}"; return 0; fi
    local i=0 rc kotu=0 ortak
    local -a ilk_rc=()
    for sh in "${sh_list[@]}"; do
        i=$(( i + 1 )); rc=0
        bash "$sh" >"$_RUNDIR/geri1-$i" 2>&1 || rc=$?
        ilk_rc[i]=$rc
    done
    systemctl daemon-reload
    udevadm control --reload-rules 2>/dev/null || true
    sysctl --system >/dev/null 2>&1 || true
    # Dosyalar yerine konduktan sonra çalışma zamanı değerleri bir kez daha yazılır. Sonuç bu
    # ikinci tura bakılarak söylenir: ilk turda yeri henüz olmayan bir birim ikinci turda bulunur.
    i=0
    for sh in "${sh_list[@]}"; do
        i=$(( i + 1 )); rc=0
        bash "$sh" >"$_RUNDIR/geri2-$i" 2>&1 || rc=$?
        if (( rc == 0 || ilk_rc[i] == 0 )); then continue; fi
        # İlk turda dosyası silinen birim ikinci turda bulunamaz; bu yüzden yalnız İKİ TURDA DA
        # başarısız olan adım hata sayılır. 1.3 ve öncesinin betikleri satır yazmaz, yalnız kod verir.
        ortak=$(comm -12 <(grep '^BASARISIZ' "$_RUNDIR/geri1-$i" | sort) <(grep '^BASARISIZ' "$_RUNDIR/geri2-$i" | sort) | gercek_hatalar)
        if [[ -n $ortak ]]; then err "Geri alınamayan adımlar ($sh):"; printf '%s\n' "$ortak" | sed 's/^/  /' >&2
        elif grep -q '^BASARISIZ' "$_RUNDIR/geri1-$i" "$_RUNDIR/geri2-$i"; then continue
        else err "$sh iki turda da hata verdi (çıkış kodu $rc)."; fi
        kotu=$(( kotu + 1 ))
    done
    if have_cmd multipath && multipath -t >/dev/null 2>&1; then systemctl reload multipathd >/dev/null 2>&1 || true; fi
    (( kotu == 0 )) || die "Geri alma EKSİK kaldı; yukarıdaki adımları elle tamamlayın."
    step_done "Geri alındı: $(readlink -f "$target")"
    warn "modprobe.d değiştiyse: dracut -f && reboot gerekir."
    return 0
}

#------------------------------------------------------------------------------
# Komut: nr-calc - nr_requests değerini ölçümle hesaplar
#------------------------------------------------------------------------------
# Taban  = yol_sayısı x sd_queue_depth (altında dizi doyurulamaz)
# Tavan  = ölçülen_iops x hedef_p99_ms / 1000 (Little yasası; üstü yalnızca bekleme)
NR_ALLOWED=(128 256 512 1024 2048)
nr_round() {
    local raw=$1 base=$2 ceil=$3 pick=0 v
    (( base <= ceil )) || base=$ceil
    for v in "${NR_ALLOWED[@]}"; do if (( v <= raw && v <= ceil )); then pick=$v; fi; done
    (( pick )) || pick=128
    if (( pick < base )); then
        for v in "${NR_ALLOWED[@]}"; do if (( v >= base && v <= ceil )); then pick=$v; break; fi; done
    fi
    (( pick <= ceil )) || pick=$ceil
    printf '%s' "$pick"
}

diskstats_of() { awk -v d="$1" '$3==d {print $4" "$8" "$14" "$13" "$12}' /proc/diskstats 2>/dev/null; }

cmd_nr_calc() {
    local dur=10 iops_in=0 p99=5 factor=4 ceil=2048 devf="" show_conf=0 json="" do_apply=0
    local -a devs=() recs=()
    local d mp q sched cur cur_ad s v nr npath qmin qmax nrmin r0 w0 wt0 r1 w1 wt1 if1 dio dwt iops src
    local base raw tlat result async last_nr="" last_ad="" warns=0 h cq tot nd curn
    local -A T0=()
    while (( $# )); do
        case "$1" in
            --duration|--sure) optval "$@"; dur=$2; shift 2 ;;
            --iops)            optval "$@"; iops_in=$2; shift 2 ;;
            --p99-ms)          optval "$@"; p99=$2; shift 2 ;;
            --factor)          optval "$@"; factor=$2; shift 2 ;;
            --ceiling)         optval "$@"; ceil=$2; shift 2 ;;
            --dev)             optval "$@"; devf=$2; shift 2 ;;
            --conf)            show_conf=1; shift ;;
            --json)            optval "$@"; json=$2; shift 2 ;;
            --apply-runtime)   do_apply=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    for v in "$dur" "$iops_in" "$p99" "$factor" "$ceil"; do is_uint "$v" || die_usage "Sayısal seçenekler tam sayı olmalı: $v"; done
    if ! { (( dur >= 1 && ceil >= 128 && ceil <= 2048 && factor >= 1 )); }; then die_usage "--duration >= 1, --factor >= 1, --ceiling 128-2048 olmalı."; fi
    if [[ -n $devf ]]; then
        d=$devf
        if [[ ! -d /sys/block/$d/queue ]]; then d=$(basename "$(readlink -f "/dev/mapper/$devf" 2>/dev/null)"); fi
        [[ -d /sys/block/$d/queue ]] || die_usage "Aygıt bulunamadı: $devf"
        devs=("$d")
    else
        discover
        for mp in "${MPATH_DMS[@]}"; do devs+=("${mp##*:}"); done
        if (( ${#devs[@]} == 0 )); then
            d=$(fs_top_dev "$CBIO_DATA_PATH" || fs_top_dev / || true)
            if [[ -n $d ]] && q=$(queue_dir "$d"); then d=$(basename "$(dirname "$q")"); devs=("$d")
                warn "Multipath aygıtı yok; $d üzerinden hesaplanıyor."; warns=$(( warns + 1 ))
            else die "Hesaplanacak blok aygıtı bulunamadı."; fi
        fi
    fi
    if (( do_apply )); then require_root; fi

    hdr "Ortam"
    info "Çekirdek: $(uname -r)   ölçüm: ${dur} sn   gecikme bütçesi: ${p99} ms   taban çarpanı: x${factor}   üst sınır: $ceil"
    for h in /sys/class/scsi_host/host*; do
        [[ -d $h ]] || continue
        cq=$(sys_read "$h/can_queue"); [[ $cq =~ ^[1-9][0-9]*$ ]] || continue
        tot=0 nd=0
        for s in /sys/block/sd*; do
            [[ -d $s/device && $(basename "$(readlink -f "$s/device/../..")" 2>/dev/null) == "${h##*/}" ]] || continue
            v=$(sys_read "$s/device/queue_depth")
            if is_uint "$v"; then tot=$(( tot + v )); nd=$(( nd + 1 )); fi
        done
        (( nd )) || continue
        if (( tot > cq )); then warn "${h##*/}: $nd yolun toplam queue_depth'i ($tot) can_queue'yu ($cq) aşıyor (QUEUE FULL riski)."; warns=$(( warns + 1 ))
        else info "${h##*/} kuyruk kullanımı: $tot / $cq ($nd yol)"; fi
    done

    for d in "${devs[@]}"; do T0[$d]=$(diskstats_of "$d"); done
    if (( iops_in == 0 )); then
        log "$dur sn boyunca /proc/diskstats örnekleniyor (üretim yükü ALTINDA ölçün)..."
        sleep "$dur"
    fi
    for d in "${devs[@]}"; do
        q="/sys/block/$d/queue"
        sched=$(sched_cur "$q/scheduler"); cur=$(sys_read "$q/nr_requests"); cur_ad=$(sys_read "$q/iosched/async_depth")
        curn=${cur//[^0-9]/}
        npath=0 qmin=0 qmax=0 nrmin=0
        for s in "/sys/block/$d/slaves/"*; do
            [[ -e $s ]] || continue
            npath=$(( npath + 1 ))
            v=$(sys_read "$s/device/queue_depth"); nr=$(sys_read "$s/queue/nr_requests")
            is_uint "$v" || continue
            if (( qmin == 0 || v < qmin )); then qmin=$v; fi
            if (( v > qmax )); then qmax=$v; fi
            if is_uint "$nr" && (( nrmin == 0 || nr < nrmin )); then nrmin=$nr; fi
        done
        (( npath )) || npath=1
        if (( qmin == 0 )); then
            v=$(sys_read "/sys/block/$d/device/queue_depth")
            if ! is_uint "$v"; then
                v=0; for s in "/sys/block/$d/mq/"*/nr_tags; do if [[ -r $s ]]; then v=$(( v + $(sys_read "$s") )); fi; done
            fi
            if (( v == 0 )); then v=32; warn "$d: queue_depth okunamadı; 32 varsayıldı."; warns=$(( warns + 1 )); fi
            qmin=$v qmax=$v
        fi
        read -r r0 w0 wt0 _ _ <<<"${T0[$d]:-0 0 0 0 0}"
        read -r r1 w1 wt1 _ if1 <<<"$(diskstats_of "$d")"
        dio=$(( (${r1:-0} - ${r0:-0}) + (${w1:-0} - ${w0:-0}) )); dwt=$(( ${wt1:-0} - ${wt0:-0} ))
        if (( iops_in )); then iops=$iops_in src="elle verildi"
        elif (( dio > 0 )); then iops=$(( dio / dur )) src="$dur sn ölçüm"
        else iops=0 src="YOK (aygıt boşta)"; fi
        base=$(( npath * qmin )); raw=$(( base * factor )); tlat=0
        if (( iops >= 200 )); then tlat=$(( (iops * p99 + 999) / 1000 )); fi
        if (( tlat > 0 && tlat < raw )); then raw=$tlat; fi
        result=$(nr_round "$raw" "$base" "$ceil"); async=$(( result * 3 / 4 ))

        hdr "Aygıt: $d"
        info "$(pad Zamanlayıcı 30) $sched"
        info "$(pad 'Mevcut nr_requests / async_depth' 30) $cur / $cur_ad"
        info "$(pad 'Yol sayısı x queue_depth' 30) $npath x $qmin"
        if (( qmin != qmax )); then warn "$d: yolların queue_depth'i eşit değil ($qmin..$qmax); en küçüğü kullanıldı."; warns=$(( warns + 1 )); fi
        info "$(pad 'Ölçülen IOPS' 30) $iops ($src)"
        if (( dio > 0 && ! iops_in )); then info "$(pad 'Ortalama bekleme' 30) $(awk -v a="$dwt" -v n="$dio" 'BEGIN{printf "%.2f ms", a/n}')  (anlık kuyruk: ${if1:-0})"; fi
        info "$(pad 'Donanım tabanı' 30) $base"
        if (( tlat > 0 )); then info "$(pad 'Gecikme tavanı' 30) $tlat ($iops IOPS x $p99 ms)"
        else dim "gecikme tavanı uygulanmadı (IOPS < 200); yük altında --duration 60 ya da --iops ile tekrarlayın"; fi
        printf '  %s %s%s%s   async_depth (3/4) = %s\n' "$(pad 'SONUÇ nr_requests' 30)" "$C_BOLD$C_GRN" "$result" "$C_RESET" "$async"
        if (( tlat > 0 && tlat < base )); then warn "Gecikme tavanı ($tlat) donanım tabanının ($base) ALTINDA: dizi doymuş; kuyruğu büyütmek gecikmeyi ARTIRIR."; warns=$(( warns + 1 )); fi
        if [[ $sched == none ]]; then warn "$d: zamanlayıcı none; nr_requests donanım etiket sayısına sabitlenir (mq-deadline'a geçmeden etkisiz)."; warns=$(( warns + 1 )); fi
        if (( nrmin && nrmin < result )); then dim "yolların nr_requests değeri ($nrmin) önerinin altında; yol başına asıl sınır queue_depth'tir ($qmin)"; fi
        recs+=("{\"aygit\":\"$d\",\"zamanlayici\":\"$sched\",\"yol_sayisi\":$npath,\"sd_queue_depth\":$qmin,\"iops\":$iops,\"taban\":$base,\"tavan\":$tlat,\"mevcut\":${curn:-0},\"onerilen\":$result,\"async_depth\":$async}")
        last_nr=$result last_ad=$async
        if (( do_apply )); then
            confirm "$d: nr_requests=$result, async_depth=$async yazılsın mı? (KALICI DEĞİL)"
            TUNE_MODE=0 RECORD=0
            sysfs_w "$result" "$q/nr_requests"
            sysfs_w "$async" "$q/iosched/async_depth"
        fi
    done
    if (( show_conf )) && [[ -n $last_nr ]]; then
        hdr "$CONF_FILE için"
        printf '  CBIO_NR_REQUESTS="%s"\n  CBIO_ASYNC_DEPTH="%s"\n' "$last_nr" "$last_ad"
        dim "Kalıcı yapmak için: $SCRIPT_NAME apply --nr-requests $last_nr --async-depth $last_ad"
    fi
    if [[ -n $json ]] && (( DRY_RUN )); then step_done "JSON yazılacak: $json"
    elif [[ -n $json ]]; then
        { printf '{\n  "sure_sn": %s,\n  "hedef_p99_ms": %s,\n  "aygitlar": [\n' "$dur" "$p99"
          local i
          for i in "${!recs[@]}"; do printf '    %s%s\n' "${recs[i]}" "$( (( i < ${#recs[@]} - 1 )) && printf ,)"; done
          printf '  ]\n}\n'; } >"$json" || die "JSON yazılamadı: $json"
        log "JSON yazıldı: $json"
    fi
    if (( warns )); then warn "$warns uyarı var; yukarıdaki açıklamalara bakın."; fi
    (( N_FAILED == 0 )) || die "$N_FAILED değer yazılamadı."
    return 0
}

#------------------------------------------------------------------------------
# Komut: readiness - Couchbase kurulmadan önce disk uygunluk/performans testi
#------------------------------------------------------------------------------
N_OK=0 N_WARN=0 N_ERR=0 N_SKIP=0
REPORT_ROWS=() JSON_ROWS=() FIO_ROWS=()

json_esc() {
    local s=$1
    s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}; s=${s//$'\r'/}
    printf '%s' "$s"
}

res() {
    local st=$1 name=$2 val=${3:-} note=${4:-} col tag
    case "$st" in
        TAMAM) col=$C_GRN tag="TAMAM"; N_OK=$(( N_OK + 1 )) ;;
        UYARI) col=$C_YEL tag="UYARI"; N_WARN=$(( N_WARN + 1 )) ;;
        HATA)  col=$C_RED tag="HATA "; N_ERR=$(( N_ERR + 1 )) ;;
        *)     col=$C_CYN tag="ATLA "; st=ATLA; N_SKIP=$(( N_SKIP + 1 )) ;;
    esac
    printf '  %s[%s]%s %s %s\n' "$col" "$tag" "$C_RESET" "$(pad "$name" 38)" "$val"
    if [[ -n $note ]]; then printf '            %s%s%s\n' "$C_CYN" "$note" "$C_RESET"; fi
    REPORT_ROWS+=("$st|$name|$val|$note")
    JSON_ROWS+=("{\"durum\":\"$st\",\"ad\":\"$(json_esc "$name")\",\"deger\":\"$(json_esc "$val")\",\"aciklama\":\"$(json_esc "$note")\"}")
}

lt() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a+0 < b+0)}'; }
gt() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a+0 > b+0)}'; }
free_mb() { df -BM --output=avail "$1" 2>/dev/null | tail -n1 | tr -d ' M'; }

# fio JSON özetleri (python3 ya da platform-python)
PYBIN=""
fio_sum() {  # <json> <read|write> -> iops mbs ort p99 p999
    "$PYBIN" - "$1" "$2" <<'PY' 2>/dev/null || printf '0 0 0 0 0\n'
import json, sys
try:
    j = json.load(open(sys.argv[1]))['jobs'][0][sys.argv[2]]
    c = j['clat_ns']; p = c.get('percentile', {})
    print("%.0f %.1f %.3f %.3f %.3f" % (j['iops'], j['bw'] / 1024.0, c['mean'] / 1e6,
          p.get('99.000000', 0) / 1e6, p.get('99.900000', 0) / 1e6))
except Exception:
    print("0 0 0 0 0")
PY
}
fio_sync_sum() {  # <json> -> iops ort p99 p999 (fsync gecikmesi)
    "$PYBIN" - "$1" <<'PY' 2>/dev/null || printf '0 0 0 0\n'
import json, sys
try:
    j = json.load(open(sys.argv[1]))['jobs'][0]
    lat = j.get('sync', {}).get('lat_ns') or j['write']['clat_ns']
    p = lat.get('percentile', {})
    print("%.0f %.3f %.3f %.3f" % (j['write']['iops'], lat['mean'] / 1e6,
          p.get('99.000000', 0) / 1e6, p.get('99.900000', 0) / 1e6))
except Exception:
    print("0 0 0 0")
PY
}
fio_lookup_p99() {
    "$PYBIN" - "$1" <<'PY' 2>/dev/null || printf '0\n'
import json, sys
try:
    for j in json.load(open(sys.argv[1]))['jobs']:
        if j['jobname'] == 'lookup':
            print("%.3f" % (j['read']['clat_ns']['percentile'].get('99.000000', 0) / 1e6)); break
    else:
        print("0")
except Exception:
    print("0")
PY
}

judge() {  # <ad> <iops> <mbs> <ort> <p99> <p999> <gecikme|bant|bilgi> <eşik>
    local name=$1 iops=$2 mbs=$3 avg=$4 p99=$5 p999=$6 kind=$7 thr=$8 val
    val="IOPS=$iops  BW=${mbs} MB/s  ort=${avg}ms  p99=${p99}ms  p99.9=${p999}ms"
    FIO_ROWS+=("$name|$iops|$mbs|$avg|$p99|$p999")
    if [[ ${iops%%.*} == 0 && ${mbs%%.*} == 0 ]]; then res ATLA "$name" "ölçülemedi" "fio sonuç üretmedi"; return 0; fi
    case "$kind" in
        gecikme) if lt "$p99" "$thr"; then res TAMAM "$name" "$val"; else res UYARI "$name" "$val" "p99 eşiği $thr ms aşıldı"; fi ;;
        bant)    if gt "$mbs" "$thr"; then res TAMAM "$name" "$val"; else res UYARI "$name" "$val" "bant genişliği eşiği $thr MB/s altında"; fi ;;
        *)       res TAMAM "$name" "$val" ;;
    esac
}

readiness_checks() {
    local P os_rel os_maj kver sel ofs fqdn cores ram_gb ratio need usable cmp swap_kb sw thp mmc db dr lim tuned
    local f inc ra_def up fstype opts fs_tot fs_used fs_pct req why xi sunit swidth bsize logb crc dev qd optio logmb tmpf
    local ra mps mp mdm mq sch nr ad rqa dsk ao nmap npath nfail ypl npr chk qtime d1 d2 mlogdev ldev lq lra
    hdr "A1. İşletim sistemi"
    os_rel=$(sys_read /etc/redhat-release); os_maj=$(rpm -E %rhel 2>/dev/null || printf 0)
    if [[ $os_maj =~ ^[0-9]+$ ]] && (( os_maj >= 9 )); then res TAMAM "Dağıtım sürümü" "$os_rel"; else res UYARI "Dağıtım sürümü" "$os_rel" "RHEL/Rocky/Alma 9 hedeflenir"; fi
    kver=$(uname -r)
    case "$kver" in 5.14.*) res TAMAM "Çekirdek" "$kver" ;; *) res UYARI "Çekirdek" "$kver" "RHEL 9 tabanı 5.14.x beklenir" ;; esac
    sel=$(getenforce 2>/dev/null || printf yok)
    if [[ $sel == Enforcing ]]; then res UYARI "SELinux" "$sel" "Couchbase varsayılan dizinler dışına kurulacaksa dosya bağlamları (fcontext) ayarlanmalı"; else res TAMAM "SELinux" "$sel"; fi
    if systemctl is-active -q chronyd 2>/dev/null || systemctl is-active -q ntpd 2>/dev/null; then
        ofs=$(chronyc tracking 2>/dev/null | awk '/System time/{print $4}' || true)
        res TAMAM "Zaman eşitleme" "etkin${ofs:+ (sapma ${ofs}s)}"
    else
        res HATA "Zaman eşitleme" "kapalı" "Couchbase kümesi saat eşitlemesi gerektirir (XDCR, TTL, günlükler)"
    fi
    fqdn=$(hostname -f 2>/dev/null || true)
    if [[ -n $fqdn ]] && getent hosts "$fqdn" >/dev/null 2>&1; then res TAMAM "Ad çözümleme" "$fqdn"; else res UYARI "Ad çözümleme" "${fqdn:-yok}" "Düğüm adı sabit ve çözümlenebilir olmalı"; fi

    hdr "A2. CPU ve bellek"
    cores=$(nproc)
    if (( cores >= 8 )); then res TAMAM "CPU çekirdek" "$cores"; else res UYARI "CPU çekirdek" "$cores" "Üretim için en az 8 önerilir"; fi
    ram_gb=$(awk '/MemTotal/{printf "%d", $2/1024/1024}' /proc/meminfo)
    if (( ram_gb >= 16 )); then res TAMAM "Toplam RAM" "$ram_gb GB"; else res UYARI "Toplam RAM" "$ram_gb GB" "Üretim için en az 16 GB önerilir"; fi
    if (( RD_DATA_GB > 0 )); then
        if [[ $RD_ENGINE == couchstore ]]; then ratio=10; else ratio=1; fi
        need=$(( RD_DATA_GB * ratio / 100 )); usable=$(( ram_gb * 80 / 100 ))
        cmp=$(( RD_RAM_GB > 0 ? RD_RAM_GB : usable ))
        if (( cmp >= need )); then res TAMAM "Bellek/veri oranı ($RD_ENGINE %$ratio)" "$cmp GB >= $need GB"
        else res HATA "Bellek/veri oranı ($RD_ENGINE %$ratio)" "$cmp GB < $need GB" "$RD_DATA_GB GB veri için en az $need GB RAM kotası gerekir; yetersizse disk G/Ç patlar ve hiçbir blok ayarı bunu kurtarmaz"; fi
    else
        res ATLA "Bellek/veri oranı" "--data-gb verilmedi"
    fi
    swap_kb=$(awk '/SwapTotal/{print $2}' /proc/meminfo)
    if (( ${swap_kb:-0} > 0 )); then res TAMAM "Takas alanı" "$(( swap_kb / 1024 / 1024 )) GB"; else res UYARI "Takas alanı" "yok" "OOM killer'ın memcached'i öldürmemesi için makul bir takas alanı önerilir"; fi
    sw=$(sysctl -n vm.swappiness 2>/dev/null || true)
    if [[ $sw == 1 ]]; then res TAMAM "vm.swappiness" "$sw"; else res UYARI "vm.swappiness" "$sw" "Couchbase 1 önerir (0 değil)"; fi

    hdr "A3. Çekirdek ayarları"
    thp=$(sys_read /sys/kernel/mm/transparent_hugepage/enabled)
    if [[ $thp == *'[never]'* ]]; then res TAMAM "Transparent Huge Pages" never; else res HATA "Transparent Huge Pages" "$thp" "Couchbase THP'nin KAPALI olmasını şart koşar"; fi
    mmc=$(sysctl -n vm.max_map_count 2>/dev/null || printf 0)
    if (( mmc >= 262144 )); then res TAMAM "vm.max_map_count" "$mmc"; else res UYARI "vm.max_map_count" "$mmc" "Magma çok sayıda mmap kullanır; 262144 önerilir"; fi
    db=$(sysctl -n vm.dirty_bytes 2>/dev/null || printf 0); dr=$(sysctl -n vm.dirty_ratio 2>/dev/null || printf 0)
    if (( db > 0 )); then res TAMAM "Kirli sayfa eşiği" "vm.dirty_bytes=$(( db / 1024 / 1024 )) MB"
    else
        lim=$(( ram_gb * 1024 * dr / 100 ))
        if (( lim > 4096 )); then res UYARI "Kirli sayfa eşiği" "vm.dirty_ratio=${dr}% (~$lim MB)" "Eşiğe ulaşınca çekirdek yazan süreci senkron bloklar; vm.dirty_bytes ile mutlak sınır koyun"
        else res TAMAM "Kirli sayfa eşiği" "vm.dirty_ratio=${dr}% (~$lim MB)"; fi
    fi
    res TAMAM "systemd DefaultLimitNOFILE" "$(systemctl show -p DefaultLimitNOFILE --value 2>/dev/null || printf bilinmiyor)" "Couchbase kurulunca nofile >= 40960 için birim ek dosyası gerekir"
    tuned=$(tuned-adm active 2>/dev/null | sed 's/^.*: //' || true)
    if [[ -n $tuned ]]; then
        ra_def=""
        for f in "/usr/lib/tuned/$tuned/tuned.conf" "/etc/tuned/$tuned/tuned.conf"; do
            if [[ -f $f ]] && grep -q readahead "$f"; then ra_def=$f; fi
            inc=$(grep -h '^include=' "$f" 2>/dev/null | cut -d= -f2 || true)
            if [[ -n $inc && -f /usr/lib/tuned/$inc/tuned.conf ]] && grep -q readahead "/usr/lib/tuned/$inc/tuned.conf"; then ra_def="/usr/lib/tuned/$inc/tuned.conf"; fi
        done
        if [[ -n $ra_def ]]; then res UYARI "tuned profili" "$tuned" "Profil readahead tanımlıyor ($ra_def); 'readahead=>4096' yalnızca ARTIRIR, read_ahead_kb ayarınızı ezebilir"
        else res TAMAM "tuned profili" "$tuned"; fi
    else
        res TAMAM "tuned profili" "kapalı"
    fi

    for P in "${RD_PATHS[@]}"; do
        hdr "A4. Dosya sistemi - $P"
        if [[ ! -d $P ]]; then res HATA "Dizin" "$P yok"; continue; fi
        if ! mountpoint -q "$P" 2>/dev/null; then
            up=$(findmnt -no TARGET --target "$P" 2>/dev/null | head -n1 || true)
            res UYARI "Bağlama noktası" "$P ayrı bağlama DEĞİL" "Üst dosya sistemi: $up. Veri dizini için ayrı LUN önerilir; read_ahead_kb yol bazında verilemez."
        else
            res TAMAM "Bağlama noktası" "$P"
        fi
        fstype=$(findmnt -no FSTYPE --target "$P" 2>/dev/null | head -n1 || true)
        if [[ $fstype == xfs ]]; then res TAMAM "Dosya sistemi türü" xfs; else res HATA "Dosya sistemi türü" "${fstype:-bilinmiyor}" "Couchbase Linux'ta XFS'i açıkça tercih eder"; fi
        opts=$(findmnt -no OPTIONS --target "$P" 2>/dev/null | head -n1 || true)
        info "bağlama seçenekleri: $opts"
        case ",$opts," in
            *,noatime,*) res TAMAM noatime var ;;
            *,relatime,*) res UYARI noatime "yok (relatime)" "Yoğun dosya erişiminde noatime net kazanç sağlar" ;;
            *) res UYARI noatime yok ;;
        esac
        case ",$opts," in *,inode64,*) res TAMAM inode64 var ;; *) res UYARI inode64 "açıkça yok" "2 TB ölçekte inode dağılımı için önemlidir" ;; esac
        case "$opts" in
            *logbsize=256k*) res TAMAM logbsize 256k ;;
            *logbsize=*) res UYARI logbsize "$(grep -o 'logbsize=[^,]*' <<<"$opts")" "Yoğun meta veri değişiminde (compaction) 256k önerilir" ;;
            *) res UYARI logbsize varsayılan "logbsize=256k,logbufs=8 compaction yazma başarımını artırır" ;;
        esac
        case ",$opts," in *,nobarrier,*) res HATA nobarrier var "RHEL 8+ ile kaldırıldı, sessizce yok sayılır" ;; esac
        case ",$opts," in *,discard,*) res UYARI discard var "Her silmede senkron TRIM gecikme sıçraması yapar; fstrim.timer kullanın" ;; esac
        read -r fs_tot fs_used fs_pct <<<"$(df -BG --output=size,used,pcent "$P" 2>/dev/null | tail -n1 | tr -d 'G%')"
        if [[ -n ${fs_pct:-} ]]; then
            if (( fs_pct < 80 )); then res TAMAM "Doluluk" "%$fs_pct ($fs_used/$fs_tot GB)"; else res HATA "Doluluk" "%$fs_pct" "XFS %80 üzerinde parçalanır; compaction için boş alan şart"; fi
            if (( RD_DATA_GB > 0 )) && [[ $P == "${RD_PATHS[0]}" ]]; then
                if [[ $RD_ENGINE == couchstore ]]; then req=$(( RD_DATA_GB * 2 )) why="Couchstore compaction'ı dosyanın ikinci bir kopyasını oluşturur"
                else req=$(( RD_DATA_GB * 130 / 100 )) why="Magma için ~%30 pay önerilir"; fi
                if (( fs_tot >= req )); then res TAMAM "Kapasite (compaction payı)" "$fs_tot GB >= $req GB"; else res HATA "Kapasite (compaction payı)" "$fs_tot GB < $req GB" "$why"; fi
            fi
        fi
        if have_cmd xfs_info && [[ $fstype == xfs ]]; then
            xi=$(xfs_info "$P" 2>/dev/null || true)
            sunit=$(grep -o 'sunit=[0-9]*' <<<"$xi" | head -n1 | cut -d= -f2 || true)
            swidth=$(grep -o 'swidth=[0-9]*' <<<"$xi" | head -n1 | cut -d= -f2 || true)
            bsize=$(grep -o 'bsize=[0-9]*' <<<"$xi" | head -n1 | cut -d= -f2 || true)
            logb=$(awk '/^log/{for(i=1;i<=NF;i++) if($i ~ /^blocks=/){split($i,a,"=");split(a[2],b,",");print b[1]}}' <<<"$xi" | head -n1 || true)
            crc=$(grep -o 'crc=[0-9]*' <<<"$xi" | head -n1 | cut -d= -f2 || true)
            dev=$(fs_top_dev "$P" || true); qd=$(queue_dir "$dev" || true); optio=$(sys_read "${qd:-/yok}/optimal_io_size")
            if [[ $bsize == 4096 ]]; then res TAMAM "XFS blok boyutu" "$bsize"; else res UYARI "XFS blok boyutu" "${bsize:-?}" "4096 beklenir"; fi
            if [[ ${crc:-0} == 1 ]]; then res TAMAM "XFS meta veri CRC" açık; else res UYARI "XFS meta veri CRC" kapalı "Meta veri bütünlüğü için açık olmalı"; fi
            if is_uint "${sunit:-}" && (( sunit > 0 )); then res TAMAM "XFS şerit hizalaması" "sunit=$sunit swidth=$swidth"
            elif is_uint "$optio" && (( optio > 0 )); then res UYARI "XFS şerit hizalaması" "sunit=0, optimal_io_size=$optio" "Dizi geometri bildiriyor ama dosya sistemi hizalanmamış (düzeltmek yeniden mkfs ister)"
            else res TAMAM "XFS şerit hizalaması" "sunit=0, dizi geometri bildirmiyor" "Dorado gibi ROW mimarili all-flash dizilerde normaldir"; fi
            case "$xi" in
                *"internal log"*|*"=internal"*) res TAMAM "XFS günlük yerleşimi" "dahili" ;;
                *)
                    mlogdev=$(grep -o 'logdev=[^,]*' <<<"$opts" | cut -d= -f2 || true)
                    res UYARI "XFS günlük yerleşimi" "HARİCİ: ${mlogdev:-bilinmiyor}" "Dosya sistemi bu aygıta bağımlıdır; aygıt kaybolursa bağlanamaz"
                    if [[ -n $mlogdev ]]; then
                        ldev=$(basename "$(readlink -f "$mlogdev" 2>/dev/null)"); lq=$(queue_dir "$ldev" || true)
                        if [[ -n $lq ]]; then
                            lra=$(sys_read "$lq/read_ahead_kb")
                            if is_uint "$lra" && (( lra > 512 )); then res UYARI "Günlük aygıtı read_ahead_kb" "$ldev = $lra" "Günlük aygıtı yalnızca küçük senkron yazma alır; 128 yapın"
                            else res TAMAM "Günlük aygıtı read_ahead_kb" "$ldev = $lra"; fi
                        fi
                        if grep -q 'logdev=' /etc/fstab 2>/dev/null; then res TAMAM "fstab logdev girdisi" var
                        else res HATA "fstab logdev girdisi" yok "Yeniden başlatmadan sonra bağlama BAŞARISIZ olur"; fi
                    fi ;;
            esac
            if is_uint "${logb:-}" && is_uint "${bsize:-}" && (( bsize > 0 )); then
                logmb=$(( logb * bsize / 1024 / 1024 ))
                if (( logmb >= 128 )); then res TAMAM "XFS günlük boyutu" "$logmb MB"; else res UYARI "XFS günlük boyutu" "$logmb MB" "Yoğun meta veri yükünde küçük günlük darboğaz olur; 512 MB önerilir"; fi
            fi
        fi
        if (( DRY_RUN )); then
            res ATLA "Yazma izni ve fallocate" "deneme kipinde diske yazılmaz"
        elif tmpf=$(mktemp "$P/.cbtest.XXXXXX" 2>/dev/null); then
            _TMP_PATHS+=("$tmpf")
            if printf 'test\n' >"$tmpf" 2>/dev/null; then res TAMAM "Yazma izni" var; else res HATA "Yazma izni" yok; fi
            if have_cmd fallocate && fallocate -l 1M "$tmpf" 2>/dev/null; then res TAMAM "fallocate desteği" var "Couchbase/Magma ön ayırma için kullanır"; else res UYARI "fallocate desteği" "yok/başarısız"; fi
            rm -f -- "$tmpf"
        else
            res HATA "Yazma izni" "dosya oluşturulamadı"
        fi
    done

    for P in "${RD_PATHS[@]}"; do
        dev=$(fs_top_dev "$P" || true)
        [[ -n $dev ]] || continue
        hdr "A5. Blok katmanı - $P ($dev)"
        if qd=$(queue_dir "$dev"); then
            ra=$(sys_read "$qd/read_ahead_kb")
            case "$ra" in
                128|256|512|1024|2048) res TAMAM "read_ahead_kb (etkili)" "$ra" ;;
                4096) res UYARI "read_ahead_kb (etkili)" 4096 "Sıralı taramada iyi, rastgele okumada sayfa önbelleğini süpürür" ;;
                *) res UYARI "read_ahead_kb (etkili)" "$ra" ;;
            esac
            res TAMAM "mantıksal/fiziksel blok" "$(sys_read "$qd/logical_block_size")/$(sys_read "$qd/physical_block_size")"
            res TAMAM "minimum/optimal io" "$(sys_read "$qd/minimum_io_size")/$(sys_read "$qd/optimal_io_size")"
            if [[ $(sys_read "$qd/rotational") == 0 ]]; then res TAMAM rotational "0 (flash)"; else res UYARI rotational "$(sys_read "$qd/rotational")" "All-flash dizide 0 olmalı"; fi
        fi
        mps=$(mpaths_under "$dev")
        if [[ -n $mps ]]; then
            for mp in $mps; do
                mdm=$(basename "$(readlink -f "/dev/mapper/$mp")"); mq="/sys/block/$mdm/queue"
                sch=$(sched_cur "$mq/scheduler")
                if [[ $sch == mq-deadline ]]; then res TAMAM "$mp zamanlayıcı" "$sch"; else res UYARI "$mp zamanlayıcı" "$sch" "mq-deadline compaction sırasında okuma açlığını önler"; fi
                nr=$(sys_read "$mq/nr_requests"); ad=$(sys_read "$mq/iosched/async_depth")
                res TAMAM "$mp nr_requests" "$nr"
                if [[ $ad != - ]]; then
                    if [[ $ad == "$nr" ]]; then res UYARI "$mp async_depth" "$ad (= nr_requests)" "Senkron okumalara ayrılmış pay yok; 3/4 değerine ayarlanmalı"; else res TAMAM "$mp async_depth" "$ad"; fi
                fi
                res TAMAM "$mp max_sectors_kb" "$(sys_read "$mq/max_sectors_kb") (donanım tavanı $(sys_read "$mq/max_hw_sectors_kb"))"
                rqa=$(sys_read "$mq/rq_affinity")
                if [[ $rqa == 2 ]]; then res TAMAM "$mp rq_affinity" 2; else res UYARI "$mp rq_affinity" "$rqa" "2, tamamlamayı isteği gönderen çekirdeğe zorlar"; fi
            done
        else
            res ATLA "dm-multipath" "bu yolda multipath aygıtı yok"
        fi
        while IFS= read -r dsk; do
            [[ -n $dsk ]] || continue
            ao=$(sys_read "/sys/block/$dsk/alignment_offset")
            if [[ $ao == 0 ]]; then res TAMAM "$dsk alignment_offset" 0; else res HATA "$dsk alignment_offset" "$ao" "Yanlış hizalama her küçük yazmayı read-modify-write'a çevirir"; fi
        done < <(lsblk -s -n -o NAME,TYPE "/dev/$dev" 2>/dev/null | awk '$2=="disk"{print $1}' | sed 's/^[^[:alnum:]]*//' | sort -u)
    done

    hdr "A6. Multipath"
    if have_cmd multipath && systemctl is-active -q multipathd 2>/dev/null; then
        if [[ -f $MULTIPATH_CONF ]]; then res TAMAM "$MULTIPATH_CONF" var; else res HATA "$MULTIPATH_CONF" YOK "RHEL 9'da bu dosya yokken multipathd tüm aygıtları dışlar; 'mpathconf --enable' ile oluşturun"; fi
        discover
        nmap=${#MPATH_DMS[@]}
        # Son grup dışındaki yollar "| |- " ile başlar; satır, H:C:T:L adresinden tanınır.
        npath=$(multipath -ll 2>/dev/null | grep -cE '[|`]- +([0-9]+|#):([0-9]+|#):([0-9]+|#):([0-9]+|#) ' || true)
        nfail=$(multipath -ll 2>/dev/null | grep -cE 'failed|faulty' || true)
        if (( nmap > 0 )); then
            res TAMAM "Multipath aygıt sayısı" "$nmap"
            ypl=$(( ${npath:-0} / nmap ))
            if (( ypl >= 4 && ypl <= 8 )); then res TAMAM "LUN başına yol" "$ypl"
            elif (( ypl > 16 )); then res UYARI "LUN başına yol" "$ypl" "16+ yol ek başarım getirmez; yük devretme süresini artırır (hedef 8)"
            else res UYARI "LUN başına yol" "$ypl" "Yedeklilik için en az 4, ideal 8"; fi
            if (( ${nfail:-0} == 0 )); then res TAMAM "Bozuk yol" yok; else res HATA "Bozuk yol" "$nfail adet" "multipath -ll ile inceleyin"; fi
        else
            res ATLA "Multipath aygıtları" bulunamadı
        fi
        npr=$(multipath -t 2>/dev/null | grep -m1 -A20 'product "XSG1"' | grep -m1 no_path_retry | awk '{print $2}' || true)
        chk=$(multipath -t 2>/dev/null | sed -n '/^defaults {/,/^}/p' | grep -m1 -E 'polling_interval|checkint' | awk '{print $2}' || true)
        is_uint "${chk:-}" || chk=5
        if is_uint "${npr:-}"; then
            qtime=$(( npr * chk ))
            if (( qtime < 120 )); then res TAMAM "no_path_retry x polling_interval" "$npr x $chk = $qtime sn" "Couchbase autoFailoverTimeout varsayılanı 120 sn; kuyruklama bundan kısa olmalı"
            else res HATA "no_path_retry x polling_interval" "$qtime sn >= 120 sn" "Depolama kesintisinde düğüm hâlâ kuyruklarken küme onu devre dışı bırakır"; fi
        fi
    else
        res ATLA "Multipath" "multipathd etkin değil"
    fi

    hdr "A7. Yerleşim"
    if (( ${#RD_PATHS[@]} >= 2 )); then
        d1=$(fs_top_dev "${RD_PATHS[0]}" || true); d2=$(fs_top_dev "${RD_PATHS[1]}" || true)
        if [[ -n $d1 && $d1 == "$d2" ]]; then res UYARI "Data / index ayrımı" "aynı aygıt ($d1)" "Ayrı LUN'lar ayrı read_ahead_kb ve kuyruk ayarı verebilmeyi sağlar"
        else res TAMAM "Data / index ayrımı" "${d1:-?} / ${d2:-?}"; fi
    else
        res UYARI "Data / index ayrımı" "tek yol verildi" "Data ve index yollarını ayrı LUN'lara almak önerilir"
    fi
    return 0
}

# fio'da --size İŞ BAŞINA geçerlidir; iş başı boyut boş alana göre uyarlanır.
FIO_ENGINE="" FIO_QD=1 FIO_NJ=1 FIO_SZ=256M TEST_MB=1024 TESTDIR="" FIO_OUT="" RUNTIME=60
fio_prep() {
    local qd=$1 nj=$2 fm per t
    rm -f -- "$TESTDIR"/cbtest.* "$TESTDIR"/cbsync.* "$TESTDIR"/cbbuf.* 2>/dev/null || true
    fm=$(free_mb "$RD_PERF_PATH"); is_uint "${fm:-}" || fm=128; (( fm >= 128 )) || fm=128
    case "$FIO_ENGINE" in
        sync|psync|vsync) t=$(( qd * nj )); (( t <= 64 )) || t=64; FIO_QD=1 FIO_NJ=$t ;;
        *) FIO_QD=$qd FIO_NJ=$nj ;;
    esac
    # İş sayısı x dosya boyutu boş alanın %60'ını geçmez; en küçük dosya 64 MB'tır.
    if (( FIO_NJ * 64 > fm * 60 / 100 )); then FIO_NJ=$(( fm * 60 / 100 / 64 )); fi
    (( FIO_NJ >= 1 )) || FIO_NJ=1
    per=$(( fm * 60 / 100 / FIO_NJ ))
    (( per <= TEST_MB )) || per=$TEST_MB
    (( per >= 64 )) || per=64
    FIO_SZ="${per}M"
}

# Son hata iletisi. fio_run $(...) içinde çalıştığı için değişkenle değil dosyayla taşınır.
fio_hata() { head -n3 "$FIO_OUT/$1.err" 2>/dev/null | tr '\n' ' ' | cut -c1-160 || true; }

fio_run() {  # <ad> <fio-args...> -> stdout: json yolu
    local name=$1 out err
    shift
    out="$FIO_OUT/$name.json" err="$FIO_OUT/$name.err"
    if fio --output-format=json --output="$out" --directory="$TESTDIR" --group_reporting=1 --time_based \
           --runtime="$RUNTIME" --ramp_time=5 --ioengine="$FIO_ENGINE" --name="$name" "$@" >/dev/null 2>"$err"; then
        printf '%s' "$out"; return 0
    fi
    return 1
}

readiness_perf() {
    local fm want_mb nonempty m j I M O P9 P99 base_p99=0 sync_sz cqd1 cnj1 cqd2 cnj2 cak_sz cak_p99 k ra buf_sz md t0 t1 t2 t3 i
    local -a common=(--direct=1 "--filename_format=cbtest.\$jobnum")
    hdr "B. Başarım testleri"
    if ! have_cmd fio; then res ATLA "fio testleri" "fio kurulu değil" "dnf install -y fio fio-engine-libaio"; return 0; fi
    if ! PYBIN=$(find_python); then res ATLA "fio testleri" "python3 yok" "Sonuç ayrıştırması için python3 gerekir"; return 0; fi
    [[ -d $RD_PERF_PATH ]] || { res HATA "Başarım yolu" "$RD_PERF_PATH yok"; return 0; }
    if ! mountpoint -q "$RD_PERF_PATH" 2>/dev/null; then res UYARI "Başarım yolu" "$RD_PERF_PATH ayrı bağlama değil" "Test yine de çalışacak"; fi
    nonempty=$(find "$RD_PERF_PATH" -mindepth 1 -maxdepth 1 ! -name lost+found ! -name '.cbtest*' -print -quit 2>/dev/null || true)
    if [[ -n $nonempty ]] && (( ! FORCE )); then
        res HATA "Başarım yolu boş değil" "$nonempty" "Testler bu dizine geçici dosya YAZAR; üretim verisi olabilir. Bilerek çalıştırmak için --force"
        return 0
    fi
    fm=$(free_mb "$RD_PERF_PATH"); is_uint "${fm:-}" || fm=0
    want_mb=$(awk -v s="$RD_SIZE" 'BEGIN{n=s+0; if (s ~ /[Gg]$/) n*=1024; printf "%d", n}')
    (( want_mb >= 64 )) || want_mb=1024
    TEST_MB=$want_mb
    if (( fm < 512 )); then res HATA "Test için boş alan" "$fm MB < 512 MB" "Anlamlı ölçüm için en az 512 MB gerekir"; return 0; fi
    if (( fm < want_mb )); then res UYARI "Test için boş alan" "$fm MB (istenen $want_mb MB)" "Test dosyaları küçültülecek; sonuçlar dizi önbelleği nedeniyle iyimser olabilir"; fi
    confirm "Başarım testleri ~$(( RUNTIME * 7 / 60 + 2 )) dk sürecek ve $RD_PERF_PATH altına geçici dosya yazacak. Sürdürülsün mü?"
    if (( DRY_RUN )); then log "[DENEME] fio testleri çalıştırılmadı."; return 0; fi

    TESTDIR="$RD_PERF_PATH/.cbtest-$$"
    install -d -m 0700 "$TESTDIR" || die "Test dizini oluşturulamadı: $TESTDIR"
    mktemp_tracked FIO_OUT dir
    if (( RD_KEEP )); then log "Test dosyaları korunacak: $TESTDIR"; else _TMP_PATHS+=("$TESTDIR"); fi
    FIO_ENGINE=""
    for m in libaio io_uring posixaio psync sync; do
        if fio --name=probe --ioengine="$m" --rw=write --bs=4k --size=1M --filename="$TESTDIR/.probe" --runtime=1 --minimal >/dev/null 2>&1; then
            FIO_ENGINE=$m; break
        fi
    done
    rm -f -- "$TESTDIR/.probe"
    case "$FIO_ENGINE" in
        libaio|io_uring) res TAMAM "fio G/Ç motoru" "$FIO_ENGINE (asenkron)" ;;
        posixaio) res UYARI "fio G/Ç motoru" posixaio "libaio kurulu değil (dnf install -y fio-engine-libaio)" ;;
        "") res HATA "fio G/Ç motoru" "kullanılabilir motor yok" "dnf install -y fio-engine-libaio"; return 0 ;;
        *) res UYARI "fio G/Ç motoru" "$FIO_ENGINE (SENKRON)" "Kuyruk derinliği numjobs ile taklit edilir; sonuçlar daha düşük çıkabilir" ;;
    esac
    dim "Test dizini: $TESTDIR   motor: $FIO_ENGINE   test başına $RUNTIME sn + 5 sn ısınma"

    info "B1. Rastgele okuma - önbellekte olmayan belge erişimi"
    fio_prep 8 4
    if j=$(fio_run randread-8k "${common[@]}" --rw=randread --bs=8k --iodepth="$FIO_QD" --numjobs="$FIO_NJ" --size="$FIO_SZ"); then
        read -r I M O P9 P99 <<<"$(fio_sum "$j" read)"; judge "Rastgele okuma 8K" "$I" "$M" "$O" "$P9" "$P99" gecikme "$RD_T_RR"; base_p99=$P9
    else res ATLA "Rastgele okuma 8K" "fio başarısız" "$(fio_hata randread-8k)"; fi

    info "B2. Senkron yazma + fsync - commit / kalıcı yazma"
    rm -f -- "$TESTDIR"/cbtest.* 2>/dev/null || true
    fm=$(free_mb "$RD_PERF_PATH"); sync_sz=$(( fm / 4 )); (( sync_sz <= 512 )) || sync_sz=512; (( sync_sz >= 64 )) || sync_sz=64
    if fio --output-format=json --output="$FIO_OUT/syncw.json" --directory="$TESTDIR" --name=syncwrite --ioengine=sync --direct=0 \
           --fsync=1 --size="${sync_sz}M" --rw=write --bs=4k --iodepth=1 --numjobs=1 --time_based --runtime="$RUNTIME" \
           "--filename_format=cbsync.\$jobnum" >/dev/null 2>&1; then
        read -r I O P9 P99 <<<"$(fio_sync_sum "$FIO_OUT/syncw.json")"
        judge "fsync gecikmesi 4K (commit)" "$I" 0 "$O" "$P9" "$P99" gecikme "$RD_T_FSYNC"
    else res ATLA "fsync gecikmesi 4K" "fio başarısız"; fi

    info "B3. Rastgele yazma - Magma LSM yazma yolu"
    fio_prep 16 4
    if j=$(fio_run randwrite-8k "${common[@]}" --rw=randwrite --bs=8k --iodepth="$FIO_QD" --numjobs="$FIO_NJ" --size="$FIO_SZ"); then
        read -r I M O P9 P99 <<<"$(fio_sum "$j" write)"; judge "Rastgele yazma 8K" "$I" "$M" "$O" "$P9" "$P99" gecikme "$RD_T_RW"
    else res ATLA "Rastgele yazma 8K" "fio başarısız" "$(fio_hata randwrite-8k)"; fi

    info "B4. Sıralı okuma - warmup / DCP backfill / yedekleme"
    fio_prep 32 2
    if j=$(fio_run seqread-1m "${common[@]}" --rw=read --bs=1M --iodepth="$FIO_QD" --numjobs="$FIO_NJ" --size="$FIO_SZ"); then
        read -r I M O P9 P99 <<<"$(fio_sum "$j" read)"; judge "Sıralı okuma 1M" "$I" "$M" "$O" "$P9" "$P99" bant "$RD_T_SR"
    else res ATLA "Sıralı okuma 1M" "fio başarısız" "$(fio_hata seqread-1m)"; fi

    info "B5. Sıralı yazma - compaction yeniden yazma"
    fio_prep 32 2
    if j=$(fio_run seqwrite-1m "${common[@]}" --rw=write --bs=1M --iodepth="$FIO_QD" --numjobs="$FIO_NJ" --size="$FIO_SZ"); then
        read -r I M O P9 P99 <<<"$(fio_sum "$j" write)"; judge "Sıralı yazma 1M" "$I" "$M" "$O" "$P9" "$P99" bant "$RD_T_SW"
    else res ATLA "Sıralı yazma 1M" "fio başarısız" "$(fio_hata seqwrite-1m)"; fi

    info "B6. Karışık gerçekçi yük - %70 okuma / %30 yazma"
    fio_prep 16 8
    if j=$(fio_run mixed-8k "${common[@]}" --rw=randrw --rwmixread=70 --bs=8k --iodepth="$FIO_QD" --numjobs="$FIO_NJ" --size="$FIO_SZ"); then
        read -r I M O P9 P99 <<<"$(fio_sum "$j" read)"; judge "Karışık 8K (okuma tarafı)" "$I" "$M" "$O" "$P9" "$P99" gecikme "$RD_T_RR"
    else res ATLA "Karışık 8K" "fio başarısız" "$(fio_hata mixed-8k)"; fi

    info "B7. Çakışma testi - compaction sırasında nokta okuma"
    case "$FIO_ENGINE" in sync|psync|vsync) cqd1=1 cnj1=8 cqd2=1 cnj2=8 ;; *) cqd1=32 cnj1=2 cqd2=8 cnj2=4 ;; esac
    rm -f -- "$TESTDIR"/cbtest.* "$TESTDIR"/cbsync.* 2>/dev/null || true
    fm=$(free_mb "$RD_PERF_PATH")
    while (( (cnj1 + cnj2) * 64 > fm / 2 && cnj1 + cnj2 > 2 )); do cnj1=$(( (cnj1 + 1) / 2 )); cnj2=$(( (cnj2 + 1) / 2 )); done
    cak_sz=$(( fm * 50 / 100 / (cnj1 + cnj2) )); (( cak_sz <= TEST_MB )) || cak_sz=$TEST_MB; (( cak_sz >= 64 )) || cak_sz=64
    printf '[global]\nioengine=%s\ndirect=1\ndirectory=%s\ntime_based\nruntime=%s\nramp_time=5\nsize=%sM\n\n[compaction]\nrw=read\nbs=1M\niodepth=%s\nnumjobs=%s\n\n[lookup]\nrw=randread\nbs=8k\niodepth=%s\nnumjobs=%s\n' \
        "$FIO_ENGINE" "$TESTDIR" "$RUNTIME" "$cak_sz" "$cqd1" "$cnj1" "$cqd2" "$cnj2" >"$FIO_OUT/cakisma.fio"
    cak_p99=0
    if fio --output-format=json --output="$FIO_OUT/cakisma.json" "$FIO_OUT/cakisma.fio" >/dev/null 2>&1; then cak_p99=$(fio_lookup_p99 "$FIO_OUT/cakisma.json"); fi
    if gt "$cak_p99" 0 && gt "$base_p99" 0; then
        k=$(awk -v a="$cak_p99" -v b="$base_p99" 'BEGIN{printf "%.2f", a/b}')
        if lt "$k" "$RD_T_CONFLICT"; then res TAMAM "Çakışma altında p99 bozulması" "p99: ${base_p99}ms -> ${cak_p99}ms = ${k}x"
        else res UYARI "Çakışma altında p99 bozulması" "p99: ${base_p99}ms -> ${cak_p99}ms = ${k}x" "Büyük sıralı istekler kuyruğu doldurup küçük okumaları bekletiyor: mq-deadline read_expire/writes_starved, async_depth payı, max_sectors_kb, data/index LUN ayrımı"; fi
    else res ATLA "Çakışma testi" ölçülemedi; fi

    info "B8. Arabellekli okuma - readahead etkisi"
    # Yalnızca test dosyasının önbelleği boşaltılır (--invalidate); sunucudaki öteki
    # uygulamaların sayfa önbelleğine dokunulmaz.
    ra=$(sys_read "$(queue_dir "$(fs_top_dev "$RD_PERF_PATH" || true)" || printf /yok)/read_ahead_kb")
    rm -f -- "$TESTDIR"/cbtest.* 2>/dev/null || true
    fm=$(free_mb "$RD_PERF_PATH"); buf_sz=$(( fm / 3 )); (( buf_sz <= TEST_MB )) || buf_sz=$TEST_MB; (( buf_sz >= 64 )) || buf_sz=64
    if fio --output-format=json --output="$FIO_OUT/buf.json" --directory="$TESTDIR" --name=buffered --ioengine=sync --direct=0 --invalidate=1 \
           --size="${buf_sz}M" --rw=read --bs=64k --numjobs=1 --time_based --runtime="$RUNTIME" --ramp_time=5 \
           "--filename_format=cbbuf.\$jobnum" >/dev/null 2>&1; then
        read -r I M O P9 P99 <<<"$(fio_sum "$FIO_OUT/buf.json" read)"
        res TAMAM "Arabellekli sıralı okuma (read_ahead_kb=$ra)" "BW=${M} MB/s  ort=${O}ms" "Farklı read_ahead_kb değerleriyle tekrarlayıp karşılaştırın"
        FIO_ROWS+=("Arabellekli sıralı okuma 64K|$I|$M|$O|$P9|$P99")
    else res ATLA "Arabellekli sıralı okuma" "fio başarısız"; fi

    info "B9. Meta veri yükü - vbucket dosya benzetimi"
    rm -f -- "$TESTDIR"/cbtest.* "$TESTDIR"/cbbuf.* 2>/dev/null || true
    md="$TESTDIR/meta"
    if mkdir -p -- "$md" 2>/dev/null; then
        t0=$(date +%s%N); for (( i = 1; i <= 1024; i++ )); do : >"$md/vb.$i.couch.1"; done
        t1=$(date +%s%N); sync; t2=$(date +%s%N); rm -rf -- "$md"; t3=$(date +%s%N)
        k="oluştur=$(( (t1 - t0) / 1000000 ))ms sync=$(( (t2 - t1) / 1000000 ))ms sil=$(( (t3 - t2) / 1000000 ))ms"
        if (( (t1 - t0) / 1000000 < 3000 )); then res TAMAM "1024 dosya oluştur/sync/sil" "$k"
        else res UYARI "1024 dosya oluştur/sync/sil" "$k" "Bucket başına 1024 vbucket dosyası açılır; yavaş meta veri compaction'ı uzatır"; fi
    else res ATLA "1024 dosya oluştur/sync/sil" "test dizini oluşturulamadı"; fi
    return 0
}

# Sondaki '/' kaldırılır; kök dizin '/' olarak kalır.
norm_path() {
    local p=$1
    while [[ $p == */ && $p != / ]]; do p=${p%/}; done
    printf '%s' "$p"
}

RD_PATHS=() RD_PERF_PATH="" RD_SIZE=4G RD_DATA_GB=0 RD_RAM_GB=0 RD_ENGINE=magma RD_KEEP=0
RD_T_RR=5 RD_T_RW=5 RD_T_FSYNC=3 RD_T_SR=400 RD_T_SW=300 RD_T_CONFLICT=3
cmd_readiness() {
    local do_perf=1 do_checks=1 report="" json="" s st a v x r n i
    while (( $# )); do
        case "$1" in
            --path)       optval "$@"; RD_PATHS+=("$(norm_path "$2")"); shift 2 ;;
            --perf-path)  optval "$@"; RD_PERF_PATH=$(norm_path "$2"); shift 2 ;;
            --data-gb)    optval "$@"; RD_DATA_GB=$2; shift 2 ;;
            --ram-gb)     optval "$@"; RD_RAM_GB=$2; shift 2 ;;
            --engine)     optval "$@"; RD_ENGINE=$2; shift 2 ;;
            --full)       RUNTIME=60; shift ;;
            --quick)      RUNTIME=20; shift ;;
            --no-perf)    do_perf=0; shift ;;
            --only-perf)  do_checks=0; shift ;;
            --size)       optval "$@"; RD_SIZE=$2; shift 2 ;;
            --report)     optval "$@"; report=$2; shift 2 ;;
            --json)       optval "$@"; json=$2; shift 2 ;;
            --keep)       RD_KEEP=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    (( ${#RD_PATHS[@]} )) || die_usage "En az bir --path gerekli."
    case "$RD_ENGINE" in magma|couchstore) ;; *) die_usage "--engine magma | couchstore" ;; esac
    if ! { is_uint "$RD_DATA_GB" && is_uint "$RD_RAM_GB"; }; then die_usage "--data-gb ve --ram-gb tam sayı (GB) olmalı."; fi
    [[ $RD_SIZE =~ ^[0-9]+[MmGg]?$ ]] || die_usage "--size biçimi: 512M, 4G"
    (( do_perf || do_checks )) || die_usage "--no-perf ve --only-perf birlikte kullanılamaz."
    RD_PERF_PATH=${RD_PERF_PATH:-${RD_PATHS[0]}}
    section "Couchbase disk hazırlık ve başarım testi"
    info "Sunucu: $(hostname -f 2>/dev/null || hostname)   Tarih: $(date -Is)"
    info "Test yolları: ${RD_PATHS[*]}   başarım yolu: $RD_PERF_PATH   motor: $RD_ENGINE"
    if (( RD_DATA_GB )); then info "Planlanan: $RD_DATA_GB GB veri / $RD_RAM_GB GB RAM kotası"; fi
    if (( do_checks )); then readiness_checks; fi
    if (( do_perf )); then readiness_perf; fi

    hdr "Özet"
    printf '  %sTAMAM: %s  UYARI: %s  HATA: %s  ATLANDI: %s%s\n' "$C_BOLD" "$N_OK" "$N_WARN" "$N_ERR" "$N_SKIP" "$C_RESET"
    for st in HATA UYARI; do
        n=0
        for s in "${REPORT_ROWS[@]}"; do
            [[ $s == "$st|"* ]] || continue
            if (( n == 0 )); then printf '\n  %s%s maddeleri:%s\n' "$C_BOLD" "$st" "$C_RESET"; fi
            IFS='|' read -r _ a v _ <<<"$s"; printf '    | %s: %s\n' "$a" "$v"; n=$(( n + 1 ))
        done
    done
    if (( ${#FIO_ROWS[@]} )); then
        printf '\n  %s%s %s %s %s %s%s\n' "$C_BOLD" "$(pad TEST 34)" "$(pad IOPS 9)" "$(pad MB/s 10)" "$(pad 'p99(ms)' 9)" "p99.9(ms)" "$C_RESET"
        for r in "${FIO_ROWS[@]}"; do
            IFS='|' read -r a i v _ s x <<<"$r"
            printf '  %s %s %s %s %s\n' "$(pad "$a" 34)" "$(pad "$i" 9)" "$(pad "$v" 10)" "$(pad "$s" 9)" "$x"
        done
    fi
    if [[ -n $report ]] && (( DRY_RUN )); then step_done "Rapor yazılacak: $report"
    elif [[ -n $report ]]; then
        { printf 'Couchbase disk hazırlık testi - %s - %s\nYollar: %s   Motor: %s\n\n' "$(hostname -f 2>/dev/null || hostname)" "$(date -Is)" "${RD_PATHS[*]}" "$RD_ENGINE"
          for s in "${REPORT_ROWS[@]}"; do
              IFS='|' read -r st a v x <<<"$s"
              printf '%s %s %s\n' "$(pad "$st" 8)" "$(pad "$a" 40)" "$v"
              if [[ -n $x ]]; then printf '           -> %s\n' "$x"; fi
          done
          printf '\nÖzet: TAMAM=%s UYARI=%s HATA=%s ATLANDI=%s\n' "$N_OK" "$N_WARN" "$N_ERR" "$N_SKIP"; } >"$report" || die "Rapor yazılamadı: $report"
        log "Rapor: $report"
    fi
    if [[ -n $json ]] && (( DRY_RUN )); then step_done "JSON yazılacak: $json"
    elif [[ -n $json ]]; then
        { printf '{\n  "sunucu": "%s",\n  "tarih": "%s",\n  "motor": "%s",\n  "yollar": [' "$(json_esc "$(hostname -f 2>/dev/null || hostname)")" "$(date -Is)" "$RD_ENGINE"
          for i in "${!RD_PATHS[@]}"; do printf '%s"%s"' "$( (( i )) && printf ', ')" "$(json_esc "${RD_PATHS[i]}")"; done
          printf '],\n  "ozet": {"tamam": %s, "uyari": %s, "hata": %s, "atlandi": %s},\n  "kontroller": [\n' "$N_OK" "$N_WARN" "$N_ERR" "$N_SKIP"
          for i in "${!JSON_ROWS[@]}"; do printf '    %s%s\n' "${JSON_ROWS[i]}" "$( (( i < ${#JSON_ROWS[@]} - 1 )) && printf ,)"; done
          printf '  ]\n}\n'; } >"$json" || die "JSON yazılamadı: $json"
        log "JSON: $json"
    fi
    if (( N_ERR )); then err "$N_ERR HATA var; Couchbase kurulmadan önce giderilmeli."; exit 1; fi
    return 0
}

#------------------------------------------------------------------------------
# Yardım ve komut dağıtımı
#------------------------------------------------------------------------------
usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]        (komut verilmezse: plan)

KOMUTLAR
    collect                 Salt okunur envanter: HBA, multipath, kuyruk ayarları,
                            readahead zinciri, Couchbase süreci, kurulu dosyalar.
    plan    [AYAR SEÇ.]     Ne değişeceğini gösterir; hiçbir şey değiştirmez.
    apply   [AYAR SEÇ.]     Ayarları uygular: yapılandırma, sysctl, THP birimi,
                            udev kuralı, önyükleme birimi, Couchbase sınırları ve
                            çalışma zamanı sysfs değerleri. Değişmeyen dosyaya
                            dokunulmaz; ilk değişiklikte yedek dizini ve geri alma
                            betiği oluşturulur. Eski sürüm (rhel9-/ekip-/hp)
                            dosyaları yedeklenip kaldırılır.
    verify  [AYAR SEÇ.]     Hedef değerlerin fiilen geçerli olduğunu doğrular
                            (uyumsuzlukta çıkış 1).
    rollback [--ilk|--list|--dir DİZİN]
                            Son apply'ı (--ilk: özgün durumu) geri alır.
    tune                    Önyükleme biriminin çalıştırdığı çalışma zamanı ayarı
                            ($CONF_FILE okunur; CHANGED/FAILED/SUMMARY çıktısı).
    nr-calc [--duration SN] [--iops N] [--p99-ms MS] [--factor N] [--ceiling N]
            [--dev AYGIT] [--conf] [--json DOSYA] [--apply-runtime]
                            nr_requests değerini ÖLÇÜMLE hesaplar: donanım tabanı
                            (yol x queue_depth) ile gecikme tavanı (IOPS x p99)
                            arasında, 2'nin kuvvetine yuvarlanmış öneri üretir.
    readiness --path YOL [--path YOL...] [--perf-path YOL] [--data-gb N]
              [--ram-gb N] [--engine magma|couchstore] [--quick|--full]
              [--no-perf|--only-perf] [--size 4G] [--report DOSYA]
              [--json DOSYA] [--keep] [--force]
                            Couchbase KURULMADAN önce XFS bağlamalarını uygunluk
                            (A1-A7) ve fio başarımı (B1-B9) açısından test eder.
                            Boş olmayan dizinde başarım testi --force ister.

AYAR SEÇENEKLERİ (plan / apply / verify)
    --data-path YOL          Couchbase veri dizini (vars. $CBIO_DATA_PATH)
    --index-path YOL         Ayrı LUN'daki index dizini
    --read-ahead-kb N        Veri aygıtı read_ahead_kb (vars. $CBIO_READ_AHEAD_KB_DATA)
    --read-ahead-kb-index N  Index aygıtı read_ahead_kb (vars. $CBIO_READ_AHEAD_KB_INDEX)
    --nr-requests N          dm nr_requests (vars. $CBIO_NR_REQUESTS)
    --async-depth N          mq-deadline async_depth (boş: nr_requests'in 3/4'ü)
    --max-sectors-kb N       max_sectors_kb (vars. $CBIO_MAX_SECTORS_KB)
    --scheduler Z            dm zamanlayıcısı (vars. $CBIO_SCHEDULER)
    --sd-scheduler Z         SCSI yol zamanlayıcısı: none | mq-deadline | keep
    --sd-vendor ÜRETİCİ      SCSI yol üreticisi (vars. $CBIO_SD_VENDOR)
    --thp-service AD         THP birim adı (vars. $CBIO_THP_SERVICE)
    --no-sysctl --no-thp --no-udev --no-service --no-limits   Adımı atla

RİSKLİ ADIMLAR (açıkça istenmeden yapılmaz)
    --with-multipath         $MULTIPATH_CONF dosyasını en az sürümle değiştirir
                             (sözdizimi hatasında otomatik geri alınır)
    --with-queue-depth N     SCSI yol queue_depth (depolama ekibiyle teyitli olmalı)
    --with-hba N             HBA LUN kuyruk derinliği (modprobe.d; dracut + reboot)

DOSYALAR
    $CONF_FILE, $SYSCTL_FILE, $UDEV_RULE,
    $TUNE_UNIT, $SELF_BIN, $CB_DROPIN,
    yedekler: $BACKUP_ROOT/<zaman>/geri-al.sh (ilk/son bağlantıları)

ÖRNEKLER
    $SCRIPT_NAME collect > envanter.txt
    $SCRIPT_NAME plan --data-path /u01
    sudo $SCRIPT_NAME apply --data-path /u01 --index-path /u02 -y
    sudo $SCRIPT_NAME apply --with-multipath --with-queue-depth 64
    $SCRIPT_NAME verify
    sudo $SCRIPT_NAME rollback --ilk
    sudo $SCRIPT_NAME nr-calc --duration 60 --conf
    $SCRIPT_NAME readiness --path /u01 --path /couchbase --data-gb 2000 --quick

NOTLAR
    * Zamanlayıcı/nr_requests dm-multipath aygıtına, read_ahead_kb dosya
      sisteminin GERÇEKTEN üzerinde durduğu aygıta (LVM varsa LV) yazılır;
      yol ayrı bağlama noktası değilse kök dosya sistemi korunur.
    * Eski sürümlerin yapılandırması (/etc/rhel9-couchbase-io.conf,
      /etc/ekip-couchbase-io.conf, /etc/couchbase-hp-io.conf) yeni dosya yoksa
      otomatik okunur. Ansible rolü eski dosyaları kuruyorsa rol de güncellenmeli.
    * tuned readahead tanımlı bir profil kullanıyorsa önyükleme birimi tuned'dan
      sonra çalışacak biçimde sıralanır.
    * Çıkış kodları: 0 başarılı, 1 çalışma hatası / uyumsuzluk / HATA bulgusu,
      2 kullanım hatası.
EOF
}

dispatch() {
    local cmd=$1
    shift
    load_config
    case "$cmd" in
        collect|envanter)     cmd_collect "$@" ;;
        plan)                 cmd_plan "$@" ;;
        apply|uygula)         cmd_apply "$@" ;;
        verify|dogrula)       cmd_verify "$@" ;;
        rollback|geri-al)     cmd_rollback "$@" ;;
        tune)                 cmd_tune "$@" ;;
        nr-calc|nr-hesapla)   cmd_nr_calc "$@" ;;
        readiness|hazirlik)   cmd_readiness "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
