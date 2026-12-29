#!/usr/bin/env bash
#==============================================================================
#  İsim          : file-split-1.4.sh
#  Açıklama      : Büyük bir dosyayı belirtilen boyutta numaralı parçalara
#                  böler, tüm dosyanın ve her parçanın SHA-256 özetini içeren
#                  manifest yazar; kaynak ve ayarlar değişmediyse yeniden bölmez
#                  ve boş alanı önceden denetler. Parçaların bütünlüğünü
#                  doğrular, parçaları sırayla birleştirip sonucu özetle
#                  karşılaştırır. Dosya ya da dizinden rar (kurtarma kaydı,
#                  isteğe bağlı kendiliğinden açılan) ya da 7z ile bölümlü arşiv
#                  üretir.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2025-10-06
#  Güncelleme    : 2026-12-25
#  Sürüm         : 1.4
#  Gereksinimler : bash >= 4.4, coreutils (split, sha256sum, numfmt); archive
#                  için rar ya da p7zip
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : file-split-1.4.sh <komut> [seçenekler]
#                  Yardım: file-split-1.4.sh help
#
#  Yerine geçtiği scriptler:
#    file-split-1.2.sh, file-split-1.3.sh (önceki sürüm),
#    file-split-1.1.sh (önceki sürüm),
#    file-split-1.0.sh, dosya_bolumle.sh
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="1.4"
readonly SCRIPT_FIRST_DATE="2025-10-06"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='Büyük dosyaları SHA-256 manifestli parçalara bölme, doğrulayarak birleştirme ve kurtarma kayıtlı bölümlü arşiv oluşturma'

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
# file-split - büyük dosyayı doğrulanabilir parçalara bölme, birleştirme,
# kurtarma kayıtlı bölümlü arşiv
#==============================================================================
readonly MANIFEST_EXT="parcalar.sha256"

to_bytes() {  # 100M, 4G, 512K, 1T ya da bayt
    [[ $1 =~ ^([0-9]+)([KMGT]?)$ ]] || return 1
    local n=${BASH_REMATCH[1]} u=${BASH_REMATCH[2]}
    case "$u" in K) n=$(( n * 1024 )) ;; M) n=$(( n * 1024 ** 2 )) ;; G) n=$(( n * 1024 ** 3 )) ;; T) n=$(( n * 1024 ** 4 )) ;; esac
    (( n > 0 )) || return 1
    printf '%s' "$n"
}

# Bu dosyanın parçaları: AD.part ve ardından yalnız rakam. "AD.part001.rar" gibi
# başka programların dosyaları parça sayılmaz.
list_parts() {  # dizin, ad
    local p
    for p in "$1/$2".part[0-9][0-9][0-9]*; do
        if [[ -f $p && ${p##*.part} =~ ^[0-9]+$ ]]; then printf '%s\n' "$p"; fi
    done
}
# Manifestteki her parça yerinde ve toplam boyut doğru mu (özet hesaplamaz).
parts_present() {  # manifest, beklenen toplam bayt
    local dir p sum=0
    dir=$(dirname -- "$1")
    while read -r p; do
        [[ -f $dir/$p ]] || return 1
        sum=$(( sum + $(stat -c %s -- "$dir/$p") ))
    done < <(grep -v '^#' "$1" | sed 's/^[0-9a-f]\{64\}  //')
    (( sum == $2 ))
}
free_bytes() { df --output=avail -B1 -- "$1" 2>/dev/null | tail -n1 | tr -d ' ' || printf 0; }

#------------------------------------------------------------------------------
# split
#------------------------------------------------------------------------------
cmd_split() {
    local file="" size="" dest="" bytes base man sig total parts p width tmpd old mt
    while (( $# )); do
        case "$1" in
            --size) optval "$@"; size=$2; shift 2 ;;
            --dest) optval "$@"; dest=$2; shift 2 ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) [[ -z $file ]] || die_usage "Tek dosya verin."; file=$1; shift ;;
        esac
    done
    [[ -f $file ]] || die_usage "Bölünecek dosya zorunlu: $SCRIPT_NAME split DOSYA --size 4G"
    bytes=$(to_bytes "${size:-}") || die_usage "--size ör. 100M, 4G olmalı."
    base=$(basename -- "$file")
    if [[ $base == *[$'\n\\']* ]]; then die_usage "Dosya adında satır sonu ya da ters bölü var; önce adını değiştirin."; fi
    dest=${dest:-$(dirname -- "$file")}
    total=$(stat -c %s -- "$file")
    (( total > bytes )) || die_usage "Dosya ($(numfmt --to=iec "$total")) parça boyutundan küçük; bölmeye gerek yok."
    parts=$(( (total + bytes - 1) / bytes ))
    man="$dest/$base.$MANIFEST_EXT"
    sig="# kaynak: $base boyut=$total mtime=$(stat -c %Y -- "$file") parca=$bytes"
    if [[ -f $man ]] && grep -qxF -- "$sig" "$man" && (( ! FORCE )); then
        if parts_present "$man" "$total"; then step_skip "$base zaten aynı ayarlarla bölünmüş ($man)"; return 0; fi
        warn "$base daha önce bölünmüş ama parçalar eksik ya da boyutu yanlış; yeniden bölünüyor."
    fi
    # Parça numarası en az 3 hane; 1000 parçadan fazlaysa hane artar.
    width=$(( parts - 1 )); width=${#width}
    if (( width < 3 )); then width=3; fi
    local avail
    [[ -d $dest ]] || ensure_new_dir "$dest" 0755
    # FAT32 en çok 4 GB eksi 1 baytlık dosya tutar; "4G" bir bayt fazladır.
    if [[ -d $dest && $(stat -f -c %T -- "$dest") == msdos ]] && (( bytes > 4294967295 )); then
        die_usage "$dest FAT32; bir parça 4G olamaz. En çok --size 4095M verin."
    fi
    avail=$(free_bytes "$dest")
    (( avail > total )) || (( DRY_RUN )) || die "$dest üzerinde yeterli boş alan yok ($(numfmt --to=iec "$avail") < $(numfmt --to=iec "$total"))."
    log "$base ($(numfmt --to=iec "$total")) -> $parts parça x $(numfmt --to=iec "$bytes") ($dest)"
    if (( DRY_RUN )); then printf '[DENEME] split -b %s -d -a %s %s %s/%s.part (uygulanmadı)\n' "$bytes" "$width" "$file" "$dest" "$base"; return 0; fi
    # Parçalar önce geçici dizine yazılır; iş yarıda kalırsa eski parçalar bozulmaz.
    tmpd=$(mktemp -d "$dest/.file-split.XXXXXX") || die "Geçici dizin oluşturulamadı: $dest"
    _TMP_PATHS+=("$tmpd")
    split -b "$bytes" -d -a "$width" -- "$file" "$tmpd/$base.part" || die "Dosya bölünemedi; önceki parçalara dokunulmadı."
    {
        printf '%s\n' "$sig"
        printf '# tüm dosya:\n'
        (cd "$(dirname -- "$file")" && sha256sum -- "$base") | sed 's/^/#= /'
        (cd "$tmpd" && for p in "$base".part*; do sha256sum -- "$p"; done)
    } >"$tmpd/manifest"
    mt=$(stat -c 'boyut=%s mtime=%Y' -- "$file")
    if [[ $sig != *" $mt "* ]]; then die "$file bölünürken değişti; parçalar yazılmadı. Dosya sabitken yeniden deneyin."; fi
    while read -r old; do rm -f -- "$old"; done < <(list_parts "$dest" "$base")
    mv -f -- "$tmpd/$base".part* "$dest/"
    mv -f -- "$tmpd/manifest" "$man"
    step_done "$parts parça oluşturuldu; manifest: $man"
    log "Birleştirmek için: $SCRIPT_NAME join $man"
}

#------------------------------------------------------------------------------
# verify / join
#------------------------------------------------------------------------------
man_arg() {
    [[ -f ${1:-} && $1 == *."$MANIFEST_EXT" ]] || die_usage "Manifest dosyası (*.$MANIFEST_EXT) zorunlu."
    printf '%s' "$1"
}

# Manifest başka yerden gelmiş olabilir: yalnız aynı dizindeki parça adları kabul edilir.
check_names() {
    local base
    base=$(basename -- "$1" ".$MANIFEST_EXT")
    if ! grep -v '^#' "$1" | awk -v b="$base.part" '
        { ad = substr($0, 67); no = substr(ad, length(b) + 1)
          if (index(ad, b) != 1 || no !~ /^[0-9]+$/) kotu = 1 } END { exit (NR == 0 || kotu) }'; then
        die "Manifestte parça yok ya da beklenmeyen dosya adı var: $1"
    fi
}

cmd_verify() {
    local man
    man=$(man_arg "${1:-}")
    (( $# == 1 )) || die_usage "verify yalnızca manifest alır."
    check_names "$man"
    if (cd "$(dirname -- "$man")" && grep -v '^#' "$(basename -- "$man")" | sha256sum -c --quiet -); then
        step_done "Tüm parçalar doğru ($(grep -vc '^#' "$man") parça)"
    else
        err "Bozuk ya da eksik parça var."; exit 1
    fi
}

cmd_join() {
    local man="" out="" dir base want got need avail tmp
    while (( $# )); do
        case "$1" in
            --output) optval "$@"; out=$2; shift 2 ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) man=$(man_arg "$1"); shift ;;
        esac
    done
    [[ -n $man ]] || die_usage "Manifest zorunlu: $SCRIPT_NAME join DOSYA.$MANIFEST_EXT [--output DOSYA]"
    dir=$(dirname -- "$man")
    base=$(basename -- "$man" ".$MANIFEST_EXT")
    out=${out:-$dir/$base}
    want=$(sed -n 's/^#= \([0-9a-f]\{64\}\) .*/\1/p' "$man")
    [[ -n $want ]] || die "Manifestte tüm dosya özeti yok."
    if [[ -f $out ]] && (( ! FORCE )); then
        got=$(sha256sum -- "$out" | cut -d' ' -f1)
        if [[ $got == "$want" ]]; then step_skip "$out zaten var ve özeti doğru"; return 0; fi
        die "$out var ve farklı; üzerine yazmak için -f."
    fi
    [[ ! -d $out ]] || die_usage "--output bir dosya adı olmalı, dizin verildi: $out"
    [[ -d $(dirname -- "$out") ]] || die_usage "Hedef dizin yok: $(dirname -- "$out")"
    cmd_verify "$man"
    need=$(sed -n 's/^# kaynak: .* boyut=\([0-9]*\) mtime=.*/\1/p' "$man")
    avail=$(free_bytes "$(dirname -- "$out")")
    if (( ! DRY_RUN && avail <= ${need:-0} )); then
        die "Hedefte yeterli boş alan yok ($(numfmt --to=iec "$avail") < $(numfmt --to=iec "$need"))."
    fi
    if (( DRY_RUN )); then log "[DENEME] Parçalar $out olarak birleştirilecek"; return 0; fi
    local -a list=()
    mapfile -t list < <(grep -v '^#' "$man" | sed 's/^[0-9a-f]\{64\}  //')
    tmp=$(mktemp "$(dirname -- "$out")/.file-split.XXXXXX") || die "Geçici dosya oluşturulamadı."
    _TMP_PATHS+=("$tmp")
    (cd "$dir" && for p in "${list[@]}"; do cat -- "$p"; done) >"$tmp" || die "Parçalar birleştirilemedi."
    chmod "$(printf '%o' $(( 0666 & ~$(umask) )))" "$tmp"
    got=$(sha256sum -- "$tmp" | cut -d' ' -f1)
    if [[ $got != "$want" ]]; then die "Birleşik dosyanın özeti uyuşmuyor."; fi
    mv -f -- "$tmp" "$out"
    step_done "Birleştirildi ve doğrulandı: $out"
}

#------------------------------------------------------------------------------
# archive - bölümlü, kurtarma kayıtlı arşiv (rar ya da 7z)
#------------------------------------------------------------------------------
cmd_archive() {
    local src="" vol="4096M" rr="5%" rr_istendi=0 tool="" out="" sfx=0
    while (( $# )); do
        case "$1" in
            --volume)   optval "$@"; vol=$2; shift 2 ;;
            --recovery) optval "$@"; rr=$2; rr_istendi=1; shift 2 ;;
            --tool)     optval "$@"; tool=$2; shift 2 ;;
            --output)   optval "$@"; out=$2; shift 2 ;;
            --sfx)      sfx=1; shift ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) [[ -z $src ]] || die_usage "Tek kaynak verin."; src=$1; shift ;;
        esac
    done
    [[ -e $src ]] || die_usage "Kaynak dosya/dizin zorunlu."
    [[ $vol =~ ^[0-9]+[kmgKMG]$ ]] || die_usage "--volume ör. 4096M olmalı."
    [[ $rr =~ ^[0-9]{1,2}%$ ]] || die_usage "--recovery ör. 5% olmalı."
    if [[ -z $tool ]]; then if have_cmd rar; then tool=rar; elif have_cmd 7z; then tool=7z; else die "rar ya da 7z (p7zip) gerekli."; fi; fi
    [[ $tool =~ ^(rar|7z)$ ]] || die_usage "--tool rar|7z"
    need_cmd "$tool"
    out=${out:-$(basename -- "$src")}
    if compgen -G "$out.part*.rar" >/dev/null || compgen -G "$out.rar" >/dev/null || compgen -G "$out.7z.001" >/dev/null ||
        compgen -G "$out.part*.sfx" >/dev/null || compgen -G "$out.sfx" >/dev/null || compgen -G "$out.part*.exe" >/dev/null || compgen -G "$out.exe" >/dev/null; then
        (( FORCE )) || { step_skip "Arşiv zaten var: $out.* (yeniden için -f)"; return 0; }
    fi
    # Arşiv önce geçici dizinde üretilir; yarıda kalan iş "zaten var" sanılmaz.
    local odir base work p src_abs
    odir=$(dirname -- "$out"); base=$(basename -- "$out")
    [[ -d $odir ]] || die "Hedef dizin yok: $odir"
    src_abs=$(readlink -f -- "$src")
    if (( DRY_RUN )); then step_done "Arşiv oluşturuldu: $out ($tool, parça $vol)"; return 0; fi
    work=$(mktemp -d "$odir/.file-split.XXXXXX") || die "Geçici dizin oluşturulamadı: $odir"
    _TMP_PATHS+=("$work")
    if [[ $tool == rar ]]; then
        local -a a=(a -m3 -rr"$rr" -v"${vol^^}" -ep1 -idq)
        (( ! sfx )) || a+=(-sfx)
        run rar "${a[@]}" "$work/$base.rar" "$src_abs" || die "rar başarısız; hedefe hiçbir şey yazılmadı."
    else
        (( ! sfx )) || warn "7z bölümlü arşivde --sfx desteklenmez; yok sayıldı."
        if (( rr_istendi )); then warn "7z kurtarma kaydı desteklemez; --recovery yok sayıldı (rar ya da par2 kullanın)."; fi
        run 7z a -bso0 -bsp0 -v"${vol,,}" "$work/$base.7z" "$src_abs" || die "7z başarısız; hedefe hiçbir şey yazılmadı."
    fi
    # -f ile yenilemede eski parçalar silinmez, yedek adına alınır (parça sayısı değişebilir).
    # rar --sfx Linux'ta .sfx, Windows'ta .exe uzantısı verir.
    for p in "$out".part*.rar "$out".part*.sfx "$out".part*.exe "$out.rar" "$out.sfx" "$out.exe" "$out".7z.[0-9][0-9][0-9]*; do
        if [[ ! -e $p || $p == *.eski-* ]]; then continue; fi
        run mv -- "$p" "$p.eski-$(date +%Y%m%d-%H%M%S)"
    done
    for p in "$work"/*; do
        [[ -e $p ]] || die "Arşiv aracı dosya üretmedi."
        if [[ -e $odir/${p##*/} ]]; then die "Hedefte aynı adlı dosya var, üzerine yazılmadı: $odir/${p##*/}"; fi
        run mv -n -- "$p" "$odir/" || die "Taşınamadı: $p"
    done
    step_done "Arşiv oluşturuldu: $out ($tool, parça $vol)"
    find "$(dirname -- "$out")" -maxdepth 1 -name "$(basename -- "$out").*" -printf '  %s  %f\n' 2>/dev/null | sort -k2 || true
}

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    split DOSYA --size 4G [--dest DİZİN]
        Dosyayı DOSYA.part000, part001 ... parçalarına böler ve tüm dosya ile
        her parçanın SHA-256 özetini içeren DOSYA.$MANIFEST_EXT manifestini yazar.
        Kaynak (boyut/tarih) ve parça boyutu değişmediyse, parçalar da
        yerindeyse atlar. Boş alanı önceden denetler. FAT32 diske (çoğu USB
        bellek) en çok 4095M'lik parça yazılabilir.

    join DOSYA.$MANIFEST_EXT [--output DOSYA]
        Parçaları doğrulayıp sırayla birleştirir; sonucu tüm dosya özetiyle
        karşılaştırır. Hedef zaten doğruysa atlar.

    verify DOSYA.$MANIFEST_EXT
        Parçaların bütünlüğünü denetler (aktarım sonrası).

    archive KAYNAK [--volume 4096M] [--recovery 5%] [--tool rar|7z] [--output AD] [--sfx]
        Dosya ya da dizinden bölümlü arşiv oluşturur; rar ile kurtarma kaydı
        (bozuk parçayı onarabilir) ve isteğe bağlı kendiliğinden açılan arşiv.

ÖRNEKLER
    $SCRIPT_NAME split yedek.tar --size 4095M --dest /mnt/usb
    $SCRIPT_NAME verify /mnt/usb/yedek.tar.$MANIFEST_EXT
    $SCRIPT_NAME join /mnt/usb/yedek.tar.$MANIFEST_EXT --output /geri/yedek.tar
    $SCRIPT_NAME archive proje-dizini --volume 700M --recovery 10%
EOF
}

dispatch() {
    local cmd=$1
    shift
    case "$cmd" in
        split|bol)      cmd_split "$@" ;;
        join|birlestir) cmd_join "$@" ;;
        verify|dogrula) cmd_verify "$@" ;;
        archive|arsiv)  cmd_archive "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
