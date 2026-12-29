#!/usr/bin/env bash
#==============================================================================
#  İsim          : ca-trust-manager-2.3.sh
#  Açıklama      : Uzak sunucudan sertifika ya da zinciri çeker; zinciri
#                  PEM/DER/PKCS#7 biçimlerinde ve ayrık CA dosyaları hâlinde
#                  dışa aktarır; sertifikayı (uzaktan ya da dosyadan) işletim
#                  sistemi güven deposuna (RHEL/Debian/SUSE) ve podman/docker
#                  kayıt defteri dizinlerine kurar; vCenter kök CA arşivini
#                  indirip kurar; tarayıcıların NSS veritabanlarına
#                  (Chrome/Chromium/Edge/Brave, Firefox; snap/flatpak dahil, tüm
#                  kullanıcılar) CA ekler, listeler ve kaldırır; bitiş tarihini
#                  Nagios uyumlu denetler; TLS sürüm ve şifre desteğini sınar.
#                  Aynı sertifika zaten kuruluysa hiçbir şey değiştirmez.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2020-11-07
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.3
#  Gereksinimler : bash >= 4.4, openssl, coreutils; isteğe bağlı: ca-
#                  certificates (update-ca-trust / update-ca-certificates), nss-
#                  tools (certutil), curl ve unzip (vcenter), nmap (ciphers)
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : ca-trust-manager-2.3.sh <komut> [seçenekler]
#                  Yardım: ca-trust-manager-2.3.sh help
#
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.3"
readonly SCRIPT_FIRST_DATE="2020-11-07"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='TLS sertifika güven yönetimi: çekme, dışa aktarma, sistem/konteyner/tarayıcı (NSS) güven deposu ve süre denetimi'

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
# ca-trust-manager - komutlar
#
# NOTLAR
#  * openssl s_client'in çıkış kodu güvenilir değildir; başarı, çıktının
#    gerçekten sertifika içermesiyle ölçülür.
#  * Anchor dizinine ASLA "openssl x509 -text" çıktısı yazılmaz (eski
#    scriptlerin hatası); yalnızca saf PEM konur.
#  * Tarayıcılar işletim sistemi güven deposunu değil kendi NSS
#    veritabanlarını okur; 'install' sonrasında 'nss add' ayrıca gerekir.
#  * certutil çoklu sertifikalı PEM'in yalnızca ilkini alır; bundle bölünür.
#==============================================================================
readonly RHEL_ANCHOR_DIR="/etc/pki/ca-trust/source/anchors"
readonly DEB_ANCHOR_DIR="/usr/local/share/ca-certificates"
readonly SUSE_ANCHOR_DIR="/etc/pki/trust/anchors"
readonly CONTAINERS_DIR="/etc/containers/certs.d"
readonly DOCKER_DIR="/etc/docker/certs.d"
readonly DEFAULT_WARN_DAYS=30
readonly CONNECT_TIMEOUT=15

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    fetch <sunucu> [--port N] [--chain] [--out DOSYA]            (al)
        Sertifikayı (--chain ile tüm zinciri) saf PEM olarak çeker.
    export <sunucu> --out-dir DIZIN [--port N]                    (disa-aktar)
        Zinciri dışa aktarır: chain.pem, chain-full.pem (kök dahil),
        chain.p7b, ca-bundle.pem/.crt/.der ve cas/ca-NN.pem.
    install (<sunucu> [--port N] [--chain] | --file PEM --name AD)
            [--system] [--containers] [--docker] [--all]          (kur)
        Sertifikayı güven depolarına kurar (root gerekir):
          --system      $RHEL_ANCHOR_DIR (RHEL), $DEB_ANCHOR_DIR (Debian),
                        $SUSE_ANCHOR_DIR (SUSE) ve güncelleme komutu
          --containers  $CONTAINERS_DIR/<ad>[:port]/ca.crt (podman/buildah)
          --docker      $DOCKER_DIR/<ad>[:port]/ca.crt
          --all         hepsi
        Aynı içerik zaten kuruluysa dosya yazılmaz, güncelleme çalışmaz.
    remove <ad> [--port N] [--system] [--containers] [--docker] [--all]
                                                                  (kaldir)
        Bu araçla kurulmuş sertifikayı güven depolarından kaldırır.
    vcenter <sunucu> [--install] [--out-dir DIZIN]                (vcenter)
        vCenter kök CA arşivini (/certs/download.zip) indirir; --install ile
        sistem güven deposuna kurar.
    check <sunucu> [--port N] [--warn-days N]                     (kontrol)
        Geçerlilik tarihleri ve kalan gün. Çıkış: 0 uygun, 1 eşik altında,
        2 süresi dolmuş/erişilemiyor (Nagios uyumlu). Vars. eşik $DEFAULT_WARN_DAYS gün.
    ciphers <sunucu> [--port N]                                   (sifreler)
        Kabul edilen TLS sürümleri; nmap varsa şifre listesi ve zayıflık notu.
    list                                                          (listele)
        Kurulu özel anchor'lar ve konteyner sertifika dizinleri.
    nss add --file PEM [--nick AD] [--user K | --all-users]
    nss list [--user K | --all-users]
    nss remove --nick AD [--user K | --all-users]                 (tarayici)
        Tarayıcı NSS veritabanlarını yönetir (tarayıcıyı yeniden başlatın).

ÖRNEKLER
    $SCRIPT_NAME fetch nexus.local.lab --chain --out /tmp/nexus.pem
    $SCRIPT_NAME export idm01.lab.ornek --out-dir /root/ssl-trust-out/idm01
    sudo $SCRIPT_NAME install satellite.ornek.lab --all
    sudo $SCRIPT_NAME install registry.ornek.lab --port 5000 --containers --docker
    sudo $SCRIPT_NAME install --file /tmp/kok-ca.pem --name kurum-kok --system
    sudo $SCRIPT_NAME vcenter vcsa01.ornek.local --install
    $SCRIPT_NAME check ornek.com --warn-days 45
    sudo $SCRIPT_NAME nss add --file /tmp/kok-ca.pem --all-users

NAGIOS / CRON
    0 7 * * * $SCRIPT_NAME -q check ornek.com --warn-days 30 || mail -s "SSL uyarısı" root
EOF
}

#------------------------------------------------------------------------------
# Yardımcılar
#------------------------------------------------------------------------------
fqdn_ok() {
    local h=${1:-}
    [[ -n $h && $h != *[[:space:]]* && $h != */* && $h != *..* && $h =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]
}
validate_host() { fqdn_ok "${1:-}" || die_usage "Geçersiz sunucu adı: '${1:-}'"; }
validate_port() { is_port "${1:-}" || die_usage "Geçersiz port: '${1:-}' (1-65535)"; }

os_field() {
    [[ -r /etc/os-release ]] || return 0
    awk -F= -v k="$1" '$1 == k { gsub(/"/, "", $2); print $2; exit }' /etc/os-release
}
detect_family() {
    case " $(os_field ID) $(os_field ID_LIKE) " in
        *" rhel "*|*" fedora "*|*" centos "*) printf rhel ;;
        *" debian "*|*" ubuntu "*)            printf debian ;;
        *" suse "*|*" opensuse "*|*" sles "*) printf suse ;;
        *) printf bilinmiyor ;;
    esac
}
anchor_dir_for() {
    case "$(detect_family)" in
        rhel) printf '%s' "$RHEL_ANCHOR_DIR" ;; debian) printf '%s' "$DEB_ANCHOR_DIR" ;;
        suse) printf '%s' "$SUSE_ANCHOR_DIR" ;; *) printf '' ;;
    esac
}
update_cmd_for() {
    case "$(detect_family)" in
        rhel) printf 'update-ca-trust extract' ;; debian|suse) printf 'update-ca-certificates' ;; *) printf '' ;;
    esac
}

verify_pem() { openssl x509 -noout -in "$1" >/dev/null 2>&1; }

# get_cert <sunucu> <port> <leaf|chain> <çıktı>
get_cert() {
    local host=$1 port=$2 mode=$3 out=$4 raw
    local -a args=(openssl s_client -connect "$host:$port" -servername "$host")
    mktemp_tracked raw
    if [[ $mode == chain ]]; then args+=(-showcerts); fi
    timeout "$CONNECT_TIMEOUT" "${args[@]}" </dev/null >"$raw" 2>/dev/null || true
    if ! grep -q 'BEGIN CERTIFICATE' "$raw"; then
        err "Sunucudan sertifika alınamadı: $host:$port (bağlantı yok, TLS değil ya da ${CONNECT_TIMEOUT} sn zaman aşımı)"
        return 1
    fi
    if [[ $mode == chain ]]; then
        sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$raw" >"$out"
    else
        awk '/-----BEGIN CERTIFICATE-----/ { f = 1 } f { print } /-----END CERTIFICATE-----/ { exit }' "$raw" >"$out"
    fi
    verify_pem "$out" || { err "Alınan veri geçerli bir sertifika değil: $host:$port"; return 1; }
}

cert_oneline() {
    local s e
    s="$(openssl x509 -noout -subject -in "$1" 2>/dev/null)" || s="subject=?"
    e="$(openssl x509 -noout -enddate -in "$1" 2>/dev/null)" || e="notAfter=?"
    printf '%s | %s' "${s#subject=}" "${e#notAfter=}"
}
cert_fp() { openssl x509 -noout -fingerprint -sha256 -in "$1" 2>/dev/null | cut -d= -f2 | tr -d ': ' | tr '[:lower:]' '[:upper:]'; }

SPLIT_DIR="" SPLIT_COUNT=0
split_bundle() {
    local src=$1 n=0 line out=""
    mktemp_tracked SPLIT_DIR dir
    while IFS= read -r line || [[ -n $line ]]; do
        if [[ $line == *"BEGIN CERTIFICATE"* ]]; then n=$((n + 1)); out="$(printf '%s/ca-%02d.pem' "$SPLIT_DIR" "$n")"; : >"$out"; fi
        if [[ -n $out ]]; then printf '%s\n' "$line" >>"$out"; fi
        if [[ $line == *"END CERTIFICATE"* ]]; then out=""; fi
    done <"$src"
    (( n )) || die_usage "Dosyada sertifika yok (BEGIN CERTIFICATE): $src"
    SPLIT_COUNT=$n
}

is_self_signed() { [[ "$(openssl x509 -noout -subject -nameopt RFC2253 -in "$1" 2>/dev/null | sed 's/^subject=//')" == "$(openssl x509 -noout -issuer -nameopt RFC2253 -in "$1" 2>/dev/null | sed 's/^issuer=//')" ]]; }
is_ca_cert() { openssl x509 -noout -text -in "$1" 2>/dev/null | grep -q 'CA:TRUE'; }

readonly -a HASH_DIRS=(/etc/pki/ca-trust/extracted/pem/directory-hash /etc/ssl/certs /etc/pki/tls/certs /var/lib/ca-certificates/pem)

# Zincirin kökünü sistem güven deposunda arar:
#  1) son sertifikanın düzenleyicisi (normal durum)
#  2) son sertifikanın kendinden imzalı eşi (çapraz imzalı kök sunulmuşsa;
#     düzenleyici artık güvenilir değilse depoda bu sürüm bulunur)
find_issuer_in_system() {
    local cert=$1 h d f subj
    h="$(openssl x509 -noout -issuer_hash -in "$cert" 2>/dev/null)" || return 1
    for d in "${HASH_DIRS[@]}"; do
        for f in "$d/$h".[0-9]; do
            [[ -f $f ]] || continue
            if openssl verify -partial_chain -CAfile "$f" "$cert" >/dev/null 2>&1; then printf '%s' "$f"; return 0; fi
        done
    done
    h="$(openssl x509 -noout -subject_hash -in "$cert" 2>/dev/null)" || return 1
    subj="$(openssl x509 -noout -subject -nameopt RFC2253 -in "$cert" 2>/dev/null)"
    for d in "${HASH_DIRS[@]}"; do
        for f in "$d/$h".[0-9]; do
            [[ -f $f ]] || continue
            if is_self_signed "$f" && [[ "$(openssl x509 -noout -subject -nameopt RFC2253 -in "$f" 2>/dev/null)" == "$subj" ]]; then
                printf '%s' "$f"; return 0
            fi
        done
    done
    return 1
}

# targets <ad> <port> <system> <containers> <docker>: hedef dosya yollarını yazar
install_targets() {
    local name=$1 port=$2 sys=$3 cont=$4 dock=$5 adir
    if (( sys )); then
        adir="$(anchor_dir_for)"
        [[ -n $adir ]] || die "Bu dağıtım için sistem güven deposu bilinmiyor (ID=$(os_field ID))."
        printf 'system\t%s/%s.crt\n' "$adir" "$name"
    fi
    if (( cont )); then
        printf 'containers\t%s/%s:%s/ca.crt\n' "$CONTAINERS_DIR" "$name" "$port"
        if [[ $port == 443 ]]; then printf 'containers\t%s/%s/ca.crt\n' "$CONTAINERS_DIR" "$name"; fi
    fi
    if (( dock )); then
        printf 'docker\t%s/%s:%s/ca.crt\n' "$DOCKER_DIR" "$name" "$port"
        if [[ $port == 443 ]]; then printf 'docker\t%s/%s/ca.crt\n' "$DOCKER_DIR" "$name"; fi
    fi
}

#------------------------------------------------------------------------------
# fetch / export
#------------------------------------------------------------------------------
cmd_fetch() {
    local host=${1:-} port=443 mode=leaf out="" pem
    if ! { [[ -n $host && $host != -* ]]; }; then die_usage "Sunucu adı gerekli. Örnek: $SCRIPT_NAME fetch nexus.local.lab"; fi
    shift
    while (( $# )); do
        case "$1" in
            --port)   optval "$@"; port=$2; shift 2 ;;
            --chain)  mode=chain; shift ;;
            --leaf)   mode=leaf; shift ;;
            -o|--out) optval "$@"; out=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    validate_host "$host"; validate_port "$port"
    need_cmd_ro openssl timeout
    mktemp_tracked pem
    get_cert "$host" "$port" "$mode" "$pem" || exit 1
    if [[ -z $out ]]; then cat "$pem"; return 0; fi
    install_if_changed "$pem" "$out" 0644
    log "$(cert_oneline "$pem")"
}

cmd_export() {
    local host=${1:-} port=443 outdir="" chain i n=0 iss f
    if ! { [[ -n $host && $host != -* ]]; }; then die_usage "Sunucu adı gerekli."; fi
    shift
    while (( $# )); do
        case "$1" in
            --port)    optval "$@"; port=$2; shift 2 ;;
            --out-dir) optval "$@"; outdir=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    validate_host "$host"; validate_port "$port"
    [[ -n $outdir ]] || die_usage "--out-dir gerekli."
    need_cmd_ro openssl timeout
    mktemp_tracked chain
    get_cert "$host" "$port" chain "$chain" || exit 1
    split_bundle "$chain"
    local cas full bundle
    mktemp_tracked cas dir; mktemp_tracked full; mktemp_tracked bundle
    cp -- "$chain" "$full"
    : >"$bundle"
    for (( i = 1; i <= SPLIT_COUNT; i++ )); do
        f="$(printf '%s/ca-%02d.pem' "$SPLIT_DIR" "$i")"
        if (( i == 1 )) && ! is_ca_cert "$f"; then continue; fi
        n=$((n + 1))
        cp -- "$f" "$(printf '%s/ca-%02d.pem' "$cas" "$n")"
        cat -- "$f" >>"$bundle"
    done
    f="$(printf '%s/ca-%02d.pem' "$SPLIT_DIR" "$SPLIT_COUNT")"
    if ! is_self_signed "$f"; then
        if iss="$(find_issuer_in_system "$f")"; then
            openssl x509 -in "$iss" >>"$full"
            openssl x509 -in "$iss" >>"$bundle"
            n=$((n + 1)); openssl x509 -in "$iss" -out "$(printf '%s/ca-%02d.pem' "$cas" "$n")"
            log "Kök CA sistem deposundan eklendi: $(openssl x509 -noout -subject -in "$iss" | sed 's/^subject=//')"
        else
            warn "Zincirin kök CA'sı sunucuda yok ve sistem deposunda bulunamadı; chain-full kök içermiyor."
        fi
    fi
    (( n > 0 )) || warn "Sunucu yalnızca kendi sertifikasını sunuyor (CA yok); ca-bundle boş kalacak."
    ensure_new_dir "$outdir" 0755
    ensure_dir "$outdir/cas" 0755
    install_if_changed "$chain" "$outdir/chain.pem" 0644
    install_if_changed "$full" "$outdir/chain-full.pem" 0644
    if [[ -s $bundle ]]; then
        local p7 der
        mktemp_tracked p7; mktemp_tracked der
        openssl crl2pkcs7 -nocrl -certfile "$full" -out "$p7" 2>/dev/null || die "PKCS#7 üretilemedi."
        install_if_changed "$p7" "$outdir/chain.p7b" 0644
        install_if_changed "$bundle" "$outdir/ca-bundle.pem" 0644
        install_if_changed "$bundle" "$outdir/ca-bundle.crt" 0644
        openssl x509 -in "$bundle" -outform DER -out "$der" 2>/dev/null || die "DER dönüşümü başarısız."
        install_if_changed "$der" "$outdir/ca-bundle.der" 0644
        for f in "$cas"/ca-*.pem; do if [[ -f $f ]]; then install_if_changed "$f" "$outdir/cas/${f##*/}" 0644; fi; done
    fi
    log "Dışa aktarıldı: $outdir (CA sayısı: $n; DER yalnızca ilk CA'yı içerir)"
}

#------------------------------------------------------------------------------
# install / remove
#------------------------------------------------------------------------------
# PEM dosyasındaki sertifikalardan en az biri CA mı?
has_ca_cert() {
    local i
    split_bundle "$1"
    for (( i = 1; i <= SPLIT_COUNT; i++ )); do
        if is_ca_cert "$(printf '%s/ca-%02d.pem' "$SPLIT_DIR" "$i")"; then return 0; fi
    done
    return 1
}

# Dosyadaki bütün CA'lara sistem deposuna göre güveniliyor mu?
sys_trusted() {
    local i f
    split_bundle "$1"
    for (( i = 1; i <= SPLIT_COUNT; i++ )); do
        f=$(printf '%s/ca-%02d.pem' "$SPLIT_DIR" "$i")
        is_ca_cert "$f" || continue
        openssl verify -partial_chain "$f" >/dev/null 2>&1 || return 1
    done
}

cmd_install() {
    local host="" file="" name="" port=443 sys=0 cont=0 dock=0 mode=leaf pem kind dst updneeded=0 upd
    if [[ ${1:-} != -* && -n ${1:-} ]]; then host=$1; shift; fi
    while (( $# )); do
        case "$1" in
            --port)       optval "$@"; port=$2; shift 2 ;;
            --file)       optval "$@"; file=$2; shift 2 ;;
            --name)       optval "$@"; name=$2; shift 2 ;;
            --system)     sys=1; shift ;;
            --containers) cont=1; shift ;;
            --docker)     dock=1; shift ;;
            --all)        sys=1; cont=1; dock=1; shift ;;
            --chain)      mode=chain; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if [[ -n $host && -n $file ]]; then die_usage "Sunucu adı ile --file birlikte kullanılamaz."; fi
    if [[ -z $host && -z $file ]]; then die_usage "Sunucu adı ya da --file gerekli."; fi
    if [[ -n $file ]]; then
        [[ -n $name ]] || die_usage "--file ile --name gerekli."
        fqdn_ok "$name" || die_usage "Geçersiz ad: $name"
        [[ -r $file ]] || die_usage "Dosya okunamıyor: $file"
        verify_pem "$file" || die_usage "Geçerli bir PEM sertifikası değil: $file"
    else
        validate_host "$host"; name=$host
    fi
    validate_port "$port"
    (( sys || cont || dock )) || die_usage "--system, --containers, --docker ya da --all gerekli."
    need_cmd_ro openssl
    require_root "install"
    mktemp_tracked pem
    if [[ -n $file ]]; then
        sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$file" >"$pem"
    else
        need_cmd_ro timeout
        get_cert "$host" "$port" "$mode" "$pem" || exit 1
    fi
    log "Sertifika: $(cert_oneline "$pem")"
    if (( sys && ! FORCE )) && ! has_ca_cert "$pem"; then
        die "Bu bir CA sertifikası değil (CA:TRUE yok); sistem deposuna konsa da güven sağlamaz. İmzalayan CA'yı --file ile verin ya da --chain deneyin; yalnız kapsayıcılar için --containers/--docker yeterlidir."
    fi
    while IFS=$'\t' read -r kind dst; do
        CHANGED=0
        install_if_changed "$pem" "$dst" 0644 root:root
        if [[ $kind == system ]] && (( CHANGED )); then updneeded=1; fi
    done < <(install_targets "$name" "$port" "$sys" "$cont" "$dock")
    if (( sys )); then
        upd="$(update_cmd_for)"
        # Önceki çalıştırmada dosya konup güncelleme başarısız olduysa burada tamamlanır.
        if (( updneeded || FORCE )) || ! sys_trusted "$pem"; then
            need_cmd "${upd%% *}"
            # shellcheck disable=SC2086  # komut ve argümanı bilinçli olarak bölünür
            run $upd || die "$upd başarısız."
            if (( ! DRY_RUN && ! FORCE )) && ! sys_trusted "$pem"; then die "$upd çalıştı ama sertifikaya güven oluşmadı (openssl verify başarısız)."; fi
            step_done "Sistem güven deposu güncellendi"
        else
            step_skip "Sistem güven deposu değişmedi; $upd çalıştırılmadı"
        fi
    fi
    log "Tarayıcılar için ayrıca: $SCRIPT_NAME nss add --file <pem>"
}

cmd_remove() {
    local name=${1:-} port=443 sys=0 cont=0 dock=0 kind dst any=0 upd d
    if ! { [[ -n $name && $name != -* ]]; }; then die_usage "Ad gerekli."; fi
    shift
    while (( $# )); do
        case "$1" in
            --port)       optval "$@"; port=$2; shift 2 ;;
            --system)     sys=1; shift ;;
            --containers) cont=1; shift ;;
            --docker)     dock=1; shift ;;
            --all)        sys=1; cont=1; dock=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    fqdn_ok "$name" || die_usage "Geçersiz ad: $name"
    validate_port "$port"
    (( sys || cont || dock )) || die_usage "--system, --containers, --docker ya da --all gerekli."
    require_root "remove"
    confirm "'$name' sertifikası seçilen güven depolarından kaldırılsın mı?"
    local sysremoved=0
    while IFS=$'\t' read -r kind dst; do
        if [[ -e $dst ]]; then
            backup_file "$dst"; run rm -f -- "$dst"; step_done "Kaldırıldı: $dst"; any=1
            if [[ $kind == system ]]; then sysremoved=1; fi
            d="$(dirname -- "$dst")"
            if [[ $kind != system && -d $d ]] && [[ -z $(find "$d" -mindepth 1 -maxdepth 1 ! -name '*.yedek-*' -print -quit) ]]; then dbg "$d boş kaldı"; fi
        else
            step_skip "Zaten yok: $dst"
        fi
    done < <(install_targets "$name" "$port" "$sys" "$cont" "$dock")
    if (( sysremoved )); then
        upd="$(update_cmd_for)"
        # Debian, --fresh verilmezse silinen sertifikanın /etc/ssl/certs içindeki bağını bırakır.
        if [[ $(detect_family) == debian ]]; then upd+=" --fresh"; fi
        # shellcheck disable=SC2086
        run $upd || die "$upd başarısız."
        step_done "Sistem güven deposu güncellendi"
    fi
    (( any )) || log "Kaldırılacak bir şey yoktu."
}

#------------------------------------------------------------------------------
# vcenter
#------------------------------------------------------------------------------
cmd_vcenter() {
    local host=${1:-} inst=0 outdir="" zip dir f n=0 upd adir changed=0
    if ! { [[ -n $host && $host != -* ]]; }; then die_usage "vCenter sunucu adı gerekli."; fi
    shift
    while (( $# )); do
        case "$1" in
            --install) inst=1; shift ;;
            --out-dir) optval "$@"; outdir=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    validate_host "$host"
    (( inst )) || [[ -n $outdir ]] || die_usage "--install ya da --out-dir gerekli."
    need_cmd_ro curl unzip openssl
    if (( inst )); then require_root "vcenter --install"; fi
    mktemp_tracked zip; mktemp_tracked dir dir
    # İlk erişimde vCenter kök CA'sı henüz güvenilir değildir; indirilen CA'lar
    # aşağıda sertifika olarak doğrulanır ve parmak izleri gösterilir.
    curl -fsSk --max-time 60 -o "$zip" "https://$host/certs/download.zip" || die "İndirilemedi: https://$host/certs/download.zip"
    unzip -q -o "$zip" -d "$dir" || die "Arşiv açılamadı."
    if (( inst )); then adir="$(anchor_dir_for)"; [[ -n $adir ]] || die "Bu dağıtımda güven deposu bilinmiyor."; fi
    if [[ -n $outdir ]]; then ensure_new_dir "$outdir" 0755; fi
    while IFS= read -r -d '' f; do
        verify_pem "$f" || continue
        is_ca_cert "$f" || continue
        n=$((n + 1))
        log "CA: $(cert_oneline "$f") | SHA256 $(cert_fp "$f")"
        if [[ -n $outdir ]]; then install_if_changed "$f" "$outdir/$host-ca-$n.crt" 0644; fi
        if (( inst )); then
            CHANGED=0
            install_if_changed "$f" "$adir/$host-vcenter-ca-$n.crt" 0644 root:root
            if (( CHANGED )) || ! sys_trusted "$f"; then changed=1; fi
        fi
    done < <(find "$dir" -path '*/lin/*' -type f -print0 2>/dev/null)
    (( n )) || die "Arşivde Linux CA sertifikası (certs/lin/*.0) bulunamadı."
    if (( inst )); then
        upd="$(update_cmd_for)"
        if (( changed || FORCE )); then
            # shellcheck disable=SC2086
            run $upd || die "$upd başarısız."
            step_done "Sistem güven deposu güncellendi"
        else
            step_skip "vCenter CA'ları zaten kurulu"
        fi
    fi
}

#------------------------------------------------------------------------------
# check / ciphers / list
#------------------------------------------------------------------------------
cmd_check() {
    local host=${1:-} port=443 warn_days=$DEFAULT_WARN_DAYS pem nb na na_epoch days kalan
    if ! { [[ -n $host && $host != -* ]]; }; then die_usage "Sunucu adı gerekli."; fi
    shift
    while (( $# )); do
        case "$1" in
            --port)      optval "$@"; port=$2; shift 2 ;;
            --warn-days) optval "$@"; warn_days=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    validate_host "$host"; validate_port "$port"
    if ! is_uint "$warn_days" || (( 10#$warn_days < 1 )); then die_usage "--warn-days pozitif tam sayı olmalı."; fi
    need_cmd_ro openssl timeout
    mktemp_tracked pem
    get_cert "$host" "$port" leaf "$pem" || exit 2
    nb="$(openssl x509 -noout -startdate -in "$pem" | sed 's/^notBefore=//')"
    na="$(openssl x509 -noout -enddate -in "$pem" | sed 's/^notAfter=//')"
    na_epoch="$(date -d "$na" +%s 2>/dev/null)" || { err "Bitiş tarihi çözümlenemedi: '$na'"; exit 2; }
    # Bölme sıfıra yuvarlar; süresi son 24 saatte dolan sertifika saniye farkından anlaşılır.
    kalan=$(( na_epoch - $(date +%s) ))
    days=$(( kalan / 86400 ))
    printf '  %s %s\n  %s %s  ->  %s\n  %s %s gün\n' "$(pad Sunucu 12)" "$host:$port" "$(pad Geçerlilik 12)" "$nb" "$na" "$(pad Kalan 12)" "$days"
    if (( kalan <= 0 )); then err "Sertifikanın süresi DOLMUŞ (${days#-} gün önce)."; exit 2; fi
    if (( days < 10#$warn_days )); then warn "Sertifika $days gün içinde dolacak (eşik $warn_days)."; exit 1; fi
    log "Sertifika geçerli."
}

cmd_ciphers() {
    local host=${1:-} port=443 proto out res
    if ! { [[ -n $host && $host != -* ]]; }; then die_usage "Sunucu adı gerekli."; fi
    shift
    while (( $# )); do
        case "$1" in
            --port) optval "$@"; port=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    validate_host "$host"; validate_port "$port"
    need_cmd_ro openssl timeout
    tcp_open "$host" "$port" || die "$host:$port erişilemiyor."
    section "TLS sürümleri ($host:$port)"
    for proto in tls1 tls1_1 tls1_2 tls1_3; do
        out="$(timeout 8 openssl s_client -connect "$host:$port" -servername "$host" "-$proto" -cipher 'DEFAULT:@SECLEVEL=0' </dev/null 2>&1)" || true
        if grep -qE 'Cipher is [A-Z0-9]|Cipher +: [A-Z0-9]' <<<"$out" && ! grep -q 'Cipher is (NONE)' <<<"$out"; then res="AÇIK"; else res="kapalı"; fi
        printf '  %s %s\n' "$(pad "$proto" 8)" "$res"
        if [[ $res == AÇIK && ( $proto == tls1 || $proto == tls1_1 ) ]]; then warn "$proto kabul ediliyor; eskimiş protokol kapatılmalı."; fi
    done
    if have_cmd nmap; then
        section "Şifre listesi (nmap ssl-enum-ciphers)"
        nmap --script +ssl-enum-ciphers -p "$port" "$host" 2>/dev/null | grep -E 'TLSv|SSLv|weak|least strength|TLS_' || true
    else
        log "Şifre listesi için nmap kurun (nmap --script ssl-enum-ciphers)."
    fi
}

cmd_list() {
    local adir f d n=0
    (( $# == 0 )) || die_usage "list seçenek almaz: $1"
    adir="$(anchor_dir_for)"
    section "Sistem güven deposundaki özel sertifikalar (${adir:-bilinmiyor})"
    if [[ -n $adir && -d $adir ]]; then
        for f in "$adir"/*.crt "$adir"/*.pem; do
            [[ -f $f ]] || continue
            printf '  %s%s%s\n      %s\n' "$C_GRN" "${f##*/}" "$C_RESET" "$(cert_oneline "$f")"; n=$((n + 1))
        done
    fi
    (( n )) || printf '  (özel sertifika yok)\n'
    for d in "$CONTAINERS_DIR" "$DOCKER_DIR"; do
        section "Konteyner sertifika dizinleri ($d)"
        n=0
        if [[ -d $d ]]; then
            for f in "$d"/*/ca.crt; do
                [[ -f $f ]] || continue
                printf '  %s\n      %s\n' "$(basename -- "$(dirname -- "$f")")" "$(cert_oneline "$f")"; n=$((n + 1))
            done
        fi
        (( n )) || printf '  (kayıt yok)\n'
    done
}

#------------------------------------------------------------------------------
# nss
#------------------------------------------------------------------------------
require_certutil() {
    if have_cmd certutil; then return 0; fi
    case "$(detect_family)" in
        rhel)   die "certutil yok. Kurulum: sudo dnf install -y nss-tools" ;;
        debian) die "certutil yok. Kurulum: sudo apt-get install -y libnss3-tools" ;;
        suse)   die "certutil yok. Kurulum: sudo zypper install mozilla-nss-tools" ;;
        *)      die "certutil yok (nss-tools / libnss3-tools kurun)." ;;
    esac
}

# Hedef kullanıcının kimliğiyle çalıştırır; root olarak yazılsa dosyalar root'a geçer.
as_user() {
    local u=$1
    shift
    if [[ $u == "$(id -un)" ]]; then "$@"; else runuser -u "$u" -- "$@"; fi
}

nss_databases() {
    local home=$1 db base
    [[ -d $home ]] || return 0
    for db in "$home/.pki/nssdb" "$home/snap/chromium/current/.pki/nssdb" "$home/.var/app/com.google.Chrome/.pki/nssdb" \
              "$home/.var/app/com.microsoft.Edge/.pki/nssdb" "$home/.var/app/org.chromium.Chromium/.pki/nssdb" \
              "$home/.var/app/com.brave.Browser/.pki/nssdb"; do
        if [[ -f $db/cert9.db ]]; then printf 'sql:%s\n' "$db"; fi
    done
    for base in "$home/.mozilla/firefox" "$home/snap/firefox/common/.mozilla/firefox" "$home/.var/app/org.mozilla.firefox/.mozilla/firefox"; do
        [[ -d $base ]] || continue
        while IFS= read -r -d '' db; do
            if [[ $db == *cert9.db ]]; then printf 'sql:%s\n' "${db%/cert9.db}"; else printf 'dbm:%s\n' "${db%/cert8.db}"; fi
        done < <(find "$base" -maxdepth 2 -type f \( -name cert9.db -o -name cert8.db \) -print0 2>/dev/null)
    done
}

nss_targets() {
    local mode=$1 who=$2 d owner uid home
    case "$mode" in
        user)
            home="$(getent passwd "$who" | cut -d: -f6)" || home=""
            [[ -n $home ]] || die_usage "Kullanıcı bulunamadı: '$who'"
            printf '%s %s\n' "$who" "$home" ;;
        all)
            for d in /root /home/*; do
                [[ -d $d ]] || continue
                owner="$(stat -c %U "$d" 2>/dev/null)" || continue
                uid="$(id -u "$owner" 2>/dev/null)" || continue
                if [[ $d == /root ]] || (( uid >= 1000 )); then printf '%s %s\n' "$owner" "$d"; fi
            done ;;
        *) printf '%s %s\n' "$(id -un)" "$HOME" ;;
    esac
}

nss_nick_fp() {
    as_user "$1" certutil -L -d "$2" -n "$3" -a 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null |
        cut -d= -f2 | tr -d ': ' | tr '[:lower:]' '[:upper:]' || true
}

cmd_nss() {
    local sub=${1:-} file="" nick="" who="" mode=self u home db line i pem alias fp cur cerr trust found=0 added=0 removed=0 bad=0
    [[ -n $sub ]] || die_usage "nss alt komutu gerekli: add | list | remove"
    shift
    while (( $# )); do
        case "$1" in
            --file)      optval "$@"; file=$2; shift 2 ;;
            --nick)      optval "$@"; nick=$2; shift 2 ;;
            --user)      optval "$@"; who=$2; mode=user; shift 2 ;;
            --all-users) mode=all; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if [[ $mode == all || ( $mode == user && $who != "$(id -un)" ) ]] && (( EUID != 0 )) && (( ! DRY_RUN )); then
        die_usage "--all-users ve başka bir --user için root gerekir: sudo $SCRIPT_NAME nss $sub ..."
    fi
    case "$sub" in
        list|listele)
            require_certutil
            while read -r u home; do
                while IFS= read -r db; do
                    found=1
                    printf '%s%s%s  (%s)\n' "$C_BOLD" "${db#*:}" "$C_RESET" "$u"
                    as_user "$u" certutil -L -d "$db" 2>/dev/null | awk 'NR > 3 && NF { print "    " $0 }' || true
                done < <(nss_databases "$home")
            done < <(nss_targets "$mode" "$who")
            (( found )) || log "NSS veritabanı bulunamadı (tarayıcı profili yok olabilir)."
            ;;
        add|ekle)
            if ! { [[ -n $file && -r $file ]]; }; then die_usage "--file okunabilir bir PEM dosyası olmalı."; fi
            verify_pem "$file" || die_usage "Geçerli bir PEM sertifikası değil: $file"
            require_certutil
            split_bundle "$file"
            if [[ -z $nick ]]; then
                nick="$(openssl x509 -noout -subject -nameopt multiline -in "$SPLIT_DIR/ca-01.pem" 2>/dev/null | awk -F'= ' '/commonName/ { print $2; exit }')" || nick=""
                [[ -n $nick ]] || nick="$(basename -- "$file" | sed 's/\.[^.]*$//')"
                log "Takma ad: '$nick'"
            fi
            [[ $nick != *$'\n'* ]] || die_usage "Takma ad satır sonu içeremez."
            while read -r u home; do
                while IFS= read -r db; do
                    for (( i = 1; i <= SPLIT_COUNT; i++ )); do
                        pem="$(printf '%s/ca-%02d.pem' "$SPLIT_DIR" "$i")"
                        alias=$nick
                        if (( SPLIT_COUNT > 1 )); then alias="$nick-$i"; fi
                        fp="$(cert_fp "$pem")"
                        cur="$(nss_nick_fp "$u" "$db" "$alias")"
                        # Sertifika aynı olsa da güven bayrağı (CT,,) yoksa tarayıcı güvenmez.
                        trust=$(as_user "$u" certutil -L -d "$db" 2>/dev/null | awk -v n="$alias" '{ t = $NF; sub(/ +[^ ]+ *$/, ""); if ($0 == n) { print t; exit } }') || trust=""
                        if [[ $cur == "$fp" && $trust == CT,* ]] && (( ! FORCE )); then step_skip "${db#*:}: '$alias' zaten güncel ($u)"; added=1; continue; fi
                        if (( DRY_RUN )); then printf '[DENEME] certutil -A -d %s -n %s -t CT,, (%s) (uygulanmadı)\n' "$db" "$alias" "$u"; added=1; continue; fi
                        # Sertifika standart girdiden verilir: kullanıcı, root'un geçici dizinini okuyamaz.
                        # Eski kayıt silinmeden önce saklanır; yenisi eklenemezse geri konur.
                        eski=""
                        if [[ -n $cur ]]; then
                            eski=$(as_user "$u" certutil -L -a -d "$db" -n "$alias" 2>/dev/null) || eski=""
                            as_user "$u" certutil -D -d "$db" -n "$alias" >/dev/null 2>&1 || true
                        fi
                        if cerr="$(as_user "$u" certutil -A -a -d "$db" -n "$alias" -t "CT,," <"$pem" 2>&1)"; then
                            added=1
                            if [[ -z "$(nss_nick_fp "$u" "$db" "$alias")" ]]; then
                                warn "'$alias' adı uygulanmadı: sertifika bu veritabanında başka bir adla zaten kayıtlı (NSS içeriğe göre saklar)."
                            else
                                step_done "${db#*:}: '$alias' eklendi ($u)"
                            fi
                        elif [[ $cerr == *LEGACY_DATABASE* ]]; then
                            warn "Atlandı (eski dbm biçimi): ${db#*:}"; break
                        else
                            if [[ -n $eski ]]; then as_user "$u" certutil -A -a -d "$db" -n "$alias" -t "${trust:-CT,,}" <<<"$eski" >/dev/null 2>&1 || warn "Eski '$alias' kaydı geri konamadı: ${db#*:}"; fi
                            warn "certutil ekleme başarısız: ${db#*:} ($alias): $(awk 'NR == 1' <<<"$cerr")"; bad=1
                        fi
                    done
                done < <(nss_databases "$home")
            done < <(nss_targets "$mode" "$who")
            if (( added )); then log "Açık tarayıcıları yeniden başlatın."
            elif (( ! bad )); then die "Güncellenecek NSS veritabanı bulunamadı (tarayıcıyı bir kez açıp yeniden deneyin)."; fi
            (( bad == 0 )) || exit 1
            ;;
        remove|sil|kaldir)
            [[ -n $nick ]] || die_usage "--nick gerekli (görmek için: $SCRIPT_NAME nss list)."
            require_certutil
            while read -r u home; do
                while IFS= read -r db; do
                    if as_user "$u" certutil -L -d "$db" -n "$nick" >/dev/null 2>&1; then
                        if (( DRY_RUN )); then printf '[DENEME] certutil -D -d %s -n %s (%s) (uygulanmadı)\n' "$db" "$nick" "$u"
                        elif as_user "$u" certutil -D -d "$db" -n "$nick" >/dev/null 2>&1; then step_done "Silindi: ${db#*:} ($u)"
                        else warn "Silinemedi: ${db#*:} ($u)"; bad=1; fi
                        removed=1
                    fi
                done < <(nss_databases "$home")
            done < <(nss_targets "$mode" "$who")
            (( removed )) || { step_skip "'$nick' hiçbir NSS veritabanında yok"; return 0; }
            (( bad == 0 )) || exit 1
            ;;
        *) die_usage "Bilinmeyen nss alt komutu: '$sub' (add | list | remove)" ;;
    esac
}

#------------------------------------------------------------------------------
dispatch() {
    local cmd=$1; shift
    case "$cmd" in
        fetch|al)             cmd_fetch "$@" ;;
        export|disa-aktar)    cmd_export "$@" ;;
        install|kur)          cmd_install "$@" ;;
        remove|kaldir)        cmd_remove "$@" ;;
        vcenter)              cmd_vcenter "$@" ;;
        check|kontrol)        cmd_check "$@" ;;
        ciphers|sifreler)     cmd_ciphers "$@" ;;
        list|listele)         cmd_list "$@" ;;
        nss|tarayici)         cmd_nss "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
