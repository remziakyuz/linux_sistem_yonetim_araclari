#!/usr/bin/env bash
#==============================================================================
#  İsim          : fileshare-setup-2.3.sh
#  Açıklama      : Dosya paylaşımı kurulum aracı. NFS dışa aktarımlarını
#                  /etc/exports.d altında tanımlar, SELinux bağlamını, firewalld
#                  servislerini, NFS sürümünü ve idmap alan adını ayarlar ve
#                  exportfs ile doğrular; NFS ve SMB/CIFS paylaşımlarını önce
#                  elle bağlayıp yalnızca başarılı olursa fstab'a yazar (CIFS'te
#                  600 izinli kimlik dosyası, multiuser ve seal desteğiyle);
#                  bağlamaları ayırır; Samba paylaşımlarını ayrı dosyalar ve tek
#                  bir dizin dosyasıyla yönetir, testparm ile doğrular; Samba
#                  kullanıcılarını parolayı komut satırına koymadan ekler/siler.
#                  Tüm adımlar önce durumu denetler, değişmeyeni atlar.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2017-11-14
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.3
#  Gereksinimler : bash >= 4.4, util-linux; isteğe bağlı: nfs-utils, samba,
#                  samba-client, cifs-utils, firewalld, policycoreutils-python-
#                  utils
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : fileshare-setup-2.3.sh <komut> [seçenekler]
#                  Yardım: fileshare-setup-2.3.sh help
#
#  Yerine geçtiği scriptler:
#    fileshare-setup-2.1.sh, fileshare-setup-2.2.sh (önceki sürüm),
#    9999-nfs-mount.sh, fileshare-setup-1.0.sh
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.3"
readonly SCRIPT_FIRST_DATE="2017-11-14"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='NFS sunucu/istemci, Samba paylaşım/kullanıcı ve CIFS istemci kurulumu; fstab kalıcılığı ve durum raporu'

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


#------------------------------------------------------------------------------
# Güvenlik duvarı (firewalld)
#------------------------------------------------------------------------------
# fw_open <ekranda görünecek ad> <bölge ya da ""> <öğe>
# Öğe: port=53/udp, service=http, masquerade ya da interface=tun0.
# Kalıcı ayar ile çalışan ayar ayrı ayrı denetlenir, eksik olan eklenir. Biri var diye
# öteki atlanmaz. --reload kullanılmaz: kalıcı olmayan kuralları silerdi.
fw_open() {
    local ad=$1 oge=$3 kapsam ekle degisti=0
    local -a bolge=() secenek
    if [[ -n $2 ]]; then bolge=(--zone="$2"); fi
    if ! have_cmd firewall-cmd || ! firewall-cmd --state >/dev/null 2>&1; then
        step_skip "firewalld çalışmıyor; $ad için kural eklenmedi"
        return 0
    fi
    for kapsam in kalıcı çalışan; do
        secenek=("${bolge[@]+"${bolge[@]}"}")
        ekle=add
        if [[ $kapsam == kalıcı ]]; then secenek+=(--permanent)
        elif [[ $oge == interface=* ]]; then ekle=change; fi
        if firewall-cmd "${secenek[@]+"${secenek[@]}"}" --query-"$oge" >/dev/null 2>&1; then continue; fi
        run firewall-cmd "${secenek[@]+"${secenek[@]}"}" --"$ekle"-"$oge" >/dev/null ||
            die "Güvenlik duvarında $ad açılamadı ($kapsam ayar)."
        degisti=1
    done
    if (( degisti )); then step_done "Güvenlik duvarında açıldı: $ad"; else step_skip "Güvenlik duvarında zaten açık: $ad"; fi
}
#==============================================================================
# fileshare-setup - NFS, Samba ve CIFS paylaşım kurulumu
#==============================================================================
readonly EXPORTS_D="/etc/exports.d"
readonly SMB_CONF="/etc/samba/smb.conf"
readonly SMB_CONF_D="/etc/samba/conf.d"
# Samba joker include desteklemez; paylaşım dosyaları bu dizin dosyasından yüklenir.
readonly SMB_INDEX="/etc/samba/fileshare-setup.conf"
readonly FSTAB="/etc/fstab"

#------------------------------------------------------------------------------
# Doğrulama
#------------------------------------------------------------------------------
PYBIN=""
valid_cidr_or_host() {
    local v=$1
    [[ -n $v ]] || return 1
    if [[ $v == "*" || $v =~ ^\*\.[A-Za-z0-9.-]+$ ]]; then return 0; fi
    if is_ipv4 "$v" || is_cidr "$v"; then return 0; fi
    if [[ -z $PYBIN ]]; then PYBIN=$(find_python || true); fi
    if [[ -n $PYBIN && $v == *:* ]] && "$PYBIN" - "$v" >/dev/null 2>&1 <<'PY'; then return 0; fi
import ipaddress, sys
ipaddress.ip_network(sys.argv[1], strict=False)
PY
    # Yalnızca rakam/nokta içeren değer IP olmak istiyordur; ad sayılmaz.
    if [[ $v =~ ^[0-9./]+$ ]]; then return 1; fi
    is_hostname "$v"
}

valid_abs_dir() {
    local d=$1
    [[ $d == /* && $d != *..* && $d != *$'\n'* ]] || return 1
    d=${d%/}
    [[ -n $d ]]
}

valid_nfs_version() { case "$1" in 3|4|4.0|4.1|4.2) return 0 ;; *) return 1 ;; esac; }

# fstab ve exports alanlarında boşluk, sekme ve ters bölü sekizlik kaçışla yazılır.
fs_escape() {
    local s=$1
    s=${s//\\/\\134}; s=${s// /\\040}; s=${s//$'\t'/\\011}
    printf '%s' "$s"
}

# Sondaki "/" ayrım yaratmaz (sunucu:/dizin/ ile sunucu:/dizin aynıdır); kök yol korunur.
strip_slash() {
    local s=$1
    while [[ $s == */ && $s != / && $s != *:/ ]]; do s=${s%/}; done
    printf '%s' "$s"
}

# fstab_find HEDEF -> etkin satır. ENVIRON kullanılır: awk -v, \040 kaçışını boşluğa çevirirdi.
fstab_find() {
    M="$(fs_escape "$1")" awk '$0 !~ /^[[:space:]]*#/ { t = $2; if (length(t) > 1) sub(/\/+$/, "", t); if (t == ENVIRON["M"]) { print; exit } }' "$FSTAB"
}

exported() {  # dizin exportfs listesinde mi (boşluklu yol iki biçimde de yazılabilir)
    exportfs -s 2>/dev/null | D="$1" E="$(fs_escape "$1")" awk '
        { p = $0; sub(/[ \t]+[^ \t]+$/, "", p); gsub(/^"|"$/, "", p); if (p == ENVIRON["D"] || p == ENVIRON["E"]) f = 1 }
        END { exit !f }'
}

# Var olan bir dizinin izni, sahibi ya da SELinux etiketi değişecekse önce sorulur.
confirm_dir_change() {  # dizin sahip izin selinux_türü
    local d=$1 owner=$2 mode=$3 type=$4
    local -a w=()
    if is_system_dir "$d" || [[ $d == /home/* && $d != /home/*/* ]]; then
        die_usage "$d paylaşıma açılamaz: sistem ya da kullanıcı ev dizini (izin ve SELinux etiketi değişirdi). Ayrı bir alt dizin verin."
    fi
    [[ -d $d ]] || return 0
    if [[ -n $owner && $(stat -c '%U:%G' -- "$d") != "$owner" && $(stat -c '%U' -- "$d") != "$owner" ]]; then w+=("sahip $(stat -c '%U:%G' -- "$d") -> $owner"); fi
    if [[ -n $mode ]] && ! _mode_eq "$(stat -c '%a' -- "$d")" "$mode"; then w+=("izin $(stat -c '%a' -- "$d") -> $mode"); fi
    if have_cmd selinuxenabled && selinuxenabled && have_cmd semanage && [[ $(stat -c '%C' -- "$d" 2>/dev/null) != *":$type:"* ]]; then
        w+=("SELinux etiketi (içindekilerle birlikte) $(stat -c '%C' -- "$d" 2>/dev/null | cut -d: -f3) -> $type")
    fi
    (( ${#w[@]} )) || return 0
    warn "$d zaten var ve değişecek:"
    printf '    %s\n' "${w[@]}" >&2
    confirm "Bu değişiklikler yapılsın mı?"
}

svc_state() {
    local out
    out=$(systemctl is-active "$1" 2>/dev/null | head -n1 || true)
    printf '%s' "${out:-${2:-bilinmiyor}}"
}

#------------------------------------------------------------------------------
# Ortak adımlar (her biri önce kontrol eder)
#------------------------------------------------------------------------------
# dir_attrs DİZİN [SAHİP] [İZİN]
dir_attrs() {
    local d=$1 owner=${2:-} mode=${3:-}
    if [[ ! -d $d ]]; then run install -d -m "${mode:-0755}" -- "$d"; step_done "Dizin oluşturuldu: $d"; fi
    if [[ -n $owner ]]; then
        if [[ -d $d && $(stat -c '%U:%G' "$d") == "$owner" ]] || [[ -d $d && $owner != *:* && $(stat -c '%U' "$d") == "$owner" ]]; then
            step_skip "$d sahipliği zaten $owner"
        else run chown -- "$owner" "$d"; step_done "$d sahipliği: $owner"; fi
    fi
    if [[ -n $mode ]]; then
        if [[ -d $d ]] && _mode_eq "$(stat -c '%a' "$d")" "$mode"; then step_skip "$d izni zaten $mode"
        else run chmod -- "$mode" "$d"; step_done "$d izni: $mode"; fi
    fi
}

selinux_label() {
    local dir=$1 type=$2
    if ! have_cmd selinuxenabled || ! selinuxenabled; then return 0; fi
    if ! have_cmd semanage; then warn "SELinux etkin ama semanage yok (policycoreutils-python-utils); bağlam ayarlanmadı."; return 0; fi
    if semanage fcontext -l -C 2>/dev/null | awk -v p="${dir}(/.*)?" -v t="$type" '$1 == p && $0 ~ t { f = 1 } END { exit !f }'; then
        step_skip "SELinux fcontext kuralı zaten var: $dir -> $type"
    else
        if run semanage fcontext -a -t "$type" "${dir}(/.*)?" 2>/dev/null || run semanage fcontext -m -t "$type" "${dir}(/.*)?"; then
            step_done "SELinux fcontext: $dir -> $type"
        else warn "SELinux fcontext kuralı eklenemedi: $dir"; fi
    fi
    if [[ -d $dir && $(stat -c '%C' "$dir" 2>/dev/null) == *":$type:"* ]]; then step_skip "$dir bağlamı zaten $type"
    elif run restorecon -RF -- "$dir" >/dev/null; then step_done "restorecon: $dir"
    else warn "restorecon başarısız: $dir"; fi
}

firewall_services() {
    local s
    if ! have_cmd firewall-cmd || ! systemctl is-active -q firewalld 2>/dev/null; then
        warn "firewalld çalışmıyor; güvenlik duvarı ayarlanmadı."
        return 0
    fi
    for s in "$@"; do fw_open "$s" "" service="$s"; done
    return 0
}

# fstab_ensure KAYNAK HEDEF TÜR SEÇENEKLER
fstab_ensure() {
    local src=$1 mnt=$2 type=$3 opts=$4 cur line
    src=$(fs_escape "$src")
    line="$src  $(fs_escape "$mnt")  $type  $opts  0 0"
    cur=$(fstab_find "$mnt")
    if [[ -n $cur ]]; then
        if [[ $(strip_slash "$(awk '{print $1}' <<<"$cur")") == "$(strip_slash "$src")" && $(awk '{print $3, $4}' <<<"$cur") == "$type $opts" ]]; then step_skip "$FSTAB içinde $mnt satırı zaten doğru"; return 0; fi
        if (( ! FORCE )); then warn "$FSTAB içinde $mnt için FARKLI bir satır var ($cur); değiştirmek için --force."; return 0; fi
        backup_file "$FSTAB"
        if (( ! DRY_RUN )); then
            local tmp; mktemp_tracked tmp
            O="$cur" L="$line" awk '!d && $0 == ENVIRON["O"] { print ENVIRON["L"]; d = 1; next } { print }' "$FSTAB" >"$tmp"
            cat -- "$tmp" >"$FSTAB"
        fi
        step_done "$FSTAB satırı güncellendi: $line"
    else
        backup_file "$FSTAB"
        if (( ! DRY_RUN )); then
            # Son satır satır sonu ile bitmiyorsa yeni kayıt ona yapışırdı.
            if [[ -s $FSTAB && -n $(tail -c 1 -- "$FSTAB") ]]; then printf '\n' >>"$FSTAB"; fi
            printf '%s\n' "$line" >>"$FSTAB"
        fi
        step_done "$FSTAB satırı eklendi: $line"
    fi
    if (( ! DRY_RUN )); then
        findmnt --verify >/dev/null 2>&1 || warn "findmnt --verify uyarı verdi; $FSTAB dosyasını gözden geçirin."
        systemctl daemon-reload 2>/dev/null || true
    fi
}

fstab_remove() {
    local mnt=$1 tmp
    if [[ -z $(fstab_find "$mnt") ]]; then
        step_skip "$FSTAB içinde $mnt satırı yok"; return 0
    fi
    backup_file "$FSTAB"
    if (( ! DRY_RUN )); then
        mktemp_tracked tmp
        M="$(fs_escape "$mnt")" awk '{ t = $2; if (length(t) > 1) sub(/\/+$/, "", t) } !($0 !~ /^[[:space:]]*#/ && t == ENVIRON["M"])' "$FSTAB" >"$tmp"
        cat -- "$tmp" >"$FSTAB"
        systemctl daemon-reload 2>/dev/null || true
    fi
    step_done "$FSTAB satırı kaldırıldı: $mnt"
}

# mount_ensure TÜR KAYNAK HEDEF SEÇENEKLER
mount_ensure() {
    local type=$1 src=$2 mnt=$3 opts=$4 cur
    dir_attrs "$mnt"
    if mountpoint -q "$mnt" 2>/dev/null; then
        cur=$(findmnt -no SOURCE --target "$mnt" 2>/dev/null | head -n1 || true)
        if [[ $(strip_slash "$cur") == "$(strip_slash "$src")" ]]; then step_skip "$mnt zaten bağlı ($src)"; return 0; fi
        die "$mnt başka bir kaynağa bağlı ($cur); önce ayırın."
    fi
    log "Bağlanıyor: $src -> $mnt ($opts)"
    run mount -t "$type" -o "$opts" -- "$src" "$mnt" || die "Bağlama başarısız; $FSTAB dosyasına HİÇBİR ŞEY yazılmadı."
    step_done "Bağlandı: $mnt"
}

umount_ensure() {
    local mnt=$1
    if ! mountpoint -q "$mnt" 2>/dev/null; then step_skip "$mnt bağlı değil"; return 0; fi
    run umount -- "$mnt" || die "$mnt ayrılamadı (kullanımda olabilir: fuser -vm $mnt)."
    step_done "Ayrıldı: $mnt"
}

set_nfsconf() {
    local sec=$1 key=$2 val=$3 cur
    cur=$(nfsconf --get "$sec" "$key" 2>/dev/null || true)
    if [[ $cur == "$val" ]]; then step_skip "nfsconf $sec.$key zaten $val"; return 0; fi
    run nfsconf --set "$sec" "$key" "$val"
    step_done "nfsconf $sec.$key = $val"
    NFS_CONF_CHANGED=1
}

#------------------------------------------------------------------------------
# NFS
#------------------------------------------------------------------------------
NFS_CONF_CHANGED=0
# ensure_tool RHEL_PAKETİ DEBIAN_PAKETİ KOMUT...: komut yoksa paketini kurar.
ensure_tool() {
    local rh=$1 deb=$2 c eksik=0
    shift 2
    for c in "$@"; do have_cmd "$c" || eksik=1; done
    if (( eksik )); then
        require_root "paket kurulumu"
        if [[ $(pkg_manager || true) == apt-get ]]; then ensure_pkgs "$deb"; else ensure_pkgs "$rh"; fi
        hash -r
    fi
    need_cmd "$@"
}

nfs_server() {
    local export_dir="" clients="" options="rw,sync,no_subtree_check" domain="" version="" owner="" mode=""
    local -a client_list=()
    local c line name existing="" f
    while (( $# )); do
        case "$1" in
            -e|--export)  optval "$@"; export_dir=${2%/}; shift 2 ;;
            -c|--clients) optval "$@"; clients=$2; shift 2 ;;
            -o|--options) optval "$@"; options=$2; shift 2 ;;
            --domain)     optval "$@"; domain=$2; shift 2 ;;
            --nfs-version|--nfsvers) optval "$@"; version=$2; shift 2 ;;
            --owner)      optval "$@"; owner=$2; shift 2 ;;
            --mode)       optval "$@"; mode=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if ! { [[ -n $export_dir && -n $clients ]]; }; then die_usage "--export ve --clients zorunlu."; fi
    valid_abs_dir "$export_dir" || die_usage "--export mutlak bir yol olmalı ve '..' içeremez: $export_dir"
    # Tırnaksız genişletme '*' değerini dosya adlarına çevirir; diziye okunur.
    IFS=',' read -r -a client_list <<<"$clients"
    for c in "${client_list[@]}"; do [[ -z $c ]] || valid_cidr_or_host "$c" || die_usage "Geçersiz istemci: '$c'"; done
    [[ $options =~ ^[A-Za-z0-9_=,:.-]+$ ]] || die_usage "Geçersiz dışa aktarım seçenekleri: $options"
    [[ -z $version ]] || valid_nfs_version "$version" || die_usage "--nfs-version 3, 4, 4.0, 4.1 ya da 4.2 olmalı."
    [[ -z $mode || $mode =~ ^[0-7]{3,4}$ ]] || die_usage "--mode sekizlik olmalı (ör. 0775)."
    [[ -z $domain ]] || is_hostname "$domain" || die_usage "Geçersiz --domain: $domain"
    if [[ ,$options, == *,no_root_squash,* ]]; then
        warn "'no_root_squash': istemcideki root sunucuda da root yetkisiyle yazar."
        confirm "no_root_squash ile sürdürülsün mü?"
    fi
    require_root "nfs server"
    confirm_dir_change "$export_dir" "$owner" "$mode" public_content_rw_t
    ensure_tool nfs-utils nfs-kernel-server exportfs

    dir_attrs "$export_dir" "$owner" "$mode"
    ensure_dir "$EXPORTS_D" 0755
    name=$(exports_file "$export_dir")
    line=$(fs_escape "$export_dir")
    for c in "${client_list[@]}"; do [[ -z $c ]] || line+=" ${c}(${options})"; done
    for f in /etc/exports "$EXPORTS_D"/*.exports; do
        [[ -f $f && $f != "$name" ]] || continue
        if D="$export_dir" E="$(fs_escape "$export_dir")" awk '$1 == ENVIRON["E"] || index($0, "\"" ENVIRON["D"] "\"") == 1 { f = 1 } END { exit !f }' "$f"; then existing=$f; break; fi
    done
    if [[ -n $existing ]]; then
        warn "$export_dir zaten şurada dışa aktarılmış: $existing"
        confirm "Yeni tanım $name içine de yazılsın mı (çakışabilir)?"
    fi
    CHANGED=0
    write_if_changed "$name" 0644 root:root < <(printf '# %s tarafından yönetilir\n%s\n' "${SCRIPT_NAME%-*}" "$line")
    local exports_changed=$CHANGED
    selinux_label "$export_dir" public_content_rw_t
    if [[ -n $version ]] && have_cmd nfsconf; then
        case "$version" in
            3)  set_nfsconf nfsd vers3 y; set_nfsconf nfsd vers4 n ;;
            4*) set_nfsconf nfsd vers3 n; set_nfsconf nfsd vers4 y
                if [[ $version == 4.1 || $version == 4.2 ]]; then set_nfsconf nfsd vers4.1 y; fi
                if [[ $version == 4.2 ]]; then set_nfsconf nfsd vers4.2 y; fi ;;
        esac
    elif [[ -n $version ]]; then
        warn "nfsconf yok; sürüm sınırlaması uygulanmadı."
    fi
    if [[ -n $domain ]]; then
        if have_cmd nfsconf; then set_nfsconf general Domain "$domain"; else warn "nfsconf yok; /etc/idmapd.conf elle düzenlenmeli (Domain=$domain)."; fi
    fi
    svc_enable_now nfs-server
    svc_restart_if "$NFS_CONF_CHANGED" nfs-server
    if (( exports_changed )) || ! exported "$export_dir"; then
        run exportfs -ra || die "exportfs başarısız; tanımı denetleyin: $name"
        step_done "Dışa aktarımlar yenilendi"
    else
        step_skip "$export_dir zaten dışa aktarılıyor"
    fi
    firewall_services nfs mountd rpc-bind
    (( ! DRY_RUN )) || return 0
    if ! exported "$export_dir"; then
        die "$export_dir dışa aktarım listesinde görünmüyor; tanımı denetleyin."
    fi
    log "Doğrulandı: $export_dir dışa aktarılıyor."
}

exports_has() { E="$(fs_escape "$2")" D="$2" awk '$1 == ENVIRON["E"] || index($0, "\"" ENVIRON["D"] "\"") == 1 { f = 1 } END { exit !f }' "$1"; }

# Dizine ait .exports dosyasının yolu. /srv/a/b ile /srv/a-b aynı ada düşmesin diye tire ve
# boşluk %XX olarak yazılır. Eski adla yazılmış ve bu dizini içeren dosya kullanılmaya devam eder.
exports_file() {
    local eski ad
    eski="$EXPORTS_D/$(printf '%s' "${1#/}" | tr '/ ' '--').exports"
    if [[ -f $eski ]] && exports_has "$eski" "$1"; then printf '%s' "$eski"; return 0; fi
    ad=$(printf '%s' "${1#/}" | sed 's/%/%25/g; s/-/%2D/g; s/ /%20/g')
    if [[ -f $EXPORTS_D/${ad//\//-}.exports ]] && ! exports_has "$EXPORTS_D/${ad//\//-}.exports" "$1"; then ad=${ad//\//%2F}; fi
    printf '%s' "$EXPORTS_D/${ad//\//-}.exports"
}

nfs_unexport() {
    local export_dir="" name
    while (( $# )); do
        case "$1" in
            -e|--export) optval "$@"; export_dir=${2%/}; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    valid_abs_dir "$export_dir" || die_usage "--export mutlak bir yol olmalı."
    name=$(exports_file "$export_dir")
    if [[ ! -f $name ]]; then step_skip "$export_dir bu araçla dışa aktarılmamış"; return 0; fi
    require_root "nfs unexport"
    confirm "$export_dir dışa aktarımı kaldırılsın mı? (bağlı istemciler erişimi kaybeder)"
    backup_file "$name"
    run rm -f -- "$name"
    step_done "Kaldırıldı: $name"
    run exportfs -ra
}

nfs_client() {
    local remote="" mnt="" version="4.2" options="" persist=0 domain="" server opts
    while (( $# )); do
        case "$1" in
            -r|--remote)  optval "$@"; remote=$2; shift 2 ;;
            -m|--mount)   optval "$@"; mnt=${2%/}; shift 2 ;;
            --nfs-version|--nfsvers) optval "$@"; version=$2; shift 2 ;;
            -o|--options) optval "$@"; options=$2; shift 2 ;;
            --domain)     optval "$@"; domain=$2; shift 2 ;;
            --fstab)      persist=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ $remote == ?*:/* ]] || die_usage "--remote 'sunucu:/dizin' biçiminde olmalı."
    valid_abs_dir "$mnt" || die_usage "--mount mutlak bir yol olmalı."
    # 'mountvers' diye bir NFS seçeneği yoktur; sürüm 'nfsvers' ile verilir.
    valid_nfs_version "$version" || die_usage "--nfs-version 3, 4, 4.0, 4.1 ya da 4.2 olmalı."
    [[ -z $options || $options =~ ^[A-Za-z0-9_=,:.-]+$ ]] || die_usage "Geçersiz bağlama seçenekleri: $options"
    [[ -z $domain ]] || is_hostname "$domain" || die_usage "Geçersiz --domain: $domain"
    server=${remote%%:*}
    is_host "$server" || die_usage "Geçersiz sunucu: $server"
    opts="nfsvers=$version${options:+,$options}"
    [[ ,$opts, == *,_netdev,* ]] || opts+=",_netdev"
    require_root "nfs client"
    ensure_tool nfs-utils nfs-common mount.nfs
    if [[ -n $domain ]] && have_cmd nfsconf; then set_nfsconf general Domain "$domain"; fi
    if [[ $version == 3 ]]; then svc_enable_now rpcbind; fi
    mount_ensure nfs "$remote" "$mnt" "$opts"
    if (( persist )); then fstab_ensure "$remote" "$mnt" nfs "$opts"; fi
    if (( ! DRY_RUN )); then findmnt -no SOURCE,TARGET,FSTYPE,OPTIONS --target "$mnt" | sed 's/^/  /'; fi
    return 0
}

share_umount() {
    local mnt="" persist=0 tur
    while (( $# )); do
        case "$1" in
            -m|--mount) optval "$@"; mnt=${2%/}; shift 2 ;;
            --fstab)    persist=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    valid_abs_dir "$mnt" || die_usage "--mount mutlak bir yol olmalı."
    require_root "umount"
    # Yalnız ağ paylaşımı ayrılır; yanlış yazılan yolda yerel disk ayrılmaz.
    tur=$(findmnt -no FSTYPE --mountpoint "$mnt" 2>/dev/null | tail -n 1) || tur=""
    [[ -z $tur || $tur =~ ^(nfs|nfs4|cifs|smb3)$ ]] || die "$mnt bir ağ paylaşımı değil ($tur); dokunulmadı."
    tur=$(fstab_find "$mnt" | awk 'NR == 1 { print $3 }') || tur=""
    if (( persist )) && [[ -n $tur && ! $tur =~ ^(nfs|nfs4|cifs|smb3)$ ]]; then die "$FSTAB içindeki $mnt satırı bir ağ paylaşımı değil ($tur); dokunulmadı."; fi
    umount_ensure "$mnt"
    if (( persist )); then fstab_remove "$mnt"; fi
    return 0
}

#------------------------------------------------------------------------------
# CIFS istemci
#------------------------------------------------------------------------------
cifs_client() {
    local remote="" mnt="" cred="" domain="" vers="3.1.1" multiuser=0 seal=0 options="" persist=0 opts m
    while (( $# )); do
        case "$1" in
            -r|--remote)       optval "$@"; remote=$2; shift 2 ;;
            -m|--mount)        optval "$@"; mnt=${2%/}; shift 2 ;;
            --credentials)     optval "$@"; cred=$2; shift 2 ;;
            --domain)          optval "$@"; domain=$2; shift 2 ;;
            --vers)            optval "$@"; vers=$2; shift 2 ;;
            --multiuser)       multiuser=1; shift ;;
            --seal)            seal=1; shift ;;
            -o|--options)      optval "$@"; options=$2; shift 2 ;;
            --fstab)           persist=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ $remote =~ ^//[A-Za-z0-9._-]+/[^[:space:]]+$ ]] || die_usage "--remote '//sunucu/paylaşım' biçiminde olmalı."
    valid_abs_dir "$mnt" || die_usage "--mount mutlak bir yol olmalı."
    [[ -n $cred ]] || die_usage "--credentials zorunlu (username=/password=/domain= satırlı dosya; parola komut satırında alınmaz)."
    [[ -f $cred ]] || die_usage "Kimlik dosyası yok: $cred"
    cred=$(readlink -f -- "$cred")
    m=$(stat -c '%a' "$cred")
    [[ $m =~ ^[46]00$ ]] || die_usage "Kimlik dosyasının izni 600 ya da 400 olmalı (şu an $m): $cred"
    [[ $vers =~ ^(2\.0|2\.1|3\.0|3\.0\.2|3\.1\.1|3)$ ]] || die_usage "--vers 2.0, 2.1, 3.0, 3.0.2 ya da 3.1.1 olmalı (SMB1 desteklenmez)."
    [[ -z $domain ]] || [[ $domain =~ ^[A-Za-z0-9._-]+$ ]] || die_usage "Geçersiz --domain: $domain"
    [[ -z $options || $options =~ ^[A-Za-z0-9_=,:.-]+$ ]] || die_usage "Geçersiz bağlama seçenekleri: $options"
    if [[ $(stat -c '%U' "$cred") != root ]]; then warn "Kimlik dosyası root'a ait değil: $cred"; fi
    opts="credentials=$cred,vers=$vers"
    if [[ -n $domain ]]; then opts+=",domain=$domain"; fi
    if (( multiuser )); then opts+=",multiuser"; fi
    if (( seal )); then opts+=",seal"; fi
    opts+=",_netdev${options:+,$options}"
    require_root "cifs client"
    ensure_tool cifs-utils cifs-utils mount.cifs
    mount_ensure cifs "$remote" "$mnt" "$opts"
    if (( persist )); then fstab_ensure "$remote" "$mnt" cifs "$opts"; fi
    if (( multiuser )); then log "multiuser: her kullanıcı kendi kimliğiyle erişir (cifscreds add <sunucu>)."; fi
    return 0
}

#------------------------------------------------------------------------------
# Samba
#------------------------------------------------------------------------------
# Paylaşım dosyalarının dizinini yeniden üretir ve smb.conf'a tek include ekler.
samba_index() {
    local f body="# ${SCRIPT_NAME%-*} tarafından yönetilir: $SMB_CONF_D altındaki paylaşımlar"$'\n'
    for f in "$SMB_CONF_D"/*.conf; do
        [[ -f $f ]] || continue
        body+="include = $f"$'\n'
    done
    CHANGED=0
    write_if_changed "$SMB_INDEX" 0644 root:root < <(printf '%s' "$body")
    local idx_changed=$CHANGED
    if [[ -f $SMB_CONF ]]; then
        if grep -qE "^[[:space:]]*include[[:space:]]*=[[:space:]]*${SMB_INDEX}[[:space:]]*$" "$SMB_CONF"; then
            step_skip "$SMB_CONF zaten $SMB_INDEX dosyasını içeriyor"
        else
            ensure_line "$SMB_CONF" "include = $SMB_INDEX"
            idx_changed=1
        fi
    else
        warn "$SMB_CONF yok; Samba kurulumu eksik olabilir."
    fi
    SMB_CHANGED=$(( SMB_CHANGED + idx_changed ))
}

# RHEL: smb/nmb, Debian: smbd/nmbd
smb_unit() {
    local u="$1"
    if systemctl cat "$u.service" >/dev/null 2>&1; then printf '%s' "$u"
    elif systemctl cat "${u}d.service" >/dev/null 2>&1 || [[ $(pkg_manager 2>/dev/null || true) == apt-get ]]; then printf '%sd' "$u"
    else printf '%s' "$u"; fi
}

samba_apply() {
    local smb nmb
    smb=$(smb_unit smb) nmb=$(smb_unit nmb)
    if have_cmd testparm && (( ! DRY_RUN )); then
        if ! testparm -s "$SMB_CONF" >/dev/null 2>&1; then
            testparm -s "$SMB_CONF" 2>&1 | tail -n 20 >&2 || true
            die "smb.conf doğrulaması BAŞARISIZ; servisler yeniden yüklenmedi."
        fi
        log "smb.conf doğrulandı (testparm)."
    fi
    svc_enable_now "$smb"
    svc_enable_now "$nmb"
    if (( SMB_CHANGED )); then
        if run systemctl reload "$smb"; then step_done "$smb yapılandırması yeniden yüklendi"; else warn "$smb yeniden yüklenemedi."; fi
    else step_skip "Samba yapılandırması değişmedi; yeniden yükleme yapılmadı"; fi
}

SMB_CHANGED=0
samba_share() {
    local name="" path="" workgroup="" comment="" valid_users="" read_only=0 guest=0 create_mask=0664 dir_mask=2775 group=""
    local body share_file cur_wg
    while (( $# )); do
        case "$1" in
            --name)           optval "$@"; name=$2; shift 2 ;;
            -p|--path)        optval "$@"; path=${2%/}; shift 2 ;;
            -w|--workgroup)   optval "$@"; workgroup=$2; shift 2 ;;
            -c|--comment)     optval "$@"; comment=$2; shift 2 ;;
            -u|--valid-users) optval "$@"; valid_users=$2; shift 2 ;;
            -g|--group)       optval "$@"; group=$2; shift 2 ;;
            --read-only)      read_only=1; shift ;;
            --guest)          guest=1; shift ;;
            --create-mask)    optval "$@"; create_mask=$2; shift 2 ;;
            --dir-mask)       optval "$@"; dir_mask=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if ! { [[ -n $name && -n $path ]]; }; then die_usage "--name ve --path zorunlu."; fi
    [[ $name =~ ^[A-Za-z0-9._-]{1,32}$ ]] || die_usage "Geçersiz paylaşım adı: '$name' (harf, rakam, . _ -; en çok 32)."
    valid_abs_dir "$path" || die_usage "--path mutlak bir yol olmalı."
    if ! { [[ $create_mask =~ ^[0-7]{3,4}$ && $dir_mask =~ ^[0-7]{3,4}$ ]]; }; then die_usage "--create-mask/--dir-mask sekizlik olmalı."; fi
    if ! { [[ $comment != *$'\n'* && $valid_users != *$'\n'* ]]; }; then die_usage "Değerler satır sonu içeremez."; fi
    [[ -z $valid_users || $valid_users =~ ^[@+A-Za-z0-9._,\ -]+$ ]] || die_usage "Geçersiz --valid-users: $valid_users"
    [[ -z $workgroup || $workgroup =~ ^[A-Za-z0-9_-]{1,15}$ ]] || die_usage "Geçersiz --workgroup: $workgroup"
    if (( guest )) && [[ -n $valid_users ]]; then die_usage "--guest ile --valid-users birlikte kullanılamaz."; fi
    if [[ -n $group ]]; then getent group "$group" >/dev/null || die_usage "Grup bulunamadı: $group"; fi
    if (( guest )); then
        warn "MİSAFİR ERİŞİMİ: paylaşıma kimlik doğrulaması olmadan erişilebilir."
        confirm "Misafir erişimiyle sürdürülsün mü?"
    fi
    require_root "samba share"
    confirm_dir_change "$path" "" "$dir_mask" samba_share_t
    ensure_tool samba samba smbd testparm

    dir_attrs "$path" "" "$dir_mask"
    if [[ -n $group ]]; then
        if [[ -d $path && $(stat -c '%G' "$path") == "$group" ]]; then step_skip "$path grubu zaten $group"
        else
            if [[ -d $path && -n $(ls -A -- "$path") ]]; then
                warn "$path içindeki bütün dosyaların grubu $group olacak; eski gruplar kaydedilmez."
                confirm "Grup değişikliği yapılsın mı?"
            fi
            run chgrp -R -- "$group" "$path"
            step_done "$path grubu: $group (özyinelemeli)"
            # setgid biti grup değişiminde korunmayabilir; izin yeniden denetlenir.
            if (( ! DRY_RUN )); then dir_attrs "$path" "" "$dir_mask"; fi
        fi
    fi
    ensure_dir "$SMB_CONF_D" 0755
    share_file="$SMB_CONF_D/$name.conf"
    body="# ${SCRIPT_NAME%-*} tarafından yönetilir
[$name]
    path = $path
    comment = ${comment:-$name paylaşımı}
    browseable = yes
    read only = $( (( read_only )) && echo yes || echo no )
    create mask = $create_mask
    directory mask = $dir_mask"
    if (( guest )); then body+=$'\n    guest ok = yes'
    else
        body+=$'\n    guest ok = no'
        if [[ -n $valid_users ]]; then body+=$'\n'"    valid users = $valid_users"; fi
    fi
    if [[ -n $group ]]; then body+=$'\n'"    force group = $group"; fi
    CHANGED=0
    write_if_changed "$share_file" 0644 root:root < <(printf '%s\n' "$body")
    SMB_CHANGED=$(( SMB_CHANGED + CHANGED ))
    samba_index
    if [[ -n $workgroup && -f $SMB_CONF ]]; then
        cur_wg=$(awk -F= '/^[[:space:]]*workgroup[[:space:]]*=/ { gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2; exit }' "$SMB_CONF")
        if [[ ${cur_wg^^} == "${workgroup^^}" ]]; then step_skip "workgroup zaten $cur_wg"
        elif [[ -z $cur_wg ]]; then warn "smb.conf içinde workgroup tanımı yok; [global] altına elle ekleyin: workgroup = $workgroup"
        else
            confirm "smb.conf workgroup '$cur_wg' -> '$workgroup' olarak değiştirilsin mi?"
            backup_file "$SMB_CONF"
            run sed -i "s/^[[:space:]]*workgroup[[:space:]]*=.*/\tworkgroup = $workgroup/" "$SMB_CONF"
            step_done "workgroup: $workgroup"
            SMB_CHANGED=1
        fi
    fi
    selinux_label "$path" samba_share_t
    samba_apply
    firewall_services samba
    log "Samba paylaşımı: //$(hostname -s 2>/dev/null || hostname)/$name -> $path"
    log "Erişim için Samba kullanıcısı gerekir: $SCRIPT_NAME samba user --user <ad> --password-file <dosya>"
}

samba_unshare() {
    local name="" f
    while (( $# )); do
        case "$1" in
            --name) optval "$@"; name=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ $name =~ ^[A-Za-z0-9._-]{1,32}$ ]] || die_usage "Geçersiz --name."
    f="$SMB_CONF_D/$name.conf"
    if [[ ! -f $f ]]; then step_skip "$name paylaşımı yok (bu araçla oluşturulmamış)"; return 0; fi
    require_root "samba unshare"
    confirm "$name paylaşımı kaldırılsın mı? (dizin ve veriler silinmez)"
    backup_file "$f"
    run rm -f -- "$f"
    step_done "Kaldırıldı: $f"
    SMB_CHANGED=1
    if (( DRY_RUN )); then return 0; fi
    samba_index
    samba_apply
}

samba_user() {
    local user="" pwfile="" remove=0 pass exists=0
    while (( $# )); do
        case "$1" in
            -u|--user)       optval "$@"; user=$2; shift 2 ;;
            --password-file) optval "$@"; pwfile=$2; shift 2 ;;
            --remove)        remove=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $user ]] || die_usage "--user zorunlu."
    is_name "$user" || die_usage "Geçersiz kullanıcı adı: $user"
    # Root olmadan pdbedit hata verir ve kullanıcı "yok" görünür. Debian'da pdbedit samba paketindedir.
    require_root "samba user"
    ensure_tool samba-common-tools samba smbpasswd pdbedit
    if pdbedit -L -u "$user" >/dev/null 2>&1; then exists=1; fi
    if (( remove )); then
        if (( ! exists )); then step_skip "Samba kullanıcısı zaten yok: $user"; return 0; fi
        confirm "Samba kullanıcısı silinsin mi: $user?"
        run smbpasswd -x "$user" >/dev/null
        step_done "Samba kullanıcısı silindi: $user"
        return 0
    fi
    id -u "$user" >/dev/null 2>&1 || die "Önce sistem kullanıcısı olmalı: $user"
    if (( exists )) && (( ! FORCE )); then step_skip "Samba kullanıcısı zaten var: $user (parolayı yenilemek için --force)"; return 0; fi
    read_secret pass "Samba parolası ($user)" "$pwfile"
    if (( DRY_RUN )); then printf '[DENEME] smbpasswd -a -s %s (parola stdin ile, uygulanmadı)\n' "$user"; return 0; fi
    printf '%s\n%s\n' "$pass" "$pass" | smbpasswd -a -s "$user" >/dev/null || die "Samba kullanıcısı eklenemedi: $user"
    pass=""
    smbpasswd -e "$user" >/dev/null 2>&1 || true
    if (( exists )); then step_done "Samba parolası yenilendi: $user"; else step_done "Samba kullanıcısı eklendi: $user"; fi
}

#------------------------------------------------------------------------------
# Durum
#------------------------------------------------------------------------------
cmd_status() {
    local ex m
    (( $# == 0 )) || die_usage "status seçenek almaz."
    section "NFS sunucu"
    if have_cmd exportfs; then
        printf '  servis: %s\n' "$(svc_state nfs-server çalışmıyor)"
        ex=$(exportfs -v 2>/dev/null || true)
        if [[ -n $ex ]]; then printf '%s\n' "$ex" | sed 's/^/  /'; else printf '  (dışa aktarım yok)\n'; fi
    else
        printf '  nfs-utils kurulu değil\n'
    fi
    section "NFS / CIFS bağlamaları"
    m=$(findmnt -t nfs,nfs4,cifs,smb3 -no SOURCE,TARGET,FSTYPE,OPTIONS 2>/dev/null || true)
    if [[ -n $m ]]; then printf '%s\n' "$m" | sed 's/^/  /'; else printf '  (bağlı ağ paylaşımı yok)\n'; fi
    section "Samba"
    if have_cmd smbd; then
        printf '  smb: %s   nmb: %s\n' "$(svc_state "$(smb_unit smb)" çalışmıyor)" "$(svc_state "$(smb_unit nmb)" çalışmıyor)"
        if have_cmd testparm; then testparm -s 2>/dev/null | awk '/^\[/ { print "    " $0 }' || true; fi
    else
        printf '  Samba kurulu değil\n'
    fi
    section "Güvenlik duvarı"
    if have_cmd firewall-cmd && systemctl is-active -q firewalld 2>/dev/null; then
        printf '  açık servisler: %s\n' "$(firewall-cmd --list-services 2>/dev/null || echo '?')"
    else
        printf '  firewalld çalışmıyor\n'
    fi
    section "SELinux"
    if have_cmd getenforce; then printf '  kip: %s\n' "$(getenforce)"; else printf '  SELinux araçları yok\n'; fi
    return 0
}

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> <alt komut> [seçenekler]

KOMUTLAR
    nfs server --export DİZİN --clients CIDR|AD[,..] [-o SEÇENEKLER]
               [--nfs-version 3|4|4.1|4.2] [--domain ALAN] [--owner K:G] [--mode 0775]
        NFS dışa aktarımını $EXPORTS_D altında tanımlar; SELinux bağlamını ve
        firewalld servislerini ayarlar, nfs-server'ı etkinleştirir ve
        exportfs ile DOĞRULAR. Değişmeyen tanım yeniden yazılmaz.
        'no_root_squash' onay ister.

    nfs unexport --export DİZİN
        Bu araçla oluşturulan dışa aktarımı kaldırır (onay ister).

    nfs client --remote SUNUCU:/DİZİN --mount DİZİN [--nfs-version 4.2]
               [-o SEÇENEKLER] [--domain ALAN] [--fstab]
        Önce ELLE bağlar; yalnızca başarılı olursa --fstab ile $FSTAB
        dosyasına yazar. Sürüm 'nfsvers' ile verilir ('mountvers' diye bir
        seçenek yoktur). Zaten aynı kaynağa bağlıysa atlar.

    nfs umount --mount DİZİN [--fstab]
    cifs umount --mount DİZİN [--fstab]
        Bağlamayı ayırır; --fstab ile kalıcı satırı da (yedekleyerek) kaldırır.

    cifs client --remote //SUNUCU/PAYLAŞIM --mount DİZİN --credentials DOSYA
                [--domain ALAN] [--vers 3.1.1] [--multiuser] [--seal]
                [-o SEÇENEKLER] [--fstab]
        SMB/CIFS paylaşımını bağlar. Kimlik dosyası (username=, password=,
        domain= satırları) 600/400 izinli olmalıdır; parola komut satırında
        alınmaz. --seal şifreleme, --multiuser kullanıcı başına kimlik açar.

    samba share --name AD --path DİZİN [-w WORKGROUP] [-c AÇIKLAMA]
                [-u a,b,@grup] [-g GRUP] [--read-only] [--guest]
                [--create-mask 0664] [--dir-mask 2775]
        Paylaşımı $SMB_CONF_D/AD.conf olarak yazar, $SMB_INDEX
        dizin dosyasını yeniler, testparm ile doğrular ve yalnızca değişiklik
        varsa smb'yi yeniden yükler. --guest onay ister.

    samba unshare --name AD
        Paylaşım tanımını kaldırır (veriler silinmez).

    samba user --user AD [--password-file DOSYA] | --remove
        Samba kullanıcısı ekler (var olanı atlar; parolayı yenilemek için
        --force) ya da siler. Parola dosyadan (600/400) ya da TTY'den okunur.

    status
        NFS dışa aktarımları, ağ bağlamaları, Samba, güvenlik duvarı, SELinux.

ÖRNEKLER
    sudo $SCRIPT_NAME nfs server --export /veri --clients 192.168.1.0/24
    sudo $SCRIPT_NAME nfs client --remote nas:/veri --mount /mnt/veri --fstab
    sudo $SCRIPT_NAME cifs client --remote //fs01/Departman --mount /mnt/dep \\
         --credentials /etc/samba/fs01.cred --multiuser --seal --fstab
    sudo $SCRIPT_NAME samba share --name ortak --path /srv/ortak --group ortakgrup
    sudo $SCRIPT_NAME samba user --user ahmet --password-file /root/smb.pw
    $SCRIPT_NAME status

NOTLAR
    * $FSTAB dosyasına yalnızca bağlama BAŞARILI olduktan sonra yazılır;
      farklı bir satır varsa yalnızca --force ile değiştirilir.
    * Samba joker include desteklemediği için paylaşımlar tek bir dizin
      dosyası ($SMB_INDEX) üzerinden yüklenir.
EOF
}

dispatch() {
    local cmd=$1 sub=${2:-}
    shift
    if (( $# )); then shift; fi
    case "$cmd:$sub" in
        nfs:server|nfs:sunucu)       nfs_server "$@" ;;
        nfs:unexport|nfs:kaldir)     nfs_unexport "$@" ;;
        nfs:client|nfs:istemci)      nfs_client "$@" ;;
        nfs:umount|cifs:umount)      share_umount "$@" ;;
        cifs:client|cifs:istemci)    cifs_client "$@" ;;
        samba:share|samba:paylasim)  samba_share "$@" ;;
        samba:unshare)               samba_unshare "$@" ;;
        samba:user|samba:kullanici)  samba_user "$@" ;;
        status:*|durum:*)            cmd_status ${sub:+"$sub"} "$@" ;;
        nfs:*|cifs:*|samba:*)        die_usage "Bilinmeyen alt komut: $cmd ${sub:-<yok>}" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
