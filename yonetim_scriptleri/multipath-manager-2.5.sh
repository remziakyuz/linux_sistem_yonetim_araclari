#!/usr/bin/env bash
#==============================================================================
#  İsim          : multipath-manager-2.5.sh
#  Açıklama      : DM-Multipath yönetim aracı. Harita/yol durumunu ve etkin
#                  multipathd yapılandırmasını gösterir; değişiklik
#                  öncesi/sonrası karşılaştırma için durum anlık kaydı alır;
#                  yeni multipath.conf'u sözdizimi denetimi, yedek ve yeniden
#                  yükleme ile uygular; haritayı ve alttaki SCSI yollarını
#                  güvenle kaldırır; initramfs'e multipath ekler; alias,wwid
#                  listesinden multipaths bloğu üretir ve aygıt WWID'sini
#                  gösterip wwids dosyasına ekler.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2018-11-08
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.5
#  Gereksinimler : bash >= 4.4, device-mapper-multipath (multipath, multipathd),
#                  util-linux; isteğe bağlı: dracut, kpartx
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : multipath-manager-2.5.sh <komut> [seçenekler]
#                  Yardım: multipath-manager-2.5.sh help
#
#  Yerine geçtiği scriptler:
#    multipath-manager-2.1.sh, multipath-manager-2.2.sh, multipath-manager-2.3.sh (önceki sürüm),
#    disk-kaldir.txt, disk-serialno.sh, dracut-add-multipath
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.5"
readonly SCRIPT_FIRST_DATE="2018-11-08"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='DM-Multipath yönetimi: durum, etkin yapılandırma, anlık kayıt, güvenli yapılandırma değişikliği, harita kaldırma, alias üretimi'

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
# multipath-manager - komutlar
#==============================================================================
have() { have_cmd "$1"; }
log_done() { if (( DRY_RUN )); then printf '[DENEME] %s (uygulanmadı)\n' "$*"; else step_done "$*"; fi; }

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    status | durum
        Durum raporu: device-mapper-multipath paketi, multipathd servisi
        (çalışıyor mu, açılışta etkin mi, soketi erişilebilir mi), harita
        ve yol sayısı, failed/faulty yol sayısı ve 'multipath -ll' özeti.
        Salt okunurdur. root olmadan da çalışır, ancak yol/harita bilgileri
        eksik çıkar; tam rapor için 'sudo' ile çalıştırın.
        Hatalı yol bulunsa bile ÇIKIŞ KODU 0'dır (rapor komutudur).

    dump-config | config [--out DOSYA]
        ETKİN multipath yapılandırmasını döker. Bu çıktı
        $MULTIPATH_CONF ile AYNI DEĞİLDİR: derlenmiş
        varsayılanları ve aygıt (device) tablosunu da içerir; bir aygıt
        için gerçekte hangi ayarın geçerli olduğunu görmenin tek yolu
        budur.
        Öncelik sırası: 'multipathd show config', olmazsa
        'echo show config | multipathd -k' (eski sürümler), olmazsa
        'multipath -t' (daemon çalışmıyorken).
        --out verilmezse çıktı stdout'a yazılır.

    snapshot | yedek [--dir DIZIN] [--label ETIKET]
        Değişiklik öncesi/sonrası karşılaştırma için zaman damgalı bir
        dizine şunları yazar:
          multipath.conf                (dosyanın birebir kopyası)
          multipathd-show-config.txt    (etkin yapılandırma)
          multipath-ll.txt              (topoloji ve yol durumları)
          dmsetup-ls-tree.txt           (device-mapper aygıt ağacı)
          dmsetup-table.txt             (device-mapper hedef tabloları)
          lsblk.txt                     (blok aygıt listesi)
        Dizin adı: DIZIN/multipath-<YYYYAAGG-SSDDss>[-ETIKET]
        --dir verilmezse $DEFAULT_SNAP_DIR kullanılır.
        --label yalnızca harf, rakam, nokta, alt çizgi ve tire içerebilir.
        Bu komut 'apply' tarafından OTOMATİK olarak çağrılır.

    apply | uygula --conf DOSYA [--dir DIZIN] [--dry-run] [-y|--yes]
        Yeni bir multipath.conf dosyasını GÜVENLİ biçimde uygular:
          1) DOSYA yapısal sözdizimi denetiminden geçirilir (süslü
             parantez dengesi, kapanmamış tırnak, tanınmayan üst düzey
             bölüm). Hata varsa hiçbir şey değişmez (çıkış 2).
          2) Değişiklik öncesi anlık görüntü alınır (bkz. snapshot).
          3) DOSYA $MULTIPATH_CONF olarak kurulur (izin 0600).
          4) 'multipath -t' ile GERÇEK ayrıştırıcı doğrulaması yapılır;
             reddedilirse yedekten otomatik geri alınır (çıkış 1).
          5) 'multipathd reconfigure' (olmazsa 'multipath -r') çalıştırılır.
          6) ${SETTLE_SECONDS}s beklenip yol ve harita sayısı ÖNCEKİYLE karşılaştırılır.
        Yol sayısı AZALDIYSA yüksek sesle uyarı verilir, geri alma komutu
        gösterilir ve çıkış kodu 1 olur.

    remove | sil --mpath AD [--dry-run] [-y|--yes]
        YIKICI. Bir multipath haritasını ve altındaki SCSI yollarını
        işletim sisteminden kaldırır:
          1) Alttaki yollar 'multipath -ll AD' çıktısından tespit edilir,
          2) 'multipath -f AD' ile harita kaldırılır,
          3) her yol için /sys/block/<sdX>/device/delete dosyasına 1 yazılır.
        Onay ister (TTY yoksa -y zorunludur). Harita kullanımdaysa önce
        umount / lvchange -an / vgchange -an / vgexport yapılmalıdır.
        DİKKAT: --dry-run bile root ister; alttaki yolları listeleyen
        'multipath -ll' root yetkisi olmadan boş çıkar ve deneme raporu
        yanıltıcı olurdu.
        İşlem sonunda depolama ünitesinde LUN eşlemesinin de kaldırılması
        gerektiği hatırlatılır - bu yapılmazsa aygıtlar bir sonraki
        taramada geri gelir.

    initramfs-add | initramfs [--kernel SÜRÜM] [--dry-run]
        'dracut --force --add multipath' ile initramfs'e multipath desteği
        ekler. Mevcut görüntü ÖNCE yedeklenir:
          $BOOT_DIR/initramfs-<sürüm>.img.<zaman>.multipath-manager.bak
        dracut başarısız olursa yedekten otomatik geri alınır.
        --kernel verilmezse çalışan çekirdek ('uname -r') kullanılır.
        --dry-run yalnızca okuma yapar, root gerektirmez.
        Etkili olması için YENİDEN BAŞLATMA gerekir.

    gen-aliases | alias-uret --file CSV [--out DOSYA]
        'alias,wwid' satırlarından doğrulanmış multipaths { } bloğu üretir.

    wwid <aygıt> [--add]
        Aygıtın WWID'sini gösterir; --add ile 'multipath -a' (wwids dosyası).

    version | help

TÜRKÇE SEÇENEK KARŞILIKLARI
    --out    = --cikti          --dir     = --dizin
    --label  = --etiket         --conf    = --yapilandirma
    --mpath  = --harita         --kernel  = --cekirdek
    --dry-run = --deneme        -y|--yes  = --evet

ÇIKIŞ KODLARI
    0  başarılı
    1  ÇALIŞMA hatası:
         - device-mapper-multipath / dmsetup / dracut kurulu değil
         - root yetkisi yok
         - multipath -t yeni yapılandırmayı reddetti (geri alındı)
         - apply sonrası YOL SAYISI AZALDI
         - kaldırılacak harita sistemde yok
         - multipath -f başarısız (harita kullanımda)
         - dracut başarısız (geri alındı)
         - kullanıcı onay isteminde 'hayır' dedi
    2  KULLANIM hatası:
         - bilinmeyen komut ya da seçenek
         - zorunlu argüman eksik (--conf, --mpath)
         - değer bekleyen seçeneğe değer verilmemiş
         - --conf ile verilen dosya yok / okunamıyor / boş
         - --conf dosyası sözdizimi ön denetiminden geçemedi
         - geçersiz etiket, harita adı ya da çekirdek sürümü
         - TTY yokken onay gerekmesi (-y/--yes kullanın)

ÖRNEKLER
    # Durum
    sudo $SCRIPT_NAME status
    $SCRIPT_NAME durum

    # Etkin yapılandırmayı incele / kaydet
    sudo $SCRIPT_NAME dump-config
    sudo $SCRIPT_NAME config --out /root/etkin-multipath.txt

    # Değişiklik öncesi elle yedek
    sudo $SCRIPT_NAME snapshot --label dorado-oncesi
    sudo $SCRIPT_NAME yedek --dir /root/tmp --etiket bakim

    # Yeni yapılandırmayı önce dene, sonra uygula
    sudo $SCRIPT_NAME apply --conf /root/multipath.conf.yeni --dry-run
    sudo $SCRIPT_NAME uygula --conf /root/multipath.conf.yeni --yes

    # LUN kaldırma (önce dene)
    sudo $SCRIPT_NAME remove --mpath mpathg --dry-run
    sudo $SCRIPT_NAME sil --harita mpathg --evet

    # initramfs'e multipath ekle
    sudo $SCRIPT_NAME initramfs-add --dry-run
    sudo $SCRIPT_NAME initramfs --kernel 5.14.0-427.el9.x86_64

NOTLAR
    * ETKİN YAPILANDIRMA ile DOSYA farklıdır. $MULTIPATH_CONF
      çoğu kurulumda birkaç satırdır; gerçekte geçerli olan ayarlar
      derlenmiş varsayılanlar + aygıt tablosu + dosya birleşimidir.
      Bir ayarın neden beklendiği gibi çalışmadığını anlamak için daima
      '$SCRIPT_NAME dump-config' çıktısına bakın.

    * SÖZDİZİMİ DOĞRULAMASI İKİ AŞAMALIDIR. 'multipath -t' yalnızca
      $MULTIPATH_CONF dosyasını okur; keyfi bir dosyayı
      doğrulayan bir seçeneği yoktur. Bu yüzden 'apply' önce kendi
      yapısal denetimini yapar (dosya kurulmadan), sonra kurup gerçek
      ayrıştırıcıyı çalıştırır ve gerekirse geri alır.

    * YOL SAYISI KARŞILAŞTIRMASI 'apply' komutunun en önemli
      güvenlik ağıdır. Yanlış bir blacklist kuralı, hiçbir hata vermeden
      LUN'ların yarısını görünmez yapabilir; bunu ancak sayım yakalar.
      Sayım ${SETTLE_SECONDS}s bekledikten sonra yapılır, çünkü 'reconfigure'
      sonrası yollar anında geri gelmez.

    * REMOVE İŞLEMİ TEK BAŞINA YETMEZ. Sunucu tarafı temizlendikten
      sonra depolama ünitesinde LUN eşlemesi (host mapping) kaldırılmazsa,
      bir sonraki 'rescan-scsi-bus.sh' ya da yeniden başlatma aygıtları
      geri getirir.

    * KÖK DOSYA SİSTEMİ MULTIPATH ÜZERİNDEYSE, multipath.conf
      değişikliğinden sonra 'initramfs-add' de çalıştırılmalıdır; aksi
      hâlde açılışta initramfs içindeki ESKİ yapılandırma kullanılır.

    * BU SCRIPT LVM/VG KATMANINA DOKUNMAZ. Eski scriptlerdeki
      vgexport / lvchange / pvchange adımları bilinçli olarak dışarıda
      bırakıldı: multipath yönetimi ile hacim yönetimi ayrı sorumluluklardır
      ve tek komutta birleştirilmeleri geri alınamaz hatalara yol açıyordu.
EOF
}

# Yönetilen yapılandırma dosyası.
readonly MULTIPATH_CONF="/etc/multipath.conf"

# Anlık görüntülerin varsayılan üst dizini (--dir ile değiştirilebilir).
readonly DEFAULT_SNAP_DIR="/var/backups/multipath-manager"

# initramfs görüntülerinin bulunduğu dizin.
readonly BOOT_DIR="/boot"

# apply sırasında konur, multipathd yeni ayarı yükleyince kaldırılır.
readonly YUKLENMEDI="/run/multipath-manager.yuklenmedi"

# 'apply' sonrası 'multipathd reconfigure' çalıştıktan sonra yolların
# yeniden keşfedilmesi için beklenecek süre (saniye). Bu süre dolmadan
# sayım yapılırsa yollar geçici olarak eksik görünür ve boş yere alarm
# üretilir.
readonly SETTLE_SECONDS=5

# multipath.conf içinde tanınan üst düzey bölümler. Sözdizimi ön
# denetiminde bunun dışındaki bir üst düzey ad hata sayılır.
readonly KNOWN_SECTIONS="defaults blacklist blacklist_exceptions devices multipaths overrides"



# die()       : ÇALIŞMA hatası  -> çıkış 1
# die_usage() : KULLANIM hatası -> çıkış 2


# Komut çalıştırmayı etkileyen genel durum.

# Bulunan araçların tam yolları (resolve_tools ile doldurulur).
MP_BIN=''
MPD_BIN=''

# Etkin yapılandırmayı dökmek için seçilen komut (pick_config_cmd doldurur).
declare -a CONFIG_CMD=()

# En son alınan anlık görüntünün dizini ve içindeki multipath.conf kopyası.
# Alt kabukta değil ANA KABUKTA doldurulur; "$(do_snapshot)" biçiminde
# çağrılsaydı değerler çağırana ulaşmazdı.
SNAPSHOT_DIR=''
SNAPSHOT_CONF=''

#------------------------------------------------------------------------------
# Ortak yardımcılar
#------------------------------------------------------------------------------


# printf '%-20s' BAYT sayar; 'Harita sayısı', 'Hatalı yol' gibi Türkçe
# karakterli etiketlerde sütunlar kayar. ${#s} bash'te KARAKTER sayar.

hr() {
    local w="${1:-72}" i=0 line=''
    while (( i < w )); do
        line+='-'
        i=$(( i + 1 ))
    done
    printf '%s\n' "$line"
    return 0
}

# Onay. TTY yoksa ve --yes verilmemişse DURUR (çıkış 2). Sessizce
# "iptal edildi" deyip 0 dönmek, cron'da hiçbir şey yapmayan bir
# çalıştırmayı başarı gibi gösterirdi.

# Deneme modunda onay sorulmaz: zaten hiçbir şey değişmeyecektir.
confirm_or_exit() {
    local prompt="$1"
    if (( DRY_RUN )); then
        log "[DENEME] Onay sorulmadı (deneme modu): $prompt"
        return 0
    fi
    if confirm "$prompt"; then
        return 0
    fi
    log "İşlem kullanıcı tarafından iptal edildi."
    exit 1
}


# Sistemi DEĞİŞTİREN komutları çalıştırır. Deneme modunda yalnızca ne
# yapılacağını yazar; GEÇMİŞ ZAMAN kullanılmaz.
run_change() {
    if (( DRY_RUN )); then
        printf '%s [DENEME] %s (uygulanmadı)\n' "$(date '+%F %T')" "$*"
        return 0
    fi
    _log_arm
    log "Çalıştırılıyor: $*"
    "$@"
}

#------------------------------------------------------------------------------
# Araç tespiti ve bağımlılık kontrolü
#------------------------------------------------------------------------------

# multipath/multipathd /usr/sbin altındadır ve root olmayan kullanıcının
# PATH'inde bulunmayabilir; bu yüzden mutlak yollar da denenir.
resolve_tools() {
    local c
    MP_BIN=''
    MPD_BIN=''
    for c in multipath /usr/sbin/multipath /sbin/multipath; do
        if have "$c"; then
            MP_BIN="$c"
            break
        fi
    done
    for c in multipathd /usr/sbin/multipathd /sbin/multipathd; do
        if have "$c"; then
            MPD_BIN="$c"
            break
        fi
    done
    return 0
}

# EKSİK ARAÇ bir ÇALIŞMA hatasıdır (çıkış 1), kullanım hatası değil.
# Bu kontrol her zaman argüman doğrulamasından SONRA çağrılır: eksik
# argüman "multipath kurulu değil" diye raporlanmamalıdır.
require_multipath() {
    resolve_tools
    if [[ -z $MP_BIN ]]; then
        err "'multipath' komutu bulunamadı; bu makinede device-mapper-multipath kurulu değil."
        err "Kurulum:  sudo dnf install -y device-mapper-multipath"
        err "Kurulum sonrası:  sudo mpathconf --enable --with_multipathd y"
        die "Gerekli araç eksik olduğu için işlem yapılamadı."
    fi
    return 0
}

require_dmsetup() {
    if ! have_cmd dmsetup; then
        die "'dmsetup' komutu bulunamadı. device-mapper paketi kurulu olmalı."
    fi
    return 0
}

# Deneme modunda eksik araç ÖLÜMCÜL DEĞİLDİR: yönetici, aracı kurmadan da
# hangi komutların çalışacağını görebilmelidir (ev kuralı). Gerçek
# çalıştırmada davranış require_* ile aynıdır (eksik araç -> çıkış 1).
require_multipath_soft() {
    if (( DRY_RUN )); then
        resolve_tools
        if [[ -z $MP_BIN ]]; then
            warn "'multipath' bu makinede kurulu değil; deneme modunda yalnızca yapılacaklar gösteriliyor."
            return 0
        fi
        return 0
    fi
    require_multipath
}

require_dracut_soft() {
    if (( DRY_RUN )) && ! have_cmd dracut; then
        warn "'dracut' bu makinede kurulu değil; deneme modunda yalnızca yapılacaklar gösteriliyor."
        return 0
    fi
    require_dracut
}

require_dracut() {
    if ! have_cmd dracut; then
        die "'dracut' komutu bulunamadı. dracut paketi kurulu olmalı."
    fi
    return 0
}

# multipathd soketine erişilebiliyor mu? (Daemon çalışmıyorsa ya da root
# değilsek başarısız olur.) Yan etkisiz, çıkış kodu döner.
mpd_alive() {
    [[ -n $MPD_BIN ]] || return 1
    "$MPD_BIN" show daemon >/dev/null 2>&1
}

# Eski multipath-tools sürümlerinde 'multipathd show config' yerine
# 'echo "show config" | multipathd -k' kullanılır.
mpd_k_show_config() {
    printf 'show config\n' | "$MPD_BIN" -k
}

# Etkin yapılandırmayı dökecek komutu SEÇER (çalıştırmaz). Böylece
# çıktının yarısı bir yöntemden, yarısı diğerinden gelmez.
pick_config_cmd() {
    CONFIG_CMD=()
    if [[ -n $MPD_BIN ]] && "$MPD_BIN" show config >/dev/null 2>&1; then
        CONFIG_CMD=("$MPD_BIN" show config)
        return 0
    fi
    if [[ -n $MPD_BIN ]] && mpd_k_show_config >/dev/null 2>&1; then
        CONFIG_CMD=(mpd_k_show_config)
        return 0
    fi
    # Daemon yoksa/erişilemiyorsa: 'multipath -t' de varsayılanlarla
    # birleşmiş etkin yapılandırmayı basar (çalışan daemon'ın belleğindeki
    # hâli DEĞİL, dosyadan yeniden hesaplanmış hâli).
    if [[ -n $MP_BIN ]] && "$MP_BIN" -t >/dev/null 2>&1; then
        CONFIG_CMD=("$MP_BIN" -t)
        return 0
    fi
    return 1
}

#------------------------------------------------------------------------------
# Sayım ve durum yardımcıları
#
# DİKKAT: Bu fonksiyonlar $( ) içinde çağrıldığı için die ÇAĞIRMAZLAR;
# hata durumunda 0 basarlar. 'grep -c' değeri basıp sıfır dışı çıkabildiği
# için de asla 'komut || echo 0' yazılmaz - bu iki satır üretirdi.
#------------------------------------------------------------------------------

# multipath -ll çıktısındaki yol (path) satırlarını sayar.
# Yol satırı H:C:T:L biçiminde bir alan içerir: "1:0:0:1 sdb 8:16 active".
count_paths() {
    local n=''
    if mpd_alive; then
        n="$("$MPD_BIN" show paths raw format %d 2>/dev/null |
             awk 'NF { c++ } END { print c + 0 }')" || n=''
    fi
    if [[ ! $n =~ ^[0-9]+$ ]]; then
        n="$("$MP_BIN" -ll 2>/dev/null |
             awk '{ for (i = 1; i <= NF; i++)
                        if ($i ~ /^[0-9]+:[0-9]+:[0-9]+:[0-9]+$/) { c++; break } }
                  END { print c + 0 }')" || n=''
    fi
    if [[ ! $n =~ ^[0-9]+$ ]]; then
        n=0
    fi
    printf '%s' "$n"
    return 0
}

# Multipath haritalarını sayar. dmsetup varsa en güvenilir kaynak odur.
count_maps() {
    local n=''
    if have_cmd dmsetup; then
        n="$(dmsetup ls --target multipath 2>/dev/null |
             awk '$0 !~ /No devices found/ && NF { c++ } END { print c + 0 }')" || n=''
    fi
    if [[ ! $n =~ ^[0-9]+$ ]]; then
        n="$("$MP_BIN" -ll 2>/dev/null |
             awk '/^[^[:space:]]/ && / dm-[0-9]+/ { c++ } END { print c + 0 }')" || n=''
    fi
    if [[ ! $n =~ ^[0-9]+$ ]]; then
        n=0
    fi
    printf '%s' "$n"
    return 0
}

# failed/faulty durumundaki yol satırlarını sayar.
count_failed_paths() {
    local n=''
    n="$("$MP_BIN" -ll 2>/dev/null |
         awk '/^[[:space:]]*[|`+-]/ && (/failed/ || /faulty/) { c++ } END { print c + 0 }')" || n=''
    if [[ ! $n =~ ^[0-9]+$ ]]; then
        n=0
    fi
    printf '%s' "$n"
    return 0
}

# systemctl is-active durumu BASIP sıfır dışı çıkar. 'is-active x || echo
# bilinmiyor' yazılsaydı İKİ satır ("inactive" + "bilinmiyor") üretirdi.
svc_state() {
    local unit="$1" st=''
    if have_cmd systemctl; then
        st="$(systemctl is-active "$unit" 2>/dev/null)" || true
    fi
    if [[ -z $st ]]; then
        st="bilinmiyor"
    fi
    printf '%s' "$st"
    return 0
}

svc_enabled() {
    local unit="$1" st=''
    if have_cmd systemctl; then
        st="$(systemctl is-enabled "$unit" 2>/dev/null)" || true
    fi
    if [[ -z $st ]]; then
        st="bilinmiyor"
    fi
    printf '%s' "$st"
    return 0
}

pkg_version() {
    local v=''
    if have_cmd rpm; then
        v="$(rpm -q device-mapper-multipath 2>/dev/null)" || v=''
    fi
    if [[ -z $v || $v == *"not installed"* ]]; then
        v="bilinmiyor"
    fi
    printf '%s' "$v"
    return 0
}

#------------------------------------------------------------------------------
# multipath.conf sözdizimi ön denetimi
#
# 'multipath -t' yalnızca /etc/multipath.conf dosyasını okur; keyfi bir
# dosyayı doğrulayan bir seçeneği yoktur. Bu yüzden 'apply' iki aşamalı
# çalışır:
#   1) Burada YAPISAL ön denetim (süslü parantez dengesi, kapanmamış
#      tırnak, tanınmayan üst düzey bölüm) - dosya KURULMADAN önce.
#   2) Kurulumdan sonra gerçek ayrıştırıcı ('multipath -t'); başarısız
#      olursa yedekten geri alınır.
#------------------------------------------------------------------------------

# Bulunan hataları satır satır stdout'a basar; hata yoksa hiçbir şey basmaz.
# $( ) içinden çağrıldığı için die ÇAĞIRMAZ.
conf_precheck_errors() {
    local file="$1"
    awk -v seclist="$KNOWN_SECTIONS" '
        BEGIN {
            n = split(seclist, a, " ")
            for (k = 1; k <= n; k++) ok[a[k]] = 1
            depth = 0
            opened = 0
        }
        {
            # Yorumları at. Çift tırnak içindeki "#" yorum DEĞİLDİR.
            out = ""
            inq = 0
            len = length($0)
            for (i = 1; i <= len; i++) {
                c = substr($0, i, 1)
                if (c == "\"") { inq = 1 - inq; out = out c; continue }
                if ((c == "#" || c == "!") && inq == 0) break
                out = out c
            }
            if (inq == 1)
                printf "satır %d: kapanmamış çift tırnak\n", NR

            # Üst düzeyde (depth 0) yalnızca tanınan bölüm adları olabilir.
            if (depth == 0) {
                t = out
                gsub(/^[ \t]+/, "", t)
                gsub(/[ \t]+$/, "", t)
                if (t != "") {
                    split(t, w, /[ \t{}]/)
                    if (w[1] != "" && !(w[1] in ok))
                        printf "satır %d: tanınmayan üst düzey bölüm: %s\n", NR, w[1]
                }
            }

            # Süslü parantez dengesi.
            len = length(out)
            for (i = 1; i <= len; i++) {
                c = substr(out, i, 1)
                if (c == "{") {
                    depth++
                    if (depth == 1) opened = NR
                } else if (c == "}") {
                    depth--
                    if (depth < 0) {
                        printf "satır %d: fazladan kapanış parantezi }\n", NR
                        depth = 0
                    }
                }
            }
        }
        END {
            if (depth > 0)
                printf "dosya sonu: %d adet kapanmamış { (en dıştaki açılış satır %d)\n", depth, opened
        }
    ' "$file"
    return 0
}

#------------------------------------------------------------------------------
# Anlık görüntü (snapshot)
#------------------------------------------------------------------------------

# capture <hedef-dosya> <açıklama> <komut...>
# Komut başarısız olsa bile dosya oluşur ve içinde hata metni bulunur;
# böylece anlık görüntü "eksik dosya" yüzünden yarıda kalmaz.
capture() {
    local out="$1" desc="$2"
    shift 2
    {
        printf '# %s\n' "$desc"
        printf '# komut : %s\n' "$*"
        printf '# tarih : %s\n' "$(date '+%F %T')"
        printf '# konak : %s\n\n' "$(uname -n)"
    } > "$out"
    if "$@" >> "$out" 2>&1; then
        log "  yazıldı : ${out##*/}"
    else
        warn "  '$*' başarısız oldu; hata metni ${out##*/} içine yazıldı."
    fi
    return 0
}

# Anlık görüntüyü ALIR. Sonucu SNAPSHOT_DIR / SNAPSHOT_CONF genel
# değişkenleriyle döndürür; "$(do_snapshot)" biçiminde çağrılsaydı alt
# kabukta çalışır ve değerler çağırana ULAŞMAZDI.
do_snapshot() {
    local base="$1" label="$2" ts dir
    ts="$(date '+%Y%m%d-%H%M%S')"
    dir="$base/multipath-$ts"
    if [[ -n $label ]]; then
        dir="$dir-$label"
    fi

    if (( DRY_RUN )); then
        SNAPSHOT_DIR="$dir"
        SNAPSHOT_CONF=''
        step_done "Anlık görüntünün alınması: $dir"
        return 0
    fi
    if [[ -e $dir ]]; then
        die "Anlık görüntü dizini zaten var: $dir"
    fi
    if ! mkdir -p "$dir"; then
        die "Anlık görüntü dizini oluşturulamadı: $dir"
    fi
    if ! chmod 0700 "$dir"; then
        warn "Dizin izinleri 0700 yapılamadı: $dir"
    fi

    log "Anlık görüntü dizini: $dir"

    SNAPSHOT_DIR="$dir"
    SNAPSHOT_CONF=''

    if [[ -f $MULTIPATH_CONF ]]; then
        # -L: dosya bir sembolik bağ ise bağın kendisi değil, gösterdiği dosyanın içeriği yedeklenir.
        if cp -aL -- "$MULTIPATH_CONF" "$dir/multipath.conf"; then
            SNAPSHOT_CONF="$dir/multipath.conf"
            log "  yazıldı : multipath.conf"
        else
            die "$MULTIPATH_CONF yedeklenemedi ($dir); hiçbir şey değiştirilmedi. Diskte yer olup olmadığına bakın."
        fi
    else
        printf '# %s dosyası YOKTU (varsayılanlar kullanılıyordu).\n' "$MULTIPATH_CONF" \
            > "$dir/multipath.conf.YOK"
        warn "$MULTIPATH_CONF yok; yalnızca varsayılanlar geçerliydi."
    fi

    if pick_config_cmd; then
        capture "$dir/multipathd-show-config.txt" \
            "Etkin (varsayılanlarla birleşmiş) multipath yapılandırması" \
            "${CONFIG_CMD[@]}"
    else
        warn "Etkin yapılandırma alınamadı (multipathd erişilemiyor, 'multipath -t' de başarısız)."
    fi

    capture "$dir/multipath-ll.txt" "Multipath topolojisi ve yol durumları" \
        "$MP_BIN" -ll

    if have_cmd dmsetup; then
        capture "$dir/dmsetup-ls-tree.txt" "device-mapper aygıt ağacı" \
            dmsetup ls --tree
        capture "$dir/dmsetup-table.txt" "device-mapper hedef tabloları" \
            dmsetup table
    else
        warn "dmsetup yok; dmsetup çıktıları alınamadı."
    fi

    if have_cmd lsblk; then
        capture "$dir/lsblk.txt" "Blok aygıt listesi" \
            lsblk -o NAME,KNAME,SIZE,TYPE,MOUNTPOINT,WWN,VENDOR,MODEL
    else
        warn "lsblk yok; blok aygıt listesi alınamadı."
    fi

    return 0
}

#------------------------------------------------------------------------------
# Komut: status | durum
#------------------------------------------------------------------------------

cmd_status() {
    while (( $# )); do
        case "$1" in
            -h|--help) usage; exit 0 ;;
            --) shift; break ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *)  die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Bağımlılık
    require_multipath

    # 2) Yetki: 'status' salt okunurdur ama multipath -ll ve multipathd
    #    soketi root ister. Root değilsek DURMAYIZ, eksik bilgiyle raporlarız.
    if (( EUID != 0 )); then
        warn "root değilsiniz; yol/harita bilgileri eksik ya da boş olabilir."
        warn "Tam rapor için: sudo $SCRIPT_NAME status"
    fi

    local st_active st_enabled pkg maps paths failed
    st_active="$(svc_state multipathd.service)"
    st_enabled="$(svc_enabled multipathd.service)"
    pkg="$(pkg_version)"
    maps="$(count_maps)"
    paths="$(count_paths)"
    failed="$(count_failed_paths)"

    hr
    printf '%s DM-Multipath durumu (%s)\n' "$SCRIPT_NAME" "$(uname -n)"
    hr

    pad "Paket"          20; printf ': %s\n' "$pkg"
    pad "multipath"      20; printf ': %s\n' "$MP_BIN"
    pad "multipathd"     20; printf ': %s\n' "${MPD_BIN:-bulunamadı}"
    pad "Servis durumu"  20; printf ': %s (açılışta: %s)\n' "$st_active" "$st_enabled"

    if mpd_alive; then
        pad "Daemon soketi"  20; printf ': %serişilebilir%s\n' "$C_GRN" "$C_RESET"
    else
        pad "Daemon soketi"  20; printf ': erişilemiyor\n'
    fi

    pad "Harita sayısı"  20; printf ': %s\n' "$maps"
    pad "Yol sayısı"     20; printf ': %s\n' "$paths"

    pad "Hatalı yol"     20
    if (( failed > 0 )); then
        printf ': %s%s (failed/faulty)%s\n' "$C_RED" "$failed" "$C_RESET"
    else
        printf ': %s0%s\n' "$C_GRN" "$C_RESET"
    fi

    pad "Yapılandırma"   20
    if [[ -f $MULTIPATH_CONF ]]; then
        printf ': %s\n' "$MULTIPATH_CONF"
    else
        printf ': %s YOK (yalnızca varsayılanlar geçerli)\n' "$MULTIPATH_CONF"
    fi

    printf '\n'
    hr
    printf 'multipath -ll\n'
    hr
    if "$MP_BIN" -ll 2>&1 | sed 's/^/  /'; then
        :
    else
        warn "'multipath -ll' çıktısı alınamadı."
    fi

    if [[ $st_active != "active" ]]; then
        printf '\n'
        warn "multipathd servisi çalışmıyor (durum: $st_active)."
        warn "Başlatmak için: sudo systemctl enable --now multipathd"
    fi

    if (( failed > 0 )); then
        printf '\n'
        err "$failed adet failed/faulty yol var."
        err "İnceleyin: sudo multipath -ll  |  sudo journalctl -u multipathd -n 100"
        err "Yolları yeniden denemek için: sudo multipathd reinstate path <sdX>"
    fi

    # 'status' bir RAPORDUR: hatalı yol bulunsa bile çıkış kodu 0'dır.
    # İzleme sistemlerinde 'Hatalı yol' satırı ayrıştırılmalıdır.
    return 0
}

#------------------------------------------------------------------------------
# Komut: dump-config | config
#------------------------------------------------------------------------------

cmd_dump_config() {
    local out=''

    while (( $# )); do
        case "$1" in
            --out|--cikti)
                optval "$@"; out=$2; shift 2 ;;
            -h|--help) usage; exit 0 ;;
            --) shift; break ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *)  die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması
    if [[ -n $out ]]; then
        local outdir="${out%/*}"
        if [[ $outdir == "$out" ]]; then
            outdir="."
        fi
        if [[ ! -d $outdir ]]; then
            die_usage "--out için hedef dizin yok: $outdir"
        fi
        if [[ ! -w $outdir ]]; then
            die_usage "--out için hedef dizine yazılamıyor: $outdir"
        fi
    fi

    # 2) Bağımlılık
    require_multipath

    if ! pick_config_cmd; then
        err "Etkin yapılandırma alınamadı."
        if (( EUID != 0 )); then
            err "multipathd soketi ve 'multipath -t' root yetkisi ister."
            err "Deneyin: sudo $SCRIPT_NAME dump-config"
        else
            err "multipathd çalışmıyor olabilir: sudo systemctl status multipathd"
        fi
        die "Yapılandırma dökümü üretilemedi."
    fi

    log "Kullanılan yöntem: ${CONFIG_CMD[*]}"
    log "NOT: Bu çıktı ETKİN yapılandırmadır; $MULTIPATH_CONF ile aynı DEĞİLDİR."
    log "     Derlenmiş varsayılanları ve aygıt tablosunu da içerir."

    if [[ -n $out ]]; then
        {
            printf '# Etkin multipath yapılandırması\n'
            printf '# komut : %s\n' "${CONFIG_CMD[*]}"
            printf '# tarih : %s\n' "$(date '+%F %T')"
            printf '# konak : %s\n\n' "$(uname -n)"
        } > "$out"
        if ! "${CONFIG_CMD[@]}" >> "$out" 2>&1; then
            die "Yapılandırma dökümü başarısız; kısmi çıktı: $out"
        fi
        log "${C_GRN}Yazıldı:${C_RESET} $out"
    else
        if ! "${CONFIG_CMD[@]}"; then
            die "Yapılandırma dökümü başarısız."
        fi
    fi

    return 0
}

#------------------------------------------------------------------------------
# Komut: snapshot | yedek
#------------------------------------------------------------------------------

cmd_snapshot() {
    local base="$DEFAULT_SNAP_DIR" label=''

    while (( $# )); do
        case "$1" in
            --dir|--dizin)
                optval "$@"; base=$2; shift 2 ;;
            --label|--etiket)
                optval "$@"; label=$2; shift 2 ;;
            -h|--help) usage; exit 0 ;;
            --) shift; break ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *)  die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması
    [[ -n $base ]] || die_usage "--dir boş olamaz."
    if [[ -n $label && ! $label =~ ^[A-Za-z0-9._-]{1,40}$ ]]; then
        die_usage "Geçersiz etiket: '$label' (izin verilen: harf, rakam, . _ - ; en fazla 40 karakter)."
    fi

    # 2) Bağımlılık
    require_multipath

    # 3) Yetki
    require_root "snapshot --dir $base"

    do_snapshot "$base" "$label"
    if (( DRY_RUN )); then return 0; fi

    log "${C_GRN}Anlık görüntü tamamlandı:${C_RESET} $SNAPSHOT_DIR"
    log "İçeriği görmek için: ls -l $SNAPSHOT_DIR"
    return 0
}

#------------------------------------------------------------------------------
# Komut: apply | uygula
#------------------------------------------------------------------------------

cmd_apply() {
    local conf='' base="$DEFAULT_SNAP_DIR"

    while (( $# )); do
        case "$1" in
            --conf|--yapilandirma)
                optval "$@"; conf=$2; shift 2 ;;
            --dir|--dizin)
                optval "$@"; base=$2; shift 2 ;;
            --dry-run|--deneme) DRY_RUN=1; shift ;;
            -y|--yes|--evet)    ASSUME_YES=1; shift ;;
            -h|--help) usage; exit 0 ;;
            --) shift; break ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *)  die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması - bağımlılık ve yetki kontrolünden ÖNCE.
    #    Eksik/okunamayan dosya "multipath kurulu değil" diye raporlanmamalı.
    [[ -n $conf ]] || die_usage "--conf zorunludur (örn. --conf /root/multipath.conf.yeni)."
    [[ -n $base ]] || die_usage "--dir boş olamaz."

    if [[ ! -e $conf ]]; then
        die_usage "Yapılandırma dosyası yok: $conf"
    fi
    if [[ ! -f $conf ]]; then
        die_usage "Yapılandırma dosyası düzenli bir dosya değil: $conf"
    fi
    if [[ ! -r $conf ]]; then
        die_usage "Yapılandırma dosyası okunamıyor: $conf"
    fi
    if [[ ! -s $conf ]]; then
        die_usage "Yapılandırma dosyası boş: $conf"
    fi

    # Aynı dosyayı kendi üstüne kurmaya çalışmak anlamsızdır.
    local conf_abs='' target_abs=''
    conf_abs="$(readlink -f -- "$conf" 2>/dev/null)" || conf_abs="$conf"
    target_abs="$(readlink -f -- "$MULTIPATH_CONF" 2>/dev/null)" || target_abs="$MULTIPATH_CONF"
    if [[ $conf_abs == "$target_abs" ]]; then
        die_usage "--conf ile verilen dosya doğrudan $MULTIPATH_CONF; ayrı bir dosya verin."
    fi

    # Yapısal sözdizimi ön denetimi (araç gerektirmez).
    local pre_errs=''
    pre_errs="$(conf_precheck_errors "$conf")" || pre_errs=''
    if [[ -n $pre_errs ]]; then
        err "Sözdizimi ön denetimi BAŞARISIZ: $conf"
        printf '%s\n' "$pre_errs" | sed 's/^/  /' >&2
        die_usage "Yapılandırma dosyası kurulmadı. Hataları düzeltip yeniden deneyin."
    fi
    log "Sözdizimi ön denetimi geçti: $conf"

    # 2) Bağımlılık
    require_multipath_soft

    # 3) Yetki - yalnızca gerçekten değiştiren yolda.
    if (( DRY_RUN == 0 )); then
        require_root "apply --conf $conf"
    fi

    if (( DRY_RUN && EUID != 0 )); then
        warn "root değilsiniz; deneme raporundaki yol/harita sayıları 0 çıkabilir."
        warn "Anlamlı bir deneme için: sudo $SCRIPT_NAME apply --conf $conf --dry-run"
    fi

    # Aynı dosya zaten kuruluysa yeniden kurulmaz. Son kurulumda multipathd yeni ayarı yükleyememişse
    # YUKLENMEDI işareti durur; o zaman iş yarım kalmış demektir ve sürdürülür.
    if (( ! FORCE )) && [[ ! -e $YUKLENMEDI ]] && cmp -s -- "$conf" "$MULTIPATH_CONF"; then
        step_skip "$MULTIPATH_CONF zaten '$conf' ile aynı (yeniden kurup yüklemek için --force)"
        return 0
    fi

    local paths_before maps_before
    paths_before="$(count_paths)"
    maps_before="$(count_maps)"
    log "Değişiklik öncesi: $paths_before yol / $maps_before harita"

    confirm_or_exit "$MULTIPATH_CONF dosyası '$conf' ile DEĞİŞTİRİLECEK. Devam edilsin mi?"

    if (( DRY_RUN )); then
        log "[DENEME] Anlık görüntü $base altına alınacak (uygulanmadı)."
        log "[DENEME] $conf dosyası $MULTIPATH_CONF olarak kurulacak (uygulanmadı)."
        log "[DENEME] 'multipath -t' ile gerçek ayrıştırıcı doğrulaması yapılacak (uygulanmadı)."
        log "[DENEME] 'multipathd reconfigure' çalıştırılacak (uygulanmadı)."
        log "[DENEME] ${SETTLE_SECONDS}s bekleyip yol sayısı $paths_before değeri ile karşılaştırılacak (uygulanmadı)."
        log "[DENEME] Hiçbir değişiklik yapılmadı."
        return 0
    fi

    # Yedek - apply'dan ÖNCE, otomatik.
    do_snapshot "$base" "apply-oncesi"
    local backup_conf="$SNAPSHOT_CONF"

    _log_arm
    : >"$YUKLENMEDI" 2>/dev/null || true
    # Hedef sembolik bağ ise bağ korunur, gösterdiği dosya yazılır.
    if ! install -m 0600 -- "$conf" "$target_abs"; then
        die "$MULTIPATH_CONF yazılamadı."
    fi
    log "${C_GRN}Kuruldu:${C_RESET} $MULTIPATH_CONF (kaynak: $conf)"

    # Gerçek ayrıştırıcı denetimi. Ön denetim yapısal hataları yakalar,
    # bu adım anahtar/değer düzeyindeki hataları yakalar.
    if ! "$MP_BIN" -t >/dev/null 2>&1; then
        err "'multipath -t' yeni yapılandırmayı REDDETTİ."
        "$MP_BIN" -t 2>&1 | sed 's/^/  /' >&2 || true
        if [[ -n $backup_conf && -f $backup_conf ]]; then
            if cp -a -- "$backup_conf" "$MULTIPATH_CONF"; then
                err "Eski yapılandırma geri alındı: $backup_conf -> $MULTIPATH_CONF"
                rm -f -- "$YUKLENMEDI"
            else
                err "GERİ ALMA BAŞARISIZ! Elle geri alın: cp -a $backup_conf $MULTIPATH_CONF"
            fi
        else
            if rm -f -- "$MULTIPATH_CONF"; then
                err "Önceden $MULTIPATH_CONF yoktu; yeni dosya kaldırıldı."
                rm -f -- "$YUKLENMEDI"
            fi
        fi
        die "Yapılandırma uygulanmadı. Anlık görüntü: $SNAPSHOT_DIR"
    fi
    # Tanınmayan anahtarda 'multipath -t' yalnız uyarı yazar ve 0 döner; o satırlar yok sayılır.
    local mp_warn
    mp_warn=$("$MP_BIN" -t 2>&1 | grep -E 'multipath\.conf[^|]*(line |\+)[0-9]+,' | sort -u || true)
    if [[ -n $mp_warn ]]; then
        warn "'multipath -t' şu satırları kabul etmedi; bu ayarlar UYGULANMADI:"
        printf '%s\n' "$mp_warn" | sed 's/^/  /' >&2
    else log "'multipath -t' doğrulaması geçti."; fi

    # Yeniden yapılandır. Daemon çalışıyorsa 'reconfigure', yoksa
    # 'multipath -r' (haritaları yeniden yükler).
    local reloaded=0
    if mpd_alive; then
        if "$MPD_BIN" reconfigure >/dev/null 2>&1; then
            log "multipathd yeniden yapılandırıldı (multipathd reconfigure)."
            reloaded=1
        fi
    fi
    if (( reloaded == 0 )); then
        warn "'multipathd reconfigure' çalışmadı; 'multipath -r' deneniyor."
        if "$MP_BIN" -r >/dev/null 2>&1; then
            log "Haritalar yeniden yüklendi (multipath -r)."
            reloaded=1
        fi
    fi
    if (( reloaded == 0 )); then
        warn "Yapılandırma dosyası kuruldu ama yeniden yükleme BAŞARISIZ oldu."
        warn "Elle deneyin: sudo systemctl reload multipathd"
    else rm -f -- "$YUKLENMEDI"; fi

    log "Yolların yeniden keşfi için ${SETTLE_SECONDS}s bekleniyor..."
    sleep "$SETTLE_SECONDS"

    local paths_after maps_after
    paths_after="$(count_paths)"
    maps_after="$(count_maps)"

    hr
    printf 'Karşılaştırma\n'
    hr
    pad "Yol sayısı"    20; printf ': %s -> %s\n' "$paths_before" "$paths_after"
    pad "Harita sayısı" 20; printf ': %s -> %s\n' "$maps_before" "$maps_after"
    pad "Anlık görüntü" 20; printf ': %s\n' "$SNAPSHOT_DIR"
    hr

    if (( paths_after < paths_before )); then
        printf '\n'
        err "################################################################"
        err "#  D İ K K A T :  Y O L   S A Y I S I   A Z A L D I           #"
        err "################################################################"
        err "Önce : $paths_before yol / $maps_before harita"
        err "Sonra: $paths_after yol / $maps_after harita"
        err "Kaybolan yol sayısı: $(( paths_before - paths_after ))"
        err ""
        err "Olası neden: yeni yapılandırmadaki blacklist / blacklist_exceptions"
        err "kuralları bazı aygıtları dışladı, ya da bir HBA yolu düştü."
        err ""
        if [[ -n $backup_conf && -f $backup_conf ]]; then
            err "GERİ ALMAK İÇİN:"
            err "  sudo cp -a $backup_conf $MULTIPATH_CONF"
            err "  sudo multipathd reconfigure"
        fi
        err "İNCELEMEK İÇİN:"
        err "  sudo multipath -ll"
        err "  diff -u $SNAPSHOT_DIR/multipath-ll.txt <(sudo multipath -ll)"
        err "  sudo journalctl -u multipathd -n 200 --no-pager"
        exit 1
    fi

    if (( maps_after < maps_before )); then
        warn "Harita sayısı azaldı ($maps_before -> $maps_after) ama yol sayısı korundu."
        warn "Takma ad (alias) değişmiş ya da haritalar birleşmiş olabilir. Kontrol edin."
    fi

    if (( paths_after > paths_before )); then
        log "Yol sayısı ARTTI ($paths_before -> $paths_after); önceden kara listede olan aygıtlar görünür oldu."
    fi

    local failed_after
    failed_after="$(count_failed_paths)"
    if (( failed_after > 0 )); then
        warn "$failed_after adet failed/faulty yol var: sudo multipath -ll"
    fi

    (( reloaded )) || die "Dosya kuruldu ama multipathd yeni ayarı YÜKLEMEDİ; eski ayar geçerli. Yedek: $SNAPSHOT_DIR"
    log "${C_GRN}Uygulama tamamlandı.${C_RESET} Yedek: $SNAPSHOT_DIR"
    return 0
}

#------------------------------------------------------------------------------
# Komut: remove | sil
#------------------------------------------------------------------------------

cmd_remove() {
    local mp=''

    while (( $# )); do
        case "$1" in
            --mpath|--harita)
                optval "$@"; mp=$2; shift 2 ;;
            --dry-run|--deneme) DRY_RUN=1; shift ;;
            -y|--yes|--evet)    ASSUME_YES=1; shift ;;
            -h|--help) usage; exit 0 ;;
            --) shift; break ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *)  die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması
    [[ -n $mp ]] || die_usage "--mpath zorunludur (örn. --mpath mpatha)."
    if [[ $mp == */* ]]; then
        die_usage "--mpath yol değil, harita ADI olmalı (örn. 'mpatha', '/dev/mapper/mpatha' değil)."
    fi
    if [[ ! $mp =~ ^[A-Za-z0-9._:+-]{1,64}$ ]]; then
        die_usage "Geçersiz harita adı: '$mp' (izin verilen: harf, rakam, . _ : + - ; en fazla 64 karakter)."
    fi

    # 2) Bağımlılık
    require_multipath_soft
    require_dmsetup

    # 3) Yetki - deneme modunda da gerekir: alttaki yolları listeleyebilmek
    #    için 'multipath -ll' root ister, aksi hâlde deneme raporu boş çıkar.
    require_root "remove --mpath $mp"

    local dev="/dev/mapper/$mp"
    if [[ ! -e $dev ]]; then
        err "Multipath haritası bulunamadı: $dev"
        err "Mevcut haritalar:"
        dmsetup ls --target multipath 2>/dev/null | sed 's/^/  /' >&2 || true
        die "Kaldırılacak harita yok."
    fi

    # Alttaki yolları TESPİT ET. Eski scriptteki 'egrep -v ... | sed | awk'
    # zinciri, takma adında 'size' geçen haritalarda yanlış aygıt üretiyordu.
    # Burada H:C:T:L alanı aranır ve HEMEN SONRASINDAKİ alan aygıt adıdır.
    local -a paths=()
    local line=''
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        paths+=("$line")
    done < <("$MP_BIN" -ll "$mp" 2>/dev/null |
             awk '{ for (i = 1; i < NF; i++)
                        if ($i ~ /^[0-9]+:[0-9]+:[0-9]+:[0-9]+$/) { print $(i + 1); break } }' |
             sort -u)

    hr
    printf 'Kaldırılacak harita : %s\n' "$mp"
    printf 'Aygıt               : %s\n' "$dev"
    printf 'Alttaki yol sayısı  : %s\n' "${#paths[@]}"
    if (( ${#paths[@]} )); then
        printf 'Yollar              : %s\n' "${paths[*]}"
    fi
    hr

    if (( ${#paths[@]} == 0 )); then
        warn "Harita altında SCSI yolu bulunamadı. Harita yine de kaldırılabilir,"
        warn "ancak sysfs 'delete' adımı atlanacak."
    fi

    # Kullanımda mı? Kaldırmadan önce açık tutucuları göster.
    local holders=''
    holders="$(dmsetup info -c --noheadings -o open "$mp" 2>/dev/null)" || holders=''
    if [[ $holders =~ ^[0-9]+$ ]] && (( holders > 0 )); then
        warn "Harita KULLANIMDA görünüyor (open count = $holders)."
        warn "Önce üstündeki dosya sistemini/LVM'i kaldırın:"
        warn "  umount ...   lvchange -an ...   vgchange -an ...   vgexport ..."
    fi

    err "Bu işlem YIKICIDIR: harita kaldırılacak ve ${#paths[@]} SCSI aygıtı"
    err "işletim sisteminden silinecektir. Aygıt üstündeki veriye erişim kesilir."
    confirm_or_exit "'$mp' haritası ve alttaki yollar KALDIRILSIN mı?"

    # Haritayı kaldır.
    if ! run_change "$MP_BIN" -f "$mp"; then
        err "'multipath -f $mp' başarısız oldu."
        err "Harita hâlâ kullanımda olabilir. Kontrol: sudo dmsetup info $mp"
        die "Harita kaldırılamadı; yollar SİLİNMEDİ."
    fi
    if (( DRY_RUN == 0 )); then
        log "${C_GRN}Harita kaldırıldı:${C_RESET} $mp"
    fi

    # Yolları işletim sisteminden sil.
    local d='' sysfs='' removed=0 skipped=0
    for d in "${paths[@]}"; do
        sysfs="/sys/block/$d/device/delete"
        if [[ ! -w $sysfs ]]; then
            if (( DRY_RUN )); then
                printf '%s [DENEME] %s dosyasına 1 yazılacak (uygulanmadı; şu an yok/yazılamıyor)\n' \
                    "$(date '+%F %T')" "$sysfs"
            else
                warn "$sysfs yok ya da yazılamıyor; '$d' atlandı."
                skipped=$(( skipped + 1 ))
            fi
            continue
        fi
        if (( DRY_RUN )); then
            printf '%s [DENEME] %s dosyasına 1 yazılacak (uygulanmadı)\n' \
                "$(date '+%F %T')" "$sysfs"
            continue
        fi
        if printf '1\n' > "$sysfs" 2>/dev/null; then
            log "Aygıt silindi: /dev/$d"
            removed=$(( removed + 1 ))
        else
            warn "Aygıt silinemedi: /dev/$d ($sysfs)"
            skipped=$(( skipped + 1 ))
        fi
    done

    printf '\n'
    if (( DRY_RUN )); then
        log "[DENEME] Özet: '$mp' haritası ve ${#paths[@]} yol kaldırılacak (uygulanmadı)."
        log "[DENEME] Hiçbir değişiklik yapılmadı."
        return 0
    fi

    log "Özet: harita kaldırıldı, $removed yol silindi, $skipped yol atlandı."

    hr
    warn "SIRADAKİ ADIM - DEPOLAMA ÜNİTESİ"
    warn "Bu script yalnızca SUNUCU tarafını temizledi. LUN, depolama"
    warn "ünitesinde bu konağa hâlâ EŞLENMİŞ durumdadır."
    warn ""
    warn "  1) Depolama ünitesinde (SAN/dizi yönetim arayüzü) bu konağın"
    warn "     '$mp' haritasına karşılık gelen LUN eşlemesini KALDIRIN."
    warn "  2) Eşleme kaldırılmadan yapılacak bir SCSI tarama (rescan) ya da"
    warn "     yeniden başlatma, aygıtları GERİ GETİRİR."
    warn "  3) Eşleme kaldırıldıktan sonra doğrulayın: sudo multipath -ll"
    warn ""
    warn "Zoning değiştiyse FC anahtarı tarafındaki zone kaydını da güncelleyin."
    hr
    if (( skipped )); then
        die "$skipped yol sistemden SİLİNEMEDİ. LUN'u depolama tarafında kaldırmadan önce bu yolları elle silin; yoksa G/Ç hatası oluşur."
    fi

    return 0
}

#------------------------------------------------------------------------------
# Komut: initramfs-add | initramfs
#------------------------------------------------------------------------------

# initramfs'te multipath modülü ve sistemdekiyle aynı multipath.conf varsa 0 döner. Okunamazsa 1 döner.
initramfs_guncel() {  # görüntü
    local icindeki
    [[ -r $1 ]] || return 1
    have_cmd lsinitrd || return 1
    grep -x multipath < <(lsinitrd -m "$1" 2>/dev/null) >/dev/null || return 1
    [[ -f $MULTIPATH_CONF ]] || return 0
    mktemp_tracked icindeki
    lsinitrd -f "${MULTIPATH_CONF#/}" "$1" >"$icindeki" 2>/dev/null || return 1
    cmp -s -- "$icindeki" "$MULTIPATH_CONF"
}

cmd_initramfs_add() {
    local kver=''

    while (( $# )); do
        case "$1" in
            --kernel|--cekirdek)
                optval "$@"; kver=$2; shift 2 ;;
            --dry-run|--deneme) DRY_RUN=1; shift ;;
            -h|--help) usage; exit 0 ;;
            --) shift; break ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *)  die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması
    if [[ -z $kver ]]; then
        kver="$(uname -r)"
    fi
    if [[ $kver == */* ]]; then
        die_usage "--kernel bir çekirdek SÜRÜMÜ olmalı, yol değil: $kver"
    fi
    if [[ ! $kver =~ ^[A-Za-z0-9._+-]{1,64}$ ]]; then
        die_usage "Geçersiz çekirdek sürümü: '$kver'"
    fi

    # 2) Bağımlılık
    require_multipath_soft
    require_dracut_soft

    # 3) Yetki - yalnızca gerçekten değiştiren yolda. Deneme modu yalnızca
    #    /lib/modules ve /boot dizinlerini OKUR, root gerektirmez.
    if (( DRY_RUN == 0 )); then
        require_root "initramfs-add --kernel $kver"
    fi

    if [[ ! -d "/lib/modules/$kver" ]]; then
        err "Çekirdek modül dizini yok: /lib/modules/$kver"
        err "Kurulu çekirdekler:"
        local m=''
        for m in /lib/modules/*; do
            [[ -d $m ]] || continue
            printf '  %s\n' "${m##*/}" >&2
        done
        die "Belirtilen çekirdek için initramfs üretilemez."
    fi

    local img="$BOOT_DIR/initramfs-$kver.img"
    if [[ ! -d $BOOT_DIR ]]; then
        die "$BOOT_DIR dizini yok."
    fi

    hr
    printf 'Çekirdek       : %s\n' "$kver"
    printf 'initramfs      : %s\n' "$img"
    if [[ -f $img ]]; then
        printf 'Mevcut boyut   : %s\n' "$(du -h -- "$img" 2>/dev/null | awk 'NR == 1 { print $1 }')"
    else
        printf 'Mevcut boyut   : (dosya yok)\n'
    fi
    printf 'Boş alan       : %s\n' "$(df -h -- "$BOOT_DIR" 2>/dev/null | awk 'NR == 2 { print $4 }')"
    hr

    if (( ! FORCE )) && initramfs_guncel "$img"; then
        step_skip "$img içinde multipath modülü ve şimdiki $MULTIPATH_CONF zaten var (yeniden üretmek için --force)"
        return 0
    fi

    # Mevcut initramfs'i ÖNCE yedekle.
    local backup=''
    if [[ -f $img ]]; then
        backup="$img.$(date '+%Y%m%d-%H%M%S').multipath-manager.bak"
        if (( DRY_RUN )); then
            log "[DENEME] $img dosyası $backup olarak yedeklenecek (uygulanmadı)."
        else
            if ! cp -a -- "$img" "$backup"; then
                die "initramfs yedeklenemedi: $backup ($BOOT_DIR dolu olabilir)"
            fi
            log "${C_GRN}Yedeklendi:${C_RESET} $backup"
        fi
    else
        warn "$img yok; yedeklenecek bir görüntü bulunamadı."
    fi

    if ! run_change dracut --force --add multipath -- "$img" "$kver"; then
        err "dracut başarısız oldu."
        if [[ -n $backup && -f $backup ]]; then
            if cp -a -- "$backup" "$img"; then
                err "Eski initramfs geri alındı: $backup -> $img"
            else
                err "GERİ ALMA BAŞARISIZ! Elle geri alın: cp -a $backup $img"
            fi
        fi
        die "initramfs güncellenemedi."
    fi

    if (( DRY_RUN )); then
        log "[DENEME] '$img' içine multipath modülü eklenecek (uygulanmadı)."
        log "[DENEME] Hiçbir değişiklik yapılmadı."
        return 0
    fi

    log "${C_GRN}initramfs güncellendi:${C_RESET} $img"

    # Doğrulama: multipath gerçekten girdi mi?
    if have_cmd lsinitrd; then
        local hit=''
        hit="$(lsinitrd "$img" 2>/dev/null |
               awk '/multipath/ { c++ } END { print c + 0 }')" || hit=''
        if [[ $hit =~ ^[0-9]+$ ]] && (( hit > 0 )); then
            log "Doğrulandı: initramfs içinde $hit adet multipath girdisi var."
        else
            warn "initramfs içinde multipath girdisi görülemedi. Kontrol edin:"
            warn "  lsinitrd $img | grep -i multipath"
        fi
    fi

    hr
    warn "Yeni initramfs ancak YENİDEN BAŞLATMADAN sonra kullanılır."
    if [[ -n $backup ]]; then
        warn "Sorun çıkarsa geri alma:  cp -a $backup $img"
    fi
    warn "Kök dosya sistemi multipath üzerindeyse, açılış parametrelerini de"
    warn "kontrol edin:  grubby --info=ALL | grep -i mpath"
    hr

    return 0
}

#------------------------------------------------------------------------------
# Yardım
#------------------------------------------------------------------------------


#------------------------------------------------------------------------------
# main
#------------------------------------------------------------------------------

#------------------------------------------------------------------------------
# gen-aliases / wwid
#------------------------------------------------------------------------------
cmd_gen_aliases() {
    local file="" out="" line alias wwid n=0 tmp
    local -A seen_a=() seen_w=()
    while (( $# )); do
        case "$1" in
            --file|--dosya) optval "$@"; file=$2; shift 2 ;;
            --out|--cikti)  optval "$@"; out=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -r $file ]] || die_usage "--file okunabilir bir CSV olmalı (satır: alias,wwid)."
    mktemp_tracked tmp
    printf 'multipaths {
' >"$tmp"
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%%#*}; line=${line//[[:space:]]/}
        [[ -n $line ]] || continue
        IFS=',' read -r alias wwid <<<"$line"
        [[ $alias =~ ^[A-Za-z0-9_.-]+$ ]] || die_usage "Geçersiz alias: '$alias'"
        [[ $wwid =~ ^[0-9A-Fa-f]{16,}$|^[a-z]+\.[0-9A-Za-z._-]+$ ]] || die_usage "Geçersiz WWID ($alias): '$wwid'"
        [[ -z ${seen_a[$alias]:-} ]] || die_usage "Yinelenen alias: $alias"
        [[ -z ${seen_w[$wwid]:-} ]] || die_usage "Yinelenen WWID: $wwid"
        seen_a[$alias]=1 seen_w[$wwid]=1
        printf '    multipath {
        wwid  %s
        alias %s
    }
' "$wwid" "$alias" >>"$tmp"
        n=$((n + 1))
    done <"$file"
    printf '}
' >>"$tmp"
    (( n )) || die "CSV'de kayıt yok: $file"
    if [[ -n $out ]]; then install_if_changed "$tmp" "$out" 0644; log "$n kayıt üretildi; $MULTIPATH_CONF içine ekleyip: $SCRIPT_NAME apply --conf <yeni-dosya>"
    else cat "$tmp"; fi
}

cmd_wwid() {
    local dev="" add=0 w
    while (( $# )); do
        case "$1" in
            --add|--ekle) add=1; shift ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) [[ -z $dev ]] || die_usage "Tek aygıt verilmeli: $1"; dev=${1#/dev/}; shift ;;
        esac
    done
    if ! { [[ -n $dev && -b /dev/$dev ]]; }; then die_usage "Geçerli bir blok aygıtı verin (ör. sdc)."; fi
    w="$(/usr/lib/udev/scsi_id -g -u -d "/dev/$dev" 2>/dev/null || /lib/udev/scsi_id -g -u -d "/dev/$dev" 2>/dev/null || true)"
    [[ -n $w ]] || w="$(udevadm info --query=property --name="/dev/$dev" 2>/dev/null | sed -n 's/^ID_SERIAL=//p')"
    [[ -n $w ]] || die "/dev/$dev için WWID okunamadı."
    printf '/dev/%s  WWID: %s  SERIAL_RAW: %s
' "$dev" "$w" "$(udevadm info --query=property --name="/dev/$dev" 2>/dev/null | sed -n 's/^ID_SERIAL_RAW=\|^SCSI_IDENT_SERIAL=//p' | awk 'NR == 1')"
    (( add )) || return 0
    need_cmd multipath
    require_root "wwid --add"
    if [[ -f /etc/multipath/wwids ]] && grep -qF "/$w/" /etc/multipath/wwids; then step_skip "WWID zaten /etc/multipath/wwids içinde"; return 0; fi
    run multipath -a "/dev/$dev" >/dev/null || die "multipath -a başarısız."
    step_done "WWID multipath'e eklendi: $w (haritalar için: multipath -r)"
}

dispatch() {
    local cmd=$1; shift
    case "$cmd" in
        status|durum)                  cmd_status "$@" ;;
        dump-config|config)            cmd_dump_config "$@" ;;
        snapshot|yedek)                cmd_snapshot "$@" ;;
        apply|uygula)                  cmd_apply "$@" ;;
        remove|sil)                    cmd_remove "$@" ;;
        initramfs-add|initramfs)       cmd_initramfs_add "$@" ;;
        gen-aliases|alias-uret)          cmd_gen_aliases "$@" ;;
        wwid)                            cmd_wwid "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
