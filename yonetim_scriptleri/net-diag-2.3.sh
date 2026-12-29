#!/usr/bin/env bash
#==============================================================================
#  İsim          : net-diag-2.3.sh
#  Açıklama      : Ağ teşhisi için komutlar sunar: belirli yük boyutuyla ya da
#                  ikili aramayla yol MTU'sunu bularak jumbo çerçeve testi;
#                  tcpdump ya da tshark ile makine, port ve protokole göre
#                  süzülmüş, süre/sayı sınırlı pcap yakalama; IPv4/IPv6 adres ve
#                  CIDR doğrulama ve özellik gösterimi; belirli DNS sunucusuna
#                  karşı ileri/geri çözümleme denetimi; arayüzler, MTU'lar,
#                  adresler, varsayılan rotalar ve dinlenen portların özeti.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2020-10-11
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.3
#  Gereksinimler : bash >= 4.4, iproute2, iputils (ping); isteğe bağlı: tcpdump
#                  ya da wireshark-cli (tshark), bind-utils (dig), python3
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : net-diag-2.3.sh <komut> [seçenekler]
#                  Yardım: net-diag-2.3.sh help
#
#  Yerine geçtiği scriptler:
#    net-diag-2.1.sh, net-diag-2.2.sh (önceki sürüm),
#    ip2, net-diag-1.0.sh, ping-jumbo-packet.sh, tcpdump.sh, tshark-ornek.txt
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.3"
readonly SCRIPT_FIRST_DATE="2020-10-11"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='Ağ teşhis aracı: MTU/jumbo çerçeve testi ve yol MTU keşfi, filtreli paket yakalama, IP/CIDR doğrulama, DNS denetimi, ağ özeti'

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
# net-diag - komutlar
#==============================================================================
have() { have_cmd "$1"; }
log_done() { if (( DRY_RUN )); then printf '[DENEME] %s (uygulanmadı)\n' "$*"; else step_done "$*"; fi; }

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    mtu --host H [--size N] [--count N] [--iface DEV] [--timeout SN]
        [--discover]
        MTU / jumbo çerçeve testi. --size ICMP YÜKÜDÜR, çerçeve boyutu değil:
        çerçeve = yük + 28 bayt (IPv6: 48). MTU 9000 için en büyük yük 8972'dir.
        --discover ikili aramayla gerçek yol MTU'sunu bulur.
        --timeout her ping denemesi için saniye cinsinden bekleme (varsayılan 2).

    capture --iface DEV [--host H] [--port N] [--proto tcp|udp|icmp|arp]
            [--duration N] [--count N] [--out-dir DIR] [--snaplen N]
            [--tool tcpdump|tshark]
        Filtreli paket yakalama; pcap dosyasına yazar. root gerektirir.
        --snaplen paket başına kaydedilecek bayt sayısıdır; 0 tam paketi
        yakalar (varsayılan). Yükü değil yalnızca başlıkları istiyorsanız
        küçültün (örn. 96).

    ipcheck <adres> [adres ...]
        IPv4/IPv6 adresi veya CIDR ağını doğrular ve özelliklerini gösterir.
        Geçersiz adres varsa 1 döner.

    dns [--server IP] [--reverse] <ad|adres> [...]
        İleri/geri DNS çözümlemesini kontrol eder. Çözümlenemeyen varsa 1 döner.

    summary
        Arayüzler, MTU'lar, adresler, varsayılan rotalar, dinlenen portlar.

    version | help

ÇIKIŞ KODLARI
    0  başarılı        1  test/çözümleme başarısız        2  kullanım hatası

ÖRNEKLER
    $SCRIPT_NAME summary
    $SCRIPT_NAME mtu --host 10.0.0.1 --discover
    $SCRIPT_NAME mtu --host 10.0.0.1 --size 8972      # jumbo doğrulama
    $SCRIPT_NAME ipcheck 10.0.0.1 999.1.1.1 ::1 10.0.0.0/24
    $SCRIPT_NAME dns akyuz.tech --server 1.1.1.1
    sudo $SCRIPT_NAME capture --iface eth0 --host 10.0.0.5 --port 443 --duration 60
EOF
}

# IPv4 başlığı 20 bayt, ICMP echo başlığı 8 bayt. 'ping -s' yalnızca yükü
# belirttiği için test edilecek yük = MTU - 28'dir.
# IPv6 başlığı 40 bayttır; IPv6 hedefte cmd_mtu bu değeri 48 yapar.
IP_ICMP_OVERHEAD=28






#------------------------------------------------------------------------------
# Doğrulama yardımcıları
#------------------------------------------------------------------------------

# Kullanılabilir Python yorumlayıcısı. RHEL 8'de kullanıcıya açık bir
# 'python3' YOKTUR; sistem yorumlayıcısı /usr/libexec/platform-python'dur
# (3.6, 'ipaddress' modülü dahildir). Yalnızca 'python3' aranırsa script
# RHEL 8'de çalışmaz - bu gerçek sunucuda ölçüldü.
PYBIN=""
nd_find_python() {
    if [[ -n $PYBIN ]]; then return 0; fi
    local c
    for c in python3 /usr/libexec/platform-python python3.9 python3.6 python; do
        command -v "$c" >/dev/null 2>&1 || continue
        # 'python' bazı sistemlerde 2.x'tir; ipaddress modülü şart.
        if "$c" -c 'import ipaddress' >/dev/null 2>&1; then
            PYBIN="$c"
            return 0
        fi
    done
    return 1
}

# IP adresini Python ipaddress ile doğrular; ailesini (4/6) yazdırır.
# Başarısızlıkta çıktı vermez ve 1 döner. die ÇAĞIRMAZ: bu fonksiyon
# "$( )" içinden çağrılıyor ve alt kabukta exit etmek üst kabuğun ERR
# trap'ini tetikleyip yanıltıcı mesaj üretirdi.
ip_family() {
    local addr="$1"
    nd_find_python || return 2
    "$PYBIN" - "$addr" <<'PY' 2>/dev/null
import ipaddress, sys
try:
    print(ipaddress.ip_address(sys.argv[1]).version)
except ValueError:
    sys.exit(1)
PY
}

valid_ip() { ip_family "$1" >/dev/null 2>&1; }

# Arayüz gerçekten var mı?
# Sistemdeki arayüz adlarını glob ile listeler (ls çıktısı ayrıştırılmaz).
iface_list() {
    local d out=""
    for d in /sys/class/net/*; do
        [[ -d $d ]] || continue
        out+="${d##*/} "
    done
    printf '%s' "${out% }"
}

valid_iface() {
    local dev="$1"
    [[ -n $dev ]] || return 1
    [[ -d /sys/class/net/$dev ]]
}

# Hedefin çözümlenebildiğini doğrular (IP ise doğrudan geçer).
resolvable() {
    local host="$1"
    valid_ip "$host" && return 0
    getent ahosts "$host" >/dev/null 2>&1
}

#------------------------------------------------------------------------------
# Komut: mtu - yol MTU keşfi ve jumbo çerçeve testi
#------------------------------------------------------------------------------
cmd_mtu() {
    local host="" size="" count=3 iface="" discover=0 timeout=2

    while (( $# )); do
        case "$1" in
            -H|--host)     optval "$@"; host=$2; shift 2 ;;
            -s|--size)     optval "$@"; size=$2; shift 2 ;;
            -c|--count)    optval "$@"; count=$2; shift 2 ;;
            -I|--iface)    optval "$@"; iface=$2; shift 2 ;;
            -W|--timeout)  optval "$@"; timeout=$2; shift 2 ;;
            --discover)    discover=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    [[ -n $host ]] || die_usage "--host zorunlu. Örnek: $SCRIPT_NAME mtu --host 10.0.0.1 --discover"
    resolvable "$host" || die_usage "Hedef çözümlenemedi: $host"

    if [[ ! $count =~ ^[0-9]+$ ]] || (( count < 1 )); then
        die_usage "--count pozitif tam sayı olmalı."
    fi
    if [[ ! $timeout =~ ^[0-9]+$ ]] || (( timeout < 1 )); then
        die_usage "--timeout pozitif tam sayı olmalı."
    fi
    if [[ -n $iface ]] && ! valid_iface "$iface"; then
        die_usage "Arayüz bulunamadı: $iface"
    fi

    # "do" bir kabuk anahtar kelimesi olduğu için tırnaklanır.
    # ping'in kullanacağı adres ailesi: adres yazılmışsa kendisi, ad ise ilk çözümlenen adres.
    local hedef_ip=$host
    if [[ $host != *:* && ! $host =~ ^[0-9.]+$ ]]; then hedef_ip=$(getent ahosts "$host" 2>/dev/null | awk 'NR == 1 { print $1 }' || true); fi
    if [[ $hedef_ip == *:* ]]; then IP_ICMP_OVERHEAD=48; fi

    local -a ping_base=(ping -M "do" -W "$timeout" -c "$count")
    if [[ -n $iface ]]; then ping_base+=(-I "$iface"); fi

    # Yerel arayüzün MTU'su bilgi amaçlı gösterilir.
    local local_mtu=""
    if [[ -n $iface ]]; then
        local_mtu="$(cat "/sys/class/net/$iface/mtu" 2>/dev/null || true)"
    else
        local route_dev
        route_dev="$(ip -o route get "$hedef_ip" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1 || true)"
        if [[ -n $route_dev ]]; then
            local_mtu="$(cat "/sys/class/net/$route_dev/mtu" 2>/dev/null || true)"
            log "Hedefe giden arayüz: $route_dev (MTU: ${local_mtu:-?})"
        fi
    fi

    #-- Tek boyut testi ------------------------------------------------------
    if (( ! discover )); then
        # Boyut verilmediyse yerel MTU'nun izin verdiği en büyük yükü dene.
        if [[ -z $size ]]; then
            if [[ $local_mtu =~ ^[0-9]+$ ]]; then
                size=$(( local_mtu - IP_ICMP_OVERHEAD ))
            else
                size=$(( 1500 - IP_ICMP_OVERHEAD ))
            fi
            # IPv4 paketi en çok 65535 bayttır; lo arabiriminin MTU değeri bundan büyüktür.
            if (( size > 65507 )); then size=65507; fi
            log "--size verilmedi; yerel MTU'ya göre $size bayt yük kullanılıyor."
        fi
        if [[ ! $size =~ ^[0-9]+$ ]] || (( size < 0 )); then
            die_usage "--size negatif olmayan tam sayı olmalı (ICMP YÜKÜ, çerçeve boyutu değil)."
        fi

        printf '%s== MTU Testi ==%s\n' "$C_BOLD" "$C_RESET"
        printf '  Hedef        : %s\n' "$host"
        printf '  ICMP yükü    : %s bayt\n' "$size"
        printf '  Çerçeve boyu : %s bayt (yük + %s başlık)\n\n' \
            "$(( size + IP_ICMP_OVERHEAD ))" "$IP_ICMP_OVERHEAD"

        if "${ping_base[@]}" -s "$size" "$host"; then
            printf '\n'
            log "BAŞARILI: $(( size + IP_ICMP_OVERHEAD )) baytlık çerçeve parçalanmadan geçti."
            return 0
        fi
        printf '\n'
        err "BAŞARISIZ: $(( size + IP_ICMP_OVERHEAD )) baytlık çerçeve geçemedi."
        warn "Yol üzerindeki bir cihazın MTU'su daha düşük olabilir."
        warn "En büyük geçen boyutu bulmak için: $SCRIPT_NAME mtu --host $host --discover"
        exit 1
    fi

    #-- İkili arama ile yol MTU keşfi ---------------------------------------
    printf '%s== Yol MTU Keşfi ==%s\n' "$C_BOLD" "$C_RESET"
    printf '  Hedef: %s\n\n' "$host"

    local lo=0 hi=9000 best=-1 mid
    if [[ $local_mtu =~ ^[0-9]+$ ]]; then hi=$local_mtu; fi
    hi=$(( hi - IP_ICMP_OVERHEAD ))
    (( hi > 0 )) || die "Yerel MTU çok küçük görünüyor: $local_mtu"

    # Önce en küçük yükün geçtiğinden emin ol; geçmiyorsa bağlantı yok demektir.
    if ! "${ping_base[@]}" -c 1 -s 0 "$host" >/dev/null 2>&1; then
        die "Hedefe hiç ICMP yanıtı alınamadı: $host (güvenlik duvarı ICMP'yi engelliyor olabilir)"
    fi
    best=0

    log "İkili arama: 0 - $hi bayt yük aralığında..."
    while (( lo <= hi )); do
        mid=$(( (lo + hi) / 2 ))
        if "${ping_base[@]}" -c 1 -s "$mid" "$host" >/dev/null 2>&1; then
            best=$mid
            lo=$(( mid + 1 ))
        else
            hi=$(( mid - 1 ))
        fi
    done

    printf '\n'
    printf '  %-26s %s bayt\n' "En büyük geçen yük"  "$best"
    printf '  %-26s %s bayt\n' "Yol MTU'su"          "$(( best + IP_ICMP_OVERHEAD ))"
    printf '\n'

    local path_mtu=$(( best + IP_ICMP_OVERHEAD ))
    if (( path_mtu >= 9000 )); then
        printf '  %sJumbo çerçeve (9000) uçtan uca destekleniyor.%s\n' "$C_GRN" "$C_RESET"
    elif (( path_mtu >= 1500 )); then
        printf '  Standart Ethernet MTU (1500) destekleniyor.\n'
        if (( path_mtu > 1500 )); then
            printf '  %sKısmi jumbo desteği var (%s).%s\n' "$C_YEL" "$path_mtu" "$C_RESET"
        fi
    else
        printf '  %sYol MTU %s: 1500 altında. Tünel (VPN/GRE/PPPoE) olabilir.%s\n' \
            "$C_YEL" "$path_mtu" "$C_RESET"
    fi
}

#------------------------------------------------------------------------------
# Komut: capture - paket yakalama
#------------------------------------------------------------------------------
cmd_capture() {
    local iface="" host="" port="" outdir="/tmp" duration="" count="" \
          tool="auto" proto="" snaplen=0

    while (( $# )); do
        case "$1" in
            -i|--iface)    optval "$@"; iface=$2; shift 2 ;;
            -H|--host)     optval "$@"; host=$2; shift 2 ;;
            -p|--port)     optval "$@"; port=$2; shift 2 ;;
            -o|--out-dir)  optval "$@"; outdir=$2; shift 2 ;;
            -d|--duration) optval "$@"; duration=$2; shift 2 ;;
            -c|--count)    optval "$@"; count=$2; shift 2 ;;
            --proto)       optval "$@"; proto=$2; shift 2 ;;
            --snaplen)     optval "$@"; snaplen=$2; shift 2 ;;
            --tool)        optval "$@"; tool=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    [[ -n $iface ]] || die_usage "--iface zorunlu. Arayüzler: $(iface_list)"
    # 'any' tcpdump'ın sanal arayüzüdür, sysfs'te görünmez.
    if [[ $iface != any ]] && ! valid_iface "$iface"; then
        die_usage "Arayüz bulunamadı: $iface (mevcut: $(iface_list))"
    fi
    if ! { [[ -d $outdir && -w $outdir ]]; }; then die_usage "Çıktı dizini yok veya yazılamıyor: $outdir"; fi

    if [[ -n $port ]]; then
        if [[ ! $port =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
            die_usage "--port 1-65535 arasında olmalı."
        fi
    fi
    if [[ -n $host ]] && ! resolvable "$host"; then
        die_usage "Hedef çözümlenemedi: $host"
    fi
    if [[ -n $proto ]]; then
        case "$proto" in tcp|udp|icmp|arp) ;; *) die_usage "--proto tcp|udp|icmp|arp olmalı." ;; esac
    fi
    if [[ -n $duration ]] && { [[ ! $duration =~ ^[0-9]+$ ]] || (( duration < 1 )); }; then
        die_usage "--duration pozitif tam sayı (saniye) olmalı."
    fi
    if [[ -n $count ]] && { [[ ! $count =~ ^[0-9]+$ ]] || (( count < 1 )); }; then
        die_usage "--count pozitif tam sayı olmalı."
    fi
    if [[ ! $snaplen =~ ^[0-9]+$ ]]; then
        die_usage "--snaplen negatif olmayan tam sayı olmalı (0 = tam paket)."
    fi

    # Aracı seç.
    case "$tool" in
        auto)
            if command -v tcpdump >/dev/null 2>&1; then tool="tcpdump"
            elif command -v tshark >/dev/null 2>&1; then tool="tshark"
            else die "Ne tcpdump ne tshark bulundu (dnf install tcpdump wireshark-cli)."
            fi
            ;;
        tcpdump|tshark)
            command -v "$tool" >/dev/null 2>&1 || die "'$tool' bulunamadı."
            ;;
        *) die_usage "--tool auto|tcpdump|tshark olmalı." ;;
    esac

    require_root "capture"

    # BPF filtresini parçalardan kur. Kullanıcıdan ham filtre almıyoruz;
    # her parça yukarıda doğrulandığı için komut enjeksiyonu riski yok.
    local -a filt=()
    if [[ -n $proto ]]; then filt+=("$proto"); fi
    if [[ -n $host  ]]; then filt+=("host $host"); fi
    if [[ -n $port  ]]; then filt+=("port $port"); fi

    local filter=""
    if (( ${#filt[@]} )); then
        filter="${filt[0]}"
        local i
        for (( i = 1; i < ${#filt[@]}; i++ )); do filter+=" and ${filt[i]}"; done
    fi

    local stamp outfile
    stamp="$(date '+%Y%m%d-%H%M%S')"
    outfile="$outdir/$(hostname -s 2>/dev/null || hostname)-${iface}-${stamp}.pcap"

    printf '%s== Paket Yakalama ==%s\n' "$C_BOLD" "$C_RESET"
    printf '  Araç    : %s\n' "$tool"
    printf '  Arayüz  : %s\n' "$iface"
    printf '  Filtre  : %s\n' "${filter:-(yok - TÜM trafik)}"
    printf '  Çıktı   : %s\n' "$outfile"
    if [[ -n $duration ]]; then printf '  Süre    : %s saniye\n' "$duration"; fi
    if [[ -n $count    ]]; then printf '  Paket   : %s\n' "$count"; fi
    printf '\n'

    if [[ -z $filter ]]; then warn "Filtre verilmedi: yoğun bir arayüzde disk hızla dolabilir."; fi

    local -a capcmd=()
    if [[ $tool == tcpdump ]]; then
        capcmd=(tcpdump -nn -i "$iface" -w "$outfile" -s "$snaplen")
        if [[ -n $count ]]; then capcmd+=(-c "$count"); fi
        if [[ -n $filter ]]; then capcmd+=("$filter"); fi
    else
        capcmd=(tshark -i "$iface" -w "$outfile")
        if [[ -n $count ]]; then capcmd+=(-c "$count"); fi
        if [[ -n $duration ]]; then capcmd+=(-a "duration:$duration"); fi
        if [[ -n $filter ]]; then capcmd+=(-f "$filter"); fi
    fi

    if (( DRY_RUN )); then
        printf '[DENEME] %s%s (uygulanmadı)\n' "${duration:+timeout $duration }" "$(_quote "${capcmd[@]}")"
        return 0
    fi
    log "Yakalama başlıyor (durdurmak için Ctrl+C)..."

    # Dosyada parola gibi açık veri olabilir; yalnız sahibi okuyabilsin.
    umask 077
    # Ctrl+C yalnız yakalamayı durdurur; script özeti yazarak sürer.
    local rc=0 eski_tuzak
    eski_tuzak=$(trap -p INT)
    trap : INT
    if [[ -n $duration && $tool == tcpdump ]]; then
        timeout --foreground "$duration" "${capcmd[@]}" || rc=$?
        # timeout'un 124'ü burada beklenen normal sonuçtur.
        if (( rc == 124 )); then rc=0; fi
    else
        "${capcmd[@]}" || rc=$?
        # Ctrl+C ile durdurmak da normaldir.
        if (( rc == 130 )); then rc=0; fi
    fi
    eval "${eski_tuzak:-trap - INT}"

    printf '\n'
    if [[ -s $outfile ]]; then
        log "Yakalama dosyası: $outfile ($(du -h "$outfile" | cut -f1))"
        command -v capinfos >/dev/null 2>&1 &&
            capinfos -c -u "$outfile" 2>/dev/null | sed 's/^/  /' || true
        log "İncelemek için: tcpdump -nr $outfile   ya da   wireshark $outfile"
    else
        warn "Yakalama dosyası boş; filtreye uyan trafik olmamış olabilir."
        rm -f -- "$outfile"
    fi
    exit "$rc"
}

#------------------------------------------------------------------------------
# Komut: ipcheck - IP adresi doğrulama
#------------------------------------------------------------------------------
cmd_ipcheck() {
    (( $# )) || die_usage "En az bir adres verin. Örnek: $SCRIPT_NAME ipcheck 10.0.0.1 ::1"

    nd_find_python ||
        die "Python (ipaddress modülü ile) bulunamadı; güvenilir IP doğrulaması
       yapılamıyor. Kurulum: sudo dnf install -y python3"

    local addr rc=0
    printf '%-42s %-8s %s\n' "ADRES" "AİLE" "ÖZELLİKLER"
    printf '%s\n' "--------------------------------------------------------------------------"

    for addr in "$@"; do
        local info
        if ! info="$("$PYBIN" - "$addr" <<'PY' 2>/dev/null
import ipaddress, sys
s = sys.argv[1]
try:
    if "/" in s:
        n = ipaddress.ip_network(s, strict=False)
        flags = ["ağ", f"{n.num_addresses} adres"]
        if n.is_private: flags.append("özel")
        print(f"{n.version}\t{', '.join(flags)}")
    else:
        a = ipaddress.ip_address(s)
        flags = []
        if a.is_private:     flags.append("özel")
        if a.is_loopback:    flags.append("geri-döngü")
        if a.is_multicast:   flags.append("çoklu-gönderim")
        if a.is_link_local:  flags.append("bağlantı-yerel")
        if a.is_reserved:    flags.append("ayrılmış")
        if a.is_unspecified: flags.append("belirtilmemiş")
        if not flags:        flags.append("genel (public)")
        print(f"{a.version}\t{', '.join(flags)}")
except ValueError as e:
    sys.exit(1)
PY
        )"; then
            printf '%-42s %s%-8s %s%s\n' "$addr" "$C_RED" "-" "GEÇERSİZ" "$C_RESET"
            rc=1
            continue
        fi
        local ver props
        ver="${info%%$'\t'*}"
        props="${info#*$'\t'}"
        printf '%-42s %s%-8s%s %s\n' "$addr" "$C_GRN" "IPv$ver" "$C_RESET" "$props"
    done
    exit "$rc"
}

#------------------------------------------------------------------------------
# Komut: dns - çözümleme kontrolü
#------------------------------------------------------------------------------
cmd_dns() {
    local server="" reverse=0
    local -a names=()

    while (( $# )); do
        case "$1" in
            -s|--server) optval "$@"; server=$2; shift 2 ;;
            -r|--reverse) reverse=1; shift ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) names+=("$1"); shift ;;
        esac
    done

    (( ${#names[@]} )) || die_usage "En az bir ad/adres verin."
    if [[ -n $server ]] && ! valid_ip "$server"; then
        die_usage "--server geçerli bir IP adresi olmalı: $server"
    fi

    local use_dig=0
    command -v dig >/dev/null 2>&1 && use_dig=1
    (( use_dig )) || warn "dig bulunamadı (bind-utils); getent ile sınırlı kontrol yapılacak."

    printf '%s== DNS Çözümleme ==%s\n' "$C_BOLD" "$C_RESET"
    if [[ -n $server ]]; then printf '  Sunucu: %s\n' "$server"; fi
    printf '\n%-40s %s\n' "SORGU" "SONUÇ"
    printf '%s\n' "--------------------------------------------------------------------------"

    local n out rc=0
    for n in "${names[@]}"; do
        if (( reverse )); then
            if ! valid_ip "$n"; then
                printf '%-40s %sgeçersiz IP%s\n' "$n" "$C_RED" "$C_RESET"
                rc=1; continue
            fi
            if (( use_dig )); then
                out="$(dig +short +time=3 +tries=1 ${server:+@"$server"} -x "$n" 2>/dev/null | sed '/^;/d' | paste -sd' ' || true)"
            else
                out="$(getent hosts "$n" 2>/dev/null | awk '{print $2}' | paste -sd' ' || true)"
            fi
        else
            if (( use_dig )); then
                out="$(dig +short +time=3 +tries=1 ${server:+@"$server"} "$n" 2>/dev/null | sed '/^;/d' | paste -sd' ' || true)"
            else
                out="$(getent ahosts "$n" 2>/dev/null | awk '{print $1}' | sort -u | paste -sd' ' || true)"
            fi
        fi

        if [[ -n $out ]]; then
            printf '%-40s %s%s%s\n' "$n" "$C_GRN" "$out" "$C_RESET"
        else
            printf '%-40s %sçözümlenemedi%s\n' "$n" "$C_RED" "$C_RESET"
            rc=1
        fi
    done

    printf '\n  Yapılandırılmış çözümleyiciler:\n'
    if command -v resolvectl >/dev/null 2>&1; then
        resolvectl status 2>/dev/null | awk '/DNS Servers:/ { $1=$1; print "    " $0 }' | sort -u || true
    fi
    [[ -r /etc/resolv.conf ]] &&
        awk '/^nameserver/ { print "    " $0 }' /etc/resolv.conf

    exit "$rc"
}

#------------------------------------------------------------------------------
# Komut: summary - arayüz ve bağlantı özeti
#------------------------------------------------------------------------------
cmd_summary() {
    no_args "$@"
    printf '%s== Ağ Özeti ==%s\n\n' "$C_BOLD" "$C_RESET"

    printf '%s-- Arayüzler --%s\n' "$C_GRN" "$C_RESET"
    printf '%-14s %-8s %-7s %-19s %s\n' "ARAYÜZ" "DURUM" "MTU" "MAC" "ADRESLER"
    printf '%s\n' "--------------------------------------------------------------------------------"

    local d name state mtu mac addrs
    for d in /sys/class/net/*; do
        [[ -d $d ]] || continue
        name="${d##*/}"
        state="$(cat "$d/operstate" 2>/dev/null || echo '?')"
        mtu="$(cat "$d/mtu" 2>/dev/null || echo '?')"
        mac="$(cat "$d/address" 2>/dev/null || echo '-')"
        addrs="$(ip -o addr show dev "$name" 2>/dev/null |
                 awk '{print $4}' | paste -sd',' || true)"
        printf '%-14s %-8s %-7s %-19s %s\n' \
            "$name" "$state" "$mtu" "$mac" "${addrs:--}"
    done

    printf '\n%s-- Varsayılan rotalar --%s\n' "$C_GRN" "$C_RESET"
    ip route show default 2>/dev/null | sed 's/^/  /' || printf '  (yok)\n'
    ip -6 route show default 2>/dev/null | sed 's/^/  /' || true

    printf '\n%s-- Dinlenen portlar --%s\n' "$C_GRN" "$C_RESET"
    if command -v ss >/dev/null 2>&1; then
        # 'head' boruyu erken kapatır; 'pipefail' ile bu 141 (SIGPIPE) döndürüp
        # raporu yarıda keser. 'awk NR<=30' girdiyi sonuna kadar okur.
        ss -tulnH 2>/dev/null | awk '{printf "  %-6s %-24s %s\n", $1, $5, $7}' | sort -u | awk 'NR<=30'
    else
        warn "ss bulunamadı (iproute2)."
    fi

    printf '\n%s-- Bağlantı sayıları --%s\n' "$C_GRN" "$C_RESET"
    if command -v ss >/dev/null 2>&1; then
        ss -tanH 2>/dev/null | awk '{ c[$1]++ } END { for (s in c) printf "  %-14s %s\n", s, c[s] }' | sort
    fi
}

#------------------------------------------------------------------------------

dispatch() {
    local cmd=$1; shift
    case "$cmd" in
        mtu|jumbo)                     cmd_mtu "$@" ;;
        capture|yakala)                cmd_capture "$@" ;;
        ipcheck|ipkontrol)             cmd_ipcheck "$@" ;;
        dns)                           cmd_dns "$@" ;;
        summary|ozet)                  cmd_summary "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
