#!/usr/bin/env bash
#==============================================================================
#  İsim          : net-config-2.5.sh
#  Açıklama      : NetworkManager (nmcli) tabanlı ağ yapılandırma aracı. Bond ve
#                  köprü profillerini UUID güvenli biçimde kurar/siler;
#                  rx/gro/lro gibi boşaltma özelliklerini hem çalışma zamanında
#                  hem kalıcı olarak açar/kapatır; hız, dupleks ve MTU ayarlar;
#                  bir bağlantıya toplu IPv6 adresi ekler; arayüz adreslerini
#                  temizler. NIC ring buffer boyutlarını bond üyelerinde
#                  kesintisiz sırayla donanım maksimumuna çıkarır ve geri alır;
#                  arayüzlere MAC'e bağlı kalıcı ad verir; Open vSwitch
#                  köprülerini listeler/siler; Wi-Fi ağlarını tarar ve parolayı
#                  komut satırına koymadan bağlanır. ifcfg dosyası yazmaz.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2020-01-02
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.5
#  Gereksinimler : bash >= 4.4, NetworkManager (nmcli), iproute2, ethtool;
#                  isteğe bağlı: python3 (ipv6), openvswitch (ovs-vsctl)
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : net-config-2.5.sh <komut> [seçenekler]
#                  Yardım: net-config-2.5.sh help
#
#  Yerine geçtiği scriptler:
#    net-config-2.1.sh, net-config-2.2.sh, net-config-2.3.sh (önceki sürüm),
#    disable-offloading.sh, ip-adreslerini-temizle.sh, ip-adreslerini-
#    temizle.sh~, ipv6-genadd.sh, 
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.5"
readonly SCRIPT_FIRST_DATE="2020-01-02"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='NetworkManager tabanlı ağ yapılandırması: bond, köprü, boşaltma, bağlantı, IPv6, temizleme, ring buffer, kalıcı arayüz adı, OVS ve Wi-Fi'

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
# net-config - komutlar
#==============================================================================
have() { have_cmd "$1"; }
log_done() { if (( DRY_RUN )); then printf '[DENEME] %s (uygulanmadı)\n' "$*"; else step_done "$*"; fi; }

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    show | goster [--dev DEV]
        Bağlantı profillerini ve ağ aygıtlarını listeler. --dev verilirse
        o aygıtın ayrıntıları (MTU, MAC, adresler, boşaltma durumu)
        gösterilir. Salt okunurdur, root gerektirmez.

    bond create --name AD --mode MOD --slaves DEV1,DEV2
                [--ip CIDR] [--gw IP] [--dns IP,IP] [--dry-run]
        Bond profili ve üye (port) profillerini oluşturur.
        --mode geçerli kipler: $BOND_MODES
        --ip verilmezse IPv4 yöntemi DHCP (auto) olur.
        Üye profilleri "AD-port-DEV" adıyla oluşturulur.
        miimon=100 sabittir (100 ms'de bir bağlantı denetimi).

    bond delete --name AD [--dry-run] [-y|--yes]
        Bond profilini ve ona bağlı TÜM port profillerini siler.
        Yıkıcı bir işlemdir; onay ister.

    bridge | kopru create --name AD --port DEV
                          [--ip CIDR] [--gw IP] [--dns IP,IP] [--dry-run]
        Köprü profili ve bağlantı noktası profilini oluşturur.
        STP kapalı kurulur (bridge.stp no).

    bridge | kopru delete --name AD [--dry-run] [-y|--yes]
        Köprü profilini ve bağlantı noktası profillerini siler.

    offload disable|enable --dev DEV [--features rx,gro,lro] [--dry-run]
        Boşaltma özelliklerini kapatır/açar. Hem çalışma zamanında
        (ethtool -K) hem de KALICI olarak (nmcli ethtool.feature-*)
        uygulanır; aygıtın etkin profili yoksa yalnızca çalışma zamanı
        ayarı yapılır ve bu durum uyarı ile bildirilir.
        Geçerli özellikler: $OFFLOAD_FEATURES
        --features verilmezse varsayılan küme: $OFFLOAD_DEFAULT

    offload show --dev DEV
        Aygıtın boşaltma özelliklerini tablo hâlinde gösterir.
        Salt okunurdur, root gerektirmez.

    link | baglanti set --dev DEV [--speed 1000] [--duplex full]
                        [--autoneg on|off] [--mtu N] [--dry-run]
        Bağlantı parametrelerini ayarlar.
        --speed ve --duplex BİRLİKTE verilmelidir (ethtool ikisini
        birden ister); yalnız biri verilirse çıkış 2 olur.
        --speed/--duplex verildiğinde --autoneg belirtilmezse 'off'
        varsayılır, aksi hâlde sürücü değerleri yok sayabilir.
        --mtu $MTU_MIN-$MTU_MAX aralığında olmalıdır.

    ipv6 add --con BAGLANTI --prefix ONEK --start N --count N
             [--gw IPv6] [--dry-run]
        ONEK içinden, N. adresten başlayarak N adet IPv6 adresi üretir ve
        bağlantı profiline EKLER (+ipv6.addresses; var olanlar silinmez).
        Adres üretimi ve doğrulama Python 'ipaddress' modülü iledir.
        --count en fazla $IPV6_MAX_COUNT olabilir.
        --con bir profil ADI ya da UUID alır. Aynı adı birden çok profil
        paylaşıyorsa hangisine yazılacağı belirsiz olduğu için işlem
        reddedilir (çıkış 2) ve UUID istenir; UUID listesi için:
            nmcli -t -f UUID,NAME,TYPE connection show

    flush | temizle [--dev DEV | --all] [--dry-run] [-y|--yes]
        Arayüzlerin TÜM IP adreslerini siler (ip address flush) ve
        bağlantı profilindeki kalıcı statik adresleri kaldırır.
        --dev ve --all BİRLİKTE kullanılamaz. Geri döngü arayüzü (lo)
        her iki kipte de KORUNUR. Yıkıcıdır; onay ister.

    ring show|set|restore [--dev DEV1,DEV2 | --bond AD] [--target max|N]
        NIC ring buffer boyutlarını gösterir ya da donanım maksimumuna
        (veya N'ye) çıkarır: çalışma zamanında (ethtool -G) ve kalıcı olarak
        (NetworkManager ethtool.ring-rx/tx). --dev verilmezse bond üyeleri
        (vars. bond0) alınır; önce YEDEK üyeler, bağlantı geri gelince ETKİN
        üye değiştirilir. İlk uygulamada önceki değerler
        $RING_STATE_FILE dosyasına kaydedilir; 'restore' bunlara döner.

    rename | adlandir --name YENI (--dev ESKI | --mac MAC)
        Arayüze MAC adresine bağlı kalıcı ad verir (systemd .link dosyası,
        /etc/systemd/network/10-YENI.link). Eski adı kullanan NetworkManager
        profilleri ve /etc/network/interfaces (Debian/Proxmox) güncellenir.
        Yeni ad bir sonraki açılışta etkin olur.

    ovs show
    ovs delete (--bridge AD | --all) [-y]
        Open vSwitch köprülerini ve bağlantı noktalarını listeler ya da
        köprüleri (bağlantı noktalarıyla birlikte) siler. Onay ister.

    wifi status | list [--ifname DEV] | radio on|off
    wifi connect --ssid AD [--password-file DOSYA | --open] [--ifname DEV]
    wifi disconnect --ssid AD                                (takma: kablosuz)
        Kablosuz durumunu gösterir, ağları tarar, radyoyu açar/kapatır.
        'connect' parolayı dosyadan (izin 600/400) ya da TTY'den okur ve
        komut satırına hiç koymadan 0600 izinli bir NetworkManager profil
        dosyası yazar; aynı SSID için yeniden çalıştırma aynı profili günceller.

    version | help

TÜRKÇE SEÇENEK VE ALT KOMUT KARŞILIKLARI
    Komut  : bridge=kopru  link=baglanti  flush=temizle  show=goster
             rename=adlandir  wifi=kablosuz
    Alt    : create=olustur|kur  delete=del|sil  set=ayarla  add=ekle
             disable=kapat  enable=ac  show=goster
    Seçenek: --dev=--arayuz          --name=--ad
             --mode=--kip            --slaves=--uyeler
             --port=--baglanti-noktasi
             --gw=--gecit            --speed=--hiz
             --duplex=--dupleks      --autoneg=--otomatik
             --features=--ozellikler --con=--baglanti
             --prefix=--onek         --start=--baslangic
             --count=--adet          --all=--hepsi
             --dry-run=--deneme      -y|--yes=--evet

ÇIKIŞ KODLARI
    0  başarılı
    1  çalışma hatası (nmcli/ethtool/ip komutu başarısız, eksik araç,
       root yetkisi yok, kullanıcı işlemi iptal etti)
    2  kullanım hatası (eksik/geçersiz argüman, geçersiz bond kipi,
       geçersiz boşaltma özelliği, aralık dışı MTU, hatalı CIDR/önek,
       lo arayüzünü temizleme girişimi, --dev ile --all birlikte,
       TTY yokken onay gerekmesi)

ÖRNEKLER
    $SCRIPT_NAME show
    $SCRIPT_NAME show --dev eno1

    sudo $SCRIPT_NAME bond create --name bond0 --mode 802.3ad \\
        --slaves eno1,eno2 --ip 10.0.0.10/24 --gw 10.0.0.1 --dns 10.0.0.53
    $SCRIPT_NAME bond create --name bond0 --mode active-backup \\
        --slaves eno1,eno2 --dry-run
    sudo $SCRIPT_NAME bond delete --name bond0 --yes

    sudo $SCRIPT_NAME bridge create --name br0 --port eno1 --ip 10.0.0.10/24
    sudo $SCRIPT_NAME kopru sil --ad br0 --evet

    $SCRIPT_NAME offload show --dev eno1
    sudo $SCRIPT_NAME offload disable --dev eno1 --features gro,lro
    sudo $SCRIPT_NAME offload enable  --dev eno1

    sudo $SCRIPT_NAME link set --dev eno1 --speed 1000 --duplex full
    sudo $SCRIPT_NAME link set --dev eno1 --mtu 9000

    sudo $SCRIPT_NAME ipv6 add --con bond0 \\
        --prefix 2602:ff62:206:0::/64 --start 10 --count 32
    sudo $SCRIPT_NAME flush --dev eno1 --yes

    $SCRIPT_NAME ring show --bond bond0
    sudo $SCRIPT_NAME ring set --bond bond0 --target max
    sudo $SCRIPT_NAME ring restore
    sudo $SCRIPT_NAME rename --dev enx00e04c000001 --name lan25
    sudo $SCRIPT_NAME ovs delete --all --yes
    sudo $SCRIPT_NAME wifi connect --ssid Ofis --password-file /root/.wifi-ofis

NOTLAR
    * ifcfg dosyası YAZILMAZ. RHEL 9+, Fedora ve RHEL 10 üzerinde
      NetworkManager varsayılan olarak "keyfile" biçimini kullanır
      (/etc/NetworkManager/system-connections/); ifcfg yazan bir script
      bu sistemlerde sessizce etkisiz kalır. Tüm kalıcı yapılandırma
      nmcli iledir.

    * NetworkManager'da profil ADI BENZERSİZ DEĞİLDİR (aynı adı taşıyan
      birden çok profil olabilir) ve 'connection.master' alanı ana profilin
      adını değil UUID'sini tutar. Bu script değişiklikleri ve silmeleri bu
      yüzden UUID üzerinden yapar; 'bond/bridge delete' port profillerini
      UUID eşleşmesiyle bulur. Adı paylaşan profilleri görmek için:
          nmcli -t -f UUID,NAME,TYPE connection show

    * 'bond create' ve 'bridge create' profilleri OLUŞTURUP etkinleştirir;
      üye arayüzler üzerindeki ESKİ profiller silinmez. Aynı arayüzü
      kullanan eski bir profil otomatik başlıyorsa çakışma olabilir:
          nmcli -g NAME,DEVICE connection show
          nmcli connection modify "<eski>" connection.autoconnect no

    * 'offload' ve 'link set' ayarları hem çalışma zamanında hem de
      bağlantı profilinde uygulanır. Aygıtın etkin profili yoksa yalnızca
      çalışma zamanı ayarı yapılır; bu ayar yeniden başlatmada KAYBOLUR
      ve script bunu uyarı olarak bildirir.

    * 'ethtool -s' (hız/dupleks) çoğu sürücüde NIC'i RESETLER; bağlantı
      birkaç saniye düşer. Bond üyelerinde önce YEDEK üyeye, bağlantı geri
      geldikten sonra AKTİF üyeye uygulayın. Tek NIC'te kısa kopma
      KAÇINILMAZDIR.

    * 'ipv6 add' adresleri EKLER ('+ipv6.addresses'), var olanları
      silmez. Değişiklikler profil yeniden etkinleştirilene kadar
      uygulanmaz:  nmcli connection up "<baglanti>"
      $IPV6_MAX_COUNT üst sınırı bilinçlidir: NetworkManager binlerce
      adres verildiğinde profili uygularken kilitlenir.

    * 'flush' hem çalışma zamanı adreslerini hem de profildeki statik
      adres ayarlarını kaldırır ve yöntemi 'auto' yapar. Geri döngü
      arayüzü (lo) her iki kipte de korunur.

    * --dry-run hiçbir şeyi değiştirmez, root gerektirmez ve onay
      sormaz; çalıştırılacak nmcli/ethtool/ip komutlarını olduğu gibi
      basar.

    * Uzaktan bağlıyken 'flush', 'link set' ve bond/köprü işlemleri
      oturumu koparabilir. Konsol erişiminiz olduğundan emin olun.
EOF
}

# Çekirdeğin bonding sürücüsünün desteklediği çalışma kipleri.
readonly BOND_MODES="balance-rr active-backup balance-xor broadcast 802.3ad balance-tlb balance-alb"

# 'ethtool -K' ile açılıp kapatılabilen, hem ethtool hem de NetworkManager
# (ethtool.feature-*) tarafından aynı adla tanınan özellikler.
readonly OFFLOAD_FEATURES="rx tx sg tso gso gro lro rxvlan txvlan ntuple rxhash"

# --features verilmezse kullanılan küme. Gecikmeye duyarlı (düşük gecikme,
# yönlendirme, köprüleme) yapılandırmalarda kapatılan özellikler bunlardır.
readonly OFFLOAD_DEFAULT="gro,gso,tso,lro"

# MTU sınırları: 68 IPv4'ün zorunlu alt sınırı, 65536 çekirdeğin üst sınırı.
readonly MTU_MIN=68 MTU_MAX=65536

# Arayüz adı üst sınırı (çekirdekteki IFNAMSIZ 16, sonundaki NUL dahil).
readonly IFNAME_MAX=15

# 'ipv6 add' ile bir seferde eklenebilecek en çok adres. NetworkManager
# binlerce adres verildiğinde profili uygularken kilitlenir; sınır bilinçli
# olarak düşük tutulmuştur.
readonly IPV6_MAX_COUNT=256



# die()       : ÇALIŞMA hatası  -> çıkış 1 (komut başarısız, araç yok, yetki yok)
# die_usage() : KULLANIM hatası -> çıkış 2 (eksik/geçersiz argüman)


# Komutların ortak durumu; her komut kendi ayrıştırmasında doldurur.

#------------------------------------------------------------------------------
# Ortak yardımcılar
#------------------------------------------------------------------------------

# printf '%-20s' BAYT sayar; 'Bağlantı', 'Özellik', 'Değer' gibi Türkçe
# başlıklarda sütunlar kayar. ${#s} bash'te KARAKTER sayar; hizalama bununla.

hr() {
    local w="${1:-78}" i=0 line=''
    while (( i < w )); do
        line+='-'
        i=$(( i + 1 ))
    done
    printf '%s\n' "$line"
}

# Bir komutu, kopyalayıp yapıştırılabilecek biçimde yazdırır. Boşluk ya da
# özel karakter içermeyen argümanlar tırnaksız bırakılır; böylece deneme
# modunda basılan satır gerçekten çalıştırılabilir olur.
cmd_str() {
    local a out=''
    for a in "$@"; do
        if [[ $a =~ ^[A-Za-z0-9_./:=,@%+-]+$ ]]; then
            out+="${out:+ }$a"
        else
            out+="${out:+ }'${a//\'/\'\\\'\'}'"
        fi
    done
    printf '%s' "$out"
    return 0
}

# Onay. TTY yoksa ve --yes verilmemişse DURUR (çıkış 2). Sessizce "iptal
# edildi" deyip 0 dönmek, cron'da hiçbir şey yapmayan bir çalıştırmayı
# başarı gibi gösterirdi.

# Deneme modunda onay sorulmaz: uygulanacak bir işlem yoktur.
confirm_or_exit() { confirm "$1"; }

# Deneme modunda root gerekmez; hiçbir şey değişmeyecektir.

# EKSİK ARAÇ bir ÇALIŞMA hatasıdır (1), kullanım hatası değil.
require_tool() {
    local tool="$1" paket="$2"
    if ! command -v "$tool" >/dev/null 2>&1; then
        die "'$tool' komutu bulunamadı. $paket paketi kurulu olmalı."
    fi
    return 0
}

require_nmcli()   { require_tool nmcli   NetworkManager; }
require_ethtool() { require_tool ethtool ethtool; }
require_ip()      { require_tool ip      iproute2; }

# Kullanılabilir Python yorumlayıcısı. RHEL 8'de kullanıcıya açık bir
# 'python3' YOKTUR; sistem yorumlayıcısı /usr/libexec/platform-python'dur
# (3.6, 'ipaddress' modülü dahildir). Yalnızca 'python3' aranırsa script
# RHEL 8'de tamamen çalışmaz hâle gelir.
PYBIN=""
nc_find_python() {
    if [[ -n $PYBIN ]]; then return 0; fi
    local c
    for c in python3 /usr/libexec/platform-python python3.9 python3.6 python; do
        command -v "$c" >/dev/null 2>&1 || continue
        # 'python' bazı sistemlerde 2.x'tir; ipaddress modülü şarttır.
        if "$c" -c 'import ipaddress' >/dev/null 2>&1; then
            PYBIN="$c"
            return 0
        fi
    done
    return 1
}

#------------------------------------------------------------------------------
# Doğrulama
#------------------------------------------------------------------------------

# Çekirdeğin kabul edeceği bir arayüz adı mı?
valid_iface_name() {
    local n="$1"
    [[ -n $n ]] || return 1
    (( ${#n} <= IFNAME_MAX )) || return 1
    [[ $n == "." || $n == ".." ]] && return 1
    [[ $n =~ ^[A-Za-z0-9_.@-]+$ ]] || return 1
    return 0
}

# Arayüz sistemde var mı? sysfs sembolik bağlarla doludur ve 'find' bunları
# İZLEMEZ; bu yüzden gezinme glob ile yapılır.
iface_exists() {
    [[ -e "/sys/class/net/$1" ]]
}

iface_list() {
    local d out='' n
    for d in /sys/class/net/*; do
        [[ -e $d ]] || continue
        n="${d##*/}"
        if [[ $n == "bonding_masters" ]]; then continue; fi
        out+="${out:+, }$n"
    done
    printf '%s' "${out:-(yok)}"
    return 0
}

# Geçerli IPv4 adresi mi? Baştaki sıfırlar (010) sekizlik sanılabildiği için
# reddedilir; aralık dışı sekizliler de reddedilir.
valid_ipv4() {
    local ip="$1" o
    [[ -n $ip ]] || return 1
    [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for o in "${BASH_REMATCH[@]:1:4}"; do
        [[ $o == "0" || $o != 0* ]] || return 1
        (( 10#$o <= 255 )) || return 1
    done
    return 0
}

# Geçerli IPv4 CIDR gösterimi mi? (adres/önek)
valid_cidr() {
    local c="$1" addr pfx
    [[ -n $c && $c == */* ]] || return 1
    addr="${c%/*}"
    pfx="${c#*/}"
    valid_ipv4 "$addr" || return 1
    [[ $pfx =~ ^[0-9]{1,2}$ ]] || return 1
    [[ $pfx == "0" || $pfx != 0* ]] || return 1
    (( 10#$pfx <= 32 )) || return 1
    return 0
}

# IPv6 adresi mi? Python ipaddress ile doğrulanır; elle yazılmış bir IPv6
# düzenli ifadesi ('::' kısaltması, gömülü IPv4) neredeyse her zaman yanlıştır.
valid_ipv6() {
    local a="$1"
    [[ $a == *:* ]] || return 1
    nc_find_python || return 1
    "$PYBIN" - "$a" <<'PY' >/dev/null 2>&1
import ipaddress, sys
if ipaddress.ip_address(sys.argv[1]).version != 6:
    raise SystemExit(1)
PY
}

# DNS sunucusu için: IPv4 ya da IPv6.
valid_nameserver() {
    local a="$1"
    if [[ $a == *:* ]]; then
        valid_ipv6 "$a"
        return $?
    fi
    valid_ipv4 "$a"
}

valid_bond_mode() {
    local m="$1" k
    for k in $BOND_MODES; do
        if [[ $m == "$k" ]]; then return 0; fi
    done
    return 1
}

valid_offload_feature() {
    local f="$1" k
    for k in $OFFLOAD_FEATURES; do
        if [[ $f == "$k" ]]; then return 0; fi
    done
    return 1
}

# Verilen değer '--dns 8.8.8.8,8.8.4.4' gibi virgüllü bir listeyse diziye
# ayırır. DİKKAT: tırnaksız ${liste//,/ } glob'a dönüşür ve '*' içeren bir
# değer dosya adlarına genişler; bu yüzden 'read -r -a' kullanılır.
split_list() {
    local value="$1"
    SPLIT=()
    [[ -n $value ]] || return 0
    IFS=',' read -r -a SPLIT <<< "$value"
    return 0
}
SPLIT=()

#------------------------------------------------------------------------------
# nmcli / ethtool / ip sarmalayıcıları
#------------------------------------------------------------------------------

# Deneme modunda GEÇMİŞ ZAMANLI "yapıldı" mesajı YAZMAZ; çalıştırılacak
# komutu olduğu gibi basar ve uygulanmadığını söyler.
run_cmd() {
    local out='' rc=0
    if (( DRY_RUN )); then
        printf '%s [DENEME] %s (uygulanmadı)\n' "$(date '+%F %T')" "$(cmd_str "$@")"
        return 0
    fi
    _log_arm
    _log_file_write KOMUT "$(cmd_str "$@")"
    out="$("$@" 2>&1)" || rc=$?
    if (( rc != 0 )); then
        err "Komut başarısız: $(cmd_str "$@") -> ${out:-bilinmeyen hata}"
        return "$rc"
    fi
    if [[ -n $out ]]; then
        printf '%s\n' "$out"
    fi
    return 0
}

# nmcli -t/-g çıktısında iki nokta üst üste karakteri '\:' olarak kaçırılır.
# Ayrıştırmadan önce geçici bir karakterle değiştirilir, sonra geri konur.
readonly NM_SEP=$'\001'

nm_unescape() {
    local s="$1"
    s="${s//\\:/:}"
    printf '%s' "$s"
    return 0
}

# Tüm profillerin "UUID<SEKME>ad" dizini. TEK bir nmcli çağrısıyla alınır;
# profil başına ayrı çağrı yapmak 50 profilli bir makinede saniyeler sürer.
nm_con_index() {
    local line uuid name
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        line="${line//\\:/$NM_SEP}"
        uuid="${line%%:*}"
        name="${line#*:}"
        name="${name//$NM_SEP/:}"
        [[ -n $uuid ]] || continue
        printf '%s\t%s\n' "$uuid" "$name"
    done < <(nmcli -t -f UUID,NAME connection show 2>/dev/null || true)
    return 0
}

# Verilen ada sahip TÜM profillerin UUID'leri.
# DİKKAT: NetworkManager'da profil adı BENZERSİZ DEĞİLDİR; bu makinede
# 'bond0' adında hem bir bond hem de bir ethernet profili bulundu. Ada göre
# 'nmcli connection modify' yapmak böyle bir durumda hata verir. Değerin
# kendisi bir UUID ise doğrudan kabul edilir.
nm_uuids_by_name() {
    local want="$1" uuid name
    while IFS=$'\t' read -r uuid name; do
        if [[ $name == "$want" || $uuid == "$want" ]]; then
            printf '%s\n' "$uuid"
        fi
    done < <(nm_con_index)
    return 0
}

nm_con_exists() {
    local u
    while IFS= read -r u; do
        if [[ -n $u ]]; then return 0; fi
    done < <(nm_uuids_by_name "$1")
    return 1
}

# UUID ile tek bir profil özelliği (yalnızca ilk satır).
nm_uuid_get() {
    local uuid="$1" prop="$2" v=''
    v="$(nmcli -g "$prop" connection show uuid "$uuid" 2>/dev/null | awk 'NR==1')"
    nm_unescape "$v"
    return 0
}

# Aygıtın üzerindeki etkin profilin UUID'si (yoksa boş). Değişiklikler ada
# değil UUID'ye göre yapılır; adlar benzersiz değildir.
nm_dev_con_uuid() {
    local dev="$1" u=''
    u="$(nmcli -g GENERAL.CON-UUID device show "$dev" 2>/dev/null | awk 'NR==1')"
    if [[ $u == "--" ]]; then u=''; fi
    printf '%s' "$u"
    return 0
}

# Aygıtın üzerindeki etkin profilin ADI (yalnızca ekrana yazmak için).
nm_dev_con_name() {
    local dev="$1" c=''
    c="$(nmcli -g GENERAL.CONNECTION device show "$dev" 2>/dev/null | awk 'NR==1')"
    c="$(nm_unescape "$c")"
    # NetworkManager bağlantısı olmayan aygıtlar için '--' yazar.
    if [[ $c == "--" ]]; then c=''; fi
    printf '%s' "$c"
    return 0
}

# Verilen ana profile (bond/köprü) bağlı port profilleri; "UUID<SEKME>ad".
# DİKKAT: 'connection.master' ana profilin ADINI değil UUID'sini tutar (bu
# makinede ölçüldü: bond0'ın üyesi 'cde7d9b2-...' yazıyordu). Yalnızca adla
# karşılaştıran bir kod HİÇBİR port bulamaz ve silme işlemi port
# profillerini sessizce arkada bırakır. Çok eski profillerde alan adla da
# yazılmış olabileceği için iki biçim de denenir.
nm_ports_of() {
    local master="$1" uuid name m mid
    local -a mids=()
    while IFS= read -r mid; do
        if [[ -n $mid ]]; then mids+=("$mid"); fi
    done < <(nm_uuids_by_name "$master")

    while IFS=$'\t' read -r uuid name; do
        [[ -n $uuid ]] || continue
        # Ana profilin kendisi port listesine girmemeli.
        for mid in ${mids[@]+"${mids[@]}"}; do
            if [[ $uuid == "$mid" ]]; then continue 2; fi
        done
        m="$(nm_uuid_get "$uuid" connection.master)"
        [[ -n $m ]] || continue
        if [[ $m == "$master" ]]; then
            printf '%s\t%s\n' "$uuid" "$name"
            continue
        fi
        for mid in ${mids[@]+"${mids[@]}"}; do
            if [[ $m == "$mid" ]]; then
                printf '%s\t%s\n' "$uuid" "$name"
                break
            fi
        done
    done < <(nm_con_index)
    return 0
}

#------------------------------------------------------------------------------
# Ortak IP seçenekleri (bond ve köprü için aynı)
#------------------------------------------------------------------------------

# Bir ana profile IPv4 ayarlarını uygular. --ip verilmemişse DHCP kullanılır.
apply_ip_settings() {
    local con="$1" ip="$2" gw="$3" dns="$4"
    if [[ -z $ip ]]; then
        log "IPv4 yöntemi: otomatik (DHCP)."
        run_cmd nmcli connection modify "$con" ipv4.method auto
        return 0
    fi
    log "IPv4 yöntemi: elle ($ip)."
    run_cmd nmcli connection modify "$con" ipv4.method manual ipv4.addresses "$ip"
    if [[ -n $gw ]]; then
        run_cmd nmcli connection modify "$con" ipv4.gateway "$gw"
    fi
    if [[ -n $dns ]]; then
        run_cmd nmcli connection modify "$con" ipv4.dns "$dns"
    fi
    return 0
}

# --ip/--gw/--dns üçlüsünü doğrular. Doğrulama, bağımlılık ve yetki
# kontrolünden ÖNCE çağrılır.
validate_ip_opts() {
    local ip="$1" gw="$2" dns="$3" s
    if [[ -n $ip ]]; then
        if ! valid_cidr "$ip"; then
            die_usage "Geçersiz IPv4 CIDR adresi: $ip (örn. 192.168.1.10/24)"
        fi
    fi
    if [[ -n $gw ]]; then
        if [[ -z $ip ]]; then
            die_usage "--gw yalnızca --ip ile birlikte kullanılabilir."
        fi
        if ! valid_ipv4 "$gw"; then
            die_usage "Geçersiz IPv4 ağ geçidi adresi: $gw"
        fi
    fi
    if [[ -n $dns ]]; then
        split_list "$dns"
        if (( ${#SPLIT[@]} == 0 )); then
            die_usage "--dns boş olamaz."
        fi
        for s in "${SPLIT[@]}"; do
            if ! valid_nameserver "$s"; then
                die_usage "Geçersiz DNS sunucusu adresi: $s"
            fi
        done
    fi
    return 0
}

#------------------------------------------------------------------------------
# show / goster
#------------------------------------------------------------------------------

# Bir aygıtın MTU değerini sysfs'ten okur.
dev_mtu() {
    local dev="$1" m=''
    if [[ -r "/sys/class/net/$dev/mtu" ]]; then
        read -r m < "/sys/class/net/$dev/mtu" || m=''
    fi
    printf '%s' "${m:-?}"
    return 0
}

dev_oper() {
    local dev="$1" s=''
    if [[ -r "/sys/class/net/$dev/operstate" ]]; then
        read -r s < "/sys/class/net/$dev/operstate" || s=''
    fi
    printf '%s' "${s:-?}"
    return 0
}

show_connections() {
    local line name type dev state
    printf '%s%s%s\n' "$C_BOLD" "NetworkManager bağlantı profilleri" "$C_RESET"
    hr 78
    pad "BAĞLANTI" 26; pad "TÜR" 16; pad "AYGIT" 16; printf '%s\n' "DURUM"
    hr 78
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        line="${line//\\:/$NM_SEP}"
        IFS=':' read -r name type dev state <<< "$line"
        name="${name//$NM_SEP/:}"
        type="${type//$NM_SEP/:}"
        dev="${dev//$NM_SEP/:}"
        state="${state//$NM_SEP/:}"
        pad "${name:-?}" 26; pad "${type:-?}" 16; pad "${dev:---}" 16
        printf '%s\n' "${state:---}"
    done < <(nmcli -t -f NAME,TYPE,DEVICE,STATE connection show 2>/dev/null || true)
    printf '\n'
    return 0
}

show_devices() {
    local line dev type state con
    printf '%s%s%s\n' "$C_BOLD" "Ağ aygıtları" "$C_RESET"
    hr 78
    pad "AYGIT" 18; pad "TÜR" 14; pad "DURUM" 16; pad "MTU" 8; printf '%s\n' "BAĞLANTI"
    hr 78
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        line="${line//\\:/$NM_SEP}"
        IFS=':' read -r dev type state con <<< "$line"
        dev="${dev//$NM_SEP/:}"
        type="${type//$NM_SEP/:}"
        state="${state//$NM_SEP/:}"
        con="${con//$NM_SEP/:}"
        pad "${dev:-?}" 18; pad "${type:-?}" 14; pad "${state:-?}" 16
        pad "$(dev_mtu "$dev")" 8
        printf '%s\n' "${con:---}"
    done < <(nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status 2>/dev/null || true)
    printf '\n'
    return 0
}

show_one_dev() {
    local dev="$1" con='' line f val long
    printf '%s%s%s\n' "$C_BOLD" "Aygıt: $dev" "$C_RESET"
    hr 78
    pad "İşlevsel durum" 22; printf ': %s\n' "$(dev_oper "$dev")"
    pad "MTU" 22;            printf ': %s\n' "$(dev_mtu "$dev")"
    con="$(nm_dev_con_name "$dev")"
    pad "Bağlantı profili" 22; printf ': %s\n' "${con:-(yok)}"
    if [[ -r "/sys/class/net/$dev/address" ]]; then
        read -r line < "/sys/class/net/$dev/address" || line=''
        pad "MAC adresi" 22; printf ': %s\n' "${line:-?}"
    fi
    printf '\n'

    printf '%sIP adresleri%s\n' "$C_BOLD" "$C_RESET"
    hr 78
    # nmcli adres/geçit alanlarını DEĞERİ BOŞ olsa da yazar
    # ("IP4.GATEWAY:"); bu satırlar atlanmazsa çıktıda boş satır görünür ve
    # "(adres yok)" durumu hiç tetiklenmez. Alan adı ile değer ilk iki nokta
    # üst üste karakterinden ayrılır; alan adları ':' içermediği için IPv6
    # adreslerindeki ':' karakterleri bu ayrımı bozmaz.
    local any=0 field value
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        field="${line%%:*}"
        value="${line#*:}"
        [[ -n $value && $value != "--" ]] || continue
        printf '  '; pad "$field" 18; printf '%s\n' "$value"
        any=1
    done < <(nmcli -t -f IP4.ADDRESS,IP6.ADDRESS,IP4.GATEWAY,IP6.GATEWAY device show "$dev" 2>/dev/null || true)
    if (( ! any )); then
        printf '  (adres yok)\n'
    fi
    printf '\n'

    if command -v ethtool >/dev/null 2>&1; then
        printf '%sBoşaltma (offload) özellikleri%s\n' "$C_BOLD" "$C_RESET"
        hr 78
        for f in $OFFLOAD_FEATURES; do
            long="$(offload_long_name "$f")"
            val="$(offload_state "$dev" "$long")"
            pad "$f" 12; pad "$long" 34; printf '%s\n' "$val"
        done
        printf '\n'
    fi
    return 0
}

cmd_show() {
    local dev=''
    while (( $# )); do
        case "$1" in
            --dev|--arayuz) optval "$@"; dev=$2; shift 2 ;;
            -h|--help)      usage; exit 0 ;;
            --)             shift; break ;;
            -*)             die_usage "Bilinmeyen seçenek: $1" ;;
            *)              die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması
    if [[ -n $dev ]]; then
        if ! valid_iface_name "$dev"; then
            die_usage "Geçersiz arayüz adı: $dev"
        fi
        if ! iface_exists "$dev"; then
            die_usage "Arayüz sistemde yok: $dev (mevcut: $(iface_list))"
        fi
    fi

    # 2) Bağımlılık (salt okunurdur, root gerektirmez)
    require_nmcli

    if [[ -n $dev ]]; then
        show_one_dev "$dev"
    else
        show_connections
        show_devices
    fi
    return 0
}

#------------------------------------------------------------------------------
# bond
#------------------------------------------------------------------------------

# port_bagli ANA PORT: port gerçekten ana arayüze bağlı mı? (çekirdekten okunur)
port_bagli() {
    local m
    m=$(readlink -- "/sys/class/net/$2/master" 2>/dev/null) || return 1
    [[ ${m##*/} == "$1" ]]
}

# Ana profil "up" edilince portlar her NetworkManager sürümünde kendiliğinden
# bağlanmaz. Bağlanmayan port açıkça etkinleştirilir; yine olmazsa hata verilir.
ports_attach() {  # ana port...
    local ana=$1 p i kotu=""
    shift
    if (( DRY_RUN )); then return 0; fi
    for p in "$@"; do
        for (( i = 0; i < 10; i++ )); do
            if port_bagli "$ana" "$p"; then break; fi
            sleep 0.5
        done
        if ! port_bagli "$ana" "$p"; then
            log "Port etkinleştiriliyor: $p -> $ana"
            nmcli connection up "${ana}-port-${p}" >/dev/null || true
            sleep 1
        fi
        if port_bagli "$ana" "$p"; then step_done "$p, $ana arayüzüne bağlandı"
        else kotu+="${kotu:+, }$p"; fi
    done
    [[ -z $kotu ]] || die "$ana kuruldu ama şu portlar bağlanamadı: $kotu. Ayrıntı: nmcli device status; journalctl -u NetworkManager"
}

bond_create() {
    local name='' mode='' slaves='' ip='' gw='' dns='' s port
    while (( $# )); do
        case "$1" in
            --name|--ad)     optval "$@"; name=$2; shift 2 ;;
            --mode|--kip)    optval "$@"; mode=$2; shift 2 ;;
            --slaves|--uyeler) optval "$@"; slaves=$2; shift 2 ;;
            --ip)            optval "$@"; ip=$2; shift 2 ;;
            --gw|--gecit)    optval "$@"; gw=$2; shift 2 ;;
            --dns)           optval "$@"; dns=$2; shift 2 ;;
            --dry-run|--deneme) DRY_RUN=1; shift ;;
            -h|--help)       usage; exit 0 ;;
            --)              shift; break ;;
            -*)              die_usage "Bilinmeyen seçenek: $1" ;;
            *)               die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması - bağımlılık ve yetki kontrolünden ÖNCE.
    [[ -n $name ]]   || die_usage "--name zorunludur (örn. --name bond0)."
    [[ -n $mode ]]   || die_usage "--mode zorunludur. Geçerli kipler: $BOND_MODES"
    [[ -n $slaves ]] || die_usage "--slaves zorunludur (örn. --slaves eth0,eth1)."

    if ! valid_iface_name "$name"; then
        die_usage "Geçersiz bond adı: $name (en çok $IFNAME_MAX karakter, harf/rakam/._@-)"
    fi
    if ! valid_bond_mode "$mode"; then
        die_usage "Geçersiz bond kipi: $mode. Geçerli kipler: $BOND_MODES"
    fi

    split_list "$slaves"
    if (( ${#SPLIT[@]} == 0 )); then
        die_usage "--slaves en az bir arayüz içermelidir."
    fi
    local -a members=()
    for s in "${SPLIT[@]}"; do
        if ! valid_iface_name "$s"; then
            die_usage "Geçersiz üye arayüz adı: $s"
        fi
        if [[ $s == "$name" ]]; then
            die_usage "Bond kendisini üye olarak alamaz: $s"
        fi
        if [[ $s == "lo" ]]; then
            die_usage "Geri döngü arayüzü (lo) bond üyesi olamaz."
        fi
        members+=("$s")
    done

    validate_ip_opts "$ip" "$gw" "$dns"

    for s in "${members[@]}"; do
        if ! iface_exists "$s"; then
            die_usage "Üye arayüz sistemde yok: $s (mevcut: $(iface_list))"
        fi
    done

    if (( ${#members[@]} < 2 )); then
        warn "Bond tek üye ile kuruluyor (${members[0]}); yedeklilik sağlanmaz."
    fi

    # 2) Bağımlılık ve yetki
    require_nmcli
    require_root

    if nm_con_exists "$name"; then
        if (( DRY_RUN )); then
            warn "'$name' adlı bağlantı profili zaten var; gerçek çalıştırmada 'nmcli connection add' başarısız olur."
        else
            die "'$name' adlı bağlantı profili zaten var. Önce '$SCRIPT_NAME bond delete --name $name' ile silin."
        fi
    fi

    # 3) Uygulama
    log "Bond profili oluşturuluyor: $name (kip: $mode, üyeler: ${members[*]})"
    run_cmd nmcli connection add type bond con-name "$name" ifname "$name" \
        bond.options "mode=$mode,miimon=100" connection.autoconnect-slaves 1

    for port in "${members[@]}"; do
        log "Üye ekleniyor: $port -> $name"
        run_cmd nmcli connection add type ethernet con-name "${name}-port-${port}" \
            ifname "$port" master "$name" slave-type bond
    done

    apply_ip_settings "$name" "$ip" "$gw" "$dns"

    log "Bond etkinleştiriliyor: $name"
    run_cmd nmcli connection up "$name"
    ports_attach "$name" "${members[@]}"

    if (( DRY_RUN )); then
        log "[DENEME] Bond '$name' kurulacaktı (uygulanmadı)."
    else
        log "Bond '$name' kuruldu. Durum: $SCRIPT_NAME show --dev $name"
    fi
    return 0
}

# bond ve köprü silme aynı işi yapar: önce port profilleri, sonra ana profil.
master_delete() {
    local kind="$1" name="$2" uuid pname found=0
    local -a port_ids=() port_names=() master_ids=()

    require_nmcli

    if ! nm_con_exists "$name"; then
        die_usage "'$name' adlı bağlantı profili yok. Mevcutlar için: $SCRIPT_NAME show"
    fi

    while IFS= read -r uuid; do
        if [[ -n $uuid ]]; then master_ids+=("$uuid"); fi
    done < <(nm_uuids_by_name "$name")

    # Ad benzersiz değilse hangi profillerin silineceği açıkça söylenir.
    if (( ${#master_ids[@]} > 1 )); then
        warn "'$name' adını ${#master_ids[@]} profil paylaşıyor; hepsi silinecek: ${master_ids[*]}"
    fi

    while IFS=$'\t' read -r uuid pname; do
        [[ -n $uuid ]] || continue
        port_ids+=("$uuid")
        port_names+=("$pname")
        found=1
    done < <(nm_ports_of "$name")

    if (( found )); then
        log "$name üzerindeki port profilleri: ${port_names[*]}"
    else
        log "$name üzerinde port profili bulunmadı."
    fi

    # Onay, root kontrolünden ÖNCE gelir: TTY yokken ve --yes verilmemişken
    # KULLANIM hatası (2) döndürülmesi gerekir; yetki hatası (1) bu durumu
    # gizlerdi.
    confirm_or_exit "'$name' $kind profili ve ${#port_ids[@]} port profili silinecek. Bu işlem ağ bağlantısını koparabilir. Onaylıyor musunuz?"

    require_root

    # Silme ADLA değil UUID ile yapılır: ad benzersiz olmadığından
    # 'nmcli connection delete <ad>' istenmeyen bir profili de kapsayabilir.
    local i=0
    while (( i < ${#port_ids[@]} )); do
        log "Port profili siliniyor: ${port_names[$i]} (${port_ids[$i]})"
        run_cmd nmcli connection delete uuid "${port_ids[$i]}"
        i=$(( i + 1 ))
    done

    for uuid in ${master_ids[@]+"${master_ids[@]}"}; do
        log "$kind profili siliniyor: $name ($uuid)"
        run_cmd nmcli connection delete uuid "$uuid"
    done

    if (( DRY_RUN )); then
        log "[DENEME] '$name' $kind profili ve ${#port_ids[@]} port profili silinecekti (uygulanmadı)."
    else
        log "'$name' $kind profili silindi."
    fi
    return 0
}

parse_delete_opts() {
    DEL_NAME=''
    while (( $# )); do
        case "$1" in
            --name|--ad)   optval "$@"; DEL_NAME=$2; shift 2 ;;
            --dry-run|--deneme) DRY_RUN=1; shift ;;
            -y|--yes|--evet)    ASSUME_YES=1; shift ;;
            -h|--help)     usage; exit 0 ;;
            --)            shift; break ;;
            -*)            die_usage "Bilinmeyen seçenek: $1" ;;
            *)             die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done
    [[ -n $DEL_NAME ]] || die_usage "--name zorunludur."
    if ! valid_iface_name "$DEL_NAME"; then
        die_usage "Geçersiz ad: $DEL_NAME"
    fi
    return 0
}
DEL_NAME=''

cmd_bond() {
    local sub="${1:-}"
    if (( $# )); then
        shift
    fi
    case "$sub" in
        create|olustur|kur) bond_create "$@" ;;
        delete|del|sil)     parse_delete_opts "$@"; master_delete "bond" "$DEL_NAME" ;;
        '')                 die_usage "bond için alt komut gerekiyor: create | delete" ;;
        *)                  die_usage "Bilinmeyen bond alt komutu: $sub (create | delete)" ;;
    esac
    return 0
}

#------------------------------------------------------------------------------
# bridge / kopru
#------------------------------------------------------------------------------

bridge_create() {
    local name='' port='' ip='' gw='' dns=''
    while (( $# )); do
        case "$1" in
            --name|--ad)      optval "$@"; name=$2; shift 2 ;;
            --port|--baglanti-noktasi) optval "$@"; port=$2; shift 2 ;;
            --ip)             optval "$@"; ip=$2; shift 2 ;;
            --gw|--gecit)     optval "$@"; gw=$2; shift 2 ;;
            --dns)            optval "$@"; dns=$2; shift 2 ;;
            --dry-run|--deneme) DRY_RUN=1; shift ;;
            -h|--help)        usage; exit 0 ;;
            --)               shift; break ;;
            -*)               die_usage "Bilinmeyen seçenek: $1" ;;
            *)                die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması
    [[ -n $name ]] || die_usage "--name zorunludur (örn. --name br0)."
    [[ -n $port ]] || die_usage "--port zorunludur (örn. --port eth0)."

    if ! valid_iface_name "$name"; then
        die_usage "Geçersiz köprü adı: $name (en çok $IFNAME_MAX karakter, harf/rakam/._@-)"
    fi
    if ! valid_iface_name "$port"; then
        die_usage "Geçersiz bağlantı noktası arayüz adı: $port"
    fi
    if [[ $port == "$name" ]]; then
        die_usage "Köprü kendisini bağlantı noktası olarak alamaz: $port"
    fi
    if [[ $port == "lo" ]]; then
        die_usage "Geri döngü arayüzü (lo) köprüye eklenemez."
    fi

    validate_ip_opts "$ip" "$gw" "$dns"

    if ! iface_exists "$port"; then
        die_usage "Bağlantı noktası arayüzü sistemde yok: $port (mevcut: $(iface_list))"
    fi

    # 2) Bağımlılık ve yetki
    require_nmcli
    require_root

    if nm_con_exists "$name"; then
        if (( DRY_RUN )); then
            warn "'$name' adlı bağlantı profili zaten var; gerçek çalıştırmada 'nmcli connection add' başarısız olur."
        else
            die "'$name' adlı bağlantı profili zaten var. Önce '$SCRIPT_NAME bridge delete --name $name' ile silin."
        fi
    fi

    # 3) Uygulama. STP kapalı: tek bağlantı noktalı köprüde gereksiz, ayrıca
    # arayüz açıldıktan sonraki ~30 saniyelik öğrenme gecikmesini önler.
    log "Köprü profili oluşturuluyor: $name (bağlantı noktası: $port)"
    run_cmd nmcli connection add type bridge con-name "$name" ifname "$name" \
        bridge.stp no connection.autoconnect-slaves 1

    log "Bağlantı noktası ekleniyor: $port -> $name"
    run_cmd nmcli connection add type ethernet con-name "${name}-port-${port}" \
        ifname "$port" master "$name" slave-type bridge

    apply_ip_settings "$name" "$ip" "$gw" "$dns"

    log "Köprü etkinleştiriliyor: $name"
    run_cmd nmcli connection up "$name"
    ports_attach "$name" "$port"

    if (( DRY_RUN )); then
        log "[DENEME] Köprü '$name' kurulacaktı (uygulanmadı)."
    else
        log "Köprü '$name' kuruldu. Durum: $SCRIPT_NAME show --dev $name"
    fi
    return 0
}

cmd_bridge() {
    local sub="${1:-}"
    if (( $# )); then
        shift
    fi
    case "$sub" in
        create|olustur|kur) bridge_create "$@" ;;
        delete|del|sil)     parse_delete_opts "$@"; master_delete "köprü" "$DEL_NAME" ;;
        '')                 die_usage "bridge için alt komut gerekiyor: create | delete" ;;
        *)                  die_usage "Bilinmeyen bridge alt komutu: $sub (create | delete)" ;;
    esac
    return 0
}

#------------------------------------------------------------------------------
# offload
#------------------------------------------------------------------------------

# 'ethtool -K' kısa adını, 'ethtool -k' çıktısındaki uzun ada çevirir.
# Eşleme dizi yerine 'case' ile yapılır: ilişkisel dizi bash 4.0 öncesinde
# yoktur ve dolaylı genişletme (${!ad}) okunması güç bir koddur.
offload_long_name() {
    case "$1" in
        rx)     printf 'rx-checksumming' ;;
        tx)     printf 'tx-checksumming' ;;
        sg)     printf 'scatter-gather' ;;
        tso)    printf 'tcp-segmentation-offload' ;;
        gso)    printf 'generic-segmentation-offload' ;;
        gro)    printf 'generic-receive-offload' ;;
        lro)    printf 'large-receive-offload' ;;
        rxvlan) printf 'rx-vlan-offload' ;;
        txvlan) printf 'tx-vlan-offload' ;;
        ntuple) printf 'ntuple-filters' ;;
        rxhash) printf 'receive-hashing' ;;
        *)      printf '%s' "$1" ;;
    esac
    return 0
}

# 'ethtool -k' çıktısından tek bir özelliğin durumunu okur.
# DİKKAT: bu fonksiyon "$( )" içinden çağrılıyor; burada die ÇAĞRILMAZ,
# alt kabukta exit etmek üst kabuğun ERR trap'ini yanıltıcı biçimde tetikler.
offload_state() {
    local dev="$1" long="$2" out='' val=''
    out="$(ethtool -k "$dev" 2>/dev/null || true)"
    val="$(printf '%s\n' "$out" | awk -v k="$long:" '$1 == k { print $2; exit }')"
    printf '%s' "${val:-bilinmiyor}"
    return 0
}

# nm_ayni UUID ÖZELLİK DEĞER [ÖZELLİK DEĞER]...: profildeki değerlerin hepsi istenen değerse 0 döner.
nm_ayni() {
    local profil cur uuid=$1
    shift
    profil="$(nmcli -t connection show uuid "$uuid" 2>/dev/null)" || return 1
    while (( $# )); do
        cur="$(awk -v p="$1:" 'index($0, p) == 1 { print substr($0, length(p) + 1); exit }' <<<"$profil")"
        if [[ $cur == -- ]]; then cur=''; fi
        [[ $cur == "$2" ]] || return 1
        shift 2
    done
    return 0
}

# Çalışan hız, dupleks ve otomatik anlaşma: "1000 full on". Okunamayan alan "?" olur.
link_durumu() {
    LC_ALL=C ethtool "$1" 2>/dev/null | awk -F': *' '
        /^[[:space:]]*Speed:/            { h = $2; sub(/Mb\/s.*/, "", h) }
        /^[[:space:]]*Duplex:/           { d = tolower($2) }
        /^[[:space:]]*Auto-negotiation:/ { a = tolower($2) }
        END { printf "%s %s %s", (h == "" ? "?" : h), (d == "" ? "?" : d), (a == "" ? "?" : a) }' || true
}

offload_apply() {
    local dev="$1" state="$2" features="$3" f con='' cuuid=''
    local -a feats=()

    split_list "$features"
    if (( ${#SPLIT[@]} == 0 )); then
        die_usage "--features boş olamaz. Geçerli özellikler: $OFFLOAD_FEATURES"
    fi
    for f in "${SPLIT[@]}"; do
        if ! valid_offload_feature "$f"; then
            die_usage "Geçersiz boşaltma özelliği: $f. Geçerli özellikler: $OFFLOAD_FEATURES"
        fi
        feats+=("$f")
    done

    require_ethtool
    require_nmcli
    require_root

    # Çalışma zamanı: ethtool -K DEV f1 on/off f2 on/off ...
    local -a args=("-K" "$dev")
    for f in "${feats[@]}"; do
        args+=("$f" "$state")
    done
    local degisen=0
    for f in "${feats[@]}"; do
        if [[ $(offload_state "$dev" "$(offload_long_name "$f")") != "$state" ]]; then degisen=1; fi
    done
    if (( degisen || FORCE )); then
        log "Boşaltma özellikleri $state yapılıyor ($dev): ${feats[*]}"
        run_cmd ethtool "${args[@]}"
        degisen=1
    else step_skip "$dev: çalışan boşaltma ayarları zaten $state (${feats[*]})"; fi

    # Kalıcılık: NetworkManager'ın ethtool.feature-* özellikleri. Aygıtın
    # etkin bir profili yoksa yalnızca çalışma zamanı ayarı yapılır ve bu
    # ayar yeniden başlatmada KAYBOLUR; kullanıcı açıkça uyarılır.
    cuuid="$(nm_dev_con_uuid "$dev")"
    con="$(nm_dev_con_name "$dev")"
    if [[ -z $cuuid ]]; then
        warn "$dev aygıtının etkin NetworkManager profili yok; ayar KALICI DEĞİL (yeniden başlatmada kaybolur)."
    else
        # Değişiklik ADA değil UUID'ye uygulanır: adlar benzersiz değildir.
        local -a ozellik=()
        for f in "${feats[@]}"; do
            ozellik+=("ethtool.feature-$f" "$state")
        done
        if (( ! FORCE )) && nm_ayni "$cuuid" "${ozellik[@]}"; then step_skip "Kalıcı yapılandırma zaten istenen durumda: ${con:-$cuuid}"
        else
            log "Kalıcı yapılandırma yazılıyor: ${con:-$cuuid} ($cuuid)"
            run_cmd nmcli connection modify uuid "$cuuid" "${ozellik[@]}"
            degisen=1
        fi
    fi
    if (( ! degisen )); then return 0; fi

    if (( DRY_RUN )); then
        log "[DENEME] $dev üzerinde ${feats[*]} özellikleri $state yapılacaktı (uygulanmadı)."
    else
        log "$dev üzerinde ${feats[*]} özellikleri $state yapıldı."
    fi
    return 0
}

offload_show() {
    local dev="$1" f long val con=''
    require_ethtool

    printf '%sBoşaltma (offload) durumu: %s%s\n' "$C_BOLD" "$dev" "$C_RESET"
    hr 78
    pad "KISA AD" 12; pad "ETHTOOL ADI" 34; printf '%s\n' "DURUM"
    hr 78
    for f in $OFFLOAD_FEATURES; do
        long="$(offload_long_name "$f")"
        val="$(offload_state "$dev" "$long")"
        pad "$f" 12; pad "$long" 34
        if [[ $val == on ]]; then
            printf '%s%s%s\n' "$C_GRN" "$val" "$C_RESET"
        else
            printf '%s\n' "$val"
        fi
    done
    hr 78

    if command -v nmcli >/dev/null 2>&1; then
        con="$(nm_dev_con_name "$dev")"
        if [[ -n $con ]]; then
            printf 'Bağlantı profili : %s\n' "$con"
        else
            printf 'Bağlantı profili : (yok - ethtool ayarları kalıcı olmaz)\n'
        fi
    fi
    return 0
}

cmd_offload() {
    local sub="${1:-}"
    if (( $# )); then
        shift
    fi
    local dev='' features=''
    case "$sub" in
        disable|enable|show|kapat|ac|goster) : ;;
        '') die_usage "offload için alt komut gerekiyor: disable | enable | show" ;;
        *)  die_usage "Bilinmeyen offload alt komutu: $sub (disable | enable | show)" ;;
    esac

    while (( $# )); do
        case "$1" in
            --dev|--arayuz)      optval "$@"; dev=$2; shift 2 ;;
            --features|--ozellikler) optval "$@"; features=$2; shift 2 ;;
            --dry-run|--deneme)  DRY_RUN=1; shift ;;
            -h|--help)           usage; exit 0 ;;
            --)                  shift; break ;;
            -*)                  die_usage "Bilinmeyen seçenek: $1" ;;
            *)                   die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması
    [[ -n $dev ]] || die_usage "--dev zorunludur (örn. --dev eth0)."
    if ! valid_iface_name "$dev"; then
        die_usage "Geçersiz arayüz adı: $dev"
    fi
    if ! iface_exists "$dev"; then
        die_usage "Arayüz sistemde yok: $dev (mevcut: $(iface_list))"
    fi

    case "$sub" in
        show|goster)
            if [[ -n $features ]]; then
                die_usage "'offload show' --features seçeneğini kullanmaz."
            fi
            offload_show "$dev"
            ;;
        disable|kapat) offload_apply "$dev" "off" "${features:-$OFFLOAD_DEFAULT}" ;;
        enable|ac)     offload_apply "$dev" "on"  "${features:-$OFFLOAD_DEFAULT}" ;;
    esac
    return 0
}

#------------------------------------------------------------------------------
# link / baglanti
#------------------------------------------------------------------------------

link_set() {
    local dev='' speed='' duplex='' autoneg='' mtu='' con='' cuuid=''
    while (( $# )); do
        case "$1" in
            --dev|--arayuz)   optval "$@"; dev=$2; shift 2 ;;
            --speed|--hiz)    optval "$@"; speed=$2; shift 2 ;;
            --duplex|--dupleks) optval "$@"; duplex=$2; shift 2 ;;
            --autoneg|--otomatik) optval "$@"; autoneg=$2; shift 2 ;;
            --mtu)            optval "$@"; mtu=$2; shift 2 ;;
            --dry-run|--deneme) DRY_RUN=1; shift ;;
            -h|--help)        usage; exit 0 ;;
            --)               shift; break ;;
            -*)               die_usage "Bilinmeyen seçenek: $1" ;;
            *)                die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması
    [[ -n $dev ]] || die_usage "--dev zorunludur (örn. --dev eth0)."
    if ! valid_iface_name "$dev"; then
        die_usage "Geçersiz arayüz adı: $dev"
    fi

    if [[ -z $speed && -z $duplex && -z $autoneg && -z $mtu ]]; then
        die_usage "En az bir ayar verilmelidir: --speed/--duplex, --autoneg ya da --mtu."
    fi

    # ethtool hızı dupleks olmadan kabul etmez; birini verip diğerini
    # unutmak sessizce yanlış bir yapılandırmaya değil, doğrudan hataya yol
    # açar. Bu yüzden ikisi de zorunlu tutulur.
    if [[ -n $speed && -z $duplex ]]; then
        die_usage "--speed ile birlikte --duplex de verilmelidir (ethtool ikisini birden ister)."
    fi
    if [[ -n $duplex && -z $speed ]]; then
        die_usage "--duplex ile birlikte --speed de verilmelidir (ethtool ikisini birden ister)."
    fi

    if [[ -n $speed ]]; then
        if [[ ! $speed =~ ^[1-9][0-9]*$ ]]; then
            die_usage "Hız pozitif bir tam sayı (Mbit/s) olmalı: $speed"
        fi
    fi
    if [[ -n $duplex ]]; then
        if [[ $duplex != "full" && $duplex != "half" ]]; then
            die_usage "Dupleks yalnızca 'full' ya da 'half' olabilir: $duplex"
        fi
    fi
    if [[ -n $autoneg ]]; then
        if [[ $autoneg != "on" && $autoneg != "off" ]]; then
            die_usage "--autoneg yalnızca 'on' ya da 'off' olabilir: $autoneg"
        fi
    fi
    if [[ -n $mtu ]]; then
        if [[ ! $mtu =~ ^[0-9]+$ ]]; then
            die_usage "MTU bir tam sayı olmalı: $mtu"
        fi
        if (( 10#$mtu < MTU_MIN || 10#$mtu > MTU_MAX )); then
            die_usage "MTU $MTU_MIN-$MTU_MAX aralığında olmalı: $mtu"
        fi
        mtu=$(( 10#$mtu ))
    fi

    if ! iface_exists "$dev"; then
        die_usage "Arayüz sistemde yok: $dev (mevcut: $(iface_list))"
    fi

    # 2) Bağımlılık ve yetki
    if [[ -n $speed || -n $autoneg ]]; then
        require_ethtool
    fi
    if [[ -n $mtu ]]; then
        require_ip
    fi
    require_nmcli
    require_root

    cuuid="$(nm_dev_con_uuid "$dev")"
    con="$(nm_dev_con_name "$dev")"
    if [[ -z $cuuid ]]; then
        warn "$dev aygıtının etkin NetworkManager profili yok; ayarlar KALICI DEĞİL (yeniden başlatmada kaybolur)."
    else
        log "Kalıcı yapılandırma profili: ${con:-$cuuid} ($cuuid)"
    fi

    # 3) Uygulama - hız/dupleks. 'ethtool -s' anlaşmayı yeniden başlatır ve bağlantıyı kısa süre
    # kesebilir; bu yüzden değer zaten istenen gibiyse çalıştırılmaz (--force ile yeniden uygulanır).
    local degisen=0 yn=no
    if [[ -n $speed ]]; then
        # Sabit hız/dupleks verildiğinde otomatik anlaşma varsayılan olarak
        # kapatılır; açık bırakılırsa sürücü verilen değerleri yok sayabilir.
        local an="${autoneg:-off}"
        if [[ $an == on ]]; then yn=yes; fi
        if (( ! FORCE )) && [[ $(link_durumu "$dev") == "$speed $duplex $an" ]]; then step_skip "$dev zaten ${speed}Mb/s $duplex, autoneg $an"
        else
            log "Hız/dupleks ayarlanıyor ($dev): ${speed}Mb/s $duplex, autoneg $an"
            run_cmd ethtool -s "$dev" speed "$speed" duplex "$duplex" autoneg "$an"
            degisen=1
        fi
        if [[ -n $cuuid ]]; then
            local -a oz=(802-3-ethernet.speed "$speed" 802-3-ethernet.duplex "$duplex" 802-3-ethernet.auto-negotiate "$yn")
            if (( ! FORCE )) && nm_ayni "$cuuid" "${oz[@]}"; then step_skip "Profilde hız/dupleks zaten istenen gibi"
            else run_cmd nmcli connection modify uuid "$cuuid" "${oz[@]}"; degisen=1; fi
        fi
    elif [[ -n $autoneg ]]; then
        if [[ $autoneg == on ]]; then yn=yes; fi
        local simdi
        simdi="$(link_durumu "$dev")"
        if (( ! FORCE )) && [[ ${simdi##* } == "$autoneg" ]]; then step_skip "$dev: otomatik anlaşma zaten $autoneg"
        else
            log "Otomatik anlaşma ayarlanıyor ($dev): $autoneg"
            run_cmd ethtool -s "$dev" autoneg "$autoneg"
            degisen=1
        fi
        if [[ -n $cuuid ]]; then
            if (( ! FORCE )) && nm_ayni "$cuuid" 802-3-ethernet.auto-negotiate "$yn"; then step_skip "Profilde otomatik anlaşma zaten $autoneg"
            else run_cmd nmcli connection modify uuid "$cuuid" 802-3-ethernet.auto-negotiate "$yn"; degisen=1; fi
        fi
    fi

    # 3) Uygulama - MTU (çalışma zamanı + kalıcı)
    if [[ -n $mtu ]]; then
        if (( ! FORCE )) && [[ $(cat "/sys/class/net/$dev/mtu" 2>/dev/null) == "$mtu" ]]; then step_skip "$dev: MTU zaten $mtu"
        else
            log "MTU ayarlanıyor ($dev): $mtu"
            run_cmd ip link set dev "$dev" mtu "$mtu"
            degisen=1
        fi
        if [[ -n $cuuid ]]; then
            if (( ! FORCE )) && nm_ayni "$cuuid" 802-3-ethernet.mtu "$mtu"; then step_skip "Profilde MTU zaten $mtu"
            else run_cmd nmcli connection modify uuid "$cuuid" 802-3-ethernet.mtu "$mtu"; degisen=1; fi
        fi
    fi

    if (( DRY_RUN )); then
        log "[DENEME] $dev bağlantı ayarları değiştirilecekti (uygulanmadı)."
    elif (( degisen )); then
        log "$dev bağlantı ayarları güncellendi."
    fi
    return 0
}

cmd_link() {
    local sub="${1:-}"
    if (( $# )); then
        shift
    fi
    case "$sub" in
        set|ayarla) link_set "$@" ;;
        '')         die_usage "link için alt komut gerekiyor: set" ;;
        *)          die_usage "Bilinmeyen link alt komutu: $sub (set)" ;;
    esac
    return 0
}

#------------------------------------------------------------------------------
# ipv6
#------------------------------------------------------------------------------

# Verilen değer IPv6 öneği (adres/uzunluk) mi? Python ipaddress ile.
valid_ipv6_prefix() {
    local p="$1"
    [[ $p == */* && $p == *:* ]] || return 1
    nc_find_python || return 1
    "$PYBIN" - "$p" <<'PY' >/dev/null 2>&1
import ipaddress, sys
n = ipaddress.ip_network(sys.argv[1], strict=False)
if n.version != 6:
    raise SystemExit(1)
PY
}

# Önekten başlangıç ofsetiyle N adet IPv6 adresi üretir (satır başına bir
# 'adres/uzunluk'). DİKKAT: "$( )" içinden çağrılır; burada die ÇAĞRILMAZ.
# Hata durumunda err yazıp 1/2 döner, çağıran '|| exit $?' ile devreder.
ipv6_generate() {
    local prefix="$1" start="$2" count="$3" out='' rc=0
    if ! nc_find_python; then
        err "Uygun bir Python yorumlayıcısı bulunamadı (ipaddress modülü gerekli)."
        return 1
    fi
    out="$("$PYBIN" -c '
import ipaddress, sys
net = ipaddress.ip_network(sys.argv[1], strict=False)
start = int(sys.argv[2])
count = int(sys.argv[3])
base = int(net.network_address)
size = net.num_addresses
if start < 0 or start + count > size:
    raise SystemExit(3)
for i in range(start, start + count):
    print("%s/%d" % (ipaddress.ip_address(base + i), net.prefixlen))
' "$prefix" "$start" "$count" 2>/dev/null)" || rc=$?

    if (( rc == 3 )); then
        err "İstenen adres aralığı $prefix öneğine sığmıyor (--start $start --count $count)."
        return 2
    fi
    if (( rc != 0 )); then
        err "IPv6 adresleri üretilemedi (önek: $prefix)."
        return 2
    fi
    printf '%s\n' "$out"
    return 0
}

ipv6_add() {
    local con='' prefix='' start='' count='' gw='' addrs='' a joined='' u
    local -a cids=()
    while (( $# )); do
        case "$1" in
            --con|--baglanti) optval "$@"; con=$2; shift 2 ;;
            --prefix|--onek)  optval "$@"; prefix=$2; shift 2 ;;
            --start|--baslangic) optval "$@"; start=$2; shift 2 ;;
            --count|--adet)   optval "$@"; count=$2; shift 2 ;;
            --gw|--gecit)     optval "$@"; gw=$2; shift 2 ;;
            --dry-run|--deneme) DRY_RUN=1; shift ;;
            -h|--help)        usage; exit 0 ;;
            --)               shift; break ;;
            -*)               die_usage "Bilinmeyen seçenek: $1" ;;
            *)                die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması - önce yorumlayıcı gerektirmeyen kontroller.
    [[ -n $con ]]    || die_usage "--con zorunludur (bağlantı profilinin adı)."
    [[ -n $prefix ]] || die_usage "--prefix zorunludur (örn. --prefix 2602:ff62:206:0::/64)."
    [[ -n $start ]]  || die_usage "--start zorunludur (önek içindeki başlangıç ofseti)."
    [[ -n $count ]]  || die_usage "--count zorunludur (üretilecek adres sayısı)."

    if [[ ! $prefix == */* || ! $prefix == *:* ]]; then
        die_usage "Geçersiz IPv6 öneği: $prefix (biçim: adres/uzunluk, örn. 2602:ff62:206:0::/64)"
    fi
    if [[ ! $start =~ ^[0-9]+$ ]]; then
        die_usage "--start negatif olmayan bir tam sayı olmalı: $start"
    fi
    if [[ ! $count =~ ^[0-9]+$ ]]; then
        die_usage "--count pozitif bir tam sayı olmalı: $count"
    fi
    start=$(( 10#$start ))
    count=$(( 10#$count ))
    if (( count < 1 )); then
        die_usage "--count en az 1 olmalı: $count"
    fi
    # Üst sınır bilinçlidir: NetworkManager binlerce adres verildiğinde
    # profili uygularken kilitlenir.
    if (( count > IPV6_MAX_COUNT )); then
        die_usage "--count en fazla $IPV6_MAX_COUNT olabilir (istenen: $count). NetworkManager daha fazlasında kilitlenir."
    fi

    # 2) Bağımlılık (Python bir ARAÇTIR: eksikse çalışma hatası, çıkış 1)
    if ! nc_find_python; then
        die "Uygun bir Python yorumlayıcısı bulunamadı. RHEL 8'de /usr/libexec/platform-python kuruludur."
    fi

    # 3) Yorumlayıcı gerektiren doğrulamalar
    if ! valid_ipv6_prefix "$prefix"; then
        die_usage "Geçersiz IPv6 öneği: $prefix"
    fi
    if [[ -n $gw ]]; then
        if ! valid_ipv6 "$gw"; then
            die_usage "Geçersiz IPv6 ağ geçidi adresi: $gw"
        fi
    fi

    require_nmcli
    require_root

    # --con bir profil ADI ya da UUID olabilir. Ad BENZERSİZ DEĞİLDİR;
    # birden çok eşleşmede hangi profile yazılacağı belirsiz olduğu için
    # işlem reddedilir ve kullanıcıdan UUID istenir.
    while IFS= read -r u; do
        if [[ -n $u ]]; then cids+=("$u"); fi
    done < <(nm_uuids_by_name "$con")

    if (( ${#cids[@]} > 1 )); then
        die_usage "'$con' adını ${#cids[@]} profil paylaşıyor; hangisi olduğunu UUID ile belirtin: ${cids[*]}"
    fi
    if (( ${#cids[@]} == 0 )); then
        if (( DRY_RUN )); then
            warn "'$con' adlı bağlantı profili yok; gerçek çalıştırmada 'nmcli connection modify' başarısız olur."
        else
            die_usage "'$con' adlı bağlantı profili yok. Mevcutlar için: $SCRIPT_NAME show"
        fi
    fi

    # Var olan profillerde UUID, deneme modundaki olmayan profilde ad
    # kullanılır (deneme modunda basılan komut yine de anlamlı kalır).
    local -a contarget=()
    if (( ${#cids[@]} == 1 )); then
        contarget=("uuid" "${cids[0]}")
    else
        contarget=("$con")
    fi

    addrs="$(ipv6_generate "$prefix" "$start" "$count")" || exit $?

    log "$count adet IPv6 adresi üretildi ($prefix, ofset $start):"
    while IFS= read -r a; do
        [[ -n $a ]] || continue
        printf '    %s\n' "$a"
        joined+="${joined:+,}$a"
    done <<< "$addrs"

    if [[ -z $joined ]]; then
        die "IPv6 adres listesi boş üretildi; işlem yapılmadı."
    fi

    # Adresler tek bir 'nmcli connection modify' çağrısıyla eklenir.
    # '+ipv6.addresses' var olanların üzerine EKLER, silmez.
    log "Adresler '$con' profiline ekleniyor."
    # Yöntem ve adres birlikte verilir: adressiz 'manual' profili NetworkManager reddeder.
    # auto ve dhcp yöntemi korunur: NetworkManager bu yöntemlerde de ek sabit adresi kabul eder.
    # manual yapılsaydı yönlendiriciden alınan adres ve varsayılan yol kaybolurdu.
    local yontem="" ; local -a mod=(+ipv6.addresses "$joined")
    if (( ${#cids[@]} == 1 )); then yontem=$(nmcli -g ipv6.method connection show uuid "${cids[0]}" 2>/dev/null) || yontem=""; fi
    if [[ $yontem != auto && $yontem != dhcp ]]; then mod+=(ipv6.method manual); fi
    if [[ -n $gw ]]; then mod+=(ipv6.gateway "$gw"); fi
    run_cmd nmcli connection modify "${contarget[@]}" "${mod[@]}"

    if (( DRY_RUN )); then
        log "[DENEME] $count adres '$con' profiline eklenecekti (uygulanmadı). Etkinleştirmek için: nmcli connection up '$con'"
    else
        log "$count adres '$con' profiline eklendi. Etkinleştirmek için: nmcli connection up '$con'"
    fi
    return 0
}

cmd_ipv6() {
    local sub="${1:-}"
    if (( $# )); then
        shift
    fi
    case "$sub" in
        add|ekle) ipv6_add "$@" ;;
        '')       die_usage "ipv6 için alt komut gerekiyor: add" ;;
        *)        die_usage "Bilinmeyen ipv6 alt komutu: $sub (add)" ;;
    esac
    return 0
}

#------------------------------------------------------------------------------
# flush / temizle
#------------------------------------------------------------------------------

flush_one() {
    local dev="$1" con='' cuuid=''
    if (( ! FORCE )) && [[ -z $(ip -o address show dev "$dev" 2>/dev/null) ]]; then step_skip "$dev üzerinde adres yok"
    else
        log "Adresler temizleniyor: $dev"
        run_cmd ip address flush dev "$dev"
    fi

    cuuid="$(nm_dev_con_uuid "$dev")"
    con="$(nm_dev_con_name "$dev")"
    if [[ -z $cuuid ]]; then
        warn "$dev aygıtının etkin NetworkManager profili yok; yalnızca çalışma zamanı adresleri temizlendi."
        return 0
    fi
    if (( ! FORCE )) && nm_ayni "$cuuid" ipv4.addresses '' ipv4.gateway '' ipv4.method auto ipv6.addresses '' ipv6.gateway '' ipv6.method auto; then
        step_skip "Profilde statik adres yok: ${con:-$cuuid}"
        return 0
    fi
    log "Kalıcı statik adresler kaldırılıyor: ${con:-$cuuid} ($cuuid)"
    run_cmd nmcli connection modify uuid "$cuuid" \
        ipv4.addresses "" ipv4.gateway "" ipv4.method auto
    run_cmd nmcli connection modify uuid "$cuuid" \
        ipv6.addresses "" ipv6.gateway "" ipv6.method auto
    return 0
}

cmd_flush() {
    local dev='' all=0 d n
    local -a targets=()

    while (( $# )); do
        case "$1" in
            --dev|--arayuz)  optval "$@"; dev=$2; shift 2 ;;
            --all|--hepsi)   all=1; shift ;;
            --dry-run|--deneme) DRY_RUN=1; shift ;;
            -y|--yes|--evet) ASSUME_YES=1; shift ;;
            -h|--help)       usage; exit 0 ;;
            --)              shift; break ;;
            -*)              die_usage "Bilinmeyen seçenek: $1" ;;
            *)               die_usage "Beklenmeyen argüman: $1" ;;
        esac
    done

    # 1) Argüman doğrulaması
    if (( all )) && [[ -n $dev ]]; then
        die_usage "--dev ve --all birlikte kullanılamaz."
    fi
    if (( ! all )) && [[ -z $dev ]]; then
        die_usage "--dev DEV ya da --all verilmelidir."
    fi

    if [[ -n $dev ]]; then
        # Geri döngü arayüzü KORUNUR: adresleri silinirse 127.0.0.1 kaybolur
        # ve yerel servislerin çoğu (systemd-resolved, veritabanları, X)
        # anında bağlantı kuramaz hâle gelir.
        if [[ $dev == "lo" ]]; then
            die_usage "Geri döngü arayüzü (lo) temizlenemez: 127.0.0.1 kaybolur ve yerel servisler kopar."
        fi
        if ! valid_iface_name "$dev"; then
            die_usage "Geçersiz arayüz adı: $dev"
        fi
        if ! iface_exists "$dev"; then
            die_usage "Arayüz sistemde yok: $dev (mevcut: $(iface_list))"
        fi
        targets=("$dev")
    else
        # sysfs sembolik bağlarla doludur ve 'find' bunları İZLEMEZ;
        # gezinme glob ile yapılır.
        for d in /sys/class/net/*; do
            [[ -e $d ]] || continue
            n="${d##*/}"
            if [[ $n == "bonding_masters" ]]; then continue; fi
            if [[ $n == "lo" ]]; then continue; fi
            targets+=("$n")
        done
        if (( ${#targets[@]} == 0 )); then
            die "Temizlenecek arayüz bulunamadı."
        fi
    fi

    # 2) Bağımlılık ve yetki
    require_ip
    require_nmcli

    log "Hedef arayüzler (${#targets[@]}): ${targets[*]}"
    # Onay, root kontrolünden ÖNCE: TTY yokken ve --yes verilmemişken
    # KULLANIM hatası (2) beklenir; yetki hatası (1) bunu gizlerdi.
    confirm_or_exit "${#targets[@]} arayüzün TÜM IP adresleri ve kalıcı statik adres ayarları silinecek. Uzak oturumunuz kopabilir. Onaylıyor musunuz?"

    require_root

    for d in "${targets[@]}"; do
        flush_one "$d"
    done

    if (( DRY_RUN )); then
        log "[DENEME] ${#targets[@]} arayüz temizlenecekti (uygulanmadı)."
    else
        log "${#targets[@]} arayüz temizlendi."
    fi
    return 0
}

#------------------------------------------------------------------------------
# ring: NIC ring buffer boyutları (çalışma zamanı + kalıcı), bond güvenli sıra
#------------------------------------------------------------------------------
readonly RING_STATE_DIR="/var/lib/net-config"
readonly RING_STATE_FILE="$RING_STATE_DIR/ring-onceki.txt"

# ethtool -g çıktısından "maks_rx maks_tx cur_rx cur_tx" basar.
ring_read() {
    ethtool -g "$1" 2>/dev/null | awk '
        /^Pre-set maximums:/          {k="max"}
        /^Current hardware settings:/ {k="cur"}
        $1=="RX:" && $2 ~ /^[0-9]+$/ {if (k=="max") mrx=$2; else if (k=="cur") crx=$2}
        $1=="TX:" && $2 ~ /^[0-9]+$/ {if (k=="max") mtx=$2; else if (k=="cur") ctx=$2}
        END {if (mrx=="" || crx=="") exit 1; if (mtx=="") mtx=0; if (ctx=="") ctx=0; print mrx, mtx, crx, ctx}'
}

# carrier=1 olana dek bekler (vars. 15 sn).
link_wait() {
    local i=0 max=${2:-15} c
    while (( i < max )); do
        c=$(cat "/sys/class/net/$1/carrier" 2>/dev/null || true)
        if [[ $c == 1 ]]; then return 0; fi
        sleep 1
        i=$(( i + 1 ))
    done
    return 1
}

# Aygıtın etkin profiline ring değerlerini yazar; zaten aynıysa atlar.
ring_persist() {
    local dev=$1 rx=$2 tx=$3 u cur
    if ! have_cmd nmcli; then warn "$dev: nmcli yok; kalıcılık elle sağlanmalı."; return 0; fi
    u=$(nm_dev_con_uuid "$dev")
    if [[ -z $u ]]; then warn "$dev: etkin NetworkManager profili yok; ayar yeniden başlatmada kaybolur."; return 0; fi
    cur=$(nmcli -g ethtool.ring-rx,ethtool.ring-tx connection show uuid "$u" 2>/dev/null | paste -sd' ' - || true)
    if [[ $cur == "$rx $tx" ]]; then step_skip "$dev: profil zaten ring-rx=$rx ring-tx=$tx"; return 0; fi
    if run_cmd nmcli connection modify uuid "$u" ethtool.ring-rx "$rx" ethtool.ring-tx "$tx"; then
        if (( ! DRY_RUN )); then step_done "$dev: profil ($u) ring-rx=$rx ring-tx=$tx"; fi
    else
        warn "$dev: profil güncellenemedi (NetworkManager sürümü ethtool.ring-* desteklemiyor olabilir)."
    fi
    return 0
}

ring_apply_one() {
    local dev=$1 rx=$2 tx=$3
    local -a a=(ethtool -G "$dev" rx "$rx")
    if (( tx > 0 )); then a+=(tx "$tx"); fi
    run_cmd "${a[@]}" || return 1
    if (( ! DRY_RUN )); then
        if link_wait "$dev" 15; then step_done "$dev: rx=$rx tx=$tx uygulandı, bağlantı geri geldi"
        else warn "$dev: bağlantı 15 sn içinde geri gelmedi - denetleyin!"; fi
    fi
    ring_persist "$dev" "$rx" "$tx"
}

# --dev / --bond seçeneklerinden aygıt listesini ve etkin bond üyesini çıkarır.
# Sonuç: RING_DEVS (dizi), RING_ACTIVE.
ring_targets() {
    local devs=$1 bond=$2 f d
    RING_DEVS=(); RING_ACTIVE=""
    if [[ -n $devs ]]; then
        split_list "$devs"
        RING_DEVS=("${SPLIT[@]}")
        for d in "${RING_DEVS[@]}"; do valid_iface_name "$d" || die_usage "Geçersiz arayüz adı: $d"; done
        return 0
    fi
    bond=${bond:-bond0}
    valid_iface_name "$bond" || die_usage "Geçersiz bond adı: $bond"
    f="/proc/net/bonding/$bond"
    [[ -r $f ]] || die "$f okunamıyor (bond yok mu?); --dev ile açık liste verin."
    mapfile -t RING_DEVS < <(awk '/^Slave Interface:/{print $3}' "$f")
    RING_ACTIVE=$(awk -F': ' '/^Currently Active Slave:/{print $2}' "$f")
    (( ${#RING_DEVS[@]} )) || die "$bond içinde üye bulunamadı."
    log "Bond $bond - üyeler: ${RING_DEVS[*]}, etkin: ${RING_ACTIVE:-?}"
    return 0
}

cmd_ring() {
    local sub=${1:-show} devs="" bond="" target=max d r mrx mtx crx ctx hrx htx rc=0 prev=""
    if (( $# )); then shift; fi
    while (( $# )); do
        case "$1" in
            --dev|--arayuz)   optval "$@"; devs=$2; shift 2 ;;
            --bond)           optval "$@"; bond=$2; shift 2 ;;
            --target|--hedef) optval "$@"; target=${2,,}; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    case "$sub" in show|goster|set|ayarla|restore|geri) ;; *) die_usage "ring alt komutu: show | set | restore" ;; esac
    [[ $target == max || $target =~ ^[1-9][0-9]{0,5}$ ]] || die_usage "--target 'max' ya da pozitif bir sayı olmalı: $target"
    need_cmd ethtool

    if [[ $sub == restore || $sub == geri ]]; then
        [[ -r $RING_STATE_FILE ]] || die "Geri alınacak kayıt yok: $RING_STATE_FILE"
        require_root
        confirm "Kayıtlı önceki ring değerlerine dönülsün mü? (her NIC birkaç saniye bağlantı kaybeder)"
        while read -r d r crx; do
            [[ -n $d && $d != \#* ]] || continue
            if ! valid_iface_name "$d" || ! is_uint "$r" || ! is_uint "${crx:-}"; then warn "Bozuk satır atlandı: $d"; continue; fi
            log "Geri: $d rx=$r tx=$crx"
            ring_apply_one "$d" "$r" "$crx" || rc=1
        done <"$RING_STATE_FILE"
        return "$rc"
    fi

    ring_targets "$devs" "$bond"
    local -a order=() last=()
    local -A want_rx=() want_tx=()
    for d in "${RING_DEVS[@]}"; do
        if ! iface_exists "$d"; then warn "$d: arayüz yok, atlandı."; continue; fi
        if ! r=$(ring_read "$d"); then warn "$d: ring bilgisi okunamadı (sanal arayüz?), atlandı."; continue; fi
        read -r mrx mtx crx ctx <<<"$r"
        if [[ $target == max ]]; then hrx=$mrx; htx=$mtx
        else hrx=$(( target < mrx ? target : mrx )); htx=$(( target < mtx ? target : mtx )); fi
        printf '  %s  mevcut rx=%s tx=%s  donanım maks rx=%s tx=%s  hedef rx=%s tx=%s\n' \
            "$(pad "$d" 16)" "$crx" "$ctx" "$mrx" "$mtx" "$hrx" "$htx"
        [[ $sub == show || $sub == goster ]] && continue
        if (( crx == hrx && ctx == htx )) && (( ! FORCE )); then step_skip "$d: zaten hedefte"; continue; fi
        want_rx[$d]=$hrx; want_tx[$d]=$htx
        prev+="$d $crx $ctx"$'\n'
        if [[ $d == "$RING_ACTIVE" ]]; then last=("$d"); else order+=("$d"); fi
    done
    [[ $sub == show || $sub == goster ]] && return 0
    order+=("${last[@]}")
    if (( ${#order[@]} == 0 )); then step_skip "Tüm arayüzler hedefte; yapılacak iş yok"; return 0; fi

    require_root
    confirm "${#order[@]} arayüzde ring değiştirilecek; her NIC birkaç saniye bağlantı kaybeder (önce yedek üye, sonra etkin üye). Sürdürülsün mü?"
    if (( ! DRY_RUN )); then
        ensure_dir "$RING_STATE_DIR" 0755
        if [[ ! -e $RING_STATE_FILE ]] || (( FORCE )); then
            write_if_changed "$RING_STATE_FILE" 0644 root:root < <(
                printf '# net-config ring önceki değerler %s\n' "$(timestamp)"
                # Bu çalıştırmada olmayan arayüzlerin eski kayıtları korunur.
                if [[ -r $RING_STATE_FILE ]]; then
                    PREV="$prev" awk 'BEGIN { n = split(ENVIRON["PREV"], a, "\n"); for (i = 1; i <= n; i++) { split(a[i], b, " "); s[b[1]] = 1 } } !/^#/ && NF && !($1 in s)' "$RING_STATE_FILE"
                fi
                printf '%s' "$prev")
        else
            # Kaydı olan arayüzün ilk değeri korunur; kaydı olmayan yeni arayüzler eklenir.
            while read -r d crx ctx; do
                [[ -n $d ]] || continue
                if awk -v d="$d" '$1 == d { f = 1 } END { exit !f }' "$RING_STATE_FILE"; then
                    step_skip "$d için önceki değer kaydı zaten var ($RING_STATE_FILE; üzerine yazmak için --force)"
                else ensure_line "$RING_STATE_FILE" "$d $crx $ctx"; fi
            done <<<"$prev"
        fi
    fi
    for d in "${order[@]}"; do
        if [[ $d == "$RING_ACTIVE" ]]; then log "Uygulanıyor (ETKİN üye - bond şimdi yedeğe geçecek): $d"
        else log "Uygulanıyor: $d"; fi
        ring_apply_one "$d" "${want_rx[$d]}" "${want_tx[$d]}" || rc=1
    done
    if [[ -n $RING_ACTIVE && -r /proc/net/bonding/${bond:-bond0} ]]; then
        log "Bond etkin üyesi şimdi: $(awk -F': ' '/^Currently Active Slave:/{print $2}' "/proc/net/bonding/${bond:-bond0}")"
    fi
    (( rc == 0 )) || die "Bazı arayüzlerde ring ayarı başarısız oldu."
    return 0
}

#------------------------------------------------------------------------------
# rename: MAC adresine göre kalıcı arayüz adı (systemd .link)
#------------------------------------------------------------------------------
# Kartın donanımdaki kalıcı MAC adresi. Bond üyesinde görünen adres bond'un adresidir.
iface_perm_mac() {
    local m=""
    if have_cmd ethtool; then m=$(ethtool -P "$1" 2>/dev/null | awk '{ print tolower($NF) }') || m=""; fi
    if ! [[ $m =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ && $m != 00:00:00:00:00:00 ]]; then m=$(cat "/sys/class/net/$1/address" 2>/dev/null) || m=""; fi
    printf '%s' "${m,,}"
}

cmd_rename() {
    local dev="" mac="" name="" link u ifc=/etc/network/interfaces
    while (( $# )); do
        case "$1" in
            --dev|--arayuz) optval "$@"; dev=$2; shift 2 ;;
            --mac)          optval "$@"; mac=${2,,}; shift 2 ;;
            --name|--ad)    optval "$@"; name=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $name ]] || die_usage "--name zorunludur."
    valid_iface_name "$name" || die_usage "Geçersiz yeni ad: $name"
    [[ ! $name =~ ^(eth|wlan)[0-9]+$ ]] || die_usage "'$name' çekirdeğin kendi ad alanıyla çakışır (eth*/wlan*); başka bir ad seçin."
    if [[ -n $dev ]]; then
        valid_iface_name "$dev" || die_usage "Geçersiz arayüz adı: $dev"
        iface_exists "$dev" || die_usage "Arayüz yok: $dev"
        [[ -e /sys/class/net/$dev/device ]] || die_usage "$dev fiziksel bir ağ kartı değil (köprü, bond, VLAN ya da sanal arayüz)."
        if [[ -z $mac ]]; then mac=$(iface_perm_mac "$dev"); fi
    fi
    [[ $mac =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || die_usage "--mac ya da --dev ile geçerli bir MAC adresi gerekli."
    if [[ -z $dev ]]; then
        # Bond üyesi, köprü ve VLAN aynı MAC'i gösterir; yalnız fiziksel kartların kalıcı adresine bakılır.
        local -a found=()
        for u in /sys/class/net/*; do
            [[ -e $u/device ]] || continue
            if [[ $(iface_perm_mac "${u##*/}") == "$mac" ]]; then found+=("${u##*/}"); fi
        done
        (( ${#found[@]} <= 1 )) || die_usage "$mac adresini birden çok kart taşıyor: ${found[*]}. Hangisi olduğunu --dev ile verin."
        dev=${found[0]:-}
        [[ -n $dev ]] || warn "$mac adresli fiziksel kart şu anda yok; ayar yine de yazılacak."
    fi
    if [[ $dev == "$name" ]]; then step_skip "Arayüz zaten '$name' adını taşıyor"; fi
    if [[ -n $dev && $dev != "$name" ]] && iface_exists "$name"; then die_usage "'$name' adında başka bir arayüz zaten var."; fi

    require_root
    link="/etc/systemd/network/10-$name.link"
    log "MAC $mac -> $name${dev:+ (şu anki ad: $dev)}"
    if (( DRY_RUN )); then
        printf '[DENEME] %s yazılacak (uygulanmadı)\n' "$link"
    else
        ensure_dir /etc/systemd/network 0755
        write_if_changed "$link" 0644 root:root < <(printf '[Match]\nMACAddress=%s\n\n[Link]\nName=%s\nMACAddressPolicy=persistent\n' "$mac" "$name")
    fi
    # Aynı MAC için eski udev NAME kuralı varsa uyar (öncelik çakışması).
    if grep -qsi "$mac" /etc/udev/rules.d/70-persistent-net.rules; then
        warn "/etc/udev/rules.d/70-persistent-net.rules bu MAC için bir kural içeriyor; .link dosyasıyla çakışabilir, denetleyin."
    fi
    if [[ -n $dev && $dev != "$name" ]]; then
        # Debian/Proxmox ifupdown yapılandırması
        if [[ -f $ifc ]] && grep -qw -- "$dev" "$ifc"; then
            if (( DRY_RUN )); then
                printf '[DENEME] %s içinde %s -> %s (uygulanmadı)\n' "$ifc" "$dev" "$name"
            else
                write_if_changed "$ifc" 0644 root:root < <(sed "s/\\b${dev//./\\.}\\b/$name/g" "$ifc")
            fi
        fi
        # Arayüze adla bağlı NetworkManager profilleri
        if have_cmd nmcli; then
            while IFS=: read -r u ifn; do
                [[ $ifn == "$dev" ]] || continue
                run_cmd nmcli connection modify uuid "$u" connection.interface-name "$name"
            done < <(nmcli -t -f UUID connection show 2>/dev/null | while read -r u; do
                         printf '%s:%s\n' "$u" "$(nmcli -g connection.interface-name connection show uuid "$u" 2>/dev/null)"; done)
        fi
    fi
    log "Yeni ad bir sonraki açılışta (ya da sürücü yeniden yüklendiğinde) etkin olur."
    log "Arayüz initramfs içinde de kullanılıyorsa (ör. ağ üzerinden kök) initramfs'i yenileyin: dracut -f | update-initramfs -u"
    return 0
}

#------------------------------------------------------------------------------
# ovs: Open vSwitch köprü ve bağlantı noktaları
#------------------------------------------------------------------------------
cmd_ovs() {
    local sub=${1:-show} bridge="" all=0 b
    local -a brs=()
    if (( $# )); then shift; fi
    while (( $# )); do
        case "$1" in
            --bridge|--kopru) optval "$@"; bridge=$2; shift 2 ;;
            --all|--hepsi)    all=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    need_cmd_ro ovs-vsctl
    if ! ovs-vsctl --timeout=5 show >/dev/null 2>&1; then
        die "Open vSwitch veritabanına bağlanılamadı (openvswitch/ovsdb-server çalışıyor mu?)."
    fi
    case "$sub" in
        show|goster)
            mapfile -t brs < <(ovs-vsctl list-br)
            if (( ${#brs[@]} == 0 )); then log "Open vSwitch köprüsü yok."; return 0; fi
            for b in "${brs[@]}"; do
                printf '%s\n' "$b"
                ovs-vsctl list-ports "$b" | sed 's/^/    port: /'
            done
            ;;
        delete|del|sil)
            if [[ -n $bridge && $all -eq 1 ]] || [[ -z $bridge && $all -eq 0 ]]; then
                die_usage "ovs delete: --bridge AD ya da --all seçeneklerinden yalnız biri gerekli."
            fi
            if (( all )); then mapfile -t brs < <(ovs-vsctl list-br)
            else valid_iface_name "$bridge" || die_usage "Geçersiz köprü adı: $bridge"; brs=("$bridge"); fi
            if (( all )) && (( ${#brs[@]} == 0 )); then step_skip "Silinecek OVS köprüsü yok"; return 0; fi
            if (( ! all )) && ! ovs-vsctl br-exists "$bridge"; then step_skip "OVS köprüsü zaten yok: $bridge"; return 0; fi
            require_root
            confirm "Silinecek OVS köprüleri (tüm bağlantı noktalarıyla): ${brs[*]}. Sürdürülsün mü?"
            for b in "${brs[@]}"; do
                if run_cmd ovs-vsctl --if-exists del-br "$b" && (( ! DRY_RUN )); then step_done "OVS köprüsü silindi: $b"; fi
            done
            ;;
        *) die_usage "ovs alt komutu: show | delete" ;;
    esac
    return 0
}

#------------------------------------------------------------------------------
# wifi: kablosuz durum, tarama ve parolası komut satırına düşmeyen bağlantı
#------------------------------------------------------------------------------
# NetworkManager profil dosyasında ters bölü kaçış işaretidir ve baştaki boşluk atılır.
keyfile_escape() {
    local s=${1//\\/\\\\}
    if [[ $s == ' '* ]]; then s="\\s${s:1}"; fi
    printf '%s' "$s"
}

readonly WIFI_YEDEK_DIR=/var/backups/net-config
cmd_wifi() {
    local sub=${1:-status} ssid="" pwfile="" ifname="" open=0 state psk="" f u id
    if (( $# )); then shift; fi
    while (( $# )); do
        case "$1" in
            --ssid)              optval "$@"; ssid=$2; shift 2 ;;
            --password-file)     optval "$@"; pwfile=$2; shift 2 ;;
            --ifname|--arayuz)   optval "$@"; ifname=$2; shift 2 ;;
            --open|--acik)       open=1; shift ;;
            *) if [[ $sub == radio && ( $1 == on || $1 == off ) ]]; then state=$1; shift
               else die_usage "Bilinmeyen seçenek: $1"; fi ;;
        esac
    done
    need_cmd_ro nmcli
    case "$sub" in
        status|durum) nmcli radio wifi; nmcli -f DEVICE,TYPE,STATE,CONNECTION device status ;;
        list|liste)
            if [[ -n $ifname ]]; then nmcli device wifi list ifname "$ifname"; else nmcli device wifi list; fi ;;
        radio)
            [[ ${state:-} == on || ${state:-} == off ]] || die_usage "wifi radio on | off"
            if [[ $(nmcli radio wifi) == "${state/on/enabled}" || $(nmcli radio wifi) == "${state/off/disabled}" ]]; then
                step_skip "Wi-Fi radyosu zaten $state"; return 0
            fi
            run_cmd nmcli radio wifi "$state"
            ;;
        connect|baglan)
            if ! { [[ -n $ssid && $(printf '%s' "$ssid" | wc -c) -le 32 && $ssid != *[$'\n\\;']* ]]; }; then die_usage "--ssid gerekli (en çok 32 bayt; satır sonu, '\\' ve ';' içeremez)."; fi
            if [[ -n $ifname ]]; then valid_iface_name "$ifname" || die_usage "Geçersiz arayüz adı: $ifname"; fi
            id="wifi-${ssid//[^A-Za-z0-9_.-]/_}"
            f="/etc/NetworkManager/system-connections/$id.nmconnection"
            if nmcli -t -f NAME,TYPE connection show --active | grep -Fx "$id:802-11-wireless" >/dev/null && (( ! FORCE )); then
                step_skip "'$ssid' ağına zaten bağlı ($id)"; return 0
            fi
            if (( ! open )); then
                read_secret psk "Wi-Fi parolası ($ssid): " "$pwfile"
                if ! { [[ ${#psk} -ge 8 && ${#psk} -le 63 || $psk =~ ^[0-9A-Fa-f]{64}$ ]]; }; then die_usage "WPA parolası 8-63 karakter (ya da 64 onaltılık) olmalı."; fi
                [[ $psk != *$'\n'* ]] || die_usage "Parola satır sonu içeremez."
            fi
            require_root
            # Var olan profilin UUID'si korunur; böylece yeniden çalıştırma aynı profili günceller.
            u=$(sed -n 's/^uuid=//p' "$f" 2>/dev/null | head -1 || true)
            [[ -n $u ]] || u=$(cat /proc/sys/kernel/random/uuid)
            if (( DRY_RUN )); then
                printf '[DENEME] %s yazılacak (0600), nmcli connection load/up uuid %s (uygulanmadı)\n' "$f" "$u"
                return 0
            fi
            local tmp changed=0
            mktemp_tracked tmp
            {
                printf '[connection]\nid=%s\nuuid=%s\ntype=wifi\n' "$id" "$u"
                if [[ -n $ifname ]]; then printf 'interface-name=%s\n' "$ifname"; fi
                printf '\n[wifi]\nmode=infrastructure\nssid=%s\n' "$(keyfile_escape "$ssid")"
                if (( ! open )); then printf '\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=%s\n' "$(keyfile_escape "$psk")"; fi
                printf '\n[ipv4]\nmethod=auto\n\n[ipv6]\nmethod=auto\n'
            } >"$tmp"
            psk=""
            # Yedek bu dizine BIRAKILMAZ: NetworkManager onu ikinci bir profil
            # olarak yükleyebilir ve eski parolayı açıkta tutar.
            if [[ -f $f ]] && cmp -s "$tmp" "$f" && [[ $(stat -c '%a %U' "$f") == "600 root" ]] && (( ! FORCE )); then
                step_skip "$f zaten güncel"
            else
                if [[ -f $f ]] && ! cmp -s "$tmp" "$f"; then
                    local yedek
                    yedek="$WIFI_YEDEK_DIR/$id.nmconnection.yedek-$(timestamp)"
                    install -d -m 0700 -o root -g root "$WIFI_YEDEK_DIR" || die "Yedek dizini oluşturulamadı: $WIFI_YEDEK_DIR"
                    install -m 0600 -o root -g root -- "$f" "$yedek" || die "Yedek alınamadı; profil değiştirilmedi: $f"
                    log "Eski profil yedeklendi (parola içerir, yalnız root okur): $yedek"
                fi
                install -m 0600 -o root -g root "$tmp" "$f"
                step_done "$f yazıldı"
                changed=1
            fi
            if (( changed )); then run_cmd nmcli connection load "$f"; fi
            run_cmd nmcli connection up uuid "$u"
            step_done "'$ssid' ağına bağlanıldı ($id)"
            ;;
        disconnect|kes)
            [[ -n $ssid ]] || die_usage "--ssid gerekli."
            id="wifi-${ssid//[^A-Za-z0-9_.-]/_}"
            if ! nmcli -t -f NAME connection show --active | grep -Fx "$id" >/dev/null; then step_skip "'$id' zaten etkin değil"; return 0; fi
            require_root
            run_cmd nmcli connection down id "$id"
            ;;
        *) die_usage "wifi alt komutu: status | list | radio on|off | connect | disconnect" ;;
    esac
    return 0
}

#------------------------------------------------------------------------------
# usage
#------------------------------------------------------------------------------


#------------------------------------------------------------------------------
# main
#------------------------------------------------------------------------------

dispatch() {
    local cmd=$1; shift
    case "$cmd" in
        show|goster)                   cmd_show "$@" ;;
        bond)                          cmd_bond "$@" ;;
        bridge|kopru)                  cmd_bridge "$@" ;;
        offload|bosaltma)              cmd_offload "$@" ;;
        link|baglanti)                 cmd_link "$@" ;;
        ipv6)                          cmd_ipv6 "$@" ;;
        flush|temizle)                 cmd_flush "$@" ;;
        ring)                          cmd_ring "$@" ;;
        rename|adlandir)               cmd_rename "$@" ;;
        ovs)                           cmd_ovs "$@" ;;
        wifi|kablosuz)                 cmd_wifi "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
