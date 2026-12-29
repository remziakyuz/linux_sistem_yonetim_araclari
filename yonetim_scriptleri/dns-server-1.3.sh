#!/usr/bin/env bash
#==============================================================================
#  İsim          : dns-server-1.3.sh
#  Açıklama      : BIND DNS sunucusunu bildirimsel bir yapılandırma dosyasından
#                  kurar ve yönetir. named.conf'u, alan adı için ileri bölgeyi
#                  ve verilen her ağ (/8-/24) için geri bölgeleri üretir; A
#                  kayıtlarından PTR kayıtlarını doğru oktet düzeyinde türetir;
#                  master (isteğe bağlı ikincil sunuculara aktarım/bildirim) ya
#                  da slave rolünde çalışır. Dosyaları yazmadan önce named-
#                  checkconf/named-checkzone ile doğrular, seri numarasını
#                  yalnızca içerik değişince artırır, değişiklik yoksa named'i
#                  yeniden yüklemez; güvenlik duvarı ve SELinux ayarlarını
#                  denetleyerek yapar. Kayıt ekler/siler, tüm kayıtları dig ile
#                  sınar ve bölgeyi DNSSEC (NSEC3) ile imzalar.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2018-04-23
#  Güncelleme    : 2026-12-25
#  Sürüm         : 1.3
#  Gereksinimler : bash >= 4.4, bind, bind-utils (named-checkconf, named-
#                  checkzone, dig, rndc); isteğe bağlı: firewalld
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : dns-server-1.3.sh <komut> [seçenekler]
#                  Yardım: dns-server-1.3.sh help
#
#  Yerine geçtiği scriptler:
#    dns-server-1.1.sh, dns-server-1.2.sh (önceki sürüm),
#    configure-dns.sh, dnshelper-masterwithslave.sh, dnshelper-slave.sh,
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="1.3"
readonly SCRIPT_FIRST_DATE="2018-04-23"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='BIND DNS sunucusu: yapılandırma dosyasından named.conf, ileri ve geri bölgeler (master/slave), kayıt yönetimi, dig testleri ve DNSSEC imzalama'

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
# dns-server - BIND yetkili/önbellekli DNS sunucusu kurulumu ve DNSSEC
#==============================================================================
readonly NAMED_CONF="/etc/named.conf"
readonly ZONE_DIR="/var/named"

# Yapılandırma (dosyadan okunur; kaynak olarak çalıştırılmaz)
C_DOMAIN="" C_NETWORKS="" C_NS_HOSTNAME="" C_NS_IP="" C_SOA_ADMIN="" C_FORWARDERS=""
C_ROLE="master" C_MASTERS="" C_SLAVES="" C_RECORDS_FILE="" C_TTL=86400 C_REFRESH=3600
C_RETRY=900 C_EXPIRE=604800 C_MINIMUM=86400 C_DNSSEC_VALIDATION="auto" C_LISTEN_V6="none"
CONF_PATH=""
declare -a A_NAMES=() A_IPS=() REV_ZONES=()

readonly CONF_KEYS="DOMAIN NETWORKS NS_HOSTNAME NS_IP SOA_ADMIN FORWARDERS ROLE MASTERS SLAVES RECORDS_FILE TTL REFRESH RETRY EXPIRE MINIMUM DNSSEC_VALIDATION LISTEN_V6"

#------------------------------------------------------------------------------
# Yapılandırma okuma ve doğrulama
#------------------------------------------------------------------------------
ip_list_ok() {
    local x
    for x in ${1//[,;]/ }; do is_ipv4 "$x" || return 1; done
    return 0
}

load_conf() {
    local f=$1 line k v
    if ! { [[ -f $f && -r $f ]]; }; then die_usage "Yapılandırma dosyası okunamıyor: $f"; fi
    CONF_PATH=$(readlink -f -- "$f")
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%%#*}
        [[ $line =~ ^[[:space:]]*([A-Z0-9_]+)[[:space:]]*=[[:space:]]*(.*)$ ]] || continue
        k=${BASH_REMATCH[1]} v=${BASH_REMATCH[2]}
        v=${v%"${v##*[![:space:]]}"}; v=${v#\"}; v=${v%\"}
        [[ " $CONF_KEYS " == *" $k "* ]] || { warn "$f: bilinmeyen anahtar atlandı: $k"; continue; }
        [[ $v =~ ^[A-Za-z0-9_.:/,\ @-]*$ ]] || die_usage "$f: güvensiz değer ($k)."
        printf -v "C_$k" '%s' "$v"
    done <"$f"
    if ! { [[ -n $C_DOMAIN ]] && is_hostname "$C_DOMAIN"; }; then die_usage "DOMAIN geçersiz ya da eksik."; fi
    [[ $C_ROLE =~ ^(master|slave)$ ]] || die_usage "ROLE master | slave olmalı."
    if ! { [[ -n $C_NS_HOSTNAME && $C_NS_HOSTNAME =~ ^[A-Za-z0-9-]+$ ]]; }; then die_usage "NS_HOSTNAME kısa ad olmalı (alan adı otomatik eklenir)."; fi
    is_ipv4 "$C_NS_IP" || die_usage "NS_IP geçersiz."
    C_SOA_ADMIN=${C_SOA_ADMIN:-hostmaster.$C_DOMAIN}
    C_SOA_ADMIN=${C_SOA_ADMIN/@/.}
    is_hostname "$C_SOA_ADMIN" || die_usage "SOA_ADMIN geçersiz."
    [[ -z $C_FORWARDERS ]] || ip_list_ok "$C_FORWARDERS" || die_usage "FORWARDERS IPv4 listesi olmalı."
    [[ -z $C_SLAVES ]] || ip_list_ok "$C_SLAVES" || die_usage "SLAVES IPv4 listesi olmalı."
    if [[ $C_ROLE == slave ]] && { [[ -z $C_MASTERS ]] || ! ip_list_ok "$C_MASTERS"; }; then die_usage "slave rolünde MASTERS (IPv4 listesi) zorunlu."; fi
    for k in TTL REFRESH RETRY EXPIRE MINIMUM; do v="C_$k"; is_uint "${!v}" || die_usage "$k sayısal olmalı."; done
    [[ $C_DNSSEC_VALIDATION =~ ^(auto|yes|no)$ ]] || die_usage "DNSSEC_VALIDATION auto | yes | no"
    [[ $C_LISTEN_V6 =~ ^(none|any)$ ]] || die_usage "LISTEN_V6 none | any"
    [[ -n $C_NETWORKS ]] || die_usage "NETWORKS (CIDR listesi) zorunlu."
    REV_ZONES=()
    for v in ${C_NETWORKS//,/ }; do
        is_cidr "$v" || die_usage "Geçersiz CIDR: $v"
        if ! { (( ${v#*/} >= 8 && ${v#*/} <= 24 )); }; then die_usage "Desteklenen önek /8 - /24: $v"; fi
        [[ $(cidr_base "$v") == "${v%/*}" ]] || die_usage "Ağ adresi öneke uymuyor: $v (doğrusu: $(cidr_base "$v")/${v#*/})"
        mapfile -t -O "${#REV_ZONES[@]}" REV_ZONES < <(cidr_rev_zones "$v")
    done
    if [[ $C_ROLE == master ]]; then load_records; fi
    return 0
}

load_records() {
    local f=$C_RECORDS_FILE line n ip no=0 i
    A_NAMES=() A_IPS=()
    [[ -n $f ]] || die_usage "master rolünde RECORDS_FILE zorunlu (satır başına 'ad IP')."
    [[ $f == /* ]] || f="$(dirname -- "$CONF_PATH")/$f"
    C_RECORDS_FILE=$f
    [[ -f $f ]] || die_usage "Kayıt dosyası yok: $f"
    while IFS= read -r line || [[ -n $line ]]; do
        no=$(( no + 1 ))
        line=${line%%#*}
        read -r n ip _ <<<"$line"
        [[ -n ${n:-} ]] || continue
        [[ $n =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,62})$ ]] || die_usage "$f:$no geçersiz ad: $n (kısa ad olmalı)"
        is_ipv4 "${ip:-}" || die_usage "$f:$no geçersiz IP: ${ip:-<yok>}"
        for i in "${!A_NAMES[@]}"; do
            if [[ ${A_NAMES[i],,} == "${n,,}" && ${A_IPS[i]} == "$ip" ]]; then die_usage "$f:$no yinelenen kayıt: $n $ip"; fi
        done
        A_NAMES+=("$n") A_IPS+=("$ip")
    done <"$f"
    (( ${#A_NAMES[@]} )) || die_usage "Kayıt dosyası boş: $f"
    local found=0
    for i in "${!A_NAMES[@]}"; do if [[ ${A_NAMES[i]} == "$C_NS_HOSTNAME" && ${A_IPS[i]} == "$C_NS_IP" ]]; then found=1; fi; done
    if (( ! found )); then A_NAMES+=("$C_NS_HOSTNAME") A_IPS+=("$C_NS_IP"); fi
    return 0
}

cidr_base() {  # CIDR -> ağ adresi
    local p=${1#*/} a b c d n
    IFS=. read -r a b c d <<<"${1%/*}"
    n=$(( ((10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d) & (0xffffffff << (32 - p)) & 0xffffffff ))
    printf '%s.%s.%s.%s' $(( n >> 24 )) $(( (n >> 16) & 255 )) $(( (n >> 8) & 255 )) $(( n & 255 ))
}

# IP adresi, NETWORKS ile oluşan ters bölgelerden birinde mi?
ptr_bolgesi_var() {
    local a b c z
    IFS=. read -r a b c _ <<<"$1"
    for z in "${REV_ZONES[@]}"; do
        case "${z%% *}" in "$a.in-addr.arpa"|"$b.$a.in-addr.arpa"|"$c.$b.$a.in-addr.arpa") return 0 ;; esac
    done
    return 1
}

warn_ptr() {
    local i
    for i in "${!A_IPS[@]}"; do
        ptr_bolgesi_var "${A_IPS[i]}" || warn "${A_NAMES[i]} (${A_IPS[i]}) NETWORKS dışında: A kaydı yazılır, ters (PTR) kaydı yazılmaz."
    done
}

# CIDR'ın kapsadığı reverse bölgeler: "bölge-adı dosya düzey" (düzey: 1, 2, 3 oktet)
cidr_rev_zones() {
    local net=${1%/*} p=${1#*/} o1 o2 o3 i
    IFS=. read -r o1 o2 o3 _ <<<"$net"
    if (( p <= 8 )); then printf '%s.in-addr.arpa db.%s 1\n' "$o1" "$o1"
    elif (( p <= 16 )); then for (( i = 0; i < 1 << (16 - p); i++ )); do printf '%s.%s.in-addr.arpa db.%s.%s 2\n' "$(( o2 + i ))" "$o1" "$(( o2 + i ))" "$o1"; done
    else for (( i = 0; i < 1 << (24 - p); i++ )); do printf '%s.%s.%s.in-addr.arpa db.%s.%s.%s 3\n' "$(( o3 + i ))" "$o2" "$o1" "$(( o3 + i ))" "$o2" "$o1"; done; fi
}

#------------------------------------------------------------------------------
# Üretim
#------------------------------------------------------------------------------
semi_list() { local x out=""; for x in ${1//[,;]/ }; do out+="$x; "; done; printf '%s' "$out"; }

gen_named_conf() {
    local z name file lvl nets=""
    local v
    for v in ${C_NETWORKS//,/ }; do nets+="$v; "; done
    cat <<EOF
// dns-server tarafından yönetilir; elle düzenlemeyin.
// Alan adı: $C_DOMAIN   Ağlar: $C_NETWORKS   Rol: $C_ROLE
options {
    listen-on port 53 { any; };
    listen-on-v6 port 53 { $C_LISTEN_V6; };
    directory "$ZONE_DIR";
    dump-file "$ZONE_DIR/data/cache_dump.db";
    statistics-file "$ZONE_DIR/data/named_stats.txt";
    memstatistics-file "$ZONE_DIR/data/named_mem_stats.txt";
    secroots-file "$ZONE_DIR/data/named.secroots";
    recursing-file "$ZONE_DIR/data/named.recursing";
    allow-query { any; };
    allow-recursion { ${nets}127.0.0.1; ::1; };
    recursion yes;
EOF
    if [[ -n $C_FORWARDERS ]]; then printf '    forwarders { %s};\n    forward only;\n' "$(semi_list "$C_FORWARDERS")"; fi
    if [[ $C_ROLE == master && -n $C_SLAVES ]]; then
        printf '    allow-transfer { %s};\n    also-notify { %s};\n    notify yes;\n' "$(semi_list "$C_SLAVES")" "$(semi_list "$C_SLAVES")"
    else
        printf '    allow-transfer { none; };\n'
    fi
    cat <<EOF
    dnssec-validation $C_DNSSEC_VALIDATION;
    managed-keys-directory "$ZONE_DIR/dynamic";
    pid-file "/run/named/named.pid";
    session-keyfile "/run/named/session.key";
};

logging {
    channel default_log {
        file "$ZONE_DIR/log/named.log" versions 5 size 20m;
        severity dynamic;
        print-time yes;
        print-severity yes;
        print-category yes;
    };
    category default { default_log; };
    category queries { default_log; };
};

zone "." IN { type hint; file "named.ca"; };

EOF
    zone_block "$C_DOMAIN" "db.$C_DOMAIN"
    for z in "${REV_ZONES[@]}"; do
        read -r name file lvl <<<"$z"
        zone_block "$name" "$file"
    done
    printf 'include "/etc/named.rfc1912.zones";\ninclude "/etc/named.root.key";\n'
}

zone_block() {
    local name=$1 file=$2
    if [[ $C_ROLE == slave ]]; then
        printf 'zone "%s" IN {\n    type slave;\n    file "slaves/%s";\n    masters { %s};\n};\n\n' "$name" "$file" "$(semi_list "$C_MASTERS")"
    else
        # İmzalanmış bölge varsa o sunulur; imzasız dosya DNSSEC doğrulamasını bozar.
        if [[ -f $ZONE_DIR/$file.signed ]]; then file=$file.signed; fi
        printf 'zone "%s" IN {\n    type master;\n    file "%s";\n    allow-update { none; };\n};\n\n' "$name" "$file"
    fi
}

soa() {
    # shellcheck disable=SC2016  # $TTL bölge dosyası yönergesidir
    printf '$TTL %s\n@   IN  SOA  %s.%s. %s. (\n        %s ; Serial\n        %s ; Refresh\n        %s ; Retry\n        %s ; Expire\n        %s ) ; Minimum\n@   IN  NS   %s.%s.\n' \
        "$C_TTL" "$C_NS_HOSTNAME" "$C_DOMAIN" "$C_SOA_ADMIN" "$1" "$C_REFRESH" "$C_RETRY" "$C_EXPIRE" "$C_MINIMUM" "$C_NS_HOSTNAME" "$C_DOMAIN"
}

gen_forward() {
    local serial=$1 i
    # shellcheck disable=SC2016  # $ORIGIN bölge dosyası yönergesidir
    printf '; dns-server tarafından yönetilir - %s\n$ORIGIN %s.\n' "$C_DOMAIN" "$C_DOMAIN"
    soa "$serial"
    for i in "${!A_NAMES[@]}"; do printf '%s IN  A  %s\n' "$(pad "${A_NAMES[i]}" 24)" "${A_IPS[i]}"; done
}

gen_reverse() {
    local zone=$1 lvl=$2 serial=$3 i o1 o2 o3 o4 key rname
    # shellcheck disable=SC2016  # $ORIGIN bölge dosyası yönergesidir
    printf '; dns-server tarafından yönetilir - %s\n$ORIGIN %s.\n' "$zone" "$zone"
    soa "$serial"
    for i in "${!A_NAMES[@]}"; do
        IFS=. read -r o1 o2 o3 o4 <<<"${A_IPS[i]}"
        case "$lvl" in
            1) key="$o1.in-addr.arpa" rname="$o4.$o3.$o2" ;;
            2) key="$o2.$o1.in-addr.arpa" rname="$o4.$o3" ;;
            *) key="$o3.$o2.$o1.in-addr.arpa" rname="$o4" ;;
        esac
        [[ $key == "$zone" ]] || continue
        printf '%s IN  PTR  %s.%s.\n' "$(pad "$rname" 16)" "${A_NAMES[i]}" "$C_DOMAIN"
    done
}

zone_serial() { [[ -f $1 ]] || return 0; awk '/; Serial/ { print $1; exit }' "$1"; }

# Bölgeyi geçici dosyada üretip denetler; hiçbir dosyaya yazmaz.
check_zone() {
    local zone=$1 t
    shift
    mktemp_tracked t
    "$@" 1 >"$t"
    if have_cmd named-checkzone && ! named-checkzone -q "$zone" "$t"; then
        named-checkzone "$zone" "$t" >&2 || true
        die "Üretilen bölge geçersiz: $zone (hiçbir dosya değiştirilmedi)."
    fi
}

# write_zone BÖLGE DOSYA ÜRETİCİ... - içerik değişmediyse seri artmaz, dosyaya dokunulmaz.
ZONES_CHANGED=0
write_zone() {
    local zone=$1 file=$2 cur new today tmp
    shift 2
    cur=$(zone_serial "$file")
    is_uint "${cur:-}" || cur=0
    mktemp_tracked tmp
    "$@" "$cur" >"$tmp"
    if [[ -f $file ]] && cmp -s "$tmp" "$file" && (( ! FORCE )); then step_skip "$file güncel (seri $cur)"; return 0; fi
    today=$(date +%Y%m%d)01
    new=$(( cur + 1 )); (( new >= today )) || new=$today
    "$@" "$new" >"$tmp"
    if have_cmd named-checkzone && ! named-checkzone -q "$zone" "$tmp"; then
        named-checkzone "$zone" "$tmp" >&2 || true
        die "Üretilen bölge geçersiz: $zone (dosyaya yazılmadı)."
    fi
    CHANGED=0
    write_if_changed "$file" 0640 root:named <"$tmp"
    if (( CHANGED )); then
        ZONES_CHANGED=1
        log "$zone seri: $cur -> $new"
        if [[ -f $file.signed ]]; then
            need_cmd dnssec-signzone
            sign_zone "$zone" "$(dirname -- "$file")" "$(basename -- "$file")"
        fi
    fi
}

# Bölgeyi dizindeki anahtarlarla imzalar; sunulan seri her imzada büyür.
sign_zone() {  # bölge dizin dosya
    local zone=$1 dir=$2 file=$3 salt old cur
    salt=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
    # -N increment, imzasız dosyanın serisine 1 ekler. Bölge değişmeden yeniden imzalanırsa
    # sonuç eskisiyle aynı kalır ve ikincil sunucular yeni imzaları almaz; seri önce eşitlenir.
    old=$(named-checkzone "$zone" "$dir/$file.signed" 2>/dev/null | sed -n 's/.*loaded serial \([0-9]*\).*/\1/p') || old=""
    cur=$(named-checkzone "$zone" "$dir/$file" 2>/dev/null | sed -n 's/.*loaded serial \([0-9]*\).*/\1/p') || cur=""
    if is_uint "${old:-x}" && is_uint "${cur:-x}" && (( cur < old )); then
        if grep -q "^ *$cur ; Serial" "$dir/$file"; then run sed -i "s/^\\( *\\)$cur ; Serial/\\1$old ; Serial/" "$dir/$file"
        else warn "$dir/$file içindeki seri ($cur), imzalı dosyadakinden ($old) küçük; SOA serisini $old yapıp yeniden imzalayın."; fi
    fi
    run bash -c "cd $(printf '%q' "$dir") && dnssec-signzone -S -K . -A -3 $salt -N increment -o $(printf '%q' "$zone") -t $(printf '%q' "$file")" || die "$zone imzalanamadı."
    step_done "$zone imzalandı: $dir/$file.signed"
}

#------------------------------------------------------------------------------
# Komutlar
#------------------------------------------------------------------------------
parse_conf_opt() {
    local conf=""
    while (( $# )); do
        case "$1" in
            -c|--config) optval "$@"; conf=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $conf ]] || die_usage "--config DOSYA zorunlu (örnek için: $SCRIPT_NAME init-config DOSYA)."
    load_conf "$conf"
}

cmd_init_config() {
    local f=${1:-}
    [[ -n $f && $f != -* ]] || die_usage "init-config DOSYA"
    (( $# == 1 )) || die_usage "init-config tek bir dosya adı alır."
    if [[ -e $f ]] && (( ! FORCE )); then step_skip "$f zaten var (üzerine yazmak için --force)"; return 0; fi
    backup_file "$f"
    if (( DRY_RUN )); then step_done "$f yazılacak"; return 0; fi
    cat >"$f" <<'EOF'
# dns-server yapılandırması (ANAHTAR=değer; kaynak olarak çalıştırılmaz)
DOMAIN=ornek.local
# Birden çok ağ virgülle; her /8-/24 önek için reverse bölgeler otomatik üretilir
NETWORKS=10.10.0.0/23
NS_HOSTNAME=ns1
NS_IP=10.10.0.5
SOA_ADMIN=hostmaster.ornek.local
FORWARDERS=1.1.1.1,9.9.9.9
# master | slave
ROLE=master
# slave rolünde birincil sunucular; master rolünde bölge aktarımı yapılacak ikincil sunucular
MASTERS=
SLAVES=
# Satır başına "kısa_ad IP" (göreli yol yapılandırma dosyasının dizinine göredir)
RECORDS_FILE=kayitlar.txt
TTL=86400
REFRESH=3600
RETRY=900
EXPIRE=604800
MINIMUM=86400
DNSSEC_VALIDATION=auto
LISTEN_V6=none
EOF
    step_done "Örnek yapılandırma yazıldı: $f"
    local kayit
    kayit="$(dirname -- "$f")/kayitlar.txt"
    if [[ -e $kayit ]]; then step_skip "$kayit zaten var"; return 0; fi
    printf '# Satır başına: kısa_ad IP\nns1 10.10.0.5\nweb1 10.10.0.21\n' >"$kayit"
    step_done "Örnek kayıt dosyası yazıldı: $kayit"
}

cmd_plan() {
    local z name file lvl
    parse_conf_opt "$@"
    section "named.conf"
    gen_named_conf
    if [[ $C_ROLE == master ]]; then
        warn_ptr
        section "db.$C_DOMAIN"
        gen_forward "<seri>"
        for z in "${REV_ZONES[@]}"; do read -r name file lvl <<<"$z"; section "$file ($name)"; gen_reverse "$name" "$lvl" "<seri>"; done
    fi
}

cmd_apply() {
    local z name file lvl tmp conf_changed=0
    parse_conf_opt "$@"
    require_root "apply"
    have_cmd dnf || have_cmd yum || die "dns-server apply yalnız RHEL ailesinde çalışır (paket adları ve dizinler farklıdır)."
    ensure_pkgs bind bind-utils
    need_cmd named-checkconf
    ensure_dir "$ZONE_DIR/log" 0750 named:named
    if [[ $C_ROLE == slave ]]; then ensure_dir "$ZONE_DIR/slaves" 0770 named:named; fi
    mktemp_tracked tmp
    gen_named_conf >"$tmp"
    if (( ! DRY_RUN )) && have_cmd named-checkconf && ! named-checkconf "$tmp"; then die "Üretilen named.conf geçersiz; yazılmadı."; fi
    if [[ $C_ROLE == master ]]; then
        warn_ptr
        check_zone "$C_DOMAIN" gen_forward
        for z in "${REV_ZONES[@]}"; do read -r name file lvl <<<"$z"; check_zone "$name" gen_reverse "$name" "$lvl"; done
    fi
    # Başka bir araçla ya da elle hazırlanmış named.conf sorulmadan değiştirilmez.
    if [[ -s $NAMED_CONF ]] && ! grep -qF 'dns-server tarafından yönetilir' "$NAMED_CONF" && ! cmp -s "$tmp" "$NAMED_CONF" \
        && rpm -V bind 2>/dev/null | grep -qF " $NAMED_CONF"; then
        warn "$NAMED_CONF bu araçla yazılmamış ve paketle gelen dosyadan farklı; içindeki bölgeler ve ayarlar yeni dosyada OLMAYACAK (yedeği alınır)."
        confirm "$NAMED_CONF yenisiyle değiştirilsin mi?"
    fi
    CHANGED=0
    write_if_changed "$NAMED_CONF" 0640 root:named <"$tmp"
    conf_changed=$CHANGED
    if [[ $C_ROLE == master ]]; then
        write_zone "$C_DOMAIN" "$ZONE_DIR/db.$C_DOMAIN" gen_forward
        for z in "${REV_ZONES[@]}"; do
            read -r name file lvl <<<"$z"
            write_zone "$name" "$ZONE_DIR/$file" gen_reverse "$name" "$lvl"
        done
    fi
    fw_open dns "" service=dns
    if have_cmd getenforce && [[ $(getenforce) == Enforcing && $C_ROLE == slave ]]; then
        if [[ $(getsebool named_write_master_zones 2>/dev/null) == *"--> on" ]]; then step_skip "SELinux named_write_master_zones zaten açık"
        else run setsebool -P named_write_master_zones 1; step_done "SELinux named_write_master_zones açıldı"; fi
    fi
    if systemctl is-active -q named 2>/dev/null; then
        if (( conf_changed || ZONES_CHANGED || FORCE )); then run rndc reload >/dev/null || run systemctl reload named; step_done "named yeniden yüklendi"
        else step_skip "Yapılandırma değişmedi; named yeniden yüklenmedi"; fi
        run systemctl enable named >/dev/null 2>&1
    else
        svc_enable_now named
    fi
    log "Doğrulamak için: $SCRIPT_NAME test --config $CONF_PATH"
}

cmd_test() {
    local server="127.0.0.1" conf="" i o1 o2 o3 o4 got pass=0 fail=0
    while (( $# )); do
        case "$1" in
            -c|--config) optval "$@"; conf=$2; shift 2 ;;
            --server)    optval "$@"; server=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $conf ]] || die_usage "--config zorunlu."
    is_host "$server" || die_usage "Geçersiz --server."
    load_conf "$conf"
    need_cmd_ro dig
    [[ $C_ROLE == master ]] || load_records
    check() {
        # Yanıtlar bire bir karşılaştırılır: 10.0.0.1 beklenirken 10.0.0.10 kabul edilmez.
        local y hit=0
        for y in $2; do y=${y%.}; if [[ ${y,,} == "${3,,}" ]]; then hit=1; fi; done
        if (( hit )); then printf '  %s[TAMAM]%s %s -> %s\n' "$C_GRN" "$C_RESET" "$1" "$2"; pass=$(( pass + 1 ))
        else printf '  %s[HATA ]%s %s -> %s (beklenen: %s)\n' "$C_RED" "$C_RESET" "$1" "${2:-yanıt yok}" "$3"; fail=$(( fail + 1 )); fi
    }
    # Sunucu yanıt vermezse dig hata yazısını yanıt gibi basar ve hata kodu döner; o durumda yanıt boş sayılır.
    sor() { { dig @"$server" +short +time=2 +tries=1 "$@" 2>/dev/null || true; } | grep -v '^;' | tr '\n' ' ' || true; }
    for i in "${!A_NAMES[@]}"; do
        got=$(sor "${A_NAMES[i]}.$C_DOMAIN" A)
        check "${A_NAMES[i]}.$C_DOMAIN A" "$got" "${A_IPS[i]}"
        if ! ptr_bolgesi_var "${A_IPS[i]}"; then log "${A_IPS[i]} NETWORKS dışında; PTR denetlenmedi"; continue; fi
        got=$(sor -x "${A_IPS[i]}")
        check "${A_IPS[i]} PTR" "$got" "${A_NAMES[i]}.$C_DOMAIN"
    done
    got=$(sor "$C_DOMAIN" NS)
    check "$C_DOMAIN NS" "$got" "$C_NS_HOSTNAME.$C_DOMAIN"
    log "Sonuç: $pass başarılı, $fail başarısız"
    (( fail == 0 )) || exit 1
}

# Kayıt dosyasına ekle/sil (sonra apply çalıştırılır)
cmd_record() {
    local op=$1 conf="" name="" ip="" f tmp
    shift
    while (( $# )); do
        case "$1" in
            -c|--config) optval "$@"; conf=$2; shift 2 ;;
            --name)      optval "$@"; name=$2; shift 2 ;;
            --ip)        optval "$@"; ip=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $conf ]] || die_usage "--config zorunlu."
    [[ $name =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,62})$ ]] || die_usage "--name kısa ad olmalı."
    is_ipv4 "$ip" || die_usage "--ip geçersiz."
    load_conf "$conf"
    [[ $C_ROLE == master ]] || die_usage "Kayıtlar yalnızca master rolünde yönetilir."
    f=$C_RECORDS_FILE
    if [[ $op == add ]]; then
        if awk -v n="$name" -v i="$ip" '{ sub(/#.*/, "") } tolower($1) == tolower(n) && $2 == i { f = 1 } END { exit !f }' "$f"; then step_skip "Kayıt zaten var: $name $ip"; return 0; fi
        ensure_line "$f" "$name $ip"
    else
        if ! awk -v n="$name" -v i="$ip" '{ sub(/#.*/, "") } tolower($1) == tolower(n) && $2 == i { f = 1 } END { exit !f }' "$f"; then step_skip "Kayıt yok: $name $ip"; return 0; fi
        backup_file "$f"
        mktemp_tracked tmp
        awk -v n="$name" -v i="$ip" '{ l = $0; sub(/#.*/, "", l); split(l, a, " ") } !(tolower(a[1]) == tolower(n) && a[2] == i)' "$f" >"$tmp"
        if (( ! DRY_RUN )); then cat -- "$tmp" >"$f"; fi
        step_done "Kayıt silindi: $name $ip"
    fi
    log "Uygulamak için: sudo $SCRIPT_NAME apply --config $CONF_PATH"
}

# DNSSEC: bölgeyi imzalar (seri artırılır); anahtarlar yoksa --keygen ile üretir.
cmd_sign() {
    local zone="" file="" dir=$ZONE_DIR keygen=0
    while (( $# )); do
        case "$1" in
            --zone)     optval "$@"; zone=$2; shift 2 ;;
            --file)     optval "$@"; file=$2; shift 2 ;;
            --zone-dir) optval "$@"; dir=$2; shift 2 ;;
            --keygen)   keygen=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    is_hostname "${zone%.}" || [[ $zone == *.in-addr.arpa ]] || die_usage "--zone geçersiz."
    [[ -d $dir ]] || die_usage "Bölge dizini yok: $dir"
    file=${file:-db.$zone}
    [[ -f $dir/$file ]] || die_usage "Bölge dosyası yok: $dir/$file"
    need_cmd dnssec-signzone dnssec-keygen named-checkzone
    require_root "sign"
    if ! compgen -G "$dir/K${zone}.+*.key" >/dev/null; then
        if (( ! keygen )); then die_usage "$zone için anahtar yok ($dir/K$zone.+*.key); üretmek için --keygen."; fi
        run bash -c "cd $(printf '%q' "$dir") && dnssec-keygen -a ECDSAP256SHA256 -n ZONE $(printf '%q' "$zone") >/dev/null && dnssec-keygen -a ECDSAP256SHA256 -f KSK -n ZONE $(printf '%q' "$zone") >/dev/null"
        step_done "$zone için ZSK ve KSK üretildi"
    fi
    sign_zone "$zone" "$dir" "$file"
    log "İmzalı dosyanın sunulması için: sudo $SCRIPT_NAME apply --config DOSYA (named.conf bölge için $file.signed yazar)"
    warn "İmzalar yaklaşık 30 gün geçerlidir; süre dolmadan bu komutu yeniden çalıştırın."
}

cmd_status() {
    (( $# == 0 )) || die_usage "status seçenek almaz."
    printf 'named: %s\n' "$(systemctl is-active named 2>/dev/null || true)"
    if have_cmd named-checkconf && [[ -r $NAMED_CONF ]]; then
        if named-checkconf "$NAMED_CONF" 2>/dev/null; then echo "named.conf: geçerli"; else echo "named.conf: HATALI"; fi
        named-checkconf -z "$NAMED_CONF" 2>/dev/null | grep -E '^zone' | sed 's/^/  /' || true
    fi
    if have_cmd rndc; then rndc status 2>/dev/null | sed 's/^/  /' || true; fi
    return 0
}

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    init-config DOSYA            Örnek yapılandırma dosyası yazar
    plan  --config DOSYA         Üretilecek named.conf ve bölge dosyalarını gösterir
    apply --config DOSYA         bind'i kurar, named.conf ve bölgeleri yazar (önce
                                 named-checkconf/named-checkzone ile doğrular),
                                 güvenlik duvarını açar, named'i etkinleştirir.
                                 Bölge seri numarası YALNIZCA içerik değişince
                                 artar; değişiklik yoksa named yeniden yüklenmez.
    test  --config DOSYA [--server IP]
                                 Her A/PTR kaydını ve NS'yi dig ile sınar
    add-record --config DOSYA --name AD --ip IP
    del-record --config DOSYA --name AD --ip IP
                                 Kayıt dosyasını günceller (ardından apply)
    sign --zone BÖLGE [--file DOSYA] [--zone-dir DİZİN] [--keygen]
                                 DNSSEC ile bölgeyi imzalar (NSEC3, seri artırılır);
                                 --keygen anahtar yoksa ZSK/KSK üretir
    status                       named durumu, yüklü bölgeler

YAPILANDIRMA (ANAHTAR=değer)
    DOMAIN, NETWORKS (virgüllü CIDR, /8-/24), NS_HOSTNAME, NS_IP, SOA_ADMIN,
    FORWARDERS, ROLE (master|slave), MASTERS (slave için), SLAVES (master'dan
    aktarım/bildirim), RECORDS_FILE ("ad IP" satırları), TTL, REFRESH, RETRY,
    EXPIRE, MINIMUM, DNSSEC_VALIDATION (auto|yes|no), LISTEN_V6 (none|any)

ÖRNEKLER
    $SCRIPT_NAME init-config /etc/dns-server.conf
    $SCRIPT_NAME plan --config /etc/dns-server.conf
    sudo $SCRIPT_NAME apply --config /etc/dns-server.conf
    sudo $SCRIPT_NAME add-record --config /etc/dns-server.conf --name web1 --ip 10.10.0.21
    $SCRIPT_NAME test --config /etc/dns-server.conf
    sudo $SCRIPT_NAME sign --zone ornek.local --keygen

NOTLAR
    * PTR kayıtları A kayıtlarından türetilir; /9-/16 ağlarda iki oktetli,
      /17-/24 ağlarda tek oktetli ad kullanılır.
    * Yapılandırma dosyası kaynak olarak çalıştırılmaz; yalnızca bilinen
      anahtarlar ve güvenli karakterler kabul edilir.
EOF
}

dispatch() {
    local cmd=$1
    shift
    case "$cmd" in
        init-config)        cmd_init_config "$@" ;;
        plan)               cmd_plan "$@" ;;
        apply|uygula)       cmd_apply "$@" ;;
        test|sina)          cmd_test "$@" ;;
        add-record)         cmd_record add "$@" ;;
        del-record)         cmd_record del "$@" ;;
        sign|imzala)        cmd_sign "$@" ;;
        status|durum)       cmd_status "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
