#!/usr/bin/env bash
#==============================================================================
#  İsim          : aide-check-1.3.sh
#  Açıklama      : AIDE'yi (eksikse) kurar ve temel veritabanını oluşturur;
#                  sistemi temel veritabanıyla karşılaştırıp zaman damgalı,
#                  yalnızca root'un okuyabildiği rapor üretir, özeti syslog'a
#                  yazar, raporu isteğe bağlı olarak satır sınırıyla e-postalar.
#                  Değişen dosyaların sahibi paketi ve paketin veritabanından
#                  sonra güncellenip güncellenmediğini belirterek beklenen paket
#                  güncellemelerini beklenmeyen değişikliklerden ayırır.
#                  Veritabanını politikaya göre (hiç, her zaman, yalnız
#                  değişiklik yoksa) günceller, eski raporları temizler, kilitle
#                  eşzamanlı çalışmayı önler ve günlük systemd zamanlayıcısını
#                  kurar. RHEL/Fedora ve Debian/Ubuntu yapılandırma yollarını
#                  otomatik bulur.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2018-07-21
#  Güncelleme    : 2026-12-25
#  Sürüm         : 1.3
#  Gereksinimler : bash >= 4.4, aide, util-linux (flock, ionice); e-posta için
#                  mailx/s-nail; zamanlayıcı için systemd
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : aide-check-1.3.sh <komut> [seçenekler]
#                  Yardım: aide-check-1.3.sh help
#
#  Yerine geçtiği scriptler:
#    aide-check-1.1.sh, aide-check-1.2.sh (önceki sürüm),
#    aide.org, aide.txt
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="1.3"
readonly SCRIPT_FIRST_DATE="2018-07-21"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='AIDE dosya bütünlüğü denetimi: kurulum, temel veritabanı, günlük denetim, raporlama, e-posta ve systemd zamanlayıcısı'
DEFAULT_CMD=check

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
# aide-check - AIDE dosya bütünlüğü denetimi: kurulum, temel veritabanı,
# günlük denetim, raporlama ve zamanlayıcı
#==============================================================================
readonly SELF_BIN="/usr/local/sbin/aide-check"
readonly REPORT_DIR_DEFAULT="/var/log/aide"
readonly UNIT_NAME="aide-check"
readonly EXIT_CHANGES=5

AIDE_CONF="" DB_IN="" DB_OUT="" AIDE_BIN=""

#------------------------------------------------------------------------------
# AIDE yapılandırması ve veritabanı yolları (RHEL/Fedora ve Debian/Ubuntu)
#------------------------------------------------------------------------------
aide_detect() {
    local want_conf=${1:-} c dbdir="/var/lib/aide" v
    AIDE_BIN=$(command -v aide 2>/dev/null || true)
    [[ -n $AIDE_BIN ]] || for c in /usr/sbin/aide /usr/bin/aide; do [[ -x $c ]] && AIDE_BIN=$c && break; done
    if [[ -n $want_conf ]]; then AIDE_CONF=$want_conf
    else
        for c in /etc/aide.conf /etc/aide/aide.conf; do [[ -r $c ]] && AIDE_CONF=$c && break; done
    fi
    DB_IN="" DB_OUT=""
    if [[ -r $AIDE_CONF ]]; then
        v=$(awk '/^@@define[ \t]+DBDIR[ \t]/ { print $3; exit }' "$AIDE_CONF")
        [[ -z $v ]] || dbdir=$v
        DB_IN=$(awk -F'file:' '/^database(_in)?[ \t]*=[ \t]*file:/ { print $2; exit }' "$AIDE_CONF")
        DB_OUT=$(awk -F'file:' '/^database_out[ \t]*=[ \t]*file:/ { print $2; exit }' "$AIDE_CONF")
        DB_IN=${DB_IN//@@\{DBDIR\}/$dbdir}
        DB_OUT=${DB_OUT//@@\{DBDIR\}/$dbdir}
    fi
    DB_IN=${DB_IN:-$dbdir/aide.db.gz}
    DB_OUT=${DB_OUT:-$dbdir/aide.db.new.gz}
}

aide_run() {  # aide [--config] <argümanlar>
    local -a a=("$AIDE_BIN")
    [[ -z $AIDE_CONF ]] || a+=(--config="$AIDE_CONF")
    nice -n 19 ionice -c3 "${a[@]}" "$@"
}

need_aide() {
    aide_detect "${1:-}"
    [[ -n $AIDE_BIN ]] || die "aide bulunamadı. Kurmak için: sudo $SCRIPT_NAME install"
    [[ -r $AIDE_CONF ]] || die "AIDE yapılandırması okunamıyor: ${AIDE_CONF:-/etc/aide.conf} (root gerekebilir)"
}

db_age_days() {
    local m
    m=$(stat -c %Y "$DB_IN" 2>/dev/null) || { echo "-"; return 0; }
    echo $(( ( $(date +%s) - m ) / 86400 ))
}

# Yeni veritabanını (DB_OUT) temel veritabanı (DB_IN) yapar; eskisini yedekler.
promote_db() {
    [[ -s $DB_OUT ]] || die "Yeni veritabanı oluşmadı: $DB_OUT"
    if [[ -e $DB_IN ]]; then
        run cp -a -- "$DB_IN" "$DB_IN.yedek-$(timestamp)"
        log "Önceki temel veritabanı yedeklendi."
    fi
    run mv -f -- "$DB_OUT" "$DB_IN"
    run chmod 0600 "$DB_IN"
    step_done "Temel veritabanı güncellendi: $DB_IN"
}

#------------------------------------------------------------------------------
# install
#------------------------------------------------------------------------------
cmd_install() {
    local conf=""
    while (( $# )); do
        case "$1" in
            --config) optval "$@"; conf=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    require_root "install"
    ensure_pkgs aide
    aide_detect "$conf"
    if [[ -s $DB_IN ]] && (( ! FORCE )); then
        step_skip "Temel veritabanı zaten var: $DB_IN ($(db_age_days) gün önce)"
    else
        cmd_init ${conf:+--config "$conf"}
    fi
}

#------------------------------------------------------------------------------
# init - temel veritabanını oluşturur
#------------------------------------------------------------------------------
cmd_init() {
    local conf=""
    while (( $# )); do
        case "$1" in
            --config) optval "$@"; conf=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    require_root "init"
    if (( DRY_RUN )); then aide_detect "$conf"; else need_aide "$conf"; fi
    if [[ -s $DB_IN ]] && (( ! FORCE )); then
        step_skip "Temel veritabanı zaten var: $DB_IN (sıfırdan oluşturmak için --force; değişiklikleri kabul etmek için: update)"
        return 0
    fi
    acquire_lock aide-check
    log "AIDE temel veritabanı oluşturuluyor (dosya sayısına göre uzun sürebilir)..."
    run aide_run --init >/dev/null
    (( DRY_RUN )) && return 0
    promote_db
}

#------------------------------------------------------------------------------
# Rapor ayrıştırma
#------------------------------------------------------------------------------
summary_counts() {  # rapor -> "eklenen silinen değişen"
    awk '
        /^[ \t]*Added entries:[ \t]*[0-9]+/   { a = $NF }
        /^[ \t]*Removed entries:[ \t]*[0-9]+/ { r = $NF }
        /^[ \t]*Changed entries:[ \t]*[0-9]+/ { c = $NF }
        END { printf "%d %d %d\n", a, r, c }' "$1"
}

changed_paths() {  # rapordaki değişen/eklenen/silinen yollar
    awk '/^[a-zA-Z?!]([ .:>a-zA-Z+=-]*)[ \t]*:[ \t]+\// { sub(/^[^:]*:[ \t]+/, ""); print }' "$1" | sort -u || true
}

# Değişen dosyaların sahibi paketi ve paket temel veritabanından sonra mı
# kuruldu/güncellendi bilgisini ekler (beklenen değişiklikleri ayırmak için).
annotate_packages() {
    local report=$1 max=$2 db_time n=0 p owner itime
    db_time=$(stat -c %Y "$DB_IN" 2>/dev/null || echo 0)
    printf '\n=== Paket eşlemesi (en fazla %s yol) ===\n' "$max"
    while IFS= read -r p; do
        (( n++ < max )) || { printf '... (kesildi)\n'; break; }
        owner="" itime=0
        if have_cmd rpm; then
            read -r owner itime < <(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE} %{INSTALLTIME}\n' -- "$p" 2>/dev/null | head -n1 || true) || true
            [[ $owner != *"not owned"* && $owner != file ]] || owner=""
        elif have_cmd dpkg-query; then
            owner=$(dpkg-query -S -- "$p" 2>/dev/null | head -n1 | cut -d: -f1 || true)
            if [[ -n $owner && -r /var/lib/dpkg/info/$owner.list ]]; then itime=$(stat -c %Y "/var/lib/dpkg/info/$owner.list"); fi
        fi
        if [[ -z $owner ]]; then printf '  %-60s paketsiz (İNCELEYİN)\n' "$p"
        elif (( itime > db_time )); then printf '  %-60s %s (veritabanından sonra güncellendi)\n' "$p" "$owner"
        else printf '  %-60s %s (paket değişmedi - İNCELEYİN)\n' "$p" "$owner"; fi
    done < <(changed_paths "$report")
}

#------------------------------------------------------------------------------
# check
#------------------------------------------------------------------------------
cmd_check() {
    local conf="" mail="" lines=1000 quiet_ok=0 copy_db=no keep=30 rdir=$REPORT_DIR_DEFAULT annotate=1
    local report raw err_f rc=0 a r c host subj body t_start
    while (( $# )); do
        case "$1" in
            --config)       optval "$@"; conf=$2; shift 2 ;;
            --mail)         optval "$@"; mail=$2; shift 2 ;;
            --lines)        optval "$@"; lines=$2; shift 2 ;;
            --quiet-ok)     quiet_ok=1; shift ;;
            --update-db)    optval "$@"; copy_db=$2; shift 2 ;;
            --keep)         optval "$@"; keep=$2; shift 2 ;;
            --report-dir)   optval "$@"; rdir=$2; shift 2 ;;
            --no-packages)  annotate=0; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    is_uint "$lines" || die_usage "--lines tam sayı olmalı (0 = sınırsız)."
    is_uint "$keep" || die_usage "--keep tam sayı olmalı (gün)."
    [[ $copy_db =~ ^(no|yes|ifnochange)$ ]] || die_usage "--update-db no|yes|ifnochange olmalı."
    [[ -z $mail || $mail =~ ^[A-Za-z0-9._%+@-]+(,[A-Za-z0-9._%+@-]+)*$ ]] || die_usage "Geçersiz --mail: '$mail'"
    [[ $rdir == /* ]] || die_usage "--report-dir mutlak yol olmalı."
    require_root "check"
    need_aide "$conf"
    [[ -s $DB_IN ]] || die "Temel veritabanı yok: $DB_IN (önce: sudo $SCRIPT_NAME init)"
    if [[ -n $mail ]]; then need_cmd mail; fi
    if (( DRY_RUN )); then
        log "[DENEME] aide --$( [[ $copy_db == no ]] && echo check || echo update ) çalıştırılacak; rapor $rdir altına yazılacak${mail:+, $mail adresine gönderilecek} (uygulanmadı)"
        return 0
    fi
    acquire_lock aide-check
    ensure_new_dir "$rdir" 0700 root:root >/dev/null
    host=$(hostname -f 2>/dev/null || hostname)
    report=$(mktemp "$rdir/aide-$(timestamp)-XXXX.log") || die "Rapor dosyası oluşturulamadı: $rdir"
    mktemp_tracked raw
    mktemp_tracked err_f
    t_start=$(date '+%F %T')
    log "AIDE denetimi başladı ($AIDE_CONF, veritabanı $(db_age_days) günlük)"
    if [[ $copy_db == no ]]; then aide_run --check >"$raw" 2>"$err_f" || rc=$?
    else aide_run --update >"$raw" 2>"$err_f" || rc=$?; fi
    # AIDE çıkış kodu: 1 eklenen, 2 silinen, 4 değişen (bit); 14 ve üstü hata.
    read -r a r c < <(summary_counts "$raw")
    {
        printf 'AIDE bütünlük raporu - %s\nBaşlangıç: %s  Bitiş: %s\nYapılandırma: %s  Veritabanı: %s\nAIDE çıkış kodu: %s\n' \
            "$host" "$t_start" "$(date '+%F %T')" "$AIDE_CONF" "$DB_IN" "$rc"
        printf 'Özet: %s eklenen, %s silinen, %s değişen\n' "$a" "$r" "$c"
        if [[ -s $err_f ]]; then printf '\n=== AIDE hata çıktısı ===\n'; cat "$err_f"; fi
        printf '\n=== Ayrıntılar ===\n'
        cat "$raw"
        if (( annotate && rc > 0 && rc < 14 )); then annotate_packages "$raw" 500; fi
    } >"$report"
    chmod 0600 "$report"

    if (( rc >= 14 )); then
        err "AIDE hata ile bitti (çıkış $rc); rapor: $report"
    elif (( rc > 0 )); then
        warn "Bütünlük DEĞİŞİKLİĞİ: $a eklenen, $r silinen, $c değişen (rapor: $report)"
    else
        step_done "Değişiklik yok (rapor: $report)"
    fi

    # Veritabanı güncelleme politikası
    if [[ $copy_db == yes ]] || { [[ $copy_db == ifnochange ]] && (( rc == 0 )); }; then
        if (( rc < 14 )); then promote_db; fi
    elif [[ $copy_db != no && -e $DB_OUT ]]; then
        rm -f -- "$DB_OUT"
        log "Değişiklik olduğundan yeni veritabanı kabul edilmedi (ifnochange)."
    fi

    if [[ -n $mail ]] && { (( rc != 0 )) || (( ! quiet_ok )); }; then
        subj="AIDE raporu $host: "
        if (( rc >= 14 )); then subj+="HATA ($rc)"; elif (( rc )); then subj+="$a eklenen, $r silinen, $c değişen"; else subj+="değişiklik yok"; fi
        mktemp_tracked body
        if (( lines > 0 )) && (( $(wc -l <"$report") > lines )); then
            { head -n "$lines" "$report"; printf '\n... rapor %s satır, %s satıra kesildi. Tamamı: %s\n' "$(wc -l <"$report")" "$lines" "$report"; } >"$body"
        else cp "$report" "$body"; fi
        if mail -s "$subj" "${mail//,/ }" <"$body"; then log "Rapor gönderildi: $mail"; else warn "Rapor e-postası gönderilemedi."; fi
    fi

    if (( keep > 0 )); then
        find "$rdir" -maxdepth 1 -type f -name 'aide-*.log' -mtime +"$keep" -delete 2>/dev/null || true
    fi
    logger -t aide-check "rc=$rc eklenen=$a silinen=$r değişen=$c rapor=$report" 2>/dev/null || true
    if (( rc >= 14 )); then exit 1; fi
    if (( rc > 0 )); then exit "$EXIT_CHANGES"; fi
    return 0
}

#------------------------------------------------------------------------------
# update - mevcut durumu yeni temel kabul eder
#------------------------------------------------------------------------------
cmd_update() {
    local conf="" rc=0
    while (( $# )); do
        case "$1" in
            --config) optval "$@"; conf=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    require_root "update"
    need_aide "$conf"
    [[ -s $DB_IN ]] || die "Temel veritabanı yok: $DB_IN (önce: init)"
    warn "Sistemin ŞU ANKİ durumu yeni temel kabul edilecek; son denetimdeki değişiklikleri incelediğinizden emin olun."
    confirm "AIDE temel veritabanı güncellensin mi?"
    acquire_lock aide-check
    if (( DRY_RUN )); then run aide_run --update; return 0; fi
    aide_run --update >/dev/null 2>&1 || rc=$?
    (( rc < 14 )) || die "aide --update başarısız (çıkış $rc)."
    promote_db
}

#------------------------------------------------------------------------------
# timer - systemd zamanlayıcısı
#------------------------------------------------------------------------------
cmd_timer() {
    local action=${1:-} when="*-*-* 04:05:00" ch=0 uch=0
    local -a pass=()
    [[ $action == install || $action == remove ]] || die_usage "timer install|remove [check seçenekleri] [--on-calendar İFADE]"
    shift
    while (( $# )); do
        case "$1" in
            --on-calendar) optval "$@"; when=$2; shift 2 ;;
            --mail|--lines|--update-db|--keep|--report-dir|--config) optval "$@"; pass+=("$1" "$2"); shift 2 ;;
            --quiet-ok|--no-packages) pass+=("$1"); shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    require_root "timer $action"
    if [[ $action == remove ]]; then
        if [[ ! -e /etc/systemd/system/$UNIT_NAME.timer ]]; then step_skip "Zamanlayıcı zaten yok"; return 0; fi
        run systemctl disable --now "$UNIT_NAME.timer"
        run rm -f "/etc/systemd/system/$UNIT_NAME.timer" "/etc/systemd/system/$UNIT_NAME.service"
        run systemctl daemon-reload
        step_done "Zamanlayıcı kaldırıldı"
        return 0
    fi
    have_cmd systemd-analyze && ! systemd-analyze calendar "$when" >/dev/null 2>&1 && die_usage "Geçersiz --on-calendar: '$when'"
    CHANGED=0
    write_if_changed "$SELF_BIN" 0755 root:root <"$(readlink -f -- "$0")"
    CHANGED=0
    write_if_changed "/etc/systemd/system/$UNIT_NAME.service" 0644 root:root < <(printf '[Unit]\nDescription=AIDE dosya butunlugu denetimi\nAfter=local-fs.target\n\n[Service]\nType=oneshot\nExecStart=%s check %s\nSuccessExitStatus=%s\nNice=19\nIOSchedulingClass=idle\n' "$SELF_BIN" "$(sd_quote "${pass[@]+"${pass[@]}"}")" "$EXIT_CHANGES")
    uch=$CHANGED
    CHANGED=0
    write_if_changed "/etc/systemd/system/$UNIT_NAME.timer" 0644 root:root < <(printf '[Unit]\nDescription=AIDE gunluk denetim zamanlayicisi\n\n[Timer]\nOnCalendar=%s\nRandomizedDelaySec=30min\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n' "$when")
    ch=$(( uch + CHANGED ))
    daemon_reload_if "$ch"
    svc_enable_now "$UNIT_NAME.timer"
    svc_restart_if "$CHANGED" "$UNIT_NAME.timer"
}

#------------------------------------------------------------------------------
# status
#------------------------------------------------------------------------------
cmd_status() {
    local conf="" last
    while (( $# )); do
        case "$1" in
            --config) optval "$@"; conf=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    aide_detect "$conf"
    section "AIDE Durumu"
    printf '  %s %s\n' "$(pad 'aide' 22)" "${AIDE_BIN:-KURULU DEĞİL}${AIDE_BIN:+ ($("$AIDE_BIN" --version 2>&1 | awk 'NR==1 { print $NF }'))}"
    printf '  %s %s\n' "$(pad 'Yapılandırma' 22)" "${AIDE_CONF:-yok}"
    if [[ -e $DB_IN ]]; then printf '  %s %s (%s gün önce, %s)\n' "$(pad 'Temel veritabanı' 22)" "$DB_IN" "$(db_age_days)" "$(du -h "$DB_IN" 2>/dev/null | cut -f1)"
    else printf '  %s %s YOK\n' "$(pad 'Temel veritabanı' 22)" "$DB_IN"; fi
    printf '  %s %s\n' "$(pad 'Zamanlayıcı' 22)" "$(systemctl is-enabled "$UNIT_NAME.timer" 2>/dev/null || echo yok) / sonraki: $(systemctl show -p NextElapseUSecRealtime --value "$UNIT_NAME.timer" 2>/dev/null || echo -)"
    last=$(find "$REPORT_DIR_DEFAULT" -maxdepth 1 -name 'aide-*.log' -printf '%T@ %p\n' 2>/dev/null | sort -rn | awk 'NR==1 { print $2 }' || true)
    if [[ -n $last ]]; then printf '  %s %s - %s\n' "$(pad 'Son rapor' 22)" "$last" "$(sed -n 's/^Özet: //p' "$last" 2>/dev/null | head -n1)"; fi
    [[ -n $AIDE_BIN && -e $DB_IN ]] || exit 1
}

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    install [--config DOSYA]
        aide paketini (eksikse) kurar; temel veritabanı yoksa oluşturur.

    init [--config DOSYA]
        Temel veritabanını oluşturur. Varsa atlanır (--force ile sıfırdan).

    check [seçenekler]                           (varsayılan komut)
        Sistemi temel veritabanıyla karşılaştırır, $REPORT_DIR_DEFAULT/aide-ZAMAN.log
        raporu yazar (0600), özeti syslog'a düşer; değişen dosyaların sahibi
        paketi ve paketin veritabanından sonra güncellenip güncellenmediğini
        rapora ekler (beklenen/beklenmeyen değişikliği ayırmak için).
        --mail ADRES[,ADRES]  Raporu e-postayla gönderir (mail komutu gerekir)
        --quiet-ok            Değişiklik yoksa e-posta gönderme
        --lines N             E-postadaki satır sınırı (varsayılan 1000, 0 sınırsız)
        --update-db no|yes|ifnochange
                              Denetimden sonra veritabanını güncelleme politikası
                              (varsayılan no; ifnochange yalnız değişiklik yoksa)
        --keep GÜN            Bu günden eski raporları siler (varsayılan 30, 0 kapalı)
        --report-dir DİZİN    Rapor dizini
        --no-packages         Paket eşlemesini atla
        --config DOSYA        AIDE yapılandırması (varsayılan /etc/aide.conf ya da
                              /etc/aide/aide.conf)

    update [--config DOSYA]
        Sistemin şu anki durumunu yeni temel kabul eder (onay ister; eski
        veritabanı yedeklenir). Değişiklikleri inceledikten sonra kullanın.

    timer install [check seçenekleri] [--on-calendar İFADE]
    timer remove
        Scripti $SELF_BIN olarak kurar ve günlük systemd zamanlayıcısı
        oluşturur (varsayılan 04:05, 30 dk rastgele gecikme). Birimler yalnızca
        değiştiyse yeniden yüklenir.

    status [--config DOSYA]
        aide sürümü, veritabanı yaşı, zamanlayıcı ve son rapor özeti.

ÇIKIŞ KODLARI (check)
    0  değişiklik yok     $EXIT_CHANGES  bütünlük değişikliği bulundu
    1  AIDE ya da çalışma hatası      2  kullanım hatası

ÖRNEKLER
    sudo $SCRIPT_NAME install
    sudo $SCRIPT_NAME check --mail guvenlik@ornek.local --quiet-ok
    sudo $SCRIPT_NAME timer install --mail guvenlik@ornek.local --quiet-ok --on-calendar '*-*-* 03:30'
    sudo $SCRIPT_NAME update -y
EOF
}

dispatch() {
    local cmd=$1
    shift
    case "$cmd" in
        install)       cmd_install "$@" ;;
        init)          cmd_init "$@" ;;
        check|denetle) cmd_check "$@" ;;
        update)        cmd_update "$@" ;;
        timer)         cmd_timer "$@" ;;
        status|durum)  cmd_status "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
