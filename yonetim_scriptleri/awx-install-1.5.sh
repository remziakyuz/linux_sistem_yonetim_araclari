#!/usr/bin/env bash
#==============================================================================
#  İsim          : awx-install-1.5.sh
#  Açıklama      : Ubuntu üzerinde MicroK8s ile AWX kurar ve yönetir. Ön
#                  denetimle kaynakları ve internet erişimini sınar; MicroK8s ve
#                  dns/hostpath-storage/ingress eklentilerini, PostgreSQL ve
#                  projeler için doğru sahiplikte hostPath PV/PVC'leri, AWX
#                  Operator'ü, PostgreSQL gizli anahtarını ve AWX örneğini her
#                  adımı önce denetleyerek kurar; var olan veritabanı parolasını
#                  asla yeniden üretmez; yarım kalmış kurulumu aynı komutla
#                  tamamlar. NGINX Ingress ve TLS'yi verilen ya da yerel CA ile
#                  üretilen sertifikayla kurar. Durum, bileşen günlükleri, admin
#                  kimlik bilgisi, sıralı yeniden başlatma ve veriyi silmeden
#                  kaldırma komutları sunar.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2025-10-17
#  Güncelleme    : 2026-12-25
#  Sürüm         : 1.5
#  Gereksinimler : bash >= 4.4, snapd, microk8s, curl, git, openssl; Ubuntu
#                  22.04/24.04 önerilir
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : awx-install-1.5.sh <komut> [seçenekler]
#                  Yardım: awx-install-1.5.sh help
#
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="1.5"
readonly SCRIPT_FIRST_DATE="2025-10-17"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='MicroK8s üzerinde AWX kurulumu (operator, kalıcı depolama, PostgreSQL), NGINX Ingress + TLS ve yönetim (durum, günlük, kimlik, yeniden başlatma, kaldırma)'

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
# awx-install - MicroK8s üzerinde AWX kurulumu, Ingress/TLS ve yönetimi
#==============================================================================
NS="awx"
OPERATOR_VERSION="2.19.1"
MK8S_CHANNEL="1.30/stable"
DATA_ROOT="/mnt/data"
PG_SIZE="40Gi"
PROJ_SIZE="8Gi"
NODEPORT=30080
WAIT_MIN=45

KC=(microk8s kubectl)

kc() { "${KC[@]}" "$@"; }
kc_ok() { "${KC[@]}" "$@" >/dev/null 2>&1; }

pv_dirs() { PG_DIR="$DATA_ROOT/pv_awx/postgres"; PROJ_DIR="$DATA_ROOT/pv_awx/projects"; CFG_DIR="$DATA_ROOT/arsiv"; }

parse_install_opts() {
    while (( $# )); do
        case "$1" in
            --data-root)        optval "$@"; DATA_ROOT=${2%/}; shift 2 ;;
            --namespace)        optval "$@"; NS=$2; shift 2 ;;
            --operator-version) optval "$@"; OPERATOR_VERSION=$2; shift 2 ;;
            --channel)          optval "$@"; MK8S_CHANNEL=$2; shift 2 ;;
            --postgres-size)    optval "$@"; PG_SIZE=$2; shift 2 ;;
            --projects-size)    optval "$@"; PROJ_SIZE=$2; shift 2 ;;
            --nodeport)         optval "$@"; NODEPORT=$2; shift 2 ;;
            --wait-minutes)     optval "$@"; WAIT_MIN=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if ! { [[ $DATA_ROOT == /* && $DATA_ROOT != / ]]; }; then die_usage "--data-root mutlak bir yol olmalı ve '/' olamaz."; fi
    [[ $NS =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || die_usage "Geçersiz --namespace."
    [[ $OPERATOR_VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die_usage "--operator-version X.Y.Z biçiminde olmalı."
    [[ $MK8S_CHANNEL =~ ^[0-9]+\.[0-9]+/(stable|candidate|beta|edge)$ ]] || die_usage "--channel ör. 1.30/stable"
    if ! { [[ $PG_SIZE =~ ^[1-9][0-9]*(Mi|Gi|Ti)$ && $PROJ_SIZE =~ ^[1-9][0-9]*(Mi|Gi|Ti)$ ]]; }; then die_usage "Boyutlar ör. 40Gi, 512Mi olmalı."; fi
    if ! { is_uint "$NODEPORT" && (( NODEPORT >= 30000 && NODEPORT <= 32767 )); }; then die_usage "--nodeport 30000-32767 aralığında olmalı."; fi
    if ! { is_uint "$WAIT_MIN" && (( WAIT_MIN >= 1 )); }; then die_usage "--wait-minutes pozitif olmalı."; fi
    pv_dirs
}

#------------------------------------------------------------------------------
# Ön denetim
#------------------------------------------------------------------------------
cmd_preflight() {
    local ram cpu free_gb os ok=1 u kok
    parse_install_opts "$@"
    os=$(. /etc/os-release 2>/dev/null && printf '%s %s' "${ID:-?}" "${VERSION_ID:-?}")
    ram=$(awk '/MemTotal/ { printf "%d", $2/1024/1024 }' /proc/meminfo)
    cpu=$(nproc)
    # Dizin daha oluşturulmamış olabilir: var olan en yakın üst dizinin boş alanına bakılır.
    kok=$DATA_ROOT
    while [[ ! -d $kok ]]; do kok=$(dirname "$kok"); done
    free_gb=$(df -BG --output=avail "$kok" | tail -n1 | tr -dc 0-9)
    printf '%s %s\n' "$(pad 'İşletim sistemi' 24)" "$os"
    if [[ $os != ubuntu* ]]; then warn "Yalnızca Ubuntu (snap/MicroK8s) sınanmıştır."; fi
    printf '%s %s GB\n' "$(pad RAM 24)" "$ram"; if (( ram < 8 )); then warn "AWX için en az 8 GB RAM önerilir."; ok=0; fi
    printf '%s %s\n' "$(pad CPU 24)" "$cpu"; if (( cpu < 4 )); then warn "En az 4 CPU önerilir."; ok=0; fi
    printf '%s %s GB\n' "$(pad "Boş alan ($DATA_ROOT)" 24)" "${free_gb:-?}"; if (( ${free_gb:-0} < 50 )); then warn "Veri kökünde en az 50 GB önerilir."; ok=0; fi
    for u in https://github.com https://quay.io https://raw.githubusercontent.com; do
        if curl -fsS -o /dev/null --max-time 10 "$u" 2>/dev/null; then printf '%s erişilebilir\n' "$(pad "$u" 36)"
        else warn "$u erişilemiyor (vekil sunucu gerekiyorsa https_proxy tanımlayın)."; ok=0; fi
    done
    if have_cmd microk8s; then printf '%s %s\n' "$(pad MicroK8s 24)" "$(microk8s version 2>/dev/null | head -n1)"; fi
    if (( ok )); then log "Ön denetim başarılı."; else warn "Ön denetimde uyarılar var; kurulum yine de denenebilir."; fi
    return 0
}

#------------------------------------------------------------------------------
# Kurulum adımları (her biri önce denetler)
#------------------------------------------------------------------------------
step_microk8s() {
    local a st
    if have_cmd microk8s; then step_skip "MicroK8s zaten kurulu ($(microk8s version 2>/dev/null | head -n1))"
    else
        need_cmd snap
        run snap install microk8s --classic --channel="$MK8S_CHANNEL"
        step_done "MicroK8s kuruldu ($MK8S_CHANNEL)"
    fi
    if (( DRY_RUN )) && ! have_cmd microk8s; then return 0; fi
    run microk8s status --wait-ready --timeout 600 >/dev/null || die "MicroK8s hazır olmadı."
    if [[ -n ${SUDO_USER:-} && " $(id -nG "$SUDO_USER" 2>/dev/null) " != *" microk8s "* ]]; then
        run usermod -aG microk8s "$SUDO_USER"
        step_done "$SUDO_USER microk8s grubuna eklendi (yeniden oturum açınca geçerli)"
    fi
    st=$(microk8s status --format short 2>/dev/null || microk8s status 2>/dev/null || true)
    for a in dns hostpath-storage ingress; do
        if grep -Eq "(^|/)${a}: enabled|^ *${a}[[:space:]].*enabled|core/${a}: enabled" <<<"$st"; then step_skip "MicroK8s eklentisi zaten etkin: $a"
        else run microk8s enable "$a" >/dev/null; step_done "MicroK8s eklentisi etkinleştirildi: $a"; fi
    done
}

step_namespace() {
    if kc_ok get namespace "$NS"; then step_skip "Ad alanı zaten var: $NS"
    else run "${KC[@]}" create namespace "$NS" >/dev/null; step_done "Ad alanı oluşturuldu: $NS"; fi
}

# kubectl apply idempotenttir; bildirim dosyası da değişmezse yeniden yazılmaz.
apply_manifest() {
    local name=$1 file="$CFG_DIR/$1.yaml" out
    CHANGED=0
    write_if_changed "$file" 0600 root:root
    if (( DRY_RUN )); then printf '[DENEME] %s apply -f %s (uygulanmadı)\n' "${KC[*]}" "$file"; return 0; fi
    out=$(kc apply -f "$file" 2>&1) || { printf '%s\n' "$out" >&2; die "$name uygulanamadı."; }
    if grep -qv 'unchanged' <<<"$out"; then step_done "$name: $(tr '\n' ' ' <<<"$out")"; else step_skip "$name zaten güncel"; fi
}

step_storage() {
    ensure_dir "$DATA_ROOT/pv_awx" 0755
    ensure_dir "$PG_DIR" 0700 26:26
    ensure_dir "$PROJ_DIR" 0755 1000:0
    ensure_dir "$CFG_DIR" 0700
    apply_manifest awx-pv < <(cat <<EOF
apiVersion: v1
kind: PersistentVolume
metadata:
  name: awx-postgres-pv
spec:
  capacity: {storage: $PG_SIZE}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: microk8s-hostpath
  hostPath: {path: $PG_DIR, type: DirectoryOrCreate}
---
apiVersion: v1
kind: PersistentVolume
metadata:
  name: awx-projects-pv
spec:
  capacity: {storage: $PROJ_SIZE}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: microk8s-hostpath
  hostPath: {path: $PROJ_DIR, type: DirectoryOrCreate}
EOF
)
    # PVC adları operatörün beklediği adlardır; volumeName ile doğrudan bağlanır.
    apply_manifest awx-pvc < <(cat <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: postgres-15-awx-postgres-15-0, namespace: $NS}
spec:
  volumeName: awx-postgres-pv
  accessModes: [ReadWriteOnce]
  storageClassName: microk8s-hostpath
  resources: {requests: {storage: $PG_SIZE}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: awx-projects-claim, namespace: $NS}
spec:
  volumeName: awx-projects-pv
  accessModes: [ReadWriteOnce]
  storageClassName: microk8s-hostpath
  resources: {requests: {storage: $PROJ_SIZE}}
EOF
)
    (( ! DRY_RUN )) || return 0
    local i p1 p2
    for (( i = 0; i < 30; i++ )); do
        p1=$(kc get pvc postgres-15-awx-postgres-15-0 -n "$NS" -o jsonpath='{.status.phase}' 2>/dev/null || true)
        p2=$(kc get pvc awx-projects-claim -n "$NS" -o jsonpath='{.status.phase}' 2>/dev/null || true)
        if [[ $p1 == Bound && $p2 == Bound ]]; then log "Doğrulandı: PVC'ler bağlı (postgres, projects)"; return 0; fi
        sleep 2
    done
    kc get pvc,pv -n "$NS" >&2 || true
    die "PVC'ler bağlanmadı (postgres=$p1, projects=$p2)."
}

step_operator() {
    local tmp
    if kc_ok get deployment awx-operator-controller-manager -n "$NS" && \
       kc_ok wait --for=condition=available --timeout=30s deployment/awx-operator-controller-manager -n "$NS"; then
        step_skip "AWX Operator zaten kurulu ve hazır"
        return 0
    fi
    if (( DRY_RUN )); then printf '[DENEME] AWX Operator %s kurulacak (kustomize, uygulanmadı)\n' "$OPERATOR_VERSION"; return 0; fi
    log "AWX Operator $OPERATOR_VERSION kuruluyor..."
    if ! kc apply -k "https://github.com/ansible/awx-operator/config/default?ref=$OPERATOR_VERSION" -n "$NS" >/dev/null 2>&1; then
        warn "Doğrudan kustomize başarısız; depo kopyalanarak deneniyor."
        need_cmd git
        mktemp_tracked tmp dir
        git clone -q --depth 1 --branch "$OPERATOR_VERSION" https://github.com/ansible/awx-operator.git "$tmp/op" || die "awx-operator deposu alınamadı."
        kc kustomize "$tmp/op/config/default" >"$tmp/op.yaml" || die "Operator bildirimi üretilemedi."
        sed -i "s/namespace: awx$/namespace: $NS/" "$tmp/op.yaml"
        kc apply -f "$tmp/op.yaml" -n "$NS" >/dev/null || die "Operator uygulanamadı."
    fi
    kc wait --for=condition=available --timeout=600s deployment/awx-operator-controller-manager -n "$NS" >/dev/null ||
        die "AWX Operator hazır olmadı (kc logs -n $NS deploy/awx-operator-controller-manager)."
    step_done "AWX Operator $OPERATOR_VERSION kuruldu ve hazır"
}

# AWX, veritabanındaki parolaları ve anahtarları awx-secret-key ile şifreler. Bu anahtar kaybolursa eski
# veritabanındaki şifreli alanlar bir daha açılamaz. Bu yüzden silmeden önce dosyaya alınır, kurulumda geri konur.
readonly KORUNAN_ANAHTARLAR=(awx-secret-key awx-postgres-configuration awx-admin-password)

anahtar_dosyasi() { printf '%s/gizli-anahtarlar/%s/%s.json' "$CFG_DIR" "$NS" "$1"; }

anahtarlari_yedekle() {
    local a var veri dosya dizin
    dizin=$(dirname "$(anahtar_dosyasi x)")
    if (( DRY_RUN )); then printf '[DENEME] %s, %s altına yedeklenecek (uygulanmadı)\n' "${KORUNAN_ANAHTARLAR[*]}" "$dizin"; return 0; fi
    ensure_dir "$CFG_DIR" 0755
    ensure_dir "$CFG_DIR/gizli-anahtarlar" 0700 root:root
    ensure_dir "$dizin" 0700 root:root
    for a in "${KORUNAN_ANAHTARLAR[@]}"; do
        var=$(kc get secret "$a" -n "$NS" --ignore-not-found -o name) || die "$a okunamadı; hiçbir şey silinmedi."
        if [[ -z $var ]]; then step_skip "Gizli anahtar kümede yok, yedeklenmedi: $a"; continue; fi
        # Yalnız veri alınır: sahiplik ve kimlik bilgisi yeni kümede geçersizdir.
        veri=$(kc get secret "$a" -n "$NS" -o jsonpath='{.data}') || die "$a okunamadı; hiçbir şey silinmedi."
        [[ $veri == '{"'*'}' ]] || die "$a beklenen biçimde değil; hiçbir şey silinmedi."
        dosya=$(anahtar_dosyasi "$a")
        write_if_changed "$dosya" 0600 root:root <<<"{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"name\":\"$a\",\"namespace\":\"$NS\"},\"type\":\"Opaque\",\"data\":$veri}"
        [[ -s $dosya ]] || die "Yedek yazılamadı: $dosya; hiçbir şey silinmedi."
    done
    log "Gizli anahtarlar yedekte: $dizin (yalnız root okur; bu dizini güvenli bir yere de kopyalayın)"
}

step_anahtarlari_geri_yukle() {
    local a dosya
    for a in "${KORUNAN_ANAHTARLAR[@]}"; do
        if kc_ok get secret "$a" -n "$NS"; then continue; fi
        dosya=$(anahtar_dosyasi "$a")
        if [[ ! -s $dosya ]]; then continue; fi
        if (( DRY_RUN )); then printf '[DENEME] %s yedekten geri yüklenecek: %s (uygulanmadı)\n' "$a" "$dosya"; continue; fi
        kc apply -f "$dosya" >/dev/null || die "$a yedekten geri yüklenemedi: $dosya"
        step_done "Gizli anahtar yedekten geri yüklendi: $a"
    done
    if (( ! DRY_RUN )) && ! kc_ok get secret awx-secret-key -n "$NS" && [[ -n $(find "$PG_DIR" -mindepth 1 -print -quit 2>/dev/null) ]]; then
        warn "$PG_DIR içinde eski bir veritabanı var ama onun awx-secret-key anahtarı ne kümede ne de yedekte."
        warn "Yeni anahtar üretilirse eski veritabanındaki kayıtlı parola ve anahtarlar açılamaz."
        confirm "Yeni anahtarla sürdürülsün mü? (Eski veri gerekmiyorsa önce: $SCRIPT_NAME uninstall --move-data)"
    fi
}

# Veritabanı parolası YALNIZCA ilk kurulumda üretilir; var olan gizli anahtar
# değiştirilirse çalışan PostgreSQL ile AWX'in bağlantısı kopar.
step_pg_secret() {
    local pw tmp
    if kc_ok get secret awx-postgres-configuration -n "$NS"; then step_skip "PostgreSQL gizli anahtarı zaten var (parola korunuyor)"; return 0; fi
    if (( DRY_RUN )); then printf '[DENEME] awx-postgres-configuration gizli anahtarı oluşturulacak (uygulanmadı)\n'; return 0; fi
    need_cmd openssl
    pw=$(openssl rand -base64 36 | tr -dc 'A-Za-z0-9' | head -c 28)
    mktemp_tracked tmp
    printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: awx-postgres-configuration\n  namespace: %s\ntype: Opaque\nstringData:\n  host: awx-postgres-15\n  port: "5432"\n  database: awx\n  username: awx\n  password: %s\n  type: managed\n' "$NS" "$pw" >"$tmp"
    kc apply -f "$tmp" >/dev/null || die "PostgreSQL gizli anahtarı oluşturulamadı."
    pw=""
    step_done "PostgreSQL gizli anahtarı oluşturuldu (parola yalnızca Kubernetes secret içinde)"
}

step_awx_cr() {
    apply_manifest awx-instance < <(cat <<EOF
apiVersion: awx.ansible.com/v1beta1
kind: AWX
metadata: {name: awx, namespace: $NS}
spec:
  service_type: NodePort
  nodeport_port: $NODEPORT
  postgres_configuration_secret: awx-postgres-configuration
  postgres_storage_class: microk8s-hostpath
  postgres_storage_requirements: {requests: {storage: $PG_SIZE}}
  postgres_data_volume_init: true
  postgres_resource_requirements:
    requests: {cpu: 100m, memory: 512Mi}
    limits: {cpu: 2000m, memory: 2Gi}
  projects_persistence: true
  projects_existing_claim: awx-projects-claim
  web_replicas: 1
  task_replicas: 1
  web_resource_requirements:
    requests: {cpu: 100m, memory: 512Mi}
    limits: {cpu: 2000m, memory: 2Gi}
  task_resource_requirements:
    requests: {cpu: 100m, memory: 512Mi}
    limits: {cpu: 2000m, memory: 2Gi}
  ee_resource_requirements:
    requests: {cpu: 100m, memory: 512Mi}
    limits: {cpu: 2000m, memory: 2Gi}
EOF
)
}

step_wait() {
    local end=$(( SECONDS + WAIT_MIN * 60 )) ready=0 last=""
    (( ! DRY_RUN )) || return 0
    log "AWX podlarının hazır olması bekleniyor (en çok $WAIT_MIN dk)..."
    while (( SECONDS < end )); do
        if kc_ok rollout status deployment/awx-web -n "$NS" --timeout=5s && kc_ok rollout status deployment/awx-task -n "$NS" --timeout=5s; then ready=1; break; fi
        last=$(kc get pods -n "$NS" --no-headers 2>/dev/null | awk '{printf "%s=%s ", $1, $3}')
        dbg "Durum: $last"
        sleep 30
    done
    (( ready )) || die "AWX $WAIT_MIN dakikada hazır olmadı. Durum: ${last:-bilinmiyor}  (günlük: $SCRIPT_NAME logs --component operator)"
    log "Doğrulandı: AWX web ve task hazır"
}

show_access() {
    local port ip
    port=$(kc get service awx-service -n "$NS" -o jsonpath='{.spec.ports[0].nodePort}' 2>/dev/null || true)
    ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    log "AWX adresi : http://${ip:-localhost}:${port:-$NODEPORT}"
    log "Kullanıcı  : admin"
    log "Parola     : $SCRIPT_NAME credentials --show"
}

cmd_install() {
    parse_install_opts "$@"
    require_root "install"
    ensure_pkgs snapd curl git openssl
    step_microk8s
    step_namespace
    step_storage
    step_operator
    step_anahtarlari_geri_yukle
    step_pg_secret
    step_awx_cr
    step_wait
    (( DRY_RUN )) || show_access
}

#------------------------------------------------------------------------------
# Ingress + TLS
#------------------------------------------------------------------------------
# cert_covers SERTİFİKA AD...: sertifika adların HEPSİNİ birebir içeriyor mu?
cert_covers() {
    local crt=$1 san ad
    shift
    san=$(openssl x509 -in "$crt" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' ' | tr ',' '\n') || return 1
    for ad in "$@"; do
        if ! grep -qixF -- "DNS:$ad" <<<"$san"; then return 1; fi
    done
}

cmd_ingress() {
    local domain="" alias="" cert="" key="" hosts_entry=0 dir ca cak crt k ext ip changed=0
    local -a hosts=()
    while (( $# )); do
        case "$1" in
            --domain)      optval "$@"; domain=$2; shift 2 ;;
            --alias)       optval "$@"; alias=$2; shift 2 ;;
            --cert)        optval "$@"; cert=$2; shift 2 ;;
            --key)         optval "$@"; key=$2; shift 2 ;;
            --hosts-entry) hosts_entry=1; shift ;;
            --data-root)   optval "$@"; DATA_ROOT=${2%/}; shift 2 ;;
            --namespace)   optval "$@"; NS=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    is_hostname "$domain" || die_usage "--domain zorunlu (ör. awx.ornek.local)."
    [[ -z $alias ]] || is_hostname "$alias" || die_usage "Geçersiz --alias."
    if [[ -n $cert || -n $key ]]; then [[ -r $cert && -r $key ]] || die_usage "--cert ve --key birlikte, okunabilir dosyalar olmalı."; fi
    hosts=("$domain"); if [[ -n $alias ]]; then hosts+=("$alias"); fi
    pv_dirs
    require_root "ingress"
    dir="$DATA_ROOT/tls"
    ensure_dir "$dir" 0700
    if [[ -z $cert ]]; then
        ca="$dir/awx-ca.crt" cak="$dir/awx-ca.key" crt="$dir/awx.crt" k="$dir/awx.key"
        need_cmd openssl
        if [[ -s $ca && -s $cak ]] && (( ! FORCE )); then step_skip "Yerel CA zaten var: $ca"
        else run openssl req -x509 -nodes -new -sha256 -days 1825 -newkey rsa:3072 -subj "/CN=AWX Yerel CA" -keyout "$cak" -out "$ca" 2>/dev/null; step_done "Yerel CA üretildi: $ca"; changed=1; fi
        if [[ -s $crt && -s $k ]] && (( ! changed && ! FORCE )) && openssl x509 -in "$crt" -noout -checkend 2592000 >/dev/null 2>&1 && \
           cert_covers "$crt" "${hosts[@]}"; then
            step_skip "Sunucu sertifikası geçerli ve istenen adları içeriyor (${hosts[*]}): $crt"
        else
            ip=$(hostname -I 2>/dev/null | awk '{print $1}')
            mktemp_tracked ext
            { printf 'subjectAltName = DNS:%s' "$domain"; if [[ -n $alias ]]; then printf ',DNS:%s' "$alias"; fi
              printf ',DNS:%s,DNS:localhost,IP:127.0.0.1%s\nextendedKeyUsage = serverAuth\n' "$(hostname -s)" "${ip:+,IP:$ip}"; } >"$ext"
            run openssl req -new -nodes -newkey rsa:2048 -subj "/CN=$domain" -keyout "$k" -out "$dir/awx.csr" 2>/dev/null
            run openssl x509 -req -in "$dir/awx.csr" -CA "$ca" -CAkey "$cak" -CAcreateserial -days 825 -sha256 -extfile "$ext" -out "$crt" 2>/dev/null
            run chmod 0600 "$k" "$cak"
            step_done "Sunucu sertifikası üretildi: $crt (istemcilere $ca dağıtılmalı)"
        fi
        cert=$crt key=$k
    fi
    if (( DRY_RUN )); then printf '[DENEME] awx-tls gizli anahtarı ve awx-ingress uygulanacak (uygulanmadı)\n'; return 0; fi
    local out
    out=$(kc create secret tls awx-tls --cert="$cert" --key="$key" -n "$NS" --dry-run=client -o yaml | kc apply -f - 2>&1) || die "TLS gizli anahtarı uygulanamadı: $out"
    if [[ $out == *unchanged* ]]; then step_skip "awx-tls zaten güncel"; else step_done "awx-tls: $out"; fi
    CFG_DIR="$DATA_ROOT/arsiv"
    ensure_dir "$CFG_DIR" 0700
    local rules="" h
    for h in "${hosts[@]}"; do
        rules+="  - host: $h
    http:
      paths:
      - path: /
        pathType: Prefix
        backend: {service: {name: awx-service, port: {number: 80}}}
"
    done
    apply_manifest awx-ingress < <(cat <<EOF
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: awx-ingress
  namespace: $NS
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
    nginx.ingress.kubernetes.io/force-ssl-redirect: "true"
    nginx.ingress.kubernetes.io/proxy-body-size: "50m"
    nginx.ingress.kubernetes.io/proxy-read-timeout: "600"
    nginx.ingress.kubernetes.io/proxy-send-timeout: "600"
spec:
  ingressClassName: nginx
  tls:
  - hosts: [$(IFS=,; printf '%s' "${hosts[*]}")]
    secretName: awx-tls
  rules:
$rules
EOF
)
    if (( hosts_entry )); then
        ip=$(hostname -I 2>/dev/null | awk '{print $1}')
        for h in "${hosts[@]}"; do
            if awk -v h="$h" '$1 !~ /^#/ { for (i = 2; i <= NF; i++) if ($i == h) f = 1 } END { exit !f }' /etc/hosts; then step_skip "/etc/hosts içinde $h zaten var"
            else ensure_line /etc/hosts "$ip $h"; fi
        done
    fi
    log "Erişim: https://$domain"
}

#------------------------------------------------------------------------------
# Yönetim
#------------------------------------------------------------------------------
cmd_status() {
    parse_ns "$@"
    have_cmd microk8s || die "MicroK8s kurulu değil."
    section "AWX"; kc get awx -n "$NS" 2>/dev/null || echo "  AWX örneği yok"
    section "Podlar"; kc get pods -n "$NS" -o wide 2>/dev/null || true
    section "Servis ve Ingress"; kc get svc,ingress -n "$NS" 2>/dev/null || true
    section "Depolama"; kc get pvc -n "$NS" 2>/dev/null || true
    return 0
}

parse_ns() {
    while (( $# )); do
        case "$1" in
            --namespace) optval "$@"; NS=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
}

cmd_logs() {
    local comp=web tail=100 target
    while (( $# )); do
        case "$1" in
            --component) optval "$@"; comp=$2; shift 2 ;;
            --tail)      optval "$@"; tail=$2; shift 2 ;;
            --namespace) optval "$@"; NS=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    is_uint "$tail" || die_usage "--tail sayı olmalı."
    case "$comp" in
        web) target=deployment/awx-web ;; task) target=deployment/awx-task ;;
        operator) target=deployment/awx-operator-controller-manager ;; postgres) target=statefulset/awx-postgres-15 ;;
        *) die_usage "--component web | task | operator | postgres" ;;
    esac
    kc logs -n "$NS" "$target" --all-containers --tail="$tail" || die "Günlük alınamadı: $target"
}

cmd_credentials() {
    local show=0 pw
    while (( $# )); do
        case "$1" in
            --show)      show=1; shift ;;
            --namespace) optval "$@"; NS=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    pw=$(kc get secret awx-admin-password -n "$NS" -o jsonpath='{.data.password}' 2>/dev/null | base64 -d 2>/dev/null || true)
    [[ -n $pw ]] || die "awx-admin-password gizli anahtarı okunamadı (AWX kurulu mu? yetki: sudo ya da microk8s grubu)."
    printf 'Kullanıcı: admin\n'
    if (( show )); then printf 'Parola   : %s\n' "$pw"; else printf 'Parola   : (gizli; göstermek için --show)\n'; fi
    pw=""
    show_access
}

cmd_restart() {
    parse_ns "$@"
    require_root "restart"
    confirm "AWX web ve task yeniden başlatılsın mı? (çalışan işler kesilebilir)"
    run "${KC[@]}" rollout restart deployment/awx-web deployment/awx-task -n "$NS"
    if (( ! DRY_RUN )); then kc rollout status deployment/awx-web -n "$NS" --timeout=600s && kc rollout status deployment/awx-task -n "$NS" --timeout=600s; fi
    step_done "AWX yeniden başlatıldı"
}

cmd_uninstall() {
    local move_data=0 ts d
    while (( $# )); do
        case "$1" in
            --move-data) move_data=1; shift ;;
            --data-root) optval "$@"; DATA_ROOT=${2%/}; shift 2 ;;
            --namespace) optval "$@"; NS=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    pv_dirs
    require_root "uninstall"
    if ! kc_ok get namespace "$NS"; then step_skip "Ad alanı $NS zaten yok"
    else
        warn "AWX ad alanı ($NS) ve içindeki TÜM kaynaklar silinecek. PV verisi (Retain) diskte KALIR."
        confirm "$NS ad alanı silinsin mi?"
        anahtarlari_yedekle
        run "${KC[@]}" delete namespace "$NS" --timeout=600s
        step_done "Ad alanı silindi: $NS"
    fi
    for d in awx-postgres-pv awx-projects-pv; do
        if kc_ok get pv "$d"; then run "${KC[@]}" delete pv "$d" >/dev/null; step_done "PV tanımı silindi: $d (veri diskte korunur)"; fi
    done
    if (( move_data )); then
        ts=$(date +%Y%m%d-%H%M%S)
        for d in "$PG_DIR" "$PROJ_DIR"; do
            if [[ -d $d && -n $(find "$d" -mindepth 1 -print -quit 2>/dev/null) ]]; then
                run mv -- "$d" "${d}_yedek_$ts"
                step_done "Veri yedek adına taşındı: ${d}_yedek_$ts"
            fi
        done
    else
        log "PV verisi korundu: $PG_DIR, $PROJ_DIR (yeni kurulum mevcut veriyi kullanır; temiz kurulum için --move-data)"
    fi
}

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    preflight [KURULUM SEÇ.]     Sistem, kaynak ve internet erişimi denetimi
    install   [KURULUM SEÇ.]     MicroK8s + AWX Operator + AWX kurar. Her adım önce
                                 denetler: kurulu MicroK8s, etkin eklentiler, var olan
                                 PV/PVC, hazır operatör ve PostgreSQL gizli anahtarı
                                 atlanır (parola ASLA yeniden üretilmez). Yarım kalmış
                                 kurulumu tamamlamak için de aynı komut kullanılır.
    repair    [KURULUM SEÇ.]     install ile aynıdır (eksik adımları tamamlar)
    ingress --domain AD [--alias AD] [--cert CRT --key KEY] [--hosts-entry]
                                 NGINX Ingress + TLS kurar. Sertifika verilmezse yerel
                                 bir CA ile üretilir (varsa ve geçerliyse yeniden
                                 kullanılır). TLS gizli anahtarı ve Ingress idempotent
                                 uygulanır.
    status                       AWX örneği, podlar, servis/ingress, PVC durumu
    logs [--component web|task|operator|postgres] [--tail N]
    credentials [--show]         admin parolası (yalnızca --show ile görüntülenir)
    restart                      awx-web ve awx-task'ı sırayla yeniden başlatır
    uninstall [--move-data]      Ad alanını ve PV tanımlarını siler; veri diskte
                                 kalır, --move-data ile yedek adına TAŞINIR (silinmez)

KURULUM SEÇENEKLERİ
    --data-root DİZİN          PV ve bildirim dosyaları kökü (vars. $DATA_ROOT)
    --namespace AD             Kubernetes ad alanı (vars. $NS)
    --operator-version X.Y.Z   AWX Operator sürümü (vars. $OPERATOR_VERSION)
    --channel KANAL            MicroK8s snap kanalı (vars. $MK8S_CHANNEL)
    --postgres-size BOYUT      PostgreSQL PV boyutu (vars. $PG_SIZE)
    --projects-size BOYUT      Projeler PV boyutu (vars. $PROJ_SIZE)
    --nodeport N               NodePort (vars. $NODEPORT)
    --wait-minutes N           Hazır olma bekleme süresi (vars. $WAIT_MIN)

ÖRNEKLER
    $SCRIPT_NAME preflight
    sudo $SCRIPT_NAME install --data-root /mnt/data
    sudo $SCRIPT_NAME ingress --domain awx.ornek.local --alias awx.local --hosts-entry
    $SCRIPT_NAME status
    sudo $SCRIPT_NAME credentials --show
    sudo $SCRIPT_NAME uninstall --move-data

NOTLAR
    * Bildirim dosyaları <veri-kökü>/arsiv altında 0600 izinle tutulur;
      PostgreSQL parolası diske yazılmaz, yalnızca Kubernetes secret'tadır.
    * PostgreSQL PV sahipliği 26:26 (0700), projeler 1000:0 (0755) olmalıdır.
EOF
}

dispatch() {
    local cmd=$1
    shift
    case "$cmd" in
        preflight|on-denetim)  cmd_preflight "$@" ;;
        install|kur|repair|onar) cmd_install "$@" ;;
        ingress)               cmd_ingress "$@" ;;
        status|durum)          cmd_status "$@" ;;
        logs|gunluk)           cmd_logs "$@" ;;
        credentials|kimlik)    cmd_credentials "$@" ;;
        restart)               cmd_restart "$@" ;;
        uninstall|kaldir)      cmd_uninstall "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
