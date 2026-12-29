#!/usr/bin/env bash
#==============================================================================
#  İsim          : iscsi-target-1.5.sh
#  Açıklama      : targetcli'yi kurar ve hizmeti etkinleştirir; bir yapılandırma
#                  dosyasındaki hedef IQN'i, portalları, LVM ya da blok aygıt
#                  LUN'larını (gerekirse LV oluşturarak), initiator ACL'lerini,
#                  CHAP kimlik doğrulamasını ve Pacemaker/GFS2/Oracle RAC için
#                  SCSI-3 kalıcı rezervasyon ve yazma önbelleği özniteliklerini
#                  mevcut durumla karşılaştırıp yalnızca eksik ya da farklı
#                  olanları uygular, öncesinde yapılandırmayı yedekler. iSCSI
#                  için ağ yığını ve arka uç disk G/Ç zamanlayıcısını kalıcı
#                  olarak ayarlar; istemcilerde çalıştırılacak keşif, oturum ve
#                  çok yolluluk komutlarını üretir; yapılandırmayı yedekler ve
#                  geri yükler.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2022-10-24
#  Güncelleme    : 2026-12-25
#  Sürüm         : 1.5
#  Gereksinimler : bash >= 4.4, targetcli, lvm2, iproute; isteğe bağlı firewalld
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : iscsi-target-1.5.sh <komut> [seçenekler]
#                  Yardım: iscsi-target-1.5.sh help
#
#  Yerine geçtiği scriptler:
#    iscsi-target-1.1.sh, iscsi-target-1.2.sh, iscsi-target-1.3.sh (önceki sürüm),
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="1.5"
readonly SCRIPT_FIRST_DATE="2022-10-24"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='LIO iSCSI hedef sunucusu: bildirimsel yapılandırma (LUN, portal, ACL, CHAP, küme öznitelikleri), ağ/G-Ç ayarı, istemci komutları, yedek ve geri yükleme'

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
# iscsi-target - LIO iSCSI hedef sunucusu: bildirimsel yapılandırma, küme
# (PR/ALUA) öznitelikleri, ağ/G-Ç ayarı, istemci bilgisi, yedek/geri yükleme
#==============================================================================
readonly CFS="/sys/kernel/config/target"
readonly SAVECONF="/etc/target/saveconfig.json"
readonly BACKUP_DIR="/etc/target/yedek"
readonly SYSCTL_FILE="/etc/sysctl.d/99-iscsi-target.conf"
readonly UDEV_FILE="/etc/udev/rules.d/99-iscsi-target-scheduler.rules"
readonly CLUSTER_ATTRS=(emulate_pr=1 emulate_caw=1 emulate_3pc=1 emulate_tpu=1 emulate_tpws=1 enforce_pr_isids=1 emulate_write_cache=0 emulate_fua_write=1)

valid_iqn() { [[ $1 =~ ^iqn\.[0-9]{4}-[0-9]{2}\.[a-z0-9.-]+(:[A-Za-z0-9._:-]+)?$ ]]; }

trim_ozniteligi() { [[ $1 == emulate_tpu || $1 == emulate_tpws ]]; }

# Aygıt TRIM (discard) destekliyorsa 0 döner. Desteklemeyen aygıtta çekirdek emulate_tpu değerini reddeder.
trim_var() {  # aygıt
    local ust
    ust=$(lsblk -bdno DISC-MAX -- "$1" 2>/dev/null | tr -dc 0-9) || ust=""
    [[ -n $ust && $ust != 0 ]]
}

#------------------------------------------------------------------------------
# Yapılandırma dosyası (anahtar = değer; # yorum; tekrar eden anahtarlar liste)
#------------------------------------------------------------------------------
load_config() {
    local f=$1 line k v n=0
    [[ -r $f ]] || die_usage "Yapılandırma okunamıyor: $f"
    C_IQN="" C_CLUSTER=0 C_CREATE_LV=0 C_CHAP_USER="" C_CHAP_PWFILE=""
    C_PORTALS=() C_LUNS=() C_INITS=()
    while IFS= read -r line || [[ -n $line ]]; do
        n=$(( n + 1 ))
        line=${line%%#*}
        [[ $line =~ ^[[:space:]]*$ ]] && continue
        [[ $line =~ ^[[:space:]]*([a-z_]+)[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$ ]] || die_usage "$f:$n: geçersiz satır: $line"
        k=${BASH_REMATCH[1]} v=${BASH_REMATCH[2]}
        case "$k" in
            iqn)                valid_iqn "$v" || die_usage "$f:$n: geçersiz IQN: $v"; C_IQN=$v ;;
            portal)             [[ $v =~ ^([0-9.]+|\[[0-9a-fA-F:]+\]):[0-9]{1,5}$ ]] || die_usage "$f:$n: portal IP:PORT olmalı: $v"; C_PORTALS+=("$v") ;;
            lun)                [[ $v =~ ^(/dev/[A-Za-z0-9/_.-]+|[A-Za-z0-9_.+-]+/[A-Za-z0-9_.+-]+)(:[0-9]+[KMGTkmgt])?$ ]] || die_usage "$f:$n: lun VG/LV[:BOYUT] ya da /dev/AYGIT olmalı: $v"; C_LUNS+=("$v") ;;
            initiator)          valid_iqn "$v" || die_usage "$f:$n: geçersiz initiator IQN: $v"; C_INITS+=("$v") ;;
            cluster)            [[ $v =~ ^(yes|no)$ ]] || die_usage "$f:$n: cluster yes|no"; [[ $v == yes ]] && C_CLUSTER=1 ;;
            create_lv)          [[ $v =~ ^(yes|no)$ ]] || die_usage "$f:$n: create_lv yes|no"; [[ $v == yes ]] && C_CREATE_LV=1 ;;
            chap_user)          [[ $v =~ ^[A-Za-z0-9._@-]{1,64}$ ]] || die_usage "$f:$n: geçersiz chap_user"; C_CHAP_USER=$v ;;
            chap_password_file) C_CHAP_PWFILE=$v ;;
            *) die_usage "$f:$n: bilinmeyen anahtar: $k" ;;
        esac
    done <"$f"
    [[ -n $C_IQN ]] || die_usage "$f: iqn tanımlı değil."
    (( ${#C_LUNS[@]} )) || die_usage "$f: en az bir lun gerekli."
    (( ${#C_INITS[@]} )) || die_usage "$f: en az bir initiator gerekli (dinamik ACL bilerek desteklenmez)."
    if [[ -n $C_CHAP_USER ]]; then
        [[ -r $C_CHAP_PWFILE ]] || die_usage "chap_user için chap_password_file okunabilir olmalı."
        [[ $(stat -c %a -- "$C_CHAP_PWFILE") =~ ^[46]00$ ]] || die_usage "CHAP parola dosyasının izni 600/400 olmalı."
    fi
}

lun_dev() {  # lun tanımı -> blok aygıt yolu
    local d=${1%%:*}
    [[ $d == /dev/* ]] && { printf '%s' "$d"; return; }
    printf '/dev/%s' "$d"
}
lun_size() { [[ $1 == *:* ]] && printf '%s' "${1##*:}"; return 0; }
bs_name() {  # lun tanımı -> backstore adı
    local d l n ayni=0 f hedef
    d=$(lun_dev "$1"); n=${d##*/}
    # Aygıtın zaten bir backstore'u varsa onun adı kullanılır. Ad yalnız listeden üretilseydi,
    # aynı kısa adlı LUN eklenip çıkarılınca var olan nesnenin adı değişmiş sayılırdı.
    hedef=$(readlink -m -- "$d")
    for f in "$CFS"/core/iblock_*/*/udev_path; do
        [[ -r $f ]] || continue
        if [[ $(readlink -m -- "$(<"$f")") == "$hedef" ]]; then f=${f%/udev_path}; printf '%s' "${f##*/}"; return 0; fi
    done
    # Aynı LV adı birden çok birim grubunda varsa ada birim grubu da eklenir.
    for l in "${C_LUNS[@]}"; do l=$(lun_dev "$l"); if [[ ${l##*/} == "$n" ]]; then ayni=$(( ayni + 1 )); fi; done
    # Ad başka bir aygıtın backstore'unda kullanılıyorsa da böyle yapılır.
    if (( ayni > 1 )) || bs_exists "${n//[^A-Za-z0-9_-]/_}"; then n=${d#/dev/}; fi
    printf '%s' "${n//[^A-Za-z0-9_-]/_}"
}

bs_dev() { local f; for f in "$CFS"/core/iblock_*/"$1"/udev_path; do if [[ -r $f ]]; then cat "$f"; fi; return 0; done; }

# Her LUN'un adı tek olmalı ve var olan backstore istenen aygıta bağlı olmalı.
check_backstores() {
    local l name dev cur
    local -A gorulen=()
    for l in "${C_LUNS[@]}"; do
        name=$(bs_name "$l"); dev=$(lun_dev "$l")
        [[ -z ${gorulen[$name]:-} ]] || die_usage "İki LUN aynı ada düşüyor ($name): ${gorulen[$name]} ve $dev"
        gorulen[$name]=$dev
        bs_exists "$name" || continue
        cur=$(bs_dev "$name")
        [[ $(readlink -m -- "$cur") == "$(readlink -m -- "$dev")" ]] || die "'$name' adlı backstore başka bir aygıta bağlı: ${cur:-bilinmiyor} (istenen $dev). Yanlış disk sunulmaması için hiçbir şey değiştirilmedi."
    done
}

bs_exists() { compgen -G "$CFS/core/iblock_*/$1" >/dev/null; }
bs_attr() { local d; for d in "$CFS"/core/iblock_*/"$1"/attrib/"$2"; do if [[ -r $d ]]; then cat "$d"; fi; return 0; done; }
tpg() { printf '%s/iscsi/%s/tpgt_1' "$CFS" "$C_IQN"; }

#------------------------------------------------------------------------------
# install
#------------------------------------------------------------------------------
cmd_install() {
    local fw=1
    while (( $# )); do
        case "$1" in
            --no-firewall) fw=0; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    require_root "install"
    have_cmd dnf || have_cmd yum || die "iscsi-target install yalnız RHEL ailesinde çalışır."
    ensure_pkgs targetcli
    svc_enable_now target.service
    if (( fw )); then fw_open "iscsi-target (3260/tcp)" "" service=iscsi-target; fi
}

# LIO (çekirdeğin iSCSI hedefi) modülleri. Çekirdek, blok aygıt modülünü yalnız ana modül ilk
# kullanıldığında kendisi yükler; sonradan bellekten kaldırılmışsa disk eklenemez.
load_lio() {
    if (( DRY_RUN )); then return 0; fi
    if [[ ! -d $CFS ]]; then
        run modprobe target_core_mod || true
        if [[ ! -d $CFS ]]; then die "LIO configfs yok ($CFS); target.service çalışıyor mu?"; fi
    fi
    if [[ ! -d /sys/module/target_core_iblock ]]; then
        run modprobe target_core_iblock || warn "target_core_iblock modülü yüklenemedi; disk eklenemeyebilir."
    fi
}

# targetcli çıktısının iletileri; karşılama satırları ve CHAP parolası gösterilmez.
show_tcli() {
    sed -E 's/(password=)[^ ]*/\1*****/' "$_RUNDIR/tcli.log" | { grep -vE '^(targetcli shell|Copyright|For help on|Global pref|Last [0-9]+ configs|Configuration saved)|^[[:space:]]*$' || true; } | tail -n 20 >&2
}

#------------------------------------------------------------------------------
# apply
#------------------------------------------------------------------------------
# Hedefte olup yapılandırma dosyasında olmayan ACL, LUN ve portallar; her satır, targetcli'nin
# tpg1 altındaki silme komutudur.
fazla_nesneler() {
    local d ad l adlar=" "
    if [[ ! -d $(tpg) ]]; then return 0; fi
    for d in "$(tpg)"/acls/*; do
        [[ -d $d ]] || continue
        ad=${d##*/}
        if [[ " ${C_INITS[*]} " != *" $ad "* ]]; then printf 'acls delete %s\n' "$ad"; fi
    done
    for l in "${C_LUNS[@]}"; do adlar+="$(bs_name "$l") "; done
    while IFS=$'\t' read -r d ad; do
        [[ -n $d ]] || continue
        if [[ $adlar != *" ${ad##*/} "* ]]; then printf 'luns delete %s\n' "${d##*/lun_}"; fi
    done < <(find "$(tpg)/lun" -mindepth 2 -maxdepth 2 -type l -path '*/lun_*' -lname '*/core/*' -printf '%h\t%l\n' 2>/dev/null)
    if (( ${#C_PORTALS[@]} == 0 )); then return 0; fi
    for d in "$(tpg)"/np/*; do
        [[ -d $d ]] || continue
        ad=${d##*/}
        if [[ $ad == 0.0.0.0:3260 || " ${C_PORTALS[*]} " == *" $ad "* ]]; then continue; fi
        printf 'portals delete %s %s\n' "$(tr -d '[]' <<<"${ad%:*}")" "${ad##*:}"
    done
}

# Var olan ACL'lere (istemci erişim kaydı) henüz bağlanmamış LUN'lar; her satır, targetcli'nin
# tpg1/acls altındaki ekleme komutudur. ACL altındaki bağ, backstore'u değil hedefin lun_N dizinini gösterir.
eksik_eslemeler() {
    local init l name tl
    for init in "${C_INITS[@]}"; do
        [[ -d $(tpg)/acls/$init ]] || continue
        for l in "${C_LUNS[@]}"; do
            name=$(bs_name "$l")
            tl=$(find "$(tpg)/lun" -mindepth 2 -maxdepth 2 -type l -printf '%h %l\n' 2>/dev/null | awk -v n="$name" '$2 ~ "/" n "$" && !b { sub(/.*lun_/, "", $1); print $1; b = 1 }')
            if [[ -z $tl ]]; then continue; fi
            if find "$(tpg)/acls/$init" -mindepth 2 -maxdepth 2 -type l -printf '%l\n' 2>/dev/null | grep "/lun_$tl\$" >/dev/null; then continue; fi
            printf '%s create %s %s\n' "$init" "$tl" "$tl"
        done
    done
}

# Komutlar (CHAP parolası dahil) stdin'den verilir; süreç argümanlarında görünmez.
tcli_uygula() {  # komut dosyası
    printf 'saveconfig\nexit\n' >>"$1"
    targetcli <"$1" >"$_RUNDIR/tcli.log" 2>&1 || { show_tcli; die "targetcli komutları başarısız."; }
    if grep -iE '^(error|.*no such path|.*failed)' "$_RUNDIR/tcli.log" >/dev/null; then
        show_tcli
        die "targetcli bazı komutlarda hata verdi (yedek: $BACKUP_DIR)."
    fi
}

cmd_apply() {
    local cfg="" l dev size vg lv name init p ip port attr k v cur changed=0 batch pw="" prune=0 d
    local -a fazla=()
    while (( $# )); do
        case "$1" in
            --prune)  prune=1; shift ;;
            --config) optval "$@"; cfg=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $cfg ]] || die_usage "--config DOSYA zorunlu (örnek için: $SCRIPT_NAME example-config)."
    load_config "$cfg"
    require_root "apply"
    need_cmd targetcli
    load_lio
    mktemp_tracked batch
    check_backstores

    section "LUN aygıtları"
    for l in "${C_LUNS[@]}"; do
        dev=$(lun_dev "$l"); size=$(lun_size "$l")
        if [[ -b $dev ]]; then step_skip "Aygıt var: $dev"; continue; fi
        if (( DRY_RUN )) && ! (( C_CREATE_LV )); then warn "Aygıt yok: $dev (gerçek çalıştırmada hata olur)"; continue; fi
        [[ ${l%%:*} != /dev/* ]] || die "Aygıt yok: $dev"
        (( C_CREATE_LV )) && [[ -n $size ]] || die "$dev yok (create_lv = yes ve lun = VG/LV:BOYUT ile oluşturulabilir)."
        vg=${l%%/*}; lv=${l#*/}; lv=${lv%%:*}
        vgs "$vg" >/dev/null 2>&1 || die "Birim grubu yok: $vg"
        run lvcreate -y -L "$size" -n "$lv" "$vg" >/dev/null
        step_done "LV oluşturuldu: $vg/$lv ($size)"
    done

    section "Backstore ve hedef"
    for l in "${C_LUNS[@]}"; do
        name=$(bs_name "$l"); dev=$(lun_dev "$l")
        if bs_exists "$name"; then step_skip "Backstore var: $name"
        else printf '/backstores/block create name=%s dev=%s\n' "$name" "$dev" >>"$batch"; step_done "Backstore eklenecek: $name ($dev)"; changed=1; fi
        if (( C_CLUSTER )); then
            for attr in "${CLUSTER_ATTRS[@]}"; do
                k=${attr%%=*} v=${attr#*=}
                cur=$(bs_attr "$name" "$k")
                if trim_ozniteligi "$k" && ! trim_var "$dev"; then continue; fi
                if [[ $cur != "$v" ]]; then printf '/backstores/block/%s set attribute %s=%s\n' "$name" "$k" "$v" >>"$batch"; changed=1; fi
            done
        fi
    done
    if [[ -d $CFS/iscsi/$C_IQN ]]; then step_skip "Hedef var: $C_IQN"
    else printf '/iscsi create %s\n' "$C_IQN" >>"$batch"; step_done "Hedef eklenecek: $C_IQN"; changed=1; fi

    section "Portallar"
    if (( ${#C_PORTALS[@]} )); then
        # Tüm arabirimlerde dinleyen varsayılan portal, belirli portallar verildiyse kaldırılır.
        if [[ -d $(tpg)/np/0.0.0.0:3260 ]] || [[ ! -d $CFS/iscsi/$C_IQN ]]; then
            printf '/iscsi/%s/tpg1/portals delete 0.0.0.0 3260\n' "$C_IQN" >>"$batch"; changed=1
            log "Varsayılan 0.0.0.0:3260 portalı kaldırılacak"
        fi
        for p in "${C_PORTALS[@]}"; do
            ip=${p%:*}; port=${p##*:}
            if [[ -d $(tpg)/np/$p ]]; then step_skip "Portal var: $p"
            else printf '/iscsi/%s/tpg1/portals create %s %s\n' "$C_IQN" "${ip//[\[\]]/}" "$port" >>"$batch"; step_done "Portal eklenecek: $p"; changed=1; fi
        done
    fi

    section "LUN eşleme"
    local luns_now=""
    [[ ! -d $(tpg)/lun ]] || luns_now=$(find "$(tpg)/lun" -mindepth 2 -maxdepth 2 -type l -printf '%l\n' 2>/dev/null | xargs -r -n1 basename)
    for l in "${C_LUNS[@]}"; do
        name=$(bs_name "$l")
        if grep -qxF -- "$name" <<<"$luns_now"; then step_skip "LUN eşli: $name"
        else printf '/iscsi/%s/tpg1/luns create /backstores/block/%s add_mapped_luns=false\n' "$C_IQN" "$name" >>"$batch"; step_done "LUN eşlenecek: $name"; changed=1; fi
    done

    section "Erişim (ACL) ve kimlik doğrulama"
    for attr in generate_node_acls=0 demo_mode_write_protect=0 cache_dynamic_acls=0 "authentication=$([[ -n $C_CHAP_USER ]] && echo 1 || echo 0)"; do
        k=${attr%%=*} v=${attr#*=}
        cur=$(cat "$(tpg)/attrib/$k" 2>/dev/null || true)
        if [[ $cur != "$v" ]]; then printf '/iscsi/%s/tpg1 set attribute %s=%s\n' "$C_IQN" "$k" "$v" >>"$batch"; changed=1; fi
    done
    [[ -z $C_CHAP_USER ]] || { IFS= read -r pw <"$C_CHAP_PWFILE" || true; (( ${#pw} >= 12 && ${#pw} <= 16 )) || die "CHAP parolası 12-16 karakter olmalı (RFC 3720 / Linux istemci sınırı)."; }
    for init in "${C_INITS[@]}"; do
        if [[ -d $(tpg)/acls/$init ]]; then step_skip "ACL var: $init"
        else printf '/iscsi/%s/tpg1/acls create %s add_mapped_luns=true\n' "$C_IQN" "$init" >>"$batch"; step_done "ACL eklenecek: $init"; changed=1; fi
        if [[ -n $C_CHAP_USER ]]; then
            cur=$(cat "$(tpg)/acls/$init/auth/userid" 2>/dev/null || true)
            if [[ $cur != "$C_CHAP_USER" ]] || [[ $(cat "$(tpg)/acls/$init/auth/password" 2>/dev/null || true) != "$pw" ]]; then
                printf '/iscsi/%s/tpg1/acls/%s set auth userid=%s password=%s\n' "$C_IQN" "$init" "$C_CHAP_USER" "$pw" >>"$batch"; changed=1
                step_done "CHAP ayarlanacak: $init"
            fi
        fi
    done
    pw=""
    while IFS= read -r d; do
        if [[ -n $d ]]; then printf '/iscsi/%s/tpg1/acls/%s\n' "$C_IQN" "$d" >>"$batch"; step_done "LUN ${d##* } istemciye bağlanacak: ${d%% *}"; changed=1; fi
    done < <(eksik_eslemeler)

    section "Yapılandırmada olmayan nesneler"
    mapfile -t fazla < <(fazla_nesneler)
    if (( ${#fazla[@]} == 0 )); then step_skip "Fazla nesne yok"
    elif (( prune )); then
        printf '    %s\n' "${fazla[@]}"
        warn "Bu nesneler hedeften silinecek; onları kullanan istemcilerin bağlantısı kesilir."
        confirm "${#fazla[@]} nesne silinsin mi?"
        for d in "${fazla[@]}"; do printf '/iscsi/%s/tpg1/%s\n' "$C_IQN" "$d" >>"$batch"; done
        step_done "${#fazla[@]} fazla nesne silinecek"; changed=1
    else
        for d in "${fazla[@]}"; do warn "Yapılandırma dosyasında yok ama hedefte tanımlı: $d"; done
        warn "Bu nesnelerin erişimi sürüyor. Silmek için: $SCRIPT_NAME apply --config $cfg --prune"
    fi

    if (( ! changed )); then step_skip "Yapılandırma dosyasındaki her şey zaten uygulanmış; değişiklik yok"; return 0; fi
    if (( DRY_RUN )); then
        log "[DENEME] Uygulanacak targetcli komutları:"
        sed -E 's/(password=)[^ ]*/\1*****/' "$batch" | sed 's/^/    /'
        return 0
    fi
    backup_now >/dev/null
    tcli_uygula "$batch"
    # Yeni LUN'un numarası ancak şimdi belli oldu; önceden var olan istemci kayıtlarına burada bağlanır.
    eksik_eslemeler | sed "s#^#/iscsi/$C_IQN/tpg1/acls/#" >"$batch"
    if [[ -s $batch ]]; then tcli_uygula "$batch"; step_done "Yeni LUN'lar var olan istemcilere bağlandı"; fi
    # targetcli bazı hatalarda ileti yazıp 0 döner; sonuç çekirdekteki nesnelere bakılarak doğrulanır.
    local -a eksik=()
    [[ -d $(tpg) ]] || eksik+=("hedef $C_IQN")
    luns_now=$(find "$(tpg)/lun" -mindepth 2 -maxdepth 2 -type l -printf '%l\n' 2>/dev/null | xargs -r -n1 basename)
    for l in "${C_LUNS[@]}"; do
        name=$(bs_name "$l")
        bs_exists "$name" || eksik+=("backstore $name")
        grep -qxF -- "$name" <<<"$luns_now" || eksik+=("LUN eşlemesi $name")
    done
    for init in "${C_INITS[@]}"; do [[ -d $(tpg)/acls/$init ]] || eksik+=("ACL $init"); done
    for p in ${C_PORTALS[@]+"${C_PORTALS[@]}"}; do [[ -d $(tpg)/np/$p ]] || eksik+=("portal $p"); done
    # Yazılan öznitelikler de geri okunur; targetcli reddedilen değerde 0 ile çıkabilir.
    if (( C_CLUSTER )); then
        for l in "${C_LUNS[@]}"; do
            name=$(bs_name "$l")
            for attr in "${CLUSTER_ATTRS[@]}"; do
                k=${attr%%=*} v=${attr#*=}
                cur=$(bs_attr "$name" "$k")
                if [[ $cur == "$v" ]]; then continue; fi
                if trim_ozniteligi "$k" && ! trim_var "$(lun_dev "$l")"; then
                    if [[ $k == emulate_tpu ]]; then log "$name: disk TRIM desteklemiyor; emulate_tpu ve emulate_tpws açılmadı (küme kilidi için gerekli değildir)"; fi
                    continue
                fi
                # TRIM desteği diske bağlıdır; küme kilidi için gerekli değildir.
                if [[ $k == emulate_tpu || $k == emulate_tpws ]]; then warn "$name: $k=$v uygulanamadı (disk TRIM desteklemiyor olabilir); şu anki değer: ${cur:-yok}"
                else eksik+=("$name özniteliği $k=$v (okunan: ${cur:-yok})"); fi
            done
        done
    fi
    for attr in generate_node_acls=0 demo_mode_write_protect=0 cache_dynamic_acls=0 "authentication=$([[ -n $C_CHAP_USER ]] && echo 1 || echo 0)"; do
        k=${attr%%=*} v=${attr#*=}
        cur=$(cat "$(tpg)/attrib/$k" 2>/dev/null || true)
        [[ $cur == "$v" ]] || eksik+=("hedef özniteliği $k=$v (okunan: ${cur:-yok})")
    done
    if [[ -n $C_CHAP_USER ]]; then
        for init in "${C_INITS[@]}"; do
            [[ $(cat "$(tpg)/acls/$init/auth/userid" 2>/dev/null || true) == "$C_CHAP_USER" ]] || eksik+=("CHAP kullanıcısı ($init)")
        done
    fi
    while IFS= read -r d; do if [[ -n $d ]]; then eksik+=("istemci bağı: $d"); fi; done < <(eksik_eslemeler)
    if (( prune )); then
        mapfile -t fazla < <(fazla_nesneler)
        for d in "${fazla[@]+"${fazla[@]}"}"; do eksik+=("silinemeyen nesne: $d"); done
    fi
    if (( ${#eksik[@]} )); then
        show_tcli
        die "Uygulama sonrası eksik kalan nesneler: $(IFS=,; echo "${eksik[*]}") (yedek: $BACKUP_DIR)."
    fi
    step_done "iSCSI hedef yapılandırması uygulandı ve kaydedildi"
}

#------------------------------------------------------------------------------
# tune - ağ yığını ve arka uç disk G/Ç zamanlayıcısı
#------------------------------------------------------------------------------
cmd_tune() {
    local sched=mq-deadline devs="" d ch
    while (( $# )); do
        case "$1" in
            --scheduler) optval "$@"; sched=$2; shift 2 ;;
            --disks)     optval "$@"; devs=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ $sched =~ ^(mq-deadline|none|kyber|bfq)$ ]] || die_usage "--scheduler mq-deadline|none|kyber|bfq"
    for d in ${devs//,/ }; do
        [[ $d =~ ^(sd[a-z]+|nvme[0-9]+n[0-9]+|vd[a-z]+|dm-[0-9]+)$ ]] || die_usage "Geçersiz disk: $d (ör. sdb,nvme1n1)"
    done
    require_root "tune"
    CHANGED=0
    write_if_changed "$SYSCTL_FILE" 0644 root:root <<'EOF'
# iscsi-target: iSCSI hedef sunucusu ağ ayarları
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 4194304
net.core.wmem_default = 4194304
net.ipv4.tcp_rmem = 4096 4194304 16777216
net.ipv4.tcp_wmem = 4096 4194304 16777216
net.core.netdev_max_backlog = 50000
net.core.somaxconn = 4096
net.ipv4.tcp_keepalive_time = 10
net.ipv4.tcp_keepalive_intvl = 10
net.ipv4.tcp_keepalive_probes = 6
EOF
    if (( CHANGED )); then run sysctl -q -p "$SYSCTL_FILE"; step_done "sysctl ayarları uygulandı"; fi
    if [[ -n $devs ]]; then
        local rules="" eski
        # Daha önce başka diskler için yazılmış kurallar korunur.
        if [[ -r $UDEV_FILE ]]; then
            while IFS= read -r eski; do
                [[ $eski =~ KERNEL==\"([^\"]+)\" ]] || continue
                if [[ " ${devs//,/ } " != *" ${BASH_REMATCH[1]} "* ]]; then rules+="$eski"$'\n'; fi
            done <"$UDEV_FILE"
        fi
        for d in ${devs//,/ }; do
            rules+="ACTION==\"add|change\", KERNEL==\"$d\", ATTR{queue/scheduler}=\"$sched\""$'\n'
        done
        CHANGED=0
        write_if_changed "$UDEV_FILE" 0644 root:root < <(printf '# iscsi-target: arka uç disk G/Ç zamanlayıcısı\n%s' "$rules")
        ch=$CHANGED
        for d in ${devs//,/ }; do
            [[ -w /sys/block/$d/queue/scheduler ]] || { warn "/sys/block/$d yok; kural açılışta uygulanacak."; continue; }
            if grep -q "\[$sched\]" "/sys/block/$d/queue/scheduler"; then step_skip "$d zamanlayıcısı zaten $sched"
            else
                if (( DRY_RUN )); then printf '[DENEME] echo %s > /sys/block/%s/queue/scheduler\n' "$sched" "$d"
                else printf '%s' "$sched" >"/sys/block/$d/queue/scheduler"; fi
                step_done "$d zamanlayıcısı: $sched"
            fi
        done
        (( ! ch )) || run udevadm control --reload-rules
    fi
}

#------------------------------------------------------------------------------
# status / client-info
#------------------------------------------------------------------------------
cmd_status() {
    (( $# == 0 )) || die_usage "status seçenek almaz."
    need_cmd targetcli
    section "target.service"
    printf '  %s\n' "$(systemctl is-active target.service 2>/dev/null || true) / $(systemctl is-enabled target.service 2>/dev/null || true)"
    section "Yapılandırma"
    targetcli ls / 2>/dev/null || warn "targetcli ls çalışmadı (root gerekir)."
    section "Etkin oturumlar"
    targetcli sessions 2>/dev/null || true
    section "Dinlenen portallar"
    ss -Hltn 'sport = :3260' 2>/dev/null | awk '{ print "  " $4 }' || true
}

cmd_client_info() {
    local cfg=""
    while (( $# )); do
        case "$1" in
            --config) optval "$@"; cfg=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $cfg ]] || die_usage "--config DOSYA zorunlu."
    load_config "$cfg"
    local p first=${C_PORTALS[0]:-SUNUCU_IP:3260}
    cat <<EOF
# --- İstemci (initiator) tarafında ---
# 1) Her istemcinin /etc/iscsi/initiatorname.iscsi değeri yapılandırmadaki initiator
#    satırlarından biri olmalıdır:
$(printf '#      InitiatorName=%s\n' "${C_INITS[@]}")
dnf install -y iscsi-initiator-utils device-mapper-multipath
EOF
    # Düğüm kaydı keşifle oluşur; CHAP ayarı ondan önce yazılamaz.
    printf '# 2) Keşif:\n'
    for p in "${C_PORTALS[@]:-$first}"; do printf 'iscsiadm -m discovery -t sendtargets -p %s\n' "$p"; done
    if [[ -n $C_CHAP_USER ]]; then
        cat <<EOF
# 3) CHAP (parolayı dosyadan elle girin; bu çıktıya yazılmaz):
iscsiadm -m node -T $C_IQN -o update -n node.session.auth.authmethod -v CHAP
iscsiadm -m node -T $C_IQN -o update -n node.session.auth.username -v $C_CHAP_USER
iscsiadm -m node -T $C_IQN -o update -n node.session.auth.password -v '<PAROLA>'
EOF
    fi
    printf '# 4) Oturum:\niscsiadm -m node -T %s --login\niscsiadm -m node -T %s -o update -n node.startup -v automatic\n' "$C_IQN" "$C_IQN"
    (( ${#C_PORTALS[@]} < 2 )) || cat <<'EOF'
# 5) Birden çok portal var: çok yolluluk
mpathconf --enable --with_multipathd y
cat >>/etc/multipath.conf <<'MP'
devices {
    device {
        vendor "LIO-ORG"
        product ".*"
        path_grouping_policy "multibus"
        path_selector "round-robin 0"
        no_path_retry 12
        failback immediate
    }
}
MP
systemctl restart multipathd && multipath -ll
EOF
}

#------------------------------------------------------------------------------
# backup / restore / example-config
#------------------------------------------------------------------------------
backup_now() {
    [[ -f $SAVECONF ]] || { warn "$SAVECONF yok; yedeklenecek yapılandırma yok."; return 0; }
    run install -d -m 0700 "$BACKUP_DIR"
    local b
    b="$BACKUP_DIR/saveconfig-$(timestamp).json"
    [[ ! -e $b ]] || b="$b.$$"
    run install -m 0600 "$SAVECONF" "$b"
    step_done "Yedek alındı: $b"
    printf '%s\n' "$b"
}

cmd_backup() {
    local keep=20
    while (( $# )); do
        case "$1" in
            --keep) optval "$@"; keep=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    is_uint "$keep" || die_usage "--keep tam sayı olmalı."
    require_root "backup"
    if [[ -f $SAVECONF ]] && compgen -G "$BACKUP_DIR/saveconfig-*.json" >/dev/null && cmp -s "$SAVECONF" "$(find "$BACKUP_DIR" -maxdepth 1 -name 'saveconfig-*.json*' -printf '%T@ %p\n' | sort -rn | awk 'NR == 1 { print $2 }')" && (( ! FORCE )); then
        step_skip "Son yedek güncel yapılandırmayla aynı"
    else
        backup_now >/dev/null
    fi
    if (( keep > 0 )) && [[ -d $BACKUP_DIR ]]; then
        find "$BACKUP_DIR" -maxdepth 1 -name 'saveconfig-*.json*' -printf '%T@ %p\n' 2>/dev/null | sort -rn | awk -v k="$keep" 'NR > k { print $2 }' |
            while IFS= read -r f; do run rm -f -- "$f"; done
    fi
}

cmd_restore() {
    local f=${1:-}
    [[ -f $f ]] || die_usage "Geri yüklenecek saveconfig JSON dosyası zorunlu."
    require_root "restore"
    need_cmd targetcli
    if [[ -f $SAVECONF ]] && cmp -s "$f" "$SAVECONF" && (( ! FORCE )); then step_skip "Etkin yapılandırma zaten bu dosyayla aynı"; return 0; fi
    warn "Etkin iSCSI yapılandırması TAMAMEN değiştirilecek; bağlı istemcilerin oturumları kopar."
    confirm "$f geri yüklensin mi?"
    backup_now >/dev/null
    load_lio
    run targetcli restoreconfig "$f" clear_existing=true
    run targetcli saveconfig
    step_done "Yapılandırma geri yüklendi: $f"
}

cmd_example_config() {
    no_args "$@"
    cat <<'EOF'
# iscsi-target yapılandırma örneği (apply --config DOSYA)
iqn       = iqn.2026-09.local.ornek:depo01
portal    = 172.16.16.248:3260        # birden çok portal: çok yollu erişim
portal    = 192.168.251.248:3260
lun       = vg_data01/lv_ha_shared01:100G
lun       = vg_data01/lv_ha_shared02:200G
# lun     = /dev/mapper/mpatha        # hazır blok aygıt da olabilir
create_lv = yes                        # LV yoksa BOYUT ile oluştur
initiator = iqn.1994-05.local.ornek:dugum01
initiator = iqn.1994-05.local.ornek:dugum02
cluster   = yes                        # SCSI-3 PR, CAW, yazma önbelleği kapalı (Pacemaker/GFS2/Oracle RAC)
# chap_user          = iscsi_kullanici
# chap_password_file = /root/.iscsi-chap   # 0600, 12-16 karakter
EOF
}

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    install [--no-firewall]
        targetcli'yi (eksikse) kurar, target hizmetini etkinleştirir,
        güvenlik duvarında iscsi-target hizmetini açar.

    example-config
        Örnek yapılandırma dosyasını yazdırır.

    apply --config DOSYA [--prune]
        Yapılandırmayı bildirimsel olarak uygular: gerekirse LV oluşturur,
        backstore, hedef, portal, LUN eşlemesi, initiator ACL'leri, küme
        öznitelikleri (cluster = yes) ve CHAP. Mevcut durum configfs'ten
        okunur; yalnızca eksik/farklı olanlar uygulanır, hiç fark yoksa
        hiçbir şey yapılmaz. Değişiklikten önce saveconfig.json yedeklenir.
        Hedefte olup dosyada olmayan ACL, LUN ve portallar uyarı olarak
        yazılır; --prune verilirse onay alınarak silinir.
        Dinamik (herkese açık) ACL bilerek desteklenmez.

    tune [--disks sdb,sdc] [--scheduler mq-deadline]
        iSCSI için ağ yığını sysctl ayarlarını ve arka uç disklerin G/Ç
        zamanlayıcısını (kalıcı udev kuralıyla) uygular; yalnız değişiklik
        varsa yeniden yükler.

    status
        Hizmet, yapılandırma ağacı, etkin oturumlar ve dinlenen portallar.

    client-info --config DOSYA
        İstemcilerde çalıştırılacak iscsiadm ve çok yolluluk komutlarını üretir.

    backup [--keep 20]
        saveconfig.json'u $BACKUP_DIR altına yedekler (son yedekle aynıysa atlar).

    restore YEDEK.json
        Yedekten geri yükler (onay ister; öncesinde güncel durum yedeklenir).

ÖRNEKLER
    sudo $SCRIPT_NAME install
    $SCRIPT_NAME example-config > /etc/target/iscsi-target.conf
    sudo $SCRIPT_NAME apply --config /etc/target/iscsi-target.conf -n
    sudo $SCRIPT_NAME apply --config /etc/target/iscsi-target.conf
    sudo $SCRIPT_NAME tune --disks sdb,sdc
    $SCRIPT_NAME client-info --config /etc/target/iscsi-target.conf
EOF
}

dispatch() {
    local cmd=$1
    shift
    case "$cmd" in
        install|kur)     cmd_install "$@" ;;
        apply|uygula)    cmd_apply "$@" ;;
        tune)            cmd_tune "$@" ;;
        status|durum)    cmd_status "$@" ;;
        client-info)     cmd_client_info "$@" ;;
        backup|yedek)    cmd_backup "$@" ;;
        restore)         cmd_restore "$@" ;;
        example-config)  cmd_example_config "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
