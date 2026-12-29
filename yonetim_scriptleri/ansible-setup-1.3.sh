#!/usr/bin/env bash
#==============================================================================
#  İsim          : ansible-setup-1.3.sh
#  Açıklama      : ansible-core paketini eksikse kurar; Ansible koleksiyonlarını
#                  hazır listelerden (Red Hat, ağ, ara katman, platform), düz
#                  liste ya da requirements.yml dosyasından veya adla kurar,
#                  zaten kurulu olanları atlar, istenirse günceller ya da
#                  yeniden kurar; linux-system-roles başta olmak üzere Galaxy
#                  rollerini kurar; koleksiyon arşivlerini bağımlılıklarıyla
#                  indirerek internetsiz sistemler için ayna hazırlar ve bu
#                  aynadan kurulum yapar; kurulu koleksiyon ve rolleri raporlar.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2022-02-07
#  Güncelleme    : 2026-12-25
#  Sürüm         : 1.3
#  Gereksinimler : bash >= 4.4, ansible-core (ansible-galaxy), python3
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : ansible-setup-1.3.sh <komut> [seçenekler]
#                  Yardım: ansible-setup-1.3.sh help
#
#  Yerine geçtiği scriptler:
#    ansible-setup-1.1.sh, ansible-setup-1.2.sh (önceki sürüm),
#    ansible-collections.getir.sh, ansible-collections.txt, rhel-system-roles-
#    install.sh
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="1.3"
readonly SCRIPT_FIRST_DATE="2022-02-07"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='ansible-core, Ansible koleksiyonları ve Galaxy rollerinin idempotent kurulumu ve çevrimdışı ayna hazırlığı'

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
# ansible-setup - ansible-core, koleksiyon ve rol kurulumu / çevrimdışı ayna
#==============================================================================
readonly PRESET_RH=(ansible.posix ansible.utils ansible.netcommon community.general
    redhat.rhel_system_roles redhat.rhel_idm redhat.satellite redhat.satellite_operations
    redhat.openshift redhat.rhv kubernetes.core containers.podman)
readonly PRESET_NETWORK=(ansible.netcommon ansible.network ansible.utils ansible.yang ansible.snmp
    ansible.security frr.frr openvswitch.openvswitch)
readonly PRESET_MIDDLEWARE=(redhat.eap redhat.jboss_eap redhat.jboss_data_grid redhat.amq_broker
    redhat.sso redhat.runtimes_common nginxinc.nginx_core)
readonly PRESET_PLATFORM=(ansible.controller ansible.tower ansible.windows microsoft.ad microsoft.sql
    vmware.vmware_rest cloud.terraform dellemc.openmanage ibm.qradar delinea.core sensu.sensu_go
    opensvc.cluster monitorapp.monitorapp_waf)
readonly PRESET_LSR_ROLES=(certificate cockpit crypto_policies firewall ha_cluster image_builder kdump
    kernel_settings logging metrics nbde_client nbde_server network postfix selinux ssh storage
    timesync tlog tuned vpn)

PY=""

#------------------------------------------------------------------------------
# Yardımcılar
#------------------------------------------------------------------------------
need_galaxy() {
    have_cmd ansible-galaxy || die "ansible-galaxy bulunamadı. Kurmak için: sudo $SCRIPT_NAME core"
    PY=$(find_python) || die "python3 gerekli."
}

valid_fqcn() { [[ $1 =~ ^[a-z0-9_]+\.[a-z0-9_]+([:=]=?[0-9A-Za-z.*<>=,!-]+)?$ ]]; }

preset_list() {  # ad -> satır satır koleksiyon
    local p
    for p in ${1//,/ }; do
        case "$p" in
            rh)         printf '%s\n' "${PRESET_RH[@]}" ;;
            network)    printf '%s\n' "${PRESET_NETWORK[@]}" ;;
            middleware) printf '%s\n' "${PRESET_MIDDLEWARE[@]}" ;;
            platform)   printf '%s\n' "${PRESET_PLATFORM[@]}" ;;
            all)        printf '%s\n' "${PRESET_RH[@]}" "${PRESET_NETWORK[@]}" "${PRESET_MIDDLEWARE[@]}" "${PRESET_PLATFORM[@]}" ;;
            *) die_usage "Bilinmeyen hazır liste: $p (rh, network, middleware, platform, all)" ;;
        esac
    done
}

# "ad.alan:1.2.3" ya da "ad.alan==1.2.3" -> 1.2.3; aralık (>=1.2 gibi) ya da sürümsüz -> boş, 1 döner.
exact_version() {
    local s=${1#"${1%%[:=]*}"}
    while [[ $s == [:=]* ]]; do s=${s#?}; done
    [[ $s =~ ^[0-9][0-9A-Za-z.+-]*$ ]] || return 1
    printf '%s' "$s"
}
has_version_spec() { [[ $1 == *[:=]* ]]; }

list_file() {  # yorum ve boş satırları atarak ad listesi
    [[ -r $1 ]] || die_usage "Liste dosyası okunamıyor: $1"
    sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$1" | awk 'NF'
}

# Verilen arşivlere, aynı dizindeki bağımlılık arşivlerini ekler (kurulu olanlar hariç).
arsiv_bagimliliklari() {  # dizin kurulu_listesi arşiv...
    "$PY" - "$@" <<'PY'
import glob, json, os, re, sys, tarfile
dizin, kurulu, sira = sys.argv[1], sys.argv[2], sys.argv[3:]
kurulu = set(s.split()[0] for s in kurulu.splitlines() if s.split())


def surum(yol):
    ek = os.path.basename(yol)[:-7].split("-", 2)[2]
    return [int(x) if x.isdigit() else 0 for x in re.split(r"[.+-]", ek)[:3]]


sonuc, adlar = [], set()
while sira:
    yol = sira.pop(0)
    ad = ".".join(os.path.basename(yol).split("-", 2)[:2])
    if ad in adlar:
        continue
    adlar.add(ad)
    sonuc.append(yol)
    try:
        with tarfile.open(yol) as t:
            bag = json.loads(t.extractfile("MANIFEST.json").read().decode("utf-8"))["collection_info"].get("dependencies") or {}
    except (OSError, KeyError, ValueError, AttributeError, tarfile.TarError):
        continue
    for b in sorted(bag):
        if b in adlar or b in kurulu:
            continue
        aday = glob.glob(os.path.join(glob.escape(dizin), b.replace(".", "-", 1) + "-*.tar.gz"))
        if aday:
            sira.append(max(aday, key=surum))
print("\n".join(sonuc))
PY
}

# Kurulu koleksiyonlar: "ad sürüm" (tüm koleksiyon yollarından; yalnız ilk görülen)
installed_collections() {
    local extra=()
    [[ -z ${1:-} ]] || extra=(-p "$1")
    ansible-galaxy collection list --format json "${extra[@]+"${extra[@]}"}" 2>/dev/null |
        HEDEF=${1:-} "$PY" -c '
import json, os, sys
hedef = os.environ.get("HEDEF")
if hedef:
    hedef = os.path.realpath(hedef)
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
seen = set()
for path, cols in d.items():
    # --path verildiyse yalniz o dizindekiler sayilir; list -p varsayilan yollari da listeler.
    if hedef and os.path.realpath(path) not in (hedef, os.path.join(hedef, "ansible_collections")):
        continue
    for name, meta in cols.items():
        if name not in seen:
            seen.add(name)
            print(name, (meta or {}).get("version", "?"))
' || true
}

installed_roles() {
    local extra=()
    [[ -z ${1:-} ]] || extra=(-p "$1")
    ansible-galaxy role list "${extra[@]+"${extra[@]}"}" 2>/dev/null | awk -F'[ ,]+' '/^- / { print $2, $3 }' || true
}

collect_names() {  # --preset / --file / konumsal adlar -> NAMES dizisi
    local preset=$1 file=$2
    shift 2
    local p
    NAMES=()
    for p in ${preset//,/ }; do
        [[ $p =~ ^(rh|network|middleware|platform|all)$ ]] || die_usage "Bilinmeyen hazır liste: $p (rh, network, middleware, platform, all)"
    done
    [[ -z $file || -r $file ]] || die_usage "Liste dosyası okunamıyor: $file"
    if [[ -n $preset ]]; then mapfile -t -O "${#NAMES[@]}" NAMES < <(preset_list "$preset"); fi
    if [[ -n $file ]]; then mapfile -t -O "${#NAMES[@]}" NAMES < <(list_file "$file"); fi
    NAMES+=("$@")
    (( ${#NAMES[@]} )) || die_usage "Kurulacak ad yok: --preset, --file ya da ad verin."
    mapfile -t NAMES < <(printf '%s\n' "${NAMES[@]}" | awk '!seen[$0]++')
}

#------------------------------------------------------------------------------
# core
#------------------------------------------------------------------------------
cmd_core() {
    (( $# == 0 )) || die_usage "core seçenek almaz."
    require_root "core"
    ensure_pkgs ansible-core
    if have_cmd ansible; then log "$(ansible --version 2>/dev/null | head -n1)"; fi
}

#------------------------------------------------------------------------------
# collections
#------------------------------------------------------------------------------
cmd_collections() {
    local preset="" file="" path="" server="" offline="" upgrade=0 n inst name want cur rc=0 failed=0 ok=0 skip=0
    local -a pos=() gargs=() arsivler=() hepsi=()
    while (( $# )); do
        case "$1" in
            --preset)      optval "$@"; preset=$2; shift 2 ;;
            --file)        optval "$@"; file=$2; shift 2 ;;
            --path|-p)     optval "$@"; path=$2; shift 2 ;;
            --server)      optval "$@"; server=$2; shift 2 ;;
            --offline-dir) optval "$@"; offline=$2; shift 2 ;;
            --upgrade)     upgrade=1; shift ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) pos+=("$1"); shift ;;
        esac
    done
    [[ -z $server || $server =~ ^https?:// ]] || die_usage "--server http(s):// ile başlamalı."
    [[ -z $offline || -d $offline ]] || die_usage "Çevrimdışı dizin yok: $offline"
    need_galaxy
    # Verilmezse, başka bir yolda kurulu olan koleksiyon bu yola kurulmaz ("Nothing to do").
    if [[ -n $path ]]; then export ANSIBLE_COLLECTIONS_PATH=$path; fi
    # requirements.yml doğrudan ansible-galaxy'ye verilir (kurulu olanları kendisi atlar).
    if [[ $file == *.yml || $file == *.yaml ]]; then
        [[ -r $file ]] || die_usage "Dosya okunamıyor: $file"
        [[ -z $offline ]] || die_usage "--offline-dir, requirements.yml ile birlikte kullanılamaz. Ayna dizinindeki dosya için: cd $offline && ansible-galaxy collection install -r requirements.yml"
        gargs=(collection install -r "$file")
        [[ -z $path ]] || gargs+=(-p "$path")
        [[ -z $server ]] || gargs+=(--server "$server")
        (( ! FORCE )) || gargs+=(--force)
        (( ! upgrade )) || gargs+=(--upgrade)
        run ansible-galaxy "${gargs[@]}"
        step_done "requirements dosyası işlendi: $file"
        return 0
    fi
    collect_names "$preset" "$file" "${pos[@]+"${pos[@]}"}"
    for n in "${NAMES[@]}"; do valid_fqcn "$n" || die_usage "Geçersiz koleksiyon adı: '$n' (ad.alan[:sürüm])"; done
    inst=$(installed_collections "$path")
    for n in "${NAMES[@]}"; do
        name=${n%%[:=]*}
        want=$(exact_version "$n") || want=""
        cur=$(awk -v n="$name" '$1 == n { print $2; exit }' <<<"$inst")
        if (( ! FORCE && ! upgrade )) && [[ -n $cur ]]; then
            if [[ $cur == "$want" ]] || ! has_version_spec "$n"; then
                step_skip "$name zaten kurulu ($cur)"
                skip=$(( skip + 1 )); continue
            fi
            if [[ -z $want && -n $offline ]]; then :
            elif [[ -n $want ]]; then log "$name: kurulu sürüm $cur, istenen $want; değiştirilecek."
            else log "$name: kurulu sürüm $cur; '$n' koşuluna uygunluğunu ansible-galaxy denetler."; fi
        fi
        if [[ -n $offline && -z $want ]] && has_version_spec "$n"; then
            warn "$n: --offline-dir ile sürüm aralığı kullanılamaz; tam sürüm verin (ör. $name:1.2.3)."
            failed=$(( failed + 1 )); continue
        fi
        gargs=(collection install)
        if [[ -n $offline ]]; then
            local tarball
            tarball=$(find "$offline" -maxdepth 1 -name "${name/./-}-${want:-*}.tar.gz" -printf '%f\n' 2>/dev/null | sort -V | tail -n1)
            [[ -n $tarball ]] || { warn "$name${want:+ $want} için arşiv yok: $offline"; failed=$(( failed + 1 )); continue; }
            arsivler+=("$offline/$tarball")
            continue
        else
            gargs+=("$n")
            [[ -z $server ]] || gargs+=(--server "$server")
        fi
        [[ -z $path ]] || gargs+=(-p "$path")
        (( ! FORCE )) || gargs+=(--force)
        (( ! upgrade )) || gargs+=(--upgrade)
        rc=0
        run ansible-galaxy "${gargs[@]}" || rc=$?
        if (( rc )); then warn "$name kurulamadı (çıkış $rc)"; failed=$(( failed + 1 ))
        else step_done "$name kuruldu"; ok=$(( ok + 1 )); fi
    done
    if (( ${#arsivler[@]} )); then
        # Bağımlılıklar ancak aynı komutta verilirse internetsiz çözülür.
        mapfile -t hepsi < <(arsiv_bagimliliklari "$offline" "$inst" "${arsivler[@]}")
        gargs=(collection install "${hepsi[@]}")
        if [[ $(ansible-galaxy collection install --help 2>/dev/null) == *--offline* ]]; then gargs+=(--offline); fi
        [[ -z $path ]] || gargs+=(-p "$path")
        (( ! FORCE )) || gargs+=(--force)
        (( ! upgrade )) || gargs+=(--upgrade)
        if run ansible-galaxy "${gargs[@]}"; then ok=$(( ok + ${#arsivler[@]} )); step_done "${#hepsi[@]} arşiv kuruldu (bağımlılıklar dahil)"
        else warn "Çevrimdışı kurulum başarısız; bağımlılık arşivi eksik olabilir: $offline"; failed=$(( failed + ${#arsivler[@]} )); fi
    fi
    if [[ -n $path ]] && (( ok && ! DRY_RUN )); then
        inst=$(installed_collections "$path")
        for n in "${NAMES[@]}"; do
            name=${n%%[:=]*}
            if [[ -z $(awk -v n="$name" '$1 == n { print $2; exit }' <<<"$inst") ]]; then warn "$name $path altında bulunamadı (başka bir yolda kurulu olabilir; -f ile yeniden deneyin)."; failed=$(( failed + 1 )); fi
        done
    fi
    log "Özet: $ok kuruldu, $skip zaten kurulu, $failed başarısız"
    if (( failed )); then
        warn "redhat.* ve bazı sertifikalı koleksiyonlar yalnızca Automation Hub'dan gelir; ansible.cfg [galaxy] server_list ve belirteç ayarını denetleyin."
        exit 1
    fi
}

#------------------------------------------------------------------------------
# roles
#------------------------------------------------------------------------------
cmd_roles() {
    local preset="" file="" path="" n inst cur force failed=0 ok=0 skip=0 rc
    local -a pos=() gargs=()
    while (( $# )); do
        case "$1" in
            --preset)  optval "$@"; preset=$2; shift 2 ;;
            --file)    optval "$@"; file=$2; shift 2 ;;
            --path|-p) optval "$@"; path=$2; shift 2 ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) pos+=("$1"); shift ;;
        esac
    done
    need_galaxy
    NAMES=()
    if [[ -n $preset ]]; then
        [[ $preset == linux-system-roles ]] || die_usage "Rol hazır listesi: linux-system-roles"
        for n in "${PRESET_LSR_ROLES[@]}"; do NAMES+=("linux-system-roles.$n"); done
    fi
    [[ -z $file || -r $file ]] || die_usage "Liste dosyası okunamıyor: $file"
    if [[ -n $file ]]; then mapfile -t -O "${#NAMES[@]}" NAMES < <(list_file "$file"); fi
    NAMES+=("${pos[@]+"${pos[@]}"}")
    (( ${#NAMES[@]} )) || die_usage "Kurulacak rol yok: --preset linux-system-roles, --file ya da ad verin."
    for n in "${NAMES[@]}"; do [[ $n =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(,[0-9A-Za-z.-]+)?$ ]] || die_usage "Geçersiz rol adı: '$n'"; done
    if [[ -n $preset ]] && have_cmd rpm && rpm -q rhel-system-roles >/dev/null 2>&1; then
        log "Not: rhel-system-roles paketi kurulu; aynı roller rhel-system-roles.* adıyla zaten mevcut."
    fi
    inst=$(installed_roles "$path")
    for n in "${NAMES[@]}"; do
        cur=$(awk -v n="${n%%,*}" '$1 == n { print $2; exit }' <<<"$inst")
        force=$FORCE
        if [[ -n $cur ]] && (( ! FORCE )); then
            if [[ $n != *,* || ${n#*,} == "$cur" ]]; then step_skip "${n%%,*} zaten kurulu ($cur)"; skip=$(( skip + 1 )); continue; fi
            # ansible-galaxy kurulu rolün sürümünü yalnız --force ile değiştirir.
            log "${n%%,*}: kurulu sürüm $cur, istenen ${n#*,}; değiştirilecek."
            force=1
        fi
        gargs=(role install "$n")
        [[ -z $path ]] || gargs+=(-p "$path")
        (( ! force )) || gargs+=(--force)
        rc=0
        run ansible-galaxy "${gargs[@]}" || rc=$?
        if (( rc )); then warn "$n kurulamadı (çıkış $rc)"; failed=$(( failed + 1 )); else step_done "$n kuruldu"; ok=$(( ok + 1 )); fi
    done
    log "Özet: $ok kuruldu, $skip zaten kurulu, $failed başarısız"
    (( failed == 0 )) || exit 1
}

#------------------------------------------------------------------------------
# download - çevrimdışı kurulum için arşivleri indirir
#------------------------------------------------------------------------------
gen_requirements() {  # dizin
    printf 'collections:\n'
    find "$1" -maxdepth 1 -name '*.tar.gz' -printf '%f\n' | sort -V | awk '
        match($0, /-[0-9]+\.[0-9]+\.[0-9]+/) {
            ad = substr($0, 1, RSTART - 1); sur = substr($0, RSTART + 1); sub(/\.tar\.gz$/, "", sur)
            if (!(ad in d)) sira[++n] = ad
            d[ad] = $0; v[ad] = sur
        }
        END { for (i = 1; i <= n; i++) printf "- name: %s\n  version: %s\n", d[sira[i]], v[sira[i]] }'
}

cmd_download() {
    local preset="" file="" dest="" server="" n have_it
    local -a pos=() gargs=()
    while (( $# )); do
        case "$1" in
            --preset) optval "$@"; preset=$2; shift 2 ;;
            --file)   optval "$@"; file=$2; shift 2 ;;
            --dest)   optval "$@"; dest=$2; shift 2 ;;
            --server) optval "$@"; server=$2; shift 2 ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) pos+=("$1"); shift ;;
        esac
    done
    [[ -n $dest ]] || die_usage "--dest DİZİN zorunlu."
    [[ -z $server || $server =~ ^https?:// ]] || die_usage "--server http(s):// ile başlamalı."
    need_galaxy
    collect_names "$preset" "$file" "${pos[@]+"${pos[@]}"}"
    for n in "${NAMES[@]}"; do valid_fqcn "$n" || die_usage "Geçersiz koleksiyon adı: '$n'"; done
    ensure_new_dir "$dest" 0755
    local -a todo=()
    for n in "${NAMES[@]}"; do
        local base=${n%%[:=]*} want
        want=$(exact_version "$n") || want=""
        have_it=$(find "$dest" -maxdepth 1 -name "${base/./-}-${want:-*}.tar.gz" -print -quit 2>/dev/null || true)
        # Sürüm aralığı istenmişse eldeki arşivin uyup uymadığı bilinemez; ansible-galaxy'ye bırakılır.
        if [[ -n $have_it ]] && (( ! FORCE )) && { [[ -n $want ]] || ! has_version_spec "$n"; }; then step_skip "${n%%[:=]*} zaten indirilmiş: ${have_it##*/}"; else todo+=("$n"); fi
    done
    (( ${#todo[@]} )) || return 0
    gargs=(collection download -p "$dest" "${todo[@]}")
    [[ -z $server ]] || gargs+=(--server "$server")
    run ansible-galaxy "${gargs[@]}" || die "İndirme başarısız."
    # ansible-galaxy requirements.yml dosyasına yalnız SON indirilenleri yazar; dizindeki bütün
    # koleksiyonların en yeni arşivlerini içerecek biçimde yeniden üretilir.
    if (( ! DRY_RUN )); then write_if_changed "$dest/requirements.yml" 0644 < <(gen_requirements "$dest"); fi
    step_done "${#todo[@]} koleksiyon (bağımlılıklarıyla) indirildi: $dest"
    log "Hedef sistemde: $SCRIPT_NAME collections --offline-dir $dest --file LİSTE  ya da  cd $dest && ansible-galaxy collection install -r requirements.yml"
}

#------------------------------------------------------------------------------
# status
#------------------------------------------------------------------------------
cmd_status() {
    local path=""
    while (( $# )); do
        case "$1" in
            --path|-p) optval "$@"; path=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    section "Ansible"
    if have_cmd ansible; then ansible --version 2>/dev/null | sed -n '1p;/config file/p;/collection location/p;/python version/p' | sed 's/^/  /'
    else printf '  ansible-core KURULU DEĞİL\n'; exit 1; fi
    need_galaxy
    section "Koleksiyonlar"
    installed_collections "$path" | sort | awk '{ printf "  %-40s %s\n", $1, $2 } END { printf "  (toplam %d)\n", NR }'
    section "Roller"
    installed_roles "$path" | sort | awk '{ printf "  %-40s %s\n", $1, $2 } END { printf "  (toplam %d)\n", NR }'
}

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    core
        ansible-core paketini (eksikse) kurar.

    collections [--preset LİSTE] [--file DOSYA] [AD[:SÜRÜM] ...]
                [--path DİZİN] [--server URL] [--offline-dir DİZİN] [--upgrade]
        Koleksiyonları kurar; kurulu olanlar atlanır (-f ile yeniden kurulur,
        --upgrade ile güncellenir). --file düz liste (satır başına bir ad, #
        yorum) ya da requirements.yml olabilir. --offline-dir, download ile
        indirilmiş arşivlerden internetsiz kurulum yapar.

    roles [--preset linux-system-roles] [--file DOSYA] [AD ...] [--path DİZİN]
        Galaxy rollerini kurar; kurulu olanlar atlanır.

    download --dest DİZİN [--preset LİSTE] [--file DOSYA] [AD ...] [--server URL]
        Koleksiyon arşivlerini bağımlılıklarıyla indirir (çevrimdışı ayna);
        zaten indirilmiş olanlar atlanır.

    status [--path DİZİN]
        ansible sürümü, yapılandırma, kurulu koleksiyon ve roller.

HAZIR LİSTELER (--preset, virgülle birleştirilebilir)
    rh          ${PRESET_RH[*]}
    network     ${PRESET_NETWORK[*]}
    middleware  ${PRESET_MIDDLEWARE[*]}
    platform    ${PRESET_PLATFORM[*]}
    all         yukarıdakilerin tümü
    linux-system-roles (roles için)  ${#PRESET_LSR_ROLES[@]} rol: ${PRESET_LSR_ROLES[*]}

NOTLAR
    * redhat.* ve sertifikalı koleksiyonlar Red Hat Automation Hub'dan gelir;
      ansible.cfg içinde [galaxy] server_list ve belirteç tanımlı olmalıdır.
      Belirteç bu scripte argüman olarak verilmez.
    * Kurulum hedefi varsayılan olarak ansible'ın collections_path ayarıdır
      (çoğunlukla ~/.ansible/collections).

ÖRNEKLER
    sudo $SCRIPT_NAME core
    $SCRIPT_NAME collections --preset rh,network
    $SCRIPT_NAME collections 'community.general:>=8.0.0' ansible.posix
    $SCRIPT_NAME collections --file requirements.yml -p ./collections
    $SCRIPT_NAME roles --preset linux-system-roles
    $SCRIPT_NAME download --preset rh --dest /srv/ansible-ayna
    $SCRIPT_NAME collections --preset rh --offline-dir /srv/ansible-ayna
EOF
}

dispatch() {
    local cmd=$1
    shift
    case "$cmd" in
        core)           cmd_core "$@" ;;
        collections)    cmd_collections "$@" ;;
        roles)          cmd_roles "$@" ;;
        download)       cmd_download "$@" ;;
        status|durum)   cmd_status "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
