#!/usr/bin/env bash
#==============================================================================
#  İsim          : cpu-power-manager-2.3.sh
#  Açıklama      : CPU güç ve frekans yönetimi. Çekirdek başına
#                  governor/frekans/çevrimiçi durumunu, turbo, EPP ve etkin güç
#                  profilini raporlar; governor ayarlar; frekansı sınırlar ya da
#                  en düşük/en yüksek değere sabitler; çekirdekleri
#                  çevrimiçi/çevrimdışı yapar; turboyu açar/kapatır;
#                  energy_performance_preference ayarlar; tuned ya da power-
#                  profiles-daemon profilini değiştirir; CPU topolojisini
#                  (fiziksel çekirdek, Hyper-Threading, NUMA) gösterir; pil
#                  eşiğin altına düşünce çekirdek kapatıp tasarruf kipine geçer
#                  ve bunu systemd zamanlayıcısıyla otomatikleştirir.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2017-05-12
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.3
#  Gereksinimler : bash >= 4.4, coreutils; isteğe bağlı: lscpu, tuned-adm,
#                  powerprofilesctl, systemd
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : cpu-power-manager-2.3.sh <komut> [seçenekler]
#                  Yardım: cpu-power-manager-2.3.sh help
#
#  Yerine geçtiği scriptler:
#    cpu-power-manager-2.1.sh, cpu-power-manager-2.2.sh (önceki sürüm),
#    cpu-ac.sh, cpu-hiz-ayarlama.sh, cpu-kapa.sh, cpu-power-manager-1.0.sh, cpu-
#    speed.sh, cpu.sh, cpu_power_manager.sh, cpu_type.sh, cpuhiz, cpuhiz1,
#    cpupow, cpuset, cpuset-1.sh, cpuset.sh, cpuset1.sh
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.3"
readonly SCRIPT_FIRST_DATE="2017-05-12"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='CPU güç yönetimi: governor, frekans sınırı, çekirdek aç/kapa, turbo, EPP, güç profili ve pile göre otomatik tasarruf'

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
# cpu-power-manager - komutlar
#==============================================================================
readonly CPU_SYSFS="/sys/devices/system/cpu"
readonly PWR_SYSFS="/sys/class/power_supply"
readonly BAT_UNIT="cpu-power-manager-battery"

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    status                                                      (durum)
        Çekirdek başına governor, anlık/min/max frekans, çevrimiçi durum;
        sürücü, turbo, EPP ve etkin güç profili.
    governor <ad>                                               (gov)
        Tüm çekirdeklerde scaling_governor (ör. performance, powersave, schedutil).
    freq [--min F] [--max F] | --reset | --pin min|max          (frekans)
        Frekans sınırı. Biçim: 2.4GHz, 2400MHz, 2400000 (kHz). --pin tüm
        çekirdekleri donanımın en düşük/en yüksek frekansına sabitler.
    cores on|off <hepsi|N|A-B>                                  (cekirdek)
        Çekirdekleri çevrimiçi/çevrimdışı yapar (cpu0 kapatılamaz).
    boost on|off                                                (turbo)
    epp [<değer>]                                               (epp)
        energy_performance_preference: default, performance, balance_performance,
        balance_power, power. Değer verilmezse mevcutları gösterir.
    profile [<ad>]                                              (profil)
        power-profiles-daemon (power-saver|balanced|performance) ya da tuned
        profilini gösterir/ayarlar.
    topology                                                    (topoloji)
        Fiziksel çekirdek / Hyper-Threading / NUMA bilgisi.
    battery [--threshold 1-100] [--keep N]                      (pil)
        Pil eşiğin altında ve deşarjdaysa yalnızca N çekirdek bırakır, powersave
        ve power-saver profiline geçer; aksi hâlde her şeyi geri açar.
        Varsayılan: --threshold 40 --keep 2
    battery timer enable|disable [--interval DK] [--threshold N] [--keep N]
        Pil denetimini systemd zamanlayıcısıyla (vars. 5 dk) otomatikleştirir.

ÖRNEKLER
    $SCRIPT_NAME status
    sudo $SCRIPT_NAME governor performance
    sudo $SCRIPT_NAME freq --max 2.4GHz
    sudo $SCRIPT_NAME freq --pin min
    sudo $SCRIPT_NAME cores off 4-7
    sudo $SCRIPT_NAME boost off
    sudo $SCRIPT_NAME epp balance_power
    sudo $SCRIPT_NAME profile power-saver
    sudo $SCRIPT_NAME battery timer enable --threshold 30

NOTLAR
    * Bu ayarlar (profil hariç) çalışma zamanıdır; kalıcılık için tuned kullanın.
    * intel_pstate/amd-pstate etkin kipte yalnızca performance/powersave vardır.
EOF
}

#------------------------------------------------------------------------------
# Yardımcılar
#------------------------------------------------------------------------------
write_sysfs() {
    local value=$1 path=$2
    [[ -e $path ]] || { warn "Yol yok, atlandı: $path"; return 1; }
    if (( DRY_RUN )); then printf '[DENEME] %s <- %s (uygulanmadı)\n' "$path" "$value"; return 0; fi
    [[ -w $path ]] || { warn "Yazma izni yok: $path"; return 1; }
    printf '%s\n' "$value" >"$path" 2>/dev/null || { warn "Yazılamadı ($value -> $path); donanım desteklemiyor olabilir."; return 1; }
}
list_cpus() {
    local d n
    for d in "$CPU_SYSFS"/cpu[0-9]*; do n=${d##*/cpu}; [[ $n =~ ^[0-9]+$ ]] && printf '%s\n' "$n"; done | sort -n
}
has_cpufreq() { local c; for c in $(list_cpus); do if [[ -d $CPU_SYSFS/cpu$c/cpufreq ]]; then return 0; fi; done; return 1; }
rod() { if [[ -r $1 ]]; then cat "$1" 2>/dev/null || printf -- '-'; else printf -- '-'; fi; }
khz_to_ghz() { if [[ $1 =~ ^[0-9]+$ ]]; then awk -v k="$1" 'BEGIN { printf "%.2f", k / 1000000 }'; else printf -- '-'; fi; }
available_governors() {
    local c
    for c in $(list_cpus); do
        if [[ -r $CPU_SYSFS/cpu$c/cpufreq/scaling_available_governors ]]; then cat "$CPU_SYSFS/cpu$c/cpufreq/scaling_available_governors"; return 0; fi
    done
    return 1
}
to_khz() {
    local in=${1,,}
    [[ $in =~ ^([0-9]+(\.[0-9]+)?)(ghz|mhz|khz)?$ ]] || return 1
    awk -v n="${BASH_REMATCH[1]}" -v u="${BASH_REMATCH[3]:-khz}" 'BEGIN { m = (u == "ghz") ? 1000000 : (u == "mhz") ? 1000 : 1; printf "%d", n * m }'
}
boost_state() {
    if [[ -r $CPU_SYSFS/cpufreq/boost ]]; then [[ $(cat "$CPU_SYSFS/cpufreq/boost") == 1 ]] && echo açık || echo kapalı
    elif [[ -r $CPU_SYSFS/intel_pstate/no_turbo ]]; then [[ $(cat "$CPU_SYSFS/intel_pstate/no_turbo") == 0 ]] && echo açık || echo kapalı
    else echo desteklenmiyor; fi
}
current_profile() {
    if have_cmd powerprofilesctl; then printf 'ppd:%s' "$(powerprofilesctl get 2>/dev/null || echo -)"
    elif have_cmd tuned-adm; then printf 'tuned:%s' "$(tuned-adm active 2>/dev/null | sed -n 's/^Current active profile: //p')"
    else printf -- '-'; fi
}

#------------------------------------------------------------------------------
# status / governor / freq
#------------------------------------------------------------------------------
cmd_status() {
    local c b first drv
    (( $# == 0 )) || die_usage "status argüman almaz: $1"
    first="$(list_cpus | awk 'NR == 1')"
    drv="$(rod "$CPU_SYSFS/cpu$first/cpufreq/scaling_driver")"
    section "CPU durumu"
    printf '  %s: %s\n' "$(pad 'Çekirdek sayısı' 24)" "$(list_cpus | wc -l)"
    printf '  %s: %s\n' "$(pad 'Çevrimiçi / dışı' 24)" "$(rod "$CPU_SYSFS/online") / $(rod "$CPU_SYSFS/offline")"
    printf '  %s: %s\n' "$(pad 'cpufreq sürücüsü' 24)" "$drv"
    printf '  %s: %s\n' "$(pad 'Governor seçenekleri' 24)" "$(available_governors 2>/dev/null || echo -)"
    printf '  %s: %s\n' "$(pad 'Turbo/Boost' 24)" "$(boost_state)"
    printf '  %s: %s\n' "$(pad 'EPP (cpu0)' 24)" "$(rod "$CPU_SYSFS/cpu$first/cpufreq/energy_performance_preference")"
    printf '  %s: %s\n' "$(pad 'Güç profili' 24)" "$(current_profile)"
    if ! has_cpufreq; then warn "cpufreq arayüzü yok (sanal makine ya da sürücü yüklü değil)."; return 0; fi
    printf '\n%s %s %s %s %s %s\n' "$(pad CPU 6)" "$(pad GOVERNOR 14)" "$(pad 'ŞU AN' 10)" "$(pad MIN 10)" "$(pad MAX 10)" DURUM
    for c in $(list_cpus); do
        b="$CPU_SYSFS/cpu$c"
        if [[ -r $b/online && $(cat "$b/online") == 0 ]]; then
            printf '%s %s %s%s%s\n' "$(pad "cpu$c" 6)" "$(pad - 14)" "$C_RED" "KAPALI" "$C_RESET"; continue
        fi
        printf '%s %s %s %s %s %sçevrimiçi%s\n' "$(pad "cpu$c" 6)" "$(pad "$(rod "$b/cpufreq/scaling_governor")" 14)" \
            "$(pad "$(khz_to_ghz "$(rod "$b/cpufreq/scaling_cur_freq")")GHz" 10)" "$(pad "$(khz_to_ghz "$(rod "$b/cpufreq/scaling_min_freq")")GHz" 10)" \
            "$(pad "$(khz_to_ghz "$(rod "$b/cpufreq/scaling_max_freq")")GHz" 10)" "$C_GRN" "$C_RESET"
    done
}

cmd_governor() {
    local want=${1:-} avail c ok=0 skip=0 fail=0 f
    [[ -n $want ]] || die_usage "Governor adı gerekli. Örnek: $SCRIPT_NAME governor performance"
    (( $# == 1 )) || die_usage "governor tek argüman alır."
    has_cpufreq || die "cpufreq arayüzü yok; governor ayarlanamaz."
    avail="$(available_governors)" || die "Desteklenen governor listesi okunamadı."
    [[ " $avail " == *" $want "* ]] || die_usage "Geçersiz governor: '$want'. Desteklenenler: $avail"
    require_root "governor"
    for c in $(list_cpus); do
        f="$CPU_SYSFS/cpu$c/cpufreq/scaling_governor"
        [[ -e $f ]] || continue
        if [[ $(cat "$f") == "$want" ]] && (( ! FORCE )); then skip=$((skip + 1)); continue; fi
        if write_sysfs "$want" "$f"; then ok=$((ok + 1)); else fail=$((fail + 1)); fi
    done
    if (( ok )); then step_done "Governor '$want': $ok çekirdek"; fi
    if (( skip )); then step_skip "$skip çekirdek zaten '$want'"; fi
    (( fail == 0 )) || die "$fail çekirdekte governor ayarlanamadı."
}

cmd_freq() {
    local min_in="" max_in="" reset=0 pin="" c b min_khz="" max_khz="" hw_min hw_max cmin cmax n_bad=0
    while (( $# )); do
        case "$1" in
            --min)   optval "$@"; min_in=$2; shift 2 ;;
            --max)   optval "$@"; max_in=$2; shift 2 ;;
            --reset) reset=1; shift ;;
            --pin)   optval "$@"; pin=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if [[ -n $pin && $pin != min && $pin != max ]]; then die_usage "--pin min | max"; fi
    if (( reset )) && [[ -n $min_in$max_in$pin ]]; then die_usage "--reset başka seçenekle birlikte kullanılamaz."; fi
    if [[ -n $pin && -n $min_in$max_in ]]; then die_usage "--pin ile --min/--max birlikte kullanılamaz."; fi
    (( reset )) || [[ -n $min_in$max_in$pin ]] || die_usage "--min/--max, --pin ya da --reset gerekli."
    if [[ -n $min_in ]]; then min_khz="$(to_khz "$min_in")" || die_usage "Frekans biçimi hatalı: '$min_in'"; fi
    if [[ -n $max_in ]]; then max_khz="$(to_khz "$max_in")" || die_usage "Frekans biçimi hatalı: '$max_in'"; fi
    if [[ -n $min_khz && -n $max_khz ]] && (( min_khz > max_khz )); then die_usage "min, max'tan büyük olamaz."; fi
    has_cpufreq || die "cpufreq arayüzü yok; frekans sınırlanamaz."
    require_root "freq"
    for c in $(list_cpus); do
        b="$CPU_SYSFS/cpu$c/cpufreq"
        [[ -d $b ]] || continue
        hw_min="$(rod "$b/cpuinfo_min_freq")" hw_max="$(rod "$b/cpuinfo_max_freq")"
        cmin=$min_khz cmax=$max_khz
        if (( reset )); then cmin=$hw_min cmax=$hw_max; fi
        if [[ $pin == min ]]; then cmin=$hw_min cmax=$hw_min; fi
        if [[ $pin == max ]]; then cmin=$hw_max cmax=$hw_max; fi
        if [[ -n $cmin && $hw_min =~ ^[0-9]+$ ]] && (( cmin < hw_min )); then warn "cpu$c: min donanım sınırına kırpıldı ($hw_min kHz)"; cmin=$hw_min; fi
        if [[ -n $cmax && $hw_max =~ ^[0-9]+$ ]] && (( cmax > hw_max )); then warn "cpu$c: max donanım sınırına kırpıldı ($hw_max kHz)"; cmax=$hw_max; fi
        if [[ -n $cmin && -n $cmax ]] && (( cmin > cmax )); then cmin=$cmax; fi
        # Önce max düşürülür, sonra min yükseltilir; aksi hâlde sürücü reddedebilir.
        if [[ -n $cmax && $(rod "$b/scaling_max_freq") != "$cmax" ]]; then write_sysfs "$cmax" "$b/scaling_max_freq" || n_bad=$(( n_bad + 1 )); fi
        if [[ -n $cmin && $(rod "$b/scaling_min_freq") != "$cmin" ]]; then write_sysfs "$cmin" "$b/scaling_min_freq" || n_bad=$(( n_bad + 1 )); fi
    done
    (( n_bad == 0 )) || die "$n_bad frekans değeri yazılamadı; ayar eksik uygulandı (yukarıdaki uyarılara bakın)."
    if (( reset )); then step_done "Frekans sınırları donanım varsayılanına döndü"
    elif [[ -n $pin ]]; then step_done "Frekans en $( [[ $pin == min ]] && echo düşük || echo yüksek ) değere sabitlendi"
    else step_done "Frekans sınırları uygulandı (min ${min_khz:--} kHz, max ${max_khz:--} kHz)"; fi
}

#------------------------------------------------------------------------------
# cores / boost / epp / profile / topology
#------------------------------------------------------------------------------
cmd_cores() {
    local action=${1:-} spec=${2:-} c lo hi value changed=0 bad=0 f
    local -a targets=()
    [[ $action == on || $action == off ]] || die_usage "Kullanım: $SCRIPT_NAME cores <on|off> <hepsi|N|A-B>"
    [[ -n $spec ]] || die_usage "Çekirdek belirtilmeli: hepsi, 3 ya da 2-7."
    (( $# == 2 )) || die_usage "cores iki argüman alır."
    case "$spec" in
        hepsi|all) mapfile -t targets < <(list_cpus) ;;
        *-*) lo=${spec%%-*} hi=${spec##*-}
             if ! { [[ $lo =~ ^[0-9]+$ && $hi =~ ^[0-9]+$ ]] && (( lo <= hi )); }; then die_usage "Aralık hatalı: '$spec'"; fi
             for (( c = lo; c <= hi; c++ )); do targets+=("$c"); done ;;
        *) [[ $spec =~ ^[0-9]+$ ]] || die_usage "Çekirdek numarası hatalı: '$spec'"; targets=("$spec") ;;
    esac
    require_root "cores"
    value=1; [[ $action == off ]] && value=0
    for c in "${targets[@]}"; do
        f="$CPU_SYSFS/cpu$c/online"
        if [[ ! -e $f ]]; then
            if (( c == 0 )); then [[ $action == off ]] && warn "cpu0 kapatılamaz, atlandı."; continue; fi
            warn "cpu$c yok ya da çevrimiçi/dışı yapılamıyor, atlandı."; continue
        fi
        [[ $(cat "$f") != "$value" ]] || continue
        if write_sysfs "$value" "$f"; then changed=$((changed + 1)); else bad=$((bad + 1)); fi
    done
    (( bad == 0 )) || die "$bad çekirdeğin durumu değiştirilemedi ($changed değiştirildi)."
    if (( changed )); then step_done "$changed çekirdek: $action"; else step_skip "Çekirdekler zaten istenen durumda"; fi
    log "Çevrimiçi: $(rod "$CPU_SYSFS/online")"
}

cmd_boost() {
    local st=${1:-} cur
    [[ $st == on || $st == off ]] || die_usage "Kullanım: $SCRIPT_NAME boost <on|off>"
    (( $# == 1 )) || die_usage "boost tek argüman alır."
    cur="$(boost_state)"
    [[ $cur != desteklenmiyor ]] || die "Turbo denetimi bu sistemde yok (cpufreq/boost ya da intel_pstate/no_turbo)."
    require_root "boost"
    if [[ ($st == on && $cur == açık) || ($st == off && $cur == kapalı) ]] && (( ! FORCE )); then step_skip "Turbo zaten $cur"; return 0; fi
    if [[ -e $CPU_SYSFS/cpufreq/boost ]]; then write_sysfs "$([[ $st == on ]] && echo 1 || echo 0)" "$CPU_SYSFS/cpufreq/boost" || die "Yazılamadı."
    else write_sysfs "$([[ $st == on ]] && echo 0 || echo 1)" "$CPU_SYSFS/intel_pstate/no_turbo" || die "Yazılamadı."; fi
    step_done "Turbo: $st"
}

cmd_epp() {
    local want=${1:-} c f avail ok=0 bad=0
    f="$CPU_SYSFS/cpu0/cpufreq/energy_performance_preference"
    [[ -e $f ]] || die "EPP desteklenmiyor (intel_pstate/amd-pstate etkin kip gerekir)."
    avail="$(rod "$CPU_SYSFS/cpu0/cpufreq/energy_performance_available_preferences")"
    if [[ -z $want ]]; then
        printf 'Mevcut: %s\nSeçenekler: %s\n' "$(rod "$f")" "$avail"; return 0
    fi
    (( $# == 1 )) || die_usage "epp tek argüman alır."
    [[ " $avail " == *" $want "* ]] || die_usage "Geçersiz EPP: $want (seçenekler: $avail)"
    require_root "epp"
    for c in $(list_cpus); do
        f="$CPU_SYSFS/cpu$c/cpufreq/energy_performance_preference"
        [[ -e $f ]] || continue
        if [[ $(cat "$f") == "$want" ]] && (( ! FORCE )); then continue; fi
        if write_sysfs "$want" "$f"; then ok=$((ok + 1)); else bad=$((bad + 1)); fi
    done
    (( bad == 0 )) || die "EPP $bad çekirdekte yazılamadı ($ok yazıldı). Governor performance ise önce powersave yapın."
    if (( ok )); then step_done "EPP '$want': $ok çekirdek"; else step_skip "EPP zaten '$want'"; fi
    if [[ "$(rod "$CPU_SYSFS/cpu0/cpufreq/scaling_governor")" == performance && $want != performance ]]; then
        warn "performance governor'unda EPP 'performance' dışında yazılamayabilir; önce governor powersave yapın."
    fi
}

cmd_profile() {
    local want=${1:-} cur
    if have_cmd powerprofilesctl; then
        cur="$(powerprofilesctl get 2>/dev/null)" || cur=""
        if [[ -z $want ]]; then printf 'power-profiles-daemon: %s\n' "${cur:--}"; powerprofilesctl list 2>/dev/null | sed 's/^/  /'; return 0; fi
        [[ $want =~ ^(power-saver|balanced|performance)$ ]] || die_usage "Profil: power-saver | balanced | performance"
        if [[ $cur == "$want" ]] && (( ! FORCE )); then step_skip "Profil zaten $want"; return 0; fi
        run powerprofilesctl set "$want" || die "Profil ayarlanamadı."
        step_done "Güç profili: $want"
    elif have_cmd tuned-adm; then
        cur="$(tuned-adm active 2>/dev/null | sed -n 's/^Current active profile: //p')"
        if [[ -z $want ]]; then printf 'tuned: %s\n' "${cur:--}"; tuned-adm list 2>/dev/null | sed 's/^/  /'; return 0; fi
        tuned-adm list 2>/dev/null | grep -qE "^- $want( |$)" || die_usage "Tanımsız tuned profili: $want"
        if [[ $cur == "$want" ]] && (( ! FORCE )); then step_skip "tuned profili zaten $want"; return 0; fi
        require_root "profile"
        run tuned-adm profile "$want" || die "tuned profili ayarlanamadı."
        step_done "tuned profili: $want"
    else
        die "power-profiles-daemon ya da tuned kurulu değil."
    fi
}

cmd_topology() {
    local sib cores
    (( $# == 0 )) || die_usage "topology argüman almaz."
    section "CPU topolojisi"
    if have_cmd lscpu; then lscpu | grep -E '^(Architecture|CPU\(s\)|Thread|Core|Socket|NUMA|Model name|CPU max|CPU min|Vendor)' || true; printf '\n'; fi
    sib="$(awk -F: '/^siblings/ { gsub(/ /, "", $2); print $2; exit }' /proc/cpuinfo)"
    cores="$(awk -F: '/^cpu cores/ { gsub(/ /, "", $2); print $2; exit }' /proc/cpuinfo)"
    if [[ -z $sib || -z $cores ]]; then printf 'Mantıksal işlemci: %s (siblings/cores bilgisi yok: ARM ya da sanal)\n' "$(nproc --all)"; return 0; fi
    printf 'siblings (mantıksal/soket) : %s\ncpu cores (fiziksel/soket) : %s\n' "$sib" "$cores"
    if (( sib == cores && sib >= 2 )); then printf 'Sonuç: çok çekirdekli, Hyper-Threading yok\n'
    elif (( sib >= 2 && cores == 1 )); then printf 'Sonuç: tek çekirdekli, Hyper-Threading var\n'
    elif (( sib > cores )); then printf 'Sonuç: çok çekirdekli ve Hyper-Threading var\n'
    else printf 'Sonuç: tek çekirdekli, Hyper-Threading yok\n'; fi
}

#------------------------------------------------------------------------------
# battery
#------------------------------------------------------------------------------
battery_timer() {
    local act=${1:-} interval=5 th=40 keep=2 self chg
    [[ $act == enable || $act == disable ]] || die_usage "battery timer enable | disable"
    shift
    while (( $# )); do
        case "$1" in
            --interval)  optval "$@"; interval=$2; shift 2 ;;
            --threshold) optval "$@"; th=$2; shift 2 ;;
            --keep)      optval "$@"; keep=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if ! { is_uint "$interval" && (( interval >= 1 )); }; then die_usage "--interval dakika (>=1)"; fi
    require_root "battery timer"
    if [[ $act == disable ]]; then
        if systemctl is-enabled -q "$BAT_UNIT.timer" 2>/dev/null; then run systemctl disable --now "$BAT_UNIT.timer"; step_done "Pil zamanlayıcısı kapatıldı"
        else step_skip "Pil zamanlayıcısı zaten kapalı"; fi
        return 0
    fi
    self="$(readlink -f -- "$0")"
    CHANGED=0
    write_if_changed "/etc/systemd/system/$BAT_UNIT.service" 0644 root:root < <(printf '[Unit]\nDescription=Pil düzeyine göre CPU tasarrufu (cpu-power-manager)\n\n[Service]\nType=oneshot\nExecStart=%s -q battery --threshold %s --keep %s\n' "$self" "$th" "$keep")
    chg=$CHANGED
    CHANGED=0
    write_if_changed "/etc/systemd/system/$BAT_UNIT.timer" 0644 root:root < <(printf '[Unit]\nDescription=Pil denetimi zamanlayıcısı\n\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=%smin\n\n[Install]\nWantedBy=timers.target\n' "$interval")
    chg=$(( chg + CHANGED ))
    daemon_reload_if "$chg"
    svc_enable_now "$BAT_UNIT.timer"
}

cmd_battery() {
    local th=40 keep=2 dev cap="" st="" level status total g avail
    if [[ ${1:-} == timer ]]; then shift; battery_timer "$@"; return; fi
    while (( $# )); do
        case "$1" in
            --threshold) optval "$@"; th=$2; shift 2 ;;
            --keep)      optval "$@"; keep=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if ! is_uint "$th" || (( th < 1 || th > 100 )); then die_usage "--threshold 1-100 olmalı."; fi
    if ! is_uint "$keep" || (( keep < 1 )); then die_usage "--keep en az 1 olmalı."; fi
    for dev in "$PWR_SYSFS"/*/; do
        [[ -r ${dev}type && $(cat "${dev}type") == Battery && -r ${dev}capacity ]] || continue
        cap="${dev}capacity" st="${dev}status"; break
    done
    [[ -n $cap ]] || die "Pil bulunamadı (masaüstü sistem olabilir)."
    require_root "battery"
    level="$(cat "$cap")" status="$(rod "$st")"
    log "Pil: %$level, durum: $status, eşik: %$th"
    avail="$(available_governors 2>/dev/null || true)"
    if [[ $status != Discharging ]] || (( level >= th )); then
        log "Tasarruf gerekmiyor; tüm çekirdekler açık, dengeli profil."
        cmd_cores on hepsi
        for g in schedutil ondemand powersave; do if [[ " $avail " == *" $g "* ]]; then cmd_governor "$g"; break; fi; done
        if have_cmd powerprofilesctl; then cmd_profile balanced; fi
        return 0
    fi
    total="$(list_cpus | wc -l)"
    if (( keep >= total )); then warn "--keep ($keep) toplam çekirdekten ($total) küçük olmalı; çekirdek kapatılmadı."
    else log "Tasarruf kipi: cpu$keep-cpu$(( total - 1 )) kapatılıyor."; cmd_cores off "$keep-$(( total - 1 ))"; fi
    for g in powersave schedutil ondemand; do if [[ " $avail " == *" $g "* ]]; then cmd_governor "$g"; break; fi; done
    if have_cmd powerprofilesctl; then cmd_profile power-saver; fi
}

#------------------------------------------------------------------------------
dispatch() {
    local cmd=$1; shift
    case "$cmd" in
        status|durum)       cmd_status "$@" ;;
        governor|gov)       cmd_governor "$@" ;;
        freq|frekans)       cmd_freq "$@" ;;
        cores|cekirdek)     cmd_cores "$@" ;;
        boost|turbo)        cmd_boost "$@" ;;
        epp)                cmd_epp "$@" ;;
        profile|profil)     cmd_profile "$@" ;;
        topology|topoloji)  cmd_topology "$@" ;;
        battery|pil)        cmd_battery "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
