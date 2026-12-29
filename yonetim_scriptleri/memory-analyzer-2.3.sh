#!/usr/bin/env bash
#==============================================================================
#  İsim          : memory-analyzer-2.3.sh
#  Açıklama      : Bellek ve swap analiz aracı. RAM/swap/önbellek/kirli sayfa
#                  özetini ve ilgili sysctl değerlerini; en çok swap (SwapPss)
#                  ve bellek (RSS/PSS) kullanan süreçleri; kullanıcı bazlı
#                  toplamları (ör. oracle, grid); sistem geneli ve süreç bazlı
#                  temiz/kirli sayfa dağılımını gösterir. 'Kullanılan' belleği
#                  MemTotal'a kadar eksiksiz bileşenlerine ayırıp free(1) ile
#                  çapraz doğrular; slab, tmpfs/SysV paylaşımlı bellek, HugePage
#                  rezervleri, zram/zswap ve NUMA düğümü dökümü verir;
#                  vm.min_free_kbytes önerisini hesaplayıp kalıcı uygular;
#                  onayla sayfa önbelleğini boşaltır.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2021-11-23
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.3
#  Gereksinimler : bash >= 4.4, procps (ps, free, sysctl), gawk; isteğe bağlı:
#                  root (PSS, slabinfo, drop_caches)
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : memory-analyzer-2.3.sh <komut> [seçenekler]
#                  Yardım: memory-analyzer-2.3.sh help
#
#  Yerine geçtiği scriptler:
#    memory-analyzer-2.1.sh, memory-analyzer-2.2.sh (önceki sürüm),
#    cache-sifirla.sh, clean-cache.sh, clean_cache_mem.sh, clear-cache-mem,
#    dirty-mem-calc.sh, flush-cache.sh, kullanicinin-kullandigi-mem, memory-
#    analyzer-1.1.sh, oramem.sh, ps_memory_kullanimini_listele.txt, swap-
#    kullanan-islemler.sh, swapprocess.sh, swaptop.sh
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.3"
readonly SCRIPT_FIRST_DATE="2021-11-23"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='Bellek ve swap analizi: özet, süreç/kullanıcı bazlı kullanım, kirli sayfa, muhasebe, slab, paylaşımlı bellek, NUMA'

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
# memory-analyzer - komutlar
#==============================================================================
usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    overview
        RAM, swap, önbellek, kirli sayfa ve ilgili sysctl değerlerinin özeti.

    swap-top [-c|--count <sayı>] [--pss]
        En çok swap kullanan süreçleri listeler (varsayılan 10). Çekirdeğin
        hazır sayacını (VmSwap) okur, süreçleri bekletmez. --pss paylaşılan
        sayfaları doğru paylaştırır ama bellek haritalarını okur; canlı
        sunucuda kullanılmaz. Ayrıntılı rapor: swap-usage-report.

    top [-c|--count <sayı>] [--pss]
        En çok bellek kullanan süreçler (varsayılan 15). --pss paylaşılan
        sayfaları doğru paylaştıran PSS değerini kullanır (root gerektirir).

    by-user [kullanıcı ...]
        Kullanıcı bazlı toplam RSS. Argümansız çağrılırsa tüm kullanıcılar.
        Örnek: $SCRIPT_NAME by-user oracle grid

    dirty [PID]
        Sistem geneli kirli sayfa durumu ve yazma eşikleri; PID verilirse
        o sürecin Shared/Private Clean/Dirty dağılımı.

    drop-caches [--pagecache|--slab|--all] [-y]
        Sayfa önbelleğini boşaltır. Önce sync yapar. Varsayılan --all (3).
        Onay ister; -y|--yes ile sorulmaz.

    min-free [--apply]
        vm.min_free_kbytes için önerilen değeri hesaplar; --apply kalıcı yazar.

    accounting [-s|--short|--kisa]                (takma ad: muhasebe)
        "Kullanılan" belleği kimin kullandığını EKSİKSİZ çıkarır.
        /proc/meminfo MemTotal'a kadar bileşenlerine ayrılır; hiçbir kalem
        bir diğerinin alt kümesi değildir. Sonuç free(1) ile ÇAPRAZ
        DOĞRULANIR ve açıkta kalan bayt "HESAPLANAMAYAN" olarak açıkça
        gösterilir - sayılar uydurulmaz, tutmayan kısım gizlenmez.
        free'nin "used" tanımı procps sürümüne göre değiştiği için üç aday
        formül hesaplanır ve 'free -k' ile birebir tutan seçilir.
        -s|--short|--kisa ortam bölümünü atlar.
        Süreç bazlı döküm için ayrıca: $SCRIPT_NAME top --pss

    slab [-c|--count <sayı>]
        En çok yer kaplayan çekirdek slab önbellekleri (varsayılan 10) ve
        slabinfo toplamının meminfo Slab değeriyle karşılaştırması.
        /proc/slabinfo root gerektirir.

    shared [-c|--count <sayı>]                    (takma ad: paylasim)
        Shmem, tmpfs/ramfs bağlamaları, SysV paylaşımlı bellek, huge page
        rezervleri, zram ve zswap.

    numa                                          (takma ad: dugum)
        NUMA düğümü başına toplam/boş/anonim/dosya belleği.

ÖRNEKLER
    $SCRIPT_NAME overview
    $SCRIPT_NAME swap-top -c 20
    $SCRIPT_NAME by-user oracle grid
    $SCRIPT_NAME dirty 1234
    sudo $SCRIPT_NAME drop-caches --all -y
    $SCRIPT_NAME accounting              # "kullanılan" nereye gitti?
    $SCRIPT_NAME accounting --short
    sudo $SCRIPT_NAME slab -c 20
    $SCRIPT_NAME shared
    $SCRIPT_NAME numa
EOF
}

# /proc/meminfo'dan tek bir alanı kB cinsinden okur.
meminfo_kb() {
    local key="$1" val
    val="$(awk -v k="^${key}:" '$0 ~ k { print $2; exit }' /proc/meminfo)"
    [[ -n $val ]] || { printf '0'; return 1; }
    printf '%s' "$val"
}

# kB -> insan okunur (MiB/GiB)
have() { have_cmd "$1"; }


human_kb() {
    awk -v k="${1:-0}" 'BEGIN{
        if (k >= 1048576)      printf "%.2f GiB", k/1048576
        else if (k >= 1024)    printf "%.1f MiB", k/1024
        else                   printf "%d KiB", k
    }'
}

#------------------------------------------------------------------------------
# Komut: overview
#------------------------------------------------------------------------------
cmd_overview() {
    no_args "$@"
    printf '%s== Bellek Özeti ==%s\n\n' "$C_BOLD" "$C_RESET"

    local total avail free buffers cached swaptotal swapfree dirty writeback shmem slab
    total="$(meminfo_kb MemTotal)"
    avail="$(meminfo_kb MemAvailable)"
    free="$(meminfo_kb MemFree)"
    buffers="$(meminfo_kb Buffers)"
    cached="$(meminfo_kb Cached)"
    swaptotal="$(meminfo_kb SwapTotal)"
    swapfree="$(meminfo_kb SwapFree)"
    dirty="$(meminfo_kb Dirty)"
    writeback="$(meminfo_kb Writeback)"
    shmem="$(meminfo_kb Shmem)"
    slab="$(meminfo_kb Slab)"

    printf '  %-22s %14s\n' "Toplam RAM"        "$(human_kb "$total")"
    printf '  %-22s %14s\n' "Kullanılabilir"    "$(human_kb "$avail")"
    printf '  %-22s %14s\n' "Boş"               "$(human_kb "$free")"
    printf '  %-22s %14s\n' "Buffers"           "$(human_kb "$buffers")"
    printf '  %-22s %14s\n' "Cached"            "$(human_kb "$cached")"
    printf '  %-22s %14s\n' "Shmem (tmpfs)"     "$(human_kb "$shmem")"
    printf '  %-22s %14s\n' "Slab (çekirdek)"   "$(human_kb "$slab")"
    printf '  %-22s %14s\n' "Kirli (Dirty)"     "$(human_kb "$dirty")"
    printf '  %-22s %14s\n' "Writeback"         "$(human_kb "$writeback")"

    if (( total > 0 )); then
        printf '  %-22s %13s%%\n' "Kullanım oranı" \
            "$(awk -v t="$total" -v a="$avail" 'BEGIN{ printf "%.1f", (t-a)*100/t }')"
    fi

    printf '\n  %-22s %14s\n' "Toplam Swap" "$(human_kb "$swaptotal")"
    if (( swaptotal > 0 )); then
        printf '  %-22s %14s\n' "Kullanılan Swap" "$(human_kb "$(( swaptotal - swapfree ))")"
        printf '  %-22s %13s%%\n' "Swap doluluk" \
            "$(awk -v t="$swaptotal" -v f="$swapfree" 'BEGIN{ printf "%.1f", (t-f)*100/t }')"
    else
        printf '  %-22s %14s\n' "Swap" "yapılandırılmamış"
    fi

    printf '\n  %-22s %14s\n' "vm.swappiness" "$(sysctl -n vm.swappiness 2>/dev/null || echo '-')"
    printf '  %-22s %14s\n' "vm.min_free_kbytes" "$(sysctl -n vm.min_free_kbytes 2>/dev/null || echo '-')"
    printf '  %-22s %14s\n' "NUMA düğümü" "$(numa_nodes)"

    if [[ -r /sys/kernel/mm/transparent_hugepage/enabled ]]; then
        printf '  %-22s %14s\n' "THP" \
            "$(sed -n 's/.*\[\(.*\)\].*/\1/p' /sys/kernel/mm/transparent_hugepage/enabled)"
    fi
}

numa_nodes() {
    local n
    if [[ -d /sys/devices/system/node ]]; then
        n="$(find /sys/devices/system/node -maxdepth 1 -name 'node[0-9]*' -printf '.' 2>/dev/null | wc -c)"
        (( n > 0 )) && { printf '%s' "$n"; return; }
    fi
    n="$(lscpu 2>/dev/null | awk -F: '/^NUMA node\(s\)/{gsub(/ /,"",$2); print $2; exit}')"
    printf '%s' "${n:-1}"
}

#------------------------------------------------------------------------------
# Komut: swap-top - swap kullanan süreçler
#------------------------------------------------------------------------------
cmd_swap_top() {
    local count=10 use_pss=0
    while (( $# )); do
        case "$1" in
            -c|--count) optval "$@"; count=$2; shift 2 ;;
            --pss)      use_pss=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if [[ ! $count =~ ^[0-9]+$ ]] || (( count < 1 )); then
        die_usage "--count pozitif tam sayı olmalı."
    fi

    if (( $(meminfo_kb SwapTotal) == 0 )); then
        log "Sistemde swap alanı yapılandırılmamış."
        return 0
    fi

    local out field
    mktemp_tracked out
    if (( use_pss )); then
        # Her sürecin bellek haritası okunur; okuma sırasında o süreç bellek
        # ayıramaz. Büyük bellekli süreçlerde beklemeye yol açar.
        field=SwapPss
        warn "--pss büyük süreçleri kısa süre bekletebilir; canlı sunucuda kullanmayın."
        local d kb
        for d in /proc/[0-9]*; do
            [[ -r $d/smaps_rollup ]] || continue
            kb="$(awk '/^SwapPss:/ { s += $2 } END { print s+0 }' "$d/smaps_rollup" 2>/dev/null)" || continue
            if [[ $kb =~ ^[0-9]+$ ]] && (( kb > 0 )); then printf '%s\t%s\n' "$kb" "${d#/proc/}" >> "$out"; fi
        done
    else
        # Çekirdeğin hazır sayacı (VmSwap) okunur; süreçler beklemez. Okuma
        # sırasında biten süreçlerin hatası beklenen durumdur.
        field=VmSwap
        { cat /proc/[0-9]*/status 2>/dev/null || true; } |
            awk '$1 == "Pid:" { p = $2 } $1 == "VmSwap:" && $2 > 0 { printf "%d\t%s\n", $2, p }' > "$out"
    fi

    if [[ ! -s $out ]]; then
        log "Swap kullanan çalışan süreç bulunamadı."
        return 0
    fi

    printf '%s== En Çok Swap Kullanan %s Süreç (%s) ==%s\n\n' \
        "$C_BOLD" "$count" "$field" "$C_RESET"
    printf '%12s  %8s  %-12s %s\n' "SWAP" "PID" "KULLANICI" "KOMUT"
    printf '%s\n' "--------------------------------------------------------------------------"

    local total=0 user cmd
    while IFS=$'\t' read -r kb pid; do
        # Süreç bu arada sonlanmış olabilir.
        user="$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')" || user=""
        cmd="$(ps -o args= -p "$pid" 2>/dev/null)" || cmd=""
        [[ -n $user ]] || continue
        printf '%12s  %8s  %-12s %.60s\n' "$(human_kb "$kb")" "$pid" "$user" "$cmd"
    done < <(sort -rn "$out" | head -n "$count")

    total="$(awk -F'\t' '{s+=$1} END{print s+0}' "$out")"
    printf '\n  Toplam (%s süreç): %s\n' \
        "$(wc -l < "$out")" "$(human_kb "$total")"
}

#------------------------------------------------------------------------------
# Komut: by-user - kullanıcı bazlı RSS toplamı
#------------------------------------------------------------------------------
cmd_by_user() {
    local -a users=("$@")
    local a
    for a in "$@"; do if [[ $a == -* ]]; then die_usage "Bilinmeyen seçenek: $a"; fi; done

    if (( ${#users[@]} == 0 )); then
        # Kullanıcı verilmediyse çalışan tüm kullanıcıları RSS'e göre sırala.
        printf '%s== Kullanıcı Bazlı Bellek Kullanımı (RSS) ==%s\n\n' "$C_BOLD" "$C_RESET"
        printf '%-20s %12s %10s\n' "KULLANICI" "TOPLAM RSS" "SÜREÇ"
        printf '%s\n' "---------------------------------------------"
        ps -eo user=,rss= 2>/dev/null |
            awk '{ rss[$1] += $2; cnt[$1]++ }
                 END { for (u in rss) printf "%s\t%d\t%d\n", u, rss[u], cnt[u] }' |
            sort -t$'\t' -k2 -rn |
            while IFS=$'\t' read -r u kb n; do
                printf '%-20s %12s %10s\n' "$u" "$(human_kb "$kb")" "$n"
            done
        return 0
    fi

    printf '%s== Bellek Kullanımı ==%s\n\n' "$C_BOLD" "$C_RESET"

    local u kb n grand=0
    for u in "${users[@]}"; do
        if ! id -u "$u" >/dev/null 2>&1; then
            warn "Kullanıcı bulunamadı: $u (atlanıyor)"
            continue
        fi
        # RSS kB cinsindendir. Eski scriptteki KB'yi MB gibi yazdırma hatası
        # burada giderilmiştir.
        read -r kb n < <(ps -U "$u" -o rss= 2>/dev/null |
            awk '{ s += $1; c++ } END { print (s+0), (c+0) }')
        printf '  %-16s %12s  (%s süreç)\n' "$u" "$(human_kb "$kb")" "$n"
        grand=$(( grand + kb ))
    done

    if (( ${#users[@]} > 1 )); then
        printf '  %-16s %12s\n' "TOPLAM" "$(human_kb "$grand")"
    fi

    printf '\n  Not: RSS paylaşılan sayfaları her süreçte ayrı sayar; toplam\n'
    printf '  gerçek fiziksel kullanımdan yüksek çıkabilir. Kesin değer için\n'
    printf '  "%s top --pss" kullanın.\n' "$SCRIPT_NAME"
}

#------------------------------------------------------------------------------
# Komut: top - en çok bellek kullanan süreçler
#------------------------------------------------------------------------------
cmd_top() {
    local count=15 use_pss=0
    while (( $# )); do
        case "$1" in
            -c|--count) optval "$@"; count=$2; shift 2 ;;
            --pss)      use_pss=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if [[ ! $count =~ ^[0-9]+$ ]] || (( count < 1 )); then
        die_usage "--count pozitif tam sayı olmalı."
    fi

    if (( use_pss )); then
        # PSS okumak /proc/<pid>/smaps_rollup gerektirir; başka kullanıcıların
        # süreçleri için root yetkisi ister.
        (( EUID == 0 )) || warn "Root değilsiniz; yalnızca kendi süreçleriniz listelenecek."

        printf '%s== En Çok Bellek Kullanan %s Süreç (PSS) ==%s\n\n' "$C_BOLD" "$count" "$C_RESET"
        printf '%12s  %8s  %-12s %s\n' "PSS" "PID" "KULLANICI" "KOMUT"
        printf '%s\n' "--------------------------------------------------------------------------"

        local out
        mktemp_tracked out
        local d pid kb
        for d in /proc/[0-9]*; do
            pid="${d#/proc/}"
            [[ -r $d/smaps_rollup ]] || continue
            kb="$(awk '/^Pss:/ { s += $2 } END { print s+0 }' "$d/smaps_rollup" 2>/dev/null)" || continue
            [[ $kb =~ ^[0-9]+$ ]] || continue
            (( kb > 0 )) || continue
            printf '%s\t%s\n' "$kb" "$pid" >> "$out"
        done

        [[ -s $out ]] || { log "Okunabilir süreç bulunamadı."; return 0; }

        local user cmd
        while IFS=$'\t' read -r kb pid; do
            user="$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')" || user=""
            cmd="$(ps -o args= -p "$pid" 2>/dev/null)" || cmd=""
            [[ -n $user ]] || continue
            printf '%12s  %8s  %-12s %.60s\n' "$(human_kb "$kb")" "$pid" "$user" "$cmd"
        done < <(sort -rn "$out" | head -n "$count")
        return 0
    fi

    printf '%s== En Çok Bellek Kullanan %s Süreç (RSS) ==%s\n\n' "$C_BOLD" "$count" "$C_RESET"
    printf '%12s %6s  %8s  %-12s %s\n' "RSS" "%MEM" "PID" "KULLANICI" "KOMUT"
    printf '%s\n' "---------------------------------------------------------------------------------"

    local kb pmem pid user cmd
    while read -r kb pmem pid user cmd; do
        printf '%12s %5s%%  %8s  %-12s %.55s\n' \
            "$(human_kb "$kb")" "$pmem" "$pid" "$user" "$cmd"
    done < <(ps -eo rss=,pmem=,pid=,user=,args= --sort=-rss 2>/dev/null | head -n "$count")
}

#------------------------------------------------------------------------------
# Komut: dirty - kirli/temiz sayfa dağılımı
#------------------------------------------------------------------------------
cmd_dirty() {
    local pid="${1:-}"

    if [[ -z $pid ]]; then
        printf '%s== Sistem Geneli Kirli Sayfa Durumu ==%s\n\n' "$C_BOLD" "$C_RESET"
        local k
        for k in Dirty Writeback WritebackTmp NFS_Unstable Bounce; do
            printf '  %-18s %14s\n' "$k" "$(human_kb "$(meminfo_kb "$k" || echo 0)")"
        done
        printf '\n  Çekirdek eşikleri:\n'
        local s
        for s in vm.dirty_ratio vm.dirty_background_ratio \
                 vm.dirty_bytes vm.dirty_background_bytes \
                 vm.dirty_expire_centisecs vm.dirty_writeback_centisecs; do
            printf '  %-32s %10s\n' "$s" "$(sysctl -n "$s" 2>/dev/null || echo '-')"
        done
        printf '\n  Belirli bir süreç için: %s dirty <PID>\n' "$SCRIPT_NAME"
        return 0
    fi

    [[ $pid =~ ^[0-9]+$ ]] || die_usage "Geçersiz PID: '$pid'"
    local smaps="/proc/$pid/smaps"
    [[ -r $smaps ]] || die "$smaps okunamıyor (süreç yok ya da yetki yetersiz)."

    printf '%s== PID %s Sayfa Dağılımı ==%s\n' "$C_BOLD" "$pid" "$C_RESET"
    printf '  Komut: %s\n\n' "$(ps -o args= -p "$pid" 2>/dev/null || echo '-')"

    awk '
        /^Shared_Clean:/  { shcl += $2 }
        /^Shared_Dirty:/  { shdt += $2 }
        /^Private_Clean:/ { prcl += $2 }
        /^Private_Dirty:/ { prdt += $2 }
        function h(k) {
            if (k >= 1048576) return sprintf("%.2f GiB", k/1048576)
            if (k >= 1024)    return sprintf("%.1f MiB", k/1024)
            return sprintf("%d KiB", k)
        }
        END {
            printf "  %-20s %14s\n", "Shared_Clean",  h(shcl+0)
            printf "  %-20s %14s\n", "Shared_Dirty",  h(shdt+0)
            printf "  %-20s %14s\n", "Private_Clean", h(prcl+0)
            printf "  %-20s %14s\n", "Private_Dirty", h(prdt+0)
            printf "  %s\n", "----------------------------------------"
            printf "  %-20s %14s\n", "Toplam Temiz",  h(shcl+prcl)
            printf "  %-20s %14s\n", "Toplam Kirli",  h(shdt+prdt)
        }
    ' "$smaps"
}

#------------------------------------------------------------------------------
# Komut: drop-caches
#------------------------------------------------------------------------------
cmd_drop_caches() {
    local mode=3 before after
    while (( $# )); do
        case "$1" in
            --pagecache) mode=1; shift ;;
            --slab)      mode=2; shift ;;
            --all)       mode=3; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    require_root "drop-caches"
    warn "Önbellek boşaltmak üretimde geçici ama ciddi başarım düşüşüne yol açar ve bellek sızıntısını çözmez; ölçüm öncesi kullanın."
    confirm "drop_caches=$mode uygulansın mı?"
    before="$(meminfo_kb MemAvailable)"
    log "Kirli sayfalar diske yazılıyor (sync)..."
    run sync
    run sh -c "echo $mode > /proc/sys/vm/drop_caches"
    if (( DRY_RUN )); then return 0; fi
    after="$(meminfo_kb MemAvailable)"
    step_done "drop_caches=$mode | kullanılabilir bellek: $(human_kb "$before") -> $(human_kb "$after")"
}

#------------------------------------------------------------------------------
# Komut: min-free - vm.min_free_kbytes önerisi
#------------------------------------------------------------------------------
cmd_min_free() {
    local apply=0
    while (( $# )); do
        case "$1" in
            --apply) apply=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    local total nodes recommended current
    total="$(meminfo_kb MemTotal)"
    nodes="$(numa_nodes)"
    if ! [[ $nodes =~ ^[0-9]+$ ]] || (( nodes < 1 )); then nodes=1; fi

    # Red Hat çözüm 2945981: toplam belleğin %0.4'ü (total/250) x NUMA düğümü.
    # shellcheck disable=SC2017  # Sıra bilerek Red Hat 2945981 ile birebir aynı
    recommended=$(( total / 250 * nodes ))
    current="$(sysctl -n vm.min_free_kbytes 2>/dev/null || echo 0)"

    printf '%s== vm.min_free_kbytes Önerisi ==%s\n\n' "$C_BOLD" "$C_RESET"
    printf '  %-26s %14s\n' "Toplam RAM"        "$(human_kb "$total")"
    printf '  %-26s %14s\n' "NUMA düğüm sayısı" "$nodes"
    printf '  %-26s %14s\n' "Mevcut değer"      "$current kB"
    printf '  %-26s %14s\n' "Önerilen değer"    "$recommended kB"
    printf '\n  Formül: (MemTotal / 250) x NUMA düğümü  =  %%0.4 x NUMA\n'
    printf '  Kaynak: Red Hat çözüm 2945981 (Oracle DB "out of buffers")\n\n'

    if (( recommended > total / 20 )); then
        warn "Önerilen değer toplam belleğin %5'inden fazla; gözden geçirin."
    fi

    if (( ! apply )); then
        printf '  Uygulamak için: sudo %s min-free --apply\n' "$SCRIPT_NAME"
        printf '  %sBu ayar genel amaçlı sistemler için değil, Oracle DB%s\n' "$C_YEL" "$C_RESET"
        printf '  %ssenaryosu içindir. Gereksiz yükseltmek OOM riskini artırır.%s\n' "$C_YEL" "$C_RESET"
        return 0
    fi

    require_root "min-free --apply"

    local conf="/etc/sysctl.d/99-vm_min_free_kbytes.conf"
    write_if_changed "$conf" 0644 root:root < <(printf '# %s tarafından yönetilir\nvm.min_free_kbytes = %s\n' "${SCRIPT_NAME%-*}" "$recommended")
    if (( current == recommended )) && (( ! FORCE )); then
        step_skip "vm.min_free_kbytes zaten $recommended"
    else
        run sysctl -q -w "vm.min_free_kbytes=$recommended"
        step_done "vm.min_free_kbytes: $current -> $recommended"
    fi
}

#------------------------------------------------------------------------------
#------------------------------------------------------------------------------
# Komut: accounting - MemTotal'ın tam dağılımı ve free ile çapraz doğrulama
#
# Eski karşılığı: mem-usage.sh (kullanıcının kendi yazdığı araç). O scriptin
# süreç listesi bölümü 'top --pss' ile birebir aynı işi yaptığı için
# alınmadı (mükerrer script kuralı); ayırt edici olan MemTotal muhasebesi,
# free ile çapraz doğrulama, slab dökümü, tmpfs/shm/hugepage/zram/zswap ve
# NUMA tablosu buraya taşındı.
#
# Amaç: "kullanılan" belleği kimin kullandığını EKSİKSİZ çıkarmak.
# /proc/meminfo MemTotal'a kadar bileşenlerine ayrılır, sonuç free(1) ile
# çapraz doğrulanır ve açıkta kalan bayt "hesaplanamayan" olarak AÇIKÇA
# gösterilir. Sayılar uydurulmaz; tutmayan kısım gizlenmez.
#------------------------------------------------------------------------------

# meminfo alanı; yoksa 0. meminfo_kb hata da döndürdüğü için sarmalanır.
mi() { meminfo_kb "$1" 2>/dev/null || printf '0'; }

pct_of() {
    awk -v a="${1:-0}" -v b="${2:-0}" 'BEGIN{ printf "%.1f", (b>0 ? a*100/b : 0) }'
}

MEMTOTAL_KB=0
acc_row() {
    printf '  %s %12s  %5s%%\n' "$(pad "$1" 40)" "$(human_kb "$2")" "$(pct_of "$2" "$MEMTOTAL_KB")"
}

cmd_accounting() {
    local short=0
    while (( $# )); do
        case "$1" in
            -s|--short|--kisa) short=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    [[ -r /proc/meminfo ]] || die "/proc/meminfo okunamıyor."
    MEMTOTAL_KB="$(mi MemTotal)"
    (( MEMTOTAL_KB > 0 )) || die "MemTotal okunamadı."

    local memfree memavail buffers cached swapcached srecl sunrecl krecl
    local anon shmem pgtab secpgtab kstack percpu vmalloc hwcorrupt hugetlb
    memfree="$(mi MemFree)";       memavail="$(mi MemAvailable)"
    buffers="$(mi Buffers)";       cached="$(mi Cached)"
    swapcached="$(mi SwapCached)"; srecl="$(mi SReclaimable)"
    sunrecl="$(mi SUnreclaim)";    krecl="$(mi KReclaimable)"
    anon="$(mi AnonPages)";        shmem="$(mi Shmem)"
    pgtab="$(mi PageTables)";      secpgtab="$(mi SecPageTables)"
    kstack="$(mi KernelStack)";    percpu="$(mi Percpu)"
    vmalloc="$(mi VmallocUsed)";   hwcorrupt="$(mi HardwareCorrupted)"
    hugetlb="$(mi Hugetlb)"

    # Eski çekirdeklerde Hugetlb alanı yoktur; adet x boyut ile hesaplanır.
    if (( hugetlb == 0 )); then hugetlb=$(( $(mi HugePages_Total) * $(mi Hugepagesize) )); fi

    # KReclaimable >= SReclaimable'dır; farkı "diğer geri kazanılabilir kernel".
    local krecl_other=0
    if (( krecl > srecl )); then krecl_other=$(( krecl - srecl )); fi

    # free(1)'in "used" tanımı procps sürümüne göre DEĞİŞİR. Üç adayı da
    # hesaplayıp 'free -k' ile birebir tutanı seçiyoruz; böylece rapor
    # kullanıcının gördüğü 'free -h' ile aynı sayıyı verir.
    local cand_a cand_b cand_c
    cand_a=$(( MEMTOTAL_KB - memavail ))
    cand_b=$(( MEMTOTAL_KB - memfree - buffers - cached - srecl ))
    cand_c=$(( MEMTOTAL_KB - memfree - buffers - cached - krecl ))

    local free_used="" free_bc="" used basis delta=-1 bc_basis="$srecl"
    if have free; then
        read -r free_used free_bc < <(free -k 2>/dev/null | awk '/^Mem:/{ print $3, $6 }') || true
    fi

    used="$cand_b"; basis="MemTotal - MemFree - Buffers - Cached - SReclaimable"
    if [[ -n ${free_used:-} && $free_used =~ ^[0-9]+$ ]]; then
        local k v d best="" bestd=-1
        for k in a b c; do
            case "$k" in a) v="$cand_a" ;; b) v="$cand_b" ;; *) v="$cand_c" ;; esac
            d=$(( v > free_used ? v - free_used : free_used - v ))
            if (( bestd < 0 || d < bestd )); then bestd="$d"; best="$k"; fi
        done
        case "$best" in
            a) used="$cand_a"; basis="MemTotal - MemAvailable" ;;
            b) used="$cand_b" ;;
            c) used="$cand_c"; basis="MemTotal - MemFree - Buffers - Cached - KReclaimable"
               bc_basis="$krecl" ;;
        esac
        delta="$bestd"
    else
        warn "free(1) bulunamadı; çapraz doğrulama yapılamadı."
    fi

    local buffcache=$(( buffers + cached + bc_basis ))
    if [[ -n ${free_bc:-} && $free_bc =~ ^[0-9]+$ ]]; then buffcache="$free_bc"; fi

    # MemTotal ayrıştırması. KURAL: hiçbir kalem başkasının alt kümesi değil.
    #   AnonHugePages  -> AnonPages içinde   (eklenmez)
    #   ShmemHugePages -> Shmem, Shmem de Cached içinde (eklenmez)
    #   Mapped         -> Cached içinde      (eklenmez)
    #   VmallocUsed    -> bir kısmı ioremap, RAM değil (eklenmez; bilgi amaçlı)
    local sum unacc
    sum=$(( memfree + buffers + cached + srecl + krecl_other + sunrecl +
            anon + pgtab + secpgtab + kstack + percpu + hugetlb ))
    unacc=$(( MEMTOTAL_KB - sum ))

    printf '%s== Bellek Muhasebesi ==%s   %s  %s\n\n' \
        "$C_BOLD" "$C_RESET" "$(hostname)" "$(date '+%F %T')"
    printf '  %s %12s\n' "$(pad 'Toplam RAM' 40)" "$(human_kb "$MEMTOTAL_KB")"
    acc_row 'Kullanılan (free ile aynı)' "$used"
    acc_row 'Boş'                        "$memfree"
    acc_row 'Buffers + önbellek'         "$buffcache"
    acc_row 'Kullanılabilir'             "$memavail"

    if (( delta >= 0 )); then
        # Eşik ORANSAL olmalı: 93 GiB'lik bir makinede birkaç MiB'lik örnekleme
        # farkı normaldir, mutlak eşik her seferinde sahte uyarı verirdi.
        local tol=$(( MEMTOTAL_KB / 1000 ))
        if (( tol < 1024 )); then tol=1024; fi
        if (( delta <= tol )); then
            printf '  %s %s\n' "$(pad 'Çapraz doğrulama (free -k)' 40)" \
                "TAMAM (fark $(human_kb "$delta"))"
            printf '  %s %s\n' "$(pad "  free'nin kullandığı tanım" 40)" "used = $basis"
        else
            printf '  %s %s\n' "$(pad 'Çapraz doğrulama (free -k)' 40)" \
                "FARK VAR: $(human_kb "$delta")"
            warn "free -k ile hesaplanan 'used' arasında $(human_kb "$delta") fark var;
       örnekleme anı farkından olabilir."
        fi
    fi

    printf '\n%sMEMTOTAL DAĞILIMI%s (kalemler birbirinin alt kümesi DEĞİLDİR)\n' \
        "$C_BOLD" "$C_RESET"
    printf '  -- kullanıcı alanı --\n'
    acc_row 'AnonPages (süreç anonim belleği)'      "$anon"
    acc_row 'Cached (sayfa önbelleği + tmpfs/shm)'  "$cached"
    acc_row 'Buffers'                               "$buffers"
    printf '  -- çekirdek --\n'
    acc_row 'Slab: SUnreclaim (geri alınamaz)'      "$sunrecl"
    acc_row 'Slab: SReclaimable (geri alınabilir)'  "$srecl"
    if (( krecl_other > 0 )); then acc_row 'Diğer geri kazanılabilir çekirdek' "$krecl_other"; fi
    acc_row 'PageTables'                            "$pgtab"
    if (( secpgtab > 0 )); then acc_row 'SecPageTables (KVM/EPT)'             "$secpgtab"; fi
    acc_row 'KernelStack'                           "$kstack"
    acc_row 'Percpu'                                "$percpu"
    printf '  -- ayrılmış --\n'
    acc_row 'Hugetlb (statik huge page rezervi)'    "$hugetlb"
    acc_row 'MemFree'                               "$memfree"
    printf '  %s\n' "$(printf '%.0s-' {1..64})"
    acc_row 'HESAPLANAMAYAN (sürücü/DMA/firmware)'  "$unacc"
    printf '  %s\n' "$(printf '%.0s-' {1..64})"
    printf '  %s %12s\n' "$(pad 'kalemler toplamı + hesaplanamayan' 40)" \
        "$(human_kb "$MEMTOTAL_KB")"

    printf '\n  bilgi: VmallocUsed %s (bir kısmı ioremap, RAM değil)' "$(human_kb "$vmalloc")"
    if (( swapcached > 0 )); then printf ', SwapCached %s' "$(human_kb "$swapcached")"; fi
    if (( hwcorrupt > 0 )) ; then printf ', HardwareCorrupted %s' "$(human_kb "$hwcorrupt")"; fi
    printf '\n'

    if (( unacc < 0 )); then
        warn "Hesaplanamayan NEGATİF: çekirdek sayaçlarında örtüşme var (ör. yoğun
       swap ile SwapCached/AnonPages). Değer yaklaşık kabul edilmeli."
    elif awk -v u="$unacc" -v t="$MEMTOTAL_KB" 'BEGIN{ exit !(t>0 && u*100/t > 3) }'; then
        warn "Hesaplanamayan $(human_kb "$unacc") (%$(pct_of "$unacc" "$MEMTOTAL_KB")) -
       sürücü/DMA/firmware rezervi ya da balon sürücüsü incelenmeli."
    fi

    if (( short )); then return 0; fi

    printf '\n%sORTAM%s\n' "$C_BOLD" "$C_RESET"
    # systemd-detect-virt sanal değilse "none" BASAR ve 1 ile ÇIKAR;
    # "|| printf 'none'" eklemek "none\nnone" üretirdi.
    local virt="bilinmiyor"
    if have systemd-detect-virt; then
        virt="$(systemd-detect-virt 2>/dev/null | awk 'NR==1')" || true
    fi
    printf '  %s %s\n' "$(pad 'Sanallaştırma' 40)" "${virt:-none}"
    [[ -r /sys/kernel/mm/transparent_hugepage/enabled ]] &&
        printf '  %s %s\n' "$(pad 'THP' 40)" "$(cat /sys/kernel/mm/transparent_hugepage/enabled)"
    [[ -r /sys/kernel/mm/lru_gen/enabled ]] &&
        printf '  %s %s\n' "$(pad 'MGLRU (lru_gen)' 40)" "$(cat /sys/kernel/mm/lru_gen/enabled)"
    [[ -r /proc/sys/vm/swappiness ]] &&
        printf '  %s %s\n' "$(pad 'vm.swappiness' 40)" "$(cat /proc/sys/vm/swappiness)"
    if grep -qs virtio_balloon /proc/modules; then
        printf '  %s %s\n' "$(pad 'virtio_balloon' 40)" "YÜKLÜ"
        warn "virtio_balloon yüklü: 'hesaplanamayan' bellek hipervizöre geri
       verilmiş olabilir."
    fi
    (( EUID == 0 )) || printf '  %s %s\n' "$(pad 'Yetki' 40)" "root DEĞİL (bazı veriler görünmez)"
    printf '\n  Süreç bazlı döküm için: %s top --pss\n' "$SCRIPT_NAME"
    return 0
}

#------------------------------------------------------------------------------
# Komut: slab
#------------------------------------------------------------------------------
cmd_slab() {
    local count=10
    while (( $# )); do
        case "$1" in
            -c|--count) optval "$@"; count=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if [[ ! $count =~ ^[0-9]+$ ]] || (( 10#$count < 1 )); then
        die_usage "--count pozitif tam sayı olmalı."
    fi
    count=$(( 10#$count ))

    [[ -r /proc/slabinfo ]] ||
        die "/proc/slabinfo okunamıyor. Root ile çalıştırın: sudo $SCRIPT_NAME slab"

    local ps; ps="$(getconf PAGESIZE 2>/dev/null || printf '4096')"

    printf '%s== En Büyük Slab Önbellekleri (ilk %s) ==%s\n\n' "$C_BOLD" "$count" "$C_RESET"
    printf '  %s %12s %14s\n' "$(pad 'SLAB' 32)" "BOYUT" "NESNE"
    # Sıralı liste ÖNCE değişkene alınır. Doğrudan '... | while printf'
    # yazılsaydı, kullanıcı çıktıyı 'head'/'less'e borulayıp erken
    # kapattığında while SIGPIPE alır, pipefail bunu 141'e çevirir ve
    # ERR trap sahte "Beklenmeyen hata" basardı.
    local rows kb name objs
    rows="$(awk -v ps="$ps" 'NR>2 && NF>=16 && $15>0 {
                printf "%.0f\t%s\t%s\n", $15*$6*ps/1024, $1, $3 }' /proc/slabinfo |
            sort -rn -k1,1 | awk -v n="$count" 'NR<=n')" || rows=""
    while IFS=$'\t' read -r kb name objs; do
        [[ -n ${kb:-} ]] || continue
        printf '  %s %12s %14s\n' "$(pad "${name:0:32}" 32)" "$(human_kb "$kb")" "$objs"
    done <<< "$rows"

    local calc total
    calc="$(awk -v ps="$ps" 'NR>2 && NF>=16 { s += $15*$6*ps/1024 } END{ printf "%.0f", s }' /proc/slabinfo)" || calc=0
    total=$(( $(mi SReclaimable) + $(mi SUnreclaim) ))
    printf '\n  %s %12s\n' "$(pad 'slabinfo toplamı' 32)" "$(human_kb "$calc")"
    printf '  %s %12s\n' "$(pad 'meminfo Slab (SRecl + SUnrecl)' 32)" "$(human_kb "$total")"
    return 0
}

#------------------------------------------------------------------------------
# Komut: shared
#------------------------------------------------------------------------------
cmd_shared() {
    local count=10
    while (( $# )); do
        case "$1" in
            -c|--count) optval "$@"; count=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    if [[ ! $count =~ ^[0-9]+$ ]] || (( 10#$count < 1 )); then
        die_usage "--count pozitif tam sayı olmalı."
    fi
    count=$(( 10#$count ))

    printf '%s== Paylaşımlı Bellek, tmpfs ve Huge Page ==%s\n\n' "$C_BOLD" "$C_RESET"
    printf '  %s %12s   (Cached içinde, geri kazanılamaz)\n' \
        "$(pad 'Shmem (toplam paylaşımlı/tmpfs)' 34)" "$(human_kb "$(mi Shmem)")"
    printf '    Not: Shmem, hiçbir bağlama noktasında görünmeyen memfd/anonim\n'
    printf '         paylaşımlı belleği de içerir (QEMU, DPDK gibi).\n\n'

    if have df; then
        local trows kb mnt
        trows="$(df -kP -t tmpfs -t ramfs 2>/dev/null |
                 awk 'NR>1 && $3>0 { print $3"\t"$6 }' |
                 sort -rn -k1,1 | awk -v n="$count" 'NR<=n')" || trows=""
        while IFS=$'\t' read -r kb mnt; do
            [[ -n ${kb:-} ]] || continue
            printf '    %s %12s\n' "$(pad "${mnt:0:34}" 34)" "$(human_kb "$kb")"
        done <<< "$trows"
    fi
    if have ipcs; then
        local sysv
        sysv="$(ipcs -m 2>/dev/null |
                awk '$5 ~ /^[0-9]+$/ { s += $5 } END{ if (s>0) printf "%.0f", s/1024 }')" || sysv=""
        if [[ -n ${sysv:-} ]]; then
            printf '    %s %12s\n' "$(pad 'SysV paylaşımlı bellek (ipcs -m)' 34)" "$(human_kb "$sysv")"
        fi
    fi

    # sysfs girdileri sembolik olabilir; find değil GLOB kullanılır.
    local h sz nr free_
    for h in /sys/kernel/mm/hugepages/hugepages-*; do
        [[ -d $h ]] || continue
        sz="${h##*hugepages-}"; sz="${sz%kB}"
        nr="$(cat "$h/nr_hugepages" 2>/dev/null || printf '0')"
        free_="$(cat "$h/free_hugepages" 2>/dev/null || printf '0')"
        if (( nr > 0 )); then
            printf '    %s %12s   (adet %s, boş %s)\n' \
                "$(pad "hugepages ${sz}kB" 34)" "$(human_kb $(( nr * sz )))" "$nr" "$free_"
        fi
    done

    local z used
    for z in /sys/block/zram*/mm_stat; do
        [[ -r $z ]] || continue
        used="$(awk '{ print $3 }' "$z" 2>/dev/null)" || used=""
        if [[ -n ${used:-} ]]; then
            printf '    %s %12s\n' "$(pad "${z%/mm_stat} (sıkıştırılmış)" 34)" "$(human_kb $(( used / 1024 )))"
        fi
    done
    if [[ -r /sys/kernel/debug/zswap/pool_total_size ]]; then
        printf '    %s %12s\n' "$(pad 'zswap havuzu' 34)" \
            "$(human_kb "$(awk '{ printf "%.0f", $1/1024 }' /sys/kernel/debug/zswap/pool_total_size)")"
    fi
    return 0
}

#------------------------------------------------------------------------------
# Komut: numa
#------------------------------------------------------------------------------
cmd_numa() {
    if (( $# )); then die_usage "Bu komut seçenek almaz: $1"; fi

    local -a nodes=()
    local f
    for f in /sys/devices/system/node/node*/meminfo; do
        if [[ -r $f ]]; then nodes+=("$f"); fi
    done
    if (( ${#nodes[@]} == 0 )); then
        log "NUMA bilgisi yok (/sys/devices/system/node okunamıyor)."
        return 0
    fi

    printf '%s== NUMA Düğümleri (%s) ==%s\n\n' "$C_BOLD" "${#nodes[@]}" "$C_RESET"
    printf '  %s %12s %12s %12s %12s\n' \
        "$(pad 'DÜĞÜM' 8)" "TOPLAM" "BOŞ" "ANON" "DOSYA"
    local n t fr a fp
    for f in "${nodes[@]}"; do
        n="${f%/meminfo}"; n="${n##*/}"
        read -r t fr a fp < <(awk '
            /MemTotal/   { t=$4 } /MemFree/    { fr=$4 }
            /AnonPages:/ { a=$4 } /FilePages/  { fp=$4 }
            END { print t+0, fr+0, a+0, fp+0 }' "$f")
        printf '  %s %12s %12s %12s %12s\n' "$(pad "$n" 8)" \
            "$(human_kb "$t")" "$(human_kb "$fr")" "$(human_kb "$a")" "$(human_kb "$fp")"
    done
    return 0
}

dispatch() {
    local cmd=$1; shift
    case "$cmd" in
        overview|ozet)             cmd_overview "$@" ;;
        swap-top|swaptop)          cmd_swap_top "$@" ;;
        top)                       cmd_top "$@" ;;
        by-user|kullanici)         cmd_by_user "$@" ;;
        dirty|kirli)               cmd_dirty "$@" ;;
        drop-caches|onbellek)      cmd_drop_caches "$@" ;;
        min-free)                  cmd_min_free "$@" ;;
        accounting|muhasebe)       cmd_accounting "$@" ;;
        slab)                      cmd_slab "$@" ;;
        shared|paylasim)           cmd_shared "$@" ;;
        numa|dugum)                cmd_numa "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
