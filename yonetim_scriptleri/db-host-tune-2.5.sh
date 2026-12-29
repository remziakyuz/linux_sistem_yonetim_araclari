#!/usr/bin/env bash
#==============================================================================
#  İsim          : db-host-tune-2.5.sh
#  Açıklama      : Veritabanı sunucusu ayar aracı. HugePages, THP, sysctl,
#                  memlock/pam limitleri, min_free_kbytes ve G/Ç zamanlayıcı
#                  durumunu raporlar; HugePage sayısını SGA'dan, PostgreSQL'in
#                  bildirdiği ihtiyaçtan ya da çalışan paylaşımlı bellek
#                  segmentlerinden (MOS 401749.1) hesaplar ve kalıcı uygular;
#                  THP'yi çalışma zamanında ve çekirdek komut satırında
#                  kapatır/açar; profil bazlı sysctl değerleri, Oracle
#                  pam_limits, min_free_kbytes ve blok aygıtı kuyruk/read-
#                  ahead/zamanlayıcı ayarlarını udev kuralıyla kalıcı yazar;
#                  yazdığı her dosyayı geri alabilir. Değişmeyen dosyaya
#                  dokunmaz, gereksiz sysctl/udev yeniden yüklemesi yapmaz, asla
#                  yeniden başlatmaz.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2020-04-18
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.5
#  Gereksinimler : bash >= 4.4, procps (sysctl), coreutils; isteğe bağlı:
#                  grubby, util-linux (ipcs), udevadm, tuned-adm, postgres
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : db-host-tune-2.5.sh <komut> [seçenekler]
#                  Yardım: db-host-tune-2.5.sh help
#
#  Yerine geçtiği scriptler:
#    db-host-tune-2.1.sh, db-host-tune-2.2.sh, db-host-tune-2.3.sh (önceki sürüm),
#    60-oracle-schedulers.rules, db-host-tune-1.0.sh, disable-transparent-huge-
#    page.sh, disk-io-scheduler, disk-io-tuning.sh, disk-scheduler.txt,
#    huge_pages_pg_calc.sh, hugepage-20210702.sh, hugepage-20211218.sh,
#    hugepages.sh, hugepages4oracle.sh, oracle-hugepage.sh, oracle-set-
#    min_free_kb.sh, rhel-config-for-oracle.sh, rhel-config-for-oracle1.sh,
#    vm.free_kb.sh
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.5"
readonly SCRIPT_FIRST_DATE="2020-04-18"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='Oracle / PostgreSQL / MariaDB veritabanı sunucusu için çekirdek, bellek ve G/Ç ayarlama'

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
# db-host-tune - komutlar
#
# NOTLAR
#  * SGA birimsiz kabul edilmez: eski betiklerdeki kB/MB karışıklığı 1024 kat
#    fazla HugePage ayrılmasına ve sistemin açılamamasına yol açıyordu.
#  * Çalışan sistemde HugePage artırmak bellek birleştirme yüzünden uzun
#    süre yanıtsızlığa yol açabilir (Red Hat 69306); bakım penceresi önerilir.
#  * vm.zone_reclaim_mode=1 (eski disk-io-tuning.sh) çoğu veritabanında
#    gecikme artışına yol açar; bilinçli olarak uygulanmaz.
#==============================================================================
readonly SYSCTL_DIR="/etc/sysctl.d"
readonly LIMITS_DIR="/etc/security/limits.d"
readonly F_HUGE="$SYSCTL_DIR/90-db-hugepages.conf"
readonly F_TUNE="$SYSCTL_DIR/91-db-tuning.conf"
readonly F_MINFREE="$SYSCTL_DIR/92-db-min-free.conf"
readonly F_MEMLOCK="$LIMITS_DIR/90-db-memlock.conf"
readonly F_LIMITS="$LIMITS_DIR/91-db-limits.conf"
readonly F_UDEV_SCHED="/etc/udev/rules.d/60-db-io-scheduler.rules"
readonly F_UDEV_TUNE="/etc/udev/rules.d/61-db-io-tune.rules"

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    show                                                         (durum)
        HugePages, sysctl, THP, memlock, min_free_kbytes, G/Ç zamanlayıcıları, tuned.
    hugepages calc  --profile oracle|postgres [--sga BOYUT | --from-shm | --pgdata DIZIN] [--user AD]
    hugepages apply (aynı seçenekler)
        HugePage sayısını ve memlock limitini hesaplar/uygular.
          --sga 32G        paylaşılan bellek, birimiyle (K/M/G/T)
          --from-shm       çalışan SysV paylaşımlı bellek segmentlerinden (MOS 401749.1)
          --pgdata DIZIN   PostgreSQL: 'postgres -C shared_memory_size_in_huge_pages'
                           ya da çalışan postmaster'ın VmPeak değeri
          --user AD        hugetlb_shm_group ve memlock bu kullanıcı için yazılır
    thp off|on                                                   (thp)
        Transparent HugePages: çalışma zamanı + grubby ile kalıcı.
    sysctl [--profile oracle|postgres] [--apply]
        Önerilen çekirdek parametreleri ($F_TUNE).
    limits --user AD [--nofile N] [--nproc N] [--stack KB] [--apply]
        Veritabanı kullanıcısı için pam_limits ($F_LIMITS).
    min-free [--apply]                                           (min-bos)
        Önerilen vm.min_free_kbytes = MemTotal/250 x NUMA düğümü.
    io-scheduler [--scheduler ZAMANLAYICI] [--apply]             (zamanlayici)
        Aygıt başına zamanlayıcı. --apply ile udev kuralı: SSD/NVMe için 'none',
        döner disk için --scheduler (vars. mq-deadline).
    io-tune [--devices dm-0,sdb | --all-dm] [--nr-requests N] [--read-ahead KB]
            [--max-sectors KB] [--apply]                         (io-ayar)
        Blok aygıtı kuyruk ayarları; --apply ile hem anında hem udev ile kalıcı.
    revert                                                       (geri-al)
        Bu aracın yazdığı tüm yapılandırma dosyalarını (yedekleyerek) kaldırır.

ÖRNEKLER
    $SCRIPT_NAME show
    $SCRIPT_NAME hugepages calc --profile oracle --sga 32G --user oracle
    sudo $SCRIPT_NAME hugepages apply --profile oracle --from-shm --user oracle
    $SCRIPT_NAME hugepages calc --profile postgres --pgdata /var/lib/pgsql/data
    sudo $SCRIPT_NAME thp off
    sudo $SCRIPT_NAME sysctl --profile postgres --apply
    sudo $SCRIPT_NAME limits --user oracle --apply
    sudo $SCRIPT_NAME io-tune --all-dm --nr-requests 4096 --read-ahead 32768 --apply

UYARILAR
    * Bu araç hiçbir koşulda yeniden başlatma yapmaz; gerektiğinde bildirir.
    * Değerler genel başlangıç önerileridir; iş yüküne göre doğrulanmalıdır.
EOF
}

#------------------------------------------------------------------------------
# Yardımcılar
#------------------------------------------------------------------------------
meminfo_kb() { awk -v k="^$1:" '$0 ~ k { print $2; exit }' /proc/meminfo; }
human_kb() {
    awk -v k="${1:-0}" 'BEGIN { if (k >= 1048576) printf "%.2f GiB", k / 1048576; else if (k >= 1024) printf "%.1f MiB", k / 1024; else printf "%d KiB", k }'
}
size_to_kb() {
    local in=${1,,}
    [[ $in =~ ^([0-9]+(\.[0-9]+)?)([kmgt])(i?b)?$ ]] || return 1
    awk -v n="${BASH_REMATCH[1]}" -v u="${BASH_REMATCH[3]}" 'BEGIN { m = (u == "k") ? 1 : (u == "m") ? 1024 : (u == "g") ? 1048576 : 1073741824; printf "%d", n * m }'
}
hp_size_kb() {
    local s
    s="$(meminfo_kb Hugepagesize)"
    if ! { [[ $s =~ ^[0-9]+$ && $s -gt 0 ]]; }; then die "Hugepagesize okunamadı (/proc/meminfo)."; fi
    printf '%s' "$s"
}
numa_nodes() {
    local n=0 d
    for d in /sys/devices/system/node/node[0-9]*; do if [[ -d $d ]]; then n=$((n + 1)); fi; done
    printf '%s' "$(( n > 0 ? n : 1 ))"
}
active_of() { sed -n 's/.*\[\(.*\)\].*/\1/p' "$1" 2>/dev/null; }
reload_sysctl() {
    if (( $1 )); then run sysctl --system >/dev/null || warn "sysctl --system hata verdi; elle denetleyin."; step_done "sysctl yeniden yüklendi"
    else step_skip "sysctl dosyaları değişmedi; yeniden yüklenmedi"; fi
}
reload_udev() {
    if (( $1 )); then run udevadm control --reload-rules; run udevadm trigger --subsystem-match=block --action=change; step_done "udev kuralları yeniden yüklendi"
    else step_skip "udev kuralları değişmedi"; fi
}

#------------------------------------------------------------------------------
# show
#------------------------------------------------------------------------------
cmd_show() {
    local hps total nr free rsvd k lf found=0 d n
    (( $# == 0 )) || die_usage "show argüman almaz: $1"
    hps="$(hp_size_kb)" total="$(meminfo_kb MemTotal)"
    nr="$(meminfo_kb HugePages_Total)" free="$(meminfo_kb HugePages_Free)" rsvd="$(meminfo_kb HugePages_Rsvd)"
    section "Bellek"
    printf '  %s %16s\n' "$(pad 'Toplam RAM' 28)" "$(human_kb "$total")"
    printf '  %s %16s\n' "$(pad 'NUMA düğüm sayısı' 28)" "$(numa_nodes)"
    printf '  %s %16s\n' "$(pad 'HugePage boyutu' 28)" "$(human_kb "$hps")"
    section "HugePages"
    printf '  %s %16s\n  %s %16s\n  %s %16s\n' "$(pad Toplam 28)" "${nr:-0}" "$(pad Boş 28)" "${free:-0}" "$(pad Ayrılmış 28)" "${rsvd:-0}"
    if (( ${nr:-0} > 0 )); then
        printf '  %s %16s\n' "$(pad 'Ayrılan bellek' 28)" "$(human_kb $(( nr * hps )))"
        if (( free == nr )); then warn "Tüm HugePage'ler boşta: veritabanı kullanmıyor olabilir (hugetlb_shm_group/memlock?)."; fi
    fi
    section "Çekirdek parametreleri"
    for k in vm.nr_hugepages vm.hugetlb_shm_group vm.min_free_kbytes vm.swappiness vm.dirty_ratio vm.dirty_background_ratio \
             kernel.shmmax kernel.shmall kernel.sem fs.aio-max-nr fs.file-max; do
        printf '  %s %16s\n' "$(pad "$k" 28)" "$(sysctl -n "$k" 2>/dev/null | tr '\t' ' ' || echo -)"
    done
    printf '  %s %16s\n' "$(pad 'önerilen min_free_kbytes' 28)" "$(( total * $(numa_nodes) / 250 ))"
    section "Transparent HugePages"
    if [[ -r /sys/kernel/mm/transparent_hugepage/enabled ]]; then
        printf '  enabled: %s | defrag: %s\n' "$(active_of /sys/kernel/mm/transparent_hugepage/enabled)" "$(active_of /sys/kernel/mm/transparent_hugepage/defrag)"
        if grep -q '\[always\]' /sys/kernel/mm/transparent_hugepage/enabled; then warn "THP 'always'; Oracle/PostgreSQL için 'never' önerilir."; fi
    else
        printf '  (THP arayüzü yok)\n'
    fi
    section "memlock / nofile limitleri"
    for lf in /etc/security/limits.conf "$LIMITS_DIR"/*.conf; do
        [[ -r $lf ]] || continue
        if grep -qE '^[^#].*(memlock|nofile|nproc)' "$lf"; then grep -HE '^[^#].*(memlock|nofile|nproc)' "$lf" | sed 's/^/  /'; found=1; fi
    done
    (( found )) || printf '  (tanım yok)\n'
    section "G/Ç zamanlayıcıları"
    for d in /sys/block/*/queue/scheduler; do
        n=${d#/sys/block/}; n=${n%%/*}
        case "$n" in loop*|ram*|zram*|sr*) continue ;; esac
        printf '  %s %-12s rota=%s nr_req=%s ra=%skB\n' "$(pad "$n" 12)" "$(active_of "$d")" "$(cat "/sys/block/$n/queue/rotational" 2>/dev/null)" \
            "$(cat "/sys/block/$n/queue/nr_requests" 2>/dev/null)" "$(cat "/sys/block/$n/queue/read_ahead_kb" 2>/dev/null)"
    done
    if have_cmd tuned-adm; then section "tuned"; tuned-adm active 2>/dev/null | sed 's/^/  /' || true; fi
}

#------------------------------------------------------------------------------
# hugepages
#------------------------------------------------------------------------------
shm_segment_pages() {
    local hps=$1
    need_cmd_ro ipcs
    ipcs -m 2>/dev/null | awk -v h="$hps" '$5 ~ /^[0-9]+$/ && $5 > 0 { p = int($5 / (h * 1024)); if (p > 0) n += p + 1 } END { print n + 0 }'
}

cmd_hugepages() {
    local action=${1:-} sga="" profile=oracle dbuser="" pgdata="" fromshm=0 hps total sga_kb="" pages="" memlock pct shmgrp="" pid peak chg=0
    [[ $action == calc || $action == apply ]] || die_usage "Kullanım: $SCRIPT_NAME hugepages <calc|apply> [seçenekler]"
    shift
    while (( $# )); do
        case "$1" in
            --sga)      optval "$@"; sga=$2; shift 2 ;;
            --profile)  optval "$@"; profile=$2; shift 2 ;;
            --user)     optval "$@"; dbuser=$2; shift 2 ;;
            --pgdata)   optval "$@"; pgdata=$2; shift 2 ;;
            --from-shm) fromshm=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    case "$profile" in oracle|postgres|postgresql) ;; *) die_usage "Geçersiz profil: $profile (oracle | postgres)" ;; esac
    if (( fromshm )) && [[ -n $sga ]]; then die_usage "--from-shm ile --sga birlikte kullanılamaz."; fi
    if [[ -n $dbuser ]] && ! id -u "$dbuser" >/dev/null 2>&1; then die_usage "Kullanıcı yok: $dbuser"; fi
    hps="$(hp_size_kb)" total="$(meminfo_kb MemTotal)"
    if [[ -n $sga ]]; then
        sga_kb="$(size_to_kb "$sga")" || die_usage "--sga birimiyle verilmeli: 256G, 32768M, 512K (birimsiz kabul edilmez)."
    elif (( fromshm )); then
        pages="$(shm_segment_pages "$hps")"
        (( pages > 0 )) || die "Çalışan paylaşımlı bellek segmenti yok; veritabanını başlatıp yeniden deneyin ya da --sga verin."
        log "Paylaşımlı bellek segmentlerinden (MOS 401749.1): $pages sayfa"
    elif [[ $profile != oracle ]]; then
        if have_cmd postgres && [[ -n $pgdata ]]; then
            pages="$(postgres -C shared_memory_size_in_huge_pages -D "$pgdata" 2>/dev/null)" || pages=""
            [[ $pages =~ ^[0-9]+$ ]] || pages=""
            if [[ -n $pages ]]; then log "PostgreSQL'in bildirdiği ihtiyaç: $pages sayfa"; fi
        fi
        if [[ -z $pages && -n $pgdata && -r $pgdata/postmaster.pid ]]; then
            pid="$(awk 'NR == 1' "$pgdata/postmaster.pid")"
            peak="$(awk '/^VmPeak:/ { print $2 }' "/proc/$pid/status" 2>/dev/null)" || peak=""
            if [[ $peak =~ ^[0-9]+$ ]]; then pages=$(( peak / hps )); log "Çalışan postmaster VmPeak'inden: $pages sayfa (üst sınır tahmini)"; fi
        fi
        [[ -n $pages ]] || die_usage "PostgreSQL ihtiyacı belirlenemedi; --pgdata ile çalışan sunucuyu gösterin ya da --sga verin."
    else
        die_usage "Oracle için --sga BOYUT ya da --from-shm gerekli (SQL> show parameter sga_max_size)."
    fi
    if [[ -z $pages ]]; then pages=$(( (sga_kb + hps - 1) / hps )); fi
    sga_kb=$(( pages * hps ))
    memlock=$sga_kb
    (( sga_kb < total )) || die "İstenen paylaşılan bellek ($(human_kb "$sga_kb")) toplam RAM'e ($(human_kb "$total")) eşit ya da fazla; birimi denetleyin."
    pct=$(( sga_kb * 100 / total ))
    section "HugePages hesabı ($profile)"
    printf '  %s %16s\n  %s %16s\n  %s %16s\n  %s %16s\n  %s %15s%%\n' "$(pad 'Toplam RAM' 28)" "$(human_kb "$total")" "$(pad 'HugePage boyutu' 28)" "$(human_kb "$hps")" \
        "$(pad vm.nr_hugepages 28)" "$pages" "$(pad 'memlock (kB)' 28)" "$memlock" "$(pad 'RAM oranı' 28)" "$pct"
    if (( pct > 85 )); then warn "Paylaşılan bellek RAM'in %$pct'i; işletim sistemi için yer kalmayabilir (%70-80 tipik üst sınır)."; fi
    if [[ -n $dbuser ]]; then shmgrp="$(id -g "$dbuser")"; printf '  %s %16s\n' "$(pad "hugetlb_shm_group ($dbuser)" 28)" "$shmgrp"; fi
    if [[ $action == calc ]]; then log "Uygulamak için: sudo $SCRIPT_NAME hugepages apply ... (aynı seçeneklerle)"; return 0; fi
    if (( pct > 85 && ! FORCE )); then die "RAM'in %$pct'i ayrılırsa sistem açılmayabilir; uygulanmadı. Bilerek istiyorsanız --force ekleyin."; fi
    require_root "hugepages apply"
    # --user verilmediyse dosyadaki hugetlb_shm_group değeri korunur.
    if [[ -z $shmgrp && -r $F_HUGE ]]; then shmgrp=$(awk '$1 == "vm.hugetlb_shm_group" { print $3 }' "$F_HUGE"); fi
    CHANGED=0
    # Boru (|) kullanılmaz: CHANGED alt kabukta kalır ve sysctl yüklenmezdi.
    write_if_changed "$F_HUGE" 0644 root:root < <(printf '# %s tarafından yönetilir\nvm.nr_hugepages = %s\n' "${SCRIPT_NAME%-*}" "$pages"; if [[ -n $shmgrp ]]; then printf 'vm.hugetlb_shm_group = %s\n' "$shmgrp"; fi)
    chg=$CHANGED
    if [[ -n $dbuser ]]; then
        write_if_changed "$F_MEMLOCK" 0644 root:root < <(printf '# %s tarafından yönetilir\n' "${SCRIPT_NAME%-*}"; other_user_lines "$F_MEMLOCK" "$dbuser"
            printf '%s soft memlock %s\n%s hard memlock %s\n' "$dbuser" "$memlock" "$dbuser" "$memlock")
    else
        warn "--user verilmedi; memlock ve hugetlb_shm_group yazılmadı (Oracle bunlar olmadan HugePage kullanamaz)."
    fi
    reload_sysctl "$chg"
    if (( ! DRY_RUN )); then
        local now; now="$(sysctl -n vm.nr_hugepages)"
        if (( now < pages )); then warn "Yalnızca $now/$pages sayfa ayrılabildi (parçalanma); açılışta ayrılması için planlı yeniden başlatma gerekir."; fi
    fi
    log "memlock'un etkili olması için veritabanı kullanıcısının oturumu ve servisi yeniden başlatılmalıdır."
}

# Limit dosyasındaki, başka kullanıcılara ait satırlar (yeni kullanıcı eskisini silmesin).
other_user_lines() {
    [[ -r $1 ]] || return 0
    awk -v u="$2" 'NF && $1 !~ /^#/ && $1 != u' "$1"
}

# Verilen sayıların en büyüğü. shmall/file-max gibi değerler 64 bit sınırını aşabildiği için
# kabuk aritmetiği kullanılmaz.
max_num() { printf '%s\n' "$@" | grep -E '^[0-9]+$' | sort -n | tail -n1; }

#------------------------------------------------------------------------------
# thp
#------------------------------------------------------------------------------
cmd_thp() {
    local state=${1:-} want cur e=/sys/kernel/mm/transparent_hugepage/enabled d=/sys/kernel/mm/transparent_hugepage/defrag
    [[ $state == off || $state == on ]] || die_usage "Kullanım: $SCRIPT_NAME thp <off|on>"
    shift
    (( $# == 0 )) || die_usage "thp fazladan argüman almaz: $1"
    want=never; [[ $state == on ]] && want=always
    [[ -e $e ]] || die "THP arayüzü yok: $e"
    require_root "thp"
    cur="$(active_of "$e")"
    if [[ $cur == "$want" ]] && (( ! FORCE )); then step_skip "THP enabled zaten $want"
    else run sh -c "echo $want > $e"; step_done "THP enabled: $cur -> $want"; fi
    if [[ -w $d || $DRY_RUN == 1 ]] && [[ "$(active_of "$d")" != "$want" ]]; then run sh -c "echo $want > $d"; step_done "THP defrag -> $want"; fi
    if have_cmd grubby; then
        local gargs
        gargs="$(grubby --info=ALL 2>/dev/null | grep '^args=' || true)"
        if [[ -z $gargs ]]; then
            if (( DRY_RUN )); then
                warn "Çekirdek komut satırları okunamadı (root gerekir); plan gösteriliyor."
                if [[ $state == off ]]; then run grubby --update-kernel=ALL --args="transparent_hugepage=never"
                else run grubby --update-kernel=ALL --remove-args="transparent_hugepage"; fi
            else
                warn "grubby çekirdek bilgisi döndürmedi; komut satırı değiştirilmedi."
            fi
        elif [[ $state == off ]]; then
            if grep -qv 'transparent_hugepage=never' <<<"$gargs" || (( FORCE )); then
                run grubby --update-kernel=ALL --args="transparent_hugepage=never"; step_done "Çekirdek komut satırı: transparent_hugepage=never (yeniden başlatmada etkili)"
            else
                step_skip "transparent_hugepage=never zaten tüm çekirdeklerde"
            fi
        else
            if grep -q 'transparent_hugepage=' <<<"$gargs"; then
                run grubby --update-kernel=ALL --remove-args="transparent_hugepage"; step_done "transparent_hugepage parametresi kaldırıldı"
            else
                step_skip "Çekirdek komut satırında THP parametresi yok"
            fi
        fi
    else
        warn "grubby yok; ayar yalnızca çalışma zamanında geçerli."
    fi
}

#------------------------------------------------------------------------------
# sysctl / limits / min-free
#------------------------------------------------------------------------------
cmd_sysctl() {
    local profile=oracle apply=0 total nodes minfree page shmmax shmall body k
    while (( $# )); do
        case "$1" in
            --profile) optval "$@"; profile=$2; shift 2 ;;
            --apply)   apply=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    case "$profile" in oracle|postgres|postgresql) ;; *) die_usage "Geçersiz profil: $profile" ;; esac
    total="$(meminfo_kb MemTotal)" nodes="$(numa_nodes)" page="$(getconf PAGE_SIZE)"
    minfree=$(( total * nodes / 250 ))
    # Yeni sürümlerde varsayılan değerler önerilenden çok daha büyüktür; hiçbiri küçültülmez.
    # shmall toplam paylaşılan bellektir: RAM/2 olursa RAM'in yarısından büyük SGA açılamaz.
    shmmax=$(max_num "$(( total * 1024 / 2 ))" "$(sysctl -n kernel.shmmax 2>/dev/null)")
    shmall=$(max_num "$(( total * 1024 / page ))" "$(sysctl -n kernel.shmall 2>/dev/null)")
    local aio fmax
    aio=$(max_num 1048576 "$(sysctl -n fs.aio-max-nr 2>/dev/null)")
    fmax=$(max_num 6815744 "$(sysctl -n fs.file-max 2>/dev/null)")
    body="$(printf '# %s tarafından yönetilir (profil: %s)\nvm.min_free_kbytes = %s\nvm.swappiness = 10\nvm.dirty_ratio = 20\nvm.dirty_background_ratio = 5\nvm.dirty_expire_centisecs = 500\nvm.dirty_writeback_centisecs = 100\nfs.aio-max-nr = %s\nfs.file-max = %s\nkernel.shmmax = %s\nkernel.shmall = %s\n' \
        "${SCRIPT_NAME%-*}" "$profile" "$minfree" "$aio" "$fmax" "$shmmax" "$shmall")"
    if [[ $profile == oracle ]]; then
        local -a sem=() port=()
        read -r -a sem < <(sysctl -n kernel.sem 2>/dev/null) || true
        read -r -a port < <(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null) || true
        body+=$'\n'"kernel.shmmni = $(max_num 4096 "$(sysctl -n kernel.shmmni 2>/dev/null)")"
        body+=$'\n'"kernel.sem = $(max_num 250 "${sem[0]:-0}") $(max_num 32000 "${sem[1]:-0}") $(max_num 100 "${sem[2]:-0}") $(max_num 128 "${sem[3]:-0}")"
        body+=$'\n'"kernel.panic_on_oops = 1"
        for k in rmem_default:262144 rmem_max:4194304 wmem_default:262144 wmem_max:1048576; do
            body+=$'\n'"net.core.${k%%:*} = $(max_num "${k#*:}" "$(sysctl -n "net.core.${k%%:*}" 2>/dev/null)")"
        done
        # Port aralığı daraltılmaz: alt sınırın küçüğü, üst sınırın büyüğü alınır.
        if [[ -z ${port[0]:-} ]] || (( port[0] > 9000 )); then port[0]=9000; fi
        body+=$'\n'"net.ipv4.ip_local_port_range = ${port[0]} $(max_num 65500 "${port[1]:-0}")"
    fi
    section "Önerilen sysctl değerleri ($profile)"
    printf '%s\n' "$body" | sed 's/^/  /'
    if (( minfree > total / 20 )); then warn "min_free_kbytes RAM'in %5'inden fazla ($minfree kB); erken OOM riski."; fi
    if (( ! apply )); then log "Uygulamak için: sudo $SCRIPT_NAME sysctl --profile $profile --apply"; return 0; fi
    require_root "sysctl --apply"
    CHANGED=0
    write_if_changed "$F_TUNE" 0644 root:root < <(printf '%s\n' "$body")
    reload_sysctl "$CHANGED"
}

cmd_limits() {
    local user="" nofile=65536 nproc=16384 stack=32768 apply=0 memlock body
    while (( $# )); do
        case "$1" in
            --user)   optval "$@"; user=$2; shift 2 ;;
            --nofile) optval "$@"; nofile=$2; shift 2 ;;
            --nproc)  optval "$@"; nproc=$2; shift 2 ;;
            --stack)  optval "$@"; stack=$2; shift 2 ;;
            --apply)  apply=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $user ]] || die_usage "--user gerekli."
    id -u "$user" >/dev/null 2>&1 || die_usage "Kullanıcı yok: $user"
    for memlock in "$nofile" "$nproc" "$stack"; do is_uint "$memlock" || die_usage "Limit değerleri sayısal olmalı: $memlock"; done
    body="$(printf '# %s tarafından yönetilir\n%s soft nofile 1024\n%s hard nofile %s\n%s soft nproc 2047\n%s hard nproc %s\n%s soft stack 10240\n%s hard stack %s\n' \
        "${SCRIPT_NAME%-*}" "$user" "$user" "$nofile" "$user" "$user" "$nproc" "$user" "$user" "$stack")"
    section "pam_limits ($user)"
    printf '%s\n' "$body" | sed 's/^/  /'
    log "memlock için: $SCRIPT_NAME hugepages apply --user $user"
    if (( ! apply )); then log "Uygulamak için --apply"; return 0; fi
    require_root "limits --apply"
    write_if_changed "$F_LIMITS" 0644 root:root < <(head -n1 <<<"$body"; other_user_lines "$F_LIMITS" "$user"; tail -n +2 <<<"$body")
    log "Yeni oturumlarda etkili olur."
}

cmd_min_free() {
    local apply=0 total nodes rec cur
    while (( $# )); do
        case "$1" in
            --apply) apply=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    total="$(meminfo_kb MemTotal)" nodes="$(numa_nodes)"
    rec=$(( total * nodes / 250 )) cur="$(sysctl -n vm.min_free_kbytes)"
    printf '  Önerilen vm.min_free_kbytes : %s (MemTotal/250 x %s NUMA)\n  Mevcut                      : %s\n' "$rec" "$nodes" "$cur"
    if (( ! apply )); then return 0; fi
    require_root "min-free --apply"
    if (( cur == rec )) && (( ! FORCE )); then step_skip "vm.min_free_kbytes zaten $rec"
    else run sysctl -q -w "vm.min_free_kbytes=$rec"; step_done "vm.min_free_kbytes: $cur -> $rec"; fi
    write_if_changed "$F_MINFREE" 0644 root:root < <(printf '# %s tarafından yönetilir\nvm.min_free_kbytes = %s\n' "${SCRIPT_NAME%-*}" "$rec")
}

#------------------------------------------------------------------------------
# io-scheduler / io-tune
#------------------------------------------------------------------------------
cmd_io_scheduler() {
    local sched=mq-deadline apply=0 d n rota avail act
    while (( $# )); do
        case "$1" in
            --scheduler) optval "$@"; sched=$2; shift 2 ;;
            --apply)     apply=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ $sched =~ ^(mq-deadline|deadline|bfq|kyber|none|noop|cfq)$ ]] || die_usage "Geçersiz zamanlayıcı: $sched"
    printf '%s %s %s %s\n' "$(pad AYGIT 12)" "$(pad DÖNER 7)" "$(pad AKTİF 14)" DESTEKLENEN
    for d in /sys/block/*; do
        n=${d##*/}
        [[ -r $d/queue/scheduler ]] || continue
        case "$n" in loop*|ram*|zram*|dm-*|sr*) continue ;; esac
        rota="$(cat "$d/queue/rotational" 2>/dev/null)" avail="$(cat "$d/queue/scheduler")" act="$(active_of "$d/queue/scheduler")"
        printf '%s %s %s %s\n' "$(pad "$n" 12)" "$(pad "$( [[ $rota == 1 ]] && echo evet || echo hayır)" 7)" "$(pad "${act:--}" 14)" "$avail"
    done
    if (( ! apply )); then log "Kalıcı kural için: sudo $SCRIPT_NAME io-scheduler --scheduler $sched --apply"; return 0; fi
    require_root "io-scheduler --apply"
    CHANGED=0
    write_if_changed "$F_UDEV_SCHED" 0644 root:root < <(printf '# %s tarafından yönetilir\nACTION=="add|change", KERNEL=="sd*[!0-9]|vd*[!0-9]|xvd*[!0-9]", ATTR{queue/rotational}=="0", ATTR{queue/scheduler}="none"\nACTION=="add|change", KERNEL=="nvme*n*", ENV{DEVTYPE}=="disk", ATTR{queue/scheduler}="none"\nACTION=="add|change", KERNEL=="sd*[!0-9]|vd*[!0-9]", ATTR{queue/rotational}=="1", ATTR{queue/scheduler}="%s"\n' \
        "${SCRIPT_NAME%-*}" "$sched")
    reload_udev "$CHANGED"
}

cmd_io_tune() {
    local devs="" alldm=0 nrq="" ra="" ms="" apply=0 d n rules="" f kotu=0 yazilan=0
    local -a list=() matches=()
    while (( $# )); do
        case "$1" in
            --devices)     optval "$@"; devs=$2; shift 2 ;;
            --all-dm)      alldm=1; shift ;;
            --nr-requests) optval "$@"; nrq=$2; shift 2 ;;
            --read-ahead)  optval "$@"; ra=$2; shift 2 ;;
            --max-sectors) optval "$@"; ms=$2; shift 2 ;;
            --apply)       apply=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    for f in "$nrq" "$ra" "$ms"; do [[ -z $f ]] || is_uint "$f" || die_usage "Değerler sayısal olmalı: $f"; done
    if (( alldm )); then for d in /sys/block/dm-*; do if [[ -d $d ]]; then list+=("${d##*/}"); fi; done
    elif [[ -n $devs ]]; then IFS=',' read -r -a list <<<"$devs"
    else die_usage "--devices ya da --all-dm gerekli."; fi
    (( ${#list[@]} )) || die "İşlenecek aygıt yok."
    for n in "${list[@]}"; do
        [[ $n =~ ^[A-Za-z0-9!_-]+$ && -d /sys/block/$n/queue ]] || die_usage "Aygıt yok: $n"
        # LVM gibi istek kuyruğu olmayan aygıtlarda nr_requests dosyası bulunmaz.
        printf '  %s nr_requests=%s read_ahead_kb=%s max_sectors_kb=%s (üst sınır %s)\n' "$(pad "$n" 10)" \
            "$(cat /sys/block/"$n"/queue/nr_requests 2>/dev/null || echo yok)" "$(cat /sys/block/"$n"/queue/read_ahead_kb)" \
            "$(cat /sys/block/"$n"/queue/max_sectors_kb)" "$(cat /sys/block/"$n"/queue/max_hw_sectors_kb)"
    done
    [[ -n $nrq$ra$ms ]] || return 0
    if (( ! apply )); then log "Uygulamak için --apply"; return 0; fi
    require_root "io-tune --apply"
    for n in "${list[@]}"; do
        # Çekirdeğin reddettiği değer kalıcı kurala da yazılmaz.
        local q=/sys/block/$n/queue ms_n=$ms nrq_n=$nrq ra_n=$ra
        if [[ -n $ms_n ]] && (( ms_n > $(cat "$q/max_hw_sectors_kb") )); then warn "$n: max_sectors $ms_n > donanım sınırı; atlandı."; ms_n=""; fi
        if [[ -n $nrq && ! -e $q/nr_requests ]]; then step_skip "$n: nr_requests ayarı yok (istek kuyruğu olmayan aygıt)"; nrq_n=""
        elif [[ -n $nrq && $(cat "$q/nr_requests") != "$nrq" ]]; then if run sh -c "echo $nrq > $q/nr_requests"; then yazilan=$(( yazilan + 1 )); else warn "$n nr_requests yazılamadı"; nrq_n=""; kotu=$(( kotu + 1 )); fi; fi
        if [[ -n $ra && $(cat "$q/read_ahead_kb") != "$ra" ]]; then if run sh -c "echo $ra > $q/read_ahead_kb"; then yazilan=$(( yazilan + 1 )); else warn "$n read_ahead yazılamadı"; ra_n=""; kotu=$(( kotu + 1 )); fi; fi
        if [[ -n $ms_n && $(cat "$q/max_sectors_kb") != "$ms_n" ]]; then if run sh -c "echo $ms_n > $q/max_sectors_kb"; then yazilan=$(( yazilan + 1 )); else warn "$n max_sectors yazılamadı"; ms_n=""; kotu=$(( kotu + 1 )); fi; fi
        if [[ -z $nrq_n$ra_n$ms_n ]]; then continue; fi
        local match
        if [[ $n == dm-* ]]; then match="ENV{DM_NAME}==\"$(cat "/sys/block/$n/dm/name" 2>/dev/null)\""; else match="KERNEL==\"$n\""; fi
        rules+="ACTION==\"add|change\", SUBSYSTEM==\"block\", $match"
        if [[ -n $nrq_n ]]; then rules+=", ATTR{queue/nr_requests}=\"$nrq_n\""; fi
        if [[ -n $ra_n ]]; then rules+=", ATTR{queue/read_ahead_kb}=\"$ra_n\""; fi
        if [[ -n $ms_n ]]; then rules+=", ATTR{queue/max_sectors_kb}=\"$ms_n\""; fi
        rules+=$'\n'
        matches+=("SUBSYSTEM==\"block\", $match")
    done
    if [[ -z $rules ]]; then die "Hiçbir ayar uygulanamadı; kalıcı kural yazılmadı."; fi
    if (( yazilan )); then step_done "Çalışma zamanı ayarları uygulandı ($yazilan değer)"; else step_skip "Çalışma zamanı değerleri zaten istenen gibi"; fi
    CHANGED=0
    # Daha önce başka aygıtlar için yazılmış kurallar korunur; aynı aygıtın eski kuralı değişir.
    write_if_changed "$F_UDEV_TUNE" 0644 root:root < <(
        printf '# %s tarafından yönetilir (dm aygıtları ada göre eşlenir)\n' "${SCRIPT_NAME%-*}"
        if [[ -r $F_UDEV_TUNE ]]; then
            while IFS= read -r f; do
                [[ -n $f && $f != \#* ]] || continue
                for d in "${matches[@]}"; do if [[ $f == *"$d,"* || $f == *"$d" ]]; then continue 2; fi; done
                printf '%s\n' "$f"
            done <"$F_UDEV_TUNE"
        fi
        printf '%s' "$rules")
    if (( CHANGED )); then run udevadm control --reload-rules; step_done "udev kuralları yeniden yüklendi"; fi
    (( kotu == 0 )) || die "$kotu değer yazılamadı (yukarıdaki uyarılara bakın); bunlar kalıcı kurala eklenmedi."
}

#------------------------------------------------------------------------------
# revert
#------------------------------------------------------------------------------
cmd_revert() {
    local f any=0 sys=0 udev=0
    (( $# == 0 )) || die_usage "revert argüman almaz: $1"
    require_root "revert"
    confirm "Bu aracın yazdığı tüm yapılandırma dosyaları kaldırılsın mı?"
    for f in "$F_HUGE" "$F_TUNE" "$F_MINFREE" "$F_MEMLOCK" "$F_LIMITS" "$F_UDEV_SCHED" "$F_UDEV_TUNE"; do
        if [[ -e $f ]]; then
            backup_file "$f"; run rm -f -- "$f"; step_done "Kaldırıldı: $f"; any=1
            case "$f" in "$SYSCTL_DIR"/*) sys=1 ;; /etc/udev/*) udev=1 ;; esac
        else
            step_skip "Zaten yok: $f"
        fi
    done
    if (( sys )); then reload_sysctl 1; fi
    if (( udev )); then run udevadm control --reload-rules; fi
    if (( any )); then log "Çalışma zamanı değerleri ve çekirdek komut satırı (THP) değişmedi; tam dönüş için yeniden başlatma ve 'thp on' gerekebilir."; fi
}

#------------------------------------------------------------------------------
dispatch() {
    local cmd=$1; shift
    case "$cmd" in
        show|durum)               cmd_show "$@" ;;
        hugepages)                cmd_hugepages "$@" ;;
        thp)                      cmd_thp "$@" ;;
        sysctl)                   cmd_sysctl "$@" ;;
        limits|limitler)          cmd_limits "$@" ;;
        min-free|min-bos)         cmd_min_free "$@" ;;
        io-scheduler|zamanlayici) cmd_io_scheduler "$@" ;;
        io-tune|io-ayar)          cmd_io_tune "$@" ;;
        revert|geri-al)           cmd_revert "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
