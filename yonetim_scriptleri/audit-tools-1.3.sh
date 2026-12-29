#!/usr/bin/env bash
#==============================================================================
#  İsim          : audit-tools-1.3.sh
#  Açıklama      : Canlı sistemin ya da sosreport kopyasının audit günlüklerini
#                  (sıkıştırılmış rotasyonlar dâhil) salt okunur çözümler: hangi
#                  kuralın ne kadar kayıt ve işlemci yükü ürettiğini, yönetici
#                  etkinliği ile servis otomasyonu ayrımını, kayıt türlerini,
#                  yoğun dakikaları, sudo ve oturumları, en sık komutları,
#                  başarısız ve yetkisiz erişimleri, denetim sağlığını raporlar;
#                  tek anahtar, olay ya da oturum ayrıntısı verir, kural
#                  dosyasıyla eşleyip gürültülü kurallar için filtre önerisi
#                  üretir, CSV/JSON çıktı verir. İki günlük dizinini önlem
#                  öncesi/sonrası karşılaştırır. Yüksek işlemci ve audit seli
#                  teşhisi için sistem, audit, SELinux, setroubleshoot, Splunk
#                  ve D-Bus verisini tek pakette toplar.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2026-08-04
#  Güncelleme    : 2026-12-25
#  Sürüm         : 1.3
#  Gereksinimler : bash >= 4.4, gawk, coreutils; triage için audit (auditctl,
#                  aureport, ausearch), policycoreutils; isteğe bağlı strace
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : audit-tools-1.3.sh <komut> [seçenekler]
#                  Yardım: audit-tools-1.3.sh help
#
#  Yerine geçtiği scriptler:
#    audit-tools-1.1.sh, audit-tools-1.2.sh (önceki sürüm),
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="1.3"
readonly SCRIPT_FIRST_DATE="2026-08-04"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='Linux audit günlüklerinin çevrimdışı çözümlemesi (kural yükü, sudo, yetkisiz erişim, olay/oturum), önce/sonra karşılaştırma ve audit seli teşhis paketi'
DEFAULT_CMD=analyze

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
# audit-tools - Linux audit günlüklerinin çevrimdışı çözümlemesi, karşılaştırma
# ve yüksek CPU / audit seli teşhis verisi toplama
#==============================================================================
# Çözümleme motoru (dosya bulma, akış ve gawk programları)
oku() {
    case "$1" in
        *.gz)  zcat  -- "$1" 2>/dev/null ;;
        *.xz)  xzcat -- "$1" 2>/dev/null ;;
        *.bz2) bzcat -- "$1" 2>/dev/null ;;
        *)     cat   -- "$1" 2>/dev/null ;;
    esac
}

# dizindeki log dosyalarini bul, icerikteki ILK olay zamanina gore sirala
# (eski -> yeni); sonuc SIRALI dizisine yazilir
dosyalari_bul() {
    local d="$1" f ep siral
    [ -d "$d" ] || { echo "HATA: dizin yok: $d" >&2; return 2; }
    local adaylar=() okunamadi=0
    shopt -s nullglob
    adaylar=( "$d"/audit.log* )
    [ ${#adaylar[@]} -eq 0 ] && adaylar=( "$d"/* )
    shopt -u nullglob
    SIRALI=()
    local okunur=()
    for f in "${adaylar[@]}"; do
        [ -f "$f" ] || continue
        if [ -r "$f" ]; then okunur+=( "$f" ); else okunamadi=$((okunamadi+1)); fi
    done
    [ ${#okunur[@]} -gt 0 ] || { echo "HATA: okunabilir dosya yok: $d (root gerekebilir: sudo $SCRIPT_NAME ...)" >&2; return 2; }
    [ "$okunamadi" -gt 0 ] && echo "UYARI: $d altinda $okunamadi dosya okunamadi (izin); analiz okunabilenlerle surer." >&2
    siral=$(for f in "${okunur[@]}"; do
        ep=$(oku "$f" | head -c 65536 | LC_ALL=C grep -aoE 'audit\([0-9]{9,11}\.[0-9]{1,3}' | head -1 | tr -dc '0-9.' || true)
        printf '%s\t%s\n' "${ep:-9999999999}" "$f"
    done | sort -n)
    while IFS=$'\t' read -r _ f; do SIRALI+=( "$f" ); done <<< "$siral"
    return 0
}

# SIRALI dizisindeki dosyalari marker satirlariyla ayirarak akit
akit() {
    local f rc
    for f in "${SIRALI[@]}"; do
        printf '\001\001DOSYA %s\n' "${f##*/}"
        rc=0
        oku "$f" || rc=$?
        # 141: çözümleme erken bitti; dosya sorunu değildir.
        if (( rc != 0 && rc != 141 )); then echo "UYARI: ${f##*/} tümüyle okunamadı (bozuk ya da açma aracı yok); rapor eksik veriyle üretildi." >&2; fi
    done
    return 0
}

# =============================================================================
# ana analiz programi (gawk)
# =============================================================================
# shellcheck disable=SC2016  # gawk programı; $ alanları awk içinde genişler
ANA_AWK='
function ts(e) { if (e <= 0) return "-"; return strftime("%Y-%m-%d %H:%M:%S", e) }

function sure(s,   g, h, m, out) {
    if (s <= 0) return "0sn"
    g = int(s/86400); s -= g*86400
    h = int(s/3600);  s -= h*3600
    m = int(s/60);    s  = int(s%60)
    out = ""
    if (g) out = out g "gun "
    if (h) out = out h "sa "
    if (m) out = out m "dk "
    if (s || out == "") out = out s "sn"
    sub(/ $/, "", out)
    return out
}

function temizle(s) { gsub(/[^\040-\176]/, "?", s); return s }

# satirdan alan cek: once key="deger", olmazsa key=deger (bosluk/GS sonu)
function getv(l, k,   re, v) {
    re = "(^|[ \035\047])" k "=\"[^\"]*\""
    if (match(l, re)) {
        v = substr(l, RSTART, RLENGTH)
        sub(/^[^"]*"/, "", v); sub(/"$/, "", v)
        return v
    }
    re = "(^|[ \035\047])" k "=[^ \035\047]*"
    if (match(l, re)) {
        v = substr(l, RSTART, RLENGTH)
        sub(/^[^=]*=/, "", v)
        return v
    }
    return ""
}

# hex kodlu degeri coz (audit, ozel karakter iceren degerleri hex yazar;
# duz degerler ciftirnaklidir). 00 ayraci bosluga cevrilir.
function hexcoz(s,   i, n, out) {
    if (s ~ /^"/) { gsub(/^"|"$/, "", s); return s }
    if (s !~ /^[0-9A-Fa-f]+$/ || length(s) % 2 || length(s) < 4) return s
    out = ""
    for (i = 1; i <= length(s); i += 2) {
        n = strtonum("0x" substr(s, i, 2))
        if (n == 0) out = out " "
        else if (n < 32 || n > 126) out = out "."
        else out = out sprintf("%c", n)
    }
    sub(/ +$/, "", out)
    return out
}

# EXECVE satirindaki a0,a1,... argumanlarini birlestirilmis komuta cevir
function execve_komut(l,   cmd, rest, v) {
    cmd = ""; rest = l
    while (match(rest, / a[0-9]+=("[^"]*"|[0-9A-Fa-f]+)/)) {
        v = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/^ a[0-9]+=/, "", v)
        cmd = cmd (cmd == "" ? "" : " ") hexcoz(v)
    }
    if (length(cmd) > 100) cmd = substr(cmd, 1, 97) "..."
    return temizle(cmd)
}

# alan cek + ciplak (tirnaksiz) degerse hex coz (comm/exe ozel karakter
# icerdiginde audit degeri tirnaksiz hex yazar; ornek 42756E... = "Bun ...")
function alan_coz(l, k,   re) {
    re = "(^|[ \035\047])" k "=\""
    if (match(l, re)) return getv(l, k)
    return hexcoz(getv(l, k))
}

# auid alanindan gercek kullanici: zenginlestirilmis AUID varsa onu kullan
function kullanici(l,   u) {
    u = getv(l, "AUID")
    if (u != "") return u
    u = getv(l, "auid")
    if (u == "4294967295" || u == "-1" || u == "") return "unset"
    return "uid:" u
}

function errad(n) {
    if (n == 1)  return "EPERM"
    if (n == 2)  return "ENOENT"
    if (n == 13) return "EACCES"
    return "errno" n
}

# bir anahtarin en cok kayit ureten sureci; SYSCALL kaydi neredeyse hic
# olmayan anahtarlarda (SERVICE_*/BPF gibi) surec yerine baskin tur gosterilir
function topsurec(key,   best, bn, ck, a, tbest, tn) {
    bn = 0; best = "-"
    for (ck in kc) {
        split(ck, a, SUBSEP)
        if (a[1] == key && kc[ck] > bn) { bn = kc[ck]; best = a[2] }
    }
    tn = 0; tbest = "-"
    for (ck in ktype) {
        split(ck, a, SUBSEP)
        if (a[1] == key && ktype[ck] > tn) { tn = ktype[ck]; tbest = a[2] }
    }
    if (bn && bn*20 >= klines[key]) return sprintf("%s (%d)", best, bn)
    if (bn) return sprintf("tur:%s (%d); surec:%s (%d)", tbest, tn, best, bn)
    if (tn) return sprintf("tur:%s (%d)", tbest, tn)
    return "-"
}

# bir dakikanin baskin anahtari
function topdakika(m,   best, bn, ck, a) {
    bn = 0; best = "-"
    for (ck in mk) {
        split(ck, a, SUBSEP)
        if (a[1] == m && mk[ck] > bn) { bn = mk[ck]; best = a[2] }
    }
    if (bn) return sprintf("%s (%%%d)", best, int(bn*100/mcnt[m]))
    return "-"
}

function jesc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); return s }

function cizgi() { print "-------------------------------------------------------------------------------" }

BEGIN {
    MARK = sprintf("%c%c", 1, 1)
    RING = 1000
    CURF = "?"
    EV = 0; TL = 0; TB = 0; GFIRST = 0; GLAST = 0
    prevSER = -1
}

# =============================================================================
# ana dongu
# =============================================================================
{
    if (substr($0, 1, 2) == MARK) {
        CURF = substr($0, 9)
        if (!(CURF in fl)) { FSIRA[++FN] = CURF; fl[CURF] = 0 }
        next
    }

    # kayit turu
    if (match($0, /^type=[A-Z_0-9]+/)) T = substr($0, 6, RLENGTH - 5)
    else T = "?"

    # olay kimligi: msg=audit(EPOCH.MS:SIRA). Haritalar TAM kimlikle (IDS)
    # tutulur: seri no reboot sonrasi sifirlanip cakisabilir (lab dogrulamasi)
    EP = 0; MS = "000"; SER = -1; IDS = ""
    if (match($0, /msg=audit\([0-9]+\.[0-9]+:[0-9]+\)/)) {
        idstr = substr($0, RSTART + 10, RLENGTH - 11)
        split(idstr, ia, /[.:]/)
        EP = ia[1] + 0; MS = ia[2]; SER = ia[3] + 0; IDS = idstr
    }

    if (EP && (EP < BAS || EP > SON)) next

    bytes = length($0) + 1
    TL++; TB += bytes
    fl[CURF]++; fb[CURF] += bytes
    if (EP) {
        if (!ffirst[CURF]) ffirst[CURF] = EP
        flast[CURF] = EP
        if (!GFIRST || EP < GFIRST) GFIRST = EP
        if (EP > GLAST) GLAST = EP
    }
    tcount[T]++; tbytes[T] += bytes

    # anahtar (key): kural satirinda gecer; olayin diger kayitlarina
    # id2key uzerinden tasinir (gruplama).
    # ONEMLI: CONFIG_CHANGE kaydindaki key= alani kural YUKLEMESIDIR (augenrules/
    # auditctl), kuralin tetiklenmesi DEGIL; ayri kovada sayilir ki anahtar
    # hacimleri ve surec dagilimlari yaniltici sismesin.
    k = ""
    if (T == "CONFIG_CHANGE") {
        k = "(kural-yonetimi)"
    } else if (match($0, /(^|[ \035])key="[^"]*"/)) {
        k = substr($0, RSTART, RLENGTH)
        sub(/^[^"]*"/, "", k); sub(/"$/, "", k)
        k = temizle(k)
    } else if (match($0, /(^|[ \035])key=[0-9A-Fa-f]+([ \035]|$)/)) {
        # Özel karakter içeren anahtar tırnaksız ve onaltılık yazılır.
        k = substr($0, RSTART, RLENGTH)
        sub(/^[^=]*=/, "", k); gsub(/[ \035]/, "", k)
        k = temizle(hexcoz(k))
    }
    if (k == "(null)") k = ""
    if (IDS != "" && !(IDS in idep)) idep[IDS] = EP
    # anahtarli olaylar KESIN sayilir (olay basina bir kez, ilk goruste);
    # anahtarsizlar icin kimlik-gecis sezgiseli kullanilir (girisme payi kucuk)
    if (k != "" && IDS != "" && !(IDS in id2key)) { id2key[IDS] = k; kolay[k]++ }
    if (k == "" && IDS != "" && (IDS in id2key)) k = id2key[IDS]
    ak = (k == "" ? "(anahtarsiz)" : k)

    # toplam olay sayaci: ayni olayin kayitlari cogunlukla ardisik yazilir
    if (IDS != prevIDS) { EV++; prevIDS = IDS; if (k == "") kolay[ak]++ }

    klines[ak]++; kbytes[ak] += bytes
    ktype[ak SUBSEP T]++
    if (EP) {
        if (!kfirst[ak]) kfirst[ak] = EP
        klast[ak] = EP
        m = int(EP/60)*60
        mcnt[m]++; mk[m SUBSEP ak]++
        # anahtar basina saniye-tepe sayaci (CPU tahmini icin); harita tabanli,
        # cunku firtinada kayitlar saniye sinirinda ms duzeyinde girisiyor
        kk = ak SUBSEP EP
        kseccnt[kk]++
        if (kseccnt[kk] > kpeak[ak]) { kpeak[ak] = kseccnt[kk]; kpeakat[ak] = EP }
        gseccnt[EP]++
        if (gseccnt[EP] > gpeak) { gpeak = gseccnt[EP]; gpeakat = EP }
    }
    if (T == "SYSCALL") {
        c = alan_coz($0, "comm"); if (c == "") c = "?"
        kc[ak SUBSEP temizle(c)]++
        e2 = alan_coz($0, "exe"); if (e2 != "") kex[ak SUBSEP temizle(e2)]++
        # v2.2: kaynak dokumu sayaclari (saha dersi lprptrsvtb01 04.08.2026:
        # 1.31M rootcmd olayinin yalnizca %0.08i konsoldandi). konsol = tty
        # pts*/tty*; servis = auid unset (login gecmemis daemon); farkli ses
        # sayisi cron kokenine isaret eder (her cron isi yeni oturum acar).
        ksys[ak]++
        tv9 = getv($0, "tty")
        if (tv9 ~ /^(pts|tty)[0-9]/) kkon[ak]++
        av9 = getv($0, "auid")
        if (av9 == "4294967295" || av9 == "-1") ksrv[ak]++
        sv9 = getv($0, "ses")
        if (sv9 != "" && sv9 != "4294967295" && !((ak SUBSEP sv9) in ksesg)) { ksesg[ak SUBSEP sv9] = 1; ksesn[ak]++ }
    }

    # bellek: eski olay kimliklerini birak (zamana gore; reboot guvenli)
    if (TL % 200000 == 0) {
        for (s in idep) if (idep[s] < EP - 120) {
            delete idep[s]; delete id2key[s]; delete pend[s]
            delete pendu[s]; delete id2ses[s]
        }
        for (kk in kseccnt) { split(kk, ka, SUBSEP); if (ka[2] + 0 < EP - 120) delete kseccnt[kk] }
        for (s in gseccnt)  if (s + 0 < EP - 120) delete gseccnt[s]
    }

    # ------------------------------------------------------------- olay modu
    if (MODE == "olay" && SER == OLAY + 0 && (OLAYZ == "" || OLAYZ == EP "." MS)) {
        line = $0
        if (match(line, /proctitle=[0-9A-Fa-f]+/)) {
            hx = substr(line, RSTART + 10, RLENGTH - 10)
            line = substr(line, 1, RSTART - 1) "proctitle=\"" hexcoz(hx) "\"" substr(line, RSTART + RLENGTH)
        }
        if (match(line, / cmd=[0-9A-Fa-f]+/)) {
            hx = substr(line, RSTART + 5, RLENGTH - 5)
            line = substr(line, 1, RSTART) "cmd=\"" hexcoz(hx) "\"" substr(line, RSTART + RLENGTH)
        }
        gsub(/\035/, " | ", line)
        # Ayni sira numarasi yeniden baslatmadan sonra tekrar kullanilabilir: her olayin basligi ayri yazilir.
        if (sonolay != EP "." MS) {
            if (!((EP "." MS) in osay)) { osay[EP "." MS] = 1; onsay++ }
            sonolay = EP "." MS
            printf "OLAY %s  zaman: %s.%s  (ham kimlik: %s.%s:%s)\n", OLAY, ts(EP), MS, EP, MS, OLAY
            if (ak != "(anahtarsiz)") printf "anahtar (kural): %s\n", ak
            printf "dosya: %s\n", CURF
            cizgi()
        }
        obuldu++
        printf "%2d) %-11s %s\n", obuldu, T, temizle(line)
        next
    }
    if (MODE == "olay") next

    # ----------------------------------------------------------- oturum modu
    if (MODE == "oturum") {
        sv = getv($0, "ses")
        if (sv != "") { if (IDS != "") id2ses[IDS] = sv }
        else if (IDS != "" && (IDS in id2ses)) sv = id2ses[IDS]
        if (sv != OTURUM) next
        if (!obas) {
            printf "=== OTURUM ses=%s KRONOLOJISI ===  (kaynak: %s)\n", OTURUM, DIZIN
            cizgi()
            obas = 1
        }
        if (T == "SYSCALL") {
            sysn = getv($0, "SYSCALL"); if (sysn == "") sysn = "sys" getv($0, "syscall")
            okul[kullanici($0)]++
            # basarili execve ozetini EXECVE satiri verir; tekrari atla
            if (sysn !~ /^execve/ || getv($0, "success") == "no")
                printf "%s  %-9s %s comm=%s sonuc=%s exit=%s%s\n", ts(EP), "SYSCALL", sysn, \
                    temizle(getv($0, "comm")), getv($0, "success"), getv($0, "exit"), \
                    (ak != "(anahtarsiz)" ? " anahtar=" ak : "")
        } else if (T == "EXECVE") {
            printf "%s  %-9s %s\n", ts(EP), "KOMUT", execve_komut($0)
        } else if (T == "USER_CMD") {
            printf "%s  %-9s %s: %s (dizin=%s sonuc=%s)\n", ts(EP), "SUDO", kullanici($0), \
                temizle(hexcoz(getv($0, "cmd"))), temizle(getv($0, "cwd")), getv($0, "res")
        } else if (T == "PATH" || T == "PROCTITLE" || T == "CWD") {
            oatla++
        } else {
            printf "%s  %-9s %s%s%s sonuc=%s\n", ts(EP), T, \
                (getv($0, "op") != "" ? "op=" getv($0, "op") " " : ""), \
                (getv($0, "exe") != "" ? "exe=" temizle(getv($0, "exe")) " " : ""), \
                (getv($0, "terminal") != "" ? "terminal=" getv($0, "terminal") : ""), getv($0, "res")
        }
        ocount++
        if (!ofirst) ofirst = EP
        olast = EP
        next
    }

    # --------------------------------------------------------- anahtar modu
    if (MODE == "anahtar") {
        if (ak != ANAHTAR) next
        if (T == "SYSCALL") {
            sysn = getv($0, "SYSCALL")
            if (sysn == "") sysn = "sys" getv($0, "syscall")
            asys[sysn]++
            aexe[temizle(getv($0, "exe"))]++
            aarch[getv($0, "ARCH") == "" ? getv($0, "arch") : getv($0, "ARCH")]++
            akul[kullanici($0)]++
            if (getv($0, "success") == "no") abasarisiz++
            if (EP) ahour[int(EP/3600)*3600]++
            aN++
            asamp[aN % 50] = ts(EP) "  " temizle(getv($0, "comm")) "  " sysn \
                "  sonuc=" getv($0, "success") " exit=" getv($0, "exit")
            apend[IDS] = aN
        }
        if (T == "EXECVE") acmd[execve_komut($0)]++
        if (T == "PATH" && (IDS in apend)) {
            j = apend[IDS]
            if (aN - j < 50) asamp[j % 50] = asamp[j % 50] "  hedef=" temizle(getv($0, "name"))
            delete apend[IDS]
        }
        next
    }

    # ------------------------------------------------- rapor modu toplayici
    # 4. sudo (USER_CMD) ve oturumlar
    if (T == "USER_CMD") {
        au = kullanici($0); res = getv($0, "res")
        sn++
        sring[sn % RING] = ts(EP) " | " au " | " res " | dizin:" temizle(getv($0, "cwd")) \
            " | " temizle(hexcoz(getv($0, "cmd")))
        scnt[au]++
        if (res != "success") { sfail++; sfring[++sfn % 50] = sring[sn % RING] }
    }
    if (T == "USER_LOGIN") {
        au = getv($0, "acct"); if (au == "") au = kullanici($0)
        au = temizle(hexcoz(au))
        if ($0 ~ /res=success/) { lcnt[au]++; llast[au] = EP }
    }

    # 5. en sik calistirilan komutlar (EXECVE)
    if (T == "SYSCALL") pendu[IDS] = kullanici($0)
    if (T == "EXECVE") {
        cmd = execve_komut($0)
        if (cmd != "") {
            cmdcnt[cmd]++
            if (!(cmd in cmdek))
                cmdek[cmd] = ((IDS in pendu) ? pendu[IDS] : "?") " | " ak
        }
    }

    # 6. basarisiz / yetkisiz islemler
    if ((T == "USER_AUTH" || T == "USER_LOGIN" || T == "USER_ACCT") && $0 ~ /res=failed/) {
        au = temizle(hexcoz(getv($0, "acct"))); if (au == "") au = kullanici($0)
        adr = getv($0, "addr"); if (adr == "" || adr == "?") adr = getv($0, "hostname")
        if (adr == "" || adr == "?") adr = getv($0, "terminal")
        afk = T " | hesap:" au " | " temizle(getv($0, "exe")) " | " adr
        acnt[afk]++; alast[afk] = EP
        aftop++
    }
    if (T == "SYSCALL" && $0 ~ / success=no /) {
        ex = getv($0, "exit") + 0
        e = -ex
        if (e == 1 || e == 13) {
            sysn = getv($0, "SYSCALL"); if (sysn == "") sysn = "sys" getv($0, "syscall")
            fk = kullanici($0) " | " temizle(getv($0, "comm")) " | " sysn " | " errad(e)
            fcnt[fk]++; flast2[fk] = EP
            if (!(fk in fexam)) pend[IDS] = fk
        }
    }
    if (T == "PATH" && (IDS in pend)) {
        fk = pend[IDS]
        if (!(fk in fexam)) fexam[fk] = temizle(getv($0, "name"))
        delete pend[IDS]
    }
    if (T ~ /^ANOM/ || T == "SECCOMP") { ancnt[T]++; anlast[T] = EP }

    # 7. denetim sagligi
    if (T == "CONFIG_CHANGE") {
        ccn++
        if (ccn <= 50)
            cclist[ccn] = ts(EP) " | " kullanici($0) " | op=" getv($0, "op") \
                (getv($0, "key") != "" ? " anahtar=" temizle(getv($0, "key")) : "") \
                " res=" getv($0, "res")
    }
    if (T ~ /^DAEMON/ || T == "SERVICE_START" || T == "SERVICE_STOP") {
        dcnt[T]++; dlast[T] = EP
    }
}

# =============================================================================
# raporlar
# =============================================================================
END {
    if (MODE == "olay") {
        if (!obuldu) {
            printf "Olay %s bulunamadi (dizin: %s).\n", OLAY, DIZIN
            print "Not: --bas/--son filtresi kullanildiysa araligi genisletin."
            exit 1
        }
        cizgi()
        if (onsay > 1) printf "DIKKAT: %d ayri olay ayni sira numarasini tasiyor. Tek olay icin ham kimligi verin: --event ZAMAN:%s\n", onsay, OLAY
        printf "Toplam %d kayit bu olaya ait (SYSCALL=eylem, PATH=dosya, PROCTITLE=komut satiri).\n", obuldu
        exit 0
    }

    if (MODE == "oturum") {
        if (!obas) {
            printf "ses=%s oturumuna ait kayit bulunamadi (dizin: %s).\n", OTURUM, DIZIN
            print "Ipucu: ses numarasi SYSCALL kayitlarindaki ses= alanidir;"
            print "       --olay ID ciktisinda veya bolum 4 oturum listesinde gorulur."
            exit 1
        }
        cizgi()
        printf "Toplam %d kayit (PATH/PROCTITLE/CWD kayitlarindan %d atlandi).\n", ocount, oatla
        printf "Aralik: %s -> %s (%s)\n", ts(ofirst), ts(olast), sure(olast - ofirst)
        printf "Oturumdaki kullanici(lar):"
        for (u in okul) printf " %s(%d)", u, okul[u]
        print ""
        exit 0
    }

    if (MODE == "anahtar") {
        printf "=== ANAHTAR DETAYI: %s ===  (audit-tools v%s)\n", ANAHTAR, SURUM
        if (!(ANAHTAR in klines)) {
            printf "Bu anahtara ait kayit yok (dizin: %s).\n", DIZIN
            print "Mevcut anahtarlar icin parametresiz calistirin."
            exit 1
        }
        printf "Olay: %d   Satir: %d   Hacim: %.1f MB\n", kolay[ANAHTAR], klines[ANAHTAR], kbytes[ANAHTAR]/1048576
        printf "Ilk kayit: %s   Son kayit: %s\n", ts(kfirst[ANAHTAR]), ts(klast[ANAHTAR])
        if (abasarisiz) printf "Basarisiz (success=no) SYSCALL: %d\n", abasarisiz
        print ""
        print "--- Surec (comm) dagilimi ---"
        n = 0; PROCINFO["sorted_in"] = "@val_num_desc"
        for (ck in kc) { split(ck, a, SUBSEP); if (a[1] == ANAHTAR) tmp[a[2]] = kc[ck] }
        for (c in tmp) { printf "  %8d  %s\n", tmp[c], c; if (++n >= TOPN) break }
        print ""
        print "--- Calistirilan dosya (exe) dagilimi ---"
        n = 0
        for (c in aexe) { printf "  %8d  %s\n", aexe[c], c; if (++n >= TOPN) break }
        print ""
        if (length(acmd)) {
            print "--- En sik calistirilan komutlar (EXECVE argumanlari) ---"
            n = 0
            for (c in acmd) { printf "  %8d  %s\n", acmd[c], c; if (++n >= TOPN) break }
            print ""
        }
        print "--- Sistem cagrisi (syscall) dagilimi ---"
        n = 0
        for (c in asys) { printf "  %8d  %s\n", asys[c], c; if (++n >= TOPN) break }
        print ""
        print "--- Mimari (arch) ---"
        for (c in aarch) printf "  %8d  %s\n", aarch[c], c
        print ""
        print "--- Kullanici (auid) ---"
        n = 0
        for (c in akul) { printf "  %8d  %s\n", akul[c], c; if (++n >= TOPN) break }
        print ""
        print "--- Saatlik dagilim ---"
        mx = 0
        for (h in ahour) if (ahour[h] > mx) mx = ahour[h]
        PROCINFO["sorted_in"] = "@ind_num_asc"
        for (h in ahour) {
            b = ""; w = int(ahour[h] * 40 / mx); for (i = 0; i < w; i++) b = b "#"
            printf "  %s  %8d  %s\n", strftime("%Y-%m-%d %H:00", h), ahour[h], b
        }
        print ""
        printf "--- Son %d ornek olay ---\n", (aN < DETAY ? aN : DETAY)
        for (i = (aN - DETAY + 1 < 1 ? 1 : aN - DETAY + 1); i <= aN; i++)
            if (aN - i < 50) printf "  %s\n", asamp[i % 50]
        exit 0
    }

    # ------------------------------------------------- rapor: ortak hesaplar
    span = GLAST - GFIRST
    fsum = 0; for (fk in fcnt) fsum += fcnt[fk]
    ansum = 0; for (t in ancnt) ansum += ancnt[t]
    bulgu = (sfail || aftop || fsum) ? 1 : 0

    # ------------------------------------------------------------ CSV cikti
    # v2.2: kaynak dokumu sutunlari (konsol/servis/farkli ses) her zaman;
    # --kurallar verildiyse kural_sayisi + kural_ornekleri sutunlari da eklenir
    # (eski sutunlarin YERI degismez - karsilastirma araclari pozisyon okur).
    if (BICIM == "csv") {
        kurcsv = 0
        if (KURALLAR != "") {
            rln = 0
            while ((getline rl < KURALLAR) > 0) {
                rln++
                if (rl ~ /^[ \t]*#/ || rl ~ /^[ \t]*$/) continue
                rk = ""
                if (match(rl, /-k[ \t]+[^ \t]+/)) {
                    rk = substr(rl, RSTART, RLENGTH); sub(/^-k[ \t]+/, "", rk)
                } else if (match(rl, /-F[ \t]+key=[^ \t]+/)) {
                    rk = substr(rl, RSTART, RLENGTH); sub(/^-F[ \t]+key=/, "", rk)
                }
                if (rk != "") {
                    rulhit[rk]++
                    if (rulhit[rk] <= 3) {
                        gsub(/,/, ";", rl); sub(/[ \t]+$/, "", rl)
                        rulc[rk] = rulc[rk] (rulc[rk] == "" ? "" : " | ") substr(rl, 1, 90)
                    }
                }
            }
            close(KURALLAR)
            kurcsv = 1
        }
        printf "anahtar,olay,satir,mb,pay_yuzde,ort_satir_sn,tepe_satir_sn,tepe_ani,ilk_kayit,son_kayit,en_cok_surec,ek,konsol_syscall,servis_syscall,farkli_ses%s\n", \
            (kurcsv ? ",kural_sayisi,kural_ornekleri" : "")
        PROCINFO["sorted_in"] = "@val_num_desc"
        tk9 = 0; ts9 = 0; te9 = 0
        for (k in klines) { tk9 += kkon[k]; ts9 += ksrv[k]; te9 += ksesn[k] }
        for (k in klines) {
            sv2 = topsurec(k); gsub(/,/, ";", sv2)
            ka = k; gsub(/,/, ";", ka)      # virgül CSV sütunlarını kaydırırdı
            printf "%s,%d,%d,%.2f,%.2f,%.3f,%d,%s,%s,%s,%s,,%d,%d,%d", ka, kolay[k], klines[k], \
                kbytes[k]/1048576, (TL ? klines[k]*100/TL : 0), (span > 0 ? klines[k]/span : 0), \
                kpeak[k], ts(kpeakat[k]), ts(kfirst[k]), ts(klast[k]), sv2, \
                kkon[k]+0, ksrv[k]+0, ksesn[k]+0
            if (kurcsv) {
                if (k in rulhit) printf ",%d,%s", rulhit[k], rulc[k]
                else if (k ~ /^\(/) printf ",0,-"
                else printf ",0,(kural dosyasinda yok)"
            }
            printf "\n"
        }
        printf "_TOPLAM,%d,%d,%.2f,100.00,%.3f,%d,%s,%s,%s,-,span_sn=%d;reddedilen_sudo=%d;auth_hata=%d;eacces_eperm=%d;anom=%d;sudo_toplam=%d,%d,%d,%d%s\n", \
            EV, TL, TB/1048576, (span > 0 ? TL/span : 0), gpeak, ts(gpeakat), \
            ts(GFIRST), ts(GLAST), span, sfail, aftop, fsum, ansum, sn, tk9, ts9, te9, \
            (kurcsv ? ",-,-" : "")
        exit bulgu
    }

    # ----------------------------------------------------------- JSON cikti
    if (BICIM == "json") {
        printf "{\n"
        printf "  \"arac\": \"audit-analiz\", \"surum\": \"%s\",\n", SURUM
        printf "  \"dizin\": \"%s\",\n", jesc(DIZIN)
        printf "  \"uretim\": \"%s\",\n", strftime("%Y-%m-%d %H:%M:%S", systime())
        printf "  \"ilk_kayit\": \"%s\", \"son_kayit\": \"%s\",\n", ts(GFIRST), ts(GLAST)
        printf "  \"denetim_izi_sn\": %d,\n", span
        printf "  \"toplam_satir\": %d, \"toplam_olay\": %d, \"toplam_mb\": %.2f,\n", TL, EV, TB/1048576
        printf "  \"ort_satir_sn\": %.3f, \"tepe_satir_sn\": %d, \"tepe_ani\": \"%s\",\n", \
            (span > 0 ? TL/span : 0), gpeak, ts(gpeakat)
        printf "  \"bulgular\": { \"reddedilen_sudo\": %d, \"auth_hata\": %d, \"eacces_eperm\": %d, \"anom\": %d, \"sudo_toplam\": %d, \"config_change\": %d },\n", \
            sfail, aftop, fsum, ansum, sn, ccn
        printf "  \"anahtarlar\": [\n"
        ilkj = 1
        PROCINFO["sorted_in"] = "@val_num_desc"
        for (k in klines) {
            if (!ilkj) printf ",\n"
            ilkj = 0
            printf "    { \"anahtar\": \"%s\", \"olay\": %d, \"satir\": %d, \"mb\": %.2f, \"pay\": %.2f, \"ort_satir_sn\": %.3f, \"tepe_satir_sn\": %d, \"en_cok_surec\": \"%s\", \"konsol_syscall\": %d, \"servis_syscall\": %d, \"farkli_ses\": %d }", \
                jesc(k), kolay[k], klines[k], kbytes[k]/1048576, (TL ? klines[k]*100/TL : 0), \
                (span > 0 ? klines[k]/span : 0), kpeak[k], jesc(topsurec(k)), \
                kkon[k]+0, ksrv[k]+0, ksesn[k]+0
        }
        printf "\n  ]\n}\n"
        exit bulgu
    }

    # --------------------------------------------------------- metin raporu
    printf "=== AUDIT LOG ANALIZ RAPORU ===  (audit-tools v%s)\n", SURUM
    printf "Dizin      : %s\n", DIZIN
    printf "Uretim     : %s (bu makinenin saat dilimi; degistirmek icin TZ=...)\n", strftime("%Y-%m-%d %H:%M:%S", systime())
    if (BAS > 0 || SON < 9999999999)
        printf "Filtre     : %s -> %s\n", (BAS > 0 ? ts(BAS) : "basi"), (SON < 9999999999 ? ts(SON) : "sonu")
    print ""
    print "--- Dosyalar (eski -> yeni) ---"
    for (i = 1; i <= FN; i++) {
        f = FSIRA[i]
        printf "  %-16s %9d satir %7.1f MB  %s -> %s  (%s)\n", f, fl[f], fb[f]/1048576, \
            ts(ffirst[f]), ts(flast[f]), sure(flast[f] - ffirst[f])
    }
    printf "  TOPLAM: %d satir, %d olay, %.1f MB, kapsanan sure: %s\n", TL, EV, TB/1048576, sure(span)
    if (span > 0) {
        printf "  Ortalama hiz: %.1f olay/sn, %.1f satir/sn (tepe: %d satir/sn, %s)\n", \
            EV/span, TL/span, gpeak, ts(gpeakat)
        printf "  Tahmini gunluk hacim: %.0f MB/gun (bu hizla)\n", TB/span*86400/1048576
        printf "  NOT: Denetim izi (tum dosyalarin kapsadigi sure) = %s.\n", sure(span)
        print  "       Kisa ise loglar hizli donuyor demektir (adli iz kaybi riski)."
    }
    print ""

    print "=== 1. ANAHTAR (KURAL GRUBU) DAGILIMI - en buyuk kaynak tuketiciler ==="
    printf "%-22s %9s %10s %8s %7s  %s\n", "ANAHTAR", "OLAY", "SATIR", "MB", "SATIR%", "EN COK KAYIT URETEN SUREC"
    cizgi()
    n = 0; PROCINFO["sorted_in"] = "@val_num_desc"
    for (k in klines) {
        printf "%-22s %9d %10d %8.1f %6.1f%%  %s\n", k, kolay[k], klines[k], \
            kbytes[k]/1048576, klines[k]*100/TL, topsurec(k)
        if (++n >= TOPN) break
    }
    if (n < length(klines)) printf "  ... (+%d anahtar daha; --satir N ile artirin)\n", length(klines) - n
    print ""
    print "  Kaynak dokumu - ilk 5 anahtar (SYSCALL kayitlari; konsol=tty pts*/tty*,"
    print "  servis=auid unset; cok sayida farkli ses cron kokenine isaret eder):"
    n = 0; PROCINFO["sorted_in"] = "@val_num_desc"
    for (k in klines) {
        if (ksys[k] > 0)
            printf "    %-20s SYSCALL=%d | konsol=%d (%%%.1f) | servis=%d | farkli ses=%d | konsol disi=%%%.1f\n", \
                k, ksys[k], kkon[k]+0, kkon[k]*100/ksys[k], ksrv[k]+0, ksesn[k]+0, \
                (ksys[k]-kkon[k])*100/ksys[k]
        if (++n >= 5) break
    }
    print "  Detay icin: --anahtar ANAHTAR_ADI"
    print ""

    print "=== 2. KAYIT TURU (type=) DAGILIMI ==="
    n = 0; PROCINFO["sorted_in"] = "@val_num_desc"
    for (t in tcount) {
        printf "  %-18s %10d satir %8.1f MB\n", t, tcount[t], tbytes[t]/1048576
        if (++n >= TOPN) break
    }
    print ""

    print "=== 3. EN YOGUN DAKIKALAR (kayit firtinasi tespiti) ==="
    n = 0; PROCINFO["sorted_in"] = "@val_num_desc"
    for (m in mcnt) {
        printf "  %s  %8d satir  baskin: %s\n", ts(m), mcnt[m], topdakika(m)
        if (++n >= 10) break
    }
    print ""

    print "=== 4. SUDO KULLANIMI (USER_CMD) VE OTURUMLAR ==="
    if (sn) {
        printf "Toplam sudo komutu: %d  (basarisiz/reddedilen: %d)\n", sn, sfail
        print "Kullanici bazinda:"
        PROCINFO["sorted_in"] = "@val_num_desc"
        for (u in scnt) printf "  %8d  %s\n", scnt[u], u
        printf "Son %d sudo komutu (zaman | kullanici | sonuc | dizin | komut):\n", (sn < DETAY ? sn : DETAY)
        for (i = (sn - DETAY + 1 < 1 ? 1 : sn - DETAY + 1); i <= sn; i++)
            if (sn - i < RING) printf "  %s\n", sring[i % RING]
        if (sfail) {
            print "REDDEDILEN sudo denemeleri (son 50):"
            for (i = (sfn - 50 + 1 < 1 ? 1 : sfn - 50 + 1); i <= sfn; i++)
                printf "  !! %s\n", sfring[i % 50]
        }
    } else print "  sudo kaydi (USER_CMD) yok."
    if (length(lcnt)) {
        print "Basarili oturum acmalar (USER_LOGIN):"
        PROCINFO["sorted_in"] = "@val_num_desc"
        for (u in lcnt) printf "  %8d  %-16s son: %s\n", lcnt[u], u, ts(llast[u])
    }
    print ""

    print "=== 5. EN SIK CALISTIRILAN KOMUTLAR (EXECVE) ==="
    if (length(cmdcnt)) {
        printf "%8s  %-24s %s\n", "SAYI", "KULLANICI | ANAHTAR", "KOMUT"
        cizgi()
        n = 0; PROCINFO["sorted_in"] = "@val_num_desc"
        for (c in cmdcnt) {
            printf "%8d  %-24s %s\n", cmdcnt[c], cmdek[c], c
            if (++n >= TOPN) break
        }
        if (n < length(cmdcnt)) printf "  ... (+%d farkli komut daha)\n", length(cmdcnt) - n
    } else print "  EXECVE kaydi yok (komut izleme kurali kapali olabilir)."
    print ""

    print "=== 6. BASARISIZ / YETKISIZ ISLEMLER ==="
    if (aftop) {
        print "Kimlik dogrulama basarisizliklari (tur | hesap | uygulama | kaynak):"
        PROCINFO["sorted_in"] = "@val_num_desc"
        n = 0
        for (a in acnt) {
            printf "  %6d kez  %-60s son: %s\n", acnt[a], a, ts(alast[a])
            if (++n >= TOPN) break
        }
    } else print "  Kimlik dogrulama basarisizligi yok."
    if (fsum) {
        print "Izin reddi alan sistem cagrilari (EACCES/EPERM; kullanici | surec | syscall | hata):"
        PROCINFO["sorted_in"] = "@val_num_desc"
        n = 0
        for (fk in fcnt) {
            printf "  %8d kez  %-55s son: %s\n", fcnt[fk], fk, ts(flast2[fk])
            if (fk in fexam) printf "%14s ornek hedef: %s\n", "", fexam[fk]
            if (++n >= TOPN) break
        }
    } else print "  EACCES/EPERM alan sistem cagrisi kaydi yok."
    if (length(ancnt)) {
        print "Anormallik kayitlari (ANOM_*/SECCOMP):"
        for (t in ancnt) printf "  %8d  %-20s son: %s\n", ancnt[t], t, ts(anlast[t])
    }
    if (tcount["AVC"]) printf "SELinux AVC: %d kayit (detay: ausearch -m avc)\n", tcount["AVC"]
    print ""

    print "=== 7. DENETIM SAGLIGI ==="
    if (ccn) {
        printf "Kural/yapilandirma degisiklikleri (CONFIG_CHANGE): %d kayit%s\n", ccn, (ccn > 50 ? " (ilk 50)" : "")
        for (i = 1; i <= (ccn < 50 ? ccn : 50); i++) printf "  %s\n", cclist[i]
    } else print "  CONFIG_CHANGE kaydi yok."
    if (length(dcnt)) {
        print "auditd servis olaylari:"
        for (t in dcnt) printf "  %8d  %-16s son: %s\n", dcnt[t], t, ts(dlast[t])
    }
    print ""

    print "=== 8. CPU YUKU TAHMINI (anahtar bazinda) ==="
    print "Not: audit loglarinda kural basina dogrudan CPU olcumu yoktur. auditd +"
    print "kauditd CPU kullanimi buyuk olcude kayit hacmiyle orantilidir (kanit:"
    print "21 Tem lestpgvtb02, ~16.600 olay/s -> auditd %82 CPU). Asagidaki siralama"
    print "ortalama ve tepe kayit hizina dayanan TAHMINdir."
    printf "%-22s %12s %14s %7s  %s\n", "ANAHTAR", "ORT SATIR/SN", "TEPE SATIR/SN", "PAY%", "TEPE ANI"
    cizgi()
    n = 0; PROCINFO["sorted_in"] = "@val_num_desc"
    for (k in klines) {
        if (span <= 0) break
        printf "%-22s %12.2f %14d %6.1f%%  %s\n", k, klines[k]/span, kpeak[k], \
            klines[k]*100/TL, ts(kpeakat[k])
        if (++n >= TOPN) break
    }
    print "Ek notlar:"
    print "  - \"arch=bXX -S all\" gibi genis syscall kurallari kayit uretmese bile"
    print "    HER sistem cagrisinda degerlendirilir; kural sayisini azaltmak da"
    print "    tek basina CPU kazandirir (exclude/never filtreleri one alinmali)."
    print "  - Canli kesin olcum icin (bu aracin kapsami disi):"
    print "      pidstat -u -p $(pgrep -d, -f audit) 5 12"
    print "      perf top -p $(pgrep auditd)   # sicak fonksiyonlar"
    print ""

    # ------------------------------------- 9. kural esleme (--kurallar ile)
    if (KURALLAR != "") {
        print "=== 9. KURAL ESLEME VE FILTRE ONERILERI (--kurallar) ==="
        printf "Kural dosyasi: %s\n", KURALLAR
        rln = 0
        while ((getline rl < KURALLAR) > 0) {
            rln++
            if (rl ~ /^[ \t]*#/ || rl ~ /^[ \t]*$/) continue
            rk = ""
            if (match(rl, /-k[ \t]+[^ \t]+/)) {
                rk = substr(rl, RSTART, RLENGTH); sub(/^-k[ \t]+/, "", rk)
            } else if (match(rl, /-F[ \t]+key=[^ \t]+/)) {
                rk = substr(rl, RSTART, RLENGTH); sub(/^-F[ \t]+key=/, "", rk)
            }
            if (rk != "") {
                rulhit[rk]++
                if (rulhit[rk] <= 4) rul[rk] = rul[rk] sprintf("      satir %4d: %.90s\n", rln, rl)
            }
        }
        close(KURALLAR)
        print ""
        print "--- Log anahtarlarinin kural karsiliklari (hacim sirasiyla) ---"
        n = 0; PROCINFO["sorted_in"] = "@val_num_desc"
        for (k in klines) {
            if (k ~ /^\(/) continue   # sozde-anahtarlar (anahtarsiz/kural-yonetimi) atlanir
            if (k in rulhit) {
                printf "  %s (%d satir log, %d kural):\n%s", k, klines[k], rulhit[k], rul[k]
                if (rulhit[k] > 4) printf "      ... (+%d kural daha)\n", rulhit[k] - 4
            } else
                printf "  %s (%d satir log): KURAL DOSYASINDA YOK - eski/baska kural setinden kalma olabilir\n", k, klines[k]
            if (++n >= TOPN) break
        }
        print ""
        print "--- Kural dosyasinda olup bu loglarda HIC kayit uretmemis anahtarlar ---"
        sessiz = 0
        PROCINFO["sorted_in"] = "@ind_str_asc"
        for (rk in rulhit) if (!(rk in klines)) { printf "  %s", rk; sessiz++; if (sessiz % 6 == 0) print "" }
        if (sessiz % 6) print ""
        if (!sessiz) print "  (yok - tum kurallar kayit uretmis)"
        else print "  Not: incelenen zaman penceresinde tetiklenmemis olmalari normal olabilir."
        print ""
        print "--- FILTRE ONERISI TASLAKLARI (uygulamadan once guvenlik onayi + lab testi) ---"
        print "Kriter: ortalama >= 0.5 satir/sn VEYA toplam pay >= %5 olan anahtarlarin"
        print "en buyuk surec kaynaklari. Kurallar rules.d icinde 60- dosyasindan ONCE gelen"
        print "bir dosyaya (orn. 10-yerel-filtreler.rules) konur; audit ilk-eslesen-kazanir."
        print "DIKKAT: kernel -F exe= yolunu YUKLEME aninda cozer; dosya mevcut degilse"
        print "kural ENOENT ile reddedilir ve sette -i bayragi yoksa TUM kural seti"
        print "yuklenmeden kalir (31 Tem 2026 canli dogrulama). Filtre dosyasinin basina"
        print "-i eklenmesi ve exe yolunun her sunucuda dogrulanmasi zorunludur."
        onerin = 0
        PROCINFO["sorted_in"] = "@val_num_desc"
        for (k in klines) {
            if (k ~ /^\(/) continue   # sozde-anahtarlar (anahtarsiz/kural-yonetimi) atlanir
            if (onerin >= 5) break
            rate = (span > 0 ? klines[k]/span : 0)
            pay = klines[k]*100/TL
            if (rate < 0.5 && pay < 5) continue
            onerin++
            printf "\n  ## %s: %.1f satir/sn, pay %%%.1f\n", k, rate, pay
            delete etmp
            for (ck in kex) { split(ck, dizi9, SUBSEP); if (dizi9[1] == k) etmp[dizi9[2]] = kex[ck] }
            en = 0; onerivar = 0
            PROCINFO["sorted_in"] = "@val_num_desc"
            for (e2 in etmp) {
                if (++en > 3) break
                epay = etmp[e2]*100/klines[k]
                if (epay < 20 || e2 == "" || e2 == "?") continue
                printf "  # %s bu anahtarin SYSCALL kayitlarinin ~%%%d kaynagi:\n", e2, epay
                printf "  -a never,exit -F arch=b64 -F exe=%s\n", e2
                printf "  -a never,exit -F arch=b32 -F exe=%s\n", e2
                onerivar = 1
            }
            if (!onerivar)
                print "  # (tek bir surec kayitlarin %20 esigini asmiyor - exe filtresi yerine" \
                      "\n  #  kuralin kendisi gozden gecirilmeli: daraltma/auid filtresi/kaldirma)"
            PROCINFO["sorted_in"] = "@val_num_desc"
        }
        if (!onerin) print "  (esik ustunde anahtar yok - filtre onerisi uretilmedi)"
        print ""
    }

    print "Ipuclari: bir olayin tum kayitlari icin: --olay SIRA_NO"
    print "          (kimlik bicimi: msg=audit(EPOCH.MS:SIRA_NO) -> SIRA_NO kismi)"
    print "          bir kuralin detayi icin: --anahtar ANAHTAR_ADI"
    print "          bir oturumun eylemleri icin: --oturum SES_NO"

    exit bulgu
}
'

# =============================================================================
# karsilastirma birlestirici (iki CSV -> fark tablosu)
# =============================================================================
# shellcheck disable=SC2016
KARS_AWK='
function ekal(e, ad,   arr, i, p, nn) {
    nn = split(e, arr, ";")
    for (i = 1; i <= nn; i++) { split(arr[i], p, "="); if (p[1] == ad) return p[2] + 0 }
    return 0
}
function mutlak(x) { return x < 0 ? -x : x }
BEGIN { FS = "," }
FNR == 1 { next }
NR == FNR {
    if ($1 == "_TOPLAM") { o_satir = $3+0; o_rate = $6+0; o_tepe = $7+0; o_ek = $12 }
    else { hepsi[$1] = 1; o_r[$1] = $6+0; o_p[$1] = $7+0; o_s[$1] = $3+0 }
    next
}
{
    if ($1 == "_TOPLAM") { s_satir = $3+0; s_rate = $6+0; s_tepe = $7+0; s_ek = $12 }
    else { hepsi[$1] = 1; s_r[$1] = $6+0; s_p[$1] = $7+0; s_s[$1] = $3+0 }
}
END {
    printf "=== AUDIT HACIM KARSILASTIRMASI ===  (audit-tools v%s)\n", SURUM
    printf "ONCE : %s\n", D1
    printf "       %d satir, %.1f satir/sn (tepe %d), denetim izi %d sn, reddedilen sudo %d\n", \
        o_satir, o_rate, o_tepe, ekal(o_ek, "span_sn"), ekal(o_ek, "reddedilen_sudo")
    printf "SONRA: %s\n", D2
    printf "       %d satir, %.1f satir/sn (tepe %d), denetim izi %d sn, reddedilen sudo %d\n", \
        s_satir, s_rate, s_tepe, ekal(s_ek, "span_sn"), ekal(s_ek, "reddedilen_sudo")
    print ""
    print "Not: iki dizin farkli sureleri kapsayabilir; karsilastirma SATIR/SN uzerinden"
    print "     yapilir (mutlak satir sayilari yalniz bilgi icindir)."
    print ""
    printf "%-22s %11s %11s %11s %9s %10s %10s\n", "ANAHTAR", "ONCE S/SN", "SONRA S/SN", "FARK S/SN", "FARK%", "ONCE TEPE", "SONRA TEPE"
    print "--------------------------------------------------------------------------------------------"
    for (k in hepsi) sirala[k] = mutlak((k in s_r ? s_r[k] : 0) - (k in o_r ? o_r[k] : 0))
    PROCINFO["sorted_in"] = "@val_num_desc"
    for (k in sirala) {
        ov = (k in o_r ? o_r[k] : 0); sv = (k in s_r ? s_r[k] : 0)
        fark = sv - ov
        if (ov == 0 && sv > 0)      fs = "YENI"
        else if (ov > 0 && sv == 0) fs = "KAYBOLDU"
        else if (ov == 0)           fs = "-"
        else                        fs = sprintf("%+.1f%%", fark*100/ov)
        printf "%-22s %11.3f %11.3f %+11.3f %9s %10d %10d\n", k, ov, sv, fark, fs, \
            (k in o_p ? o_p[k] : 0), (k in s_p ? s_p[k] : 0)
    }
    print ""
    tf = s_rate - o_rate
    printf "TOPLAM: %.1f -> %.1f satir/sn (%+.1f", o_rate, s_rate, tf
    if (o_rate > 0) printf ", %+.1f%%", tf*100/o_rate
    printf ")\n"
    iz_o = ekal(o_ek, "span_sn"); iz_s = ekal(s_ek, "span_sn")
    if (iz_o > 0 && iz_s > 0)
        printf "Denetim izi: %d sn -> %d sn (ayni disk butcesiyle iz suresi %s)\n", iz_o, iz_s, \
            (iz_s > iz_o ? "UZADI (iyilesme)" : (iz_s < iz_o ? "KISALDI (kotulesme)" : "degismedi"))
}
'

#==============================================================================
# Komutlar
#==============================================================================
AN_MODE="rapor" OLAY="" OLAYZ="" ANAHTAR="" OTURUM="" KURALLAR="" BICIM="metin" TOPN=20 DETAY=15 BAS=0 SON=9999999999 AWK=""
readonly AN_VERSION="$SCRIPT_VERSION"

need_gawk() {
    if have_cmd gawk; then AWK='gawk'
    elif awk --version 2>/dev/null | head -n1 | grep 'GNU Awk' >/dev/null; then AWK='awk'
    else die "gawk bulunamadı (zaman çevrimi için gerekli): dnf install gawk"; fi
}

analiz() {  # dizin biçim -> çıkış: 0 temiz, 1 bulgu, 2 hata
    local rc=0
    dosyalari_bul "$1" || return 2
    akit | LC_ALL=C "$AWK" -v MODE="$AN_MODE" -v BICIM="$2" -v OLAY="${OLAY:-0}" -v OLAYZ="$OLAYZ" \
        -v ANAHTAR="$ANAHTAR" -v OTURUM="${OTURUM:-x}" -v KURALLAR="$KURALLAR" \
        -v TOPN="$TOPN" -v DETAY="$DETAY" -v BAS="$BAS" -v SON="$SON" \
        -v DIZIN="$1" -v SURUM="$AN_VERSION" "$ANA_AWK" || rc=$?
    return "$rc"
}

parse_common() {  # ortak çözümleme seçenekleri; kalan konumsallar POS dizisine
    POS=()
    while (( $# )); do
        case "$1" in
            --key|--anahtar)     optval "$@"; ANAHTAR=$2; AN_MODE=anahtar; shift 2 ;;
            --event|--olay)      optval "$@"; OLAY=$2; AN_MODE=olay; shift 2 ;;
            --session|--oturum)  optval "$@"; OTURUM=$2; AN_MODE=oturum; shift 2 ;;
            --rules|--kurallar)  optval "$@"; KURALLAR=$2; shift 2 ;;
            --format|--bicim)    optval "$@"; BICIM=$2; shift 2 ;;
            --rows|--satir)      optval "$@"; TOPN=$2; shift 2 ;;
            --detail|--detay)    optval "$@"; DETAY=$2; shift 2 ;;
            --from|--bas)        optval "$@"; BAS=$(date -d "$2" +%s 2>/dev/null) || die_usage "--from tarihi anlaşılamadı: $2"; shift 2 ;;
            --to|--son)          optval "$@"; SON=$(date -d "$2" +%s 2>/dev/null) || die_usage "--to tarihi anlaşılamadı: $2"; shift 2 ;;
            -*) die_usage "Bilinmeyen seçenek: $1" ;;
            *) POS+=("$1"); shift ;;
        esac
    done
    case "$BICIM" in text|metin) BICIM=metin ;; csv|json) ;; *) die_usage "--format text|csv|json olmalı." ;; esac
    is_uint "$TOPN" || die_usage "--rows tam sayı olmalı."
    is_uint "$DETAY" || die_usage "--detail tam sayı olmalı."
    [[ -z $OTURUM || $OTURUM =~ ^[0-9]+$ ]] || die_usage "--session ses= numarası (sayı) olmalı."
    if [[ $OLAY =~ ([0-9]+\.[0-9]+):[0-9]+\)?$ ]]; then OLAYZ=${BASH_REMATCH[1]}; fi
    OLAY=${OLAY##*:}; OLAY=${OLAY%)}
    [[ $AN_MODE != olay || $OLAY =~ ^[0-9]+$ ]] || die_usage "--event olay sıra numarası olmalı (ör. 2251 ya da 1785507188.618:2251)."
    [[ -z $KURALLAR || -r $KURALLAR ]] || die_usage "Kural dosyası okunamıyor: $KURALLAR"
}

cmd_analyze() {
    local dir rc=0
    parse_common "$@"
    (( ${#POS[@]} <= 1 )) || die_usage "Tek dizin verin."
    dir=${POS[0]:-/var/log/audit}
    need_gawk
    analiz "$dir" "$BICIM" || rc=$?
    (( rc < 2 )) || exit 2
    return "$rc"
}

cmd_compare() {
    local t1 t2 rc=0
    parse_common "$@"
    (( ${#POS[@]} == 2 )) || die_usage "İki dizin verin: $SCRIPT_NAME compare ÖNCE_DİZİN SONRA_DİZİN"
    need_gawk
    mktemp_tracked t1
    mktemp_tracked t2
    AN_MODE=rapor
    analiz "${POS[0]}" csv >"$t1" || rc=$?; (( rc < 2 )) || exit 2
    rc=0
    analiz "${POS[1]}" csv >"$t2" || rc=$?; (( rc < 2 )) || exit 2
    "$AWK" -v D1="${POS[0]}" -v D2="${POS[1]}" -v SURUM="$AN_VERSION" "$KARS_AWK" "$t1" "$t2"
}

#------------------------------------------------------------------------------
# triage - yüksek CPU / audit seli teşhis verisi toplama
#------------------------------------------------------------------------------
cmd_triage() {
    local outdir=/var/tmp d s1 s2 pid sh n
    while (( $# )); do
        case "$1" in
            --out-dir) optval "$@"; outdir=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -d $outdir && -w $outdir ]] || die_usage "Dizin yok ya da yazılamıyor: $outdir"
    require_root "triage"
    d="$outdir/audit-triage-$(hostname -s)-$(timestamp)"
    if (( DRY_RUN )); then log "[DENEME] Teşhis verisi $d.*.tar.gz olarak toplanacak"; return 0; fi
    # Ad tahmin edilememeli: /var/tmp herkese açıktır, önceden konmuş dizin ya da bağ kullanılmamalı.
    umask 077
    d=$(mktemp -d "$d.XXXXXXXX") || die "Teşhis dizini oluşturulamadı: $outdir"
    tg() { local f=$1; shift; "$@" >"$d/$f" 2>&1 || true; }
    log "Toplanıyor: $d"
    tg 01-system.txt bash -c 'uname -a; cat /etc/redhat-release 2>/dev/null; uptime; nproc'
    tg 02-top.txt top -b -n 3 -d 2
    tg 03-ps-top-cpu.txt bash -c 'ps -eo pid,ppid,user,pcpu,pmem,etime,comm,args --sort=-pcpu | head -n 40'
    tg 04-ps-selinux-context.txt ps -eZ
    tg 10-auditctl-status.txt auditctl -s
    tg 11-auditctl-rules.txt auditctl -l
    tg 12-auditd-conf.txt grep -Ev '^[[:space:]]*(#|$)' /etc/audit/auditd.conf
    tg 13-plugins.txt bash -c 'ls -l /etc/audit/plugins.d/ /etc/audisp/plugins.d/ 2>/dev/null; cat /etc/audit/plugins.d/*.conf /etc/audisp/plugins.d/*.conf 2>/dev/null'
    tg 15-audit-logs.txt ls -lh /var/log/audit/
    tg 16-disk.txt df -h /var/log/audit /var /
    if [[ -f /var/log/audit/audit.log ]]; then
        s1=$(stat -c %s /var/log/audit/audit.log); sleep 10; s2=$(stat -c %s /var/log/audit/audit.log)
        printf 'audit.log büyüme: %s bayt/sn (10 sn ölçüm; rotasyon olduysa negatif olabilir)\n' "$(( (s2 - s1) / 10 ))" >"$d/17-growth.txt"
    fi
    tg 20-aureport-summary.txt aureport --start today --summary
    tg 21-aureport-avc.txt aureport --avc --summary --start today
    tg 22-aureport-keys.txt aureport -k --summary --start today
    tg 23-avc-by-comm.txt bash -c "ausearch -m AVC -ts today --raw 2>/dev/null | grep -o 'comm=\"[^\"]*\"' | sort | uniq -c | sort -rn | head -n 30"
    tg 24-avc-by-context.txt bash -c "ausearch -m AVC -ts today --raw 2>/dev/null | grep -oE 'scontext=[^ ]+ tcontext=[^ ]+ tclass=[^ ]+' | sort | uniq -c | sort -rn | head -n 30"
    tg 25-avc-samples.txt bash -c 'ausearch -m AVC -ts recent -i 2>/dev/null | head -n 200'
    tg 30-sestatus.txt sestatus
    tg 31-local-modules.txt bash -c "semodule -lfull 2>/dev/null | grep -v '^100'"
    tg 32-selinux-local.txt bash -c 'semanage fcontext -l -C; semanage boolean -l -C; semanage port -l -C'
    tg 36-mislabeled.txt bash -c 'restorecon -Rn -v /opt /var/log /etc 2>/dev/null | head -n 200'
    tg 40-setroubleshoot.txt bash -c 'rpm -q setroubleshoot setroubleshoot-server setroubleshoot-plugins; systemctl status setroubleshootd --no-pager'
    pid=$(pgrep -x sedispatch | head -n1 || true)
    if [[ -n $pid ]]; then
        cat "/proc/$pid/status" >"$d/43-sedispatch-status.txt" 2>/dev/null || true
        if have_cmd strace; then timeout 5 strace -c -f -p "$pid" 2>"$d/42-sedispatch-strace.txt" || true; fi
        for n in $(seq 1 20); do cat "/proc/$pid/wchan" 2>/dev/null; echo; sleep 0.2; done | sort | uniq -c | sort -rn >"$d/44-sedispatch-wchan.txt" || true
    fi
    for sh in /opt/splunkforwarder /opt/splunk; do
        [[ -x $sh/bin/splunk ]] || continue
        n=$(basename -- "$sh")
        tg "50-$n-inputs.txt" "$sh/bin/splunk" btool inputs list --debug
        tg "51-$n-outputs.txt" "$sh/bin/splunk" btool outputs list --debug
        tg "52-$n-limits.txt" "$sh/bin/splunk" btool limits list --debug
        tg "54-$n-splunkd.log" tail -n 500 "$sh/var/log/splunk/splunkd.log"
    done
    pid=$(pgrep -x splunkd | head -n1 || true)
    if [[ -n $pid ]]; then
        tg 55-splunkd-open-files.txt bash -c "ls /proc/$pid/fd | wc -l"
        tg 57-splunkd-limits.txt cat "/proc/$pid/limits"
    fi
    tg 60-dbus-cpu.txt ps -o pid,comm,%cpu -C dbus-daemon -C dbus-broker
    tg 61-dbus-services.txt busctl --system list
    tg 62-unit-count.txt bash -c 'systemctl list-units --all --no-legend | wc -l'
    if have_cmd gawk && [[ -d /var/log/audit ]]; then
        need_gawk
        analiz /var/log/audit metin >"$d/70-audit-analiz.txt" 2>&1 || true
    fi
    tar -C "$(dirname -- "$d")" -czf "$d.tar.gz" "$(basename -- "$d")"
    chmod 0600 "$d.tar.gz"
    rm -rf -- "$d"
    step_done "Teşhis paketi: $d.tar.gz ($(du -h -- "$d.tar.gz" | cut -f1))"
}

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME [analyze] [seçenekler] [DİZİN]
    $SCRIPT_NAME compare ÖNCE_DİZİN SONRA_DİZİN [seçenekler]
    $SCRIPT_NAME triage [--out-dir /var/tmp]

KOMUTLAR
    analyze [DİZİN] (varsayılan komut)
        /var/log/audit (ya da bir sosreport kopyasındaki var/log/audit)
        günlüklerini çevrimdışı çözümler; hangi audit kuralının (anahtar)
        ne kadar kayıt ve işlemci yükü ürettiğini, sudo ve yetkisiz erişim
        denemelerini insan okur zamanlarla raporlar. .gz/.xz/.bz2 rotasyon
        dosyaları da okunur; incelenen dosyalara dokunulmaz.
        Rapor bölümleri: 1 anahtar dağılımı (kaynak dökümüyle), 2 kayıt türü,
        3 en yoğun dakikalar, 4 sudo ve oturumlar, 5 en sık komutlar,
        6 başarısız/yetkisiz, 7 denetim sağlığı, 8 işlemci yükü tahmini,
        9 kural eşleme (--rules).
        Seçenekler (Türkçe karşılıkları parantezde):
          --key ANAHTAR     (--anahtar) tek anahtarın ayrıntılı analizi
          --event ID        (--olay) bir olayın tüm kayıtları, çözülmüş
          --session SES     (--oturum) bir oturumun tüm eylemleri, kronolojik
          --rules DOSYA     (--kurallar) kural dosyasıyla eşleme ve gürültülü
                            anahtarlar için filtre önerisi taslakları
          --format text|csv|json (--bicim) csv/json: Zabbix/Excel beslemesi
          --from "TARİH"    (--bas) bu andan önceki kayıtları atla ("-15 min" olur)
          --to "TARİH"      (--son) bu andan sonrakileri atla
          --rows N          (--satir) tablo satır sayısı (varsayılan 20)
          --detail N        (--detay) örnek kayıt sayısı (varsayılan 15)

    compare ÖNCE_DİZİN SONRA_DİZİN
        İki günlük dizinini (önlem öncesi/sonrası) anahtar bazında satır/sn
        farkı ve denetim izi süresiyle karşılaştırır.

    triage [--out-dir /var/tmp]
        Yüksek işlemci / audit seli teşhisi için sistem, audit, SELinux,
        setroubleshoot, Splunk ve D-Bus verisini ve audit çözümlemesini
        toplayıp tek bir .tar.gz (0600) paketi yapar.

ÇIKIŞ KODLARI (analyze)
    0 temiz   1 bulgu var (reddedilen sudo, kimlik hatası, EACCES/EPERM)   2 çalıştırılamadı

ÖRNEKLER
    sudo $SCRIPT_NAME
    $SCRIPT_NAME sos-XXX/var/log/audit --rules 60-execve-izleme.rules
    $SCRIPT_NAME --key komut_izleme /var/log/audit
    $SCRIPT_NAME --event 1785507188.618:2251
    $SCRIPT_NAME --format json --from "-15 min"
    $SCRIPT_NAME compare eski-sos/var/log/audit yeni-sos/var/log/audit
    sudo $SCRIPT_NAME triage
EOF
}

dispatch() {
    local cmd=$1 rc=0
    shift
    case "$cmd" in
        analyze|analiz)   cmd_analyze "$@" || rc=$? ;;
        compare|karsilastir) cmd_compare "$@" ;;
        triage)           cmd_triage "$@" ;;
        *)  # konumsal dizin verildiyse varsayılan komut: analyze DİZİN
            if [[ -d $cmd ]]; then cmd_analyze "$cmd" "$@" || rc=$?; else die_usage "Bilinmeyen komut: $cmd"; fi ;;
    esac
    if (( rc )); then exit "$rc"; fi
}

ana "$@"
