#!/usr/bin/env bash
#==============================================================================
#  İsim          : disk-benchmark-2.4.sh
#  Açıklama      : Disk ve dosya sistemi başarım testi aracı. fio ile hazır
#                  profillerde (karma, sıralı, rastgele, tam set, gecikme)
#                  IOPS/bant genişliği/gecikme ölçer; tek bir parametreyi
#                  (kuyruk derinliği, blok boyutu, okuma oranı) tarayarak CSV
#                  özet üretir; iozone ile farklı iş parçacığı sayılarında,
#                  bonnie++ ile HTML raporlu test yapar; ek paket gerektirmeyen
#                  dd tabanlı hızlı test ve izleme denemeleri için yapay IO yükü
#                  üretir; hedefin dosya sistemi, bağlama seçenekleri ve blok
#                  aygıtı ayarlarını raporlar. Test dosyaları kesintide de
#                  silinir; sonuçlar ortam bilgisiyle tarihli dizine yazılır.
#  Tasarım       : Remzi AKYUZ tarafindan tasarlanmistir
#  E-posta       : remzi@akyuz.tech
#  İlk sürüm     : 2019-04-11
#  Güncelleme    : 2026-12-25
#  Sürüm         : 2.4
#  Gereksinimler : bash >= 4.4, coreutils, util-linux; isteğe bağlı: fio, jq ya
#                  da python3, iozone, bonnie++
#  Çıkış kodları : 0 başarılı | 1 çalışma hatası | 2 kullanım hatası
#  Kullanım      : disk-benchmark-2.4.sh <komut> [seçenekler]
#                  Yardım: disk-benchmark-2.4.sh help
#
#  Yerine geçtiği scriptler:
#    disk-benchmark-2.1.sh, disk-benchmark-2.2.sh, disk-benchmark-2.3.sh (önceki sürüm),
#    bonnie.sh, disk-benchmark-1.0.sh, disk-test.sh, disk-test2.sh,
#    diskpertest.sh, dummy-io.sh, iozone-test.sh, iozone.sh
#==============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true
umask 022

readonly SCRIPT_VERSION="2.4"
readonly SCRIPT_FIRST_DATE="2019-04-11"
readonly SCRIPT_UPDATE_DATE="2026-12-25"
readonly SCRIPT_PURPOSE='Disk ve dosya sistemi başarım testi: fio profilleri ve parametre taraması, iozone, bonnie++, dd hızlı test, yapay IO yükü, depolama bilgisi'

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
# disk-benchmark - komutlar
#==============================================================================
have() { have_cmd "$1"; }
log_done() { if (( DRY_RUN )); then printf '[DENEME] %s (uygulanmadı)\n' "$*"; else step_done "$*"; fi; }

usage_body() {
    cat <<EOF || true

KULLANIM
    $SCRIPT_NAME <komut> [seçenekler]

KOMUTLAR
    fio -d|--dir <dizin> [-s|--size 4G] [-p|--profile karma|seq|rand|latency]
        [-t|--runtime 60] [-Q|--iodepth 32] [-j|--jobs 1] [-b|--bs <blok>]
        [--buffered] [-o|--out <dizin>]
        fio ile IOPS/bant genişliği/gecikme ölçer. Varsayılan O_DIRECT.
        --buffered verilirse O_DIRECT kapatılır (sayfa önbelleği ölçülür).
        Profiller:
          karma    : sıralı okuma/yazma + 4K rastgele okuma/yazma + %70/30 karma
          seq      : yalnız sıralı okuma ve yazma
          rand     : yalnız 4K rastgele okuma ve yazma
          tam      : sıralı 1M, rastgele 512K, 4K QD32 ve 4K QD1 (8 test)
          latency  : kuyruk derinliği 1 ile saf gecikme

    iozone -d|--dir <dizin> [-s|--size 1G] [-r|--reclen 64k]
           [-T|--threads 1,2,4,8] [-o|--out <dizin>]
        Farklı thread sayılarıyla iozone testi.

    bonnie -d|--dir <dizin> [-s|--size <MB>] [-u|--user <kullanıcı>]
           [-x|--runs N] [-o|--out <dizin>]
        bonnie++ testi. root iseniz -u|--user zorunludur.
        -s|--size verilmezse RAM'in 2 katı kullanılır (MB cinsinden sayı).
        -x|--runs testin kaç kez tekrarlanacağıdır (bonnie++ -x, varsayılan 1).

    quick -d|--dir <dizin> [-s|--size 1G] [-b|--bs 1M]
        Ek paket gerektirmeyen dd tabanlı hızlı sıralı okuma/yazma testi.

    sweep --target DIZIN|AYGIT --param iodepth|bs|readmix [--values "1 2 4"]
          [--rw MOD] [-s|--size 4G] [-t|--runtime 60] [-b|--bs 4k]
          [-Q|--iodepth 32] [--readmix 70] [--buffered] [--allow-device]
          [-o|--out DIZIN]                                   (takma: tarama)
        Tek bir fio parametresini tarar (VDO/SAN değerlendirmesi gibi) ve
        adım başına bant genişliği/IOPS/gecikmeyi tabloya ve CSV'ye yazar.
        Varsayılan değerler: iodepth 1..256, bs 4k..1m, readmix 0..100.
        Hedef bir blok aygıtıysa --allow-device ZORUNLUDUR ve yazma testi
        onay ister (aygıttaki veri bozulur); bağlı aygıt reddedilir.

    load -d|--dir DIZIN [--duration SN] [-b|--bs 4k] [--count 2048]
                                                             (takma: yuk)
        Yapay IO yükü: dsync ile yazma döngüsü (izleme/alarm testi için).
        --duration 0 verilirse Ctrl+C'ye dek sürer; dosya çıkışta silinir.

    info [yol]
        Hedefin dosya sistemi, mount seçenekleri ve blok aygıtı ayarları.

    version | help

ÇIKIŞ KODLARI
    0  başarılı        1  çalışma hatası        2  kullanım/doğrulama hatası

ÖRNEKLER
    $SCRIPT_NAME info /var
    $SCRIPT_NAME quick -d /var/tmp -s 2G
    $SCRIPT_NAME fio -d /mnt/veri -s 16G -p karma -t 120
    $SCRIPT_NAME fio -d /mnt/veri -p latency
    $SCRIPT_NAME iozone -d /mnt/nfs -s 8G -T 1,4,16
    $SCRIPT_NAME sweep --target /mnt/veri --param iodepth -t 30
    sudo $SCRIPT_NAME sweep --target /dev/mapper/vdo0 --param bs --allow-device
    $SCRIPT_NAME load -d /var/tmp --duration 300
    sudo $SCRIPT_NAME bonnie -d /mnt/veri -u remzi

NOTLAR
    * Anlamlı sonuç için test dosyası RAM'in en az 2 katı olmalıdır; aksi
      hâlde ölçüm sayfa önbelleğini ölçer.
    * Testler hedefte büyük geçici dosya oluşturur; kesintide (Ctrl+C) bu
      dosyalar otomatik silinir.
    * Sonuçlar '<hedef>/disk-benchmark-<tarih>' dizinine yazılır.
EOF
}

# Test dosyaları _TMP_PATHS'e eklenir; çıkışta ve kesintide (Ctrl+C) silinir.

#------------------------------------------------------------------------------
# Ortak yardımcılar
#------------------------------------------------------------------------------


# "8G" / "512M" / "4k" -> bayt
to_bytes() {
    local in="${1,,}" num unit
    if [[ $in =~ ^([0-9]+(\.[0-9]+)?)([kmgt]?)b?$ ]]; then
        num="${BASH_REMATCH[1]}"; unit="${BASH_REMATCH[3]}"
    else
        # die yerine err+return: bu fonksiyon "$( )" içinden çağrıldığı için
        # die'ın alt kabukta exit etmesi üst kabukta ERR trap'ini tetikleyip
        # yanıltıcı "Beklenmeyen hata" mesajı bastırıyordu.
        err "Boyut biçimi hatalı: '$1' (örn: 512M, 8G, 4k)"
        return 2
    fi
    case "$unit" in
        k) awk -v n="$num" 'BEGIN{ printf "%d", n*1024 }' ;;
        m) awk -v n="$num" 'BEGIN{ printf "%d", n*1024*1024 }' ;;
        g) awk -v n="$num" 'BEGIN{ printf "%d", n*1024*1024*1024 }' ;;
        t) awk -v n="$num" 'BEGIN{ printf "%d", n*1024*1024*1024*1024 }' ;;
        *) awk -v n="$num" 'BEGIN{ printf "%d", n }' ;;
    esac
}

human_bytes() {
    awk -v b="${1:-0}" 'BEGIN{
        split("B KiB MiB GiB TiB", u, " "); i = 1
        while (b >= 1024 && i < 5) { b /= 1024; i++ }
        printf (i == 1 ? "%d %s" : "%.2f %s"), b, u[i]
    }'
}

# Hedef dizini doğrular ve yeterli boş alan olduğundan emin olur.
validate_target_dir() {
    local dir="$1" need_bytes="$2"
    [[ -n $dir ]] || die "Hedef dizin belirtilmedi (--dir)."
    [[ -d $dir ]] || die_usage "Hedef dizin yok: $dir"
    [[ -w $dir ]] || die_usage "Hedef dizine yazma izniniz yok: $dir"

    local avail_kb avail_bytes
    avail_kb="$(df -Pk "$dir" | awk 'NR==2 { print $4 }')"
    [[ $avail_kb =~ ^[0-9]+$ ]] || { warn "Boş alan hesaplanamadı, devam ediliyor."; return 0; }
    avail_bytes=$(( avail_kb * 1024 ))

    if (( need_bytes > 0 && avail_bytes < need_bytes )); then
        die "Yetersiz alan: $dir üzerinde $(human_bytes "$avail_bytes") boş, $(human_bytes "$need_bytes") gerekli."
    fi
    log "Hedef: $dir (boş alan: $(human_bytes "$avail_bytes"))"
}

# Sonuç dizinini hazırlar; yolu RESULT_DIR değişkenine yazar.
RESULT_DIR=""
make_result_dir() {
    local base="${1:-$PWD}"
    RESULT_DIR="${base%/}/disk-benchmark-$(date '+%Y%m%d_%H%M%S')"
    mkdir -p -- "$RESULT_DIR" || die "Sonuç dizini oluşturulamadı: $RESULT_DIR"
}

# Test öncesi ortam bilgisini sonuç dizinine yazar.
record_environment() {
    local outdir="$1" target="$2"
    local env_file="$outdir/ortam.txt"
    {
        printf '# %s sürüm %s\n' "$SCRIPT_NAME" "$SCRIPT_VERSION"
        printf '# Tarih   : %s\n' "$(date '+%F %T %Z')"
        printf '# Sunucu  : %s\n' "$(hostname -f 2>/dev/null || hostname)"
        printf '# Çekirdek: %s\n' "$(uname -r)"
        printf '# Hedef   : %s\n\n' "$target"

        printf '== Dosya sistemi ==\n'
        df -hT "$target" 2>/dev/null || true
        printf '\n== Mount seçenekleri ==\n'
        findmnt -no SOURCE,FSTYPE,OPTIONS --target "$target" 2>/dev/null || true

        local src dev
        src="$(findmnt -no SOURCE --target "$target" 2>/dev/null || true)"
        if [[ -n $src ]]; then
            dev="$(lsblk -no PKNAME "$src" 2>/dev/null | head -n1 || true)"
            if [[ -n $dev && -d /sys/block/$dev/queue ]]; then
                printf '\n== Blok aygıtı (%s) ==\n' "$dev"
                printf 'scheduler   : %s\n' "$(cat "/sys/block/$dev/queue/scheduler" 2>/dev/null || echo '-')"
                printf 'nr_requests : %s\n' "$(cat "/sys/block/$dev/queue/nr_requests" 2>/dev/null || echo '-')"
                printf 'read_ahead  : %s kB\n' "$(cat "/sys/block/$dev/queue/read_ahead_kb" 2>/dev/null || echo '-')"
                printf 'rotational  : %s\n' "$(cat "/sys/block/$dev/queue/rotational" 2>/dev/null || echo '-')"
            fi
        fi

        printf '\n== Bellek ==\n'
        awk '/^MemTotal:|^SwapTotal:/ { print }' /proc/meminfo
    } > "$env_file" 2>&1

    log "Ortam bilgisi kaydedildi: $env_file"
}

# Önbellek etkisini azaltmak için: dosya boyutu RAM'den küçükse uyar.
warn_if_smaller_than_ram() {
    local size_bytes="$1" ram_bytes
    ram_bytes=$(( $(awk '/^MemTotal:/ { print $2 }' /proc/meminfo) * 1024 ))
    if (( size_bytes < ram_bytes )); then
        warn "Test dosyası ($(human_bytes "$size_bytes")) RAM'den ($(human_bytes "$ram_bytes")) küçük."
        warn "Sonuçlar sayfa önbelleğinden etkilenebilir; --size değerini RAM'in en az 2 katı yapın."
    fi
}

#------------------------------------------------------------------------------
# Komut: fio
#------------------------------------------------------------------------------
cmd_fio() {
    local dir="" size="4G" bs="" runtime=60 iodepth=32 numjobs=1 outbase="" \
          profile="karma" direct=1 n_fail=0

    while (( $# )); do
        case "$1" in
            -d|--dir)      optval "$@"; dir=$2; shift 2 ;;
            -s|--size)     optval "$@"; size=$2; shift 2 ;;
            -b|--bs)       optval "$@"; bs=$2; shift 2 ;;
            -t|--runtime)  optval "$@"; runtime=$2; shift 2 ;;
            -Q|--iodepth)  optval "$@"; iodepth=$2; shift 2 ;;
            -j|--jobs)     optval "$@"; numjobs=$2; shift 2 ;;
            -o|--out)      optval "$@"; outbase=$2; shift 2 ;;
            -p|--profile)  optval "$@"; profile=$2; shift 2 ;;
            --buffered)    direct=0; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    need_cmd fio
    [[ -n $dir ]] || die_usage "--dir zorunlu. Örnek: $SCRIPT_NAME fio --dir /mnt/veri"

    local size_bytes
    size_bytes="$(to_bytes "$size")" || exit $?
    if [[ ! $runtime =~ ^[0-9]+$ ]] || (( runtime < 1 )); then
        die_usage "--runtime pozitif tam sayı olmalı."
    fi
    if [[ ! $iodepth =~ ^[0-9]+$ ]] || (( iodepth < 1 )); then
        die_usage "--iodepth pozitif tam sayı olmalı."
    fi
    if [[ ! $numjobs =~ ^[0-9]+$ ]] || (( numjobs < 1 )); then
        die_usage "--jobs pozitif tam sayı olmalı."
    fi

    # Her iş kendi dosyasını yazar; toplam alan ihtiyacı buna göre hesaplanır.
    validate_target_dir "$dir" $(( size_bytes * numjobs ))
    warn_if_smaller_than_ram "$size_bytes"

    # Test profilleri: ad -> "rw bs iodepth" üçlüleri
    local -a tests=()
    case "$profile" in
        karma|mixed)
            tests=(
                "SeqRead:read:1M:1"
                "SeqWrite:write:1M:1"
                "RandRead4K:randread:4k:$iodepth"
                "RandWrite4K:randwrite:4k:$iodepth"
                "RandRW7030:randrw:4k:$iodepth"
            )
            ;;
        seq|sirali)
            tests=( "SeqRead:read:1M:1" "SeqWrite:write:1M:1" )
            ;;
        rand|rastgele)
            tests=( "RandRead4K:randread:4k:$iodepth" "RandWrite4K:randwrite:4k:$iodepth" )
            ;;
        tam|full)
            # Klasik tam set: sıralı 1M, rastgele 512K, 4K QD32 ve 4K QD1.
            tests=(
                "SeqRead:read:1M:1" "SeqWrite:write:1M:1"
                "Rand512KRead:randread:512k:1" "Rand512KWrite:randwrite:512k:1"
                "4KQD32Read:randread:4k:32" "4KQD32Write:randwrite:4k:32"
                "4KRead:randread:4k:1" "4KWrite:randwrite:4k:1"
            )
            ;;
        latency|gecikme)
            # Kuyruk derinliği 1: saf gecikme ölçümü.
            tests=( "LatRead4K:randread:4k:1" "LatWrite4K:randwrite:4k:1" )
            ;;
        *) die_usage "Geçersiz profil: '$profile' (karma|seq|rand|tam|latency)" ;;
    esac

    if (( DRY_RUN )); then log "[DENEME] Test çalıştırılmadı; hedef ve parametreler geçerli."; return 0; fi
    make_result_dir "${outbase:-$dir}"; local outdir=$RESULT_DIR
    record_environment "$outdir" "$dir"

    log "fio testi başlıyor - profil: $profile, boyut: $size, süre: ${runtime}s/test"
    printf '\n%-14s %12s %12s %12s %12s\n' "TEST" "OKUMA" "YAZMA" "IOPS" "GEC.(ort)"
    printf '%s\n' "-----------------------------------------------------------------------"

    local entry name rw tbs tdepth json testfile
    for entry in "${tests[@]}"; do
        IFS=':' read -r name rw tbs tdepth <<< "$entry"
        # --bs verilmişse profildeki blok boyutunu ezer.
        if [[ -n $bs ]]; then tbs="$bs"; fi

        testfile="$dir/.fiotest.$$"
        _TMP_PATHS+=("$testfile")
        json="$outdir/${name}.json"

        # Karma testte okuma/yazma oranı; diğer testlerde bu argüman verilmez.
        local -a extra=()
        if [[ $rw == randrw ]]; then extra=(--rwmixread=70); fi

        # --output-format=json çıktısı ayrıştırılabilir; insan okunur hâli de
        # ayrıca saklanır.
        if ! fio --name="$name" \
                 --filename="$testfile" \
                 --rw="$rw" \
                 --bs="$tbs" \
                 --size="$size" \
                 --iodepth="$tdepth" \
                 --numjobs="$numjobs" \
                 --runtime="$runtime" \
                 --time_based \
                 --direct="$direct" \
                 --ioengine=libaio \
                 --group_reporting \
                 --randrepeat=0 \
                 "${extra[@]}" \
                 --output-format=json \
                 --output="$json" >/dev/null 2>"$outdir/${name}.err"; then
            warn "$name testi başarısız. Ayrıntı: $outdir/${name}.err"
            n_fail=$(( n_fail + 1 ))
            rm -f -- "$testfile"
            continue
        fi

        rm -f -- "$testfile"

        # Sonuçları JSON'dan oku.
        if command -v jq >/dev/null 2>&1; then
            local rbw wbw riops wiops rlat wlat
            rbw="$(jq -r '.jobs[0].read.bw_bytes // 0' "$json")"
            wbw="$(jq -r '.jobs[0].write.bw_bytes // 0' "$json")"
            riops="$(jq -r '.jobs[0].read.iops // 0' "$json")"
            wiops="$(jq -r '.jobs[0].write.iops // 0' "$json")"
            rlat="$(jq -r '.jobs[0].read.lat_ns.mean // 0' "$json")"
            wlat="$(jq -r '.jobs[0].write.lat_ns.mean // 0' "$json")"

            printf '%-14s %10s/s %10s/s %12s %10s\n' \
                "$name" \
                "$(human_bytes "${rbw%.*}")" \
                "$(human_bytes "${wbw%.*}")" \
                "$(awk -v r="$riops" -v w="$wiops" 'BEGIN{ printf "%.0f", r+w }')" \
                "$(awk -v r="$rlat" -v w="$wlat" 'BEGIN{
                       n = (r>0) + (w>0); if (n==0) { print "-"; exit }
                       printf "%.2fms", (r+w)/n/1000000 }')"
        else
            printf '%-14s  (jq kurulu değil, ayrıntı: %s)\n' "$name" "$json"
        fi
    done

    printf '\n'
    log "Testler tamamlandı. Sonuçlar: $outdir"
    command -v jq >/dev/null 2>&1 ||
        warn "Özet tablo için 'jq' kurun: sudo dnf install -y jq"
    (( n_fail == 0 )) || die "$n_fail test başarısız oldu; sonuçlar eksik."
}

#------------------------------------------------------------------------------
# Komut: iozone
#------------------------------------------------------------------------------
cmd_iozone() {
    local n_fail=0
    local dir="" size="1G" reclen="64k" outbase=""
    local -a threads=(1 2 4 8)

    while (( $# )); do
        case "$1" in
            -d|--dir)      optval "$@"; dir=$2; shift 2 ;;
            -s|--size)     optval "$@"; size=$2; shift 2 ;;
            -r|--reclen)   optval "$@"; reclen=$2; shift 2 ;;
            -o|--out)      optval "$@"; outbase=$2; shift 2 ;;
            -T|--threads)  optval "$@"; IFS=',' read -r -a threads <<< "$2"; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    need_cmd iozone
    [[ -n $dir ]] || die_usage "--dir zorunlu."
    (( ${#threads[@]} )) || die_usage "--threads boş olamaz."

    local t
    for t in "${threads[@]}"; do
        if [[ ! $t =~ ^[0-9]+$ ]] || (( t < 1 )); then
            die_usage "Geçersiz thread sayısı: '$t'"
        fi
    done

    local size_bytes
    size_bytes="$(to_bytes "$size")" || exit $?
    local max_threads=0
    for t in "${threads[@]}"; do if (( t > max_threads )); then max_threads=$t; fi; done

    validate_target_dir "$dir" $(( size_bytes * max_threads ))
    warn_if_smaller_than_ram "$size_bytes"

    if (( DRY_RUN )); then log "[DENEME] Test çalıştırılmadı; hedef ve parametreler geçerli."; return 0; fi
    make_result_dir "${outbase:-$dir}"; local outdir=$RESULT_DIR
    record_environment "$outdir" "$dir"

    log "iozone testi başlıyor - boyut: $size, kayıt: $reclen, thread: ${threads[*]}"

    for t in "${threads[@]}"; do
        log "Thread sayısı: $t"

        # -F için dosya listesi; her thread kendi dosyasına yazar.
        local -a files=()
        local i
        for (( i = 1; i <= t; i++ )); do
            files+=("$dir/.iozone.$$.$i")
            _TMP_PATHS+=("$dir/.iozone.$$.$i")
        done

        # -i 0 yaz/yeniden yaz, -i 1 oku/yeniden oku
        if ! iozone -i 0 -i 1 -r "$reclen" -s "$size" -t "$t" \
                    -F "${files[@]}" >> "$outdir/iozone-t${t}.txt" 2>&1; then
            warn "iozone (thread=$t) başarısız. Ayrıntı: $outdir/iozone-t${t}.txt"
            n_fail=$(( n_fail + 1 ))
        fi

        rm -f -- "${files[@]}"
        # Bir sonraki tur için önbelleğin oturmasını bekle.
        sleep 2
    done

    log "Testler tamamlandı. Sonuçlar: $outdir"
    (( n_fail == 0 )) || die "$n_fail iozone turu başarısız oldu; sonuçlar eksik."
}

#------------------------------------------------------------------------------
# Komut: bonnie
#------------------------------------------------------------------------------
cmd_bonnie() {
    local dir="" size="" user="" outbase="" runs=1

    while (( $# )); do
        case "$1" in
            -d|--dir)   optval "$@"; dir=$2; shift 2 ;;
            -s|--size)  optval "$@"; size=$2; shift 2 ;;
            -u|--user)  optval "$@"; user=$2; shift 2 ;;
            -o|--out)   optval "$@"; outbase=$2; shift 2 ;;
            -x|--runs)  optval "$@"; runs=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    [[ -n $dir ]] || die_usage "--dir zorunlu."
    if [[ ! $runs =~ ^[0-9]+$ ]] || (( runs < 1 )); then
        die_usage "--runs pozitif tam sayı olmalı (verilen: '$runs')."
    fi
    need_cmd bonnie++

    # Varsayılan: RAM'in 2 katı (bonnie++ önerisi), MB cinsinden.
    if [[ -z $size ]]; then
        local ram_mb
        ram_mb=$(( $(awk '/^MemTotal:/ { print $2 }' /proc/meminfo) / 1024 ))
        size=$(( ram_mb * 2 ))
        log "--size verilmedi; RAM'in 2 katı kullanılıyor: ${size}M"
    fi
    [[ $size =~ ^[0-9]+$ ]] || die_usage "--size MB cinsinden tam sayı olmalı (örn: 8192)."

    validate_target_dir "$dir" $(( size * 1024 * 1024 ))

    # bonnie++ root olarak çalışırken -u ile ayrıcalıksız bir kullanıcı ister.
    if (( EUID == 0 )) && [[ -z $user ]]; then
        die_usage "root olarak çalıştırırken -u|--user <ayrıcalıksız-kullanıcı> vermelisiniz (bonnie++ gereği)."
    fi

    if (( DRY_RUN )); then log "[DENEME] Test çalıştırılmadı; hedef ve parametreler geçerli."; return 0; fi
    make_result_dir "${outbase:-$dir}"; local outdir=$RESULT_DIR
    record_environment "$outdir" "$dir"

    local -a args=(-d "$dir" -s "$size" -r $(( size / 2 )) -x "$runs")
    if [[ -n $user ]]; then args+=(-u "$user"); fi

    log "bonnie++ testi başlıyor - boyut: ${size}M"

    if ! bonnie++ "${args[@]}" > "$outdir/bonnie.csv" 2> "$outdir/bonnie.log"; then
        die "bonnie++ hata verdi. Ayrıntı: $outdir/bonnie.log"
    fi

    # CSV -> HTML dönüşümü varsa üret.
    if command -v bon_csv2html >/dev/null 2>&1 && [[ -s $outdir/bonnie.csv ]]; then
        if bon_csv2html < "$outdir/bonnie.csv" > "$outdir/bonnie.html" 2>/dev/null; then
            log "HTML rapor: $outdir/bonnie.html"
        fi
    fi

    if [[ -s $outdir/bonnie.log ]]; then tail -n 20 "$outdir/bonnie.log"; fi
    log "Sonuçlar: $outdir"
}

#------------------------------------------------------------------------------
# Komut: quick - bağımlılıksız hızlı dd testi
#------------------------------------------------------------------------------
cmd_quick() {
    local dir="" size="1G" bs="1M"

    while (( $# )); do
        case "$1" in
            -d|--dir)  optval "$@"; dir=$2; shift 2 ;;
            -s|--size) optval "$@"; size=$2; shift 2 ;;
            -b|--bs)   optval "$@"; bs=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done

    [[ -n $dir ]] || die_usage "--dir zorunlu."

    local size_bytes bs_bytes count
    size_bytes="$(to_bytes "$size")" || exit $?
    bs_bytes="$(to_bytes "$bs")" || exit $?
    (( bs_bytes > 0 )) || die_usage "--bs sıfır olamaz."
    count=$(( size_bytes / bs_bytes ))
    (( count > 0 )) || die_usage "--size, --bs değerinden büyük olmalı."

    validate_target_dir "$dir" "$size_bytes"

    if (( DRY_RUN )); then log "[DENEME] Test çalıştırılmadı; hedef ve parametreler geçerli."; return 0; fi
    local testfile="$dir/.ddtest.$$"
    _TMP_PATHS+=("$testfile")

    printf '%s== Hızlı dd Testi ==%s\n' "$C_BOLD" "$C_RESET"
    printf '  Hedef : %s\n  Boyut : %s (blok: %s x %s)\n\n' \
        "$dir" "$(human_bytes "$size_bytes")" "$count" "$bs"

    # 1) Sıralı yazma (önbelleğe alınmadan)
    log "Sıralı yazma testi (oflag=direct)..."
    local wout
    if ! wout="$(dd if=/dev/zero of="$testfile" bs="$bs_bytes" count="$count" \
                    oflag=direct 2>&1)"; then
        warn "oflag=direct desteklenmiyor olabilir, conv=fdatasync ile tekrar deneniyor."
        wout="$(dd if=/dev/zero of="$testfile" bs="$bs_bytes" count="$count" \
                   conv=fdatasync 2>&1)" ||
            die "Yazma testi başarısız: $(tail -n1 <<<"$wout")"
    fi
    printf '  Yazma : %s\n' "$(printf '%s' "$wout" | tail -n1)"

    # 2) Sıralı okuma - önbellek boşaltılamıyorsa uyar, yine de direct dene.
    if (( EUID == 0 )) && [[ -w /proc/sys/vm/drop_caches ]]; then
        sync && echo 3 > /proc/sys/vm/drop_caches
        log "Sayfa önbelleği boşaltıldı."
    else
        warn "Önbellek boşaltılamadı (root değilsiniz); okuma iflag=direct ile ölçülüyor."
    fi

    log "Sıralı okuma testi..."
    local rout
    if ! rout="$(dd if="$testfile" of=/dev/null bs="$bs_bytes" iflag=direct 2>&1)"; then
        rout="$(dd if="$testfile" of=/dev/null bs="$bs_bytes" 2>&1)" ||
            die "Okuma testi başarısız."
    fi
    printf '  Okuma : %s\n\n' "$(printf '%s' "$rout" | tail -n1)"

    rm -f -- "$testfile"
    log "Test tamamlandı."
    warn "dd tek akışlı kaba bir ölçümdür; gerçek başarım için 'fio' komutunu kullanın."
}

#------------------------------------------------------------------------------
# Komut: info - hedefin depolama özelliklerini raporla
#------------------------------------------------------------------------------
cmd_info() {
    local target="${1:-$PWD}"
    [[ -e $target ]] || die "Yol bulunamadı: $target"

    printf '%s== Depolama Bilgisi: %s ==%s\n\n' "$C_BOLD" "$target" "$C_RESET"

    printf '%s-- Dosya sistemi --%s\n' "$C_GRN" "$C_RESET"
    df -hT "$target" 2>/dev/null || warn "df çalıştırılamadı."

    printf '\n%s-- Mount --%s\n' "$C_GRN" "$C_RESET"
    findmnt -no SOURCE,FSTYPE,OPTIONS --target "$target" 2>/dev/null ||
        warn "findmnt bilgisi alınamadı."

    local src dev
    src="$(findmnt -no SOURCE --target "$target" 2>/dev/null || true)"
    [[ -n $src ]] || return 0

    dev="$(lsblk -no PKNAME "$src" 2>/dev/null | head -n1 || true)"
    [[ -n $dev ]] || dev="$(basename "$src")"

    if [[ -d /sys/block/$dev/queue ]]; then
        printf '\n%s-- Blok aygıtı: %s --%s\n' "$C_GRN" "$dev" "$C_RESET"
        local k
        for k in scheduler nr_requests read_ahead_kb rotational \
                 logical_block_size physical_block_size max_sectors_kb \
                 nomerges add_random; do
            if [[ -r /sys/block/$dev/queue/$k ]]; then
                printf '  %-20s %s\n' "$k" "$(cat "/sys/block/$dev/queue/$k")"
            fi
        done
    fi

    printf '\n%s-- Aygıt ağacı --%s\n' "$C_GRN" "$C_RESET"
    lsblk -o NAME,KNAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,ROTA,SCHED,PHY-SEC,LOG-SEC 2>/dev/null ||
        warn "lsblk çalıştırılamadı."
}

#------------------------------------------------------------------------------

#------------------------------------------------------------------------------
# Komut: sweep - tek parametreyi tarayan fio serisi, CSV özet
#------------------------------------------------------------------------------
# fio JSON çıktısından "okuma_bw yazma_bw okuma_iops yazma_iops ort_gecikme_ms" basar.
fio_json_summary() {
    local json=$1 py
    if have_cmd jq; then
        jq -r '[.jobs[0].read.bw_bytes // 0, .jobs[0].write.bw_bytes // 0,
                .jobs[0].read.iops // 0, .jobs[0].write.iops // 0,
                (((.jobs[0].read.lat_ns.mean // 0) + (.jobs[0].write.lat_ns.mean // 0)) / 1000000)]
               | map(tostring) | join(" ")' "$json"
    elif py=$(find_python); then
        "$py" - "$json" <<'PY'
import json, sys
j = json.load(open(sys.argv[1]))["jobs"][0]
r, w = j["read"], j["write"]
lat = (r.get("lat_ns", {}).get("mean", 0) + w.get("lat_ns", {}).get("mean", 0)) / 1e6
print(r.get("bw_bytes", 0), w.get("bw_bytes", 0), r.get("iops", 0), w.get("iops", 0), lat)
PY
    else
        return 1
    fi
}

cmd_sweep() {
    local target="" param="" values="" size="4G" runtime=60 bs="4k" iodepth=32 rw="" mix=70 rb wb ri wi lat
    local outbase="" direct=1 allow_dev=0 v json name s dev_mode=0 testfile
    while (( $# )); do
        case "$1" in
            -d|--dir|--target) optval "$@"; target=$2; shift 2 ;;
            --param)           optval "$@"; param=$2; shift 2 ;;
            --values)          optval "$@"; values=$2; shift 2 ;;
            -s|--size)         optval "$@"; size=$2; shift 2 ;;
            -t|--runtime)      optval "$@"; runtime=$2; shift 2 ;;
            -b|--bs)           optval "$@"; bs=$2; shift 2 ;;
            -Q|--iodepth)      optval "$@"; iodepth=$2; shift 2 ;;
            --rw)              optval "$@"; rw=$2; shift 2 ;;
            --readmix)         optval "$@"; mix=$2; shift 2 ;;
            -o|--out)          optval "$@"; outbase=$2; shift 2 ;;
            --buffered)        direct=0; shift ;;
            --allow-device)    allow_dev=1; shift ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $target ]] || die_usage "--target (dizin ya da blok aygıtı) zorunlu."
    case "$param" in
        iodepth) values=${values:-"1 2 4 8 16 32 64 128 256"}; rw=${rw:-randwrite} ;;
        bs)      values=${values:-"4k 8k 16k 32k 64k 128k 256k 512k 1m"}; rw=${rw:-write} ;;
        readmix) values=${values:-"0 10 20 30 40 50 60 70 80 90 100"}; rw=${rw:-randrw} ;;
        *) die_usage "--param iodepth | bs | readmix" ;;
    esac
    [[ $rw =~ ^(read|write|randread|randwrite|rw|randrw)$ ]] || die_usage "--rw read|write|randread|randwrite|rw|randrw"
    if ! { is_uint "$runtime" && (( runtime >= 1 )); }; then die_usage "--runtime pozitif tam sayı olmalı."; fi
    if ! { is_uint "$iodepth" && (( iodepth >= 1 )); }; then die_usage "--iodepth pozitif tam sayı olmalı."; fi
    if ! { is_uint "$mix" && (( mix <= 100 )); }; then die_usage "--readmix 0-100 olmalı."; fi
    for v in $values; do
        case "$param" in
            iodepth|readmix) is_uint "$v" || die_usage "Geçersiz değer: $v" ;;
            bs) to_bytes "$v" >/dev/null || die_usage "Geçersiz blok boyutu: $v" ;;
        esac
        if [[ $param == readmix ]] && (( v > 100 )); then die_usage "readmix 0-100 olmalı: $v"; fi
    done
    local size_bytes
    size_bytes="$(to_bytes "$size")" || exit 2

    if [[ -b $target ]]; then
        dev_mode=1
        (( allow_dev )) || die_usage "$target bir blok aygıtı; yazma testi üzerindeki TÜM VERİYİ BOZAR. Bilerek yapıyorsanız --allow-device ekleyin."
        if lsblk -nro MOUNTPOINT "$target" 2>/dev/null | grep -v '^$' >/dev/null; then die "$target (ya da bölümü) bağlı; test reddedildi."; fi
        if [[ $rw != read && $rw != randread ]]; then
            confirm "$target üzerine DOĞRUDAN yazılacak; aygıttaki veri geri dönüşsüz bozulur. Sürdürülsün mü?"
        fi
        testfile=$target
    else
        validate_target_dir "$target" "$size_bytes"
        warn_if_smaller_than_ram "$size_bytes"
        testfile="$target/.fiosweep.$$"
    fi
    need_cmd fio
    log "fio taraması: $param = $values (rw=$rw, boyut=$size, süre=${runtime}s/adım)"
    if (( DRY_RUN )); then
        for v in $values; do printf '[DENEME] fio %s=%s rw=%s hedef=%s (uygulanmadı)\n' "$param" "$v" "$rw" "$testfile"; done
        return 0
    fi
    local base=${outbase:-$target} envt=$target
    if (( dev_mode )); then base=${outbase:-$PWD}; envt=$PWD; fi
    make_result_dir "$base"
    local outdir=$RESULT_DIR csv="$RESULT_DIR/sweep-$param.csv" kotu=0
    record_environment "$outdir" "$envt"
    (( dev_mode )) || _TMP_PATHS+=("$testfile")
    printf 'param,deger,okuma_bayt_sn,yazma_bayt_sn,okuma_iops,yazma_iops,ort_gecikme_ms\n' >"$csv"
    printf '\n%s %s %s %s %s\n' "$(pad "$param" 10)" "$(pad OKUMA 14)" "$(pad YAZMA 14)" "$(pad IOPS 12)" "GECIKME"
    for v in $values; do
        local -a a=(--name="sweep" --filename="$testfile" --rw="$rw" --size="$size" --runtime="$runtime"
                    --time_based --direct="$direct" --ioengine=libaio --numjobs=1 --group_reporting
                    --randrepeat=0 --norandommap --output-format=json)
        case "$param" in
            iodepth) a+=(--iodepth="$v" --bs="$bs") ;;
            bs)      a+=(--bs="$v" --iodepth="$iodepth") ;;
            readmix) a+=(--rwmixread="$v" --bs="$bs" --iodepth="$iodepth") ;;
        esac
        if [[ $param != readmix && $rw == *rw ]]; then a+=(--rwmixread="$mix"); fi
        name="$param-$v"; json="$outdir/$name.json"
        if ! fio "${a[@]}" --output="$json" >/dev/null 2>"$outdir/$name.err"; then
            warn "$name başarısız (ayrıntı: $outdir/$name.err)"; kotu=$(( kotu + 1 )); continue
        fi
        if ! s=$(fio_json_summary "$json"); then warn "Özet için jq ya da python gerekli; ham çıktı: $json"; kotu=$(( kotu + 1 )); continue; fi
        read -r rb wb ri wi lat <<<"$s"
        printf '%s,%s,%s,%s,%s,%s,%s\n' "$param" "$v" "${rb%.*}" "${wb%.*}" "$ri" "$wi" "$lat" >>"$csv"
        printf '%s %s %s %s %s\n' "$(pad "$v" 10)" "$(pad "$(human_bytes "${rb%.*}")/s" 14)" \
            "$(pad "$(human_bytes "${wb%.*}")/s" 14)" "$(pad "$(awk -v r="$ri" -v w="$wi" 'BEGIN{printf "%.0f", r+w}')" 12)" \
            "$(awk -v l="$lat" 'BEGIN{printf "%.2fms", l}')"
    done
    if (( ! dev_mode )); then rm -f -- "$testfile"; fi
    log "CSV özet: $csv"
    (( kotu == 0 )) || die "$kotu adım başarısız oldu (ayrıntı: $outdir/*.err)."
    return 0
}

#------------------------------------------------------------------------------
# Komut: load - yapay IO yükü (dsync yazma döngüsü)
#------------------------------------------------------------------------------
cmd_load() {
    local dir="" duration=60 bs="4k" count=2048 end n=0 f
    while (( $# )); do
        case "$1" in
            -d|--dir)      optval "$@"; dir=$2; shift 2 ;;
            --duration)    optval "$@"; duration=$2; shift 2 ;;
            -b|--bs)       optval "$@"; bs=$2; shift 2 ;;
            --count)       optval "$@"; count=$2; shift 2 ;;
            *) die_usage "Bilinmeyen seçenek: $1" ;;
        esac
    done
    [[ -n $dir ]] || die_usage "--dir zorunlu."
    is_uint "$duration" || die_usage "--duration saniye (0 = Ctrl+C'ye dek) olmalı."
    if ! { is_uint "$count" && (( count >= 1 )); }; then die_usage "--count pozitif tam sayı olmalı."; fi
    local bsb; bsb="$(to_bytes "$bs")" || exit 2
    validate_target_dir "$dir" $(( bsb * count ))
    f="$dir/.ioload.$$"
    local dur_txt="Ctrl+C'ye dek"
    if (( duration )); then dur_txt="${duration}s"; fi
    log "Yapay IO yükü: $dir, her turda $(human_bytes $(( bsb * count ))) dsync yazma, süre: $dur_txt"
    if (( DRY_RUN )); then printf '[DENEME] dd if=/dev/zero of=%s bs=%s count=%s oflag=dsync (döngü, uygulanmadı)\n' "$f" "$bs" "$count"; return 0; fi
    _TMP_PATHS+=("$f")
    trap 'log "Durduruldu ($n tur)."; exit 0' INT TERM
    end=$(( SECONDS + duration ))
    while (( duration == 0 || SECONDS < end )); do
        dd if=/dev/zero of="$f" bs="$bsb" count="$count" oflag=dsync status=none || die "dd yazması başarısız."
        n=$(( n + 1 ))
    done
    rm -f -- "$f"
    log "Tamamlandı: $n tur."
    return 0
}

dispatch() {
    local cmd=$1; shift
    case "$cmd" in
        fio)                           cmd_fio "$@" ;;
        sweep|tarama)                  cmd_sweep "$@" ;;
        load|yuk)                      cmd_load "$@" ;;
        iozone)                        cmd_iozone "$@" ;;
        bonnie)                        cmd_bonnie "$@" ;;
        quick|hizli)                   cmd_quick "$@" ;;
        info|bilgi)                    cmd_info "$@" ;;
        *) die_usage "Bilinmeyen komut: $cmd" ;;
    esac
}

ana "$@"
