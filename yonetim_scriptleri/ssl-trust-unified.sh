#!/usr/bin/env bash
# ==============================================================================
# ssl-trust-unified.sh - Kurumsal TLS/SSL güven (trust) dağıtım aracı
# ==============================================================================
# Amaç:
#   Yerel/kurumsal sertifikalı uygulamalara (FreeIPA, Satellite/Foreman, Git,
#   container registry vb.) güvenli erişimi tek adımda sağlamak:
#     1) Hedef host'lardan TLS sertifika zincirini (PEM) çeker
#     2) Zincirdeki CA (CA:TRUE) sertifikalarından ca-bundle üretir
#     3) OS trust store'a kurar
#        (RHEL/Fedora/OEL/Rocky/Alma, Debian/Ubuntu, SUSE, Arch, Alpine, Gentoo)
#     4) Podman/Docker certs.d/<host[:port]>/ca.crt yazar
#     5) Tarayıcı NSS DB'lerini günceller - Firefox / Chrome / Chromium / Edge /
#        Brave (snap ve flatpak kurulumları dahil)
#          -> root modunda: tüm kullanıcılar (işlemler DOSYA SAHİBİ kullanıcı
#            kimliğiyle yapılır; sahiplik bozulmaz)
#          -> --user-mode : yalnızca çalışan kullanıcı (sudo GEREKMEZ)
#     6) Java truststore'larına CA import eder (keytool)
#          -> sistem JVM'leri, JAVA_HOME, SDKMAN
#          -> RHEL/Debian'da OS trust ile otomatik senkron cacerts atlanır
#     7) Terminal/CLI kullanıcıları için PEM/CRT/DER/P7B + birleşik bundle üretir
#     8) (--ad-ldaps) Microsoft AD sunucusunun (domain controller, DC) LDAPS
#        sertifikasını imzalayan kök CA'yı bulur, SHA-256 parmak izi onaylanırsa
#        yukarıdaki OS trust / NSS / Java adımlarıyla kurar ve sonunda TLS ile
#        ldapsearch bağlantısını sınar.
#
# Sürüm  : 2.1
# Tarih  : 2026-12-14
#
# ÇIKIŞ KODLARI
#   0  tüm hedefler başarılı
#   1  kullanım ya da ön koşul hatası (geçersiz seçenek, eksik komut, yetki yok)
#   2  en az bir hedef başarısız (özette listelenir)
#
# v2.1 DEĞİŞİKLİKLERİ (v2.0 üzerine):
#   [YENİ]    AD LDAPS kök CA ekleme (ad-ldaps-ca-guven.sh scriptinden alındı):
#             --ad-ldaps, --ad-ca-file, --ad-fingerprint, --ad-no-download, --yes.
#             AD sunucusu kök CA'yı çoğu zaman göndermez; kök CA sırasıyla sunucu
#             zincirinde, --ad-ca-file dosyasında ve sertifikadaki "CA Issuers"
#             (AIA) http/https adresinde aranır. Her adayın zinciri gerçekten
#             imzaladığı openssl ile denetlenir. Parmak izi onayı olmadan kurulmaz.
#   [YENİ]    AD için son kontrol: openssl ile sertifika ve sunucu adı doğrulaması,
#             ldapsearch ile LDAPS kök kayıt (rootDSE) okuması, ldap.conf içindeki
#             sistem listesini devre dışı bırakan TLS ayarlarının uyarısı.
#   [BUGFIX]  IPv6 hedeflerde openssl s_client adresi köşeli parantezle verilir.
#   [BUGFIX]  shellcheck uyarıları giderildi.
#
# v2.0 DEĞİŞİKLİKLERİ (v1.2 üzerine):
#   [GÜVENLİK] eval tamamen kaldırıldı; tüm komutlar argüman dizisiyle çalışır.
#   [BUGFIX]  --dry-run artık gerçekten çalışır: zincir çekilir/analiz edilir,
#             kalıcı hiçbir değişiklik yapılmaz (dosyalar geçici dizinde).
#   [BUGFIX]  s_client çıktısındaki PEM dışı satırlar chain.pem'e sızmıyor.
#   [BUGFIX]  Root modunda NSS işlemleri hedef kullanıcı kimliğiyle yapılır
#             (runuser/sudo -u) - root sahipli cert9.db oluşmaz.
#   [BUGFIX]  Çoklu sertifikalı bundle'larda certutil/keytool'a sertifikalar
#             TEK TEK import edilir (önceden yalnız ilki eklenirdi).
#   [BUGFIX]  ~/.pki/nssdb "her zaman true" koşul hatası düzeltildi.
#   [BUGFIX]  parse hatasının alt-kabukta kaybolması (die-in-subshell) giderildi.
#   [BUGFIX]  Var olan dosya: içerik aynıysa atlanır (idempotent); farklıysa
#             --force olmadan DOKUNULMAZ, --force ile yedek alınıp yazılır.
#   [BUGFIX]  Root olarak çalışırken sudo gerekmez; root değilken sudo yoksa
#             erken ve net hata verilir.
#   [BUGFIX]  --profile, --base-domain olmadan verilirse artık hata verir
#             (önceden sessizce yutuluyordu).
#   [BUGFIX]  bash 4.2 (RHEL7) boş dizi + set -u uyumluluğu.
#   [YENİ]    Java truststore desteği (--install-java, --java-storepass).
#   [YENİ]    SUSE, Arch, Alpine aileleri; SELinux restorecon.
#   [YENİ]    snap/flatpak Chromium/Chrome/Edge/Brave NSS yolları.
#   [YENİ]    NSS/Java importları idempotent (aynı takma ad yenilenir).
#   [YENİ]    chain.p7b, cas/ca-NN.pem, all-ca-bundle.pem, env-hints.sh çıktıları.
#   [YENİ]    Sertifika özeti loglanır; süresi dolmuş sertifika uyarısı.
#   [YENİ]    IPv6 ([addr]:port), https:// öneki, port/host doğrulaması.
#   [YENİ]    Başarı/başarısızlık özeti; hata varsa exit 2 (CI dostu).
#   [KALDIRILDI] csplit bağımlılığı (awk ile taşınabilir bölme).
# ==============================================================================

set -euo pipefail
shopt -s nullglob
export LC_ALL=C
umask 022

VERSION="2.1"
RELEASE_DATE="2026-12-14"

# AD LDAPS sabitleri
readonly AD_LDAPS_DEFAULT_PORT=636
readonly AD_MAX_CHAIN=10           # kök CA'ya giden yolda en fazla bu kadar adım
readonly AD_AIA_TIMEOUT_SECS=15    # AIA adresinden indirmede en fazla bekleme
readonly AD_AIA_MAX_BYTES=1048576  # AIA'dan indirilecek dosya en fazla 1 MB
readonly AD_LDAP_TIMEOUT_SECS=20   # ldapsearch için en fazla bekleme

# ---------- loglama ----------
log(){  printf '[%s] %s\n'        "$(date +'%F %T')" "$*"; }
warn(){ printf '[%s] WARNING: %s\n' "$(date +'%F %T')" "$*" >&2; }
err(){  printf '[%s] ERROR: %s\n'  "$(date +'%F %T')" "$*" >&2; }
die(){  err "$*"; exit 1; }
need(){ command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"; }
have(){ command -v "$1" >/dev/null 2>&1; }

# ---------- yapılandırma (varsayılanlar) ----------
OUT_DIR="./ssl-trust-out"
INSTALL_SYSTEM=1
INSTALL_CONTAINERS=1
INSTALL_NSS=0
INSTALL_JAVA=1
USER_MODE=0
DRY_RUN=0
FORCE=0
TIMEOUT_SECS=12
JAVA_STOREPASS="changeit"

TARGETS=()
LOCAL_CA_FILES=()
AUTO_LOCAL_CA=0
BASE_DOMAIN=""
PROFILES=()
SVC_KV=()

# AD LDAPS parametreleri
AD_TARGETS=()          # --ad-ldaps ile verilen DC'ler
AD_CA_FILES=()         # --ad-ca-file ile verilen dosyalar
AD_FINGERPRINTS=()     # --ad-fingerprint değerleri (sonra büyük harf, ayraçsız yapılır)
AD_DOWNLOAD=1          # 0: AIA adresinden indirme yapılmaz (--ad-no-download)
ASSUME_YES=0           # 1: parmak izi sorusu sorulmaz, onaylanmış sayılır (--yes)
# AD LDAPS çalışma değişkenleri
AD_CA_CERTS=()         # --ad-ca-file içinden çıkan tek tek PEM dosyaları
AD_CONFIRMED_FPS=()    # bu çalışmada ekranda onaylanan kök CA parmak izleri
AD_POOL=()             # aday sertifikalar (dosya yolu)
AD_POOL_SRC=()         # adayın kaynağı: server, file, aia
AD_POOL_FP=()          # adayın SHA-256 parmak izi
AD_PATH=()             # sunucu sertifikasından kök CA'ya giden yol (AD_POOL sıraları)
AD_ROOT=""             # kök CA'nın AD_POOL sırası
AD_LEAF=""             # sunucunun kendi sertifikası
AD_SERVER_INTER=""     # sunucunun gönderdiği diğer sertifikalar (tek dosya)
AD_CONF_CHECKED=0      # ldap.conf kontrolü bir kez yapılır
VERIFY_ISOLATE=()      # openssl verify: yalnızca verilen dosyaya güvenmek için

OK_TARGETS=()
FAILED=()

IS_ROOT=0
[[ ${EUID:-$(id -u)} -eq 0 ]] && IS_ROOT=1

CERTUTIL_CHECKED=0
CERTUTIL_OK=0
TIMEOUT_WARNED=0

# ---------- yardım ----------
usage(){
  cat <<'EOF'
Usage:
  ssl-trust-unified.sh [options] --target host[:port] [--target host2 ...]
  ssl-trust-unified.sh [options] --ad-ldaps dc.domain.local [--ad-ldaps dc2 ...]

MODES
  Default (root/sudo)     : OS trust + Podman/Docker certs.d + Java truststore
                            + (optional --install-nss) all users' browsers
  --user-mode             : Does NOT require sudo. Updates only the current user's
                            browsers (Firefox/Chrome/Chromium/Edge/Brave; incl. snap+flatpak)
                            and the user's own Java installations (JAVA_HOME, SDKMAN).
                            OS trust and container registries are not touched.

TARGET OPTIONS
  --target <host[:port]>     Target (443 if no port). May be given multiple times.
                             IPv6: --target "[2001:db8::1]:8443"  Scheme accepted: https://host
  --from-file <path>         One host[:port] per line (blank lines and # comments supported).
  --profile <list>           Profile targets: all or comma-separated: freeipa,satellite,foreman,git,registry
                             (--base-domain is required)
  --base-domain <domain>     Domain for profile hosts (e.g.: example.com)
  --svc <name>=<host[:port]> Service host; if no port, the service default is used (registry=5000, others 443).
  --out <dir>                Output directory (default: ./ssl-trust-out)

INSTALL OPTIONS
  --no-install               Do not install anything; only generate files.
  --install-system           Install into the OS trust store (default: on)
  --no-install-system        Do not install into the OS trust store
  --install-containers       Install Podman/Docker certs.d (default: on)
  --no-install-containers    Do not install Podman/Docker certs.d
  --install-nss              Add to browser NSS DBs (requires certutil)
  --install-java             Add to Java truststores (default: on; requires keytool)
  --no-install-java          Do not add to Java truststores
  --java-storepass <pass>    Java keystore password (default: changeit)
  --all                      Shortcut: system + containers + nss + java

  --add-local-ca <path>      Also process a local CA file (may be given multiple times)
  --auto-local-ca            Automatically add known local CA files
                             (/etc/ipa/ca.crt, katello/foreman-proxy ca.pem ...)

AD LDAPS ROOT CA (Microsoft Active Directory domain controller)
  --ad-ldaps <dc[:port]>     DC full name (FQDN, as written in its certificate). Port default: 636.
                             May be given multiple times. The root CA that signed the DC's LDAPS
                             certificate is found and installed with the steps above
                             (OS trust, NSS, Java; container certs.d is not used).
                             The root CA is searched in this order:
                               1) certificates the DC sends,
                               2) --ad-ca-file,
                               3) "CA Issuers" (AIA) http/https address in the certificate
                                  (downloaded directly, without proxy).
                             Every candidate must really sign the chain (checked with openssl).
  --ad-ca-file <path>        Root CA (and intermediate CA if any) file. PEM, DER (.cer/.crt) or
                             PKCS7 (.p7b). On the Windows CA server: certutil -ca.cert root-ca.cer
                             May be given multiple times.
  --ad-fingerprint <sha256>  Expected SHA-256 fingerprint of the root CA, from the AD team.
                             Colons/spaces allowed, case does not matter. May be given multiple
                             times (one per root CA). Windows "Thumbprint" is SHA-1 and is refused.
                             On Windows: certutil -dump root-ca.cer  ("Cert Hash(sha256)" line)
                             Without it, the fingerprint is shown and you must type "yes".
  --ad-no-download           Do not download from the AIA address.
  --yes                      Do not ask for fingerprint approval; accept it. Use only if you
                             compared the fingerprint another way.
  After installation each DC is checked: openssl TLS check (trusted + host name matches),
  ldapsearch LDAPS rootDSE read (if ldapsearch exists), and TLS_* lines in ldap.conf.

  --timeout <sec>            openssl s_client wait time (default: 12)
  --dry-run                  Analyze and print what would be done; make NO PERMANENT CHANGES.
  --force                    Back up an existing file with different content and overwrite it.
  --version                  Print the version.
  -h, --help                 This help.

GENERATED FILES (per target, in <out>/<host_port>/):
  chain.pem        The full chain sent by the server
  chain.p7b        PKCS#7 form of the chain (for Java/Windows import)
  ca-bundle.pem    CA:TRUE certificates (leaf if none) - a .crt copy is also written
  ca-bundle.der    DER form of the FIRST certificate in the bundle (single certificate!)
  cas/ca-NN.pem    Each CA certificate as a separate file (used by NSS/Java imports)
Additionally:
  <out>/all-ca-bundle.pem   Union of unique CAs from all targets
  <out>/env-hints.sh        (--user-mode) environment variable suggestions for CLI tools

EXAMPLES
  # Root/sudo: OS trust + containers + Java (+NSS if you want, via --install-nss):
  sudo ./ssl-trust-unified.sh --target git.company.local --install-nss

  # Regular user (no sudo): browsers + user Java:
  ./ssl-trust-unified.sh --user-mode --target git.company.local

  # With profiles:
  sudo ./ssl-trust-unified.sh --profile all --base-domain company.local \
       --svc registry=registry.company.local:5000

  # Local CA file:
  ./ssl-trust-unified.sh --user-mode --add-local-ca ~/Downloads/company-ca.pem

  # AD LDAPS root CA, fingerprint given by the AD team:
  sudo ./ssl-trust-unified.sh --ad-ldaps dc01.company.local --ad-ldaps dc02.company.local \
       --ad-fingerprint AB:CD:...:EF

  # AD LDAPS, root CA file from the AD team, only OS trust:
  sudo ./ssl-trust-unified.sh --ad-ldaps dc01.company.local --ad-ca-file root-ca.cer \
       --no-install-java

EXIT CODES
  0  all targets succeeded
  1  usage or prerequisite error
  2  at least one target failed
EOF
}

# ---------- geçici alan ve temizlik ----------
TMP_ROOT="$(mktemp -d)" || die "Failed to create temporary directory."
# shellcheck disable=SC2329  # trap ile çağrılır
cleanup(){ rm -rf "${TMP_ROOT}" 2>/dev/null || true; }
trap cleanup EXIT

ALLCA_DIR="${TMP_ROOT}/allca"
mkdir -p "${ALLCA_DIR}"

# ---------- yetki yardımcıları (eval YOK) ----------
# as_root: değiştirici sistem işlemleri. root ise doğrudan, değilse sudo ile.
as_root(){
  if [[ "$DRY_RUN" -eq 1 ]]; then echo "DRY-RUN(root)> $*"; return 0; fi
  if [[ "$USER_MODE" -eq 1 ]]; then warn "operation requiring root skipped (--user-mode): $*"; return 0; fi
  if [[ "$IS_ROOT" -eq 1 ]]; then "$@"; else sudo "$@"; fi
}

# as_user <kullanıcı> <komut...>: komutu hedef kullanıcı kimliğiyle çalıştırır.
as_user(){
  local u="$1"; shift
  if [[ "$DRY_RUN" -eq 1 ]]; then echo "DRY-RUN(user:${u})> $*"; return 0; fi
  if [[ "$u" == "$(id -un)" ]]; then
    "$@"
  elif [[ "$IS_ROOT" -eq 1 ]] && have runuser; then
    runuser -u "$u" -- "$@"
  elif have sudo; then
    sudo -u "$u" -- "$@"
  else
    warn "runuser/sudo not available; skipped operation for user '${u}': $*"
    return 1
  fi
}

# ---------- OS ailesi tespiti ----------
detect_os_family(){
  local id="" like=""
  if [[ -r /etc/os-release ]]; then
    # shellcheck source=/dev/null
    id="$(. /etc/os-release 2>/dev/null; echo "${ID:-}")"
    # shellcheck source=/dev/null
    like="$(. /etc/os-release 2>/dev/null; echo "${ID_LIKE:-}")"
  fi
  case "$id" in
    fedora|rhel|centos|rocky|almalinux|ol|oraclelinux|amzn) echo rhel;   return;;
    debian|ubuntu|linuxmint|pop|raspbian|kali|alpine)       echo debian; return;;
    opensuse*|sles|sled)                                    echo suse;   return;;
    arch|manjaro|endeavouros)                               echo arch;   return;;
    gentoo)                                                 echo gentoo; return;;
  esac
  case " ${like} " in
    *" rhel "*|*" fedora "*|*" centos "*) echo rhel;   return;;
    *" debian "*|*" ubuntu "*)            echo debian; return;;
    *" suse "*)                           echo suse;   return;;
    *" arch "*)                           echo arch;   return;;
  esac
  [[ -f /etc/redhat-release || -f /etc/oracle-release ]] && { echo rhel;   return; }
  [[ -f /etc/debian_version ]]                            && { echo debian; return; }
  [[ -f /etc/gentoo-release ]]                            && { echo gentoo; return; }
  echo unknown
}

# ---------- hedef ayrıştırma / doğrulama ----------
sanitize_key(){ printf '%s' "$1" | tr ':[]' '___'; }

# Sonuçları global HOST/PORT'a yazar (alt-kabukta die kaybolmasın diye).
# kullanım: parse_target <hedef> [port yoksa kullanılacak port, varsayılan 443]
HOST=""; PORT=""
parse_target(){
  local orig="$1" t="$1" defport="${2:-443}"
  t="${t#https://}"; t="${t#tls://}"; t="${t#tcp://}"; t="${t%%/*}"
  HOST=""; PORT=""
  if [[ "$t" == \[*\]* || "$t" == \[*\] ]]; then          # IPv6: [addr] veya [addr]:port
    HOST="${t%%]*}"; HOST="${HOST#[}"
    local rest="${t#*]}"
    if [[ "$rest" == :* ]]; then PORT="${rest#:}"; else PORT="$defport"; fi
  elif [[ "$t" == *:* ]]; then
    HOST="${t%%:*}"; PORT="${t##*:}"
  else
    HOST="$t"; PORT="$defport"
  fi
  if [[ -z "$HOST" ]]; then err "Invalid target: ${orig}"; return 1; fi
  if ! [[ "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
    err "Invalid port: ${orig}"; return 1
  fi
  if ! [[ "$HOST" =~ ^[A-Za-z0-9._:-]+$ ]]; then
    err "Invalid host name (allowed: letters/digits/._:-): ${orig}"; return 1
  fi
  return 0
}

# ---------- zincir çekme / ayrıştırma ----------
# openssl -connect için adres: IPv6 adresi köşeli parantezle yazılır ([adres]:port)
connect_addr(){
  if [[ "$1" == *:* ]]; then
    printf '[%s]:%s' "$1" "$2"
  else
    printf '%s:%s' "$1" "$2"
  fi
}

fetch_chain(){
  # Salt-okuma ağ işlemi: dry-run'da da çalışır (analiz için); diske yalnız
  # EFFECTIVE_OUT altına yazar (dry-run'da geçici dizindir).
  local host="$1" port="$2" out_pem="$3"
  local raw="${TMP_ROOT}/raw-$$-${RANDOM}.txt"
  local -a cmd=(openssl s_client -showcerts -connect "$(connect_addr "$host" "$port")")
  # SNI: IP adreslerine servername gönderilmez
  if ! [[ "$host" =~ ^[0-9.]+$ || "$host" == *:* ]]; then
    cmd+=(-servername "$host")
  fi
  if have timeout; then
    cmd=(timeout "${TIMEOUT_SECS}s" "${cmd[@]}")
  elif [[ "$TIMEOUT_WARNED" -eq 0 ]]; then
    warn "timeout command not found; openssl s_client may hang for a long time."
    TIMEOUT_WARNED=1
  fi
  "${cmd[@]}" </dev/null >"$raw" 2>/dev/null || true
  # Yalnızca PEM bloklarını al (aradaki s:/i: özet satırları dahil edilmez)
  awk '/-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{p=0}' \
    "$raw" > "$out_pem"
  rm -f "$raw" 2>/dev/null || true
  grep -q -- "-----BEGIN CERTIFICATE-----" "$out_pem"
}

split_chain(){
  # csplit bağımlılığı olmadan taşınabilir PEM bölme
  local chain="$1" outdir="$2"
  mkdir -p "$outdir"
  rm -f "$outdir"/cert-*.pem
  awk -v dir="$outdir" '
    /-----BEGIN CERTIFICATE-----/ { n++; fname=sprintf("%s/cert-%02d.pem", dir, n); p=1 }
    p { print > fname }
    /-----END CERTIFICATE-----/   { p=0; close(fname) }
  ' "$chain"
}

is_ca(){
  openssl x509 -in "$1" -noout -text 2>/dev/null | grep -q 'CA:TRUE'
}

log_cert_line(){
  local pem="$1" subj end
  subj="$(openssl x509 -in "$pem" -noout -subject 2>/dev/null | sed 's/^subject=//; s/^ *//')" || true
  end="$(openssl x509 -in "$pem" -noout -enddate 2>/dev/null | cut -d= -f2-)" || true
  [[ -n "$subj" ]] || return 0
  log "    certificate: ${subj} (expires: ${end:-?})"
  if ! openssl x509 -in "$pem" -noout -checkend 0 >/dev/null 2>&1; then
    warn "    EXPIRED certificate: ${subj}"
  fi
}

collect_ca(){
  # Birleşik bundle için parmak izine göre benzersiz toplama
  local fp
  fp="$(openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':')" || return 0
  [[ -n "$fp" ]] || return 0
  [[ -f "${ALLCA_DIR}/${fp}.pem" ]] || cp "$1" "${ALLCA_DIR}/${fp}.pem"
}

build_ca_bundle(){
  # chain -> out_bundle (CA:TRUE olanlar) + cas_out/ca-NN.pem (tek tek)
  local chain="$1" out="$2" cas_out="$3"
  local tmp="${TMP_ROOT}/split-$$-${RANDOM}"
  mkdir -p "$tmp" "$cas_out"
  rm -f "$cas_out"/ca-*.pem
  split_chain "$chain" "$tmp"
  : > "$out"
  local f n=0 found=0 first="" last=""
  for f in "$tmp"/cert-*.pem; do
    [[ -z "$first" ]] && first="$f"
    last="$f"
    log_cert_line "$f"
    if is_ca "$f"; then
      n=$((n+1))
      cp "$f" "$(printf '%s/ca-%02d.pem' "$cas_out" "$n")"
      cat "$f" >> "$out"; printf '\n' >> "$out"
      found=1
    fi
  done
  if [[ -z "$first" ]]; then
    err "Failed to parse chain: ${chain}"
    return 1
  fi
  if [[ "$found" -eq 0 ]]; then
    warn "  No CA:TRUE certificate found in chain; the first certificate (leaf/self-signed) will be used."
    cp "$first" "${cas_out}/ca-01.pem"
    cat "$first" > "$out"
  fi
  # Bilgi: sunucu kök CA göndermiyorsa not düş
  if [[ -n "$last" ]]; then
    local sh ih
    sh="$(openssl x509 -in "$last" -noout -subject_hash 2>/dev/null)" || true
    ih="$(openssl x509 -in "$last" -noout -issuer_hash  2>/dev/null)" || true
    if [[ -n "$sh" && -n "$ih" && "$sh" != "$ih" ]]; then
      log "  Info: the server does not send the root CA; the bundle contains an intermediate CA" \
          "(sufficient for modern validators)."
    fi
  fi
  return 0
}

# ---------- güvenli dosya kurulumu (root alanı) ----------
# İki dosyanın içeriği aynı mı. cmp (diffutils) küçük kurulumlarda (ör. ubi9) yok;
# o zaman coreutils ile gelen sha256sum kullanılır.
same_file(){
  local a="$1" b="$2" ha hb
  if [[ ! -f "$a" || ! -f "$b" ]]; then
    return 1
  fi
  if have cmp; then
    cmp -s "$a" "$b" 2>/dev/null
    return
  fi
  ha="$(sha256sum < "$a" 2>/dev/null)" || return 1
  hb="$(sha256sum < "$b" 2>/dev/null)" || return 1
  [[ "$ha" == "$hb" ]]
}

install_file_root(){
  # kullanım: install_file_root <src> <dst> [mode]
  # - içerik aynıysa atla (idempotent)
  # - farklıysa: --force yoksa DOKUNMA; --force ile yedekle + yaz
  local src="$1" dst="$2" mode="${3:-0644}"
  if same_file "$src" "$dst"; then
    log "  same content, skipped: ${dst}"
    return 0
  fi
  if [[ -f "$dst" ]]; then
    if [[ "$FORCE" -eq 1 ]]; then
      local b
      b="${dst}.bak.$(date +%s)"
      as_root cp -a "$dst" "$b" || { warn "  backup failed: ${dst}"; return 1; }
      log "  backup: ${b}"
    else
      warn "  existing file has different content; skipped because --force was not given: ${dst}"
      return 0
    fi
  fi
  as_root install -m "$mode" "$src" "$dst" || { warn "  copy failed: ${dst}"; return 1; }
  if have restorecon; then
    as_root restorecon -F "$dst" 2>/dev/null || true
  fi
  return 0
}

# ---------- OS trust kurulumu ----------
install_system_trust(){
  local bundle="$1" name="$2" family dst
  if [[ "$USER_MODE" -eq 1 ]]; then
    warn "OS trust store installation skipped in --user-mode."
    return 0
  fi
  family="$(detect_os_family)"
  case "$family" in
    rhel)
      dst="/etc/pki/ca-trust/source/anchors/${name}.crt"
      as_root mkdir -p /etc/pki/ca-trust/source/anchors || true
      install_file_root "$bundle" "$dst" || return 0
      as_root update-ca-trust extract || warn "update-ca-trust failed."
      ;;
    debian|gentoo)
      dst="/usr/local/share/ca-certificates/${name}.crt"
      as_root mkdir -p /usr/local/share/ca-certificates || true
      install_file_root "$bundle" "$dst" || return 0
      as_root update-ca-certificates || warn "update-ca-certificates failed."
      ;;
    suse)
      dst="/etc/pki/trust/anchors/${name}.crt"
      as_root mkdir -p /etc/pki/trust/anchors || true
      install_file_root "$bundle" "$dst" || return 0
      as_root update-ca-certificates || warn "update-ca-certificates failed."
      ;;
    arch)
      dst="/etc/ca-certificates/trust-source/anchors/${name}.crt"
      as_root mkdir -p /etc/ca-certificates/trust-source/anchors || true
      install_file_root "$bundle" "$dst" || return 0
      as_root update-ca-trust || warn "update-ca-trust failed."
      ;;
    *)
      warn "Unsupported distribution (system trust skipped). Files were still generated."
      ;;
  esac
  return 0
}

# ---------- Konteyner registry certs.d ----------
install_containers(){
  local bundle="$1" host="$2" port="$3" key wrote=0
  if [[ "$USER_MODE" -eq 1 ]]; then
    warn "Container certs.d installation skipped in --user-mode."
    return 0
  fi
  key="$host"
  [[ "$port" != "443" ]] && key="${host}:${port}"
  if have podman || [[ -d /etc/containers ]]; then
    as_root mkdir -p "/etc/containers/certs.d/${key}" || true
    install_file_root "$bundle" "/etc/containers/certs.d/${key}/ca.crt" || true
    wrote=1
  fi
  if have docker || [[ -d /etc/docker ]]; then
    as_root mkdir -p "/etc/docker/certs.d/${key}" || true
    install_file_root "$bundle" "/etc/docker/certs.d/${key}/ca.crt" || true
    wrote=1
  fi
  [[ "$wrote" -eq 0 ]] && log "  podman/docker not found; certs.d skipped."
  return 0
}

# ---------- NSS / certutil ----------
ensure_certutil(){
  if [[ "$CERTUTIL_CHECKED" -eq 1 ]]; then
    [[ "$CERTUTIL_OK" -eq 1 ]]; return
  fi
  CERTUTIL_CHECKED=1
  if have certutil; then CERTUTIL_OK=1; return 0; fi
  CERTUTIL_OK=0
  warn "certutil not found; browser NSS imports will be skipped."
  case "$(detect_os_family)" in
    rhel)   warn "Install with: sudo dnf -y install nss-tools";;
    debian) warn "Install with: sudo apt -y install libnss3-tools";;
    suse)   warn "Install with: sudo zypper install mozilla-nss-tools";;
    arch)   warn "Install with: sudo pacman -S nss";;
    gentoo) warn "Install with: sudo emerge -av dev-libs/nss (USE=utils)";;
    *)      warn "Install with: nss-tools / libnss3-tools depending on your distribution";;
  esac
  return 1
}

nss_db_init(){
  # kullanım: nss_db_init <owner> <sql|dbm> <dbdir>
  local owner="$1" dbtype="$2" dbdir="$3" dbfile="cert9.db"
  [[ "$dbtype" == "dbm" ]] && dbfile="cert8.db"
  [[ -f "${dbdir}/${dbfile}" ]] && return 0
  as_user "$owner" mkdir -p "$dbdir" || return 1
  as_user "$owner" certutil -d "${dbtype}:${dbdir}" -N --empty-password >/dev/null 2>&1 || true
  return 0
}

nss_add(){
  # kullanım: nss_add <owner> <sql|dbm> <dbdir> <nick> <pem>
  # idempotent: aynı takma ad varsa silinip yeniden eklenir (sertifika yenileme)
  local owner="$1" dbtype="$2" dbdir="$3" nick="$4" pem="$5"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    if as_user "$owner" certutil -L -d "${dbtype}:${dbdir}" -n "$nick" >/dev/null 2>&1; then
      as_user "$owner" certutil -D -d "${dbtype}:${dbdir}" -n "$nick" >/dev/null 2>&1 || true
    fi
  fi
  # Sertifika standart girdiden verilir: dosyayı bu script (root) okur. Böylece
  # hedef kullanıcının okuyamadığı dizindeki dosya da eklenebilir.
  as_user "$owner" certutil -A -d "${dbtype}:${dbdir}" -n "$nick" -t "CT,," -a < "$pem" \
    >/dev/null 2>&1 || warn "    certutil add failed: ${dbdir} (${nick})"
  return 0
}

nss_add_dir(){
  # cas_dir içindeki her sertifikayı tek tek ekler (çoklu-PEM bug'ının çözümü)
  local owner="$1" dbtype="$2" dbdir="$3" nick="$4" cas_dir="$5"
  local -a certs=( "$cas_dir"/ca-*.pem )
  [[ ${#certs[@]} -gt 0 ]] || return 0
  local i=0 c a
  for c in "${certs[@]}"; do
    i=$((i+1))
    a="$nick"; [[ ${#certs[@]} -gt 1 ]] && a="${nick}-${i}"
    nss_add "$owner" "$dbtype" "$dbdir" "$a" "$c"
  done
  return 0
}

install_user_nss(){
  # kullanım: install_user_nss <cas_dir> <nick> <home> <owner>
  local cas_dir="$1" nick="$2" home="$3" owner="$4"
  [[ -d "$home" ]] || return 0
  local updated=0 db dir

  # 1) Chrome/Chromium/Edge/Brave ortak NSS DB'leri (sql)
  #    Ana ~/.pki/nssdb yoksa oluşturulur; snap/flatpak olanlara yalnızca
  #    zaten varsa dokunulur (boş uygulama dizini yaratmamak için).
  nss_db_init "$owner" sql "${home}/.pki/nssdb" || true
  local -a sqldbs=(
    "${home}/.pki/nssdb"
    "${home}/snap/chromium/current/.pki/nssdb"
    "${home}/.var/app/com.google.Chrome/.pki/nssdb"
    "${home}/.var/app/com.microsoft.Edge/.pki/nssdb"
    "${home}/.var/app/org.chromium.Chromium/.pki/nssdb"
    "${home}/.var/app/com.brave.Browser/.pki/nssdb"
  )
  for db in "${sqldbs[@]}"; do
    if [[ -f "${db}/cert9.db" ]] || { [[ "$DRY_RUN" -eq 1 ]] && [[ "$db" == "${home}/.pki/nssdb" ]]; }; then
      log "    Updating NSS (Chrome family): ${db}"
      nss_add_dir "$owner" sql "$db" "$nick" "$cas_dir"
      updated=1
    fi
  done

  # 2) Firefox profilleri (klasik + snap + flatpak)
  local -a ff_bases=(
    "${home}/.mozilla/firefox"
    "${home}/snap/firefox/common/.mozilla/firefox"
    "${home}/.var/app/org.mozilla.firefox/.mozilla/firefox"
  )
  local base
  for base in "${ff_bases[@]}"; do
    [[ -d "$base" ]] || continue
    while IFS= read -r -d '' db; do
      dir="$(dirname "$db")"
      if [[ "$db" == *cert9.db ]]; then
        log "    Updating NSS (Firefox sql): ${dir}"
        nss_add_dir "$owner" sql "$dir" "$nick" "$cas_dir"
      else
        log "    Updating NSS (Firefox dbm): ${dir}"
        nss_add_dir "$owner" dbm "$dir" "$nick" "$cas_dir"
      fi
      updated=1
    done < <(find "$base" -maxdepth 2 -type f \( -name cert9.db -o -name cert8.db \) -print0 2>/dev/null || true)
  done

  [[ "$updated" -eq 0 ]] && warn "  No NSS profile found to update for ${home}."
  return 0
}

install_all_users_nss(){
  # root modu: /root + /home/* (uid >= 1000 olan sahipler)
  local cas_dir="$1" nick="$2"
  ensure_certutil || return 0
  local d owner uid
  for d in /root /home/*; do
    [[ -d "$d" ]] || continue
    owner="$(stat -c %U "$d" 2>/dev/null || true)"
    [[ -n "$owner" ]] || continue
    uid="$(id -u "$owner" 2>/dev/null || echo -1)"
    if [[ "$d" == "/root" ]] || [[ "$uid" -ge 1000 ]]; then
      log "  NSS: ${d} (user: ${owner})"
      install_user_nss "$cas_dir" "$nick" "$d" "$owner" || true
    fi
  done
  return 0
}

install_current_user_nss(){
  local cas_dir="$1" nick="$2"
  ensure_certutil || return 0
  log "  Updating current user NSS: ${HOME}"
  install_user_nss "$cas_dir" "$nick" "${HOME}" "$(id -un)"
  return 0
}

# ---------- Java truststore ----------
java_is_system_managed(){
  # RHEL/Debian: sistem-java cacerts OS trust ile otomatik senkron olur
  local real
  real="$(readlink -f "$1" 2>/dev/null || echo "$1")"
  case "$real" in
    /etc/pki/ca-trust/extracted/java/*|/etc/pki/java/*|/etc/ssl/certs/java/*) return 0;;
  esac
  return 1
}

java_stores(){
  # Aday cacerts dosyalarını (realpath'e göre tekilleştirilmiş) listeler
  local -a raw=()
  local d r
  for d in /usr/lib/jvm/*/lib/security/cacerts  /usr/lib/jvm/*/jre/lib/security/cacerts \
           /usr/java/*/lib/security/cacerts     /usr/java/*/jre/lib/security/cacerts \
           /opt/*/lib/security/cacerts          /opt/*/jre/lib/security/cacerts; do
    [[ -e "$d" ]] && raw+=("$d")
  done
  if [[ -n "${JAVA_HOME:-}" ]]; then
    for d in "${JAVA_HOME}/lib/security/cacerts" "${JAVA_HOME}/jre/lib/security/cacerts"; do
      [[ -e "$d" ]] && raw+=("$d")
    done
  fi
  for d in "${HOME}"/.sdkman/candidates/java/*/lib/security/cacerts; do
    [[ -e "$d" ]] && raw+=("$d")
  done
  local -A seen=()
  for d in ${raw[@]+"${raw[@]}"}; do
    r="$(readlink -f "$d" 2>/dev/null || echo "$d")"
    [[ -n "${seen[$r]+x}" ]] && continue
    seen[$r]=1
    printf '%s\n' "$d"
  done
  return 0
}

java_run(){
  # kullanım: java_run <store> <komut...>  - yazma yetkisine göre çalıştırır
  local store="$1"; shift
  if [[ "$DRY_RUN" -eq 1 ]]; then echo "DRY-RUN(java)> $*"; return 0; fi
  if [[ -w "$store" ]]; then
    "$@"
  elif [[ "$USER_MODE" -eq 1 ]]; then
    warn "    no write permission (--user-mode), skipped: ${store}"
    return 1
  else
    as_root "$@"
  fi
}

java_import_dir(){
  # kullanım: java_import_dir <store> <cas_dir> <nick>
  local store="$1" cas_dir="$2" nick="$3"
  local jhome kt
  jhome="${store%/lib/security/cacerts}"; jhome="${jhome%/jre}"
  if [[ -x "${jhome}/bin/keytool" ]]; then
    kt="${jhome}/bin/keytool"
  elif have keytool; then
    kt="keytool"
  else
    warn "    keytool not found; skipped: ${store}"
    return 0
  fi
  local -a certs=( "$cas_dir"/ca-*.pem )
  [[ ${#certs[@]} -gt 0 ]] || return 0
  local i=0 c alias
  for c in "${certs[@]}"; do
    i=$((i+1))
    alias="$nick"; [[ ${#certs[@]} -gt 1 ]] && alias="${nick}-${i}"
    alias="$(printf '%s' "$alias" | tr '[:upper:]' '[:lower:]')"
    if [[ "$DRY_RUN" -eq 0 ]]; then
      # idempotent: aynı takma ad varsa yenile (sil + ekle)
      if "$kt" -list -keystore "$store" -storepass "$JAVA_STOREPASS" -alias "$alias" >/dev/null 2>&1; then
        java_run "$store" "$kt" -delete -alias "$alias" \
          -keystore "$store" -storepass "$JAVA_STOREPASS" >/dev/null 2>&1 || true
      fi
    fi
    java_run "$store" "$kt" -importcert -noprompt -trustcacerts -alias "$alias" \
      -file "$c" -keystore "$store" -storepass "$JAVA_STOREPASS" >/dev/null 2>&1 || \
      warn "    keytool import failed: ${store} (${alias}) - is the storepass correct?"
  done
  return 0
}

install_java(){
  local cas_dir="$1" nick="$2"
  local -a stores=()
  local s
  while IFS= read -r s; do [[ -n "$s" ]] && stores+=("$s"); done < <(java_stores)
  if [[ ${#stores[@]} -eq 0 ]]; then
    log "  No Java installation found; Java import skipped."
    return 0
  fi
  for s in "${stores[@]}"; do
    if java_is_system_managed "$s"; then
      log "  Java (auto-synced with OS trust, skipping): ${s}"
      continue
    fi
    if [[ "$USER_MODE" -eq 1 && ! -w "$s" ]]; then
      warn "  Java (no write permission, skipped in --user-mode): ${s}"
      continue
    fi
    log "  Updating Java truststore: ${s}"
    java_import_dir "$s" "$cas_dir" "$nick"
  done
  return 0
}

# ---------- Yerel CA otomatik tespiti ----------
auto_local_ca(){
  local -a cands=(
    "/etc/ipa/ca.crt"
    "/etc/pki/katello/certs/katello-default-ca.crt"
    "/etc/foreman-proxy/ssl/ca.pem"
    "/etc/foreman-proxy/ssl/certs/ca.pem"
    "/etc/foreman-proxy/ssl/ca/ca.pem"
    "/etc/foreman-proxy/certs/ca.pem"
  )
  local f
  for f in "${cands[@]}"; do
    [[ -f "$f" ]] && LOCAL_CA_FILES+=("$f")
  done
  return 0
}

# ---------- AD LDAPS kök CA ----------
# Microsoft AD sunucusu (DC) LDAPS portunda kök CA'yı çoğu zaman göndermez. Bu
# bölüm kök CA'yı sunucu zincirinden, --ad-ca-file dosyasından ya da sertifikadaki
# "CA Issuers" (AIA) http/https adresinden bulur. Her adayın zinciri gerçekten
# imzaladığı openssl ile denetlenir. Kök CA'nın SHA-256 parmak izi onaylanmadan
# hiçbir yere kurulmaz: bu, araya giren sahte bir sunucunun sertifikasının
# güvenilir yapılmasını önler.

# openssl verify yalnızca -CAfile ile verilen dosyaya güvensin, sistem deposunu
# kullanmasın diye seçenekler hazırlanır. -CApath boş bir dizin verilir (varsayılan
# dizin okunmaz). -no-CAstore (OpenSSL 3) ve -no_check_time (OpenSSL 1.1+) yalnızca
# destekleniyorsa eklenir. Tarih burada denetlenmez; süre ayrıca kontrol edilir.
verify_opts_init(){
  local help empty="${TMP_ROOT}/empty-capath"
  mkdir -p "$empty"
  VERIFY_ISOLATE=(-CApath "$empty")
  help="$(openssl verify -help 2>&1 || true)"
  if grep -q -e '-no-CAstore' <<<"$help"; then
    VERIFY_ISOLATE+=(-no-CAstore)
  fi
  if grep -q -e '-no_check_time' <<<"$help"; then
    VERIFY_ISOLATE+=(-no_check_time)
  fi
  return 0
}

# Parmak izini karşılaştırılabilir biçime getirir: büyük harf, ayraçsız.
# Baştaki etiket ("sha256 Fingerprint=") ve onaltılık olmayan her karakter silinir.
fp_normalize(){
  local v="${1##*=}"
  printf '%s' "$v" | tr -c -d '0-9A-Fa-f' | tr '[:lower:]' '[:upper:]'
}

# Ayraçsız parmak izini iki nokta üst üste ile yazar
fp_show(){ sed 's/../&:/g; s/:$//' <<<"$1"; }

cert_fp(){ fp_normalize "$(openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null)"; }
cert_subject(){ openssl x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^subject= *//'; }
cert_issuer(){  openssl x509 -in "$1" -noout -issuer  2>/dev/null | sed 's/^issuer= *//'; }
cert_cn(){
  openssl x509 -in "$1" -noout -subject -nameopt multiline 2>/dev/null \
    | sed -n 's/^ *commonName *= *//p' | head -n 1
}

# Metni dosya adına uygun hale getirir: küçük harf, harf/rakam dışı -> tire
name_slug(){
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9' '-' \
    | tr -s '-' | sed 's/^-//; s/-$//' | cut -c 1-60
}

# Sertifika dosyasını tek tek PEM dosyalarına ayırır. PEM, DER ya da PKCS7 (PEM
# ya da DER) kabul eder. kullanım: cert_file_to_dir <girdi> <çıktı dizini>
# Dönüş: 0 en az bir sertifika çıktı, 1 dosya sertifika değil
cert_file_to_dir(){
  local in="$1" dir="$2" pem="$2.all.pem"
  mkdir -p "$dir"
  if grep -q -- '-----BEGIN CERTIFICATE-----' "$in" 2>/dev/null; then
    cp "$in" "$pem"
  elif openssl x509 -inform DER -in "$in" -out "$pem" 2>/dev/null; then
    :
  elif openssl pkcs7 -inform DER -in "$in" -print_certs -out "$pem" 2>/dev/null; then
    :
  elif openssl pkcs7 -inform PEM -in "$in" -print_certs -out "$pem" 2>/dev/null; then
    :
  else
    return 1
  fi
  split_chain "$pem" "$dir"
  local -a got=( "$dir"/cert-*.pem )
  [[ ${#got[@]} -gt 0 ]]
}

# Sertifika kendi kendini imzalamış mı (konu = veren ve imza kendi anahtarıyla doğru)
ad_self_signed(){
  local sh ih
  sh="$(openssl x509 -in "$1" -noout -subject_hash 2>/dev/null)" || return 1
  ih="$(openssl x509 -in "$1" -noout -issuer_hash  2>/dev/null)" || return 1
  if [[ -z "$sh" || "$sh" != "$ih" ]]; then
    return 1
  fi
  openssl verify "${VERIFY_ISOLATE[@]}" -CAfile "$1" "$1" >/dev/null 2>&1
}

# $2, $1'i imzalamış mı. kullanım: ad_signed_by <sertifika> <imzalayan adayı>
ad_signed_by(){
  local ih sh
  ih="$(openssl x509 -in "$1" -noout -issuer_hash  2>/dev/null)" || return 1
  sh="$(openssl x509 -in "$2" -noout -subject_hash 2>/dev/null)" || return 1
  if [[ -z "$ih" || "$ih" != "$sh" ]]; then
    return 1
  fi
  openssl verify "${VERIFY_ISOLATE[@]}" -partial_chain -CAfile "$2" "$1" >/dev/null 2>&1
}

ad_pool_reset(){
  AD_POOL=(); AD_POOL_SRC=(); AD_POOL_FP=(); AD_PATH=(); AD_ROOT=""
  AD_LEAF=""; AD_SERVER_INTER=""
}

# Adayı havuza ekler; aynı parmak izi varsa eklemez.
# kullanım: ad_pool_add <dosya> <kaynak>. Dönüş: 0 eklendi, 1 zaten var ya da okunamadı
ad_pool_add(){
  local fp i
  fp="$(cert_fp "$1")"
  if [[ -z "$fp" ]]; then
    return 1
  fi
  for ((i = 0; i < ${#AD_POOL_FP[@]}; i++)); do
    if [[ "${AD_POOL_FP[$i]}" == "$fp" ]]; then
      return 1
    fi
  done
  AD_POOL+=("$1"); AD_POOL_SRC+=("$2"); AD_POOL_FP+=("$fp")
  return 0
}

# Havuzda $1 sıralı sertifikayı imzalayanı arar. Çıktı: havuz sırası
ad_find_issuer(){
  local idx="$1" i
  for ((i = 0; i < ${#AD_POOL[@]}; i++)); do
    if [[ "$i" -ne "$idx" ]] && ad_signed_by "${AD_POOL[$idx]}" "${AD_POOL[$i]}"; then
      printf '%s' "$i"
      return 0
    fi
  done
  return 1
}

# Sertifikadaki AIA (CA Issuers) http/https adreslerinden CA sertifikası indirir.
# ldap:// adresleri kullanılmaz. İndirme vekil sunucu (proxy) olmadan yapılır:
# bu adresler genelde iç ağdadır.
# kullanım: ad_aia_download <havuz sırası> <iş dizini>. Dönüş: 0 yeni aday eklendi
ad_aia_download(){
  local idx="$1" work="$2" url n=0 added=1 dl c
  local -a urls=()
  while IFS= read -r url; do
    if [[ -n "$url" ]]; then urls+=("$url"); fi
  done < <(openssl x509 -in "${AD_POOL[$idx]}" -noout -text 2>/dev/null \
             | sed -n 's/^ *CA Issuers - URI://p')
  if [[ ${#urls[@]} -eq 0 ]]; then
    log "    certificate has no CA Issuers (AIA) address"
    return 1
  fi
  for url in "${urls[@]}"; do
    if ! [[ "$url" =~ ^[Hh][Tt][Tt][Pp][Ss]?:// ]]; then
      log "    AIA address not used (only http/https is downloaded): ${url}"
      continue
    fi
    if [[ "$AD_DOWNLOAD" -eq 0 ]]; then
      log "    AIA address skipped because of --ad-no-download: ${url}"
      continue
    fi
    if ! have curl; then
      warn "    curl not found; could not download AIA address: ${url}"
      continue
    fi
    n=$((n + 1))
    dl="${work}/aia-${idx}-${n}.bin"
    log "    downloading: ${url}"
    if ! curl -fsS --noproxy '*' --proto '=http,https' --proto-redir '=http,https' -L \
           --max-redirs 3 --max-time "$AD_AIA_TIMEOUT_SECS" --max-filesize "$AD_AIA_MAX_BYTES" \
           -o "$dl" -- "$url" 2>"${dl}.err"; then
      warn "    download failed: ${url} ($(head -n 1 "${dl}.err" 2>/dev/null || true))"
      continue
    fi
    if ! cert_file_to_dir "$dl" "${work}/aia-${idx}-${n}"; then
      warn "    downloaded file is not a certificate: ${url}"
      continue
    fi
    for c in "${work}/aia-${idx}-${n}"/cert-*.pem; do
      if ad_pool_add "$c" aia; then
        log "    downloaded: $(cert_subject "$c")"
        added=0
      fi
    done
  done
  return "$added"
}

# Sunucu sertifikasından (havuz sırası 0) kök CA'ya giden yolu kurar.
# AD_PATH ve AD_ROOT'u doldurur. kullanım: ad_find_root <iş dizini>
ad_find_root(){
  local work="$1" cur=0 next step
  AD_PATH=(0); AD_ROOT=""
  for ((step = 1; step <= AD_MAX_CHAIN; step++)); do
    if ad_self_signed "${AD_POOL[$cur]}"; then
      AD_ROOT="$cur"
      return 0
    fi
    next=""
    if ! next="$(ad_find_issuer "$cur")"; then
      next=""
      log "  issuer not in chain: \"$(cert_issuer "${AD_POOL[$cur]}")\"; checking AIA address"
      if ad_aia_download "$cur" "$work"; then
        next="$(ad_find_issuer "$cur")" || next=""
      fi
    fi
    if [[ -z "$next" ]]; then
      err "  root CA not found: \"$(cert_issuer "${AD_POOL[$cur]}")\" was not sent by the server," \
          "not in --ad-ca-file and could not be downloaded. Ask the AD team for the root CA" \
          "(on the CA server: certutil -ca.cert root-ca.cer) and give it with --ad-ca-file."
      return 1
    fi
    AD_PATH+=("$next")
    cur="$next"
  done
  err "  chain did not reach a root CA in ${AD_MAX_CHAIN} steps."
  return 1
}

# Sistemin birleşik güven dosyası (update-ca-trust / update-ca-certificates üretir)
os_trust_bundle(){
  local f
  for f in /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem \
           /etc/pki/tls/certs/ca-bundle.crt \
           /etc/ssl/certs/ca-certificates.crt \
           /var/lib/ca-certificates/ca-bundle.pem \
           /etc/ssl/ca-bundle.pem \
           /etc/ssl/cert.pem; do
    if [[ -s "$f" ]]; then
      printf '%s\n' "$f"
      return 0
    fi
  done
  return 1
}

# Sunucu sertifikası sistemin güven dosyasıyla doğrulanıyor mu
ad_os_trusts_leaf(){
  local bundle
  local -a extra=()
  bundle="$(os_trust_bundle)" || return 1
  if [[ -s "$AD_SERVER_INTER" ]]; then
    extra=(-untrusted "$AD_SERVER_INTER")
  fi
  openssl verify "${VERIFY_ISOLATE[@]}" -CAfile "$bundle" ${extra[@]+"${extra[@]}"} \
    "$AD_LEAF" >/dev/null 2>&1
}

# Kök CA parmak izi onayı. Dönüş: 0 onaylandı, 1 onaylanmadı
ad_confirm_root(){
  local fp f ans=""
  fp="${AD_POOL_FP[$AD_ROOT]}"
  log "  root CA    : $(cert_subject "${AD_POOL[$AD_ROOT]}")"
  log "  SHA-256    : $(fp_show "$fp")"
  if [[ ${#AD_FINGERPRINTS[@]} -gt 0 ]]; then
    for f in "${AD_FINGERPRINTS[@]}"; do
      if [[ "$f" == "$fp" ]]; then
        log "  fingerprint matches the value given with --ad-fingerprint"
        return 0
      fi
    done
    err "  fingerprint does NOT match any --ad-fingerprint value; nothing installed for this DC." \
        "A server in between may be answering, or a wrong value was given."
    return 1
  fi
  for f in ${AD_CONFIRMED_FPS[@]+"${AD_CONFIRMED_FPS[@]}"}; do
    if [[ "$f" == "$fp" ]]; then
      log "  fingerprint already approved earlier in this run"
      return 0
    fi
  done
  if [[ "$ASSUME_YES" -eq 1 ]]; then
    warn "  --ad-fingerprint not given; accepted because of --yes. Compare the value above with the AD team's value."
    return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    warn "  DRY-RUN: --ad-fingerprint not given; a real run will ask for approval. Compare the value above with the AD team's value."
    return 0
  fi
  if [[ ! -t 0 ]]; then
    err "  --ad-fingerprint not given and no terminal to ask; nothing installed. Run with --ad-fingerprint."
    return 1
  fi
  printf '\nDid you compare this SHA-256 fingerprint with the value from the AD team, and is it the same?\nType "yes" to trust this root CA: ' >&2
  if ! read -r ans; then
    ans=""
  fi
  if [[ "${ans,,}" == "yes" ]]; then
    AD_CONFIRMED_FPS+=("$fp")
    log "  fingerprint approved by the user"
    return 0
  fi
  err "  fingerprint not approved (answer: \"${ans}\"); nothing installed for this DC."
  return 1
}

# openssl s_client ile sertifika ve sunucu adı doğrulaması.
# kullanım: ad_tls_check <host> <port> <güven dosyası>. Dönüş: 0 tamam, 1 sorun
ad_tls_check(){
  local host="$1" port="$2" bundle="$3" out line code text
  local -a cmd=(openssl s_client -connect "$(connect_addr "$host" "$port")" -CAfile "$bundle")
  if [[ "$host" =~ ^[0-9.]+$ || "$host" == *:* ]]; then
    cmd+=(-verify_ip "$host")
  else
    cmd+=(-servername "$host" -verify_hostname "$host")
  fi
  if have timeout; then
    cmd=(timeout "${TIMEOUT_SECS}s" "${cmd[@]}")
  fi
  out="$("${cmd[@]}" </dev/null 2>&1 || true)"
  line="$(grep -m1 'Verify return code:' <<<"$out" || true)"
  # openssl s_client, TLS kurulamasa da "Verify return code: 0" yazabilir; bu yüzden
  # sertifikanın gerçekten gelip gelmediğine de bakılır.
  if [[ -z "$line" ]] || ! grep -q -e '-----BEGIN CERTIFICATE-----' -e '^Server certificate' <<<"$out"; then
    err "  TLS check: connection failed, the server sent no certificate"
    return 1
  fi
  code="$(sed -E 's/.*Verify return code: ([0-9]+).*/\1/' <<<"$line")"
  text="$(sed -E 's/.*Verify return code: [0-9]+ \((.*)\).*/\1/' <<<"$line")"
  case "$code" in
    0)
      log "  TLS check: certificate trusted and host name matches (Verify return code: 0)"
      return 0 ;;
    62|64)
      err "  TLS check: host name does not match the certificate (${code}: ${text})." \
          "Use the full name (FQDN) written in the certificate, or ask the AD team for a certificate with this name." ;;
    10)
      err "  TLS check: server certificate expired (${code}: ${text}). Ask the AD team to renew it." ;;
    9)
      err "  TLS check: certificate not yet valid (${code}: ${text}). Check the clocks (chronyc tracking)." ;;
    2|18|19|20|21)
      err "  TLS check: this machine does not trust the CA that signed the certificate (${code}: ${text})." ;;
    *)
      err "  TLS check failed (${code}: ${text})." ;;
  esac
  return 1
}

# ldapsearch ile LDAPS üzerinden anonim kök kayıt (rootDSE) okur. Ortam
# değişkenleri ldap.conf ve ldaprc ayarlarının önüne geçer: sistemin güven dosyası
# verilir ve sertifika zorunlu tutulur. ldap.conf ayrıca ad_ldap_conf_check ile denetlenir.
# kullanım: ad_ldap_check <host> <port> <güven dosyası>. Dönüş: 0 tamam/atlandı, 1 sertifika sorunu
ad_ldap_check(){
  local host="$1" port="$2" bundle="$3" uri out rc
  local -a cmd=()
  if ! have ldapsearch; then
    log "  ldapsearch not found (openldap-clients / ldap-utils); LDAP test skipped"
    return 0
  fi
  if [[ "$host" == *:* ]]; then
    uri="ldaps://[${host}]:${port}"
  else
    uri="ldaps://${host}:${port}"
  fi
  if have timeout; then
    cmd=(timeout "${AD_LDAP_TIMEOUT_SECS}s")
  fi
  cmd+=(ldapsearch -LLL -x -o nettimeout=10 -H "$uri" -b "" -s base defaultNamingContext)
  if out="$(cd / && env -u LDAPTLS_CACERTDIR -u LDAPNOINIT \
              LDAPTLS_CACERT="$bundle" LDAPTLS_REQCERT=demand \
              "${cmd[@]}" </dev/null 2>&1)"; then
    rc=0
  else
    rc=$?
  fi
  if [[ "$rc" -eq 0 ]]; then
    log "  ldapsearch: LDAPS connection OK ($(grep -i -m1 '^defaultNamingContext:' <<<"$out" || printf 'rootDSE read'))"
    return 0
  fi
  if grep -q -i -e 'certificate verify failed' -e 'unable to get local issuer' \
                -e 'self.signed' -e 'hostname' <<<"$out"; then
    err "  ldapsearch: certificate could not be verified: $(tr '\n' ' ' <<<"$out")"
    return 1
  fi
  if [[ "$rc" -eq 124 ]]; then
    warn "  ldapsearch: no answer in ${AD_LDAP_TIMEOUT_SECS} seconds (TLS was verified; LDAP did not answer)"
    return 0
  fi
  warn "  ldapsearch failed (exit code ${rc}) without a certificate error: $(tr '\n' ' ' <<<"$out")"
  return 0
}

# ldap.conf içinde sistemin güven dosyası yerine başka dosya kullanan ya da
# sertifika denetimini kapatan ayar var mı. Bir çalışmada bir kez yapılır.
ad_ldap_conf_check(){
  local bundle="$1" f key val real_b real_v
  if [[ "$AD_CONF_CHECKED" -eq 1 ]]; then
    return 0
  fi
  AD_CONF_CHECKED=1
  real_b="$(readlink -f "$bundle" 2>/dev/null || printf '%s' "$bundle")"
  for f in /etc/openldap/ldap.conf /etc/ldap/ldap.conf; do
    if [[ ! -r "$f" ]]; then
      continue
    fi
    while read -r key val _; do
      case "${key^^}" in
        TLS_REQCERT)
          case "${val,,}" in
            never|allow|try)
              warn "  ${f}: TLS_REQCERT ${val} - LDAP programs do not reject a wrong certificate. Recommended: TLS_REQCERT demand" ;;
            *)
              log "  ${f}: TLS_REQCERT ${val}" ;;
          esac ;;
        TLS_CACERT)
          real_v="$(readlink -f "$val" 2>/dev/null || printf '%s' "$val")"
          if [[ "$real_v" == "$real_b" ]]; then
            log "  ${f}: TLS_CACERT points to the system trust file (OK)"
          else
            warn "  ${f}: TLS_CACERT ${val} - LDAP programs use this file instead of the system trust file;" \
                 "the AD root CA is not in it. Recommended: TLS_CACERT ${bundle}"
          fi ;;
        TLS_CACERTDIR)
          log "  ${f}: TLS_CACERTDIR ${val} (CA files in this directory are also used)" ;;
      esac
    done < <(grep -E -i '^[[:space:]]*TLS_(CACERT|CACERTDIR|REQCERT)[[:space:]]' "$f" || true)
  done
  return 0
}

# Kurulumdan sonra DC'ye TLS ve ldapsearch ile bağlanır. Dönüş: 0 tamam, 1 sorun
ad_post_checks(){
  local host="$1" port="$2" bundle rc=0
  if ! bundle="$(os_trust_bundle)"; then
    warn "  system trust file not found; final check skipped"
    return 0
  fi
  log "  final check with the system trust file: ${bundle}"
  if ! ad_tls_check "$host" "$port" "$bundle"; then
    rc=1
  fi
  if ! ad_ldap_check "$host" "$port" "$bundle"; then
    rc=1
  fi
  ad_ldap_conf_check "$bundle"
  return "$rc"
}

# --ad-ca-file dosyalarını bir kez okur, tek tek PEM'lere ayırır (AD_CA_CERTS)
ad_load_ca_files(){
  local f n=0 c
  for f in ${AD_CA_FILES[@]+"${AD_CA_FILES[@]}"}; do
    n=$((n + 1))
    # Kurulan dosyayı herkes okuyabilir: özel anahtar oraya gitmemeli
    if grep -q -E -- '-----BEGIN [A-Z ]*PRIVATE KEY-----' "$f" 2>/dev/null; then
      die "--ad-ca-file contains a PRIVATE KEY; nothing done. Ask the AD team for the root CA certificate only: $f"
    fi
    if ! cert_file_to_dir "$f" "${TMP_ROOT}/adca-${n}"; then
      die "--ad-ca-file is not a PEM, DER or PKCS7 certificate: $f"
    fi
    for c in "${TMP_ROOT}/adca-${n}"/cert-*.pem; do
      if ! openssl x509 -in "$c" -noout 2>/dev/null; then
        die "--ad-ca-file contains a broken certificate: $f"
      fi
      AD_CA_CERTS+=("$c")
    done
    log "--ad-ca-file: $(find "${TMP_ROOT}/adca-${n}" -name 'cert-*.pem' | wc -l) certificate(s) read from ${f}"
  done
  return 0
}

# --ad-fingerprint değerlerini düzeltir ve denetler
ad_check_fingerprints(){
  local -a fixed=()
  local v
  for v in ${AD_FINGERPRINTS[@]+"${AD_FINGERPRINTS[@]}"}; do
    v="$(fp_normalize "$v")"
    if [[ "$v" =~ ^[0-9A-F]{40}$ ]]; then
      die "--ad-fingerprint has 40 characters: this is SHA-1 (Windows Thumbprint). SHA-256 (64 hex characters) is needed. On Windows: certutil -dump root-ca.cer, \"Cert Hash(sha256)\" line."
    fi
    if ! [[ "$v" =~ ^[0-9A-F]{64}$ ]]; then
      die "--ad-fingerprint must be SHA-256 (64 hex characters; the given value has ${#v})."
    fi
    fixed+=("$v")
  done
  AD_FINGERPRINTS=(${fixed[@]+"${fixed[@]}"})
  return 0
}

# ---------- Profil / servis yardımcıları ----------
default_port_for_service(){
  case "$1" in
    registry) echo "5000" ;;
    *)        echo "443"  ;;
  esac
}

normalize_service_name(){
  case "$1" in
    ipa)     echo "freeipa"   ;;
    katello) echo "satellite" ;;
    gitrepo) echo "git"       ;;
    *)       echo "$1"        ;;
  esac
}

add_target_with_default_port(){
  local svc="$1" hostport="$2"
  svc="$(normalize_service_name "$svc")"
  [[ -z "$hostport" ]] && return 0
  if [[ "$hostport" == *:* ]]; then
    TARGETS+=("$hostport")
  else
    TARGETS+=("${hostport}:$(default_port_for_service "$svc")")
  fi
  return 0
}

expand_profiles(){
  local kv svc hp p
  for kv in ${SVC_KV[@]+"${SVC_KV[@]}"}; do
    svc="${kv%%=*}"
    hp="${kv#*=}"
    add_target_with_default_port "$svc" "$hp"
  done

  if [[ ${#PROFILES[@]} -gt 0 && -z "$BASE_DOMAIN" ]]; then
    die "--base-domain is required for --profile."
  fi
  [[ -n "$BASE_DOMAIN" ]] || return 0

  # 'all' açılımı
  local -a plist=()
  local has_all=0
  for p in ${PROFILES[@]+"${PROFILES[@]}"}; do
    p="$(normalize_service_name "$p")"
    [[ "$p" == "all" ]] && has_all=1 || plist+=("$p")
  done
  [[ "$has_all" -eq 1 ]] && plist=(freeipa satellite foreman git registry)

  for p in ${plist[@]+"${plist[@]}"}; do
    case "$p" in
      freeipa|satellite|foreman|git|registry)
        add_target_with_default_port "$p" "${p}.${BASE_DOMAIN}" ;;
      *)
        warn "Unknown profile skipped: ${p} (valid: freeipa,satellite,foreman,git,registry,all)" ;;
    esac
  done
  return 0
}

# ---------- Argüman ayrıştırma ----------
[[ $# -gt 0 ]] || { usage; exit 1; }

req_val(){ [[ $# -ge 2 && -n "${2:-}" ]] || die "Value required for ${1}."; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)           req_val "$1" "${2:-}"; TARGETS+=("$2"); shift 2;;
    --target=*)         TARGETS+=("${1#*=}"); shift;;
    --from-file)
      req_val "$1" "${2:-}"
      [[ -f "$2" ]] || die "File not found: $2"
      while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"           # CRLF temizliği
        line="${line%%#*}"             # yorum
        read -r tok _rest <<< "$line" || true
        [[ -z "${tok:-}" ]] && continue
        [[ -n "${_rest:-}" ]] && warn "--from-file: extra field ignored: ${_rest}"
        TARGETS+=("$tok")
      done < "$2"
      shift 2;;
    --profile)          req_val "$1" "${2:-}"; IFS=',' read -ra _p <<< "$2"; PROFILES+=("${_p[@]}"); shift 2;;
    --profile=*)        IFS=',' read -ra _p <<< "${1#*=}"; PROFILES+=("${_p[@]}"); shift;;
    --base-domain)      req_val "$1" "${2:-}"; BASE_DOMAIN="$2"; shift 2;;
    --base-domain=*)    BASE_DOMAIN="${1#*=}"; shift;;
    --svc)
      req_val "$1" "${2:-}"
      [[ "$2" == *=* ]] || die "--svc format: name=host[:port] (given: $2)"
      SVC_KV+=("$2"); shift 2;;
    --svc=*)
      _v="${1#*=}"
      [[ "$_v" == *=* ]] || die "--svc format: name=host[:port] (given: $_v)"
      SVC_KV+=("$_v"); shift;;
    --out)              req_val "$1" "${2:-}"; OUT_DIR="$2"; shift 2;;
    --out=*)            OUT_DIR="${1#*=}"; shift;;
    --user-mode)        USER_MODE=1; INSTALL_NSS=1; shift;;
    --no-install)       INSTALL_SYSTEM=0; INSTALL_CONTAINERS=0; INSTALL_NSS=0; INSTALL_JAVA=0; shift;;
    --install-system)   INSTALL_SYSTEM=1; shift;;
    --no-install-system)     INSTALL_SYSTEM=0; shift;;
    --install-containers)    INSTALL_CONTAINERS=1; shift;;
    --no-install-containers) INSTALL_CONTAINERS=0; shift;;
    --install-nss)      INSTALL_NSS=1; shift;;
    --install-java)     INSTALL_JAVA=1; shift;;
    --no-install-java)  INSTALL_JAVA=0; shift;;
    --java-storepass)   req_val "$1" "${2:-}"; JAVA_STOREPASS="$2"; shift 2;;
    --java-storepass=*) JAVA_STOREPASS="${1#*=}"; shift;;
    --add-local-ca)     req_val "$1" "${2:-}"; [[ -f "$2" ]] || die "CA file not found: $2"; LOCAL_CA_FILES+=("$2"); shift 2;;
    --add-local-ca=*)   _f="${1#*=}"; [[ -f "$_f" ]] || die "CA file not found: $_f"; LOCAL_CA_FILES+=("$_f"); shift;;
    --auto-local-ca)    AUTO_LOCAL_CA=1; shift;;
    --ad-ldaps)         req_val "$1" "${2:-}"; AD_TARGETS+=("$2"); shift 2;;
    --ad-ldaps=*)       AD_TARGETS+=("${1#*=}"); shift;;
    --ad-ca-file)
      req_val "$1" "${2:-}"
      [[ -f "$2" && -r "$2" ]] || die "--ad-ca-file not found or not readable: $2"
      AD_CA_FILES+=("$2"); shift 2;;
    --ad-ca-file=*)
      _f="${1#*=}"
      [[ -f "$_f" && -r "$_f" ]] || die "--ad-ca-file not found or not readable: $_f"
      AD_CA_FILES+=("$_f"); shift;;
    --ad-fingerprint)   req_val "$1" "${2:-}"; AD_FINGERPRINTS+=("$2"); shift 2;;
    --ad-fingerprint=*) AD_FINGERPRINTS+=("${1#*=}"); shift;;
    --ad-no-download)   AD_DOWNLOAD=0; shift;;
    --yes)              ASSUME_YES=1; shift;;
    --timeout)
      req_val "$1" "${2:-}"
      [[ "$2" =~ ^[0-9]+$ ]] || die "--timeout must be numeric: $2"
      TIMEOUT_SECS="$2"; shift 2;;
    --timeout=*)
      _t="${1#*=}"
      [[ "$_t" =~ ^[0-9]+$ ]] || die "--timeout must be numeric: $_t"
      TIMEOUT_SECS="$_t"; shift;;
    --dry-run)          DRY_RUN=1; shift;;
    --force)            FORCE=1; shift;;
    --all)              INSTALL_SYSTEM=1; INSTALL_CONTAINERS=1; INSTALL_NSS=1; INSTALL_JAVA=1; shift;;
    --version)          echo "ssl-trust-unified ${VERSION} (${RELEASE_DATE})"; exit 0;;
    -h|--help)          usage; exit 0;;
    *)                  die "Unknown parameter: $1 (help: --help)";;
  esac
done

# ---------- Ön kontroller ve normalizasyon ----------
need openssl
need awk

# user-mode: root alanı kurulumları her koşulda kapalı
if [[ "$USER_MODE" -eq 1 ]]; then
  INSTALL_SYSTEM=0
  INSTALL_CONTAINERS=0
fi

[[ "$AUTO_LOCAL_CA" -eq 1 ]] && auto_local_ca
expand_profiles

if [[ ${#TARGETS[@]} -eq 0 && ${#LOCAL_CA_FILES[@]} -eq 0 && ${#AD_TARGETS[@]} -eq 0 ]]; then
  die "At least one --target, --ad-ldaps or --add-local-ca/--auto-local-ca is required."
fi

# AD seçenekleri yalnızca --ad-ldaps ile anlamlıdır
if [[ ${#AD_TARGETS[@]} -eq 0 ]]; then
  if [[ ${#AD_CA_FILES[@]} -gt 0 || ${#AD_FINGERPRINTS[@]} -gt 0 || \
        "$AD_DOWNLOAD" -eq 0 || "$ASSUME_YES" -eq 1 ]]; then
    die "--ad-ca-file, --ad-fingerprint, --ad-no-download and --yes are used only with --ad-ldaps."
  fi
else
  ad_check_fingerprints
  verify_opts_init
  ad_load_ca_files
fi

# root değil + user-mode değil + kurulum isteniyor -> sudo şart
if [[ "$IS_ROOT" -eq 0 && "$USER_MODE" -eq 0 && "$DRY_RUN" -eq 0 ]]; then
  if [[ "$INSTALL_SYSTEM" -eq 1 || "$INSTALL_CONTAINERS" -eq 1 || \
        "$INSTALL_NSS" -eq 1    || "$INSTALL_JAVA" -eq 1 ]]; then
    have sudo || die "You are not root and sudo is not available. Either run as root or use --user-mode."
  fi
fi

# Çıkış dizini: dry-run'da geçici alanda (kalıcı iz bırakma)
if [[ "$DRY_RUN" -eq 1 ]]; then
  EFFECTIVE_OUT="${TMP_ROOT}/out"
  log "DRY-RUN: no permanent changes will be made; files will be analyzed in a temporary directory."
else
  EFFECTIVE_OUT="$OUT_DIR"
fi
mkdir -p "$EFFECTIVE_OUT" || die "Failed to create output directory: ${EFFECTIVE_OUT}"

if [[ "$USER_MODE" -eq 1 ]]; then
  log "*** USER MODE - sudo NOT required ***"
  log "    Only browser NSS DBs under ${HOME} and user Java installations will be updated."
  ensure_certutil || true
fi

log "Version : ${VERSION} (${RELEASE_DATE})"
log "OUT_DIR : ${EFFECTIVE_OUT}"
log "SYSTEM: ${INSTALL_SYSTEM} | CONTAINERS: ${INSTALL_CONTAINERS} | NSS: ${INSTALL_NSS} | JAVA: ${INSTALL_JAVA} | USER_MODE: ${USER_MODE} | DRY: ${DRY_RUN} | FORCE: ${FORCE}"

# ---------- Hedef işleme ----------
process_target(){
  local target="$1"
  if ! parse_target "$target"; then
    FAILED+=("$target")
    return 0
  fi
  local host="$HOST" port="$PORT"
  local key tdir chain cabundle cas_dir nick
  key="$host"; [[ "$port" != "443" ]] && key="${host}:${port}"
  tdir="${EFFECTIVE_OUT}/$(sanitize_key "$key")"
  mkdir -p "$tdir"
  chain="${tdir}/chain.pem"
  cabundle="${tdir}/ca-bundle.pem"
  cas_dir="${tdir}/cas"
  nick="CA-${host}-${port}"

  log "Target: ${host}:${port}"
  log "  fetching certificate chain..."
  if ! fetch_chain "$host" "$port" "$chain"; then
    warn "  failed to fetch chain (${host}:${port}) - skipped"
    FAILED+=("$target")
    return 0
  fi

  log "  building ca-bundle"
  if ! build_ca_bundle "$chain" "$cabundle" "$cas_dir"; then
    warn "  failed to build ca-bundle (${host}:${port}) - skipped"
    FAILED+=("$target")
    return 0
  fi
  cp "$cabundle" "${tdir}/ca-bundle.crt"
  openssl x509 -in "$cabundle" -outform der -out "${tdir}/ca-bundle.der" 2>/dev/null || true
  openssl crl2pkcs7 -nocrl -certfile "$chain" -out "${tdir}/chain.p7b" 2>/dev/null || true
  local c
  for c in "$cas_dir"/ca-*.pem; do collect_ca "$c"; done

  if [[ "$INSTALL_SYSTEM" -eq 1 ]]; then
    log "  installing OS trust"
    install_system_trust "$cabundle" "$(sanitize_key "$key")"
  fi
  if [[ "$INSTALL_CONTAINERS" -eq 1 ]]; then
    log "  installing Podman/Docker certs.d"
    install_containers "$cabundle" "$host" "$port"
  fi
  if [[ "$INSTALL_NSS" -eq 1 ]]; then
    if [[ "$USER_MODE" -eq 1 ]]; then
      install_current_user_nss "$cas_dir" "$nick"
    else
      log "  NSS import (all users)"
      install_all_users_nss "$cas_dir" "$nick"
    fi
  fi
  if [[ "$INSTALL_JAVA" -eq 1 ]]; then
    install_java "$cas_dir" "$nick"
  fi
  OK_TARGETS+=("$target")
  log "  done: ${host}:${port}"
  return 0
}

# ---------- Yerel CA işleme ----------
process_local_ca(){
  local f="$1" base name tdir cas_dir tmp i c
  [[ -f "$f" ]] || { warn "Local CA not found: $f"; FAILED+=("$f"); return 0; }
  base="$(basename "$f")"; name="local_${base%.*}"
  tdir="${EFFECTIVE_OUT}/$(sanitize_key "$name")"
  cas_dir="${tdir}/cas"
  mkdir -p "$tdir" "$cas_dir"
  rm -f "$cas_dir"/ca-*.pem

  log "Local CA: ${f}"
  cp "$f" "${tdir}/ca-bundle.pem"
  tmp="${TMP_ROOT}/local-$$-${RANDOM}"
  mkdir -p "$tmp"
  split_chain "$f" "$tmp"
  i=0
  for c in "$tmp"/cert-*.pem; do
    i=$((i+1))
    cp "$c" "$(printf '%s/ca-%02d.pem' "$cas_dir" "$i")"
    log_cert_line "$c"
    collect_ca "$c"
  done
  if [[ "$i" -eq 0 ]]; then
    warn "  no PEM certificate found: ${f} - skipped"
    FAILED+=("$f")
    return 0
  fi
  cp "${tdir}/ca-bundle.pem" "${tdir}/ca-bundle.crt"
  openssl x509 -in "${tdir}/ca-bundle.pem" -outform der -out "${tdir}/ca-bundle.der" 2>/dev/null || true

  if [[ "$INSTALL_SYSTEM" -eq 1 ]]; then
    log "  installing OS trust (local CA)"
    install_system_trust "${tdir}/ca-bundle.pem" "$(sanitize_key "$name")"
  fi
  if [[ "$INSTALL_NSS" -eq 1 ]]; then
    if [[ "$USER_MODE" -eq 1 ]]; then
      install_current_user_nss "$cas_dir" "CA-${name}"
    else
      log "  NSS import (all users)"
      install_all_users_nss "$cas_dir" "CA-${name}"
    fi
  fi
  if [[ "$INSTALL_JAVA" -eq 1 ]]; then
    install_java "$cas_dir" "CA-${name}"
  fi
  OK_TARGETS+=("$f")
  return 0
}

# ---------- AD LDAPS işleme ----------
# Bir DC için: zinciri al, kök CA'yı bul, parmak izini onaylat, dosyaları üret,
# OS trust / NSS / Java'ya kur, son kontrolü yap.
process_ad_ldaps(){
  local target="$1"
  if ! parse_target "$target" "$AD_LDAPS_DEFAULT_PORT"; then
    FAILED+=("$target")
    return 0
  fi
  local host="$HOST" port="$PORT"
  local key tdir work chain cas_dir bundle slug name nick one c i n=0 already=0
  local -a scerts=()
  key="$(connect_addr "$host" "$port")"
  tdir="${EFFECTIVE_OUT}/ad-ldaps_$(sanitize_key "$key")"
  work="${TMP_ROOT}/ad-$(sanitize_key "$key")-${RANDOM}"
  mkdir -p "$tdir" "$work"
  chain="${tdir}/chain.pem"
  cas_dir="${tdir}/cas"
  bundle="${tdir}/ca-bundle.pem"

  log "AD LDAPS: ${key}"
  if [[ "$host" =~ ^[0-9.]+$ || "$host" == *:* ]]; then
    warn "  DC is given as an IP address; the host name check fails unless the certificate contains this IP. Use the full name (FQDN)."
  elif [[ "$host" != *.* ]]; then
    warn "  DC is given as a short name; use the full name (FQDN) written in the certificate."
  fi

  log "  fetching certificate chain..."
  if ! fetch_chain "$host" "$port" "$chain"; then
    warn "  failed to fetch chain (${key}): name not resolved, port closed, or LDAPS not enabled on this DC - skipped"
    FAILED+=("$target")
    return 0
  fi
  split_chain "$chain" "${work}/server"
  scerts=( "${work}/server"/cert-*.pem )
  if [[ ${#scerts[@]} -eq 0 ]] || ! openssl x509 -in "${scerts[0]}" -noout 2>/dev/null; then
    warn "  the server certificate could not be read - skipped"
    FAILED+=("$target")
    return 0
  fi

  # Aday havuzu: önce sunucunun gönderdikleri (ilk sertifika sunucunun kendisi)
  ad_pool_reset
  AD_LEAF="${scerts[0]}"
  AD_SERVER_INTER="${work}/server-inter.pem"
  : > "$AD_SERVER_INTER"
  for ((i = 0; i < ${#scerts[@]}; i++)); do
    c="${scerts[$i]}"
    log_cert_line "$c"
    ad_pool_add "$c" server || true
    if [[ "$i" -gt 0 ]]; then
      cat "$c" >> "$AD_SERVER_INTER"
    fi
  done
  log "  server sent ${#scerts[@]} certificate(s)"
  for c in ${AD_CA_CERTS[@]+"${AD_CA_CERTS[@]}"}; do
    ad_pool_add "$c" file || true
  done

  if ad_os_trusts_leaf; then
    already=1
    log "  the system trust store already trusts this DC certificate"
  fi

  log "  searching root CA"
  if ! ad_find_root "$work"; then
    if [[ "$already" -eq 1 ]]; then
      warn "  root CA could not be obtained; system trust is already OK, but NSS/Java could not be updated for this DC. Give the root CA with --ad-ca-file."
      if [[ "$DRY_RUN" -eq 0 ]] && ! ad_post_checks "$host" "$port"; then
        FAILED+=("$target")
        return 0
      fi
      OK_TARGETS+=("$target")
      return 0
    fi
    FAILED+=("$target")
    return 0
  fi

  for i in "${AD_PATH[@]}"; do
    case "${AD_POOL_SRC[$i]}" in
      server) c="sent by server" ;;
      file)   c="--ad-ca-file" ;;
      aia)    c="downloaded from AIA" ;;
      *)      c="${AD_POOL_SRC[$i]}" ;;
    esac
    if [[ "$i" -eq 0 ]]; then
      log "  chain: server certificate: $(cert_subject "${AD_POOL[$i]}")"
    elif [[ "$i" -eq "$AD_ROOT" ]]; then
      log "  chain: root CA (${c}): $(cert_subject "${AD_POOL[$i]}")"
    else
      log "  chain: intermediate CA (${c}): $(cert_subject "${AD_POOL[$i]}")"
    fi
  done
  if [[ "$AD_ROOT" -eq 0 ]]; then
    warn "  the server certificate is self-signed (no CA). The certificate itself will be trusted; run this again every time it is renewed on the DC."
  elif ! is_ca "${AD_POOL[$AD_ROOT]}"; then
    warn "  the root certificate has no CA:TRUE mark. Check with the AD team."
  fi
  if [[ "${AD_POOL_SRC[$AD_ROOT]}" != "server" ]]; then
    log_cert_line "${AD_POOL[$AD_ROOT]}"
  fi
  if ! openssl x509 -in "${AD_POOL[$AD_ROOT]}" -noout -checkend 0 >/dev/null 2>&1; then
    err "  the root CA has expired; not installed. Tell the AD team."
    FAILED+=("$target")
    return 0
  fi

  if ! ad_confirm_root; then
    FAILED+=("$target")
    return 0
  fi

  # Kurulacak içerik: sunucunun göndermediği ara CA'lar + kök CA (sona).
  # İstemciler eksik ara CA'yı kendileri indirmez; bu yüzden onlar da eklenir.
  mkdir -p "$cas_dir"
  rm -f "$cas_dir"/ca-*.pem
  : > "$bundle"
  for i in "${AD_PATH[@]}"; do
    if [[ "$i" -ne 0 && "$i" -ne "$AD_ROOT" && "${AD_POOL_SRC[$i]}" != "server" ]]; then
      warn "  the server does not send the intermediate CA; it is added too: $(cert_subject "${AD_POOL[$i]}"). Ask the AD team to make the DC send the full chain."
      n=$((n + 1))
      openssl x509 -in "${AD_POOL[$i]}" -out "$(printf '%s/ca-%02d.pem' "$cas_dir" "$n")"
    fi
  done
  n=$((n + 1))
  openssl x509 -in "${AD_POOL[$AD_ROOT]}" -out "$(printf '%s/ca-%02d.pem' "$cas_dir" "$n")"
  for c in "$cas_dir"/ca-*.pem; do
    cat "$c" >> "$bundle"
    collect_ca "$c"
  done
  cp "$bundle" "${tdir}/ca-bundle.crt"
  openssl x509 -in "${AD_POOL[$AD_ROOT]}" -outform der -out "${tdir}/ca-bundle.der" 2>/dev/null || true
  openssl crl2pkcs7 -nocrl -certfile "$chain" -out "${tdir}/chain.p7b" 2>/dev/null || true

  # Her CA ayrı kurulur. Ad: ad-ldaps_<CN>_<parmak izinin ilk 8 karakteri>.
  # Böylece aynı kök CA'yı kullanan bütün DC'ler aynı dosyayı paylaşır (tek kurulum),
  # eksik ara CA ayrı dosyaya gider, AD'de yenilenen kök CA (aynı CN, yeni anahtar)
  # eskisinin üzerine yazılmaz, yanına eklenir.
  if [[ "$INSTALL_SYSTEM" -eq 1 && "$already" -eq 1 && "$FORCE" -eq 0 ]]; then
    log "  OS trust: already trusted, skipped (use --force to install anyway)"
  fi
  for c in "$cas_dir"/ca-*.pem; do
    slug="$(name_slug "$(cert_cn "$c")")"
    name="ad-ldaps_${slug:-ca}_$(cert_fp "$c" | cut -c 1-8 | tr '[:upper:]' '[:lower:]')"
    nick="CA-${name}"
    one="${work}/one-${name}"
    mkdir -p "$one"
    cp "$c" "${one}/ca-01.pem"
    log "  CA: $(cert_subject "$c") -> ${name}"
    if [[ "$INSTALL_SYSTEM" -eq 1 ]] && [[ "$already" -eq 0 || "$FORCE" -eq 1 ]]; then
      log "  installing OS trust"
      install_system_trust "$c" "$name"
    fi
    if [[ "$INSTALL_NSS" -eq 1 ]]; then
      if [[ "$USER_MODE" -eq 1 ]]; then
        install_current_user_nss "$one" "$nick"
      else
        log "  NSS import (all users)"
        install_all_users_nss "$one" "$nick"
      fi
    fi
    if [[ "$INSTALL_JAVA" -eq 1 ]]; then
      install_java "$one" "$nick"
    fi
  done

  # Son kontrol: yalnızca gerçek çalışmada ve sistem güveni bu DC için ayarlıysa
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "  DRY-RUN: final TLS/ldapsearch check skipped"
  elif [[ "$already" -eq 1 ]] || [[ "$INSTALL_SYSTEM" -eq 1 && "$USER_MODE" -eq 0 ]]; then
    if [[ "$already" -eq 0 ]] && ! ad_os_trusts_leaf; then
      err "  installed, but the DC certificate is still not verified by the system trust store."
      FAILED+=("$target")
      return 0
    fi
    if ! ad_post_checks "$host" "$port"; then
      FAILED+=("$target")
      return 0
    fi
  else
    log "  system trust not changed (--user-mode / --no-install-system); final TLS/ldapsearch check skipped"
  fi

  OK_TARGETS+=("$target")
  log "  done: ${key}"
  return 0
}

# ---------- Tekilleştirme ----------
dedup_list(){
  # stdin: satırlar -> stdout: sıra korunarak benzersiz satırlar
  awk '!seen[$0]++'
}

dedup_targets(){
  local -a uniq=()
  local t
  while IFS= read -r t; do
    if [[ -n "$t" ]]; then uniq+=("$t"); fi
  done < <(printf '%s\n' ${TARGETS[@]+"${TARGETS[@]}"} | dedup_list)
  TARGETS=(${uniq[@]+"${uniq[@]}"})
}

dedup_local_cas(){
  local -a uniq=()
  local f
  while IFS= read -r f; do
    if [[ -n "$f" ]]; then uniq+=("$f"); fi
  done < <(printf '%s\n' ${LOCAL_CA_FILES[@]+"${LOCAL_CA_FILES[@]}"} | dedup_list)
  LOCAL_CA_FILES=(${uniq[@]+"${uniq[@]}"})
}

dedup_ad_targets(){
  local -a uniq=()
  local t
  while IFS= read -r t; do
    if [[ -n "$t" ]]; then uniq+=("$t"); fi
  done < <(printf '%s\n' ${AD_TARGETS[@]+"${AD_TARGETS[@]}"} | dedup_list)
  AD_TARGETS=(${uniq[@]+"${uniq[@]}"})
}

# ---------- Son çıktılar ----------
write_env_hints(){
  local bundle="$1" out="${EFFECTIVE_OUT}/env-hints.sh"
  cat > "$out" <<EOF
# Generated by ssl-trust-unified ${VERSION} - $(date +'%F %T')
# Environment variable suggestions for terminal/CLI tools (source at your own discretion):
#
#   source "${out}"
#
# NODE_EXTRA_CA_CERTS  : EXTRA CA for Node.js (added on top of system CAs - safe)
export NODE_EXTRA_CA_CERTS="${bundle}"
#
# The following REPLACE the system CA stores; enable only if really needed:
# export GIT_SSL_CAINFO="${bundle}"        # git
# export CURL_CA_BUNDLE="${bundle}"        # curl
# export REQUESTS_CA_BUNDLE="${bundle}"    # python-requests
# export SSL_CERT_FILE="${bundle}"         # many openssl-based tools
EOF
  log "Environment hints: ${out}"
}

finalize_outputs(){
  local -a fps=( "${ALLCA_DIR}"/*.pem )
  [[ ${#fps[@]} -gt 0 ]] || return 0
  local out="${EFFECTIVE_OUT}/all-ca-bundle.pem"
  cat "${fps[@]}" > "$out"
  log "Combined CA bundle: ${out} (${#fps[@]} unique certificates)"
  [[ "$USER_MODE" -eq 1 ]] && write_env_hints "$out"
  return 0
}

# ---------- Ana akış ----------
dedup_targets
dedup_local_cas
dedup_ad_targets
if [[ ${#AD_TARGETS[@]} -gt 0 ]]; then
  log "AD LDAPS: ${#AD_TARGETS[@]} DC(s) | --ad-ca-file: ${#AD_CA_FILES[@]} | --ad-fingerprint: ${#AD_FINGERPRINTS[@]} | AIA download: ${AD_DOWNLOAD}"
fi

for t in ${TARGETS[@]+"${TARGETS[@]}"};        do process_target  "$t"; done
for t in ${AD_TARGETS[@]+"${AD_TARGETS[@]}"};  do process_ad_ldaps "$t"; done
for f in ${LOCAL_CA_FILES[@]+"${LOCAL_CA_FILES[@]}"}; do process_local_ca "$f"; done

finalize_outputs

# ---------- Özet ve çıkış kodu ----------
log "----------------------------------------------------------------------"
log "DONE. Succeeded: ${#OK_TARGETS[@]}  Failed: ${#FAILED[@]}  Output: ${EFFECTIVE_OUT}"
if [[ "$DRY_RUN" -eq 1 ]]; then
  log "DRY-RUN: no permanent changes were made."
fi
if [[ ${#FAILED[@]} -gt 0 ]]; then
  warn "Failed target(s): ${FAILED[*]}"
  exit 2
fi
exit 0
