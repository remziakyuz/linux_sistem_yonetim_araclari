#!/usr/bin/env bash
#
# idrac-legacy-1.4.sh
# Surum: 1.4 | Guncelleme: 2026-12-25 | remzi@akyuz.tech
# Remzi AKYUZ tarafindan tasarlanmistir
# Yerine gectigi scriptler: idrac-legacy, idrac-javaws/run-jnlp
#
# Eski yonetim kartlarina (iDRAC6/7, iLO2/3, eski IPMI web
#                arayuzleri) modern Linux'tan erisim araci.
#
# Modern tarayicilar ve OpenSSL 3.x TLS 1.0'i tamamen kaldirdi. Bu arac
# eski OpenSSL 1.1.1 ve Java 8 iceren tek bir konteyner imaji kurar, uzerinden
# hem web arayuzunu hem de Java sanal konsolunu calistirir.
#
# Tasinabilir: tek dosya, harici bagimlilik yok. Sadece podman veya docker ister.
# Imaj ilk kullanimda otomatik olarak insa edilir.
#
#   ./idrac-legacy-1.4.sh web 192.0.2.10        # web arayuzu icin TLS koprusu ac
#   ./idrac-legacy-1.4.sh jnlp viewer.jnlp      # sanal konsolu calistir
#   ./idrac-legacy-1.4.sh status                # calisan koprular
#   ./idrac-legacy-1.4.sh stop                  # koprulari kapat
#
set -euo pipefail

VERSION=1.4
IMAGE="${IDRAC_LEGACY_IMAGE:-localhost/idrac-legacy:1}"
BASE_IMAGE="${IDRAC_LEGACY_BASE:-docker.io/library/ubuntu:20.04}"
NAME_PREFIX=idrac-legacy

kullanim() { printf '\033[31mHATA:\033[0m %s\n' "$*" >&2; exit 2; }
die()  { printf '\033[31mHATA:\033[0m %s\n' "$*" >&2; exit 1; }
info() { printf '\033[36m::\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[33mUYARI:\033[0m %s\n' "$*" >&2; }

# ---------------------------------------------------------------- konteyner motoru
detect_engine() {
    if [ -n "${IDRAC_LEGACY_ENGINE:-}" ]; then
        command -v "$IDRAC_LEGACY_ENGINE" >/dev/null || die "$IDRAC_LEGACY_ENGINE bulunamadi"
        echo "$IDRAC_LEGACY_ENGINE"; return
    fi
    command -v podman >/dev/null 2>&1 && { echo podman; return; }
    command -v docker >/dev/null 2>&1 && { echo docker; return; }
    die "podman veya docker gerekli. Kurulum: sudo dnf install podman / sudo apt install podman"
}
ENG=""
case "${1:-}" in ""|-h|--help|help|-V|--version) ;; *) ENG=$(detect_engine) ;; esac

# SELinux etiketleme podman'de sorun cikarabiliyor, docker'da bu secenek yok
SEC_OPTS=()
if [ "$ENG" = podman ]; then SEC_OPTS=(--security-opt label=disable); fi

# ---------------------------------------------------------------- imaj insasi
image_exists() { "$ENG" image exists "$IMAGE" 2>/dev/null || "$ENG" image inspect "$IMAGE" >/dev/null 2>&1; }

build_image() {  # [ek insa secenekleri]
    info "Imaj insa ediliyor: $IMAGE (ilk seferde birkac dakika surer)"
    local ctx; ctx=$(mktemp -d)

    cat > "$ctx/Containerfile" <<'CONTAINERFILE'
FROM docker.io/library/ubuntu:20.04
ENV DEBIAN_FRONTEND=noninteractive

# openssl 1.1.1 -> TLS 1.0 destegi hala var
# binfmt-support olmadan icedtea-netx'in dpkg postinst'i konteynerde patliyor
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        openjdk-8-jre binfmt-support ca-certificates fonts-dejavu-core \
        stunnel4 openssl curl && \
    apt-get install -y --no-install-recommends icedtea-netx && \
    rm -rf /var/lib/apt/lists/*

# Java 8 de artik TLS 1.0'i ve SHA1/MD5 imzali jar'lari reddediyor; gevset
RUN printf 'jdk.tls.disabledAlgorithms=\njdk.jar.disabledAlgorithms=\njdk.certpath.disabledAlgorithms=\njdk.tls.legacyAlgorithms=\n' \
        > /opt/idrac.security

# IcedTea-Web: suresi dolmus / self-signed sertifika uyarilarini gecme
RUN mkdir -p /etc/.java/deployment && \
    printf '%s\n' \
        'deployment.security.level=ALLOW_UNSIGNED' \
        'deployment.security.itw.ignorecertissues=true' \
        'deployment.security.notinca.warning=false' \
        'deployment.security.expired.warning=false' \
        'deployment.security.jsse.hostmismatch.warning=false' \
        'deployment.security.https.checkrevocation=false' \
        'deployment.manifest.attributes.check=NONE' \
        'deployment.security.askgrantdialog.show=false' \
        > /etc/.java/deployment/deployment.properties

ENV JAVA_HOME=/usr/lib/jvm/java-8-openjdk-amd64

# --- konteyner ici dagitici ---
RUN printf '%s\n' \
'#!/bin/bash' \
'set -euo pipefail' \
'mode=$1; shift' \
'case "$mode" in' \
'  bridge)' \
'    target=$1; laddr=$2; lport=$3; bport=$4' \
'    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \' \
'        -keyout /tmp/k.pem -out /tmp/c.pem -subj "/CN=idrac-legacy" 2>/dev/null' \
'    cat /tmp/k.pem /tmp/c.pem > /tmp/local.pem' \
'    cat > /tmp/stunnel.conf <<EOF' \
'foreground = yes' \
'pid =' \
'' \
'[front]' \
'accept  = ${laddr}:${lport}' \
'connect = 127.0.0.1:${bport}' \
'cert    = /tmp/local.pem' \
'' \
'[back]' \
'client  = yes' \
'accept  = 127.0.0.1:${bport}' \
'connect = ${target}' \
'sslVersionMin = TLSv1' \
'sslVersionMax = TLSv1.2' \
'ciphers = ALL:COMPLEMENTOFALL:@SECLEVEL=0' \
'verifyChain = no' \
'verifyPeer  = no' \
'EOF' \
'    exec stunnel /tmp/stunnel.conf' \
'    ;;' \
'  jnlp)' \
'    f=$1' \
'    # jnlp icindeki https hedeflerinin sertifikalarini onceden guven depolarina al,' \
'    # yoksa IcedTea-Web onay diyalogunda kilitleniyor' \
'    # IcedTea-Web /etc altindaki ayarlari tek basina okumuyor; kullanici' \
'    # seviyesindeki dosyaya kopyala, yoksa tum onay diyaloglari geri geliyor' \
'    ITWCFG=$HOME/.config/icedtea-web' \
'    ITW=$ITWCFG/security' \
'    mkdir -p "$ITW"' \
'    cp /etc/.java/deployment/deployment.properties "$ITWCFG/deployment.properties"' \
'    i=0' \
'    for u in $(grep -oE "https://[A-Za-z0-9._-]+(:[0-9]+)?" "$f" | sort -u); do' \
'      h=${u#https://}' \
'      case "$h" in *:*) hp=$h ;; *) hp="$h:443" ;; esac' \
'      if openssl s_client -connect "$hp" -min_protocol TLSv1 -max_protocol TLSv1.2 \' \
'           -cipher "ALL:COMPLEMENTOFALL:@SECLEVEL=0" </dev/null 2>/dev/null \' \
'           | openssl x509 -outform PEM > /tmp/peer$i.pem 2>/dev/null && [ -s /tmp/peer$i.pem ]; then' \
'        for ks in "$JAVA_HOME/jre/lib/security/cacerts" "$ITW/trusted.jssecerts" "$ITW/trusted.certs"; do' \
'          keytool -importcert -noprompt -trustcacerts -alias "peer$i" -file /tmp/peer$i.pem \' \
'                  -keystore "$ks" -storepass changeit >/dev/null 2>&1 || true' \
'        done' \
'        echo ":: sertifika guven deposuna alindi: $hp" >&2' \
'      else' \
'        echo ":: UYARI: $hp sertifikasi alinamadi (kart erisilebilir mi?)" >&2' \
'      fi' \
'      i=$((i+1))' \
'    done' \
'    exec javaws -J-Djava.security.properties=/opt/idrac.security \' \
'         -Xnofork -nosecurity "$f"' \
'    ;;' \
'  shell) exec bash "$@" ;;' \
'  *) echo "bilinmeyen mod: $mode" >&2; exit 1 ;;' \
'esac' \
    > /usr/local/bin/entry && chmod +x /usr/local/bin/entry

ENTRYPOINT ["/usr/local/bin/entry"]
CONTAINERFILE

    sed -i "s|^FROM .*|FROM ${BASE_IMAGE}|" "$ctx/Containerfile"
    if ! "$ENG" build "$@" -t "$IMAGE" "$ctx" >&2; then rm -rf "$ctx"; die "imaj insasi basarisiz"; fi
    rm -rf "$ctx"
    info "Imaj hazir."
}

ensure_image() { image_exists || build_image; }

# ---------------------------------------------------------------- yardimcilar
# 443 gibi ayricalikli porta baglanabiliyor muyuz?
can_bind_privileged() {
    [ "$(id -u)" = 0 ] && return 0
    local start; start=$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start 2>/dev/null || echo 1024)
    [ "$start" -le 443 ]
}

# 1-65535 arasi tam sayi mi? (ss gecersiz degerde bos cikti verir ve port bos sanilir)
port_gecerli() {
    case "$1" in ''|*[!0-9]*|0*|??????*) return 1 ;; esac
    [ "$1" -le 65535 ]
}

port_free() { ! ss -Hltn "sport = :$1" 2>/dev/null | grep -q . ; }

# Verilen konteyner bu portu dinleyen kopru mu? (arguman sirasi: bridge hedef adres port ic-port)
own_port() {
    "$ENG" ps --format '{{.Names}}' 2>/dev/null | grep -qx -- "$1" || return 1
    "$ENG" inspect --format '{{range .Config.Cmd}}{{.}} {{end}}' "$1" 2>/dev/null | awk -v p="$2" '$4 == p { f = 1 } END { exit !f }'
}

# kopru icin bos bir ic port bul (front -> back zinciri)
pick_backend_port() {
    local p
    for p in $(seq 24443 24499); do port_free "$p" && { echo "$p"; return; }; done
    die "bos ic port bulunamadi"
}

sanitize() { printf '%s' "$1" | tr -c 'a-zA-Z0-9' '-'; }

# ---------------------------------------------------------------- komut: web
cmd_web() {
    local target="" laddr=127.0.0.2 lport="" rport=443
    while [ $# -gt 0 ]; do
        case "$1" in
            --port|--addr|--remote-port)
                [ $# -ge 2 ] || kullanim "$1 bir deger ister"
                case "$1" in --port) lport=$2 ;; --addr) laddr=$2 ;; *) rport=$2 ;; esac
                shift 2 ;;
            -*)       kullanim "bilinmeyen secenek: $1" ;;
            *)        target=$1; shift ;;
        esac
    done
    [ -n "$target" ] || kullanim "kullanim: $0 web <ip-veya-host> [--port N] [--addr 127.0.0.2]"

    # hedefte port verilmisse ayikla
    case "$target" in
        *:*) rport=${target##*:}; target=${target%%:*} ;;
    esac

    [ -z "$lport" ] || port_gecerli "$lport" || kullanim "--port 1 ile 65535 arasinda bir sayi olmali: $lport"
    port_gecerli "$rport" || kullanim "hedef port 1 ile 65535 arasinda bir sayi olmali: $rport"

    if [ -z "$lport" ]; then
        if can_bind_privileged; then lport=443; else lport=8443; fi
    fi
    local cname; cname="${NAME_PREFIX}-web-$(sanitize "$target")"
    # Imaj hazir olmadan calisan kopruye dokunulmaz; insa basarisiz olursa eski kopru ayakta kalir.
    ensure_image
    # Portu tutan, ayni karta ait eski kopruyse sorun degildir; baska bir programsa eski kopru silinmeden durulur.
    if ! port_free "$lport" && ! own_port "$cname" "$lport"; then
        die "$lport portu kullanimda. --port ile baska bir port verin."
    fi
    "$ENG" rm -f "$cname" >/dev/null 2>&1 || true
    local bport; bport=$(pick_backend_port)

    # --rm kullanmiyoruz: cokerse loglar incelenebilsin
    "$ENG" run -d --name "$cname" --network=host "${SEC_OPTS[@]+"${SEC_OPTS[@]}"}" \
        "$IMAGE" bridge "${target}:${rport}" "$laddr" "$lport" "$bport" >/dev/null \
        || die "kopru baslatilamadi"

    sleep 2
    if ! "$ENG" ps --format '{{.Names}}' | grep -qx "$cname"; then
        warn "kopru ayakta kalmadi, son loglar:"
        "$ENG" logs "$cname" 2>&1 | tail -15 | sed 's/^/    /' >&2 || true
        die "kopru baslatilamadi"
    fi

    local url="https://${laddr}"
    [ "$lport" = 443 ] || url="${url}:${lport}"

    printf '\n'
    info "Kopru calisiyor:  ${laddr}:${lport}  ->  ${target}:${rport}  (TLS 1.0)"
    printf '\n   Tarayicida ac:  \033[1m%s/\033[0m\n' "$url"
    if [ "$lport" != 443 ]; then
        printf '\n'
        warn "443 disi bir port kullaniliyor. Bazi iDRAC surumleri yonlendirmede"
        warn "port numarasini dusuruyor; ana sayfa acilmazsa dogrudan su adresi deneyin:"
        printf '     %s/start.html\n' "$url"
        printf '\n   443'"'"'te calistirmak icin:  sudo %s web %s\n' "$0" "$target"
    fi
    printf '\n   Sertifika uyarisini kabul edin (kopruye ait, kendinden imzali).\n'
    printf '   Kapatmak icin:  %s stop\n\n' "$0"
}

# ---------------------------------------------------------------- komut: jnlp
cmd_jnlp() {
    [ $# -ge 1 ] || kullanim "kullanim: $0 jnlp <dosya.jnlp>"
    local f; f=$(readlink -f "$1")
    [ -r "$f" ] || die "okunamadi: $f"
    ensure_image

    [ -n "${DISPLAY:-}" ] || warn "DISPLAY bos, :0 varsayiliyor"
    [ -d /tmp/.X11-unix ] || warn "/tmp/.X11-unix yok - X sunucusu calisiyor mu?"
    # Bu makinedeki programlara X ekranina baglanma izni verilir; is bitince geri alinir.
    if command -v xhost >/dev/null && ! xhost 2>/dev/null | grep -q '^LOCAL:'; then
        if xhost +local: >/dev/null 2>&1; then trap 'xhost -local: >/dev/null 2>&1 || true' EXIT; fi
    fi
    local tty=(-i); if [ -t 0 ] && [ -t 1 ]; then tty=(-it); fi

    info "Sanal konsol baslatiliyor (Java 8 + IcedTea-Web)"
    "$ENG" run --rm "${tty[@]}" --network=host "${SEC_OPTS[@]+"${SEC_OPTS[@]}"}" \
        -e DISPLAY="${DISPLAY:-:0}" \
        -v /tmp/.X11-unix:/tmp/.X11-unix \
        -v "$f":/tmp/app.jnlp:ro \
        "$IMAGE" jnlp /tmp/app.jnlp
}

# ---------------------------------------------------------------- diger komutlar
cmd_status() {
    local rows; rows=$("$ENG" ps --filter "name=${NAME_PREFIX}-" --format '{{.Names}}\t{{.Status}}' 2>/dev/null || true)
    if [ -z "$rows" ]; then echo "Calisan kopru yok."; else
        echo "Calisan kopruler:"; printf '%s\n' "$rows" | sed 's/^/  /'
    fi
}

cmd_stop() {
    local names; names=$("$ENG" ps -a --filter "name=${NAME_PREFIX}-" --format '{{.Names}}' 2>/dev/null || true)
    [ -n "$names" ] || { echo "Kapatilacak kopru yok."; return; }
    printf '%s\n' "$names" | xargs -r "$ENG" rm -f >/dev/null
    info "Kapatildi: $(printf '%s' "$names" | tr '\n' ' ')"
}

# Yeni imaj hazir olmadan eskisi silinmez: insa basarisiz olursa arac calismaya devam eder.
cmd_build() {
    build_image --no-cache
    warn "Acik kopruler eski imajla calismayi surdurur; yenilemek icin 'web' komutunu yeniden calistirin."
}
cmd_shell()  { ensure_image; exec "$ENG" run --rm -it --network=host "${SEC_OPTS[@]+"${SEC_OPTS[@]}"}" "$IMAGE" shell; }

usage() {
    cat <<EOF
idrac-legacy $VERSION - eski yonetim kartlarina modern Linux'tan erisim

KULLANIM
  $0 web <ip|host[:port]> [--port N] [--addr ADRES]
        Yerel TLS koprusu acar. Tarayici modern TLS ile kopruye,
        kopru TLS 1.0 ile karta baglanir. Chrome dahil her tarayici calisir.

  $0 jnlp <dosya.jnlp>
        Sanal konsolu Java 8 + IcedTea-Web ile calistirir.

  $0 status | stop | build | shell

ORNEKLER
  sudo $0 web 192.0.2.10           # 443'te ac (yonlendirmeler dogru calisir)
  $0 web 192.0.2.10 --port 8443    # root olmadan
  $0 jnlp ~/Indirilenler/viewer.jnlp

ORTAM DEGISKENLERI
  IDRAC_LEGACY_ENGINE   podman | docker  (varsayilan: otomatik)
  IDRAC_LEGACY_IMAGE    imaj adi         (varsayilan: $IMAGE)

CIKIS KODLARI
  0 basarili, 1 calisma hatasi, 2 kullanim hatasi

NOTLAR
  * Ilk calistirmada imaj otomatik insa edilir (~5 dk, sonrasinda aninda).
  * jnlp dosyalarindaki oturum anahtari kisa omurludur; indirir indirmez calistirin.
  * Sanal konsol 443'ten degil 5900/5901'den baglanir; jnlp icindeki host
    kartin gercek IP'si olmali, koprunun adresi degil.
EOF
}

# ---------------------------------------------------------------- giris
[ $# -ge 1 ] || { usage >&2; exit 2; }
sub=$1; shift
case "$sub" in
    web)      cmd_web "$@" ;;
    jnlp)     cmd_jnlp "$@" ;;
    status)   cmd_status ;;
    stop)     cmd_stop ;;
    build)    cmd_build ;;
    shell)    cmd_shell ;;
    -h|--help|help) usage ;;
    -V|--version) echo "idrac-legacy $VERSION (2026-12-25)" ;;
    *)        kullanim "bilinmeyen komut: $sub  (yardim icin: $0 --help)" ;;
esac
