#!/usr/bin/env bash
#
# fedora-ses-onar.sh - Ses aygıtlarını denetler ve bozuk ses ayarlarını düzeltir.
#
# Fedora'da PipeWire (sesi taşıyan servis) ve WirePlumber (ses aygıtlarını
# yöneten servis) için yazılmıştır. Servisleri yeniden başlatmaz; açık olan
# görüşme veya müzik kesilmez. Yönetici (root) yetkisi istemez.
#
# Kullanım:
#   ./fedora-ses-onar.sh               Denetler, bozuk ayarları düzeltir.
#   ./fedora-ses-onar.sh --kontrol     Yalnızca denetler, hiçbir şeyi değiştirmez.
#   ./fedora-ses-onar.sh --ses-testi   Düzeltir, sonunda duyulur bir deneme sesi çalar.
#   ./fedora-ses-onar.sh --yardim      Bu açıklamayı gösterir.
#
# Düzelttikleri:
#   1. Kapalı veya maskeli (başlaması engellenmiş) ses servisleri
#   2. Ses kartları için kaydedilmiş "off" (kapalı), "pro-audio" ve "HiFi"
#      profilleri (profil: kartın hangi giriş ve çıkışlarının açık olduğu).
#      Kayıt silinir; kart, takılı kulaklık veya monitöre göre kendiliğinden
#      ayarlanır. Elle seçilmiş diğer profillere dokunulmaz.
#   3. Artık var olmayan "pro-output" çıkışını gösteren varsayılan çıkış kaydı
#   4. Sessize alınmış veya sesi %5'in altında kalmış varsayılan çıkış
#   5. Kalıcı olarak sessize alınmış uygulamalar (ör. VLC)
# Mikrofon sessizdeyse yalnızca bildirir, açmaz.
#
# Çıkış kodları:
#   0  Ses sistemi sağlam (gerekenler düzeltildi)
#   1  Düzeltilemeyen sorun kaldı
#   2  Hatalı kullanım
#   3  Ön koşul eksik (araç yok, root ile çalıştırıldı, oturum yok vb.)
#   4  --kontrol: düzeltilebilecek sorun bulundu
#
# Kayıt : ~/.local/state/ses-onar/ses-onar.log
# Yedek : ~/.local/state/ses-onar/yedek-TARİH/
# Yedeği geri yükleme (açık sesler kısa süre kesilir):
#   systemctl --user stop wireplumber
#   cp ~/.local/state/ses-onar/yedek-TARİH/* ~/.local/state/wireplumber/
#   systemctl --user start wireplumber

# "bekle" bazı fonksiyonları adıyla çağırır; shellcheck bunu göremez:
# shellcheck disable=SC2329

set -uo pipefail
export LC_ALL=C.UTF-8

readonly DURUM_KOK="${XDG_STATE_HOME:-${HOME:-}/.local/state}"
readonly WP_DURUM="${DURUM_KOK}/wireplumber"
readonly KAYIT_DIZINI="${DURUM_KOK}/ses-onar"
readonly KAYIT_DOSYASI="${KAYIT_DIZINI}/ses-onar.log"
YEDEK_DIZINI="${KAYIT_DIZINI}/yedek-$(date +%Y%m%d-%H%M%S)"
readonly YEDEK_DIZINI
readonly SERVISLER=(pipewire.socket pipewire-pulse.socket wireplumber.service)
readonly ARACLAR=(pactl pacat pw-metadata systemctl jq flock timeout)
readonly EN_AZ_SES=5
readonly NORMAL_SES=40
readonly DENEME_SESLERI=(/usr/share/sounds/alsa/Front_Left.wav /usr/share/sounds/alsa/Front_Right.wav)

KONTROL=0
SES_TESTI=0
YAPILAN=0
BEKLEYEN=0
SORUN=0
YEDEK_ALINDI=0

# ---------------------------------------------------------------- Çıktı

yaz() {
    local satir
    satir="$(printf '[%-8s] %s' "$1" "$2")"
    printf '%s\n' "$satir"
    printf '%s %s\n' "$(date '+%F %T')" "$satir" >>"$KAYIT_DOSYASI"
}
tamam()    { yaz "TAMAM" "$1"; }
bilgi()    { yaz "NOT" "$1"; }
yapildi()  { yaz "YAPILDI" "$1"; YAPILAN=$((YAPILAN + 1)); }
bekliyor() { yaz "BOZUK" "$1 (--kontrol: değiştirilmedi)"; BEKLEYEN=$((BEKLEYEN + 1)); }
sorun()    { yaz "SORUN" "$1"; SORUN=$((SORUN + 1)); }
baslik()   { printf '\n== %s ==\n' "$1"; printf '== %s ==\n' "$1" >>"$KAYIT_DOSYASI"; }

yardim() { awk 'NR > 2 { if (!/^#/) { exit } sub(/^# ?/, ""); print }' "$0"; }

# ---------------------------------------------------------------- Yardımcılar

# bekle SANİYE KOMUT...: komut başarılı olana kadar en fazla SANİYE bekler.
bekle() {
    local kalan=$(($1 * 5))
    shift
    while ((kalan > 0)); do
        if "$@"; then
            return 0
        fi
        sleep 0.2
        kalan=$((kalan - 1))
    done
    return 1
}

# İlk değişiklikten önce WirePlumber ayar dosyalarını bir kez yedekler.
yedek_al() {
    if ((YEDEK_ALINDI)); then
        return 0
    fi
    if [[ -d "$WP_DURUM" ]]; then
        if ! cp -a "$WP_DURUM" "$YEDEK_DIZINI"; then
            sorun "Yedek alınamadı: $YEDEK_DIZINI. Ayar değiştirilmeyecek."
            return 1
        fi
        bilgi "Ayarların yedeği alındı: $YEDEK_DIZINI"
    fi
    YEDEK_ALINDI=1
}

sunucu_hazir()     { pactl info >/dev/null 2>&1; }
varsayilan_cikis() { pactl get-default-sink 2>/dev/null; }

# Kayıtlı kart profillerini "kart<TAB>profil" biçiminde yazar.
kayitli_profiller() {
    pw-metadata -n default-profile 0 2>/dev/null |
        sed -nE "s/^update: id:0 key:'(alsa_card\.[^']*)' value:'(.*)' type:.*$/\1\t\2/p"
}
profil_kaydi_yok() { ! kayitli_profiller | cut -f1 | grep -Fxq -- "$1"; }

kayitli_cikis() {
    pw-metadata -n default 0 default.configured.audio.sink 2>/dev/null |
        sed -nE "s/^update: .* value:'(.*)' type:.*$/\1/p" | jq -r '.name // empty' 2>/dev/null
}
cikis_kaydi_yok() { [[ -z "$(kayitli_cikis)" ]]; }

gercek_cikis_var() {
    local ad
    ad="$(varsayilan_cikis)"
    [[ -n "$ad" && "$ad" != "auto_null" && "$ad" != *.pro-output-* && "$ad" != "@DEFAULT_SINK@" ]]
}

cikis_sessiz() { [[ "$(pactl get-sink-mute "$1" 2>/dev/null)" == *yes* ]]; }
cikis_sesi() {
    pactl get-sink-volume "$1" 2>/dev/null | grep -oE '[0-9]+%' | tr -d '%' | sort -n | tail -n 1
}

# ---------------------------------------------------------------- Adımlar

on_kosullar() {
    local arac
    local eksik=()
    if ((EUID == 0)); then
        echo "HATA: Bu script root ile çalıştırılmaz. sudo kullanmadan, kendi kullanıcınızla çalıştırın." >&2
        exit 3
    fi
    for arac in "${ARACLAR[@]}"; do
        if ! command -v "$arac" >/dev/null 2>&1; then
            eksik+=("$arac")
        fi
    done
    if ((${#eksik[@]} > 0)); then
        echo "HATA: Eksik araçlar: ${eksik[*]}" >&2
        echo "Kurmak için: sudo dnf install pipewire-utils pulseaudio-utils wireplumber jq util-linux" >&2
        exit 3
    fi
    if [[ -z "${HOME:-}" || ! -d "${XDG_RUNTIME_DIR:-/yok}" ]]; then
        echo "HATA: Kullanıcı oturumu bulunamadı. Script'i masaüstü oturumundaki terminalden çalıştırın." >&2
        exit 3
    fi
    if ! mkdir -p "$KAYIT_DIZINI" || ! touch "$KAYIT_DOSYASI"; then
        echo "HATA: Kayıt dosyası yazılamıyor: $KAYIT_DOSYASI" >&2
        exit 3
    fi
    exec 9>"$KAYIT_DIZINI/kilit"
    if ! flock -n 9; then
        echo "HATA: fedora-ses-onar.sh şu anda zaten çalışıyor." >&2
        exit 3
    fi
}

donanim_denetle() {
    local aygit sinif surucu engel
    local sayi=0
    baslik "1. Donanım ve sürücü"
    for aygit in /sys/bus/pci/devices/*; do
        sinif="$(cat "$aygit/class" 2>/dev/null)"
        case "$sinif" in
            0x0401* | 0x0403*) ;;
            *) continue ;;
        esac
        sayi=$((sayi + 1))
        if [[ -e "$aygit/driver" ]]; then
            surucu="$(basename "$(readlink -f "$aygit/driver")")"
            tamam "Ses aygıtı ${aygit##*/}: sürücü çalışıyor ($surucu)"
        else
            sorun "Ses aygıtı ${aygit##*/}: sürücü bağlı değil. Bilgisayarı yeniden başlatın."
        fi
    done
    if ((sayi == 0)); then
        bilgi "PCI ses aygıtı görünmüyor. BIOS ayarlarında ses kapatılmış olabilir."
    fi
    engel="$(modprobe --showconfig 2>/dev/null |
        grep -E '^(blacklist (snd_hda_intel|snd_sof|snd_soc|snd_usb_audio|snd$)|install snd[^ ]* .*/(false|true)$)' | sort -u)"
    if [[ -n "$engel" ]]; then
        sorun "Ses sürücüsü ayarla engellenmiş: ${engel//$'\n'/; }. Bu satırı /etc/modprobe.d içinden kaldırın."
    fi
    if ! grep -qE '^ *[0-9]+ \[' /proc/asound/cards 2>/dev/null; then
        sorun "Çekirdek (Linux'un donanımı yöneten bölümü) hiçbir ses kartı görmüyor."
    fi
}

servisleri_duzelt() {
    local servis durum
    baslik "2. Ses servisleri"
    for servis in "${SERVISLER[@]}"; do
        durum="$(systemctl --user is-enabled "$servis" 2>/dev/null)"
        if [[ "$durum" == enabled* ]] && systemctl --user is-active --quiet "$servis"; then
            tamam "$servis açık ve çalışıyor"
            continue
        fi
        if ((KONTROL)); then
            bekliyor "$servis kapalı (durumu: ${durum:-bilinmiyor})"
            continue
        fi
        if [[ "$durum" == masked* ]]; then
            systemctl --user unmask "$servis" >/dev/null 2>&1
        fi
        if systemctl --user enable --now "$servis" >/dev/null 2>&1; then
            yapildi "$servis açıldı ve başlatıldı"
        else
            sorun "$servis başlatılamadı. Ayrıntı: systemctl --user status $servis"
        fi
    done
    if ! bekle 10 sunucu_hazir; then
        sorun "Ses sunucusuna bağlanılamıyor. Kalan adımlar yapılamadı."
        return 1
    fi
    tamam "Ses sunucusu yanıt veriyor"
}

profilleri_duzelt() {
    local kart profil
    local sayi=0
    baslik "3. Ses kartı profilleri"
    while IFS=$'\t' read -r kart profil; do
        case "$profil" in
            off | pro-audio | HiFi*) ;;
            *)
                bilgi "$kart için elle seçilmiş profil korunuyor: $profil"
                continue
                ;;
        esac
        sayi=$((sayi + 1))
        if ((KONTROL)); then
            bekliyor "$kart elle seçilen profile sabitlenmiş: $profil"
            continue
        fi
        if ! yedek_al; then
            return
        fi
        pw-metadata -n default-profile -d 0 "$kart" >/dev/null 2>&1
        if bekle 5 profil_kaydi_yok "$kart"; then
            yapildi "$kart kendiliğinden ayarlanacak (silinen kayıt: $profil)"
        else
            sorun "$kart için kayıtlı profil silinemedi: $profil"
        fi
    done < <(kayitli_profiller)
    if ((sayi == 0)); then
        tamam "Düzeltilecek profil kaydı yok"
    elif ((!KONTROL)); then
        sleep 2 # WirePlumber'ın yeni profili seçip çıkışları kurması için
    fi

    while IFS=$'\t' read -r kart profil; do
        case "$profil" in
            off) bilgi "$kart şu anda kapalı (takılı monitör veya hoparlör yoksa normaldir)" ;;
            pro-audio)
                if ((!KONTROL)); then
                    sorun "$kart hâlâ pro-audio profilinde. pavucontrol, Yapılandırma sekmesinden değiştirin."
                fi
                ;;
            *) bilgi "$kart etkin profil: $profil" ;;
        esac
    done < <(pactl -f json list cards 2>/dev/null | jq -r '.[] | [.name, .active_profile] | @tsv')
}

varsayilani_duzelt() {
    local kayit
    baslik "4. Varsayılan ses çıkışı"
    kayit="$(kayitli_cikis)"
    if [[ "$kayit" != *.pro-output-* ]]; then
        tamam "Kayıtlı çıkış: ${kayit:-yok, kendiliğinden seçiliyor}"
    elif ((KONTROL)); then
        bekliyor "Kayıtlı çıkış artık kullanılmayan bir çıkışı gösteriyor: $kayit"
    elif yedek_al; then
        pw-metadata -n default -d 0 default.configured.audio.sink >/dev/null 2>&1
        if bekle 5 cikis_kaydi_yok; then
            yapildi "Bozuk çıkış kaydı silindi: $kayit"
            sleep 1
        else
            sorun "Bozuk çıkış kaydı silinemedi: $kayit"
        fi
    fi
    if bekle 5 gercek_cikis_var; then
        tamam "Kullanılan çıkış: $(varsayilan_cikis)"
    elif ((KONTROL)); then
        bilgi "Şu anda gerçek bir ses çıkışı seçili değil: $(varsayilan_cikis)"
    else
        sorun "Kullanılabilir bir ses çıkışı bulunamadı."
    fi
}

ses_duzeyini_duzelt() {
    local cikis duzey
    baslik "5. Ses düzeyi"
    cikis="$(varsayilan_cikis)"
    if cikis_sessiz "$cikis"; then
        if ((KONTROL)); then
            bekliyor "Varsayılan çıkış sessize alınmış"
        elif yedek_al && pactl set-sink-mute "$cikis" 0; then
            yapildi "Varsayılan çıkışın sesi açıldı"
        else
            sorun "Varsayılan çıkışın sesi açılamadı"
        fi
    else
        tamam "Varsayılan çıkış sessizde değil"
    fi
    duzey="$(cikis_sesi "$cikis")"
    if [[ -z "$duzey" ]]; then
        sorun "Ses düzeyi okunamadı"
    elif ((duzey >= EN_AZ_SES)); then
        tamam "Ses düzeyi: %$duzey"
    elif ((KONTROL)); then
        bekliyor "Ses düzeyi çok düşük: %$duzey"
    elif yedek_al && pactl set-sink-volume "$cikis" "${NORMAL_SES}%"; then
        yapildi "Ses düzeyi %$duzey yerine %$NORMAL_SES yapıldı"
    else
        sorun "Ses düzeyi değiştirilemedi"
    fi
    if [[ "$(pactl get-source-mute @DEFAULT_SOURCE@ 2>/dev/null)" == *yes* ]]; then
        bilgi "Mikrofon sessizde. Açmak için: pactl set-source-mute @DEFAULT_SOURCE@ 0"
    fi
}

# Sessiz kayıtları "özellik<TAB>uygulama" biçiminde yazar. Dosyada özel
# karakterler kodludur: \s boşluk, \e =, \o [, \c ]
sessiz_uygulamalar() {
    sed -nE 's/^Output\/Audio:(application\.(id|name)):([^=]*)=.*"mute": ?true.*$/\1\t\3/p' \
        "$WP_DURUM/stream-properties" 2>/dev/null |
        sed -e 's/\\s/ /g' -e 's/\\e/=/g' -e 's/\\o/[/g' -e 's/\\c/]/g'
}
uygulama_sesli() { ! sessiz_uygulamalar | grep -Fxq -- "$1"$'\t'"$2"; }

akis_no() {
    pactl -f json list sink-inputs 2>/dev/null |
        jq -r --arg ad "$1" '.[] | select(.properties["media.name"] == $ad) | .index' | head -n 1
}
akis_var()    { [[ -n "$(akis_no "$1")" ]]; }
akis_sessiz() {
    pactl -f json list sink-inputs 2>/dev/null |
        jq -e --arg ad "$1" 'any(.[]; .properties["media.name"] == $ad and .mute)' >/dev/null
}

# WirePlumber bu kayıtları bellekte tutar; dosyayı değiştirmek işe yaramaz.
# Bu yüzden uygulamanın adıyla duyulmayan (boş) bir ses akışı açılır ve sesi
# açılır. WirePlumber yeni durumu kendisi kaydeder.
uygulamanin_sesini_ac() {
    local ozellik="$1" uygulama="$2"
    local akis="ses-onar-$$-$RANDOM"
    local secenek=(--playback --raw --channels=2 --stream-name="$akis")
    local pid no sonuc=1
    if [[ "$ozellik" == "application.id" ]]; then
        secenek+=(--client-name=ses-onar "--property=application.id=$uygulama")
    else
        secenek+=("--client-name=$uygulama")
    fi
    timeout 20 pacat "${secenek[@]}" </dev/zero >/dev/null 2>&1 9>&- &
    pid=$!
    if bekle 5 akis_var "$akis" && bekle 3 akis_sessiz "$akis"; then
        no="$(akis_no "$akis")"
        if pactl set-sink-input-mute "$no" 0 && bekle 8 uygulama_sesli "$ozellik" "$uygulama"; then
            sonuc=0
        fi
    fi
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    return "$sonuc"
}

uygulamalari_duzelt() {
    local ozellik uygulama no ad
    local sayi=0
    local liste=()
    baslik "6. Sessize alınmış uygulamalar"
    # Şu anda ses çalan ama sessizde olan uygulamalar
    while IFS=$'\t' read -r no ad; do
        sayi=$((sayi + 1))
        if ((KONTROL)); then
            bekliyor "Açık uygulama sessizde: $ad"
        elif yedek_al && pactl set-sink-input-mute "$no" 0; then
            yapildi "Açık uygulamanın sesi açıldı: $ad"
        else
            sorun "Açık uygulamanın sesi açılamadı: $ad"
        fi
    done < <(pactl -f json list sink-inputs 2>/dev/null |
        jq -r '.[] | select(.mute) | [.index, (.properties["application.name"] // "adsız")] | @tsv')
    if ((sayi > 0 && !KONTROL)); then
        sleep 3 # yeni durumun dosyaya yazılması için
    fi

    mapfile -t liste < <(sessiz_uygulamalar)
    for ad in "${liste[@]}"; do
        IFS=$'\t' read -r ozellik uygulama <<<"$ad"
        sayi=$((sayi + 1))
        if ((KONTROL)); then
            bekliyor "Kalıcı olarak sessize alınmış: $uygulama"
        elif yedek_al && uygulamanin_sesini_ac "$ozellik" "$uygulama"; then
            yapildi "Uygulamanın kalıcı sessiz kaydı kaldırıldı: $uygulama"
        else
            sorun "Uygulamanın sessiz kaydı kaldırılamadı: $uygulama. Uygulamayı açıp sesini elle açın."
        fi
    done
    if ((sayi == 0)); then
        tamam "Sessize alınmış uygulama yok"
    fi
}

cikis_calisiyor() {
    pactl -f json list sinks 2>/dev/null |
        jq -e --arg ad "$1" 'any(.[]; .name == $ad and .state == "RUNNING")' >/dev/null
}

son_deneme() {
    local cikis pid dosya
    baslik "7. Deneme"
    cikis="$(varsayilan_cikis)"
    timeout 10 pacat --playback --raw --device="$cikis" --client-name=ses-onar </dev/zero >/dev/null 2>&1 9>&- &
    pid=$!
    if bekle 6 cikis_calisiyor "$cikis"; then
        tamam "Çıkış ses verisini kabul ediyor: $cikis"
    else
        sorun "Çıkış ses verisini kabul etmiyor: $cikis"
    fi
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null

    if ((!SES_TESTI)); then
        bilgi "Duyulur deneme için: $0 --ses-testi"
        return
    fi
    for dosya in "${DENEME_SESLERI[@]}"; do
        if [[ ! -r "$dosya" ]]; then
            bilgi "Deneme sesi yok, atlandı: $dosya (alsa-utils paketinde bulunur)"
        elif timeout 15 pacat --playback --file-format --client-name=ses-onar "$dosya" 9>&-; then
            tamam "Çalındı: ${dosya##*/}. Hoparlörden duymuş olmanız gerekir."
        else
            sorun "Deneme sesi çalınamadı: $dosya"
        fi
    done
}

ozet() {
    baslik "Sonuç"
    printf 'Düzeltilen: %d, düzeltilmeyi bekleyen: %d, kalan sorun: %d\n' \
        "$YAPILAN" "$BEKLEYEN" "$SORUN" | tee -a "$KAYIT_DOSYASI"
    printf 'Kayıt dosyası: %s\n' "$KAYIT_DOSYASI"
    if ((SORUN > 0)); then
        exit 1
    fi
    if ((BEKLEYEN > 0)); then
        printf 'Düzeltmek için: %s\n' "$0"
        exit 4
    fi
    exit 0
}

main() {
    while (($# > 0)); do
        case "$1" in
            --kontrol) KONTROL=1 ;;
            --ses-testi) SES_TESTI=1 ;;
            --yardim | --help | -h) yardim; exit 0 ;;
            *) echo "HATA: Bilinmeyen seçenek: $1 (yardım için: $0 --yardim)" >&2; exit 2 ;;
        esac
        shift
    done
    if ((KONTROL && SES_TESTI)); then
        echo "HATA: --kontrol ile --ses-testi birlikte kullanılamaz." >&2
        exit 2
    fi
    on_kosullar
    donanim_denetle
    if servisleri_duzelt; then
        profilleri_duzelt
        varsayilani_duzelt
        ses_duzeyini_duzelt
        uygulamalari_duzelt
        if ((!KONTROL)); then
            son_deneme
        fi
    fi
    ozet
}

main "$@"
