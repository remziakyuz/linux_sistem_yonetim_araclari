#!/usr/bin/env bash
#
# dentry-check-0.34.sh - dentry / inode onbellegi teshisi.
#
# Surum: 0.34 | Guncelleme: 2026-12-25 | remzi@akyuz.tech
# Remzi AKYUZ tarafindan tasarlanmistir
#
# SURUM NOTU: 0.34  25.12.2026: Ctrl+C ve TERM olcumu durdurur (130 / 143),
#        sayisal secenekler denetlenir (2), olcum yapilamazsa cikis 1,
#        adinda bosluk olan surecler dogru sutuna yazilir.
#        0.33  24.12.2026: ortak arac dizinine alindi.
#        0.32  06.11.2026: linux-kaza-inceleme yuk kurali uyumu (YUK NOTU
#        eklendi, "salt okunur / hicbir sey yazmaz" ifadesi duzeltildi,
#        -A icin "uretim icin onerilen" ifadesi kaldirildi, shellcheck SC2034).
#
# YUK NOTU (linux-kaza-inceleme yuk kurali; once bunu okuyun):
#   - Secenek verilmeden ve -w ile: yalniz /proc ve /sys altindaki sayac
#     dosyalarini okur; drop_caches yapmaz, sysctl degistirmez, surece baglanmaz.
#   - -t ve -A SISTEME YAZAR: tracefs altinda bir trace instance olusturur,
#     syscall tracepoint'lerini (sys_exit_openat, sys_exit_newfstatat,
#     sys_exit_statx) ve hist trigger'larini ACAR; -c verilirse GLOBAL
#     kprobe_events dosyasina getname_flags uzerine bir kprobe (dchk_gn) EKLER.
#     Izleme suresince bu cagrilarin HER birinde cekirdek ek is yapar.
#     Cikista kurulanlar geri alinir; betik zorla oldurulurse (kill -9)
#     instance ve kprobe geride kalabilir.
#   - -t / -A / -c etkisi OLCULMEDI. Bu secenekler varsayilan KAPALI;
#     yalniz test sunucusunda ve onayla kullanilir; canli ortamda onaysiz
#     calistirilmaz, 400-2000 sunucuda ayni anda kosulmaz.
#   - -n (kuru calisma) tracefs'e hicbir sey yazmaz, yalniz yazilacaklari gosterir.
#
# Kullanim:
#   ./dentry-check-0.34.sh           # anlik durum, aninda doner
#   ./dentry-check-0.34.sh -w 60     # 60 sn arayla iki ornek: buyuyor mu, sabit mi
#   sudo ./dentry-check-0.34.sh -t   # 20 sn ENOENT SAY (cekirdek ici toplama)
#   sudo ./dentry-check-0.34.sh -t -c s1-agent   # o surecin YOLLARINI da topla
#   sudo ./dentry-check-0.34.sh -t -T 60         # izleme suresini 60 sn yap
#   ./dentry-check-0.34.sh -t -n                 # tracefs'e YAZILACAKLARI goster, calistirma
#
# Izleme ftrace ile yapilir; HICBIR PAKET GEREKMEZ (bpftrace/perf/strace yok).
# Izole bir trace instance kullanilir, mevcut tracing kurulumu bozulmaz ve
# script her cikista (Ctrl+C dahil) kurdugu her seyi geri alir.
#   sudo ./dentry-check-0.34.sh -A         # TEK SEFERDE TAM TESHIS (YALNIZ TEST SUNUCUSU, onayla):
#                                     #   anlik durum + 60 sn buyume + 30 sn izleme (tracefs yazar)
#   ./dentry-check-0.34.sh -N 30           # listede 30 satir goster (varsayilan 15)
#   ./dentry-check-0.34.sh -V              # surum bilgisi
#
# Cikis kodlari: 0 tamam | 1 olcum yapilamadi | 2 kullanim hatasi |
#   130 Ctrl+C ile | 143 TERM sinyaliyle durduruldu
#
# Cikti dogrudan yapistirilabilir; yorum satirlari da rapora dahildir.
#
set -uo pipefail
export LC_ALL=C

VERSION=0.34
PROG=${0##*/}
WAIT=0; TRACE=0; TSEC=20; TCOMM=""; DRY=0; TOPN=15
TSEC_SET=0; WAIT_SET=0; TAM=0; RC=0
usage(){ sed -n '2,/^[^#]/p' "$0" | sed -e '$d' -e 's/^#\{1,\} \{0,1\}//'; exit "${1:-0}"; }
while getopts 'Aw:tT:c:N:nhV' o; do
    case $o in
        V) echo "$PROG $VERSION"; exit 0 ;;
        c) TCOMM=$OPTARG ;;
        n) DRY=1 ;;
        N) TOPN=$OPTARG ;;
        A) TRACE=1; TAM=1 ;;
        w) WAIT=$OPTARG; WAIT_SET=1 ;;
        t) TRACE=1 ;;
        T) TSEC=$OPTARG; TSEC_SET=1 ;;
        h) usage 0 ;;
        *) usage 2 ;;
    esac
done

# -A: tek atista tam teshis (tracefs yazar; yalniz test sunucusunda). Kullanici -w/-T verdiyse onlara dokunma.
if (( TAM )); then
    (( WAIT_SET == 0 )) && WAIT=60
    (( TSEC_SET == 0 )) && TSEC=30
fi

# 10# : basinda sifir olan sayi sekizlik sayilmasin.
for v in WAIT TSEC TOPN; do
    if ! [[ ${!v} =~ ^[0-9]{1,6}$ ]]; then echo "$PROG: -w, -T ve -N tam sayi olmali: ${!v}" >&2; exit 2; fi
    printf -v "$v" '%d' "$(( 10#${!v} ))"
done
if (( TSEC < 1 || TOPN < 1 )); then echo "$PROG: -T ve -N en az 1 olmali" >&2; exit 2; fi

PS=$(getconf PAGESIZE 2>/dev/null || echo 4096)
line(){ printf '%s\n' "------------------------------------------------------------------"; }
gb(){ awk -v k="${1:-0}" 'BEGIN{printf "%.2f", k/1048576}'; }

# dentry-state alanlari (fs/dcache.c, struct dentry_stat_t):
#   nr_dentry nr_unused age_limit want_pages nr_negative dummy
# nr_negative cekirdek 4.20+ ile geldi; RHEL 9 (5.14) icerir.
read_state(){ read -r D_NR D_UNUSED _ _ D_NEG _ < /proc/sys/fs/dentry-state; }

echo
echo "DENTRY / INODE ONBELLEK TESHISI - $(hostname) $(date '+%F %T')  [$PROG v$VERSION]"
line

# ---------------------------------------------------------------- 1. sayilar
if [[ -r /proc/sys/fs/dentry-state ]]; then
    read_state
    D_NEG=${D_NEG:-0}
    D_POS=$(( D_NR - D_NEG ))
    printf "  %-34s %14s\n" "nr_dentry (toplam)"        "$D_NR"
    printf "  %-34s %14s  %5s%%\n" "  nr_negative (inode'suz)" "$D_NEG" \
        "$(awk -v a="$D_NEG" -v b="$D_NR" 'BEGIN{printf "%.1f", (b?a*100/b:0)}')"
    printf "  %-34s %14s  %5s%%\n" "  pozitif (inode tutan)"   "$D_POS" \
        "$(awk -v a="$D_POS" -v b="$D_NR" 'BEGIN{printf "%.1f", (b?a*100/b:0)}')"
    printf "  %-34s %14s\n" "nr_unused (kullanilmayan)"  "$D_UNUSED"
    # Negatif dentry basina ~192 bayt (struct dentry) + isim.
    printf "  %-34s %14s GB\n" "negatif dentry'nin kapladigi (yak.)" \
        "$(awk -v n="$D_NEG" 'BEGIN{printf "%.2f", n*192/1073741824}')"
else
    echo "  /proc/sys/fs/dentry-state okunamiyor"
fi
echo

# ------------------------------------------------------------- 2. slab detayi
# ONEMLI: /proc/slabinfo'da $2=active_objs (canli), $3=num_objs (ayrilmis slot).
# Ikisi ayri seydir; bellek $15(num_slabs) * $6(pagesperslab) uzerinden hesaplanir.
echo "SLAB (aktif nesne / ayrilmis slot / bellek)"
line
if [[ -r /proc/slabinfo ]]; then
    printf "  %-20s %14s %14s %10s\n" "SLAB" "AKTIF" "SLOT" "BOYUT(GB)"
    awk -v ps="$PS" 'NR>2 && NF>=16 && $1 ~ /^(dentry|xfs_inode|ext4_inode_cache|inode_cache|proc_inode_cache|shmem_inode_cache|radix_tree_node|filp)$/ {
            printf "  %-20s %14d %14d %10.2f\n", $1, $2, $3, $15*$6*ps/1073741824
        }' /proc/slabinfo
    line
    # Pozitif dentry bir inode'u referansla tutar; dolayisiyla
    #   inode toplami ~ pozitif dentry sayisi olmali.
    INODES=$(awk 'NR>2 && NF>=16 && $1 ~ /inode/ {s+=$2} END{print s+0}' /proc/slabinfo)
    printf "  %-34s %14s\n" "tum *inode* slab'lari (aktif)" "$INODES"
    if [[ -n ${D_POS:-} ]] && (( INODES > 0 )); then
        printf "  %-34s %14s\n" "pozitif dentry / inode orani" \
            "$(awk -v a="$D_POS" -v b="$INODES" 'BEGIN{printf "%.2f", a/b}')"
    fi
else
    echo "  /proc/slabinfo icin root gerekiyor"
fi
echo

# --------------------------------------------------------------- 3. ayarlar
echo "ILGILI AYARLAR"
line
for f in vm/vfs_cache_pressure vm/min_free_kbytes vm/watermark_scale_factor \
         vm/swappiness fs/file-max fs/inode-nr; do
    [[ -r /proc/sys/$f ]] && printf "  %-34s %s\n" "${f#*/}" "$(tr '\t' ' ' < "/proc/sys/$f")"
done
printf "  %-34s %s\n" "mount sayisi" "$(wc -l < /proc/mounts)"
echo "  not: fs/inode-nr = 'ayrilmis inode' 'kullanilmayan inode'"
echo

# --------------------------------------------------- 4. reclaim gercekten aci veriyor mu
# Asil soru "9.85 GB cok mu" degil, "shrinker calisirken duruyor muyuz".
# PSI bunu dogrudan olcer: some/full avg10 sifirdan belirgin buyukse evet.
echo "BELLEK BASKISI (PSI) VE RECLAIM SAYACLARI"
line
if [[ -r /proc/pressure/memory ]]; then
    sed 's/^/  /' /proc/pressure/memory
    echo "  yorum: avg10 'some' > 1.00 ise reclaim gorunur gecikme uretiyor demektir"
else
    echo "  /proc/pressure/memory yok (CONFIG_PSI kapali)"
fi
awk '/^(allocstall|pgscan_kswapd|pgscan_direct|pgsteal_kswapd|pgsteal_direct|slabs_scanned|compact_stall|kswapd_low_wmark_hit_quickly)/ {printf "  %-34s %s\n", $1, $2}' /proc/vmstat
echo

# --------------------------------------------------------- 5. buyume hizi (-w)
if (( WAIT > 0 )); then
    echo "BUYUME HIZI ($WAIT saniye)"
    line
    if [[ -r /proc/sys/fs/dentry-state ]]; then
        s1_nr=$D_NR; s1_neg=$D_NEG
        # Reclaim sayaclarini da ornekle: kumulatif deger degil, farki anlamli.
        vm_keys='allocstall_normal|allocstall_movable|pgscan_kswapd|pgscan_direct|pgsteal_kswapd|pgsteal_direct|slabs_scanned|compact_stall'
        v1=$(awk -v k="$vm_keys" '$1 ~ "^("k")$" {printf "%s=%s ", $1, $2}' /proc/vmstat)
        sleep "$WAIT"
        v2=$(awk -v k="$vm_keys" '$1 ~ "^("k")$" {printf "%s=%s ", $1, $2}' /proc/vmstat)
        read_state
        printf "  %-34s %14s -> %-14s (%+d)\n" "nr_dentry"   "$s1_nr"  "$D_NR"  $(( D_NR  - s1_nr ))
        printf "  %-34s %14s -> %-14s (%+d)\n" "nr_negative" "$s1_neg" "$D_NEG" $(( D_NEG - s1_neg ))
        rate=$(awk -v d="$(( D_NEG - s1_neg ))" -v w="$WAIT" 'BEGIN{printf "%.0f", d/w}')
        printf "  %-34s %14s adet/sn" "negatif dentry uretim hizi" "$rate"
        awk -v r="$rate" 'BEGIN{printf "  (~%.2f GB/gun)\n", r*86400*192/1073741824}'
        echo "  yorum: hiz ~0 ise birikim gecmiste olmus, su an buyumuyor demektir."
        echo
        echo "  ayni penceredeki RECLAIM FARKI (PSI yoksa asil gosterge):"
        awk -v a="$v1" -v b="$v2" '
            BEGIN{
                n=split(a,A," "); for(i=1;i<=n;i++){split(A[i],p,"="); x[p[1]]=p[2]}
                m=split(b,B," "); nz=0
                for(i=1;i<=m;i++){
                    split(B[i],q,"="); d=q[2]-x[q[1]]
                    if (d>0){ printf "    %-26s +%s\n", q[1], d; nz++ }
                }
                if (nz==0) print "    hepsi 0 - bu pencerede hic reclaim olmadi"
            }'
    fi
    echo
fi

# ------------------------------------------------------ 6. kim uretiyor (-t)
#
# MALIYET NOTU - burasi onemli:
#   Syscall tracepoint'leri her cagrida tetiklenir, sadece basarisiz olanlarda
#   degil. Yani ucret, o syscall'i YAPAN surec tarafindan odenir.
#   Iki kademe var:
#     -t          : sadece sayac. Probe'da tek filtre + basarisizsa tek map
#                   artirimi. Cagri basina ~0.1-0.2 us. En pahali kisim olan
#                   str() HIC calismaz.
#     -t -c KOMUT : yol da toplanir, ama SADECE o komut icin. str() ile 96 bayt
#                   kullanici alanindan kopyalanir; cagri basina ~1-2 us, ve bu
#                   bedeli yalnizca adi verilen surec oder.
#   Once -t ile kim oldugunu bulun, sonra -c ile o surece odaklanin.
if (( TRACE == 1 )); then
    echo "ENOENT URETEN SURECLER ($TSEC saniye ornek, ftrace)"
    line
    T=/sys/kernel/tracing
    [[ -d $T/events ]] || T=/sys/kernel/debug/tracing
    INST="$T/instances/dchk$$"
    SCS=""; for sc in openat newfstatat statx; do
        [[ -d "$T/events/syscalls/sys_exit_$sc" ]] && SCS+="${SCS:+ }$sc"
    done
    # -n icin: tracefs okunamasa bile ne yapilacagini gosterebilelim.
    [[ -z $SCS ]] && (( DRY == 1 )) && SCS="openat newfstatat statx"

    # Kurulan her sey burada geri alinir - Ctrl+C ve hata dahil.
    cleanup_trace() {
        [[ -d $INST ]] || return 0
        echo 0 > "$INST/tracing_on" 2>/dev/null
        for sc in $SCS; do
            local e="$INST/events/syscalls/sys_exit_$sc"
            [[ -d $e ]] || continue
            echo 0 > "$e/enable" 2>/dev/null
            echo "!$HIST" > "$e/trigger" 2>/dev/null
        done
        if [[ -d "$INST/events/kprobes/dchk_gn" ]]; then
            echo 0 > "$INST/events/kprobes/dchk_gn/enable" 2>/dev/null
            echo "!${KHIST_FULL:-$KHIST}" > "$INST/events/kprobes/dchk_gn/trigger" 2>/dev/null
        fi
        # kprobe_events GLOBAL: sadece kendi probe'umuzu sil, digerlerine dokunma.
        [[ -n ${KPROBE_SET:-} ]] && echo "-:dchk_gn" >> "$T/kprobe_events" 2>/dev/null
        rmdir "$INST" 2>/dev/null
    }

    # Hist trigger cekirdek icinde toplar: ring buffer'a olay yazilmaz.
    # TUZAK: hist trigger'da event'in "filter" dosyasi gecerli DEGILDIR;
    #        kosul mutlaka "if ..." cumlesiyle verilmelidir.
    HIST="hist:keys=common_pid.execname:vals=hitcount:sort=hitcount.descending if ret == -2"
    KHIST="hist:keys=file:vals=hitcount:sort=hitcount.descending:size=4096"

    if [[ -z $SCS ]]; then
        if ! grep -q ' tracefs ' /proc/mounts 2>/dev/null; then
            echo "  tracefs bagli degil. Baglamak icin (kalici degil, reboot'ta kaybolur):"
            echo "    mount -t tracefs nodev /sys/kernel/tracing"
        else
            echo "  syscall tracepoint'leri gorunmuyor (root musunuz? CONFIG_FTRACE_SYSCALLS?)"
        fi
        RC=1
    else
        echo "  izlenen: $(for x in $SCS; do printf 'sys_exit_%s ' "$x"; done)"
        PIDLIST=""
        if [[ -n $TCOMM ]]; then
            PIDLIST=$(pgrep -x "$TCOMM" 2>/dev/null | tr '\n' ' ')
            if [[ -z $PIDLIST ]] && (( DRY == 0 )); then
                echo "  UYARI: '$TCOMM' adinda calisan surec yok, yol toplama atlanacak"
                TCOMM=""
            else
                echo "  yol toplama: $TCOMM (pid: ${PIDLIST:-<ornek>})"
            fi
        fi

        if (( DRY == 1 )); then
            echo
            echo "  --- tracefs'e yazilacaklar (KURU CALISMA, hicbir sey yapilmadi) ---"
            echo "    mkdir $INST"
            echo "    echo 8 > \$INST/buffer_size_kb   # hist ring buffer kullanmaz"
            for sc in $SCS; do
                echo "    echo '$HIST' > \$INST/events/syscalls/sys_exit_$sc/trigger"
                echo "    echo 1 > \$INST/events/syscalls/sys_exit_$sc/enable"
            done
            if [[ -n $TCOMM ]]; then
                cond="comm == \"$TCOMM\""

                echo "    echo 'p:dchk_gn getname_flags file=+0(%di):ustring' >> \$T/kprobe_events"
                echo "    echo '$KHIST if $cond' > \$INST/events/kprobes/dchk_gn/trigger"
                echo "    echo 1 > \$INST/events/kprobes/dchk_gn/enable"
            fi
            echo "    echo 1 > \$INST/tracing_on ; sleep $TSEC ; echo 0 > \$INST/tracing_on"
            echo "    # okuma: cat \$INST/events/*/hist"
            echo "    # geri alma: trigger'lari '!' ile kaldir, enable=0, -:dchk_open, rmdir"
            echo "  -------------------------------------------------------------------"
        elif [[ ${EUID:-$(id -u)} -ne 0 ]]; then
            echo "  root gerekiyor; olcum yapilmadi"
            RC=1
        else
            SLEEP_PID=""
            durdur() {
                trap - EXIT INT TERM
                [[ -n $SLEEP_PID ]] && kill "$SLEEP_PID" 2>/dev/null
                cleanup_trace
                echo "  olcum yarida kesildi; kurulanlar geri alindi" >&2
                exit "$1"
            }
            trap cleanup_trace EXIT
            trap 'durdur 130' INT
            trap 'durdur 143' TERM
            echo "  izleme alani hazirlaniyor (20 saniye surebilir; durdurma istegi bu adimdan sonra islenir)"
            mkdir -p "$INST" || { echo "  instance olusturulamadi"; exit 1; }
            echo 0 > "$INST/tracing_on"
            # Hist trigger cekirdek icinde toplar, ring buffer'a olay YAZMAZ.
            # Varsayilan 1410 kB/CPU cok cekirdekli makinede bosuna yer kaplar
            # (128 cpu -> ~176 MB). En aza indir.
            echo 8 > "$INST/buffer_size_kb" 2>/dev/null
            echo "  trace buffer: $(cat "$INST/buffer_size_kb" 2>/dev/null) kB/cpu x $(nproc) cpu"
            for sc in $SCS; do
                echo "$HIST" > "$INST/events/syscalls/sys_exit_$sc/trigger" 2>/dev/null
                echo 1    > "$INST/events/syscalls/sys_exit_$sc/enable"
            done
            if [[ -n $TCOMM && -n $PIDLIST ]]; then
                if echo "p:dchk_gn getname_flags file=+0(%di):ustring" >> "$T/kprobe_events" 2>/dev/null; then
                    KPROBE_SET=1
                    cond="comm == \"$TCOMM\""
                    KHIST_FULL="$KHIST if $cond"
                    echo "$KHIST_FULL" > "$INST/events/kprobes/dchk_gn/trigger" 2>/dev/null
                    echo 1 > "$INST/events/kprobes/dchk_gn/enable" 2>/dev/null
                else
                    echo "  UYARI: kprobe kurulamadi (getname_flags yok?), yol toplama atlandi"
                fi
            fi
            echo 1 > "$INST/tracing_on"
            # Arka planda beklenir: sinyal gelince bekleme bitmeden durulur.
            sleep "$TSEC" & SLEEP_PID=$!
            wait "$SLEEP_PID"; SLEEP_PID=""
            echo 0 > "$INST/tracing_on"
            echo
            printf "  %-22s %10s %14s\n" "KOMUT" "PID" "ENOENT"
            for sc in $SCS; do
                cat "$INST/events/syscalls/sys_exit_$sc/hist" 2>/dev/null
            done | awk '
                /^\{ common_pid:/ {
                    c=""; p=""
                    if (match($0, /common_pid: *[^[]*\[/)) {
                        c = substr($0, RSTART+11, RLENGTH-12); gsub(/^ +| +$/, "", c)
                    }
                    if (match($0, /\[ *[0-9]+\]/)) {
                        p = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", p)
                    }
                    n[c "\t" p] += $NF
                }
                END{ for(k in n) print n[k] "\t" k }' |
                sort -rn | head -n "$TOPN" |
                while IFS=$'\t' read -r cnt comm pid; do
                    printf "  %-22.22s %10s %14s\n" "$comm" "$pid" "$cnt"
                done
            echo "  ------------------------------------------------------------------"
            tot=$(for sc in $SCS; do cat "$INST/events/syscalls/sys_exit_$sc/hist" 2>/dev/null; done |
                  awk '/^ *Hits:/{s+=$2} END{print s+0}')
            printf "  %-22s %10s %14s  (~%s/sn)\n" "TOPLAM" "" "$tot" \
                   "$(awk -v t="$tot" -v s="$TSEC" 'BEGIN{printf "%.0f", t/s}')"
            if [[ -n $TCOMM && -d "$INST/events/kprobes/dchk_gn" ]]; then
                echo
                echo "  $TCOMM icin en cok BAKILAN yollar (open+stat+statx; var olmayanlar goze carpar):"
                awk '/^\{ file:/{ sub(/^\{ file: */,""); n=index($0,"}"); f=substr($0,1,n-1)
                                  sub(/ *$/,"",f); h=$NF; printf "    %10s  %s\n", h, f }' \
                    "$INST/events/kprobes/dchk_gn/hist" 2>/dev/null | head -n "$TOPN"
                drop=$(awk '/^ *Dropped:/{print $2}' "$INST/events/kprobes/dchk_gn/hist" 2>/dev/null)
                if [[ -n ${drop:-} ]] && (( drop > 0 )); then
                    echo "    (not: $drop kayit tabloya sigmadi - benzersiz yol cok."
                    echo "     Tekrar eden yollar yine de dogru sayilir, tekil olanlar duser.)"
                fi
            fi
            echo
            [[ -z $TCOMM ]] && echo "  yollari gormek icin: sudo $PROG -t -c <yukaridaki komut adi>"
            cleanup_trace; trap - EXIT INT TERM
            echo "  temizlik: instance kaldirildi, trigger'lar geri alindi"
        fi
    fi
    echo
fi

echo "OKUMA REHBERI"
line
cat <<'NOTE'
  * nr_negative / nr_dentry orani %90+ ise: bir sey surekli var olmayan yollara
    bakiyor. Bellek geri alinabilir, ama shrinker'in dolasacagi liste uzuyor.
  * Buyume hizi ~0 ise acil bir sey yok; gecmiste birikmis, oylece duruyor.
  * PSI 'some avg10' 0.00 civarindaysa bu onbellek su an kimseye zarar vermiyor.
    PSI yoksa (RHEL 9'da varsayilan kapali; 'psi=1' boot parametresi gerekir)
    -w penceresindeki RECLAIM FARKI ayni soruyu cevaplar: hepsi 0 ise reclaim
    calismiyor, dolayisiyla dentry onbellegi kimseyi bekletmiyor demektir.
  * Mudahale gerekiyorsa once KAYNAGI kesin. vm.vfs_cache_pressure yukseltmek
    (100 -> 150) semptomu bastirir; xfs_inode onbellegini de daha hizli atar,
    bu makinede xfs_inode kucuk oldugu icin riski dusuktur.
  * 'echo 2 > /proc/sys/vm/drop_caches' PRODUKSIYONDA KULLANMAYIN: dentry ile
    birlikte inode onbellegini de atar, XFS metadata okumalari yeniden diske
    iner ve Couchbase gecikmesi firlar.
NOTE
echo
exit "$RC"
