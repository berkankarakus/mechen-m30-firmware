# M30 çalışma checkpoint'i

Bu belge yalnızca güncel çalışma durumunu ve değişmez güvenlik kurallarını
tutar. Ayrıntılı kanıtlar ilgili `findings-*.md` belgelerinde, emulator
kapsamı [`qemu-coverage.md`](qemu-coverage.md) içinde tutulur.

## Güncel durum — 2026-12-17

Bu bölüm 2026-12-08 bölümünün üstüne eklenmiştir; eski bölüm yeniden
yazılmadı. Etiketler: VERIFIED / INFERENCE / UNKNOWN. SDK, Rockbox ve kardeş
çip belgeleri yalnızca ipucudur.

### Yeni belgeler ve araçlar

- [`findings-play-counter-feasibility.md`](findings-play-counter-feasibility.md)
  (yeni, bölüm 1–7): SD üzerinde yan dosyada parça sayacı. Dosya yazma API'si,
  parça anahtarı, parça değişimi/doğal bitiş ayrımı, kanca yeri, boş alan,
  var olan dosyayı açıp tek sektör güncelleme argümanları, anahtar
  güvenilirliği. Karar: koşullu.
- Sona eklenen bölümler: [`findings-eq-usound.md`](findings-eq-usound.md)
  (`usound.ap` komut kuyruğu ve statik girişin olmaması),
  [`findings-mmm-bp-fade.md`](findings-mmm-bp-fade.md) (stock
  `FUN_bfc11504` sonu-yoklama davranışı ve sınırları),
  [`findings-mmm-bp-music-bridge.md`](findings-mmm-bp-music-bridge.md)
  (`0x318` göndericileri), [`findings-auddev-driver.md`](findings-auddev-driver.md)
  (Rockbox ATJ213x karşılaştırması),
  [`option5-readiness-checklist.md`](option5-readiness-checklist.md)
  (ADFU/RAM-only ROM okuma fizibilitesi, cihaz normal çalışırken okuma).
- Yedi probe (`tools/ghidra/RunPlayKeyProbe`, `RunOpenFileSetupProbe`,
  `RunEofPathAProbe`, `RunEofPathBProbe`, `RunTrackChangeProbe`,
  `RunNextKeyProbe`, `RunTrackRepeatProbe`) ve
  `tools/ghidra/run_play_counter_probes.sh`: hash-pinned stock `music.ap` ve
  `mengine.ap` üzerinde koşuyor, 2026-12-17'de PASS.
- `tools/sort_card_folders.py` ve `tools/test_sort_card_folders.py`: klasör
  girdilerini isme göre yeniden sıralar (kuru çalıştırma, kurtarma, günlük).

### Düzeltmeler (eski varsayımlar yanlıştı)

- VERIFIED: `FUN_40094dd4` her parça açılışında değil, oturum başına bir kez
  çalışır. Oturum içi parça değişimi `FUN_400d4edc` yeni-parça dalında olur
  (`FUN_bfc16458`, mesaj `0x302`); dal durum biti kalıcıysa her tick
  yinelenir, ilk geçiş toplamı `0x9fc1541c = 0` yaptığı için `total != 0`
  koruması çift sayımı önler.
- VERIFIED bayt/talimat: sayaç kancaları `FUN_400d4edc` bankında
  (`0x400d4c00`, `0x400d50b8..0x400d5400`, 840 B) olmalı; `0x40494c00`
  bankında değil. İki havuz sözcüğü (`0x400d508c`, `0x400d50a0`) birer `lw`
  ile kullanılıyor. Tasarım yalnızca; koşulmadı.
- VERIFIED: stock ile community `FUN_bfc11504` farklıdır (`0x98c..0x99b`
  baytları); stock probe'ları `analysis/stock/fw/*` üzerinde koşar.
- INFERENCE: parça anahtarı (dizin kümesi + dizin içi ofset) taşıma, uzun ada
  yeniden adlandırma ve silinen girişin yeniden kullanımında değişir veya
  başka dosyayla çakışır; `sort_card_folders.py` ile sıralanan klasörlerin
  anahtarları değişmesi beklenir.

### Karar ve durum

- Sayaç: statik tasarım tamam, kod ve yama yok. Cihazda kalanlar: çalarken SD
  yazımı sırasında ses kesilmesi, `tol`, tekrar-tek kipinde yeni-parça biti,
  güç kesintisi, aynı anda açık tutamak sınırı.
- Sonraki-harf atlaması: tetik klasör listesinde menü tuşu uzun basış
  (paylaşılan tablo üzerinden `0x0108`); yalnızca tasarım var.
- USB ses: `usound.ap` bankının statik girişi yok (kernel/ROM tarafından
  çağrıldığı INFERENCE); ikinci ses yolunun açılması ve M30 DAC çıkışına
  ulaşması UNKNOWN; `0x116 = 1` denemesi kurtarma yolu kararını bekliyor.
- Fade-out: cihaz testi bekliyor (`Music/ZZ` dosyaları); statik olarak yanlış
  toplam süre ile erken decoder durması ayrılamıyor.
- ROM okuma: yalnızca fizibilite notu; hiçbir payload veya komut çalıştırılmadı.
- ROM'suz statik tarafta kalanlar: `0xb0`/`0x32d` olay üreticileri ve ROM dosya
  sistemi semantiği. `VM_READ`/`VM_WRITE` gövdeleri `ker_xsys.bin` içinde
  bulunup p-code'da sınandı; sentetik servis sınırları bölüm 30'da kayıtlı.
  Flash'a hazır güvenli paketleme/geri yükleme kapısı da kapanmış değildir
  (`option5-readiness-checklist.md`).
- Sayaç kancası tasarımı ve doğal bitiş yolları sonraki bölümlerde
  güncellendi; bu bölümdeki eski açık-iş listesi artık geçerli değil.

### Git durumu

Bu bölümdeki Git özeti, değişiklikler commit edilmeden önceki eski bir
çalışma ağacı anlık görüntüsüdür; dosya sahipliği veya güncel staged/untracked
durumu olarak kullanılmamalıdır. Güncel durum için `git status --short` çalıştır.
Kurallar değişmedi: cihaza, SD karta, firmware/HEX/analysis dosyalarına yazma
yok; commit/push yalnızca sahibi isterse.

### Ek — 2026-12-17, ikinci tur (SDK eşleştirmesi ve kart verisi)

Etiketler: VERIFIED / INFERENCE / UNKNOWN. Eski metin yeniden yazılmadı.

- [`findings-sdk-libc-vfs-match.md`](findings-sdk-libc-vfs-match.md) bölüm
  11–27: ses aygıtı/codec (uyuşmuyor, VERIFIED), güncelleyici dosya tüketimi
  (`.HEX` adı ayrıştırmadan önce `MECHEN_M30~.HEX` olur; `.FWU` adı özgün adı
  korur), `FWIMAGE.FW` başlık alanları (yamalanan üç alan SDK sabitleriyle
  birebir), bellek haritası (uyuşmuyor), tuş olay değerleri (`0x2000`,
  `0x1000`, `0x800`, tuş `0x80` = SDK `KEY_RETURN`), `fsel` kaynağından tekrar
  modları (yalnızca ipucu), kullanıcı listesi düzeni (3 liste × 100 düğüm ×
  256 bayt, başlık +8/+0x0a/+0x0c/+0x0e, düğüm bayrağı +0, anahtar +0x10/+0x14,
  başlık +0x68, konum bloğu 0xa0 bayt).
- Kart verisi (yalnızca okuma): `USERPL1.PL` çözüldü; anahtarı güncel
  `MUSIC.LIB` kaydıyla birebir eşleşti. Kütüphane kaydında `+0xa8` etkin
  bayrağıdır (1 etkin, 2 silinmiş). `+0xa9..0xf1` 73 bayt = dizin yolu zinciri
  (9 × (küme, ofset) + son kullanılan indeks baytı).
- Anahtar = dosyanın dizin girdisi kümesinin fiziksel konumu (bir klasörde
  11/11 adım girdi boyutlarına eşit). İki kütüphane kopyası arasında 3.998
  anahtarın 0'ı sağ kaldı; `tools/sort_card_folders.py` her anahtarı
  değiştirir. Sayaç tasarımı: anahtar + uzantı + başlık sakla, bayat anahtarı
  ada göre yakala (`findings-play-counter-feasibility.md` bölüm 14, 14.1).
- Düzeltmeler: dosya sistemi op 8 = remove, op 0x13 = hidden attribute;
  `0xbfc16bb1` çekirdek girişi (QEMU notlarındaki "timer" etiketi kullanımı
  anlatır); "`+0xa8 = 2`" notu kütüphane kaydına aittir, liste düğümüne değil;
  bölüm 20'deki başlık ofseti +0x68'dir.
- Hâlâ UNKNOWN: katman tamponundaki son çift ofseti, silinmiş girdi
  boşlukları (ham birim okuması gerekir), `fsel` kütüphane gövdeleri, tekrar
  modu eşlemesi, SD yazma güvenliği, USB ikinci ses yolu, ADFU girişi.
- Karar bekleyenler: sayaç sıralama betiğinden sonra da yaşasın mı; sayaç
  birleştirme aracının eşleştirme kuralları.
- Git: tüm bu dosyalar `git add` edildi, commit yok, push yok.

- Düzeltme (2026-12-17): yukarıdaki ve bir önceki bölümdeki "kernel
  `VM_READ`/`VM_WRITE` gövdeleri ROM'suz kapanmaz" ifadesi kayıt servisi için
  yanlıştı: kod `ker_xsys.bin` içinde (2.048 bayt, `0xbfc19580`, SHA-256
  `deaf67ed...2988`). `tools/ghidra/run_vm_record_service_probe.sh` PASS
  (yazma: 8 bayt yük + 4 bayt kontrol eki = 12 bayt; bozuk ek → `-1`; ofsetli ve
  çok seçicili okuma). Hâlâ sentetik: seçici eşleme servisi, yazma arka ucu,
  memcpy, hata yazdırma. Ayrıntı: `findings-sdk-libc-vfs-match.md` bölüm 30.

- Ek (2026-12-17, üçüncü tur; ayrıntı `findings-sdk-libc-vfs-match.md` bölüm
  31–41 ve `findings-play-counter-feasibility.md` bölüm 14–15):
  - `fsel` kütüphanesi `mengine.ap` içinde (bankalar `0x7a05....`, `0x7b..`;
    banka tablosu ilk boş girdide kesilmemeli, `LoadAP.java` gibi boşları
    atlamalı). Tekrar modu anahtarı (`FUN_7b068000`) beş dalıyla SDK kaynağıyla
    aynı; mod değeri alt yarım bayt, karıştırma üst yarım bayt.
  - `FUN_601911b4` seçici 1 döndürünce eski/yeni konumu karşılaştırmadan yeni
    parça bitini kaldırır; doğal bitiş zinciri `FUN_bfc11504` → `FUN_60191368`
    → `FUN_601911b4(4)`. Tek parça tekrarında her tur yeni parça sayılır.
  - Uygulama yol tamponu `0x9fc15584` (tür baytı), blok `0x9fc15588`, anahtar
    `0x9fc15590/94`; kaydedilmiş kopya `0x9fc15628`; VM kaydı `0x70000` aynı
    tamponun ilk `0xa4` baytı (envanterdeki UNKNOWN kapandı). `0x302` yanıt
    türü: 0/1 dizin (0x60), 3/4/8 kütüphane (0x70), 9–11 favori (0xa0, başlıklı).
  - Durum bloğu `0x9fc156cc` bayt 0 = çalma durumu (SDK kodlaması); sayaç
    kuralları (önceki parçayı say, durum "dur" ise sayma, süre eşiği) sayaç
    belgesi bölüm 15'te, hiçbiri kurulmadı.
  - Ham dizin dökümü (owner `dd`, salt okunur): anahtar = dizin girdi kümesinin
    fiziksel konumu; boşluklar macOS `._` girdileri; yol bloğu = (dizin kümesi,
    çocuk girdi ofseti) zinciri. `._` girdileri gizli (`0x22`); oynatıcının
    bunları listeleyip listelemediği cihaz kontrolü.
  - Süreç dersi: yeni bulgu yazmadan önce `docs/` içinde adres/işlev adı
    aranmalı (kayıt `0x70000` envanterde zaten vardı).

- Ek (2026-12-17, bölüm 42–43; `findings-sdk-libc-vfs-match.md`):
  - Bölüm 42: müzik uygulamasının kendi listesinden seçimde `FUN_40394ca0`
    yol tamponunu (`0x9fc15584`) motor değişiminden ÖNCE yeni parçayla
    yazar. Yeni parça biti göründüğünde tampon yeni parçayı tutar; bu yüzden
    sayaç kancası her tick'te kendi anahtar ve geçen süre kopyasını
    tutmalıdır (sayaç belgesi 15.2, 15.1 yalnızca motor kaynaklı değişimler
    için geçerli).
  - Bölüm 43: kanca durumu için 9 bayt (tür baytı + 8 bayt anahtar)
    kanıtlanmış serbest RAM yok. `music.ap` ve `mengine.ap` BSS arası 392
    baytlık boşluk (`0x9fc15a78..0x9fc15c00`) `music.ap` havuz sözcükleriyle
    kullanılıyor, serbest değil. Geçen süre için yeni RAM gerekmez
    (`0x9fc15420`, sıralama INFERENCE). Açık tasarım riski; kurulum kararı
    öncesi hesaplanan adresleri de kapsayan tarama gerekir.

- Ek (2026-12-18; hiçbiri kurulmadı, yama/bayt üretilmedi):
  - Sayaç belgesi 16–16.5 (`findings-play-counter-feasibility.md`): sahip
    kararları: sayaç parçanın yarısında artsın (olmazsa sonda); repeat-one
    varsayılanı "her döngüde yarıyı geçince bir kez"; sort sonrası eşleştirmeyi
    sahip kendi betiğiyle yapar; toplam süre 0 ise sayılmaz (seçenek A). Kanca
    tasarımı: tick'te `2*geçen >= toplam`, toplam hücresi (`0x9fc1541c`) yalnızca
    now-playing boyayıcısı doldurur, bu yüzden kanca `0xbfc16485` saplamasını
    kendisi çağırır (INFERENCE). "Sayıldı" bayrağı için `0x9fc15418` bit `0x40`
    veya `0x10000` ve üstü `music.ap` içinde kullanılmıyor (INFERENCE; dış okuyucu
    UNKNOWN). İkinci göz isteği: `0xbfc16485 = 0x32c` ve bit `0x40` boş iddiaları.
  - sdk-match 44: toplam süre kaynağı (`0x32c`, motor durumu `+0x14`);
    favori yinelenen denetimi `FUN_71052500` anahtar (8 bayt) karşılaştırır;
    sıralama sonrası anahtar değişir, anahtar yeniden kullanımı yanlış "var"
    reddi doğurabilir.
  - USB op-4 / DMA (`findings-eq-usound.md`, iki yeni alt bölüm): `mmm_pp.al`
    op-4 isteği `a1 = 0x9fc2e000 + slot*0x200`, `a3 = 4`; `usound.drv` tüketicisi
    `0x9fc24000` halkasından DEĞİL `0x9fc34000` hazırlama alanından kopyalar;
    halkadan hazırlama alanına kopya yapan kod derlemde yok (literal tarama);
    `udisk.drv` op-4 TX tarafıdır. DMA başlatma yazmaç sırası ve aud_dev
    durumu ile `0x9fc34000` çakışması (mevcut probe PASS) kayda geçti. Kulaktan
    ses çıkışı UNKNOWN.
  - `<` tuşu (`findings-artwork-start.md` 3.1–3.4): düzeltme: UI işleyici
    `FUN_bfc16718` içinde indeks azaltma yalnızca `0x4000` alt öğe kipinde;
    sıradan parçada yalnızca `0x319` gönderilir. Motor STOP (`0x312`) sonra
    PLAY (`0x311`, mod 0) dosyayı kapatıp yeniden açar, kesme noktası kullanmaz
    (baştan başlar, INFERENCE). `_stop` bildirimleri yan etkisiz. Uygulama yeri
    önerisi: işleyicinin havuz sözcüğüne (`0xbfc16810`) küçük sarmalayıcı;
    boş yer adayları `0xbfc16bbc` (68 B) ve banka kuyrukları. Cihaz doğrulaması
    gerekir.
  - Ek-2 (2026-12-18, devam; kurulmadı, yama/bayt yok): `<` tuşu 3.5–3.12
    (`findings-artwork-start.md`): 3.5 düzeltme (`0x1b14` listesi havuz bölgesi,
    dağıtıcı `FUN_60090d64`), 3.6/3.7 yoklama hızı düzeltmeleri, 3.8 stok
    p-code, 3.9 STOP gönderen yer (yalnızca alt öğe tick işlevi), 3.10–3.12
    sarmalayıcı kaynağı (`tools/prev_restart/`) ve yerleşim denetimi.
    Doğrulama: `tools/ghidra/run_prev_restart_probe.sh`.
  - Harf atlama (`findings-scroll-static.md`, `tools/letter_jump/`): çekirdek
    mantık (host testleri `run_tests.sh`), dizin arama çağrı biçimi
    (`FUN_780db49c`, `run_dir_seek_probe.sh`), giriş kancası + bırakma
    koruması (`run_letter_jump_hook_probe.sh`, 13 durum), tuş tablosu kopyası
    (`run_letter_jump_key_table_probe.sh`: yalnız tuş `0x80` uzun basış
    `0x108 -> 0x2707`). Kalan: tarama işlevi (ev bilgisayarı derlemesi) ve
    cihaz kontrolü (uzun basış olayı tür `0x1000` ile gelir mi).
  - Sayaç 16.6/16.7 ve 17: saplama kimliği bayt düzeyinde; `0x9fc15418` harf
    taraması; yarı nokta tespiti `tools/play_counter/tick_hook.S` +
    `run_tick_count_probe.sh` (PASS). Sidecar yazıcısı yok, SD yazma güvenliği
    cihaz sorusu. İkinci göz: kanca çağrı yeri `0x401150e2` (4 baytlık doğrudan
    `jal`), banka kuyruğu `0x400d4c00`.
  - Otomatik indeksleme (`findings-index-guards.md`, 2026-12-18 bölümleri):
    sahip raporu: kart kapalıyken takılırsa indeksleme başlamıyor; yalnızca
    çalışırken gelen `0xb0` olayı başlatıyor (üretici `key.drv`
    `FUN_29009998`, tüketici her uygulamada `0xb0 -> 0x861c`, yedi dosyada aynı
    `li v0,34332` komutu). `+0x11` bayt NOP varyantı gözlenen davranışı
    ÇÖZMEZ (yalnızca iletişim kutusu yolu) ve belgede geri çekildi;
    `+0x11/+0x12` okuyucu taraması: tek okuyucu `music.ap` `0x40294fc6`.
    Probe: `run_card_event_clear_probe.sh`. Firmware değişikliği önerilmiyor;
    pratik çözüm kartı kapalıyken değiştirmek.
  - Sınır: ROM okuma ve ADFU girişi araştırması bu çalışmada yapılmadı
    (`option5-readiness-checklist.md` kavramsal kalır); codex da bu yönde
    firmware taraması üretmemeli.

## Güncel durum — 2026-12-08

Bu tarihte çalışma dalı `main`; aşağıdaki 2026-11-25 dal/worktree bilgisi
tarihsel checkpoint'tir.

| Konu | Düzey | Bugünkü sınır / sonraki kanıt |
| --- | --- | --- |
| Custom slider → RAM kaynağı → `{7,7}` mesajı | VERIFIED (sentetik servisli p-code) | Gerçek DSP ses etkisi için cihaz gözlemi gerekir. |
| Config varsayılanları → EQ builder → aud_dev | VERIFIED (ayrı MIPS16 p-code probe'ları, sentetik servislerle) | Off ve Custom(0) için 16 bant aynı; çıkış kazancı alanı Off `00000000000000000000`, Custom(0) `fbffffff020000001e00`. Ön ayar selector 1–6'nın her biri farklı bant çıktısı verdi. Tek bir ortak SHM örneğinde uçtan uca koşulmadı; ses etkisi için cihaz gözlemi gerekir. |
| Config öğesi `0x96` → state `+0x18` → DAE `+2/+3` → op `0x47`, id 3 çağrısı | VERIFIED (ayrı MIPS16 p-code probe'ları, servisler sentetik) | `tools/ghidra/run_config_item96_shm_probe.sh` ve `run_config_to_mengine_dae_chain_probe.sh` PASS: öğe 0/1/2 için DAE ve MEngine yerel yapı `+2/+3` sırasıyla `00/01`, `01/00`, `00/01`; builder bu baytları koruyor. Kernel op `0x47` işaretçiyi kaydediyor, `0x49` aynı işaretçiyi döndürüyor. ROM dağıtıcısı ve flash servisleri sentetik/INFERENCE; gerçek kalıcılık UNKNOWN. |
| Kalıcı state `+0x18/+0x19` yazarları | BOUNDED VERIFIED / UNKNOWN | Ana ve supplemental hash-pinned taramalar 11 community AP’de toplam 3.500 işlevi sıfır decompile hatasıyla kapsadı. `+0x19` yazarları music/mainmenu/MEngine'de bulundu; id `0xf0000` için config'te iki, MEngine ilk kurulumunda bir op-`0x13` çağrısı doğrulandı. Hash-pinned p-code'da `FUN_40054ccc` geçerli id-0 kaydının `+0x18=0,+0x19=7` alanlarını korudu; `FUN_40014fac` selector 0..7 için `+0x18=1` değerini koruyup selector ve Custom baytlarını op-`0x13` çağrısına verdi. Flash okuma/yazma servisleri sentetik/intercept edildi. `card/cards.drv` içindeki hizalı sabitler SD-kart geometri kodunda veri olarak kullanılıyor veya rolü belirsiz; `aud_dev.drv` eşleşmesi hizasız tablo baytları, `kernel.drv` A7 eşleşmesi xref'siz. Bunlar yeni bir DAE yazarı göstermiyor. Başlatıcı sonrası hedef blok `+0x18` yazarı bulunmadı; dolaylı/whole-block ve taranmayan kod yolları UNKNOWN. [`findings-persistent-dae-writers.md`](findings-persistent-dae-writers.md). |
| Mainmenu EQ kaydının kaynak baytları | VERIFIED (MIPS16 p-code, sentetik servis sınırı) | `tools/ghidra/run_mainmenu_eq_save_probe.sh` gerçek `FUN_40014fac` gövdesini selector `0..7` ile çalıştırdı. Önce menü sırası (`id=0x10000,len=0x22`), sonra settings (`id=0,len=0x38,op=0x13`) çağrısı geliyor; `+0x19` selector ve `+0x2c..+0x32` Custom baytları aynen kaynak blokta. Host EQ oturumu artık Off/preset/Custom selector `0..7` seçimini ve çıkışta kaydını modeller. Save-enable baytı ve kalıcı servis sentetik; gerçek flash commit'i ve UI'dan çıkış yaşam döngüsü UNKNOWN. Ayrıntı [`findings-eq-selector-writer.md`](findings-eq-selector-writer.md). |
| MUSIC.LIB seedsiz stock MIPS16 koşusu | VERIFIED (QEMU; sentetik metin servisi) | 2026-11-19 koşusu repoda kayıtlı: ALLSONG 3963/4000; diğer indeks sayımlarıyla birlikte ayrıntılar [`findings-music-lib-node-format.md`](findings-music-lib-node-format.md) içinde. Bu, gerçek ROM dönüştürücüyü tanımlamaz. |
| USB `SET_INTERFACE`, format, SET_CUR ve USOUND ses durumu | VERIFIED (hash-kilitli MIPS16 p-code / QEMU; MMIO ve dispatch sentetik) | `run_usound_set_cur_to_dac_probe.sh`: gerçek SET_CUR `0xf1c8` değerini yazar; aynı RAM’de doğrudan çağrılan aday op-0 snapshot `+0x14=1`, `+0x18=0xf1c8` üretir; ardından USOUND AP poll bunu seviye `0x10` ve `drv_dac` op 1 argümanı `0x74` olarak işler. Host `UsbAudioControlState.get_usound_volume_dac_calls` saklı entity `0x09`/selector-channel `0x0200` değerini `DacCall`'a bağlar; changed bayrağı ve mod çağıran tarafından verilir. Aday snapshot fonksiyonuna doğrudan dallanma gerçek kernel module dispatch değildir; dispatch INFERENCE, USB MMIO ve DAC etkisi sentetik. `run_usound_set_cur_state_join_probe.sh` ayrıca `0x1234` değerini sınar. `run_usound_interface_probe.sh`: yalnız `(interface=1, alt=1)` dört ring alanını temizliyor; alt 0, 2 ve 255 ACK edilip alanları koruyor (p-code, sentetik MMIO); GET_CUR 48 kHz döndürüyor. `run_usound_rate_to_dac_probe.sh`: 44.1/48/96 kHz örneklerinde snapshot rate 44/48/96 oluyor, fakat test edilen AP poll yolu aynı ses seviyesi op-1 DAC çağrısını yapıyor; rate-specific DAC op görünmüyor. Bu yalnızca poll yolu için VERIFIED, diğer frekans yolları ve fiziksel DAC etkisi UNKNOWN. Host modeli descriptor dışı değerleri fail-closed reddeder. `run_qemu_usound_ep0_stream_probe.sh`: producer 16-bit 192 B ve expanded 24-bit 144 B input'la 0x3780 ring'i dolduruyor; byte dönüşümü ve DMA argümanları kontrol edildi. Fiziksel USB/DAC ses etkisi UNKNOWN. |
| `mmm_pp.al` modül-5/op-4 çağrısı ve aday USOUND tüketicisi | Çağrı/tablo baytları VERIFIED; op-`0x21` kayıt davranışı VERIFIED, callback teslimi ve aktif sürücü UNKNOWN | `run_mmm_pp_usound_consumer_route_probe.sh` PASS: `mmm_pp.al` modül `0x05`, op `0x04` çağırıyor. `usound.drv` ve `udisk.drv` ikisi de slot `0x05` bildiriyor; tablo[4] hedefleri farklı (`FUN_bfc31654` ve `FUN_bfc30f38`). UDISK wrapper'ı hash-pinned talimatlarla pointer-cell `0xbfc30f54` → `FUN_bfc312c0` çağrısını doğruluyor. Çağrı argümanları USOUND tüketici şekliyle daha uyumlu (INFERENCE), çalışma anındaki etkin sürücü UNKNOWN. Yeni `run_mmm_pp_callback_registration_probe.sh` p-code koşusu, `FUN_68012eb0` gate'i açıkken callback pointer `0xbfc13599`'un kernel slot `0x0f`, op `0x21`'e `(ptr,2,0)` olarak verildiğini ve sentetik dönüşün `state+0xb0`'a yazıldığını doğruluyor; op `0x21`'in kernel etkisi ve callback'i gerçekten çağırıp çağırmadığı UNKNOWN. Bu pointer, ayrı statik probe'da op-4 çağrı gövdesini içeren `FUN_bfc13598` girişine denk geliyor. `FUN_bfc13768` worker'ının callback'i `FUN_68052d00` ise koşullu olarak modül `0x0c` op `0x0c`/`0x12` çağırıyor; bu ayrı yoldur. Producer ring–tüketici `0x9fc34000` bağlantısı UNKNOWN; bulgular USB-DAC ses yolunu kanıtlamaz. |
| Kernel op `0x21` callback kayıt tablosu | VERIFIED (MIPS16 p-code; IRQ ve debug-print sentetik) | `run_kernel_timer_registration_probe.sh` PASS: op `0x21` gerçek kodu 6+5 yuvalı iki tabloya callback ve iki `a1` yarım sözcüğü yazar, `0..10` indekslerini döndürür; dolu tablo `0xffffffff` döndürüp debug-print çağırır. `a1=0` girişini sonraki kayıt tekrar kullanır. Callback’in gerçekten çağrılması ve PD196 `SET_IRQ_TIMER1` adının M30 anlamı UNKNOWN/INFERENCE. Ayrıntı [`findings-kernel-op-table.md`](findings-kernel-op-table.md#kernel-operation-0x21-callback-registry). |
| Community `music.ap` mode-4 advance callback'i | VERIFIED (MIPS16 p-code; dört harici helper ve resident sender sentetik) | `run_asrc_advance_callback_probe.sh` gerçek `FUN_405151a0`'ı patch'siz çalıştırdı: state `0x9fc15418` bit `0x4000`, flag word `0x9fc15580` mask `0xcec`, gönderim isteği `{0x304, payload 0x44}`. Harici helper dönüşleri `0,1,0,0`; queue teslimi, decoder/ASRC ve duyulur sonuç UNKNOWN. |
| Mode-4 `0x304` payload'ının MEngine tüketimi | VERIFIED (ayrı producer/consumer MIPS16 p-code koşuları; aktarım ve alıcı status'u sentetik) | Producer'ın `0x44` baytı gerçek `FUN_60110ddc`'ye verildi: synthetic status 2 ve önceki `+0x2c=2` ile state `+0x2b/+0x2c/+0x2e = 00/04/40`; `mmm_mp` `0x1c` isteği yok. Bu iki probe tek runtime/queue teslimi değil. |
| MEngine `FUN_60191368` geçiş kararı | VERIFIED (9 MIPS16 p-code durumu; stop/readiness/advance/idle/`_play` sonuçları sentetik) | `run_mengine_file_switch_probe.sh` gerçek gövdeyi çalıştırdı. Stop/readiness hatası status 1, mode-4 dışı advance hatası status 2 döndürüp kontrol baytını koruyor; ana dala ulaşınca aktif için `0`, pasif için `1` yazılıyor. Aktif+idle false dalı ayrıca iki idle alanını temizliyor. Stop yardımcısına her testte `0x78` gidiyor; semantiği UNKNOWN. Host modeli bu bayt yazımlarını ve koşullu idle temizliğini kapsıyor. Ayrıntı [`findings-mmm-bp-music-bridge.md`](findings-mmm-bp-music-bridge.md). |
| MEngine `FUN_601910b0` stop helper | VERIFIED (6 MIPS16 p-code durumu; module-`0x0f` dönüşleri sentetik) | `run_mengine_stop_helper_probe.sh` gerçek helper ve `0x1a` hata callback zincirini çalıştırdı. State 4'te `0x20`, ardından `0x16`, `0x1a`, `0x12`; hata dalında gerçek `FUN_600910e8` `0x1d` sorgusu yapıp `FUN_60091070` ile sonucu state `+3`'e normalize ediyor. `0x78` yalnızca `1` ile karşılaştırılıyor; timeout değil. Probe `a3=0` kullandı, üst çağrının çalışma zamanı değeri UNKNOWN. Ayrıntı [`findings-mmm-bp-music-bridge.md`](findings-mmm-bp-music-bridge.md). |
| EQ slider azaltma sınırı | VERIFIED (sentetik UI servisli MIPS16 p-code) | `tools/ghidra/run_mainmenu_eq_slider_probe.sh` PASS: SLTI için MIPS16e işaret genişletmesi override edilerek `−3` tabanı ölçüldü; test girdileri `−3…+3`. Fiziksel tuş ABI'si sentetik. |
| aud_dev tablo indeksi 18, örnekleme hızı sınırı | VERIFIED (sentetik kopya servisli p-code) | `tools/ghidra/run_auddev_idx18_rate_probe.sh` altı koşuda PASS: 48.000 Hz'de iç EQ bayrağı `cfg+0x3a=1`, 48.001/96.000 Hz'de `0`; her hızda 16 bant yine kopyalanır. DSP ses etkisi UNKNOWN. |
| aud_dev `cfg+0x40` DRC bayrağı | VERIFIED (sentetik kopya servisli p-code) | `tools/ghidra/run_auddev_idx18_drc_probe.sh` altı koşuda PASS: `dae_cfg+0xc=1` iken 48.000 Hz'de `cfg+0x40=1` kalır; 48.001/96.000 Hz'de hız dalı sıfırlar. `+0xc=0` bütün hızlarda alanı 0'a kopyalar. 16 EQ bandı her koşuda kopyalanır. |
| aud_dev kazanç toplamasında 16-bit sarma ve factory erişilebilirliği | VERIFIED arithmetic; factory girişinde erişilemiyor | `0x7ff0 + 0x20 → 0x8010` gerçek MIPS16 p-code çıktısı. Elde edilen 17 `config.bin` kopyasının factory band kazançları `-80..+60`; taze geçersiz DAE kaydı `+0xc6=0` ile başlatılıyor. Kullanıcı kaydındaki `+0xc6` aralığı ve sonraki yazarlar UNKNOWN; ayrıntı [`findings-auddev-driver.md`](findings-auddev-driver.md). |
| Config `0x20000` bloğu geçerlilik koşulu ve `0x2f0000` bayrağı | VERIFIED (sentetik kayıtlı p-code) | Stock/community `config.ap` için 27'şer koşul: magic yalnız `0x55ac` iken kabul edildi; `+0x02..+0x13` baytları tek tek değişince geçerli kaldı. 0x13-byte kayıt bayrağı kurdu, 0x14/0x15-byte kayıtlar kabul edildi. Uzunluk sonucu sentetik flash servisinin kısa okuma varsayımına bağlı. Geçersiz kayıtta `0x10000` bir kez yazılıyor; cihazdaki upgrade etkisi UNKNOWN. [`findings-index-guards.md`](findings-index-guards.md). |
| `mmm_mp.al` decoder format code → DSP filename | VERIFIED (MIPS16 p-code; open/fill sentetik) | Kod `3` `adWAVH.dsp`, kod `4` `adFLAC.dsp` açma isteğine gidiyor; ikisi de 48/96 kHz context'te aynı. Flag `1` iken ikinci DSP 48 kHz'de `adppdrc.dsp`, 96 kHz'de `audiopp.dsp`. 96 kHz FLAC'in yüklenmesi/çözülmesi kanıtlanmadı; `run_mmm_mp_dsp_start_probe.sh` 12 koşu PASS. |
| `.al` modüllerinde komut `0x19` PLAY / `0x1c` STATUS | VERIFIED statik decompile; kapsamı sınırlı | Eşleşme `mmm_mp.al`'de: `FUN_bfc13864` → PLAY handler `FUN_68012da0`; STATUS `0x18` baytlık snapshot. `mmm_pp`, `mmm_bp`, `mmm_mr` dispatcher'larında bu dallar yok; `mmm_id` sonucu yalnız giriş noktasına özgü. `adhifi.al` dispatcher'ı çözülemedi. Altı stock/community ikilisi hash-identical. |
| Kart değişiminin `0xb0 → 0x861c → playlist.ap` yolunu tetiklemesi | INFERENCE | `0xb0` üreticisi bulunmadı; ROM/çekirdek gövdesi veya cihaz olay izi gerekir. |
| `0xb0 → 0x861c → {0x201, app 10, param}` AP zinciri | VERIFIED (sentetik servisli p-code) | `tools/ghidra/run_music_b0_app10_handoff_probe.sh` PASS: durum `0x10/0x07/0x00` için param `0x42/0x82/0xc2`. Mesaj üreticisi ve cihazdaki indeksleme etkisi UNKNOWN. |
| MUSIC.LIB `TERMINAL_OOR_ZERO` ile iki 4.000 kayıtlı kütüphanenin indeks tabloları | VERIFIED (stock MIPS16 + sentetik dönüştürücü) | Gerçek dönüştürücü kuralı UNKNOWN; gövde için ROM gerekir. Seedsiz koşu aşağıda zaten kayıtlıdır. |
| `0xb0` mesajının üreticisi ve kart takma bağlantısı | UNKNOWN | ROM/çekirdek gövdesi veya cihaz olay izi gerekir. |
| Off / Custom(0) farkının duyulması | UNKNOWN | Cihaz gözlemi gerekir; p-code yalnızca aud_dev'e giden baytları ölçebilir. |
| DSP'nin filtreleri ses çıkışına uygulaması | UNKNOWN | Cihaz gözlemi veya DSP/donanım içeriği gerekir. |
| `mmm_pp.al` `FUN_68013258` DSP dosya adı seçimi | VERIFIED (MIPS16 p-code; açma servisi sentetik) | `tools/ghidra/run_mmm_pp_dsp_select_probe.sh` PASS: SHM `+2=0` → `adppext.dsp`, sıfır dışı → `audiopp.dsp`; iki dalda ilk açılış `adWAVH.dsp`. Gerçek dosya yükleme etkisi ROM/kernel gerektirir. |
| `usound.drv` format bayrağı geç değişirse descriptor/endpoint ayrışması | VERIFIED MIPS16 p-code; çağrı sırası ve servisler sentetik | `setup → op 3 flag 0→1 → SET_CONFIGURATION`: descriptor 16-bit/200 bayt olarak kalırken endpoint 24-bit/800 bayt ayarlanıyor. `usound.ap` ana girişi `0x115`'i yeniden okumuyor; normal cihaz olay yolunun bu sırayı üretmesi UNKNOWN. [`findings-eq-usound.md`](findings-eq-usound.md). |
| `kernel.drv` slot `0x0f` işlem tablosu (77 giriş, dosya `0x200`) | VERIFIED (dosya baytları); ROM dağıtıcıya bağlantı INFERENCE | 29 ROM, 34 bankalı, 11 resident, 2 segment dışı (`VM_READ/VM_WRITE` `0xbfc19bad/cbd`), 1 boşluk. İlk 67 giriş PD196 `kernel_cmd_e` sırasıyla uyuşuyor (SDK yalnızca ipucu). `FindStubCalls` AP-side taraması 17 benzersiz imajda sabit `a3=0x3e` veya `a3>=0x4d` adayı bulmadı; `.drv` taranmadı ve register/hesaplanmış `a3` ile PC-relative olmayan başvurular kapsama dışı. Bu nedenle indeks sınırı falsifiye edilmedi, H4 tam corpus için açık. Slot `0x10/0x11` için sağlayıcı yok. Ayrıntı: [`findings-kernel-op-table.md`](findings-kernel-op-table.md), model `tools/sim/kernel_ops.py`. |
| Kalıcı kayıt kimliği envanteri | VERIFIED statik decompile; servis semantiği kısmen UNKNOWN | 11 community AP'de literal id/uzunluk çağrıları listelendi. `0x70000` için yeniden açılışta korunma cihaz gözlemiyle bildirildi; `+4` kayıt alanı app'in launch parametresinden ayrıdır. `0x201` parametresi manager'dan AP girişine aktarılır; music `0x9fc15436`, browser `0x9fc154dc` baytına saklar. `0x40000` seeder'ı `music.ap`; `0xb0000` alarm kaydı yorumu INFERENCE. `0xc0000+0x17`, setting'in üç durumlu `id 0 +0x1f` değeriyle beslenir; gerçek kalıcı yazma yolu UNKNOWN. `config.ap`, `0x20000` geçersizken `0xd0000` için op `0x13`'e 14 sıfır baytlık tampon veriyor. `0xd0000` ilk sözcüğü muhtemelen playlist tarama sonucu (INFERENCE); `0x200` erişim boyu ve kalan sözcükler UNKNOWN. Op `0x12/0x13` çağrı değerleri VERIFIED; `VM_READ/VM_WRITE` adları PD196 eşleşmesine dayalı INFERENCE, M30 handler gövdeleri yok. [`findings-persistent-record-inventory.md`](findings-persistent-record-inventory.md). |
| `config.bin` literal öğe envanteri ve ortak başlatıcılar | VERIFIED statik decompile + hash-kilitli bin; adsız öğelerin anlamı UNKNOWN | Literal getter çağrıları için alt sınır envanteri; `0xc8..0xe0` settings kaydı ve `0x82..0xa6` DAE kaydı alan eşlemeleri eklendi. Alan isimleri yorumlanmadı. [`findings-config-item-inventory.md`](findings-config-item-inventory.md). |
| `manager.ap` module `0x40`, selector 3 | VERIFIED (statik çağrı zinciri + hash-kilitli MIPS16 p-code; modül/gecikme dönüşleri sentetik) | Gelen `0x208` mesajı poll'u çağırır; `{0xff00, &byte, 4, 3}` sorgulanır, sentetik sıfır-dışı dönüş kernel op `0x31` ile 5 tick bekletir, sentetik sıfır çıkar ve bayt cevap `+4` alanına kopyalanır. Host break-0 sınırı artık `0x40` kimliğini gözlenen ABI olarak kaydediyor ama etkiyi çalıştırmıyor. Selector 3'ün M30'daki anlamı ve `0x208` mesajının dış anlamı UNKNOWN; SDK'nın slot `0x40` aile adı yalnız ipucudur. [`findings-kernel-op-table.md`](findings-kernel-op-table.md#managerap-module-0x40-selector-3). |
| `manager.ap` `0x201` → config entry parametresi | VERIFIED (gerçek manager p-code + kernel loader decompile; hizmetler sentetik) | App ID 11 gerçek manager ad tablosundan `config.ap` olarak çözülür. Mesaj `+5`, kernel slot `0x0f` op `0` çağrısının `a2` argümanıdır; op `0` yükleyicisi bunu AP girişine `a0` olarak geçirir. `0x00` ve `0x7e` sentetik mesajlarıyla aktarım ölçüldü. Config'i sıfır parametreyle hangi gerçek kod yolunun başlattığı UNKNOWN; hizmet yan etkileri sentetik. [`manager-201-launch-parameter-2026-12-01`](evidence/manager-201-launch-parameter-2026-12-01/README.md). |
| Kernel op `0x43/0x44` | VERIFIED (hash-pinned MIPS16 p-code; IRQ ve memcpy sentetik); AP kullanımı UNKNOWN | `run_kernel_copy_registry_ops_probe.sh` PASS: `0x43` ayrı dört-yuvalı `0x13d38` tablosuna kayıt yazar, `ptr+len` kopya isteği üretir ve hedefi döndürür; `0x44` id’yi siler. `FirmwareBreak0Boundary` artık bu kayıt/deletion durumunu ve kopya isteğini event olarak izliyor, baytları belleğe uygulamıyor; dolu tablo yolu fail-closed. 16 community AP/AL literal taramasında doğrudan `li a3,0x43/0x44` çağrısı çıkmadı; hesaplanan op değeri dışlanmıyor. |
| Kernel op `0x42` | VERIFIED (hash-pinned MIPS16 p-code; ROM tick ve bölen sentetik); gerçek tick birimi UNKNOWN | `run_kernel_timer_probe.sh` PASS: parametre 0 ölçekli başlangıç değerini saklayıp döndürüyor; parametre sıfır dışı geçen aralığı sayaç sarımı dahil döndürüyor. `tools/sim/kernel_timer.py` artık aynı ölçülmüş aritmetiği açık sentetik tick/bölen girdileriyle modeller; divisor/tick birimi ve ürün amacı UNKNOWN. |
| Kernel op `0x4b/0x4c` debug guard | VERIFIED (hash-pinned MIPS16 p-code; ROM çıktı servisleri sentetik) | `run_kernel_debug_print_guard_probe.sh` PASS: `0x4c` yalnız `flag&2` ve `!(flag&4)` iken çıktı servisine gider; `0x4b` çağrı boyunca biti 4 set eder, dönüşte temizler. |
| AP bankları arasında ortak M30 kodu | VERIFIED (ham bayt benzerliği; çağrı/işlev eşlemesi ayrıca doğrulanmalı) | Dokuz community AP’de 85 aynı-adres/boyut bank grubu bulundu; 34 grup en az 3 kopyada ≥%95 bayt ortaklığı gösteriyor. `0x48554600` bankı stock+community toplam 18 AP’de aynı; `0x48414600` 18 kopyada %97,79 ortak ve `FUN_48414600` burada. Tarayıcı: `tools/emu/compare_ap_bank_copies.py`; [`findings-ap-bank-sharing.md`](findings-ap-bank-sharing.md). |
| `kernel.drv` op 0..3 yükleyicileri | VERIFIED (decompile); ROM yardımcıları INFERENCE | Op 0 (`0x9408`) gerçek `yqhx` AP yükleyicisi: ada göre açar, `0x4c` baytlık başlıktan dört `{ofset, uzunluk, hedef}` kaydını kopyalar, BSS'i siler, `+0x40` girişini çağırır. Op 3 SDK'daki `FREE_AP` değil, görüntü yükler (SDK adları ipucu). `{0x201, appId, param}` mesajının `(ad, slot, param)`'a nasıl döndüğü UNKNOWN. |
| Op `0x47/0x48/0x49` SHM kaydı, `0x4a` görev oluşturma | VERIFIED (kernel/AP p-code; ROM servisleri sentetik); dağıtıcı bağı INFERENCE | `0x47` işaretçiyi kopyalamadan 8 girişli tabloya yazar, `0x49` aynı işaretçiyi döndürür; config, MEngine ve `mmm_mp.al` id 3 üzerinden aynı işaretçide buluşur. `manager.ap` görev çağıranı da hash-kilitli başarı/hata probe'unda doğrulandı: op `0x4a` başarısında kaynak edinip callback kaydı veriyor; hata yolunda kaynağı bırakıp `0x34` ile scheduler kilidini açıyor. Başarı yolunun scheduler kilidiyle dönmesi kodda görülüyor; gerçek kernel yan etkisi UNKNOWN. Host break-0 sınırı hash-kilitli `kernel.drv` tablosunu kullanır: SHM işlemlerini modeller, 29 ROM girişini `synthetic=rom-zero`, bankalı/resident girişleri gerçek hedef bilgisiyle kaydeder; `0x4a` kaydını yalnız çağıranın verdiği baytlardan çözer ve çalıştırmaz. |
| `usound.ap` / `udisk.ap` görev kaydı (op `0x4a`) | VERIFIED (iki hash-kilitli MIPS16 p-code koşusu; kernel sonucu sentetik) | `run_peripheral_task_registration_probe.sh` her ikisinde yerel callback için aynı kaydı doğruladı: giriş `0x487145c5` / `0x486d45c5`, argüman `param_1 & 0xff`, stack top `0x9fc1cd00`, boyut `0x280`, id `4`, flags `0xff`. Dört girdi denendi. Callback çalıştırılmadı; bu helper'ların normal uygulama başlatmasında çağrıldığı UNKNOWN. AP korpusundaki kalan `0x4a` literal'leri çoğunlukla ortak kayıt yordamında; statik tarama `browser.ap`, `upgrade.ap`, `playlist.ap` içinde ayrı app-specific çağrı bulmadı. |
| `.al` görev kayıtları (op `0x4a`) | VERIFIED (decompile + pool; `mmm_mp`, `mmm_pp`, `mmm_mr` MIPS16 p-code) | Dört `.al` initializer'ı callback `0xbfc137d4`, `0xbfc13768`, `0xbfc10d48`, `0xbfc27734` için id `3`, flags `0xff` kayıtları kuruyor. `run_mmm_mr_init_registration_probe.sh` ayrıca `mmm_mr` kaydını başarı ve hata dönüşleriyle ölçtü; `mmm_mp`/`mmm_pp` probe'ları da ilk ikisini doğruluyor. Module-5 etkisi, scheduler ve task-create servisleri sentetik; callback çalıştırılmadı. Runtime loader'ın hangi imajı seçtiği UNKNOWN. `adhifi.al` ve `mmm_id.al` literal `li a3,0x4a` taramasında eşleşmedi. Ayrıntı ve hash’ler: [`findings-kernel-op-table.md`](findings-kernel-op-table.md). |
| MEngine builder kapısı, `_play` sırası ve `music.ap` başlangıç EQ gönderimi | VERIFIED (statik decompile + MIPS16 p-code) | Builder hem `0x303` işleyicisinden hem her `_play`'den (`AOUT_OPEN`/`PLAY` öncesi) çalışır; kapısı `eq_type` değil, kalıcı ayar bloğunun MEngine kopyasındaki `+0x18` baytı (`0x9fc15db4`; config'in öğe `0x96` ile doldurduğu bayt) ve yerel `+0x0c != 1`. `_play` probe'u kopya → id 3 attach → komut `0x1f` → `0x02` → `0x19` sırasını gerçek MIPS16 kodunda ölçüyor. Bağlı probe `0x19`'u gerçek `mmm_mp.al` dispatcher/PLAY handler/DSP başlatıcısına kadar izliyor. Kernel SHM dönüşü ve komut taşıması sentetik. `music.ap` `FUN_40094dd4` kayıtlı seçiciyi dosya/oynat isteklerinden önce gönderir (`0x9fc1a1c8` baytı 1 değilse). Model: `tools/sim/dae_shm_flow.py`. |
| MEngine `_play` → `mmm_mp.al` → DSP dosya adı isteği | VERIFIED (tek MIPS16 p-code oturumu; harici servisler sentetik) | `tools/ghidra/run_mengine_mmm_mp_linked_probe.sh` PASS: gerçek MEngine `_play`'i, gerçek `mmm_mp.al` dispatcher `0x68092d00`, PLAY handler `0x68012da0` ve DSP başlatıcı `FUN_68312d00` ile aynı emulator oturumunda yürüttü. `_play`'in `0x19` komutunda 44.1 kHz context ve MEngine kopyasındaki `SHM+2=1` ile `adWMA.dsp`, ardından `adppdrc.dsp` açma isteği kaydedildi. MEngine→mmm_mp handle/context dispatch, op `0x49` dönüşü ve modül SHM hücresinin kurulumu sentetik; dosya/cihaz servisleri, MMIO ve hazırlık servisi sentetik. Gerçek modül yükleme, ROM davranışı, DSP etkisi ve ses sonucu UNKNOWN. Ayrı hız matrisi `run_mmm_mp_dsp_start_probe.sh` içinde. |
| İlk çalmada hangi DSP'nin açılacağı | Açma isteği VERIFIED; gerçek cihaz yüklemesi UNKNOWN | `tools/ghidra/run_mmm_mp_dsp_start_probe.sh` PASS: gerçek `mmm_mp.al` `FUN_68312d00` p-code'u SHM `+2=0` için dört hızda `adppext.dsp`, `+2=1` için 44100/48000 Hz'de `adppdrc.dsp`, 48001/96000 Hz'de `audiopp.dsp` açma isteği yaptı. Tek oturumlu `_play` zinciri de varsayılan `+2=1`, 44100 Hz için `adppdrc.dsp` isteğini doğruladı. Dosya açma, doldurma, RAM ve MMIO sentetik; gerçek yükleme ve ses etkisi UNKNOWN. `mmm_pp.al` kuralı farklıdır ve bu kanıt ona uygulanmaz. |
| Config kaydı → MEngine flash okuması → builder zinciri | VERIFIED (iki ayrı MIPS16 p-code oturumu; flash, config okuyucusu, kopya ve komut stub'ları sentetik) | `tools/ghidra/run_config_to_mengine_dae_chain_probe.sh` PASS: öğe `0x96` = 0/1/2 için kaydedilen `dae+2/+3` = `0/1`, `1/0`, `0/1`; MEngine yerel yapısı aynısını okuyor; builder yalnızca ayar kopyası `+0x18 != 0` iken gövdesini çalıştırıyor (öğe 0'da atlanıyor), `+2/+3`'ü hiçbir zaman yazmıyor. DSP adı kuralı uygulanınca: 0 ve 2 → `adppext.dsp`, 1 → `adppdrc.dsp` (≤48 kHz) / `audiopp.dsp`. `mmm_mp.al` `FUN_68312d00` ve gerçek flash/ROM bu koşuda yok. |
| `config.ap` DAE SHM başlatma çağrı yolu | VERIFIED (MIPS16 disassembly, pool çözümü ve decompile; community/stock ilgili bankaları bayt bayt aynı; tüm giriş p-code koşusu yok) | `FUN_40054f84` içindeki `FUN_40dd4fe8(state=0x9fc15654, dae=0x9fc15700)` çağrısı yalnızca `(param_1 & 0xff)==0` kolunda, mesaj döngüsünden önce. Sıfır olmayan düşük baytlı kol bu initializer'ı çağırmadan ortak kalıcı-kayıt yazıcısına ulaşır. Gerçek başlatıcı parametresi UNKNOWN olduğundan host modeli parametreyi zorunlu ister ve varsayılan cihaz yolunu varsaymaz; diğer AP/başlatıcıların SHM'yi ayrıca oluşturup oluşturmadığı UNKNOWN. [`config-entry-dae-gate-2026-12-01`](evidence/config-entry-dae-gate-2026-12-01/README.md). |
| `driver_banks.py` ve banka tablosu biçimi | VERIFIED (dosya baytları + Ghidra eşlemesi); donanım yükleyicisi UNKNOWN | `kernel.drv`/`aud_dev.drv` little-endian birim tablolarını kullanır. `drv_ui.drv` farklı big-endian `(start,end)` çiftleri kullanır: B2 işaretçisi `0x26089471` dosya `0x8af1` / hizalı `0x8af0` thunk'ına eşlenir; doğrudan unit decoder `0x7671` / `0x7670` üretir ve oradaki SAVE benzeri baytlar yanlış bank kimliği için kanıt değildir. Önceki `0x7a71`/sıfır değeri eski ve yanlıştı. Ayrı çözücüler korunuyor; `test_driver_banks`, `test_bank_runtime`, `test_real_drv_ui`, `test_driver_bank_table` PASS. Donanım yükleme kuralı UNKNOWN. |
| PLAY sırası, kip state'i ve SHM işaretçisi | VERIFIED (MIPS16 p-code; harici servisler sentetik) | `run_mengine_play_order_probe.sh`: gerçek `_play` kodu `SHM 0xf0 kopya → id 3 attach → komut 0x1f → komut 0x02 → komut 0x19` sırasını verdi. Kip callback'i ve mode-transition ölçümleri aşağıdaki ayrı sonuçlarla korunuyor. `run_mengine_mmm_mp_linked_probe.sh` aynı `_play` koşusunu gerçek `mmm_mp` dispatcher/handler/DSP başlatıcısına bağlıyor; yalnız handle→context geçişi ve harici servisler sentetik. Cihazda gerçek modül yüklemesi ve ses etkisi UNKNOWN. |
| MEngine `_play` kip geri çağrısı `0x60b50f19` | VERIFIED (MIPS16 p-code; harici servisler sentetik) | `mengine.ap` başlık girdisi `0x31c`, dosya `0xe100..0xe8ff` bölümünü `0x60b50d00` bankasına eşler; `FUN_60b50f18` dosya `0xe318`'de. Yukarıdaki play-order probe gerçek işlevi yürütür; burada adres eşlemesi kaydedilmiştir. |
| `music.ap` `FUN_40614f30` → mesaj `0x304` payload kodlaması | VERIFIED (20 MIPS16 p-code durumu; sender sentetik) | `tools/ghidra/run_music_play_mode_message_probe.sh` PASS: `0x9fc15418 & 0x4000` ise giriş baytına `0x40` OR edilir; bit `0x20` tek başına etkisiz. Mesaj hedefi `0`, ID `0x304`. Alıcı etkisi ve ürün anlamı UNKNOWN; [`findings-asrc-drain.md`](findings-asrc-drain.md). |
| `music.ap` state baytı `0x9fc1a1c8` ve mesaj `0x204` | VERIFIED statik M30 zinciri; anlam INFERENCE | `FUN_48414600` yazım koşulları bulundu: `param_2==2` yolunda app id `0x0d` → 1, `0x0e` → 2, diğerleri → 0; `param_2==1` state nesnesinin `+2` baytını sıfırlar. `FUN_40094dd4`, bayt 2 olduğunda `{0x204,0x0e}` mesajını app id 8'e `FUN_48494678` üzerinden yollar. `manager.ap` `FUN_7f196200` case 3'te `0x204`'ü alır; durumuna göre hemen yanıtlar veya `0x102` olayını gönderip durum yoklar. Dar host modeli `tools/sim/music_app_state.py`; mesajın ürün anlamı ve gerçek kuyruk teslimi UNKNOWN. PD196 `0x18=MQ_SEND` adı yalnızca destekleyici SDK karşılaştırmasıdır. Decompile: [`findings-kernel-op-table.md`](findings-kernel-op-table.md#music-app-state-byte-and-manager-message-0x204). |
| MEngine mesajı `0x331` | VERIFIED (dispatcher + hash-kilitli MIPS16 p-code; pointer/callback sentetik) | `FUN_60090d64` case `0x331` → `FUN_601d0d24`; handler payload'ın ilk baytını pointer cell `0x9fc15ec8`'in gösterdiği yapının `+2` alanına yazıp `(message,1)` callback'ini çağırıyor. Probe PASS: `0x9fc15cb0+2` değişti, bitişik baytlar korundu. `0x331` producer'ı UNKNOWN. `0x303` resident sender çağrısının sync/async semantiği UNKNOWN. [`run_mengine_331_dispatch_probe.sh`](../tools/ghidra/run_mengine_331_dispatch_probe.sh), [`findings-kernel-op-table.md`](findings-kernel-op-table.md#mengine-message-0x331-and-0x303-delivery-limits). |
| MEngine status poller → task/event loop ve parça-sonu dalı | VERIFIED (iki hash'te toplam 16 MIPS16 p-code senaryosu; dış servisler sentetik) | `run_mengine_end_position_poll_probe.sh` her imajda eşik öncesi, eşik, tam bitiş, MMIO bit 3 ve selector `0/1/2/3/0xff` dallarını çalıştırdı; konum yazımları ve geçiş argümanları host modelle eşleşti. Selector 0'da tam bitişte community geçiş çağırmıyor, stock `(0,4,0)` çağırıyor; MMIO bit 3 setken pencere içi community geçiş çağırıyor, stock konumu 250 ms ilerletiyor. Selector 1 `{0,4,2}`, selector 2/3/0xff `{0,3,3}` gönderiyor. Status/konum komutu, MMIO ve geçiş dönüşü sentetik; gerçek cihaz etkisi UNKNOWN. [`findings-mmm-bp-music-bridge.md`](findings-mmm-bp-music-bridge.md#stockcommunity-end-position-difference-mips16-p-code-2026-12-02). |
| MEngine `_play` geri çağrı hedefi `0x60b50f19` | VERIFIED (bank tablosu + statik decompile) | Hedef eşlenmiş: `mengine.ap` bank girdisi `0x31c`, dosya `0xe100..0xe8ff` → VA `0x60b50d00`; `FUN_60b50f18` dosya `0xe318`'de. Bu genel state/callback helper'ıdır. Önceki “mapped banks dışında” notu geçersiz. |
| `mmm_mp.al` ve `mmm_pp.al` seçimi | VERIFIED slot-0x0f çağrısı ve op-1 imaj uyumluluğu; UNKNOWN ROM dispatch | MEngine p-code çağrısı `mmm_mp.al` için `(a1=1,a2=0,a3=2)` veriyor; hash-kilitli resident stub baytları `li v1,0x0f; break 0` kodluyor. Böylece syscall slotu ve `a3=2` kanıtlı, fakat ROM'un `a3`'ü op-tablosu indeksi sayması inference. Kernel op 2'nin `mmm_mp.al` header'ıyla uyumlu olması bu hipotezi güçlendiriyor. `mmm_pp.al` doğrudan giriş/ op-1 loader koşuları onun runtime seçimini kanıtlamıyor. [`findings-mmm-module-selection.md`](findings-mmm-module-selection.md). |
| Kernel op `0x21/0x22` callback kayıt/silme | VERIFIED (hash-kilitli MIPS16 p-code; IRQ ve debug servisleri sentetik) | `run_kernel_timer_registration_probe.sh` artık 11 yuvanın kaydını, her yuvanın bağımsız silinmesini ve aralık dışı indeksi çalıştırıyor. Statik decompile `FUN_bfc084ec`'in 5 yuvalı `0x13da0` tablosunda sayaç azaltıp sıfırda callback çağırdığını gösteriyor. Bunun hangi olayda çağrıldığı ve 6 yuvalı `0x9fc1a9ec` tablosunun tüketicisi UNKNOWN; PD196'daki `SET_IRQ_TIMER1` adı yalnızca INFERENCE. [`findings-kernel-op-table.md`](findings-kernel-op-table.md#kernel-operation-0x21-callback-registry). |
| `FUN_bfc084ec` callback tüketicisi | VERIFIED (MIPS16 p-code; callback hedefleri sentetik) | `run_kernel_timer_callback_consumer_probe.sh` üç çağrıda 5 yuvalı `0x13da0` tablosunun periyot/sayaç işlemesini ve callback sırasını doğruladı (`B,C`; `A,B`; `B`). Fonksiyona normalde hangi olayın girdiği ve sayaç birimi UNKNOWN. [`findings-kernel-op-table.md`](findings-kernel-op-table.md#kernel-operation-0x21-callback-registry). |
| aud_dev op `1` meşgul yolu (`cfg+0x28`) | VERIFIED (MIPS16 p-code; delay ve memcpy sentetik) | `run_auddev_service31_effect_probe.sh` PASS: bir kez `(2,0,0,0x31)` gecikme çağrısı. Bayrak set kalırsa servis dönüş değerinden bağımsız `-1`/0 kopya; temizlenirse normal yol/16 kopya. `tools/sim/auddev_dae_update.py` artık isteğe bağlı sentetik post-delay gate gözlemiyle bu tek denemeyi modeller; callback yoksa fail-closed, gate kalırsa `AudDevDaeBusyError(return_code=-1)`. Gecikme birimi ve gerçek eşzamanlı temizleyici UNKNOWN. |
| aud_dev `+8` hoparlör telafisi | VERIFIED (MIPS16 p-code; VFS, VM_READ ve memcpy sentetik) | `run_auddev_speaker_comp_probe.sh` PASS: `+0x93=0` → `spk_comp.dat` open/read/read/close; `+0x93=1` → kernel op `0x12` kaynak `0x001f0000/8` ve `0x001f0008/8`; ikisinde sonra 16 EQ bandı kopyası. Count-2 koşusunda `cfg+0x134=0x00020001`; sıfır düzeltmelerle EQ bantları girdiye eşit. Host model yalnızca sentetik loader, 48 kHz ve count 2 ile bu opak tabloları state'e alır; diğer girdiler fail-closed. Gerçek dosya/VM içeriği ve sonraki DSP kullanımı UNKNOWN; `+8` yazarı UNKNOWN. |
| DSP ISA / code-section byte matches | UNKNOWN (ISA); VERIFIED (byte identity/data tables) | `adppdrc.dsp` ve `audiopp.dsp` sections at `0x34200` raw-byte karşılaştırmada `0x3e9` bayt ortak içerik gösteriyor; başlangıçlar section offset `0x583/0x553` (`mod 4 = 3`). 4-bayt-unit karşılaştırması `0x584/0x554`'te `0x3e8` bayt eşleşme veriyor; hizalama bu karşılaştırmanın kurulumundan geliyor ve ISA kanıtı değil. `aewav.dsp`'de 89 değerli IMA ADPCM step-size dizisi ve iki index-adjust dizisi standart tablo baytlarıyla eşleşiyor; bunlar veri kanıtı, algoritma/ISA çözümü değil. Tekrar üretme: `tools/emu/dsp_code_alignment.py`; ayrıntı [`findings-dsp-members.md`](findings-dsp-members.md). |
| Host EQ/DAE oynatma oturumu | VERIFIED model bileşimi; fiziksel etkiler UNKNOWN | `FirmwareEqAudioSession` slider editini builder/SHM ile birleştiriyor, `music_start` kayıtlı seçiciyi uyguluyor, `play(rate)` `mmm_mp` DSP adını ve ölçülmüş `aud_dev` `cfg+0x3a/+0x28/+0x40` durumunu çıkarıyor. İptal UI değerlerini geri alırken son önizleme SHM'de kalıyor. Mode-1 aralık ve tam frekans düzeltmeleri birlikte etkinleştirilince p-code ve host çıktısı aynı: Rock'un ilk üç kazancı `50/30/0` → `77/52/-11`; mode-2 frekans düzeltmesi de modelleniyor. Exact-freq signed alanları hedef frekansların ardından `+0xce/+0xd2/+0xd6` konumlarında. Speaker compensation yalnızca açık sentetik tablo loader'ıyla 48 kHz/count-2 probed case için modelleniyor; diğer durumlar fail-closed. ROM, DSP ve ses etkisi çalıştırılmıyor. `M30PreviewSession` bu izi JSON-safe olarak yayımlıyor. |
| `drv_dac.drv` ses seviyesi ve kazanç işlemleri (op 1..3) ve çağıranları | VERIFIED (MIPS16 p-code, I2C yazım yardımcısı sentetik/kaydediliyor); parça kimliği UNKNOWN | `tools/ghidra/run_dac_volume_ops_probe.sh` PASS: op 2 `dev 0x34 reg 0x58 = 0xeabd` ve `dev 0xc0 reg 2 = mute/adım`, op 3 `dev 0x34 reg 0x56 = yüzde ölçekli 16 bit`, op 1 ikisini zincirler. Çağıranlar kernel slot `0x0b` stub'ı üzerinden: `config.ap` boot (op 0, 3, 2), MEngine init/`FUN_60210d00` (mod/ses baytı `0x9fc1a1c8+0x17/+6`), `usound.ap`. `0x9fc1a1c8` paylaşılan uygulama durumu: `+6` ses (yazarı `FUN_486d4800`/`FUN_60b50f00`), `+0x17` mod (ayar bloğu `+0x1f`'den; `setting.ap` üç satırlı menü 0/1/2 yazıyor, etiket eşlemesi INFERENCE). Fade eğrisi ve cihaz kimliği bilinmiyor. Model: `tools/sim/dac_volume.py`. |

Bu tablo kanıtların sınırını gösterir. `VERIFIED` satırları belirtilen statik
veya sentetik koşu kapsamındadır; gerçek cihaz davranışı anlamına gelmez.

### Önceki checkpoint — 2026-11-25

- Dal: `codex/fix-model-coverage`; linked worktree'nin Git deposu
  `/Users/berkankarakus/Projects/mechen-m30-firmware/.git` ile ortak. Bu turdaki
  p-code commit'leri `1c19b59` (scroll import-15 op-`0x31` çağrı ABI'si) ve
  `b96f78a` (kernel ROM copy yönü kontrolü). Bu handoff güncellemesi
  commit'lendikten sonra çalışma ağacı temiz olmalı; push yapılmadı. Yeni
  worktree açılırsa `git status --short --branch` ve
  `git log --oneline origin/main..HEAD` ile teyit et.
- Cihaza firmware, ROM payload veya başka veri yazılmadı.
- Son p-code çalışmaları ROM gövdesi yerine gerçek caller davranışını ölçüyor:
  `music.ap` scroll-next yolu import `0x0f`, selector `0x31`'e
  `(1,0,0,0x31)` ile ulaşıyor; aynı selector'ün playlist hata/yeniden deneme
  bağlamında `a0=0x23` kullanımı ve public `actions_flash` notundaki
  `sleep_ms(a0)` eşlemesi M30 için güçlü ama doğrulanmamış bir hipotez.
  Playlist op-9 çağrısı `(1,0,0,9)` için `0`/`-1` dönüşleri sınandı;
  US212D notundaki “Close Driver / File” etiketi M30'a aktarılmış dış kaynak
  hipotezi olarak kalıyor.
- `ker_init.bin` `FUN_bfc322f8` p-code probe'u için `forward` modunda gerçek
  caller'ın kaynak `0x9fc12000`'dan hedef `0x9fc1aad8`'e sentetik kopyayla
  callback'e ulaştığı, `reverse` kontrolünde hedef sıfır kalıp null indirect
  target'a gittiği doğrulandı. Bu, caller'ın kopya yönünü gerektirdiğini
  gösterir; `0xbfc04635` ROM gövdesinin kopyalama yaptığı kanıtı değildir.
  Ayrıntı: [`findings-kernel-loader.md`](findings-kernel-loader.md) ve
  [`findings-qemu-dispatch.md`](findings-qemu-dispatch.md).
- Aynı gerçek caller üzerinde `0xbfc045f5` clear adayı için sentetik
  zero-fill/no-effect karşılaştırması stock ve community `ker_init.bin`'de
  geçti. Gerçek çağrı `(0x9fc1a48c,0,0x7f4)`; iki model de aynı callback
  yoluna ulaşıyor. Zero-fill modeli aralıktaki her 32-bit sözcüğü sıfırlayıp
  exclusive-end canary'sini koruyor; no-effect modeli sentinel'leri koruyor.
  Sentetik dönüş değerini `0`, hedef adres ve `0xdeadbeef` yapınca da
  community caller aynı callback'e aynı argümanlarla ulaşıyor; stock'ta
  sentinel dönüşü tekrarlandı. Bu, yalnızca sınanan caller devam yolunda
  dönüşe bağlı kontrol akışı veya callback argümanı değişikliği
  gözlenmediğini gösterir.
  ROM gövdesinin gerçek etkisini veya açılış gerekliliğini çözmez. Sabit ROM
  dump'ı yok; ADFU okuma yolu yalnızca kaynakta incelendi, cihazda denenmedi.
- `FUN_bfc322f8` callback'ini sentetik no-op dönüşle geçince gerçek extracted
  caller `0xbfc323d4`'ten devam edip ikinci clear çağrısına
  `(0x13d00,0,0xe0)` ile ulaşıyor. Bu aralıkta exception vector'ın yazdığı
  `0x13dcc/0x13dd0/0x13dd4` sayısal adresleri var. Zero-fill/no-effect
  sentinel modelleri ve final `v0` dönüşü community'de; no-effect/sentinel
  kontrolü stock'ta geçti. Bu adres çakışması fiziksel RAM alias'ını,
  cihazdaki gerçek clear etkisini veya boot sırasını kanıtlamaz. Aralık
  taraması `ker_xsys.bin` içindeki `FUN_bfc344f4`'ün `0x13dcc..0x13ddc`
  aralığından beş sözcük okuyup her birini `exc:` descriptor'ıyla bir ROM
  callback'ine verdiğini gösterdi. Ghidra p-code bunu sentetik callback ve
  canary'lerle doğruladı. Aynı prob iki yolu da çalıştırdı: `0x9fc1aa5c`
  bit 1 clear → MMIO adresine `0x5d`; set → `0x69`. Peripheral rolü/etkisi ve
  missing fixed-ROM handler'la bağlantısı kanıtlanmadı. `FUN_bfc3416c` guard
  dalı da sentetik ROM dönüşleriyle gerçek p-code'da çalıştırıldı; iki tanı
  callback'inin argümanları, flag temizliği ve default-handler sınırı geçti.
  Guard sözcüğü eşleşirken mesafe `0x93` hata, `0x94` normal dönüş verdi;
  `0x180` mesafede sentinel uyuşmazlığı da hata dalına girdi. ROM servislerinin
  doğal dönüşleri ve bu fonksiyonlara gerçek caller bağı bilinmiyor.
  Ayrı `FUN_bfc340a4` p-code profili gerçek alternatif stack selector'ını
  doğruladı: `table=0x12000` için `sp&0x3ffff` değerleri `0x11fff` ve
  `0x12000` alternate stack'e, `0x12001` doğrudan ROM sınırına gidiyor.
  Alternate yolda 184-byte slot ayrılıyor, eski SP kaydediliyor ve iki sayaç
  artıyor; `0xbfc05f90` handler gövdesi çalıştırılmıyor. Aynı selector'ın
  gerçek MIPS32 talimatları QEMU Malta 24Kf/34Kf'de de geçti; index-0 sınır
  profilleri ve farklı ikinci tablo girdisini ayırt eden index-1 profili SP,
  sayaç ve canary kontrolleriyle doğrulandı. Yazılabilir operandlar RAM'e
  yönlendirildi, sabit-ROM hedefi yalnız `jr ra` stub'ı, tablo eşikleri sentetik.
  QEMU aynı zamanda `0xbfc34074` girişini doğrudan çağırdı: CP0 EPC ve dönüş
  RA'sı TLB ile RAM'e eşlenen `0x13dd8/0x13ddc` alanlarına yazıldı; `0xbfc06d6c`
  yalnız dönüş stub'ı. Bu doğal exception/caller veya consumer bağlantısını
  kanıtlamıyor.
  Daha güçlü birleşik Malta koşusunda gerçek `break 0` olayı kernel vector'ını
  çalıştırdı; slot 9'daki sentetik `j 0xbfc34074` bridge'i gerçek xsys girişine
  aktardı. Beş frame sözcüğü ve çevre canary'leri 24Kf/34Kf'de doğrulandı.
  Gerçek ROM handoff'u veya boot sırası kanıtlanmış değil.
  Sonraki birleşik koşuda `ker_init` kurucusu slot 9'u aynı QEMU oturumunda
  oluşturdu; gerçek vector ve xsys girişi bu slot üzerinden yürüdü.
  Constructor table-base yönlendirmeleri ve ROM köprüsü sentetik kaldı;
  24Kf/34Kf'de bütün slot ve frame kontrolleri geçti.
  Callback bir diagnostic-format/emission helper adayı, çıkış hedefi bilinmiyor.
  Yerel tarihli firmware kopyalarında `ker_xsys.bin` byte-identical;
  raw literal taraması iki fonksiyonun doğrudan entry pointer'ını göstermedi.
  Sonraki adım missing
  fixed-ROM exception caller edge'ini mevcut dispatch ile eşleştirmek; bunu
  kanıtlamadan varsayımsal call edge eklememek.
- `bash tools/emu/run_static_suite.sh --host-only` 2026-11-24'te geçti:
  toplam 563 test, 3 skip. Tam `bash tools/emu/run_static_suite.sh` bu
  checkpoint'te çalıştırılmadı; bu yüzden merge edilmiş yeni Ghidra/QEMU
  probe'larının tümü için tam-suite pass iddiası yok.
- Tam suite; Ghidra driver/kernel, gerçek MIPS16 scroll/navigation ve altı
  firmware corpus'u üzerindeki host kontrollerini kapsar. QEMU leaf/chain
  probe'ları ayrıca çalıştırılır; bunlar tam ATJ2127 boot iddiası değildir.
- Loader sınırı: `kernel.drv` içindeki `FUN_bfc0a408`/`FUN_bfc0a578`
  adaylarının loader değil resident-table yardımcıları olduğu doğrulandı.
  `yqhx.py` ve sparse materializer yalnızca header/segment/BSS sözleşmesini
  modeller.
- `analysis/community/dec.bin` kritik extracted üyeleri birer kez içerir ve
  `0xbfc06d6c` handler işaretçisi içermez. `tools/emu/dec_container_probe.py`
  bu sınırı kontrol eder; eksik fixed-ROM handler'ı mevcut dump'tan çıkarılamaz.
- `tools/emu/kernel_syscall_scope_probe.py`, `ker_text.bin`, `ker_init.bin`
  ve `kernel.drv` içinde sıfır MIPS16 `break` noktası doğrular. Selector
  dispatcher'ı bu extracted kernel üyelerinde yoktur; `break 0` etkisi fixed
  ROM sınırında kalır.
- Upgrade sınırı da artık on iki dated `upgrade.ap` imajında tekrarlandı:
  `0x40014c30` entry, beş iterasyonlu screen loop'u ve `upgrade.sty`/
  `common.sty` resource-name literal'ları bütün corpus'ta aynı kaldı.
  `tools/ghidra/run_upgrade_ap_corpus_probe.sh` bunu geçici Ghidra çıktısını
  saklamadan yeniden üretir. `tools/emu/upgrade_flow.py` selector ve
  decrypt/search olaylarını trace-only taşır; fixed-ROM anlamı çözülmeden
  flash/reboot/success iddiası üretmez.
- `tools/sim/usound_callback.py` `break 0` zarfındaki modül kimliğini ve dört
  argümanı kaydeder. `0x10` libc modülü, `0x0f` çekirdek modülüdür; servis
  gövdeleri/etkileri host modelinde çalıştırılmaz.
- Yeni ses/indeks bulgularının ayrıntısı [`findings-auddev-driver.md`](findings-auddev-driver.md),
  [`findings-eq-usound.md`](findings-eq-usound.md),
  [`findings-music-lib-node-format.md`](findings-music-lib-node-format.md) ve
  [`findings-upgrade-flow.md`](findings-upgrade-flow.md)'te: YQHX dört segmenti
  parse edilir; stock/community EQ producer→MEngine builder zinciri iki hash
  eşleşmesinde p-code ile yürütüldü, fakat ROM copy-service etkisi sentetik;
  `usound`/`aud_dev` için `table[op]` hâlâ inference. MUSIC.LIB'de bir terminal
  converter adayı tek cihaz kütüphanesinin indeks tablolarını eşleştiriyor,
  ikinci public örneğe genellenmiyor.
- EQ Custom slider kodu artık community `mainmenu.ap` içinde bulundu:
  `FUN_40154f44` artış olayıyla p-code'da çalıştı ve `{7,7}` producer mesajına
  ulaştı; servisler sentetik. Ek disassembly raporu state pointer tablosunun
  selector/editor'e ulaştığını ve `0x38` bloğun yalnızca AP çıkışında
  kalıcılaştırıldığını bildiriyor. State-1 giriş öğesi bilinmiyor; iptal
  motoru yeniden güncellemeden yerel yedeği geri yüklüyor; üç yollu yerel
  p-code koşusu da RAM tamponlarının ayrışmasını doğruladı. Azaltma taraması
  sentetik `0x2904` için başlangıç `-3`'te no-op, `-2..+3`'te doğrudan `-3`
  gösterdi. Event ABI çıkarım olduğundan cihaz tuş semantiği açık.
  Ayrıntı ve tekrar üretim: [`findings-eq-selector-writer.md`](findings-eq-selector-writer.md)
  ve [`p-code çıktısı`](evidence/mainmenu-eq-slider-pcode-2026-11-24/README.md).
- `config.ap` `FUN_40dd4d60` factory band kayıtlarını `config.bin` öğe
  `0x86..0x95` içinden `dae_cfg` 16-band alanına kuruyor. EQ builder çağrısı
  bu 16 alanı yeniden yazar ve son dokuz bandı sıfırlar; FullSound/hoparlör
  telafisi olduğu veya açılışta duyulduğu kanıtlanmadı. Hash ve decode:
  [`config dae_cfg kanıtı`](evidence/config-dae-factory-2026-11-24/README.md).
- Config item `0x96` seeds DAE byte `+2`; config saves that DAE image and
  MEngine reads the same record before its builder copies it to id-3 SHM
  (p-code with synthetic flash/copy services). The music path requests
  `mmm_mp.al`: `+2=0` selects `adppext.dsp`, while nonzero selects
  `adppdrc.dsp` through 48 kHz and `audiopp.dsp` above it. Item `0x98` maps
  to builder guard `+0x0c` (default zero). Actual persistence, module loading,
  DSP role and audible effect remain unproven.
- DAC caller taraması da tekrar üretilebilir durumda:
  `tools/emu/dac_caller_scan.py`. Doğrudan helper pointer'ları yalnızca
  sürücü/container kopyalarında bulunur; codec register anlamı çözülmüş
  değildir.
- Başka bilgisayara geçiş için [`portable-handoff.md`](portable-handoff.md)
  ve `python3 tools/verify_persistent_evidence.py <evidence-root>` kullanılır;
  firmware, cihaz SD dosyaları ve Ghidra çıktıları Git dışında kalıcı kanıt
  kökünde tutulur.

## Önceki belgelerdeki düzeltmeler ve kanıt kökeni

- **Previous yaması parçayı başa döndürmeyi kanıtlamıyor.** `mengine.ap`
  içindeki `0x3a64` sabiti, `_play` fonksiyonunun hızlı geri sarma yolunda
  `bp_time_offset = -5000` olarak kullanılıyor; Previous mesajı `0x319` için
  motor handler'ında süre eşiği yok. `tools/patch_prev_restart.py` bu sabiti
  sıfırlasa da gerçek "Previous = başa sar" davranışını sağlamaz ve önceki
  parçanın sonuna yakın bir noktadan başlama/parça atlama riski taşır. Güvenli
  aday kapsamına alma. Ayrıntı: [`findings-artwork-start.md`](findings-artwork-start.md)
  §3 ve [`community-integration.md`](community-integration.md).
- **UTF-16 satır sonu:** `drv_ui.drv::FUN_300007c4`, `0x0000` değerini EOF,
  `0xfeff` değerini Unicode bayrağı, `0x000a` değerini LF ve `0x000d` ile
  `0x000d 0x000a` dizilerini CR/CRLF satır sonu olarak sınıflandırıyor.
  Host hizalama modeli `tools/sim/text_alignment.py` ve testleriyle bu
  davranışı kapsıyor; bu, firmware yaması veya cihaz testi değildir.
  Ayrıntı: [`discovery-environment.md`](discovery-environment.md).
- **İsim slotu:** SDK'daki 52 baytlık sabit, M30 browser'ın kullandığı 50
  baytlık slotla karıştırılmamalı. İsim, kayan yazı taramasından önce kesiliyor;
  slotu kaynağını anlamadan büyütmek güvenli değil. Ayrıntı:
  [`findings-browser-names-sort.md`](findings-browser-names-sort.md).
- **Artwork gecikmesi:** gözlenen artwork decode'u PLAY yanıtından sonra UI
  thread'inde çalışıyor. Bu nedenle UI'nin donması ile sesin başlama gecikmesi
  aynı iddia değildir; süre/CPU etkisi ölçülmedi. Ayrıntı:
  [`findings-artwork-start.md`](findings-artwork-start.md).

### Tekrarlanabilir test girişi

Tam host-only doğrulama için kanonik komut:

```sh
bash tools/emu/run_static_suite.sh --host-only
```

Komut `tools/sim`, `tools/emu` ve `tools/rom` testlerini çalıştırır ve başarılı
olduğunda `STATIC SUITE PASS host-only` yazar. Tam statik suite farklı
firmware corpus'ları ve Ghidra gerektirir. Bazı host testleri yerel
`common.sty`/RU3 fixture'ları olmadığında skip olur; skip sayısını test
çıktısından kontrol et.

Tek tek Python paketlerini çalıştırırken repo kökünü ve iki araç dizinini
import yolunda tut; `-I` kullanma, çünkü Python isolated mode `PYTHONPATH`'i
yok sayar:

```sh
PYTHONPATH=.:tools/emu:tools/sim python3 -m unittest discover \
  -s tools/emu -p 'test_*.py'
PYTHONPATH=.:tools/emu:tools/sim python3 -m unittest discover \
  -s tools/sim -p 'test_*.py'
```

2026-11-17 host-only suite çalıştırmasında sim için 268 test, emu için 229 test
(3 skip) ve ROM için 6 test geçti. Sayılar o çalıştırmaya aittir; sabit suite
sözleşmesi değildir. CI/review kapısı olarak yukarıdaki `run_static_suite.sh`
komutunu tercih et.

### MUSIC.LIB ve playlist.ap girdilerini seçme

- M30 SD kartından alınmış doğrulanmış kütüphane
  `<persistent-evidence-root>/device-sd/MUSIC.LIB` dosyasıdır; boyutu
  2,625,536 bayt, SHA-256'sı
  `e386db27a9f47641e8755e5a58a903e6e66f83afe2be84c97d5d7e59de0f3c88`.
- Kanıt kökündeki `<persistent-evidence-root>/MUSIC.LIB` başka kaynaktan
  alınmış 1,536,000 baytlık, 251 kayıtlı karşılaştırma örneğidir; SHA-256'sı
  `cc3f476c8edb50ea8493b726d46ac82b139a6e87a86cc04c2cdbc30fd3fb8afe`.
  Bu dosya M30 dump'ı değildir; cihaz indeksi/record eşleştirmesi için
  `device-sd/MUSIC.LIB` yerine kullanma.
- `playlist.ap` SHA-256 `7b1971f1496318a9682b0abc7681c058ded702aa533c97a32e428f5088b77b64`
  2023-07-26, 2024-03-19 ve 2025-06-26 tarihli extracted kopyalarda aynıdır.
  Bu hash payload'ı doğrular, fakat tarih tek başına firmware sürümünü
  tanımlamaz. Kaynağın tarihini ve tüm firmware imajının hash'ini ayrıca
  kaydet.

## Son dinamik kanıt checkpoint'i

- `9da84ad` ile `FUN_40154ddc` initial paint girişi gerçek MIPS16 p-code'da
  çalıştırıldı; üç firmware ailesinde 7 dispatcher çağrısı ve gerçek return
  sınırı aynı kaldı. `tools/ghidra/run_now_playing_paint_corpus_probe.sh` ile
  bu sınır on iki dated image'ın tamamında tekrarlandı: `0x18c3`/`0x39e7`
  band çağrıları, üç `0x12` clear payload'ı ve son `0x1002` artwork
  payload'ı aynı sırada kaldı.
  Paint wrapper artık Ghidra script error raporunu da başarısızlık sayıyor.
- `3ed9368` ile aynı girişin metadata `0x100`, transport/EQ `0x20` ve status
  `0x200`/`0x800` dalları üç firmware ailesinde gerçek kodla çalıştırıldı.
  Sıra sırasıyla `0x2005`, `0x1004`/`0x1003`, `0x1000`/`0x1001` kontrol
  kimlikleriyle doğrulandı; decoder/DAC çağrısı bu sınırda yok.
- Directory callback matrix probe'u `FUN_71352820` için before/inside/after
  current-index dallarını çalıştırdı. Üç dalda da 0x0c row stride, 0x32-byte
  slot, 25-unit FS çağrısı, mode 2 ve 0x4 converter limiti aynı kaldı; yalnızca
  provider preflight çağrı sayısı dal konumuna göre değişti.
- `RunBrowserRowProviderProbe.java`, gerçek `FUN_48714a20` → `FUN_48594510`
  zincirinde 20-byte kaydın little-endian `+0x02` halfword'unu converter'ın
  ilk argümanı olarak doğruladı. Sentinel kayıt `a0a1a2a3...` ile gözlenen
  değer `0xa3a2`; community ve stock AP'lerinde aynı. Bu alanın playlist
  anahtarı, directory kimliği veya başka bir fsel semantiği olduğu henüz
  adlandırılmadı; emulator'a yeni semantik eklenmedi.
- `RunNowPlayingStateProbe.java`, paint dispatcher payload'larında operation
  `0x02` için `a1 = a0 + 0x08`, operation `0x03` için `a1 = a0 + 0x10`
  ilişkisini gerçek stack bytes ile assertion olarak kontrol ediyor. Kontrol
  ID'si payload `+0x00` halfword'unda; bu, shared scroll renderer'daki
  `0x1012/0x1013` trace'inden ayrı bir paint sınırı. `flags=0x08` dalı ayrıca
  `0x1007,0x1006,0x1008,0x1005,0x1004` sırasını ve metadata glyph çağrılarında
  `a1=0` biçimini community/stock AP'lerinde doğruluyor. `metadata-table`
  dalı `state+0x19` ile seçilen sekiz op-`0x03` payload değerini ve
  `state+0x0e` byte kopyasını aynı corpus'larda doğruluyor; değerler host'ta
  opaque tutuluyor. 12-image taramasında 10 tablo aynı; `2024-04-24` sürümü
  indeks 1 ve 6'yı `0x004f`/`0x005e` olarak değiştiriyor ve gerçek p-code
  probe'u bu iki payload farkını üretiyor. Host değerleri AP'den okuyor,
  sabit anlam atamıyor.
- Community, stock ve 2024-04-24 AP'lerinde metadata payload'ın ilk 12 byte'ı
  sentinel-backed assertion ile kontrol ediliyor: firmware `+0x00`, `+0x02` ve
  `+0x04` alanlarını yazıyor; `+0x03` ve `+0x08` probe sentinel'ını koruyor.
  Bu, public SDK `textbox_private_t` yapısıyla sınırlı bir yapısal
  karşılaştırma sağlıyor; pointer/color semantiği kanıtlanmadığı için host'ta
  yalnızca yazıldığı kanıtlanan alanlar taşınıyor.
- `op=0x02` için `a1=a0+0x08` secondary payload'ı da sentinel ile ayrıştırıldı:
  `0x1000/0x1001` için word `0xff00`, `0x1002..0x1004` için `0xffff`; sonraki
  byte yalnızca `0x1003/0x1004` için `1`. Host bunu
  `NowPlaying.control_payload_trace()` ile opaque trace olarak taşır.
- Public PD196 header'ındaki `style_infor_t` + `picbox_private_t` ve
  `style_infor_t` + `textbox_private_t` düzenleri M30 payload'larıyla yapısal
  olarak eşleşiyor: `a0` style ID/type, `a1` ise op'a göre PicBox/TextBox
  adayı. Bu henüz ABI/semantic kanıt değil; özellikle `0xff00`, language ve
  color alanları bilinçli olarak opaque bırakılıyor.
- On iki dated image'ın tamamında style type byte'ı sabit eşleşiyor: `0x1003`
  için `1`, gözlenen diğer control/text ID'leri ve `0x2005` için `0`. Bu,
  public SDK'deki `UI_AP=0` / `UI_COM=1` düzeniyle yapısal olarak uyumlu; host
  alanı yalnızca ham `style_resource_type` olarak taşıyor ve tam resource-type
  semantiği ilan etmiyor. Wrapper ayrıca geçici logdan compact `PAYLOAD TYPES`
  özeti yazıyor.
- `common.sty` içinde doğrudan `0x1003/0x1004` PicBox ID'si bulunmadığı için
  bu byte'ın common-resource yönlendirmesi olduğu varsayılmıyor; `0x1000 +
  PicBox index` eşleşmesi ayrı M30 dispatcher kanıtı olarak korunuyor.
- `tools/ghidra/run_now_playing_corpus_probe.sh <evidence-root>` aynı kontrolü
  dated corpus'taki tüm `music.ap` dosyalarına uygular. Son tam tarama 12/12
  imajda 8/8 metadata index'i geçti. Ghidra 12.2 için Java seçimi
  `JAVA_HOME`/`JAVA_HOME_OVERRIDE` üzerinden yapılır.
- Dış PD196 SDK referansındaki `common_res.h` ve `music_res.h`, standart M30
  metadata tablosundaki sekiz halfword'ün tamamını string resource ID olarak
  adlandırıyor (`S_SECOND`, `S_SET_MENU`, `S_GENRE`,
  `S_IS_OVERRIDE_FAVLIST`, `S_LICENSE_FAIL`, `S_CLASSIC`, `S_THIS_ALBUM`,
  `S_CUSTOM`). Bu, ilk halfword için güçlü bir string-ID hipotezidir; M30
  `string_desc_t` ABI'si kanıtlanmadığından emulator'daki `table_value` hâlâ
  opaque kalır. Ayrıntı [`findings-now-playing-layout.md`](findings-now-playing-layout.md)
  içindedir.
- Sıradaki yüksek getirili iş resource/font pointer'larını gerçek LCD sink'e
  bağlamak. EOF mode-4 callback'i `run_asrc_advance_callback_probe.sh` ile
  AP literal'lerini değiştirmeden çalıştırıldı; dört çözülmemiş harici helper
  ve resident send sınırı sentetik. Bu, mesaj isteğini doğrular ama ASRC/DAC
  kuyruğu veya duyulur tail'i kanıtlamaz.

## Kanıt → emulator karşılıkları

- `tools/emu/folder_ui.py` ve `folder_input.py`: gerçek liste geometrisi,
  50-byte destination slotu ve 25-unit provider isteği; provider'ın uzun ad
  davranışı bilinmiyor. Marquee zamanlaması, navigation ve key-filter akışı.
- `tools/sim/browser_row_record.py`: gerçek `0x14` row stride ve
  `list_state + 4 + row * 0x14` kaynağını korur; yalnızca converter'a giden
  `+0x02` halfword'u açar, geri kalan alanları opaque bırakır.
- `tools/sim/key_filter.py`: ekran kapalı stock wake davranışı ve community
  keypass'in beş medya tuşu.
- `tools/sim/key_driver.py`: resident key driver ADC için 7-bit maske, yedi
  eşik, `0xff` unmapped sonucu, dışarıdan gelen normalize değer tablosu ve
  doğrulanmış repeat/special event sınırı.
- `tools/sim/usb_audio.py`, `usb_ring.py`, `usb_audio_stream.py`: doğrulanmış
  USB Audio descriptor, 200-byte azami paket ve ring sınırları; `RingConsumer`
  gerçek 0x1000-byte kaynak üzerinden wrap-aware bytes okuyabilir.
- `tools/sim/dac_bus.py`: `drv_dac.drv` içindeki kanıtlanmış byte dizisi
  gönderme/alma ve byte başına 8-bit transfer sınırı; bit sırası, codec
  register map'i ve timing modellenmez.
- `tools/sim/usb_mass_storage.py`: `uhost.drv` içindeki `USBC`, READ(10)/WRITE(10),
  block address ve 512-byte transfer birimi; request bytes'ları
  `SdCardBlockDevice` sektörlerine taşınabilir; raw `0x1f`/`0x80`–`0x88`
  transport event'leri de anlam atanmadan korunur. CBW/CSW framing ve
  controller davranışı modellenmez.
- `tools/sim/decoder_output.py`: unconfigured/community decoder callback için
  fail-closed `-1`; bilinmeyen callback çalıştırılmaz.
- `tools/sim/m30_model.py`: EQ `0x303` mesaj zarfı ve `{eq_type, selector}`
  çifti yanında, p-code ile doğrulanan yedi bantlı builder çıktısını ve erken
  dönüş koşullarını modeller. `run_eq_builder_probe.sh` stock/community
  MIPS16 çıktısını byte-byte karşılaştırır. `mmm_pp.al` SHM+2'den DSP seçimini
  yapıp SHM işaretçisini modül `0x0c` op `0x12`'ye verir; ROM alıcısı,
  katsayı dönüşümü ve duyulabilir DSP etkisi hâlâ çözülmedi.
- `tools/sim/sd_block_device.py`: kanıtlanmış 512-byte SD sektör sınırı,
  card presence, bounds ve `sector_count * 512` capacity davranışı.
- `tools/emu/driver_loader.py`: doğrulanmış `yqhx` segment bytes'larını sparse
  resident memory'ye kopyalama ve BSS sıfırlama; entry/fixed-ROM çağrısı yok.
- `tools/sim/mmm_bp_model.py`: `mmm_bp` ring read sınırı ve Ghidra ile doğrulanan
  60-step fade phase / ±1000 level arithmetic; wrap-aware source-byte read
  mevcut, callback ve attenuation opaque.
- `tools/emu/lcd_transfer.py`: LCD `0x36` orientation komutunun Ghidra’da
  görülen ham değerlerini ve `0x2a/0x2b/0x2c` window/pixel sınırını kaydeder;
  fiziksel yön semantiği ve panel davranışı modellenmez.
- `tools/sim/asrc_model.py`: `music.ap` EOF branch'inin doğrulanmış mode-3
  advance yolu ve community/V1.101.11 için eklenen mode-4 yolu; ASRC/DAC
  örnek kuyruğu ve audible tail modellenmez.
- `tools/sim/metadata_reader.py`: V1.101.11/community metadata okuyucusunun
  doğrulanmış 0x200 buffer boundary split planı, concrete source-byte read'i ve
  trailing-skip aritmetiği; source/skip callback ABI'si ve parser modellenmez.
- `tools/sim/artwork_fallback.py`: community JPEG fallback için doğrulanmış
  `0xff` tetikleyici, 150x150, 1/3-component ve pozitif `0x1000`-inclusive
  block sınırı; JPEG decoder ve UI zamanlaması çalıştırılmaz. Ham decompile
  yalnızca ignored `analysis/local-evidence/artwork-fallback-community.c`
  altında yerel olarak saklanır; public repository'ye alınmaz.
- `tools/sim/artwork_cache.py`: decompile ile doğrulanmış `OK`/`NO`, `x,y,w,h`
  ve RGB565 byte-payload sınırı ile cihaz SD görüntüsünde doğrulanan ayrı,
  250-sektör `ALBUM.PIC` container sınırı; pixel renk sırası ve container
  başlık alanlarının anlamı yorumlanmaz. Probe:
  `tools/emu/album_pic_evidence_probe.py`.
- `tools/sim/filesystem_extension.py`: FAT32/exFAT için byte kanıtlı 31-slot
  extension sözlüğü, explicit-slot kabul filtresi ve driver high-bit-first mask
  decoder; caller product policy ve directory callback ABI modellenmez.
- `tools/sim/filesystem_extension.py` içindeki raw library maskeleri ve
  `tools/emu/library_mask_probe.py`: MUSIC `0x7e190ea0` (`0x2a20`), M3U
  `0x00080400` (`0x2a28`); resident matcher için slot 0→bit 31, slot 30→bit
  1 sırası `tools/ghidra/run_library_mask_mapping_probe.sh` ile doğrulanır.
- `tools/sim/library_tag_reader.py`: `playlist.ap` extension→reader type
  seçimi; reader ABI ve metadata parsing çalıştırılmaz.
- `tools/sim/library_record.py`: tag başarısızlığında short-name title ve sabit
  fallback text alanları; raw 8.3 `NAME.EXT` formatter ve dört haneli track
  prefix selector modeli vardır.
- `tools/sim/library_record_codec.py`: documented 256-byte `MUSIC.LIB` record
  alanları; `index.c`'nin gerçekten kullandığı text/track alanları ile
  file-location byte dizileri ayrıştırılır, `+0xf4..+0xfb` US212A
  `cluster_no`/`dir_entry` çifti olarak okunur, primary location blob opaque
  tutulur.
- `tools/sim/library_index_sort.py`: `index.c` karşılaştırma sırasının raw
  record üzerinde çalışan candidate order modeli ile ALBUM→ARTIST→GENRE
  nested run/group türetimi; ayrıca gerçek `FUN_40114d54` bounded tie
  refinement'ı ve stock quicksort'ı `refine_sort_record_indices()` adıyla
  opt-in taşır. `stale-tail` varsayılan conversion modelidir; SD corpus’unda
  ALBUM/ALLSONG eşleşmesini artıran `stop-zero` modeli ayrıca opt-in'dir.
  Varsayılan sorter değişmez; yazma veya M30 UI policy iddiası yoktur.
- `tools/sim/library_scan.py`: stock fixed-array scanının 4,000-record
  kapasite sınırı; `MUSIC.LIB` formatı veya experimental large-library yolu
  bu modelle birleştirilmez.
- `tools/sim/library_file.py`: `MUSIC.LIB` 0x200 header, 256-byte record area,
  four section directory ve raw sector references; caller-supplied SD
  başlangıç sektöründen byte image, bounded `LibraryRecord`, raw/typed section
  `u16` table, typed section snapshot ve fail-closed table/node-link validation
  ile 16-byte section node kayıtları okunabilir.
  `interpret_library_section_index()` doğrulanmış node run'larını raw record
  indekslerine read-only olarak eşler; UI albüm/sanatçı anlamı atamaz.
  `tools/emu/musiclib_evidence_probe.py` harici `MUSIC.LIB` örneğinin hash'ini,
  SD sektör yolunu, örnek `cluster_no`/`dir_entry` değerlerini, reader lookup
  round-trip'lerini ve section span coverage'ını tek komutta doğrular.
  `find_library_record_index()` aktif kayıtlar arasında firmware'in 4,000
  kayıtlık bounded eight-byte key aramasını modeller.
  `decode_library_section_node()`
  local builder ve bağımsız public hex örneğiyle örtüşen little-endian alanları
  açar; gerçek cihaz `MUSIC.LIB` görüntüsünde tüm section node/table coverage'ı
  doğrulanmıştır. Cihazın duplicate-key tie-break sırası ve location semantics
  hâlâ doğrulanmamıştır. `tools/emu/library_order_probe.py` önceki-section
  rank'ı sonraki candidate pass'e vererek comparator farkını izole eder; mevcut
  görüntüde GENRE sırası 4,000/4,000 eşleşir. Ayrıntı:
  [`findings-device-sd-library.md`](findings-device-sd-library.md).
- `tools/sim/library_walker.py`: stock walker’ın DFS, depth-8, `RECORD` skip ve
  target-count sözleşmesi; filesystem callback ABI’si modellenmez.
- MUSIC.LIB açık TODO'ları `docs/findings-music-lib-node-format.md` ve
  `docs/findings-device-sd-library.md` içindedir: `0xa9..0xf1` ve
  `0xfc..0xff` alanları opaque kalır; `0xf4..0xfb`
  `cluster_no`/`dir_entry` olarak okunur. Section reference `5` deepest-level
  mapping'i gerçek M30 görüntüsünde doğrulanmıştır, fakat duplicate-key
  tie-break ve primary location semantics açık kalır; reader lookup'ın
  doğrulanmış key boundary'si host'ta modellenmiştir.
- Son güvenli araç değişikliği `f09a4d5` (`feat: preserve library ordering on
  safe edits`): `tools/library/edit_library.py` değişikliksiz düzenlemeyi
  gerçek girdiyi byte-byte kopyalayarak sonlandırır; gerçek metadata
  değişikliklerinde mevcut section order tablolarını eşit anahtarlar için
  korur. `/Volumes` doğrudan çıktı yolu olarak reddedilir. Metadata değiştiren
  çıktı hâlâ yalnızca adaydır; `tools/library/libdiff.py` farkları görülmeden
  cihaza yazılmamalıdır.
- `c02057e` (`fix: model short-key library refinement`) ile host model,
  Ghidra'da doğrulanan kısa başlangıç anahtarı + eşit kümelerde artan yeniden
  karşılaştırma akışını ve section içi track/önceki-rank sıralamasını izliyor.
  Bu, gerçek metadata değişikliklerinin indeks farklarını azaltmak için yüksek
  getirili bir model düzeltmesidir; yine de cihaz üzerinde yeniden indeksleme
  ile doğrulanmadığı için edit çıktısını release/flash adayı yapmaz.
- `8d5c75a` (`feat: validate metadata library candidates`) ile editor; title,
  artist, album ve genre değerlerinde taşma/NUL girişini reddediyor, UTF-16/
  Latin-1 temsilini koruyor, unresolved location/link tail'i değiştirmiyor ve
  rebuilt section tabloları ile node bağlantılarını doğrulamadan çıktı
  üretmiyor. Kullanım: `python3 tools/library/edit_library.py INPUT OUTPUT
  --set RECORD.FIELD=VALUE`. OUTPUT `/Volumes` altında olamaz.
- `tools/emu/ui_resources.py`: altı corpus'ta doğrulanmış MCG node ve RU3
  group metadata'sı; user-facing isim veya node anlamı uydurulmaz.
- `tools/emu/ui_dispatcher.py`: now-playing op-`0x03` payload'ındaki doğrulanmış
  halfword, byte ve zero-word alanlarını `OpaqueMetadataPayload` olarak trace'e
  taşır; payload framebuffer'a çizilmez ve semantik atanmaz.
- `tools/emu/ui_dispatcher.py`, public SDK ile yapılan operation cross-check
  sayesinde `0x14` değerini arka plan rengi setter'ı, `0x12` değerini mevcut
  arka planla rectangle clear olarak modelliyor. M30 resident consumer ABI'si
  doğrudan çözülmediği için bu eşleme host'ta açıkça cross-build hypothesis
  olarak tutuluyor; M30 color/rectangle byte kanıtı ayrıdır.
- `NowPlaying.paint_dispatch_trace()` gerçek paint sınırını shared scroll
  trace'inden ayırır: üç doğrulanmış `(x,y,w,h)` clear rectangle'ı ve
  `0x1002` artwork control'ü yedi çağrılık sırayla taşır. Rectangle header'ı
  kanıtlanmıştır; payload tail'i opaque kalır. `observed_dispatch` adı artık
  yalnızca `0x1012`/`0x1013` içeren shared scroll zarfını ifade eder.
- `NowPlaying.state_dispatch_trace()` gerçek p-code state probe'unda ayrı ayrı
  çalıştırılan `0x100`, `0x20`, `0x200`, `0x800` ve `0x08` dallarının ham
  operation/identifier sırasını host JSON'daki `state_dispatch` altında taşır.
  Bu yalnızca dispatcher sınırıdır; frame/resource görsel anlamı tahmin
  edilmez.
- `lcd_preview.py` ve `m30_preview_session.py` aynı `state_dispatch` sözleşmesini
  LCD sink ve birleşik session trace'lerine de taşır; doğrulanmış RGB565 bant
  renkleri LCD round-trip testinde korunur.
- `tools/ghidra/run_now_playing_paint_decompile_probe.sh`, `FUN_40154ddc`
  decompile’ındaki dört halfword rectangle yazımını ve `&uStack_18` → op-`0x12`
  çağrısını koruyan dar bir static guard’dır. Probe dump’ındaki header sonrası
  stack byte’ları rectangle alanı kabul edilmez.
- `tools/emu/music_bitmap.py`: 12 corpus'ta doğrulanmış `music.sty` resource
  table'ının format `0x2`, boyut ve doğrudan little-endian RGB565 sözleşmesi;
  bilinmeyen formatlar reddedilir. `NowPlaying` resource 0 bitmap'ini gerçek
  framebuffer çıktısına taşır.
- `tools/emu/build_safe_ui_members.py`: yalnızca `music.sty` ve `setting.sty`
  değiştiren extracted-member candidate üretimi; iki bilinen `music.sty`
  layout'ını ve iki bilinen `setting.sty` kaynağını payload hash'leriyle
  doğrular, bilinmeyen düzenlerde durur; flashable HEX üretmez. UI bulguları:
  [`findings-ui-resources.md`](findings-ui-resources.md).

## Bilinçli olarak uygulanmayanlar

- Tam ATJ2127 boot, bank loader'ın çözülmemiş exception yolu, gerçek LCD/DAC,
  fiziksel key ADC eşlemesi ve controller register/IRQ zamanlaması.
- Tam USB mass-storage CBW/CSW framing'i, status anlamları ve controller
  timing'i; mevcut host modeli yalnızca doğrulanmış block-request alanlarını
  taşır.
- MCG localized-name ve node→application eşlemesi.
- Decoder callback'i başarılı PCM yolu gibi kullanmak.
- Cihazda doğrulanmamış firmware veya HEX üretimini release olarak sunmak.

## Sıradaki çalışma kuralı

Yeni bir davranış ancak şu sırayla eklenir:

1. Kanıtı ilgili binary/probe/Ghidra bulgusuyla sınırla.
2. Kanıtlanmış kısmı host emulator modeline ekle.
3. Belirsiz kısmı fail-closed bırak.
4. Regression test ve ilgili finding dokümanını güncelle.
5. Tek anlamlı kapsamla commit et; push yapma.

## DSP üyeleri: Codex için yön (2026-12-08)

Kanıt dosyası [`findings-dsp-members.md`](findings-dsp-members.md). Aşağıdakiler
hash-pinned `analysis/community/fw` üzerinde yeniden doğrulandı; DSP komut
kümesi (ISA) ve kod akışı hâlâ **UNKNOWN**, bu notlar onu çözmez.

* **VERIFIED:** `aewav.dsp` dosya ofseti `0x568`'de 8 girişli
  `-1,-1,-1,-1,2,4,6,8` dizisi iki kez art arda bulunuyor; `0x588` ikinci
  kopyanın başlangıcı ve data bölümünün sonuna kadar aynı 8 girişli tabloyu
  içeriyor. Her iki başlangıçta da ilk 8 signed 32-bit little-endian değer
  standart IMA ADPCM index-adjust tablosuyla eşleşiyor. 89 değerlik step-size
  dizisiyle birlikte bu, yalnızca IMA ADPCM ilişkili tablo verisini destekler;
  kodlayıcı/çözücü kod akışı çözülmedi.
  Yalnızca veri tablosu düzeyindedir; kodlayıcı/çözücü kod akışı çözülmedi.
* **VERIFIED (bayt özdeşliği):** `adppdrc.dsp` (segment dosya ofseti `0xf00`,
  boyut `0x3240`) ve `audiopp.dsp` (segment dosya ofseti `0x600`, boyut `0x2fd8`)
  aynı DSP adresine (`0x34200`) yüklenir. İki segment arasında tam `0x3e9` (1001)
  baytlık ardışık özdeş blok var: `adppdrc.dsp` `0x1483`, `audiopp.dsp` `0xb53`.
  Konum-hizalı karşılaştırma yalnızca 409 eşit bayt ve en uzun `0x28` bayt
  verir; eşleşme kaydırmalıdır (segment içinde 1411 ve 1363), bu yüzden sabit
  ofsetli karşılaştırma bunu kaçırır. Bayt özdeşliği kod paylaşımını, komut
  sınırını veya komut genişliğini kanıtlamaz.
* **INFERENCE (zayıf):** Özdeş bloğun hemen sonrasında 32-bit hizalı sözcükler
  (`de9b12c5` / `de9b0238`, sonra `fcb01188` ve `fb715189` iki dosyada aynı,
  ardından `458058c8` / `4580d4b6`) yalnızca düşük 16 bitte ayrışıyor. Bu, sabit
  genişlikli 32-bit sözcük ve 16 bitlik bir operand/sabit alanı hipotezini
  destekler ama tek başına kanıt değildir. Eşleşme `mod 4 = 3` başlasa da
  faz ölçümünde göreli faz 1, mutlak 4-bayt hizalı sözcük başlangıçlarına
  karşılık geliyor ve tekrarlı-sözcük sayısı diğer fazlardan yüksek; bu zayıf
  destek sağlar, komut biçimini kanıtlamaz.

Tamamlanan ilk ölçüm turu:

1. `0x3e9` ortak blok çıkarıldı; faz-1 hizası tekrar sayımıyla zayıf destek
   buldu.
2. Yüksek-bayt ve üst-16-bit dağılımları ölçüldü; tek başlarına komut alanını
   belirlemiyor.
3. `aewav.dsp` kod bölümüyle karşılaştırıldı; sonraki sözcüklerin dört üst
   yarım-sözcüğünden üçü orada mevcut.
4. Ölçümler `findings-dsp-members.md`'ye UNKNOWN/INFERENCE sınırlarıyla yazıldı.

Bu ilk ölçüm turu tamamlandı ve `findings-dsp-members.md`'ye kaydedildi. Faz-1
tekrarlı-sözcük sayımı hizalı fazı destekliyor; üst-16-bit ortaklığı `aewav`
kodunda kısmi, yüksek-bayt histogramları ise belirleyici değil. Bunların hiçbiri
ISA çözümü sayılmıyor. Sonraki adım, farklı bir referans/çıktı çifti veya ISA
belirtimi olmadan mnemonic çıkarmaya çalışmak değil; yeni kanıt kaynağı bulmak.

## Kanonik belgeler

- [`qemu-coverage.md`](qemu-coverage.md)
- [`community-integration.md`](community-integration.md)
- [`release-candidate.md`](release-candidate.md)
- [`findings-kernel-loader.md`](findings-kernel-loader.md)
- [`findings-filesystem-drivers.md`](findings-filesystem-drivers.md)
- [`findings-music-lib-node-format.md`](findings-music-lib-node-format.md)
- [`library-builder.md`](library-builder.md): record storage, key conversion,
  index passes, node writer, and large-library constraints.
- [`findings-library-record-locations.md`](findings-library-record-locations.md)
- [`findings-ui-resources.md`](findings-ui-resources.md)
- [`findings-decoder-callback.md`](findings-decoder-callback.md)
- [`findings-cards-driver.md`](findings-cards-driver.md)
- [`findings-device-artifacts.md`](findings-device-artifacts.md): çevrimiçi
  M30 kaynakları, eksik cihaz artefaktları ve güvenlik sınırları.
- [`provenance-risk.md`](provenance-risk.md): public/private reverse-engineering
  artifact ayrımı ve MIT lisansının kapsam sınırı.
- [`discovery-environment.md`](discovery-environment.md)
- [`corpus-downloads.md`](corpus-downloads.md): dated Drive folder URLs,
  hashes, download verification, and extraction boundary.
- [`../tools/rom/README.md`](../tools/rom/README.md)
- [`findings-config-item-inventory.md`](findings-config-item-inventory.md),
  [`findings-sty-string-table.md`](findings-sty-string-table.md) and
  [`findings-mcg-menu-trees.md`](findings-mcg-menu-trees.md): config items,
  settings fields, `.sty` string tables and menu trees (2026-12-08).
- [`findings-udisk-driver.md`](findings-udisk-driver.md) and
  [`findings-wd-ctl-register-writes.md`](findings-wd-ctl-register-writes.md):
  USB mass-storage driver overview and the `0xc012001c` restart writes.
- [`option5-readiness-checklist.md`](option5-readiness-checklist.md) and
  [`findings-release-note-diffs.md`](findings-release-note-diffs.md): deferred
  device-side ROM readout gates (with the MIPS16 assembler round-trip result)
  and the release-note evidence, including the volume-limit field mapping.

## Değişmez kurallar

- Orijinal HEX'i silme veya üzerine yazma; her değişiklikten önce ve sonra
  SHA-256 üret.
- FWU boyutu, sektör düzeni ve checksum/trailer korunur.
- Donanımda test edilmeyen davranışı kesin çalışır diye yazma.
- Test anahtarlarını ve gereksiz community anahtarlarını final HEX'e koyma.
