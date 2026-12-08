# `.sty` string id tables (static, 2026-12-08)

String ids of the community firmware `.sty` members, read from the `{offset,size}`
tables located as described in `findings-mcg-menu-trees.md` (VERIFIED, file bytes).
The text is UTF-16LE in the file; line breaks inside a string are shown as `\n`.
Ids with bit 15 set in menu or code (`0x8000 | n`) index the `common.sty` table.
The `common.sty` run listed here is only the contiguous run found (48 entries); `setting.sty` is
documented in `findings-sty-string-table.md`. This file does not claim which
application function uses which id.

## `common.sty (contiguous run)`

| id | text |
| --- | --- |
| `0x0` | Please insert earphone! |
| `0x1` | Jas |
| `0x2` | Jas nastaven! |
| `0x3` | Ukončení |
| `0x4` | Zrušit |
| `0x5` | Ignorovat |
| `0x6` | Ne |
| `0x7` | OK |
| `0x8` | Opakovat akci |
| `0x9` | Ano |
| `0xa` | Karta katalogu |
| `0xb` | Prázdná Karta! |
| `0xc` | Karta SD \n byla odstraněna |
| `0xd` | Zvolit typ připojení: |
| `0xe` | Close music player one moment And then delete "[%s]"? |
| `0xf` | Karta prostor Chyba! |
| `0x10` | Nastavení času |
| `0x11` | Vytvořit seznam skladeb |
| `0x12` | "[%s]" odstranit? |
| `0x13` | Mazání... |
| `0x14` | "[%s]" odstraněn! |
| `0x15` | Disk Chyba |
| `0x16` | Prázdný Disk! |
| `0x17` | Removed the earphone, It will mute the radio! |
| `0x18` | Soubory nebyly nalezeny |
| `0x19` | Formát souboru \nnení podporován! |
| `0x1a` | Otevření souboru se nezdařilo |
| `0x1b` | Formát Chyba! |
| `0x1c` | Nabito. |
| `0x1d` | Please insert card! |
| `0x1e` | vytvořen Seznam, Nebo Ne |
| `0x1f` | Posl. přehrané |
| `0x20` | Nabít a přehrát |
| `0x21` | Nabít a přenést |
| `0x22` | hlavní adresáře |
| `0x23` | Baterie je vybitá. Proveďte nabití prosím. |
| `0x24` | Baterie je vybitá. Brzy se ukončí. |
| `0x25` | Nenal. žádné sezn. skl. |
| `0x26` | Nyní se přehrává |
| `0x27` | Vyp |
| `0x28` | Zap |
| `0x29` | Mož. př. zobr. st. \n tohoto tl. na lib. obr. |
| `0x2a` | s |
| `0x2b` | 10 sekund |
| `0x2c` | 20 sekund |
| `0x2d` | 30 sekund |
| `0x2e` | Vždy zap. |
| `0x2f` | Čekejte, prosím  |

## `browser.sty`

| id | text |
| --- | --- |
| `0x0` | Odstr. |
| `0x1` | N/A |
| `0x2` | Odstranit vše |
| `0x3` | Nelze odstranit! |
| `0x4` | Odstr. všechny nahrávky \n rádia VKV? |
| `0x5` | Odstr. všechny nahrávky \n hlasu? |
| `0x6` | Delete OK |
| `0x7` | N/A |
| `0x8` | Nenalezeny žádné \nnahrávky rádia VKV |
| `0x9` | Nenalezeny žádné \n nahrávky hlasu |
| `0xa` | N/A |
| `0xb` | Přehrát |
| `0xc` | N/A |

## `playlist.sty`

| id | text |
| --- | --- |
| `0x0` | Mistr Creat nepodaří! |
| `0x1` | Mistr chyba disku! |
| `0x2` | Mistr prostor Chyba! |
| `0x3` | Avslutade |
| `0x4` | Karta disku Creat nepodaří! |
| `0x5` | Karta chyba disku! |
| `0x6` | Karta prostor Chyba! |
| `0x7` | Vyhledávání ... |
| `0x8` | uhost disku Creat nepodaří! |
| `0x9` | uhost chyba disku! |
| `0xa` | uhost prostor Chyba! |

## `mainmenu.sty`

| id | text |
| --- | --- |
| `0x0` | Modrá |
| `0x1` | [%s] |
| `0x2` | Datum: |
| `0x3` | E-Knihy |
| `0x4` | Zobrazit  složku |
| `0x5` | Šedý |
| `0x6` | Zelený |
| `0x7` | Play Settings |
| `0x8` | [%s] |
| `0x9` | Classification of music |
| `0xa` | Music |
| `0xb` | Obrázky |
| `0xc` | [%s] |
| `0xd` | Růžová |
| `0xe` | [%s] |
| `0xf` | Ekvalizér |
| `0x10` | My favorite |
| `0x11` | Červená |
| `0x12` | Vyp |
| `0x13` | Rock |
| `0x14` | Pop |
| `0x15` | Soft |
| `0x16` | Jazz |
| `0x17` | Klasika |
| `0x18` | Techno |
| `0x19` | Vlastní |
| `0x1a` | Setting |
| `0x1b` | Motiv |
| `0x1c` | Budík režim |
| `0x1d` | N/A |
| `0x1e` | Stop celkem: |
| `0x1f` | Stopa: |
| `0x20` | [%s] |
| `0x21` | Video |

## `music.sty`

| id | text |
| --- | --- |
| `0x0` | Obnovovací frekvence |
| `0x1` | Replay Interval |
| `0x2` | Režim opakování |
| `0x3` | Opakujte nastavení |
| `0x4` | Přidat záložku |
| `0x5` | Přidat do seznamu\n skladeb |
| `0x6` | Přidat \n "[%s]" do [%s]? |
| `0x7` | Do kterého \n sezn. skladeb? |
| `0x8` | Alba |
| `0x9` | Obal alba |
| `0xa` | Vš. skladby |
| `0xb` | Stopa již byla \n přidána |
| `0xc` | "[%s]"\n přidána do [%s]! |
| `0xd` | [%s] vytvořen! |
| `0xe` | Skl. "[%s]"\n odebrána z  [%s]! |
| `0xf` | Nastaven časovač \n vypnutí! |
| `0x10` | Nastaveno omezení hlas.! |
| `0x11` | Interpr. |
| `0x12` | Audioknihy |
| `0x13` | Autoři |
| `0x14` | Záložky |
| `0x15` | Knihy |
| `0x16` | Skladbu nelze v seznamu stop nalézt |
| `0x17` | Klasika |
| `0x18` | Vymazat seznam stop |
| `0x19` | Vymazat [%s]? |
| `0x1a` | Vlastní |
| `0x1b` | Odstranit audioknihu |
| `0x1c` | Odstranit záložku |
| `0x1d` | Odebrat ze sez. skladeb |
| `0x1e` | Odebrat \n"[%s]"\n z \n[%s]\n? |
| `0x1f` | Odstr. |
| `0x20` | Delete ALL |
| `0x21` | Ekvalizér |
| `0x22` | FullSound |
| `0x23` | Spuštění ekvalizéru \n vypne FullSound. \n Pokračovat? |
| `0x24` | Pop |
| `0x25` | Žánry |
| `0x26` | Soft |
| `0x27` | Maximum number of 'playlists on the go' reached! Delete an existing file of 'Playlist on the go'  |
| `0x28` | Jazz |
| `0x29` | Pro přehr. tohoto titulu \n aktivujte zařízení |
| `0x2a` | Autorizační Informace |
| `0x2b` | N/A |
| `0x2c` | N/A |
| `0x2d` | N/A |
| `0x2e` | N/A |
| `0x2f` | N/A |
| `0x30` | N/A |
| `0x31` | N/A |
| `0x32` | N/A |
| `0x33` | N/A |
| `0x34` | N/A |
| `0x35` | N/A |
| `0x36` | N/A |
| `0x37` | N/A |
| `0x38` | N/A |
| `0x39` | N/A |
| `0x3a` | N/A |
| `0x3b` | Přehrát hudbu... |
| `0x3c` | Ne Záložky! |
| `0x3d` | Nenal. žádné skl. |
| `0x3e` | Skladbu nelze v seznamu stop nalézt |
| `0x3f` | Sezn. skl. |
| `0x40` | Seznam stop na cesty [1] |
| `0x41` | Seznam stop na cesty [2] |
| `0x42` | Seznam stop na cesty [3] |
| `0x43` | cue playlist |
| `0x44` | Přehrát |
| `0x45` | Režim př. |
| `0x46` | Pokračovat [%s] |
| `0x47` | Proměnná rychlost přehrávání |
| `0x48` | N/A |
| `0x49` | Opak.vše |
| `0x4a` | Prohlédnout hráčů |
| `0x4b` | Opak. |
| `0x4c` | Opak. vypnuto |
| `0x4d` | Opakovat 1 |
| `0x4e` | Rock |
| `0x4f` | Přejít na záložku |
| `0x50` | cue setmenu |
| `0x51` | N/A |
| `0x52` | Nastavit čas. vypnutí... |
| `0x53` | Nastaven časovač   vypnutí! |
| `0x54` | Nastaveno omezení hlas.! |
| `0x55` | Náhodné |
| `0x56` | Náhodně vše |
| `0x57` | Časovač vypnutí |
| `0x58` | Nastavení zvuku |
| `0x59` | Rate |
| `0x5a` | Režim navigace |
| `0x5b` | Část |
| `0x5c` | Název videa |
| `0x5d` | Techno |
| `0x5e` | ...tohoto alba |
| `0x5f` | ...tohoto interpreta |
| `0x60` | ...tohoto žánru |
| `0x61` | …Vš. skladby |
| `0x62` | Upl. čas: [%s] minut |
| `0x63` | Mins |
| `0x64` | B |
| `0x65` | H |
| `0x66` | L |
| `0x67` | M |
| `0x68` | T |
| `0x69` | Omezení hlas. |
| `0x6a` | N/A |

## `udisk.sty`

| id | text |
| --- | --- |
| `0x0` | Nabíjení… |
| `0x1` | Nabito. |
| `0x2` | Neodpojujte! |

## `usound.sty`

| id | text |
| --- | --- |
| `0x0` | Nabíjení… |
| `0x1` | Nabito. |
| `0x2` | Neodpojujte! |
| `0x3` | USB |

## `upgrade.sty`

| id | text |
| --- | --- |
| `0x0` | firmware upgrade failed |
| `0x1` | firmware upgrade succeed |
| `0x2` | Μην απενεργοποιείτε \n κατά τη διάρκεια της \n αναβάθμισης \n υλικολογισμικού. |
| `0x3` | Αναβάθμιση υλικολογ... |
