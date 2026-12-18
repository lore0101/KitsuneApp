# 📕 Manuale Gestione Errori a 360° — Kitsune

La cartella `errors/` centralizza **36 casistiche di errore** suddivise in 10 categorie (`BIN`, `LIB`, `GDB`, `MEM`, `PATCH`, `GHIDRA`, `WIN`, `UNPACK`, `SCRIPT`, `CFG`), con classificatori automatici per caricamento binari, runtime GDB e script della Console Python.

## 1. Binari & Formato (`BIN`)
| Codice | Gravità | Causa | Soluzione |
| :--- | :--- | :--- | :--- |
| `FILE_NOT_FOUND` | ERROR | Percorso inesistente o spostato. | Riapri il file con **Apri Binario**. |
| `IS_A_DIRECTORY` | WARNING | Selezionata una cartella invece di un eseguibile. | Seleziona un ELF Linux o PE Windows. |
| `EMPTY_FILE` | ERROR | File da 0 byte. | Ricompila o riscarica la challenge. |
| `TEXT_OR_SCRIPT_FILE` | WARNING | Script `#!` o file di testo puro. | Aprilo con un editor di testo. |
| `INVALID_BINARY_FORMAT` | ERROR | Magic non ELF/PE o header corrotti. | Controlla con `file` o scheda **📦 Unpacker**. |
| `PERMISSION_DENIED` | WARNING | Manca il bit eseguibile `+x`. | Esegui `chmod +x <file>` o usa vista Statica. |
| `ARCH_MISMATCH` | WARNING | Architettura non nativa (ARM/MIPS/32-bit). | Usa vista Statica o `qemu-user -g` + GDB remoto. |

## 2. Librerie & Linker (`LIB`)
| Codice | Gravità | Causa | Soluzione |
| :--- | :--- | :--- | :--- |
| `MISSING_SHARED_LIB` | WARNING | Librerie `.so` mancanti (tipico CTF). | Carica comunque in Statico + popup **📚 Librerie (.so)…** (`LD_LIBRARY_PATH` + `solib-search-path`). |
| `GLIBC_VERSION_MISMATCH` | WARNING | Versione `GLIBC_2.xx` incompatibile. | Fornisci la `libc.so.6` della CTF via **📚 Librerie (.so)…**. |
| `NO_DEBUG_SYMBOLS` | INFO | Binario stripped (`sub_<hex>`). | Usa Ghidra, XREFs e `L`/`N` per rinominare. |

## 3. GDB, Segnali & Anti-Debug (`GDB`)
| Codice | Gravità | Causa | Soluzione |
| :--- | :--- | :--- | :--- |
| `GDB_NOT_FOUND` | ERROR | `gdb` non installato. | `sudo dnf install gdb` / `sudo apt install gdb`. |
| `GDB_SESSION_CLOSED` | WARNING | Sessione GDB o server remoto chiuso. | Premi `↺ Riavvia`. |
| `PTRACE_DENIED` | WARNING | Yama `ptrace_scope` o anti-debug `ptrace`. | Break su `ptrace` + `$rax = 0` / NOP oppure regola `yama/ptrace_scope`. |
| `SIGNAL_SIGSEGV` | ERROR | Segmentation Fault (dereferenziazione invalida / overflow). | Usa `$rip`, Call Stack e **⚡ GEF → Telescope / Pattern Offset**. |
| `SIGNAL_SIGABRT` | ERROR | Stack smashing / corruzione heap / `assert`. | Controlla **⚡ GEF → 🐤 Canary** e **📦 Heap**. |
| `SIGNAL_SIGILL` | ERROR | Opcode illegali (codice cifrato o patch errata). | Controlla **📦 Unpacker** o disattiva la patch. |
| `SIGNAL_SIGFPE` | WARNING | Divisione per zero / overflow aritmetico. | Controlla i registri sull'istruzione corrente. |
| `REMOTE_CONNECTION_FAILED` | ERROR | Target remoto non raggiungibile. | Verifica porta TCP di `winedbg` / `gdbserver` / `qemu`. |

## 4. Memoria, Patching, Ghidra, Proton, Unpacker (`MEM` / `PATCH` / `GHIDRA` / `WIN` / `UNPACK`)
- `MEM_ACCESS_DENIED` — Indirizzo non mappato o NULL (verifica `Mappa RAM`).
- `HW_WATCHPOINT_LIMIT` — Superato il limite di 4 watchpoint hardware x86-64 (DR0–DR3).
- `PATCH_ASM_SYNTAX` / `PATCH_SIZE_OVERFLOW` — Errore di sintassi Intel o istruzione più lunga dell'originale.
- `GHIDRA_NOT_FOUND` / `GHIDRA_TIMEOUT` — Auto-recovery percorso o usa profilo `⚡ Veloce`.
- `PROTON_NOT_FOUND` — Seleziona Steam Proton / Wine in `⚙ Impostazioni`.
- `UPX_NOT_FOUND` — Installa `upx` o usa **Break OEP + Esporta Binario Unpacked**.

## 5. Console Python / Scripting (`SCRIPT`) & Config (`CFG`)
- `SCRIPT_SYNTAX_ERROR` — Errore di sintassi/indentazione nello script utente.
- `SCRIPT_NO_BINARY_LOADED` — Accesso a `prog`/`mapper`/`cfg` senza binario aperto (`NoneType`).
- `SCRIPT_UNKNOWN_SYMBOL` — Nome/attributo inesistente (suggerisce gli oggetti Kitsune disponibili).
- `SCRIPT_RUNTIME_ERROR` — Eccezione generica a runtime (divisione per zero, `IndexError`, `RecursionError`, ecc.).
- `CONFIG_CORRUPT_JSON` — JSON corrotto in `conf/` (backup `.bak` automatico + ripristino sicuro).

## 6. Errori Operativi Utente (Sessione Live, Scanner, Unpacker, Ghidra)
| Codice | Gravità | Causa | Soluzione |
| :--- | :--- | :--- | :--- |
| `GDB_INFERIOR_BUSY` | WARNING | Scanner RAM / GEF / Struct Live / Data Inspector lanciati mentre il programma sta ancora girando. | Premi `⏸ Pausa` o attendi un Breakpoint prima di leggere la RAM live. |
| `SCAN_INVALID_VALUE` | WARNING | Valore inserito nello Scanner incompatibile col tipo (es. testo in `i32`). | Usa il tipo `all` (Auto) o `ascii`, oppure inserisci un numero valido (`123`, `0x1337`). |
| `UNPACK_BEFORE_DECRYPT` | WARNING | `Esporta Binario Unpacked` premuto prima che il packer decripti la sezione in RAM. | Usa `🎯 Break OEP` + `F9` + `F8` oltre il ciclo di decifrazione, poi riesporta. |
| `WATCHPOINT_NEEDS_GDB` | INFO | Watchpoint creato in modalità Statica senza GDB avviato. | Avvia il binario in GDB: i watchpoint pendenti si attiveranno automaticamente. |
| `GHIDRA_SCRIPT_COMPILE_ERR` | ERROR | Errore compilazione Java in Ghidra Headless (JDK o API incompatibile). | Verifica Java 17/21 e il percorso `support/analyzeHeadless` in `⚙ Impostazioni`. |
