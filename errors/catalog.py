"""Catalogo completo a 360° delle casistiche di errore di Kitsune + classificatori automatici.

Copre 8 aree (35 codici):
- BIN    : Caricamento e validazione file ELF / PE / script / permessi
- LIB    : Librerie condivise (.so / .dll), dynamic linker, simboli
- GDB    : Sessione GDB, segnali (SIGSEGV/SIGABRT/SIGILL/SIGFPE), ptrace/Yama, timeout, remoto
- MEM    : Accesso memoria non mappata, hardware watchpoint esauriti, scrittura RO
- PATCH  : Assemblaggio istruzioni, overflow dimensione patch, export binario
- GHIDRA : Path mancante, errore compilazione script, timeout, cache corrotta
- WIN    : Proton/Wine mancante, prefix corrotto, connessione winedbg fallita
- UNPACK : UPX mancante, header UPX corrotto, regione dump illeggibile
- SCRIPT : Console Python / Mini-IDAPython (SyntaxError, binario non caricato, loop/ricorsione, ecc.)
- CFG    : File JSON di progetto/impostazioni corrotti o disco non scrivibile
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class KitsuneErrorInfo:
    code: str
    category: str
    title: str
    severity: str  # "INFO" | "WARNING" | "ERROR" | "CRITICAL"
    description: str
    recovery_hint: str


ERROR_CATALOG: Dict[str, KitsuneErrorInfo] = {
    # --- 1. BINARI & FORMATO ---
    "FILE_NOT_FOUND": KitsuneErrorInfo(
        code="FILE_NOT_FOUND",
        category="BIN",
        title="File non trovato",
        severity="ERROR",
        description="Il percorso indicato non esiste più sul disco o è stato spostato/rinominato.",
        recovery_hint="Verifica il percorso del file e riaprilo con 'Apri Binario'.",
    ),
    "IS_A_DIRECTORY": KitsuneErrorInfo(
        code="IS_A_DIRECTORY",
        category="BIN",
        title="Selezionata una cartella invece di un binario",
        severity="WARNING",
        description="Hai selezionato una directory invece di un file eseguibile ELF o PE.",
        recovery_hint="Seleziona un eseguibile Linux ELF oppure un file Windows .exe / .dll.",
    ),
    "EMPTY_FILE": KitsuneErrorInfo(
        code="EMPTY_FILE",
        category="BIN",
        title="File vuoto (0 byte)",
        severity="ERROR",
        description="Il file ha dimensione 0 byte e non contiene intestazioni o codice.",
        recovery_hint="Controlla se il download o la compilazione del binario CTF è fallita.",
    ),
    "TEXT_OR_SCRIPT_FILE": KitsuneErrorInfo(
        code="TEXT_OR_SCRIPT_FILE",
        category="BIN",
        title="File di testo o script interpretato (#!)",
        severity="WARNING",
        description="Il file è uno script (Bash/Python/etc.) o testo puro, non un binario compilato ELF/PE.",
        recovery_hint="Apri il file con un editor di testo invece del disassemblatore.",
    ),
    "INVALID_BINARY_FORMAT": KitsuneErrorInfo(
        code="INVALID_BINARY_FORMAT",
        category="BIN",
        title="Formato binario non valido o header corrotti",
        severity="ERROR",
        description="Il file non ha magic ELF (\\x7fELF) o PE (MZ) valido oppure le sezioni sono danneggiate.",
        recovery_hint="Controlla il file con `file <binario>` o ispezionalo nella scheda 📦 Unpacker.",
    ),
    "PERMISSION_DENIED": KitsuneErrorInfo(
        code="PERMISSION_DENIED",
        category="BIN",
        title="Permesso di esecuzione mancante (+x)",
        severity="WARNING",
        description="Il binario ELF non ha il permesso eseguibile (+x) sul filesystem.",
        recovery_hint="Esegui `chmod +x <binario>` nel terminale oppure procedi in sola modalità Statica.",
    ),
    "ARCH_MISMATCH": KitsuneErrorInfo(
        code="ARCH_MISMATCH",
        category="BIN",
        title="Architettura non eseguibile nativamente",
        severity="WARNING",
        description="Il binario è per un'architettura diversa dall'host (es. ARM/AArch64/MIPS o 32-bit senza multilib).",
        recovery_hint="Usa l'analisi statica oppure avvia `qemu-user -g 1234 <bin>` e collega GDB in remoto.",
    ),

    # --- 2. LIBRERIE CONDIVISE & LINKER ---
    "MISSING_SHARED_LIB": KitsuneErrorInfo(
        code="MISSING_SHARED_LIB",
        category="LIB",
        title="Libreria condivisa mancante (.so / .dll)",
        severity="WARNING",
        description="Il binario richiede librerie esterne non presenti nei percorsi di sistema (classico nelle CTF).",
        recovery_hint=(
            "Il binario è comunque caricato in modalità Statica. "
            "Usa il popup o '🛡 Info ELF → Librerie & Simboli → 📚 Librerie (.so)…' per aggiungere i file .so."
        ),
    ),
    "GLIBC_VERSION_MISMATCH": KitsuneErrorInfo(
        code="GLIBC_VERSION_MISMATCH",
        category="LIB",
        title="Versione GLIBC incompatibile (GLIBC_2.xx not found)",
        severity="WARNING",
        description="Il binario è stato compilato contro una versione di libc diversa da quella installata sul sistema.",
        recovery_hint="Importa la `libc.so.6` fornita dalla CTF tramite '📚 Librerie (.so)…' (o usa `patchelf` / `pwninit`).",
    ),
    "NO_DEBUG_SYMBOLS": KitsuneErrorInfo(
        code="NO_DEBUG_SYMBOLS",
        category="LIB",
        title="Binario stripped (nessun simbolo di debug)",
        severity="INFO",
        description="Il binario non contiene simboli DWARF/symtab; le funzioni sono nominate `sub_<hex>`.",
        recovery_hint="Usa Ghidra, le XREFs sulle stringhe e il tasto `L`/`N` per rinominare le funzioni e i dati.",
    ),

    # --- 3. GDB, SEGNALI & ANTI-DEBUG ---
    "GDB_NOT_FOUND": KitsuneErrorInfo(
        code="GDB_NOT_FOUND",
        category="GDB",
        title="GDB non installato",
        severity="ERROR",
        description="L'eseguibile `gdb` non è presente nel PATH di sistema.",
        recovery_hint="Installa GDB (`sudo dnf install gdb` / `sudo apt install gdb`). La vista statica resta attiva.",
    ),
    "GDB_SESSION_CLOSED": KitsuneErrorInfo(
        code="GDB_SESSION_CLOSED",
        category="GDB",
        title="Sessione GDB terminata o chiusa",
        severity="WARNING",
        description="Il processo GDB o il server remoto ha chiuso la connessione.",
        recovery_hint="Premi `↺ Riavvia` per aprire una nuova sessione pulita.",
    ),
    "PTRACE_DENIED": KitsuneErrorInfo(
        code="PTRACE_DENIED",
        category="GDB",
        title="ptrace bloccato (Yama / Anti-Debug)",
        severity="WARNING",
        description="Il kernel o un controllo anti-debug (`ptrace(PTRACE_TRACEME)`) impedisce il debug/attach.",
        recovery_hint=(
            "Se è un anti-debug nel binario, piazza un breakpoint su `ptrace` e imposta `$rax = 0` (o patcha con NOP). "
            "Se è Yama su attach PID: `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope`."
        ),
    ),
    "SIGNAL_SIGSEGV": KitsuneErrorInfo(
        code="SIGNAL_SIGSEGV",
        category="GDB",
        title="Crash: Segmentation Fault (SIGSEGV)",
        severity="ERROR",
        description="Il programma ha letto/scritto un indirizzo di memoria non valido (es. dereferenziazione NULL o buffer overflow).",
        recovery_hint="Controlla `$rip`, i registri, il Call Stack e usa `⚡ GEF → Telescope / Pattern Offset` per trovare l'offset!",
    ),
    "SIGNAL_SIGABRT": KitsuneErrorInfo(
        code="SIGNAL_SIGABRT",
        category="GDB",
        title="Abort: SIGABRT (Stack Smashing / Heap Corruption / assert)",
        severity="ERROR",
        description="Il processo si è interrotto bruscamente (spesso `*** stack smashing detected ***` o `double free` glibc).",
        recovery_hint="Ispeziona il Call Stack e `⚡ GEF → 🐤 Canary` / `📦 Heap` per capire la causa esatta.",
    ),
    "SIGNAL_SIGILL": KitsuneErrorInfo(
        code="SIGNAL_SIGILL",
        category="GDB",
        title="Istruzione illegale (SIGILL)",
        severity="ERROR",
        description="La CPU ha tentato di eseguire opcode non validi (es. salto su dati, patch sbagliata o codice ancora cifrato).",
        recovery_hint="Verifica se il salto è finito in una sezione cifrata (scheda 📦 Unpacker) o disattiva l'ultima patch.",
    ),
    "SIGNAL_SIGFPE": KitsuneErrorInfo(
        code="SIGNAL_SIGFPE",
        category="GDB",
        title="Errore aritmetico (SIGFPE — divisione per zero)",
        severity="WARNING",
        description="Si è verificata una divisione per zero o un overflow aritmetico non gestito.",
        recovery_hint="Controlla i registri dividendo/divisore (`rax`/`rdx`/`rcx`) sull'istruzione corrente.",
    ),
    "REMOTE_CONNECTION_FAILED": KitsuneErrorInfo(
        code="REMOTE_CONNECTION_FAILED",
        category="GDB",
        title="Connessione GDB remota fallita",
        severity="ERROR",
        description="Impossibile connettersi al target remoto (`winedbg --gdb`, `gdbserver.exe` o `qemu-user`).",
        recovery_hint="Verifica che host/porta siano attivi e che il firewall non blocchi la porta TCP.",
    ),

    # --- 4. MEMORIA & WATCHPOINT ---
    "MEM_ACCESS_DENIED": KitsuneErrorInfo(
        code="MEM_ACCESS_DENIED",
        category="MEM",
        title="Indirizzo di memoria non mappato o illeggibile",
        severity="WARNING",
        description="GDB non riesce a leggere o scrivere l'indirizzo richiesto (`Cannot access memory at address`).",
        recovery_hint="Controlla la mappa RAM (`📚 Call Stack & Mappa RAM`) e verifica che il puntatore sia valido e non NULL.",
    ),
    "HW_WATCHPOINT_LIMIT": KitsuneErrorInfo(
        code="HW_WATCHPOINT_LIMIT",
        category="MEM",
        title="Limite Hardware Watchpoint CPU raggiunto (max 4 su x86-64)",
        severity="WARNING",
        description="La CPU x86-64 dispone solo di 4 registri di debug hardware (DR0–DR3).",
        recovery_hint="Rimuovi o disabilita un vecchio watchpoint nella scheda `🔴 Breakpoint & Watchpoint` prima di aggiungerne altri.",
    ),

    # --- 5. PATCHING & EXPORT ---
    "PATCH_ASM_SYNTAX": KitsuneErrorInfo(
        code="PATCH_ASM_SYNTAX",
        category="PATCH",
        title="Sintassi istruzione Assembly non valida",
        severity="ERROR",
        description="L'assemblatore non è riuscito a codificare l'istruzione inserita.",
        recovery_hint="Usa sintassi Intel x86-64 standard (es. `nop`, `xor eax, eax`, `jmp 0x401200`, `mov eax, 1`).",
    ),
    "PATCH_SIZE_OVERFLOW": KitsuneErrorInfo(
        code="PATCH_SIZE_OVERFLOW",
        category="PATCH",
        title="Patch più grande dell'istruzione originale",
        severity="WARNING",
        description="I byte generati superano la lunghezza dell'istruzione originale e sovrascriveranno l'istruzione successiva.",
        recovery_hint="Usa un'istruzione più corta oppure compensa con `NOP` fino al confine dell'istruzione successiva.",
    ),

    # --- 6. GHIDRA & PROTON/WINE & UNPACKER ---
    "GHIDRA_NOT_FOUND": KitsuneErrorInfo(
        code="GHIDRA_NOT_FOUND",
        category="GHIDRA",
        title="Ghidra analyzeHeadless non trovato",
        severity="WARNING",
        description="Il percorso configurato per Ghidra non esiste o non contiene `support/analyzeHeadless`.",
        recovery_hint="Clicca `Percorso…` nella scheda Codice C o imposta la cartella di Ghidra in Impostazioni.",
    ),
    "GHIDRA_TIMEOUT": KitsuneErrorInfo(
        code="GHIDRA_TIMEOUT",
        category="GHIDRA",
        title="Timeout decompilazione Ghidra superato",
        severity="WARNING",
        description="Il binario è molto grande o offuscato e Ghidra ha superato il limite di tempo configurato.",
        recovery_hint="Seleziona il profilo `⚡ Veloce (Binari Grandi)` oppure aumenta il timeout in `⚙ Impostazioni`.",
    ),
    "PROTON_NOT_FOUND": KitsuneErrorInfo(
        code="PROTON_NOT_FOUND",
        category="WIN",
        title="Proton / Wine non configurato",
        severity="WARNING",
        description="Nessun runtime Steam Proton o Wine trovato per eseguire binari Windows (.exe).",
        recovery_hint="Installa Wine/Proton o seleziona la cartella di Steam Proton in `⚙ Impostazioni`.",
    ),
    "UPX_NOT_FOUND": KitsuneErrorInfo(
        code="UPX_NOT_FOUND",
        category="UNPACK",
        title="UPX non installato",
        severity="WARNING",
        description="Il binario è compresso con UPX ma il comando `upx` non è presente sul sistema.",
        recovery_hint="Installa UPX (`sudo dnf install upx` / `sudo apt install upx-ucl`) oppure usa il Dumper OEP via GDB.",
    ),

    # --- 7. CONSOLE PYTHON / SCRIPTING (MINI-IDAPYTHON) ---
    "SCRIPT_SYNTAX_ERROR": KitsuneErrorInfo(
        code="SCRIPT_SYNTAX_ERROR",
        category="SCRIPT",
        title="Errore di sintassi nello script Python",
        severity="ERROR",
        description="Lo script nella Console Python contiene un errore di sintassi o indentazione.",
        recovery_hint="Controlla parentesi, due punti `:` e indentazione alla riga indicata nel traceback.",
    ),
    "SCRIPT_NO_BINARY_LOADED": KitsuneErrorInfo(
        code="SCRIPT_NO_BINARY_LOADED",
        category="SCRIPT",
        title="Script eseguito senza binario caricato (NoneType)",
        severity="WARNING",
        description="Lo script ha provato ad accedere a `prog`, `mapper`, `cfg` o `xrefs` mentre nessun binario è aperto.",
        recovery_hint="Apri prima un binario (oppure aggiungi `if not prog: print('Carica un binario')` nello script).",
    ),
    "SCRIPT_UNKNOWN_SYMBOL": KitsuneErrorInfo(
        code="SCRIPT_UNKNOWN_SYMBOL",
        category="SCRIPT",
        title="Variabile o attributo inesistente nello script",
        severity="ERROR",
        description="Lo script fa riferimento a un nome (`NameError`) o attributo (`AttributeError`) non definito.",
        recovery_hint="Oggetti disponibili: `app`, `prog`, `xrefs`, `mapper`, `db`, `hex_eng`, `cfg`, `gdb`, `demangle`, `structs`, `scan`.",
    ),
    "SCRIPT_RUNTIME_ERROR": KitsuneErrorInfo(
        code="SCRIPT_RUNTIME_ERROR",
        category="SCRIPT",
        title="Eccezione a runtime nello script Python",
        severity="ERROR",
        description="Lo script ha sollevato un'eccezione durante l'esecuzione (es. divisione per zero, indice fuori range, ricorsione).",
        recovery_hint="Leggi l'ultima riga del traceback nell'output della Console Python per individuare la riga esatta.",
    ),

    # --- 8. CONFIGURAZIONE & FILESYSTEM ---
    "CONFIG_CORRUPT_JSON": KitsuneErrorInfo(
        code="CONFIG_CORRUPT_JSON",
        category="CFG",
        title="File di configurazione/progetto JSON corrotto",
        severity="WARNING",
        description="Un file JSON in `conf/` non è leggibile o è stato troncato.",
        recovery_hint="Kitsune salva automaticamente un backup `.bak` e ripristina i valori predefiniti senza perdere l'avvio.",
    ),

    # --- 9. ERRORI OPERATIVI UTENTE (SESSIONE LIVE, SCANNER, UNPACKER, GHIDRA) ---
    "GDB_INFERIOR_BUSY": KitsuneErrorInfo(
        code="GDB_INFERIOR_BUSY",
        category="GDB",
        title="Processo in esecuzione (non in pausa)",
        severity="WARNING",
        description="Hai avviato Scanner RAM, GEF, Struct Live o Data Inspector mentre il target sta ancora girando.",
        recovery_hint="Metti in pausa il processo (⏸ Pausa o attendi un Breakpoint) prima di interrogare la RAM live.",
    ),
    "SCAN_INVALID_VALUE": KitsuneErrorInfo(
        code="SCAN_INVALID_VALUE",
        category="MEM",
        title="Valore di ricerca incompatibile con il tipo scelto",
        severity="WARNING",
        description="Il valore inserito nello Scanner RAM non può essere convertito nel tipo selezionato (es. testo in `i32` o float in `u64`).",
        recovery_hint="Imposta il tipo su `all` (Auto) o `ascii` per stringhe, oppure inserisci un numero valido (`123`, `0x1337`, `3.14`).",
    ),
    "UNPACK_BEFORE_DECRYPT": KitsuneErrorInfo(
        code="UNPACK_BEFORE_DECRYPT",
        category="UNPACK",
        title="Dump/Export eseguito prima della decriptazione OEP",
        severity="WARNING",
        description="Il binario è stato esportato prima che lo stub del packer completasse la decifrazione in memoria.",
        recovery_hint="Piazza `🎯 Break OEP`, premi `F9` fino a `mprotect`/`VirtualProtect`, supera il ciclo di decifrazione con `F8`, poi riesporta.",
    ),
    "WATCHPOINT_NEEDS_GDB": KitsuneErrorInfo(
        code="WATCHPOINT_NEEDS_GDB",
        category="MEM",
        title="Watchpoint hardware richiede GDB attivo",
        severity="INFO",
        description="I watchpoint hardware (DR0–DR3) monitorano accessi live in RAM e non possono scattare in sola analisi statica.",
        recovery_hint="Avvia/riavvia il binario in GDB: i watchpoint salvati verranno attivati automaticamente all'avvio.",
    ),
    "GHIDRA_SCRIPT_COMPILE_ERR": KitsuneErrorInfo(
        code="GHIDRA_SCRIPT_COMPILE_ERR",
        category="GHIDRA",
        title="Errore compilazione script Java in Ghidra Headless",
        severity="ERROR",
        description="Ghidra Headless ha rifiutato lo script di export (es. versione JDK incompatibile o API Ghidra cambiata).",
        recovery_hint="Verifica che Java 17/21 sia installato e che il percorso in `⚙ Impostazioni` punti a `support/analyzeHeadless` della tua versione Ghidra.",
    ),
}


_ACTIVE_ERROR_LANG: str = "it"


def set_error_language(lang_code: str) -> None:
    """Imposta la lingua attiva usata dal catalogo errori (sincronizzata automaticamente con Translator)."""
    global _ACTIVE_ERROR_LANG
    _ACTIVE_ERROR_LANG = (lang_code or "en").strip().lower()


def get_error_language() -> str:
    return _ACTIVE_ERROR_LANG


def get_error_info(code: str, lang: Optional[str] = None) -> KitsuneErrorInfo:
    use_lang = (lang or _ACTIVE_ERROR_LANG or "it").strip().lower()
    base = ERROR_CATALOG.get(code)
    if base is None:
        if use_lang == "it":
            return KitsuneErrorInfo(
                code=code,
                category="GEN",
                title=f"Errore sconosciuto ({code})",
                severity="ERROR",
                description="Si è verificato un errore imprevisto.",
                recovery_hint="Consulta la Console GDB o `errors/MANUAL.md` per i dettagli.",
            )
        return KitsuneErrorInfo(
            code=code,
            category="GEN",
            title=f"Unknown error ({code})",
            severity="ERROR",
            description="An unexpected error occurred.",
            recovery_hint="Check the GDB Console or `errors/MANUAL.md` for details.",
        )

    if use_lang == "it":
        return base

    from other_tools.i18n import get_error_translation

    loc_title, loc_desc, loc_hint = get_error_translation(code, use_lang)
    return KitsuneErrorInfo(
        code=base.code,
        category=base.category,
        title=loc_title or base.title,
        severity=base.severity,
        description=loc_desc or base.description,
        recovery_hint=loc_hint or base.recovery_hint,
    )


def format_error_report(code: str, detail: str = "", lang: Optional[str] = None) -> str:
    use_lang = (lang or _ACTIVE_ERROR_LANG or "it").strip().lower()
    info = get_error_info(code, lang=use_lang)
    try:
        from other_tools.i18n import TRANSLATIONS

        tbl = TRANSLATIONS.get(use_lang) or TRANSLATIONS.get("en", {})
        lbl_det = tbl.get("err_detail_lbl", "Detail")
        lbl_sol = tbl.get("err_solution_lbl", "Solution")
    except Exception:
        lbl_det, lbl_sol = ("Dettaglio", "Soluzione") if use_lang == "it" else ("Detail", "Solution")
    head = f"[{info.code} | {info.severity}] {info.title}"
    body = f"{head}\n• {lbl_det}: {detail or info.description}\n• {lbl_sol}: {info.recovery_hint}"
    return body


def build_lib_search_dirs(lib_files: List[str]) -> List[str]:
    """Estrae l'elenco ordinato e deduplicato delle cartelle contenenti i file libreria selezionati."""
    dirs: List[str] = []
    seen = set()
    for fp in lib_files:
        if not fp:
            continue
        p = Path(fp).expanduser().resolve()
        d = str(p.parent if p.is_file() else p)
        if d and d not in seen and os.path.isdir(d):
            seen.add(d)
            dirs.append(d)
    return dirs


_STANDARD_INTERP_RE = re.compile(
    r"^/(?:usr/)?lib(?:64|32|x32)?/(?:[a-zA-Z0-9_.-]+/)?"
    r"(?:ld-linux(?:-[a-zA-Z0-9_-]+)?\.so(?:\.\d+)*|ld-musl-[a-zA-Z0-9_-]+\.so\.\d+|ld64\.so\.\d+)$"
)
_LDCONFIG_CACHE: Optional[Dict[str, str]] = None


def _get_ldconfig_map() -> Dict[str, str]:
    """Legge la cache di sistema `ldconfig -p` senza mai eseguire alcun binario target."""
    global _LDCONFIG_CACHE
    if _LDCONFIG_CACHE is not None:
        return _LDCONFIG_CACHE
    mapping: Dict[str, str] = {}
    ldcfg = shutil.which("ldconfig") or ("/sbin/ldconfig" if os.path.isfile("/sbin/ldconfig") else None)
    if ldcfg:
        try:
            env = dict(os.environ)
            env["LC_ALL"] = "C"
            proc = subprocess.run([ldcfg, "-p"], capture_output=True, text=True, errors="replace", timeout=3, env=env)
            for ln in (proc.stdout or "").splitlines():
                m = re.match(r"^\s*(\S+)\s+\([^)]*\)\s*=>\s*(\S+)\s*$", ln)
                if m:
                    mapping.setdefault(m.group(1), m.group(2))
        except Exception:
            pass
    _LDCONFIG_CACHE = mapping
    return mapping


def inspect_elf_dependencies_static(
    binary_path: str,
    extra_lib_dirs: Optional[List[str]] = None,
    timeout: float = 5.0,
) -> Dict[str, object]:
    """Analizza PT_INTERP e DT_NEEDED in modo 100% STATICO (via readelf, MAI `ldd`!).

    Evita l'esecuzione del dynamic linker / PT_INTERP di binari ELF non fidati o malevoli.
    """
    result: Dict[str, object] = {
        "interpreter": "",
        "suspicious_interp": False,
        "resolved": [],
        "missing": [],
    }
    if not binary_path or not os.path.isfile(binary_path):
        return result
    readelf_bin = shutil.which("readelf")
    if not readelf_bin:
        return result

    abs_bin = os.path.abspath(binary_path)
    bin_dir = os.path.dirname(abs_bin)
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"

    try:
        proc = subprocess.run(
            [readelf_bin, "-l", "-d", "-W", abs_bin],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=env,
        )
        out = proc.stdout or ""
    except Exception:
        return result

    interp = ""
    needed: List[str] = []
    seen_needed = set()
    rpaths: List[str] = []

    for ln in out.splitlines():
        m_int = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", ln)
        if m_int and not interp:
            interp = m_int.group(1).strip()
        m_need = re.search(r"\(NEEDED\)\s+Shared library:\s*\[([^\]]+)\]", ln)
        if m_need:
            lib = m_need.group(1).strip()
            if lib and lib not in seen_needed:
                seen_needed.add(lib)
                needed.append(lib)
        m_rp = re.search(r"\((?:RPATH|RUNPATH)\)\s+Library (?:rpath|runpath):\s*\[([^\]]+)\]", ln)
        if m_rp:
            for raw_d in m_rp.group(1).split(":"):
                d = raw_d.strip().replace("$ORIGIN", bin_dir).replace("${ORIGIN}", bin_dir)
                if d and os.path.isdir(d) and d not in rpaths:
                    rpaths.append(d)

    suspicious = bool(interp and not _STANDARD_INTERP_RE.match(interp))
    result["interpreter"] = interp
    result["suspicious_interp"] = suspicious

    search_dirs: List[str] = []
    for d in list(extra_lib_dirs or []) + rpaths + [
        p for p in os.environ.get("LD_LIBRARY_PATH", "").split(":") if p
    ] + [
        "/lib64",
        "/usr/lib64",
        "/lib",
        "/usr/lib",
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/i386-linux-gnu",
        "/usr/lib/i386-linux-gnu",
    ]:
        if d and os.path.isdir(d) and d not in search_dirs:
            search_dirs.append(d)

    ldcfg = _get_ldconfig_map()
    resolved: List[Tuple[str, str]] = []
    missing: List[str] = []

    for lib in needed:
        found_path: Optional[str] = None
        if "/" in lib:
            cand = os.path.abspath(lib) if os.path.isabs(lib) else os.path.abspath(os.path.join(bin_dir, lib))
            if os.path.isfile(cand):
                found_path = cand
        else:
            for d in search_dirs:
                cand = os.path.join(d, lib)
                if os.path.isfile(cand):
                    found_path = cand
                    break
            if not found_path and lib in ldcfg and os.path.isfile(ldcfg[lib]):
                found_path = ldcfg[lib]

        if found_path:
            resolved.append((lib, found_path))
        else:
            resolved.append((lib, "not found"))
            missing.append(lib)

    result["resolved"] = resolved
    result["missing"] = missing
    return result


def detect_missing_libraries(
    binary_path: str,
    extra_lib_dirs: Optional[List[str]] = None,
    timeout: float = 5.0,
) -> List[str]:
    """Rileva in modo 100% STATICO (senza mai eseguire `ldd`) le librerie condivise mancanti di un ELF Linux."""
    info = inspect_elf_dependencies_static(binary_path, extra_lib_dirs=extra_lib_dirs, timeout=timeout)
    return list(info.get("missing") or [])


def parse_ldd_missing(ldd_output: str) -> List[str]:
    """Parsa l'output di `ldd` ed estrae i nomi delle librerie marcate `=> not found`."""
    missing: List[str] = []
    seen = set()
    for line in (ldd_output or "").splitlines():
        m = re.match(r"^\s*(\S+)\s*=>\s*not found\s*$", line)
        if m:
            lib = m.group(1).strip()
            if lib and lib not in seen:
                seen.add(lib)
                missing.append(lib)
    return missing


def classify_binary_load_error(path: str) -> Optional[Tuple[str, str]]:
    """Valida preventivamente un file prima del caricamento statico/dinamico."""
    p = Path(path)
    if not p.exists():
        return "FILE_NOT_FOUND", str(p)
    if p.is_dir():
        return "IS_A_DIRECTORY", str(p)
    try:
        sz = p.stat().st_size
        if sz == 0:
            return "EMPTY_FILE", str(p)
        with p.open("rb") as f:
            head = f.read(4)
        if head.startswith(b"#!"):
            return "TEXT_OR_SCRIPT_FILE", str(p)
        if head != b"\x7fELF" and not head.startswith(b"MZ"):
            return "INVALID_BINARY_FORMAT", f"Header sconosciuto: {head.hex()}"
    except PermissionError:
        return "PERMISSION_DENIED", str(p)
    except OSError as exc:
        return "INVALID_BINARY_FORMAT", str(exc)
    return None


def classify_gdb_error_line(line: str) -> Optional[Tuple[str, str]]:
    """Classifica una riga di errore proveniente da GDB, dynamic linker o processo debuggato."""
    s = (line or "").strip()
    if not s:
        return None
    m_lib = re.search(r"error while loading shared libraries:\s*([^:\s]+)", s)
    if m_lib:
        return "MISSING_SHARED_LIB", m_lib.group(1)
    if re.search(r"GLIBC_\d+\.\d+.*not found", s):
        return "GLIBC_VERSION_MISMATCH", s
    if "ptrace: Operation not permitted" in s or "Could not attach to process" in s:
        return "PTRACE_DENIED", s
    if "Permission denied" in s:
        return "PERMISSION_DENIED", s
    if "Exec format error" in s or "not in executable format" in s:
        return "ARCH_MISMATCH", s
    if "SIGSEGV" in s or "Segmentation fault" in s:
        return "SIGNAL_SIGSEGV", s
    if "SIGABRT" in s or "stack smashing detected" in s:
        return "SIGNAL_SIGABRT", s
    if "SIGILL" in s or "Illegal instruction" in s:
        return "SIGNAL_SIGILL", s
    if "SIGFPE" in s or "Arithmetic exception" in s:
        return "SIGNAL_SIGFPE", s
    if "Cannot access memory at address" in s:
        return "MEM_ACCESS_DENIED", s
    if "Could not insert hardware watchpoint" in s or "There are not enough available hardware resources" in s:
        return "HW_WATCHPOINT_LIMIT", s
    if "Connection refused" in s or "Connection timed out" in s:
        return "REMOTE_CONNECTION_FAILED", s
    return None


def classify_python_script_error(traceback_text: str) -> Tuple[str, str]:
    """Classifica un errore/traceback generato da uno script utente nella Console Python."""
    tb = (traceback_text or "").strip()
    if "SyntaxError:" in tb or "IndentationError:" in tb or "TabError:" in tb:
        return "SCRIPT_SYNTAX_ERROR", tb.splitlines()[-1]
    if "'NoneType' object has no attribute" in tb:
        return "SCRIPT_NO_BINARY_LOADED", tb.splitlines()[-1]
    if "NameError:" in tb or "AttributeError:" in tb:
        return "SCRIPT_UNKNOWN_SYMBOL", tb.splitlines()[-1]
    return "SCRIPT_RUNTIME_ERROR", (tb.splitlines()[-1] if tb else "Errore script sconosciuto")
