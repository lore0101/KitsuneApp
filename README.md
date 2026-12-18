<div align="center">

# 🦊 Kitsune — Hybrid Reverse Engineering Workbench (Qt 6)

**A native Python + Qt 6 (`PySide6`) Reverse Engineering IDE uniting Static Analysis (Linux ELF & Windows PE32/PE32+), Live GDB Debugging, Ghidra Profiles, Built-in GEF Toolkit, Network & Globals Analyzer, RAM Scanner, CTF Unpacker & Binary Patching.**

[![CI](https://github.com/lore0101/KitsuneApp/actions/workflows/ci.yml/badge.svg)](https://github.com/lore0101/KitsuneApp/actions/workflows/ci.yml)
![Platform](https://img.shields.io/badge/platform-Linux%20x86--64%20%2B%20Win%20PE32%2FPE32%2B-0F172A?logo=linux)
![UI](https://img.shields.io/badge/UI-Qt%206%20(PySide6)-41CD52?logo=qt&logoColor=white)
![Python](https://img.shields.io/badge/python-3.10%2B-3B82F6?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/unit%20tests-35%2F35%20passing-10B981)
![Languages](https://img.shields.io/badge/i18n-20%20languages%20(JSON)-8B5CF6)
![License](https://img.shields.io/badge/license-MIT-F97316)

[Features](#-key-features) • [Installation](#-installation--quick-start) • [Workflows](#-practical-workflows) • [Ghidra Profiles](#-ghidra-decompiler-profiles) • [GEF Toolkit](#-built-in-gef-toolkit) • [Python API](#-integrated-python-console-mini-idapython) • [Shortcuts](#-keyboard-shortcuts) • [Architecture](#-modular-project-architecture) • [Troubleshooting](#-error-handling--troubleshooting)

</div>

---

**Kitsune** brings two worlds together inside a single native **Qt 6 (`PySide6`)** Dark/Light Tech workbench — with an automatic OS-aware Qt 6 installer if `PySide6` is not yet present:

- 📘 **Static Soul (Cyber Blue — Linux ELF & Windows PE32/PE32+)**: high-speed virtualized Qt 6 disassembly with multi-lane jump arrows & live branch prediction, **C++ Itanium Demangler (`c++filt`)**, interactive **Control Flow Graph (CFG)** with **Ghidra Decompiler Profiles** + real-time bidirectional Disassembly ↔ C line sync + per-profile SHA-256 disk cache, **Network & Used Globals Analyzer** (`PING`/`DOWNLOAD`/`UPLOAD`/`SOCKET`/`SERVER`/`TLS`/`TARGET`), **Data & Globals Sidebar** with semantic **Data Inspector** (*What it does / What it does NOT do*), `O(1)` Cross-References & *"Who touches this variable?"* analyzer, **Unified Global Search (`Ctrl+Shift+F`)**, **Bookmarks (`Ctrl+B`/`Ctrl+D`)**, **Safe RE Calculator (`Ctrl+E`)**, Offline Hex Editor with AOB wildcard search, **Custom C Struct Editor**, **Patch Undo/Redo & `.kitsune` Project Bundles**, and **Visual Shannon Entropy Chart & Packer Analyzer**.
- ⚡ **Dynamic Soul (Fox Orange — Live `GDB` + JSON/MI Framing + Dedicated PTY + Steam Proton / Wine)**: PIE/ASLR-aware bidirectional sync, proactive **Custom `.so` Library Loader** (isolating `LD_LIBRARY_PATH` to the debugged inferior), built-in **GEF Toolkit** (`Telescope`, `Canary`, `GOT Live`, `Heap Chunks`, `Bypass ptrace`, `Pattern Create/Offset`, `Syscall Search`, `Smart Decode`), pre-run pending breakpoints & **Hardware Watchpoints**, dedicated **`👁 Var Access`** live alert tab, **Live & Offline RAM Scanner** (`all` auto-type + `Unknown Initial Value` + `First/Next Scan`), **OEP Unpacker & Full ELF/PE Rebuilder**, **Integrated Python Console (Mini-IDAPython)** with infinite-loop timeout protection, **State Snapshot & Diff**, clickable `EFLAGS`, reversible live **ON / OFF** Assembly patching, and patched ELF/PE export.

---

## 📋 Table of Contents

- [Why Kitsune?](#-why-kitsune)
- [Key Features](#-key-features)
- [Ghidra Decompiler Profiles](#-ghidra-decompiler-profiles)
- [Built-in GEF Toolkit](#-built-in-gef-toolkit)
- [Installation & Quick Start](#-installation--quick-start)
- [Included Demo Targets](#-included-demo-targets)
- [Practical Workflows](#-practical-workflows)
- [Integrated Python Console (Mini-IDAPython)](#-integrated-python-console-mini-idapython)
- [Keyboard Shortcuts](#-keyboard-shortcuts)
- [Modular Project Architecture](#-modular-project-architecture)
- [Error Handling & Troubleshooting](#-error-handling--troubleshooting)
- [Running Tests & CI](#-running-tests--ci)
- [Contributing & License](#-contributing--license)

---

## 🚀 Why Kitsune?

| Capability | How Kitsune Handles It |
| :--- | :--- |
| **Native Qt 6 (`PySide6`) UI** | Smooth HiDPI rendering on 13" laptops and 27"/4K monitors, custom QSS Dark/Light themes, and a guided OS-aware Qt 6 installer on first run if missing. |
| **Unified Static + Dynamic** | Open an ELF or `.exe` instantly offline, place PIE-safe breakpoints/watchpoints, and attach GDB without losing annotations or switching tools. |
| **Familiar UX (IDA + Ghidra)** | Dual shortcut bindings (`N`/`L` Rename, `G`/`Ctrl+G` Go To, `X` XREFs, `Ctrl+Shift+F` Global Search, `Ctrl+B`/`Ctrl+D` Bookmarks, `Ctrl+E` RE Calc, `Space` CFG toggle). |
| **All-in-One CTF & RE Suite** | Combines Disassembler, CFG, Ghidra C, GEF Toolkit, Network & Globals Analyzer, Cheat Engine-style RAM Scanner, OEP Unpacker, Hex Editor, Structs, and Mini-IDAPython. |
| **20 Languages & 360° Diagnostics** | External `locales/*.json` catalog across 20 languages (407+ UI keys) + 36 localized error codes with proactive `.so` detection and safe JSON auto-backup. |

---

## ✨ Key Features

### 1. Native Qt 6 Disassembly, Jump Arrows & Interactive CFG (`Space`)
- **Virtualized Qt 6 Disassembly (`DisasmQtView`)**: fast custom-painted viewport with multi-lane vector jump arrows (orange loops, green conditional branches, blue unconditional jumps) and live x86-64 `EFLAGS` branch evaluation.
- **Interactive Control Flow Graph (`CfgQtWidget`)**: zoomable/pannable Qt GraphicsView dividing functions into Basic Blocks with color-coded edges (**Green `TRUE`**, **Red `FALSE`**, **Blue `JMP`**, plus loop back-edges).
- **Hybrid Static + Ghidra CFG (`ASM` | `ASM + C` | `C (Ghidra)`)**: works instantaneously offline and upgrades seamlessly to Ghidra `BasicBlockModel` + Decompiled C, with real-time `$rip` tracking (`F7` / `F8` / `F9` / `F6` / `Shift+F8`).

### 2. Essential RE Productivity Tools (`ui_qt/essential_dialogs.py`)
- **Unified Global Search (`Ctrl+Shift+F`)**: instant search across Functions, Assembly instructions, Strings, Imports, User Comments, Globals, and Bookmarks.
- **Bookmarks Manager (`Ctrl+B` / `Ctrl+D`)**: add/edit/jump to annotated bookmarks persisted in `ProjectDB`.
- **Safe RE Expression Calculator (`Ctrl+E`)**: evaluates Hex/Dec/Bin/ASCII/bitwise expressions (`XOR`, `rol32`, `ror32`, `bswap32`) plus live GDB register arithmetic (`$rax + 0x10`) with a sandboxed AST evaluator.
- **Patch Undo / Redo (`Ctrl+Z` / `Ctrl+Y`) & `.kitsune` Project Bundles**: export and import complete analysis sessions (patches, comments, symbols, bookmarks, custom structs) as portable `.kitsune` files.

### 3. Network & Used Globals Analyzer (`other_tools/net_analyzer.py`)
- **Dedicated `🌐 Rete` Tab**: statically & behaviorally classifies network operations (**`PING`**, **`DOWNLOAD`**, **`UPLOAD`**, **`SOCKET`**, **`SERVER`**, **`TLS`**, **`TARGET`**) by cross-referencing PLT/IAT imports, URL/IP/domain strings, and XREFs — plus 1-click live GDB breakpoints on network APIs.
- **Used Globals Subtab (`📦 Variabili Globali Usate`)**: maps every referenced global/pointer to the exact functions reading, writing, modifying, or calling it.

### 4. Live & Offline RAM Scanner (`🔍 Scanner RAM`)
- **Cheat Engine-Style Workflow**: `First Scan` / `Next Scan` (`exact`, `changed`, `unchanged`, `increased`, `decreased`) across live process memory (**RO + RW** via structured JSON-framed GDB Python) or offline ELF/PE segments.
- **`all` Auto-Type Mode & `❓ Unknown Initial Value`**: simultaneously searches `i32`/`u32`/`i64`/`u64`/`f32`/`f64`/`u8`/`ascii`, or snapshots writable RAM inside GDB before filtering by changes.
- **1-Click Follow-Up Actions**: jump from any hit to **🔎 Who touches this variable?**, **👁 Watchpoint**, **🔢 Hex Editor**, or **✏ Write in RAM**.

### 5. CTF Unpacker, Visual Entropy Chart & Full ELF/PE Rebuilder (`🛡 Info ELF`)
- **Visual Shannon Entropy Bar Chart (`EntropyChartQtWidget`)**: color-coded section bar chart (`🟢 < 6.5` Normal, `🟠 6.5–7.2` High, `🔴 ≥ 7.2` Packed/Encrypted) integrated alongside the **Unpacker** tab.
- **Packer Signature Detection**: detects **UPX** (including broken-header CTF UPX), **PyInstaller**, **MPRESS**, **ASPack**, **VMProtect**, **Themida**, **Enigma**, **PECompact**, **FSG**, **Petite**, **MEW**, **ConfuserEx**, `RWX` sections, and `memfd_create`.
- **1-Click `🔓 Unpack UPX`**, **`🎯 Break OEP`** (`catch syscall mprotect/mmap/memfd_create` on Linux; `VirtualAlloc`/`NtProtectVirtualMemory` on Windows PE), and **`🧩 Export Unpacked Binary`** reconstructing runnable `<name>_unpacked` ELF/PE directly from live GDB RAM.

### 6. Data Inspector, C++ Demangler, Structs, Hex Editor & Windows PE / Proton
- **Semantic Data Inspector**: live/offline multi-type decoding (`i8..u64`, `f32`/`f64`, ASCII, 64-bit pointer resolution with double-click pointer following) + *"What it does / What it does NOT do"* summary.
- **Cached C++ Itanium ABI Demangler (`c++filt`)** + **Custom C Struct Editor (`conf/structs.json`, 64 KB safety cap)**.
- **Offline & Live Hex Editor + AOB Search (`4b ?? 54 53`)**, **State Snapshot & Diff**, clickable `EFLAGS`, reversible live **ON / OFF** Assembly patching (with strict linker/relocation validation), and patched ELF/PE export.
- **Windows PE32/PE32+ + Steam Proton / Wine / Remote GDB**: pure-Python PE parser + live debugging via Steam Proton, system Wine, or remote `gdbserver`.
- **Proactive Custom `.so` Loader (`MissingLibsQtDialog`)**: detects missing `.so` via `ldd` and isolates `LD_LIBRARY_PATH` / `solib-search-path` strictly to the debugged inferior.
- **20 Interface Languages (`locales/*.json`) & Dark/Light Tech Themes**: instant live switching without restart.

---

## ⚙ Ghidra Decompiler Profiles

Kitsune integrates Ghidra Headless (`analyzeHeadless`) with **5 built-in `DecompileOptions` profiles**, a **Custom Profile Editor**, **per-profile SHA-256 disk caching** (`conf/ghidra_cache_<sha256>_<profile_id>.json`), and **real-time bidirectional Disassembly ↔ C line synchronization**:

| Profile | ID | Purpose & Key Settings |
| :--- | :--- | :--- |
| **✨ Clean / Leggibile (CTF)** | `clean_ctf` | Default. Hides redundant casts (`NoCastPrinting`), enables `InPlaceOps` (`+=`, `^=`), prints `NULL`, resolves `.rodata` constants. |
| **🔐 Crypto / Hex (0x)** | `crypto_hex` | Forces all integer constants to hexadecimal (`0x...`), compact bitwise/in-place operators, clean casts. |
| **⚙ Standard (Default Ghidra)** | `standard` | Balanced stock Ghidra output with explicit casts and calling conventions. |
| **🔬 Audit / Dettagliato (Bug Hunting)** | `audit_detailed` | Exposes all casts, calling conventions, unreachable/dead branches, and warning comments for bug hunting. |
| **⚡ Veloce (Binari Grandi)** | `fast_minimal` | Short 10s per-function timeout and fast simplification tailored for large C++ or statically linked binaries. |

---

## ⚡ Built-in GEF Toolkit

Inspired by [`bata24/gef`](https://github.com/bata24/gef), the **`⚡ GEF`** tab provides exploit-dev and CTF utilities over JSON-framed GDB Python plus offline helpers:

| Tool | Mode | What It Does |
| :--- | :--- | :--- |
| **🔭 Telescope** | Live GDB | Multi-level pointer dereference chain (`$rsp`, `$rdi`, `0x...`) with automatic symbol & ASCII string resolution. |
| **🐤 Stack Canary** | Live GDB | Reads the live TLS stack canary (`fs:0x28` on x86-64 / `gs:0x14` on x86) and prints its little-endian bytes. |
| **📋 GOT / IAT Live** | Live GDB | Displays runtime-resolved GOT/IAT entries alongside resolved libc/symbol targets. |
| **📦 Heap Chunks** | Live GDB | Walks `[heap]` glibc `malloc` chunks showing chunk sizes and flags (`PREV_INUSE`, `IS_MMAPPED`, `NON_MAIN_ARENA`). |
| **🛡 Bypass ptrace** | Live GDB | Automatically installs `catch syscall ptrace` → `finish` → `set $rax = 0` → `continue` to defeat anti-debug checks. |
| **🧬 Pattern Create / 🎯 Offset** | Offline | Generates De Bruijn cyclic patterns (up to 20,280 bytes) and finds offsets from ASCII or little-/big-endian hex. |
| **🔎 Syscall Search** | Offline | Searches 47 Linux x86-64 syscalls by number (`59`), name (`execve`), or regex (`mmap\|mprotect`). |
| **🔓 Smart Decode** | Offline | Mini-CyberChef CTF decoder: Base64, Hex → ASCII / LE, ROT13, Reverse, and 1-byte XOR brute-force with automatic CTF flag highlighting. |

---

## 🛠 Installation & Quick Start

### System Prerequisites

| Component | Status | Purpose |
| :--- | :--- | :--- |
| `python3` (3.10+) | **Required** | Core runtime |
| **Qt 6 (`PySide6`)** | **Required** | Native Qt 6 GUI (auto-guided installer pops up on first launch if missing!) |
| `gdb` | **Required** (for live mode) | Dynamic debugging, watchpoints, RAM Scanner, GEF, OEP dumper |
| `binutils` (`objdump`, `readelf`, `c++filt`, `as`, `ld`, `objcopy`) | **Required** | Static disassembly, ELF metadata, C++ demangling, assembly patching |
| [Ghidra](https://ghidra-sre.org/) + JDK 17/21 | Optional | Decompiled C, Ghidra Profiles & `BasicBlockModel` CFG |
| `upx` (`upx` / `upx-ucl`) | Optional | 1-click UPX unpacking (`🔓 Unpack UPX`) |
| Steam Proton or `wine` (`winedbg`) | Optional | Live debugging of Windows `.exe` binaries on Linux |

### Quick Install & Launch (Linux)

```bash
git clone https://github.com/lore0101/KitsuneApp.git
cd KitsuneApp

# Install system prerequisites + 'kitsune' CLI launcher
./install.sh

# Install Qt 6 (PySide6) — or just run `python3 main.py` to use the built-in guided OS installer!
# Fedora:        sudo dnf install -y python3-pyside6
# Debian/Ubuntu: sudo apt-get install -y python3-pyside6.qtwidgets python3-pyside6.qtgui python3-pyside6.qtcore
# Arch:          sudo pacman -S --needed --noconfirm pyside6
# Universal pip: python3 -m pip install PySide6

# Launch Kitsune (opens guided Qt 6 installer automatically if PySide6 is missing)
python3 main.py
python3 main.py examples/demo_var_tracker
python3 main.py examples/demo_packed_ctf
python3 main.py examples/demo_ghidra_profiles
python3 main.py examples/hello_win64.exe

# Force-open the Qt 6 guided installer dialog anytime
python3 main.py --install-qt
```

---

## 🎯 Included Demo Targets

| Demo Target | How to Build | Best Used to Test |
| :--- | :--- | :--- |
| `examples/demo_crackme_pie` / `_stripped` | `make -C examples` | PIE/ASLR mapping, stripped `main` recovery, CFG, live patching |
| `examples/demo_workbench_nopie` | `make -C examples` | No-PIE static/dynamic sync, XREFs, Hex Editor, Snapshots |
| `examples/demo_var_tracker` | Included (`demo_var_tracker.c`) | RAM Scanner (`all` / `Unknown`), Hardware Watchpoints, `👁 Var Access`, Data Inspector |
| `examples/demo_packed_ctf` | Included (`demo_packed_ctf.c`) | Shannon Entropy Chart, `🎯 Break OEP`, `🧩 Export Unpacked Binary` |
| `examples/demo_ghidra_profiles` | Included (`demo_ghidra_profiles.c`) | Comparing all 5 Ghidra Decompiler Profiles & bidirectional C sync |
| `examples/hello_win64.exe` | `python3 examples/build_hello_win64.py` | Pure-Python PE64 static analysis, CFG, Hex patching, Proton/Wine live debug |

---

## 🧭 Practical Workflows

<details>
<summary><b>🚩 CTF Crackme / Reverse Engineering with Missing <code>.so</code></b></summary>

1. Open the binary (`python3 main.py ./chall`). If custom CTF libraries (e.g. `libc.so.6`) are missing, Kitsune loads Static view immediately and opens **`MissingLibsQtDialog`** — select the challenge `.so` files to attach GDB cleanly without crashing GDB's own libc.
2. Press **`Space`** to inspect the Control Flow Graph, run **Ghidra (`✨ Clean / Leggibile`)**, and click any C line or instruction for instant bidirectional sync.
3. Press **`N` / `L`** to rename symbols, **`Ctrl+B`** to bookmark key checks, **`Ctrl+Shift+F`** for unified Global Search, and **`Ctrl+E`** for quick XOR/bitshift math.

</details>

<details>
<summary><b>📦 Unpacking a Self-Decrypting / Packed Binary (OEP Dump & Rebuild)</b></summary>

1. Open the packed target (e.g. `examples/demo_packed_ctf`) and check **`🛡 Info ELF → Sezioni & Entropia / Unpacker`** to spot high-entropy (`≥ 7.2`) or `RWX` sections.
2. For UPX targets, click **`🔓 Unpack UPX`**. For custom packers, click **`🎯 Break OEP`** and press **`F9`** until the unpacker stops on `mprotect`/`mmap`/`VirtualAlloc`.
3. Step past the decryption stub (`F8`), then click **`🧩 Export Unpacked Binary`** to dump decrypted RAM back into a runnable `<name>_unpacked` executable.

</details>

<details>
<summary><b>🌐 Triaging Network Activity & Global Variables</b></summary>

1. Open the **`🌐 Rete`** dock tab to see classified network capabilities (`SOCKET`, `DOWNLOAD`, `UPLOAD`, `TLS`, `PING`, `SERVER`, `TARGET`) linked to exact instructions and strings.
2. Click any network API entry to set a live GDB breakpoint and inspect live IP/port/payload registers on hit.

</details>

---

## 🐍 Integrated Python Console (Mini-IDAPython)

Open the **`🐍 Console Python`** tab (`Ctrl+Enter` to run) for multi-line scripting with built-in snippets, **5-second infinite-loop timeout protection**, automatic traceback classification, and direct access to Kitsune's live objects:

| Object | Description |
| :--- | :--- |
| `app` | Main `KitsuneQtWindow` instance |
| `prog` | Loaded `StaticProgram` (functions, instructions, sections, strings, globals) |
| `xrefs` | `XrefEngine` (`O(1)` code, data, string & import cross-references) |
| `mapper` | `AddressMapper` (ELF/PE parser, PIE/ASLR static ↔ runtime translation) |
| `db` | `ProjectDB` (atomic per-binary symbols, comments, bookmarks, patches, BPs, watchpoints) |
| `hex_eng` | `HexInspector` class (AOB wildcard search, byte decoding, expression resolution) |
| `cfg` | Currently active `ControlFlowGraph` (`blocks`, `edges`, `func_name`) |
| `gdb` | Active `GdbController` (send commands, check live session state) |
| `demangle` | `CppDemangler.demangle` helper (`_Z...` → readable C++ signature) |
| `structs` | `StructManager` (custom C struct definitions & memory decoders) |
| `scan` | `MemScanEngine` (programmatic live/offline RAM scanner) |

---

## ⌨ Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Space` | Toggle between **Disassembly Listing** and **Interactive CFG Graph** |
| `F2` | Toggle Breakpoint on selected instruction/function (works pre-run on PIE) |
| `N` / `L` | Smart Rename (Function, Global Data/Pointer, Scoped Stack Variable `[rbp-0x...]`, Label) |
| `;` | Add / Edit inline comment at current address |
| `X` | Open Cross-References (XREFs) popup |
| `Ctrl+Shift+F` | Open **Unified Global Search** (Functions, ASM, Strings, Imports, Comments, Globals, Bookmarks) |
| `Ctrl+B` / `Ctrl+D` | Toggle Bookmark / Open **Bookmarks Manager** |
| `Ctrl+E` | Open **Safe RE Expression Calculator** (Hex/XOR/ROL/ROR/BSWAP + live GDB regs) |
| `Ctrl+Z` / `Ctrl+Y` | **Undo / Redo** binary patch |
| `G` / `Ctrl+G` | Go to Static or Runtime Address |
| `Backspace` / `Alt+Left` | Navigate back in Disassembly / CFG jump history |
| `F9` / `F6` | Continue (`continue`) / Pause (`SIGINT`) |
| `F8` / `F7` / `Shift+F8` | Step Over (`nexti`) / Step Into (`stepi`) / Step Out (`finish`) |
| `Ctrl+Enter` | Execute script in **🐍 Python Console** |
| `F11` / `Esc` | Toggle / Exit Fullscreen |

---

## 🗂 Modular Project Architecture

```mermaid
flowchart LR
    QT["ui_qt/ (Qt 6 MainWindow + Analysis, Ghidra & GDB Controllers)"]
    STATIC["static_engine/ (ELF/PE Parser, Disasm, CFG, XREFs, Hex, Structs, Patcher, ProjectDB)"]
    GDB["gdb_backend/ (Non-blocking GDB PTY, MI2 & JSON Framing)"]
    GHIDRA["ghidra_backend/ (Headless Export, 5 Profiles, SHA-256 Cache, C Sync Helpers)"]
    TOOLS["other_tools/ (GEF, Net Analyzer, RAM Scanner, Unpacker, Proton, Snapshots, Qt6 Installer, i18n)"]
    ERRORS["errors/ (36-Code 20-Language Catalog, ldd Detector, Signal & Script Classifiers)"]

    QT --> STATIC
    QT --> GDB
    QT --> GHIDRA
    QT --> TOOLS
    QT --> ERRORS
    TOOLS --> GDB
    TOOLS --> STATIC
    GHIDRA --> STATIC
```

```text
KitsuneApp/
├── main.py                        # Clean Qt 6 entry point + automatic Qt 6 installer check
├── install.sh                     # Multi-distro Linux prerequisites & desktop launcher
├── pyproject.toml                 # Package metadata (v2.5.0)
├── locales/                       # 20 external JSON language packs (ar..zh)
├── ui_qt/                         # Native Qt 6 (PySide6) Workbench
│   ├── main_window.py             # KitsuneQtWindow shell, layout, docks, theme/i18n & binary loader
│   ├── analysis_controller.py     # Disasm, CFG, Patching, Data Inspector, Unpacker, Network, Hex, Structs, Bookmarks
│   ├── ghidra_controller.py       # Ghidra profiles, async decompile & bidirectional Disasm <-> C sync
│   ├── gdb_controller.py          # Live GDB control, queue polling, RAM Scanner, GEF, Watchpoints & Snapshots
│   ├── disasm_widget.py           # Virtualized Qt 6 Disassembly + jump-arrow gutter & EFLAGS predictor
│   ├── cfg_widget.py              # Interactive QGraphicsView Control Flow Graph
│   ├── dialogs.py                 # DataInspector, PatchAsm, Watchpoint, VarAccess, Structs, Settings, Snapshots
│   ├── essential_dialogs.py       # Global Search, Bookmarks, Safe RE Calculator & MissingLibs dialogs
│   ├── tools_panels.py            # C Highlighter, CpuFlagsQtBar, EntropyChartQtWidget & HexEditorQtWidget
│   └── theme_qss.py               # Kitsune Dark/Light Tech QSS, Emblem & Splash screen
├── static_engine/                 # Static Analysis Engine (ELF & Windows PE32/PE32+)
│   ├── addr_mapper.py             # Native ELF64/32 + PE32/PE32+ parser & PIE/ASLR mapper
│   ├── disassembler.py            # Full binary disassembler, Data/Globals discovery, Checksec & exporter
│   ├── cpp_struct_engine.py       # Cached batch C++ Demangler (c++filt) & custom C StructManager (64 KB cap)
│   ├── cfg_engine.py              # Hybrid Static + Ghidra CFG builder & Sugiyama layout
│   ├── xref_engine.py             # O(1) XREFs & localized "Who touches this variable?" analyzer
│   ├── hex_engine.py              # Offline Hex Editor, patch overlay, AOB wildcard search & inspector
│   ├── asm_patcher.py             # x86-64 Intel assembler with strict linker/relocation checks
│   └── project_db.py              # Atomic per-binary JSON DB + Bookmarks + Patch Undo/Redo + .kitsune bundles
├── gdb_backend/                   # Core GDB Tooling (PTY, isolated LD_LIBRARY_PATH, MI2/JSON framing)
├── ghidra_backend/                # Headless ExportDecomp.java, 5 Profiles, SHA-256 cache & C sync helpers
├── other_tools/                   # Exploit Dev, Network, Scanner, Unpacker, Proton, Qt6 Installer & i18n
│   ├── gef_engine.py              # GEF Toolkit (Telescope, Canary, GOT, Heap, ptrace bypass, Patterns, Syscalls, Decode)
│   ├── net_analyzer.py            # Static & behavioral Network Activity + Used Globals analyzer
│   ├── mem_scanner.py             # Live (RO+RW) & Offline RAM Scanner (First/Next, 'all', Unknown Scan)
│   ├── unpacker_engine.py         # Shannon entropy, packer signatures, UPX unpacker & OEP ELF/PE rebuilder
│   ├── proton_engine.py           # Steam Proton / Wine auto-discovery & winedbg --gdb runner
│   ├── snapshot_engine.py         # CPU Registers, EFLAGS & Memory Snapshot/Diff engine
│   ├── qt_installer.py            # OS-aware Qt 6 (PySide6) startup check & pkexec guided installer
│   ├── tools_core.py              # Pure-Python Console runner (with timeout) & Data Inspector report builder
│   ├── theme_palette.py           # Shared Dark/Light Tech palettes & static mono font selection
│   └── i18n*.py                   # Live 20-language translation loader & catalog (407+ keys)
├── errors/                        # 360° Diagnostic & Error Recovery System (36 codes × 20 languages + MANUAL.md)
├── examples/                      # Linux ELF, Self-Unpacking CTF, Var Tracker, Ghidra Profiles & Windows PE64 demos
└── tests/                         # Automated unit & integration test suite (35 tests)
```

---

## 📕 Error Handling & Troubleshooting

Kitsune centralizes **36 structured error codes** across **10 categories** (`BIN`, `LIB`, `GDB`, `MEM`, `PATCH`, `GHIDRA`, `WIN`, `UNPACK`, `SCRIPT`, `CFG`) localized across all **20 languages**, with automatic classifiers for file loading, live GDB signals (`SIGSEGV`, `SIGABRT`, `SIGILL`, `SIGFPE`), Yama/anti-debug `ptrace`, hardware watchpoint limits (`DR0`–`DR3`), corrupt JSON auto-backup (`.bak`), and Python Console tracebacks.

See the full troubleshooting reference in **[errors/MANUAL.md](errors/MANUAL.md)**.

---

## 🧪 Running Tests & CI

Kitsune includes a **35-test automated suite** verified by GitHub Actions across **Python 3.10, 3.11, 3.12, and 3.13**:

```bash
# Bytecode & syntax check across all packages
python3 -m py_compile main.py ui_qt/*.py static_engine/*.py gdb_backend/*.py ghidra_backend/*.py other_tools/*.py errors/*.py tests/*.py

# Run full unit & integration test suite
QT_QPA_PLATFORM=offscreen python3 -W default -m unittest discover -s tests -v
```

---

## 🤝 Contributing & License

Contributions, bug reports, translations (`locales/*.json`), and new CTF demo targets are welcome! Open an issue or pull request on [GitHub](https://github.com/lore0101/KitsuneApp) and make sure the test suite passes before submitting.

Released under the **[MIT License](LICENSE)**.
