<div align="center">

# 🦊 Kitsune — Hybrid Reverse Engineering Workbench

**A zero-pip-dependency, pure Python + Tkinter Reverse Engineering IDE uniting Static Analysis (ELF & Windows PE32/PE32+), Live GDB Debugging, Ghidra Profiles, Built-in GEF Toolkit, RAM Scanner, CTF Unpacker & Binary Patching.**

[![CI](https://github.com/lore0101/KitsuneApp/actions/workflows/ci.yml/badge.svg)](https://github.com/lore0101/KitsuneApp/actions/workflows/ci.yml)
![Platform](https://img.shields.io/badge/platform-Linux%20x86--64%20%2B%20Win%20PE32%2FPE32%2B-0F172A?logo=linux)
![Python](https://img.shields.io/badge/python-3.10%2B-3B82F6?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/pip%20dependencies-zero-10B981)
![Tests](https://img.shields.io/badge/unit%20tests-28%2F28%20passing-10B981)
![Languages](https://img.shields.io/badge/i18n-20%20languages-8B5CF6)
![License](https://img.shields.io/badge/license-MIT-F97316)

[Features](#-key-features) • [Installation](#-installation--quick-start) • [Workflows](#-practical-workflows) • [Ghidra Profiles](#-ghidra-decompiler-profiles) • [GEF Toolkit](#-built-in-gef-toolkit) • [Python API](#-integrated-python-console-mini-idapython) • [Shortcuts](#-keyboard-shortcuts) • [Architecture](#-modular-project-architecture) • [Troubleshooting](#-error-handling--troubleshooting)

</div>

---

**Kitsune** brings two worlds together inside a single cohesive Dark/Light Tech workbench — with **zero external `pip` packages** required:

- 📘 **Static Soul (Cyber Blue — Linux ELF & Windows PE32/PE32+)**: instant full-binary virtualized disassembly with multi-lane vector jump arrows, **C++ Itanium Demangler (`c++filt`)**, interactive **Control Flow Graph (CFG)** with **Ghidra Decompiler Profiles** + real-time Disassembly ↔ C line sync + per-profile SHA-256 disk cache, **Data & Globals Sidebar** with semantic **Data Inspector** (*What it does / What it does NOT do*), `O(1)` Cross-References & *"Who touches this variable?"* analyzer, Offline Hex Editor with AOB wildcard search, **Custom C Struct Editor**, and **Visual Shannon Entropy Chart & Packer Analyzer**.
- ⚡ **Dynamic Soul (Fox Orange — Live `GDB` + JSON/MI Framing + Dedicated PTY + Steam Proton / Wine)**: PIE/ASLR-aware bidirectional sync, proactive **Custom `.so` Library Loader** (isolating `LD_LIBRARY_PATH` to the debugged inferior), built-in **GEF Toolkit** (`Telescope`, `Canary`, `GOT Live`, `Heap Chunks`, `Bypass ptrace`, `Pattern Create/Offset`, `Syscall Search`, `Smart Decode`), pre-run pending breakpoints & **Hardware Watchpoints**, dedicated **`👁 Var Access`** live alert tab, **Live & Offline RAM Scanner** (`all` auto-type + `Unknown Initial Value` + `First/Next Scan`), **OEP Unpacker & Full ELF/PE Rebuilder**, **Integrated Python Console (Mini-IDAPython)**, **State Snapshot & Diff**, clickable `EFLAGS`, reversible live **ON / OFF** Assembly patching, and patched ELF/PE export.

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
| **Zero Python Dependencies** | Runs strictly on Python 3.10+ stdlib + Tkinter (`pip install` is never needed). |
| **Unified Static + Dynamic** | Open an ELF or `.exe` instantly offline, place PIE-safe breakpoints/watchpoints, and attach GDB without losing annotations or switching tools. |
| **Familiar UX (IDA + Ghidra)** | Dual shortcut bindings (`N`/`L` Rename, `G`/`Ctrl+G` Go To, `X`/`Ctrl+Shift+F` XREFs, `Space` CFG toggle, `Alt+Left`/`Backspace` Back). |
| **All-in-One CTF & RE Suite** | Combines Disassembler, CFG, Ghidra C, GEF Toolkit, Cheat Engine-style RAM Scanner, OEP Unpacker, Hex Editor, Structs, and Mini-IDAPython. |
| **Resilient Error Recovery** | Centralized 36-code diagnostic engine with proactive missing `.so` detection, safe JSON backup recovery, and live GDB signal classification. |

---

## ✨ Key Features

### 1. Virtualized Disassembly, Vector Jump Arrows & Interactive CFG (`Space`)
- **High-Speed Virtualized Viewport**: sliding-window Tkinter renderer (`< 15 ms` viewport updates on 200k+ line binaries) with a left vector gutter showing backward loops (**orange**), conditional branches (**green**), and unconditional jumps (**blue**).
- **Smart Static Monospace Font Selection**: automatically prefers static monospace fonts (`Source Code Pro`, `JetBrains Mono`, `Fira Code`, `Liberation Mono`) to prevent Tk 9 variable-font spacing glitches.
- **Interactive Control Flow Graph (CFG)**: zoomable/pannable Sugiyama-layout Canvas dividing functions into Basic Blocks with color-coded edges (**Green `TRUE`**, **Red `FALSE`**, **Blue `JMP`**, plus dedicated loop back-edge lanes).
- **Hybrid Static + Ghidra CFG (`ASM` | `ASM + C` | `C (Ghidra)`)**: works instantaneously offline and upgrades seamlessly to Ghidra `BasicBlockModel` + Decompiled C, with real-time `$rip` block/instruction tracking during stepping (`F7` / `F8` / `F9` / `F6` / `Shift+F8`).

### 2. Live & Offline RAM Scanner (`🔍 Scanner RAM`)
- **Cheat Engine-Style Workflow**: `First Scan` / `Next Scan` (`exact`, `changed`, `unchanged`, `increased`, `decreased`) across live process memory (**RO + RW** regions via structured JSON-framed GDB Python) or offline ELF/PE segments, with an indeterminate progress indicator.
- **`all` Auto-Type Mode**: simultaneously searches `i32`/`u32`, `i64`/`u64`, `f32`, `f64`, `u8`, and `ascii` when the storage type is unknown.
- **`❓ Unknown Initial Value` Scan**: snapshots writable RAM directly inside GDB without flooding stdout, then narrows down targets via `changed`/`increased`/`decreased`.
- **1-Click Follow-Up Actions**: jump straight from any hit to **🔎 Who touches this variable?**, **👁 Watchpoint**, **🔢 Hex Editor**, or **✏ Write in RAM**.

### 3. CTF Unpacker, Visual Entropy Chart & Full ELF/PE Rebuilder (`📦 Unpacker` + `🛡 Info ELF`)
- **Visual Shannon Entropy Bar Chart**: color-coded section bar chart (`0.00–8.00`) in **Info ELF → Sezioni & Entropia** with threshold guide lines (`🟢 < 6.5` Normal, `🟠 6.5–7.2` High, `🔴 ≥ 7.2` Packed/Encrypted).
- **Packer Signature Detection**: detects **UPX** (including broken-header CTF UPX), **PyInstaller**, **MPRESS**, **ASPack**, **VMProtect**, **Themida**, **Enigma**, **PECompact**, **FSG**, **Petite**, **MEW**, **ConfuserEx**, `RWX` sections, and `memfd_create` fileless loaders.
- **1-Click `🔓 Unpack UPX`**: safely runs `upx -d` on a copy and reloads it immediately.
- **`🎯 Break OEP`**: sets kernel-level `catch syscall mprotect / mmap / memfd_create` (works even on static stripped binaries without libc) plus `VirtualAlloc` / `NtProtectVirtualMemory` on Windows PE.
- **`🧩 Export Unpacked Binary`**: dumps decrypted high-entropy sections from live GDB RAM and reconstructs a complete, executable `<name>_unpacked` ELF/PE on disk ready to reload in Kitsune & Ghidra.

### 4. Data & Globals Navigator, Semantic Data Inspector & `👁 Var Access`
- **Unified Left Sidebar**: lists Functions followed by **`📦 DATI & GLOBALI`** (`.data`, `.bss`, `.rodata`, `.got`, stripped `DAT_<hex>`, and indirect function pointers `⚡ fptr_<hex>`), with bidirectional renaming synced across sidebar, disassembly, and XREFs.
- **Semantic Data Inspector**: right-click or double-click any global to view live/offline multi-type decoding (`i8..u64`, `f32`/`f64`, ASCII, 64-bit pointer target resolution with **double-click pointer following**), a semantic *"What it does / What it does NOT do"* behavioral summary, and clickable accessing instructions.
- **XREFs, Hardware Watchpoints & `👁 Var Access`**: right-click any global or stack variable in Disassembly, CFG, Hex Editor, Registers, Structs, RAM Scanner, or Ghidra C → **🔎 Who touches this variable?** to classify every **Write**, **Modify**, **Compare**, **Read**, and **Pointer (`lea`)** access and arm hardware watchpoints (`watch` / `rwatch` / `awatch`). Right-click hits in **`👁 Var Access`** to inspect targets in Hex Dump or Live Data Inspector, NOP the writer, or clear all watchpoints (`🛑 Ferma WP`).

### 5. C++ Demangler, Custom C Structs, Hex Editor, Snapshots & Binary Patching
- **Cached C++ Itanium ABI Demangler (`c++filt`)**: batch-demangles `_Z...` symbols across Disassembly, Sidebar, CFG, and XREFs while always respecting custom user renames.
- **Custom C Struct Editor (`🧱 Structs`)**: define structs (`i32 hp`, `f32 speed`, `ptr inv`, `str16 name`, or explicit offsets `0x10 u64 next`), saved in `conf/structs.json`, and overlay them onto live (`$rdi`, `0x...`) or offline memory with per-field Watchpoint/XREF/Hex actions.
- **Offline & Live Hex Editor + AOB Search**: inspect and edit ELF/PE sections offline or read arbitrary live runtime addresses (stack, heap, `ld.so`) directly from GDB RAM; search Array-of-Bytes with wildcards (`4b ?? 54 53`) or ASCII.
- **State Snapshot & Diff (`📸 Snapshot` / `🔀 Diff State`)**: capture and compare CPU registers, clickable `EFLAGS`, and memory regions across execution points.
- **Reversible Live Assembly Patching & Export**: assemble Intel x86-64 instructions, toggle patches **ON / OFF** live in RAM, and export permanently patched ELF/PE binaries.

### 6. Linux ELF + Windows PE32/PE32+ (Steam Proton / Wine / Remote GDB) & Custom `.so` Loader
- **Pure-Python PE32/PE32+ Engine**: full static disassembly, CFG, Hex Editor, and patched `.exe` export without external PE libraries.
- **Live Windows Debugging on Linux**: auto-discovers **Valve Steam Proton** (Experimental, Proton 11/10/9, GE-Proton), **System Wine** (`winedbg --gdb`), or connects directly to remote `gdbserver.exe` / `qemu-user`.
- **Proactive Custom `.so` Loader (`📚 Librerie (.so)…`)**: automatically checks missing shared libraries via `ldd` on load, keeps Static mode fully usable, and lets you import CTF `.so` / `libc.so.6` files — setting `LD_LIBRARY_PATH` and `solib-search-path` **only on the debugged inferior** so custom libc builds never crash GDB itself.
- **20 Interface Languages & Live Dark/Light Themes**: switch instantly without restarting (`it`, `en`, `es`, `fr`, `de`, `pt`, `zh`, `ja`, `ko`, `ru`, `ar`, `hi`, `nl`, `pl`, `tr`, `uk`, `vi`, `id`, `sv`, `cs`).

---

## ⚙ Ghidra Decompiler Profiles

Kitsune integrates Ghidra Headless (`analyzeHeadless`) with **5 built-in `DecompileOptions` profiles**, a **Custom Profile Editor (`⚙ Profili`)**, **per-profile SHA-256 disk caching** (`conf/ghidra_cache_<sha256>_<profile_id>.json`), and **real-time bidirectional Disassembly ↔ C line synchronization** (clicking an instruction in Disassembly highlights and scrolls to the exact matching C line, and vice versa).

| Profile | ID | Purpose & Key Settings |
| :--- | :--- | :--- |
| **✨ Clean / Leggibile (CTF)** | `clean_ctf` | Default. Hides redundant casts (`NoCastPrinting`), enables `InPlaceOps` (`+=`, `^=`), prints `NULL`, resolves `.rodata` constants. |
| **🔐 Crypto / Hex (0x)** | `crypto_hex` | Forces all integer constants to hexadecimal (`0x...`), compact bitwise/in-place operators, clean casts. |
| **⚙ Standard (Default Ghidra)** | `standard` | Balanced stock Ghidra output with explicit casts and calling conventions. |
| **🔬 Audit / Dettagliato (Bug Hunting)** | `audit_detailed` | Exposes all casts, calling conventions, unreachable/dead branches, and warning comments for auditing subtle bugs & overflows. |
| **⚡ Veloce (Binari Grandi)** | `fast_minimal` | Short 10s per-function timeout and fast simplification tailored for large C++ or statically linked binaries. |

> [!TIP]
> Switching between already-decompiled profiles loads instantaneously from the per-profile SHA-256 cache without re-running Ghidra. Try `examples/demo_ghidra_profiles` to compare all 5 profiles side by side.

---

## ⚡ Built-in GEF Toolkit

Inspired by [`bata24/gef`](https://github.com/bata24/gef), the **`⚡ GEF Toolkit`** tab provides zero-dependency exploit-dev and CTF utilities over JSON-framed GDB Python plus offline helpers:

| Tool | Mode | What It Does |
| :--- | :--- | :--- |
| **🔭 Telescope** | Live GDB | Multi-level pointer dereference chain (`$rsp`, `$rdi`, `0x...`) with automatic symbol & ASCII string resolution. |
| **🐤 Stack Canary** | Live GDB | Reads the live TLS stack canary (`fs:0x28` on x86-64 / `gs:0x14` on x86) and prints its little-endian bytes. |
| **📋 GOT / IAT Live** | Live GDB | Displays runtime-resolved GOT/IAT entries alongside resolved libc/symbol targets. |
| **📦 Heap Chunks** | Live GDB | Walks `[heap]` glibc `malloc` chunks showing chunk sizes and flags (`PREV_INUSE`, `IS_MMAPPED`, `NON_MAIN_ARENA`). |
| **🛡 Bypass ptrace** | Live GDB | Automatically installs `catch syscall ptrace` → `finish` → `set $rax = 0` → `continue` to defeat anti-debug checks. |
| **🧬 Pattern Create / 🎯 Offset** | Offline | Generates De Bruijn cyclic patterns (up to 20,280 bytes) and finds offsets from ASCII or little-/big-endian hex (`0x41306141`). |
| **🔎 Syscall Search** | Offline | Searches 47 Linux x86-64 syscalls by number (`59`), name (`execve`), or regex (`mmap\|mprotect`). |
| **🔓 Smart Decode** | Offline | Mini-CyberChef CTF decoder: tries Base64, Hex → ASCII / LE, ROT13, Reverse, and 1-byte XOR brute-force with automatic CTF flag highlighting (`flag{`, `ctf{`, `hif{`, `kitsune{`, `picoctf{`, `htb{`). |

---

## 🛠 Installation & Quick Start

### System Prerequisites

| Component | Status | Purpose |
| :--- | :--- | :--- |
| `python3` (3.10+) + `python3-tk` | **Required** | Core runtime & GUI (zero `pip` dependencies) |
| `gdb` | **Required** (for live mode) | Dynamic debugging, watchpoints, RAM Scanner, GEF, OEP dumper |
| `binutils` (`objdump`, `readelf`, `c++filt`) | **Required** | Static disassembly, ELF metadata, C++ symbol demangling |
| `gcc` | Optional | Compiling the included C demo targets |
| [Ghidra](https://ghidra-sre.org/) + JDK 17/21 | Optional | Decompiled C, Ghidra Profiles & `BasicBlockModel` CFG |
| `upx` (`upx` / `upx-ucl`) | Optional | 1-click UPX unpacking (`🔓 Unpack UPX`) |
| Steam Proton or `wine` (`winedbg`) | Optional | Live debugging of Windows `.exe` binaries on Linux |

### Automatic Installer (Fedora, Debian/Ubuntu, Arch, openSUSE)

```bash
git clone https://github.com/lore0101/KitsuneApp.git
cd KitsuneApp

# Check system dependencies without modifying anything
./install.sh --check-only

# Install system prerequisites + create 'kitsune' CLI command & desktop launcher
./install.sh

# Optional: also install Wine for live debugging of Windows .exe binaries
./install.sh --with-wine

# Remove CLI launcher and desktop entry
./install.sh --uninstall
```

### Launching Kitsune

```bash
# Launch directly (or via 'kitsune' after ./install.sh)
python3 main.py

# Open a specific ELF or Windows PE binary immediately
python3 main.py examples/demo_var_tracker
python3 main.py examples/demo_packed_ctf
python3 main.py examples/demo_ghidra_profiles
python3 main.py examples/hello_win64.exe
```

*(Optional)* Configure your Ghidra path, Steam Proton/Wine runtime, theme, and language inside **Settings (`⚙`)**.

---

## 🎯 Included Demo Targets

Build all classic ELF demos with `make -C examples` or generate the Windows PE64 binary without MinGW via `python3 examples/build_hello_win64.py`:

| Demo Target | How to Build | Best Used to Test |
| :--- | :--- | :--- |
| `examples/demo_crackme_pie` / `_stripped` | `make -C examples` | PIE/ASLR mapping, stripped `main` recovery, CFG, live patching |
| `examples/demo_workbench_nopie` | `make -C examples` | No-PIE static/dynamic sync, XREFs, Hex Editor, Snapshots |
| `examples/demo_var_tracker` | Included (`demo_var_tracker.c`) | RAM Scanner (`all` / `Unknown`), Hardware Watchpoints, `👁 Var Access`, Data Inspector |
| `examples/demo_packed_ctf` | Included (`demo_packed_ctf.c`) | Shannon Entropy Chart, `🎯 Break OEP`, `🧩 Export Unpacked Binary` |
| `examples/demo_ghidra_profiles` | Included (`demo_ghidra_profiles.c`) | Comparing all 5 Ghidra Decompiler Profiles (`NoCastPrinting`, `InPlaceOps`, `Hex`, dead branches) |
| `examples/hello_win64.exe` | `python3 examples/build_hello_win64.py` | Pure-Python PE64 static analysis, CFG, Hex patching, Proton/Wine live debug |

---

## 🧭 Practical Workflows

<details>
<summary><b>🚩 CTF Crackme / Reverse Engineering with Missing <code>.so</code></b></summary>

1. Open the binary (`python3 main.py ./chall`). If custom CTF libraries (e.g. `libc.so.6`) are missing, Kitsune loads Static view immediately and prompts **`📚 Librerie (.so)…`** — select the challenge `.so` files to attach GDB cleanly without crashing GDB's own libc.
2. Press **`Space`** to inspect the Control Flow Graph, run **Ghidra (`✨ Clean / Leggibile`)**, and click any instruction to track the synced C line.
3. Press **`N` / `L`** to rename functions, globals, or scoped stack variables (`[rbp-0x...]`), and **`X`** to trace string/function XREFs.
4. Use **`⚡ GEF Toolkit → 🛡 Bypass ptrace`** if anti-debug is present, or **`🔓 Decode`** to quickly decode Base64/Hex/XOR strings.

</details>

<details>
<summary><b>📦 Unpacking a Self-Decrypting / Packed Binary (OEP Dump & Rebuild)</b></summary>

1. Open the packed target (e.g. `examples/demo_packed_ctf`) and check **`🛡 Info ELF → Sezioni & Entropia`** or **`📦 Unpacker`** to spot high-entropy (`≥ 7.2`) or `RWX` sections.
2. For UPX targets, click **`🔓 Unpack UPX`**. For custom packers, click **`🎯 Break OEP`** and press **`F9`** until the unpacker stops on `mprotect`/`mmap`/`VirtualAlloc`.
3. Step past the decryption stub (`F8`), then click **`🧩 Export Unpacked Binary`** to dump decrypted RAM back into a runnable `<name>_unpacked` executable and reload it for full disassembly & Ghidra C decompilation.

</details>

<details>
<summary><b>🔍 Finding & Patching Unknown Variables in Memory</b></summary>

1. Open **`🔍 Scanner RAM`**, pick type **`all`** (or **`❓ Unknown Initial Value`** if the value isn't visible on screen), and run **First Scan**.
2. Trigger a change in the running process, pause (**`F6`**), and filter with **Next Scan** (`changed` / `decreased` / `increased`).
3. Right-click the matching address → arm a **Hardware Watchpoint** (`watch`/`awatch`) and inspect the **`👁 Var Access`** tab to catch the exact instruction modifying it, then **NOP** or patch it live.

</details>

---

## 🐍 Integrated Python Console (Mini-IDAPython)

Open the **`🐍 Console Python`** tab (`Ctrl+Enter` to run) for multi-line scripting with built-in snippets, automatic error classification, and direct access to Kitsune's live objects:

| Object | Description |
| :--- | :--- |
| `app` | Main `KitsuneApp` instance (UI controls, tabs, helpers) |
| `prog` | Loaded `StaticProgram` (functions, instructions, sections, strings, globals) |
| `xrefs` | `XrefEngine` (`O(1)` code, data, string & import cross-references) |
| `mapper` | `AddressMapper` (ELF/PE parser, PIE/ASLR static ↔ runtime translation) |
| `db` | `ProjectDB` (atomic per-binary symbols, comments, patches, BPs, watchpoints) |
| `hex_eng` | `HexInspector` class (AOB wildcard search, byte decoding, expression resolution) |
| `cfg` | Currently active `ControlFlowGraph` (`blocks`, `edges`, `func_name`) |
| `gdb` | Active `GdbController` (send commands, check live session state) |
| `demangle` | `CppDemangler.demangle` helper (`_Z...` → readable C++ signature) |
| `structs` | `StructManager` (custom C struct definitions & memory decoders) |
| `scan` | `MemScanEngine` (programmatic live/offline RAM scanner) |

```python
# Example: list the first 15 demangled functions and count XREFs to each
if prog:
    for fn in list(prog.functions_by_addr.values())[:15]:
        refs = xrefs.get_xrefs_to(fn.start_addr) if xrefs else []
        print(f"{fn.start_hex:>12}  xrefs={len(refs):2d}  {demangle(fn.orig_name)}")
```

---

## ⌨ Keyboard Shortcuts

Kitsune supports both **IDA-style** and **Ghidra-style** shortcuts simultaneously:

| Shortcut | Action |
| :--- | :--- |
| `Space` | Toggle between **Disassembly Listing** and **Interactive CFG Graph** |
| `F2` | Toggle Breakpoint on selected instruction/function (works pre-run on PIE) |
| `N` / `L` | Smart Rename (Function, Global Data/Pointer, Scoped Stack Variable `[rbp-0x...]`, Label) |
| `;` | Add / Edit inline comment at current address |
| `X` / `Ctrl+Shift+F` | Open Cross-References (XREFs) popup |
| `G` / `Ctrl+G` | Go to Static or Runtime Address |
| `Ctrl+F` | Focus Global Disassembly Search |
| `Double-Click` | Follow `call`/`jmp` target, open **Data Inspector** on a sidebar global, or follow pointers |
| `Backspace` / `Alt+Left` | Navigate back in Disassembly / CFG jump history |
| `F9` / `F6` | Continue (`continue`) / Pause (`SIGINT`) |
| `F8` / `F7` / `Shift+F8` | Step Over (`nexti`) / Step Into (`stepi`) / Step Out (`finish`) |
| `Ctrl+Enter` | Execute script in **🐍 Python Console** |
| `F11` / `Esc` | Toggle / Exit Fullscreen |

---

## 🗂 Modular Project Architecture

```mermaid
flowchart LR
    UI["ui/ (Tkinter Mixins, Virtual Disasm, CFG Canvas, Panels)"]
    STATIC["static_engine/ (ELF/PE Parser, Disasm, CFG, XREFs, Hex, Structs, Patcher)"]
    GDB["gdb_backend/ (Non-blocking GDB PTY, MI2 & JSON Framing)"]
    GHIDRA["ghidra_backend/ (Headless Export, 5 Profiles, SHA-256 Cache)"]
    TOOLS["other_tools/ (GEF Toolkit, RAM Scanner, Unpacker, Proton, Snapshots, i18n)"]
    ERRORS["errors/ (36-Code Catalog, ldd Detector, Signal & Script Classifiers)"]

    UI --> STATIC
    UI --> GDB
    UI --> GHIDRA
    UI --> TOOLS
    UI --> ERRORS
    TOOLS --> GDB
    TOOLS --> STATIC
    GHIDRA --> STATIC
```

```text
KitsuneApp/
├── main.py                        # Application bootstrap & state wiring
├── install.sh                     # Multi-distro Linux installer & desktop launcher
├── pyproject.toml                 # Package metadata (zero pip dependencies)
├── static_engine/                 # Static Analysis Engine (ELF & Windows PE32/PE32+)
│   ├── addr_mapper.py             # Native ELF64/32 + PE32/PE32+ parser & PIE/ASLR mapper
│   ├── disassembler.py            # Full binary disassembler, Data/Globals discovery, Checksec & exporter
│   ├── cpp_struct_engine.py       # Cached batch C++ Demangler (c++filt) & custom C StructManager
│   ├── cfg_engine.py              # Hybrid Static + Ghidra CFG builder & Sugiyama layout
│   ├── xref_engine.py             # O(1) XREFs & semantic "Who touches this variable?" analyzer
│   ├── hex_engine.py              # Offline Hex Editor, patch overlay, AOB wildcard search & inspector
│   ├── asm_patcher.py             # x86-64 Intel assembler & InstructionPatchDialog
│   └── project_db.py              # Atomic per-binary JSON DB (symbols, patches, BPs, watchpoints)
├── gdb_backend/                   # Core GDB Tooling
│   ├── controller.py              # Non-blocking GDB controller, PTY, isolated LD_LIBRARY_PATH, Proton/Remote bridge
│   ├── mi_parser.py               # Structured GDB/MI2 & JSON-framed GDB Python query parser
│   └── commands_catalog.py        # Interactive GDB command reference dialog
├── ghidra_backend/                # Core Ghidra Tooling
│   └── decompiler.py              # Headless ExportDecomp.java, 5 DecompileOptions Profiles & per-profile SHA-256 cache
├── other_tools/                   # Exploit Dev, Scanner, Unpacker, Proton, Snapshots, Config & i18n
│   ├── gef_engine.py              # GEF Toolkit (Telescope, Canary, GOT, Heap, ptrace bypass, Patterns, Syscalls, Smart Decode)
│   ├── mem_scanner.py             # Live (RO+RW) & Offline RAM Scanner (First/Next, 'all' mode, Unknown Initial Value)
│   ├── unpacker_engine.py         # Shannon entropy, packer signatures, UPX unpacker & OEP ELF/PE rebuilder
│   ├── proton_engine.py           # Steam Proton / Wine auto-discovery & winedbg --gdb server runner
│   ├── snapshot_engine.py         # CPU Registers, EFLAGS & Memory Snapshot/Diff engine
│   ├── config_manager.py          # Atomic conf/settings.json & SettingsDialog
│   └── i18n.py                    # Live 20-language translation catalog
├── errors/                        # 360° Diagnostic & Error Recovery System
│   ├── catalog.py                 # 36 structured error codes across 10 categories + automatic classifiers & ldd checker
│   └── MANUAL.md                  # Complete error codes & recovery manual
├── ui/                            # Tkinter GUI Components & Mixins
│   ├── theme.py                   # Kitsune Dark/Light Tech palettes, smart mono font & syntax highlighter
│   ├── panels.py                  # CpuFlagsBar, MemoryPatchDialog, WatchpointDialog, SnapshotDiffDialog
│   ├── virtual_disasm.py          # Virtualized disassembly viewport + vector jump-arrow gutter
│   ├── cfg_view.py                # Zoomable/pannable interactive CFG Canvas
│   ├── splash.py                  # Startup diagnostics & emblem splash screen
│   ├── tools_mixin.py             # RAM Scanner, GEF Toolkit, Structs, Python Console, Unpacker & DataInspectorDialog
│   └── *_mixin.py                 # Layout (Entropy chart), GDB (.so loader), Ghidra (Profiles & C sync), Patch & XREFs mixins
├── examples/                      # Linux ELF, Self-Unpacking CTF, Var Tracker, Ghidra Profiles & Windows PE64 demos
└── tests/                         # Automated unit & integration test suite (28 tests)
```

---

## 📕 Error Handling & Troubleshooting

Kitsune centralizes **36 structured error codes** across **10 categories** (`BIN`, `LIB`, `GDB`, `MEM`, `PATCH`, `GHIDRA`, `WIN`, `UNPACK`, `SCRIPT`, `CFG`) with automatic classifiers for file loading, live GDB signals (`SIGSEGV`, `SIGABRT`, `SIGILL`, `SIGFPE`), Yama/anti-debug `ptrace`, hardware watchpoint limits (`DR0`–`DR3`), corrupt JSON auto-backup (`.bak`), and Python Console tracebacks.

See the full troubleshooting reference in **[errors/MANUAL.md](errors/MANUAL.md)**.

---

## 🧪 Running Tests & CI

Kitsune includes a **28-test automated suite** verified by GitHub Actions across **Python 3.10, 3.11, 3.12, and 3.13**:

```bash
# Bytecode & syntax check across all packages
python3 -m py_compile main.py static_engine/*.py gdb_backend/*.py ghidra_backend/*.py other_tools/*.py errors/*.py ui/*.py tests/*.py

# Run full unit & integration test suite
python3 -W default -m unittest discover -s tests -v
```

---

## 🤝 Contributing & License

Contributions, bug reports, translations, and new CTF demo targets are welcome! Open an issue or pull request on [GitHub](https://github.com/lore0101/KitsuneApp) and make sure the test suite passes before submitting.

Released under the **[MIT License](LICENSE)**.
