# 🦊 Kitsune — Hybrid Reverse Engineering Workbench

![Platform](https://img.shields.io/badge/platform-Linux%20x86--64%20%2B%20Win%20PE-0F172A?logo=linux)
![Python](https://img.shields.io/badge/python-3.10%2B-3B82F6?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/pip%20dependencies-zero-10B981)
![Tests](https://img.shields.io/badge/unit%20tests-23%2F23%20passing-10B981)
![License](https://img.shields.io/badge/license-MIT-F97316)

**Kitsune** is a lightweight, zero-pip-dependency **Hybrid Reverse Engineering, Control Flow Graph, Memory Scanner, Unpacker & Binary Patching Workbench** written in pure Python + Tkinter for **Linux ELF (x86/x86-64)** and **Windows PE32/PE32+ (`.exe` / `.dll`)**.

It unites two worlds inside a single cohesive Dark Tech IDE:
- 📘 **Static Soul (Cyber Blue — ELF & PE32/PE32+)**: instant full-binary virtualized disassembly with multi-lane jump arrows, **C++ Itanium Demangler (`c++filt`)**, interactive **Control Flow Graph (CFG)** with Ghidra C + BasicBlockModel + SHA-256 disk cache, **Data & Globals Sidebar** with full semantic **Data Inspector** (*What it does / does NOT do*), `O(1)` Cross-References & *"Who accesses this variable?"* analyzer, Offline Hex Editor with AOB wildcard search, **Custom C Struct Editor**, and **Packer & Shannon Entropy Analyzer**.
- ⚡ **Dynamic Soul (Fox Orange — Live `GDB` + JSON/MI Framing + Dedicated PTY + Steam Proton / Wine)**: PIE/ASLR-aware bidirectional sync, pre-run pending breakpoints & **Hardware Watchpoints**, dedicated **`👁 Var Access`** live alert tab, **Live & Offline RAM Scanner** (Cheat Engine-style `all` auto-type + `Unknown Initial Value` + `First/Next Scan`), **OEP Unpacker & Full ELF/PE Rebuilder**, **Integrated Python Console (Mini-IDAPython)**, **State Snapshot & Diff**, clickable `EFLAGS`, live **ON / OFF** reversible Assembly patching in RAM, and patched ELF/PE export.

---

## ✨ Key Features

- **Interactive Control Flow Graph (CFG) + Ghidra Integration (`Space`)**:
  - Zoomable/pannable vector Canvas dividing functions into Basic Blocks connected by color-coded arrows: **Green (`TRUE`)**, **Red (`FALSE`)**, **Blue (`JMP`)**, and dedicated loop back-edge lanes.
  - Works instantaneously from native Static ELF/PE analysis and upgrades seamlessly to **Ghidra `BasicBlockModel` + Decompiled C** (`ASM` | `ASM + C` | `C (Ghidra)` modes) with SHA-256 disk caching (`conf/ghidra_cache_*.json`).
  - Real-time `$rip` block & instruction tracking while stepping (`F7` / `F8` / `F9` / `F6` Pause / `Shift+F8` Finish).
- **Virtualized Disassembly + Vector Jump Arrows + Smart Font Selection**:
  - Sliding-window Tkinter renderer (`< 15 ms` viewport updates on 200k+ line binaries) with a left vector gutter highlighting backward loops (orange), conditional branches (green), and unconditional jumps (blue).
  - Compact dense layout with automatic static monospace font selection (`Source Code Pro` / `JetBrains Mono` / `Fira Code` / `Liberation Mono`) avoiding Tk 9 variable-font spacing glitches.
- **🔍 Live & Offline RAM Scanner (`🔍 Scanner RAM`)**:
  - Cheat Engine-style **First Scan / Next Scan** (`exact`, `changed`, `unchanged`, `increased`, `decreased`) across live process RAM (via structured JSON-framed GDB Python) or offline ELF/PE segments.
  - **`all` Auto-Type Mode**: searches `i32`/`u32`, `i64`/`u64`, `f32`, `f64`, `u8`, and `ascii` simultaneously when you don't know how a value is stored.
  - **`❓ Unknown Initial Value` Scan**: snapshots writable RAM directly inside GDB without flooding stdout, then isolates targets via `changed`/`decreased`/`increased`.
  - 1-click actions on any hit: **🔎 Who touches this variable?**, **👁 Watchpoint**, **🔢 Hex Editor**, **✏ Write in RAM**.
- **📦 CTF Unpacker, Shannon Entropy Analyzer & Full ELF/PE Rebuilder (`📦 Unpacker`)**:
  - Automatic per-section Shannon entropy (`0.00–8.00`) and packer signature detection (**UPX**, broken-header CTF UPX, **PyInstaller**, **MPRESS**, **ASPack**, **VMProtect**, **Themida**, **Enigma**, **PECompact**, **FSG**, **Petite**, **MEW**, **ConfuserEx**, `RWX` sections, `memfd_create` fileless loaders).
  - **1-click `🔓 Unpack UPX`** (`upx -d` on a safe copy + instant reload).
  - **`🎯 Break OEP`**: sets kernel-level `catch syscall mprotect / mmap / memfd_create` (works even on static stripped binaries without libc!) + `VirtualAlloc` / `NtProtectVirtualMemory` on Windows PE.
  - **`🧩 Export Unpacked Binary`**: reads decrypted high-entropy sections directly from live GDB RAM and reconstructs a complete, executable `<name>_unpacked` ELF/PE binary on disk, ready to reload in Kitsune & Ghidra.
- **📦 Data & Globals Navigator + Full Data Inspector**:
  - Left sidebar automatically lists Functions followed by **`📦 DATI & GLOBALI`** (`.data`, `.bss`, `.rodata`, `.got`, stripped `DAT_<hex>`, and indirect **function pointers** `⚡ fptr_<hex>`), with bidirectional rename synced across sidebar, disassembly, and XREFs.
  - Right-click or double-click any global → **`📋 Dettagli & Contenuto Completo...`** opens a dedicated inspector showing live/offline multi-type decoding (`i8..u64`, `f32`/`f64`, ASCII, **64-bit pointer target resolution**), a semantic **"What it does / What it does NOT do"** summary, and clickable instructions accessing it.
- **🧬 C++ Demangler (`c++filt`) + Custom C Struct Editor (`🧱 Structs`)**:
  - Cached batch Itanium ABI C++ symbol demangling (`_Z...` → readable signatures) across Disassembly, Sidebar, CFG, and XREFs, while always respecting user renames.
  - Define custom C structs (`i32 hp`, `f32 speed`, `ptr inv`, `str16 name`, or explicit offsets `0x10 u64 next`), persisted in `conf/structs.json`, and inspect live (`$rdi`, `0x...`) or offline memory with per-field Watchpoint / XREF / Hex actions.
- **🐍 Integrated Python Console / Mini-IDAPython (`🐍 Console Python`)**:
  - Multi-line script editor (`Ctrl+Enter` to run) with built-in snippets and direct access to `app`, `prog`, `xrefs`, `mapper`, `db`, `hex_eng`, `cfg`, `gdb`, `demangle`, `structs`, and `scan`.
- **Hardware Watchpoints, Dedicated `👁 Var Access` Tab & *"Who Touches This Variable?"***:
  - Right-click any global or stack variable in **Disassembly, CFG, Hex Editor, Registers, Structs, RAM Scanner, or Ghidra C Code** → **`🔎 Who touches this variable?`** to classify every **Write**, **Modify**, **Compare**, **Read**, and **Pointer (`lea`)** access + arm live Hardware Watchpoints (`watch` / `rwatch` / `awatch`).
- **Offline & Live Hex Editor + AOB Pattern Search + State Snapshot & Diff**:
  - Inspect and patch ELF/PE sections offline or live, search **Array-of-Bytes (`4b ?? 54 53`) / ASCII**, and capture/diff CPU registers, `EFLAGS`, and memory (`📸 Snapshot` / `🔀 Diff State`).
- **Linux ELF & Windows PE32/PE32+ + Steam Proton / Wine / Remote `gdbserver.exe`**:
  - Pure-Python PE32/PE32+ parser + static disassembly, CFG, Hex Editor, and patched `.exe` export.
  - Live debugging of Windows `.exe` binaries via **Valve Steam Proton** (auto-discovers Experimental / Proton 11 / 10 / 9 / GE-Proton with dropdown in Settings), **System Wine**, or direct remote `gdbserver.exe` (`GdbController.start_remote_session`).
- **20 Interface Languages + Dark/Light Tech Themes**: instant live switching without restart.

---

## 🛠 Installation & Quick Start (Linux)

Kitsune uses **zero external Python packages** (`pip install` is not required).

### Automatic Installer (Fedora, Ubuntu/Debian, Arch, openSUSE)
```bash
git clone https://github.com/lore0101/KitsuneApp.git
cd KitsuneApp

# Check system dependencies without modifying anything
./install.sh --check-only

# Install prerequisites + create 'kitsune' CLI command & desktop launcher
./install.sh

# Optional: also install Wine for live debugging of Windows .exe binaries
./install.sh --with-wine
```

### Manual Launch & Demo Targets
```bash
# Build the Linux demo binaries (PIE, Stripped, No-PIE)
make -C examples

# Generate the included Windows PE64 Hello World demo (no MinGW required)
python3 examples/build_hello_win64.py

# Launch Kitsune
python3 main.py
python3 main.py examples/demo_var_tracker
python3 main.py examples/demo_packed_ctf
python3 main.py examples/hello_win64.exe
```

*(Optional)* Install [Ghidra](https://ghidra-sre.org/) and configure its path in **Settings (`⚙`)** to unlock synchronized C decompilation + Ghidra CFG. Install `upx` (`sudo dnf install upx` / `sudo apt install upx-ucl`) for 1-click UPX unpacking.

---

## ⌨️ Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Space` | Toggle between **Disassembly Listing** and **Interactive CFG Graph** |
| `F2` | Toggle Breakpoint on selected instruction/function (works pre-run on PIE) |
| `N` | Smart Rename (Function, Global Data/Pointer, Scoped Stack Variable `[rbp-0x...]`, Label) |
| `;` | Add / Edit inline comment at current address |
| `X` | Open Cross-References (XREFs) popup |
| `Double-Click` | Enter `call` / `jmp` target, or open **Data Inspector** on a sidebar global |
| `Backspace` | Navigate back in Disassembly / CFG jump history |
| `F9` / `F6` | Continue (`continue`) / Pause (`SIGINT`) |
| `F8` / `F7` / `Shift+F8` | Step Over (`nexti`) / Step Into (`stepi`) / Step Out (`finish`) |
| `Ctrl+Enter` | Execute script in **🐍 Python Console** |
| `Ctrl+F` / `Ctrl+G` | Global Disassembly Search / Go to Static or Runtime Address |
| `F11` / `Esc` | Toggle / Exit Fullscreen |

---

## 🗂 Modular Project Architecture

```text
KitsuneApp/
├── main.py                        # Application bootstrap & state wiring
├── install.sh                     # Multi-distro Linux installer & desktop launcher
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
│   ├── controller.py              # Non-blocking GDB controller, PTY, Proton/Wine & remote gdbserver bridge
│   ├── mi_parser.py               # Structured GDB/MI2 & JSON-framed GDB Python query parser
│   └── commands_catalog.py        # Interactive GDB command reference dialog
├── ghidra_backend/                # Core Ghidra Tooling
│   └── decompiler.py              # Headless ExportDecomp.java (C + BasicBlockModel CFG) & SHA-256 cache
├── other_tools/                   # Unpacker, RAM Scanner, Proton, Snapshots, Config & i18n
│   ├── mem_scanner.py             # Live & Offline RAM Scanner (First/Next, 'all' mode, Unknown Scan)
│   ├── unpacker_engine.py         # Shannon entropy, packer signatures, UPX unpacker & OEP ELF/PE rebuilder
│   ├── proton_engine.py           # Steam Proton / Wine auto-discovery & winedbg --gdb server runner
│   ├── snapshot_engine.py         # CPU Registers, Flags & Memory Snapshot/Diff engine
│   ├── config_manager.py          # Atomic conf/settings.json & SettingsDialog
│   └── i18n.py                    # Live 20-language translation catalog
├── ui/                            # Tkinter GUI Components & Mixins
│   ├── theme.py                   # Kitsune Dark/Light Tech palettes, smart mono font & syntax highlighter
│   ├── panels.py                  # CpuFlagsBar, MemoryPatchDialog, WatchpointDialog, SnapshotDiffDialog
│   ├── virtual_disasm.py          # Virtualized disassembly viewport + vector jump-arrow gutter
│   ├── cfg_view.py                # Zoomable/pannable interactive CFG Canvas
│   ├── splash.py                  # Startup diagnostics & emblem splash screen
│   ├── tools_mixin.py             # RAM Scanner, Structs, Python Console, Unpacker & DataInspectorDialog
│   └── *_mixin.py                 # Layout, GDB, Ghidra, Patch, and XREFs/VarAccess UI mixins
├── examples/                      # Linux ELF, Self-Unpacking CTF demo, Var Tracker & Windows PE64 demos
└── tests/                         # Automated unit & integration test suite (23 tests)
```

---

## 🧪 Running Tests

```bash
python3 -m py_compile main.py static_engine/*.py gdb_backend/*.py ghidra_backend/*.py other_tools/*.py ui/*.py tests/*.py
python3 -W default -m unittest discover -s tests -v
```

---

## 📄 License

Released under the [MIT License](LICENSE).
