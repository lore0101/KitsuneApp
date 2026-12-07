# 🦊 Kitsune — Hybrid Reverse Engineering Workbench

![Platform](https://img.shields.io/badge/platform-Linux%20x86--64-0F172A?logo=linux)
![Python](https://img.shields.io/badge/python-3.10%2B-3B82F6?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/pip%20dependencies-zero-10B981)
![License](https://img.shields.io/badge/license-MIT-F97316)

**Kitsune** is a lightweight, zero-pip-dependency **Linux x86-64 Reverse Engineering & Binary Patching Workbench** written in pure Python + Tkinter.

It unites two worlds inside a single cohesive Dark Tech IDE:
- 📘 **Static Soul (Cyber Blue — ELF / `objdump` / `readelf`)**: instant full-binary disassembly across all executable sections, virtualized scrolling for large binaries, `main` & `sub_*` synthesis on stripped ELFs, `O(1)` Cross-References (XREFs), Strings & PLT/GOT browser, and persistent IDA/Ghidra-style renaming & inline comments.
- ⚡ **Dynamic Soul (Fox Orange — Live `GDB` + Dedicated PTY)**: PIE/ASLR-aware bidirectional sync, pre-run pending breakpoints, live `$rip` tracking directly inside the static view, clickable CPU `EFLAGS`, interactive Hex Dump memory patching, live **ON / OFF** reversible Assembly patching in RAM, and patched ELF export.

---

## ✨ Key Features

- **Full Binary Virtualized Disassembly**: indexes `.init`, `.plt`, `.plt.sec`, `.text`, `.fini` and custom executable sections in a background thread with a sliding-window Tkinter renderer (`< 15 ms` viewport updates even on 200k+ line binaries) and a real-time filterable **Function Sidebar**.
- **Stripped Binary Intelligence**: automatically recovers `main` (via `__libc_start_main` resolution, including `-fno-plt` GOT calls) and synthesizes `sub_<hex>` functions from call targets and prologues.
- **Complete Renaming & Inline Comments (PIE-Aware Persistence)**:
  - Press `N` on any line to rename **functions**, **function-scoped stack variables** (`[rbp-0x14 /* user_input */]`), **jump labels** (`loc_*`), or **global data pointers** (`RIP-relative` and absolute).
  - Press `;` to add inline comments. Everything propagates live across Static View, GDB Dynamic View, Function Sidebar, Ghidra C Decompiler, XREFs, and Call Stack (`bt`), saved per-binary in `conf/project_<bin>.json` using ASLR-proof relative offsets.
- **True Bidirectional Static ↔ Dynamic Sync**:
  - Centralized `AddressMapper` translates `file_offset ↔ static_vaddr ↔ runtime_addr` across both **PIE (`ET_DYN`)** and **No-PIE (`ET_EXEC`)** binaries.
  - Set breakpoints with `F2` directly in the Static View *before* starting the process — pending breakpoints automatically bind to the resolved `pie_base` on launch.
  - Enable **Follow RIP (`Segui RIP`)** to watch `$rip` step live through your annotated static disassembly during `F7` / `F8` / `F9`.
- **O(1) Cross-References (`X`) & Strings / PLT Navigator**:
  - Precomputed index of Code XREFs (`call`/`jmp`/`jcc`), 64-bit `RIP-relative` references, immediate data pointers, `.rodata` strings (including linker tail-merged substrings), and `PLT/GOT` imports.
- **Reversible Patch Manager (Live ON/OFF + Static Diff + ELF Export)**:
  - Assemble x86-64 instructions in-place (with quick `je ↔ jne`, `and ↔ or`, `add ↔ sub`, and auto-`NOP` padding) directly from either Static or Dynamic view.
  - Stores original bytes alongside patched bytes: toggle individual patches **ON / OFF** in live RAM without restarting the process, inspect original-vs-patched tooltips in the Static View, and export clean patched ELF executables.
- **Optional Ghidra Headless C Decompiler**: decompiles all functions in the background and highlights the active C statement matching `$rip` while stepping.
- **20 Interface Languages + Dark/Light Themes**: live language switching without restart (`IT`, `EN`, `ES`, `FR`, `DE`, `PT`, `ZH`, `JA`, `KO`, `RU`, `AR`, `HI`, `NL`, `PL`, `TR`, `UK`, `VI`, `ID`, `SV`, `CS`).

---

## 🛠 Prerequisites (Linux x86-64)

Kitsune uses **zero external Python packages** (`pip install` is not required). You only need Python 3.10+ with Tkinter, `binutils`, and `gdb`:

```bash
# Fedora / RHEL
sudo dnf install python3 python3-tkinter binutils gdb gcc

# Ubuntu / Debian / Kali
sudo apt install python3 python3-tk binutils gdb gcc

# Arch Linux
sudo pacman -S python tk binutils gdb gcc
```

*(Optional)* Install [Ghidra](https://ghidra-sre.org/) and point Kitsune's **Settings (`⚙`)** to its directory (or `support/analyzeHeadless`) to enable the synchronized C Decompiler tab.

---

## 🚀 Quick Start

```bash
git clone https://github.com/<your-username>/kitsune.git
cd kitsune

# Optional: build the included PIE, stripped-PIE, and No-PIE demo targets
make -C examples

# Launch Kitsune (empty welcome studio or directly with a target ELF)
python3 main.py
python3 main.py examples/demo_crackme_pie
```

---

## ⌨️ Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `F2` | Toggle Breakpoint on selected instruction/function (works pre-run on PIE) |
| `N` | Smart Rename (Function, Scoped Stack Variable `[rbp-0x...]`, Label, Global) |
| `;` | Add / Edit inline comment at current address |
| `X` | Open Cross-References (XREFs) popup for selected call, symbol, string, or import |
| `Double-Click` | Enter `call` / `jmp` target (or jump from XREFs / Strings / Imports / Call Stack) |
| `Backspace` | Navigate back in disassembly jump history |
| `F9` | Start / Continue execution (`continue`) |
| `F8` | Step Over 1 assembly instruction (`nexti`) |
| `F7` | Step Into `call` (`stepi`) |
| `Ctrl+F` | Global search across the entire binary disassembly |
| `Ctrl+G` | Jump to static ELF offset or runtime RAM hex address |
| `F11` / `Esc` | Toggle / Exit Fullscreen |

---

## 🗂 Project Architecture

```text
kitsune/
├── main.py                # Application bootstrap & state wiring
├── addr_mapper.py         # Native ELF64/32 parser & PIE/ASLR address translator
├── static_engine.py       # Full ELF disassembler, stripped function synthesis & ELF exporter
├── xref_engine.py         # O(1) Code, RIP-relative, String & PLT/GOT cross-reference index
├── project_db.py          # Atomic per-binary JSON persistence (symbols, scoped stack vars, patches)
├── asm_patcher.py         # x86-64 Intel assembler (rel8/rel32 branch encoder + GNU as/ld)
├── gdb_engine.py          # Non-blocking GDB controller + dedicated inferior PTY I/O thread
├── ghidra_engine.py       # Optional headless Ghidra C decompilation bridge
├── config_manager.py      # Atomic settings persistence & preferences UI
├── theme.py               # Kitsune Dark/Light Tech palettes, syntax highlighter & emblem renderer
├── i18n.py                # Live 20-language translation catalog
├── ui/
│   ├── splash.py          # Startup diagnostics & geometric dual-soul splash screen
│   ├── virtual_disasm.py  # Sliding-window virtualized Tkinter disassembly viewport
│   ├── layout_mixin.py    # 3-zone Command Header, 2-axis IDE workspace & onboarding view
│   ├── gdb_mixin.py       # Live GDB synchronization, pending breakpoints & signal handling
│   ├── patch_mixin.py     # Live ON/OFF RAM patch manager & patched ELF export
│   ├── xrefs_mixin.py     # XREFs dialog & Strings / PLT-GOT navigators
│   └── ghidra_mixin.py    # Decompiled C viewer synchronized with $rip
├── examples/              # Educational C targets + Makefile (PIE, Stripped, No-PIE)
└── tests/                 # Automated unit & integration test suite
```

---

## 🧪 Running Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## 📄 License

Released under the [MIT License](LICENSE).
