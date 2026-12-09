#!/usr/bin/env python3
"""
Genera un eseguibile Windows PE32+ (x86-64) reale e conforme (examples/hello_win64.exe)
senza bisogno di MinGW: usa la Microsoft x64 ABI con chiamate reali a KERNEL32.dll
(GetStdHandle, WriteFile, ExitProcess), un loop e un ramo if/else ideale per testare
Disassembly, CFG, Frecce, IAT/XREFs, Hex Editor offline, Watchpoint e Proton/Wine.
"""
from __future__ import annotations

import struct
from pathlib import Path

IMAGE_BASE = 0x140000000

# Layout delle sezioni (SectionAlignment = 0x1000, FileAlignment = 0x200)
# .text  : RVA 0x1000, RawPtr 0x200, Size 0x200
# .rdata : RVA 0x2000, RawPtr 0x400, Size 0x200 (Import Table + IAT + Stringhe)
# .data  : RVA 0x3000, RawPtr 0x600, Size 0x200 (variabile access_flag + bytes_written)

TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
DATA_RVA = 0x3000

# Slot IAT dentro .rdata (RVA 0x2050..0x2070, separato dalla ILT @ 0x2028..0x2048)
IAT_GET_STD_HANDLE = IMAGE_BASE + RDATA_RVA + 0x50
IAT_WRITE_FILE     = IMAGE_BASE + RDATA_RVA + 0x58
IAT_EXIT_PROCESS   = IMAGE_BASE + RDATA_RVA + 0x60

# Stringhe in .rdata
MSG_BANNER = b"=== Hello World from Windows PE64 (Kitsune) ===\r\n"
MSG_LOCKED = b"[LOCKED] access_flag == 0 (patcha .data o il salto JNE per sbloccare!)\r\n"
MSG_UNLOCK = b"[UNLOCKED] Accesso consentito! Patch riuscita!\r\n"

STR_BANNER_VA = IMAGE_BASE + RDATA_RVA + 0xB0
STR_LOCKED_VA = IMAGE_BASE + RDATA_RVA + 0xF0
STR_UNLOCK_VA = IMAGE_BASE + RDATA_RVA + 0x140

# Variabili globali in .data
VAR_ACCESS_FLAG_VA = IMAGE_BASE + DATA_RVA + 0x00   # uint32 access_flag = 0
VAR_WRITTEN_VA     = IMAGE_BASE + DATA_RVA + 0x08   # uint32 bytes_written = 0


def _rip_disp(insn_va: int, insn_len: int, target_va: int) -> bytes:
    disp = target_va - (insn_va + insn_len)
    return struct.pack("<i", disp)


def build_text_section() -> bytes:
    """
    Assembla due funzioni x86-64 (Microsoft x64 ABI):
      1. entry_point @ 0x140001000:
         - sub rsp, 0x38 (allinea stack a 16 byte + 32B shadow space + 5° argomento)
         - hOut = GetStdHandle(-11)
         - ciclo 2 volte: chiama print_str(hOut, MSG_BANNER, len)
         - controlla access_flag in .data: se == 0 stampa MSG_LOCKED, else MSG_UNLOCK
         - ExitProcess(0)
      2. print_str @ 0x140001080 (rcx=hOut, rdx=ptr, r8d=len):
         - sub rsp, 0x38
         - lea r9, [rip + VAR_WRITTEN_VA]
         - mov qword ptr [rsp+0x20], 0 (lpOverlapped = NULL)
         - call qword ptr [rip + IAT_WRITE_FILE]
         - add rsp, 0x38; ret
    """
    base_va = IMAGE_BASE + TEXT_RVA
    print_str_va = base_va + 0x80

    # --- Funzione 1: entry_point @ 0x140001000 ---
    code = bytearray()

    def cur_va() -> int:
        return base_va + len(code)

    # sub rsp, 0x38  (allinea RSP a 16 byte per call + shadow space)
    code += b"\x48\x83\xec\x38"
    # mov ecx, -11 (STD_OUTPUT_HANDLE = 0xFFFFFFF5)
    code += b"\xb9\xf5\xff\xff\xff"
    # call qword ptr [rip + IAT_GET_STD_HANDLE]  (ff 15 disp32)
    code += b"\xff\x15" + _rip_disp(cur_va(), 6, IAT_GET_STD_HANDLE)
    # mov rbx, rax  (salva hStdOut in rbx)
    code += b"\x48\x89\xc3"
    # xor esi, esi  (i = 0)
    code += b"\x31\xf6"

    # loop_hdr:
    loop_hdr_va = cur_va()
    # cmp esi, 2
    code += b"\x83\xfe\x02"
    # jge loop_done  (patch rel8 dopo)
    jge_off = len(code)
    code += b"\x7d\x00"

    # mov rcx, rbx
    code += b"\x48\x89\xd9"
    # lea rdx, [rip + STR_BANNER_VA]  (48 8d 15 disp32)
    code += b"\x48\x8d\x15" + _rip_disp(cur_va(), 7, STR_BANNER_VA)
    # mov r8d, len(MSG_BANNER)  (41 b8 imm32)
    code += b"\x41\xb8" + struct.pack("<I", len(MSG_BANNER))
    # call print_str  (e8 rel32)
    code += b"\xe8" + _rip_disp(cur_va(), 5, print_str_va)
    # inc esi
    code += b"\xff\xc6"
    # jmp loop_hdr (eb rel8)
    rel_back = loop_hdr_va - (cur_va() + 2)
    code += b"\xeb" + struct.pack("<b", rel_back)

    # loop_done:
    loop_done_off = len(code)
    code[jge_off + 1] = (loop_done_off - (jge_off + 2)) & 0xFF

    # mov eax, dword ptr [rip + VAR_ACCESS_FLAG_VA]  (8b 05 disp32)
    code += b"\x8b\x05" + _rip_disp(cur_va(), 6, VAR_ACCESS_FLAG_VA)
    # test eax, eax
    code += b"\x85\xc0"
    # jne unlocked_branch (75 rel8)
    jne_off = len(code)
    code += b"\x75\x00"

    # locked_branch:
    # mov rcx, rbx
    code += b"\x48\x89\xd9"
    # lea rdx, [rip + STR_LOCKED_VA]
    code += b"\x48\x8d\x15" + _rip_disp(cur_va(), 7, STR_LOCKED_VA)
    # mov r8d, len(MSG_LOCKED)
    code += b"\x41\xb8" + struct.pack("<I", len(MSG_LOCKED))
    # call print_str
    code += b"\xe8" + _rip_disp(cur_va(), 5, print_str_va)
    # jmp exit_branch (eb rel8)
    jmp_exit_off = len(code)
    code += b"\xeb\x00"

    # unlocked_branch:
    unlocked_off = len(code)
    code[jne_off + 1] = (unlocked_off - (jne_off + 2)) & 0xFF
    # mov rcx, rbx
    code += b"\x48\x89\xd9"
    # lea rdx, [rip + STR_UNLOCK_VA]
    code += b"\x48\x8d\x15" + _rip_disp(cur_va(), 7, STR_UNLOCK_VA)
    # mov r8d, len(MSG_UNLOCK)
    code += b"\x41\xb8" + struct.pack("<I", len(MSG_UNLOCK))
    # call print_str
    code += b"\xe8" + _rip_disp(cur_va(), 5, print_str_va)

    # exit_branch:
    exit_off = len(code)
    code[jmp_exit_off + 1] = (exit_off - (jmp_exit_off + 2)) & 0xFF
    # xor ecx, ecx (exit code 0)
    code += b"\x31\xc9"
    # call qword ptr [rip + IAT_EXIT_PROCESS]
    code += b"\xff\x15" + _rip_disp(cur_va(), 6, IAT_EXIT_PROCESS)
    # add rsp, 0x38; ret
    code += b"\x48\x83\xc4\x38\xc3"

    assert len(code) <= 0x80, f"entry_point too large: {len(code)}"
    code += b"\xcc" * (0x80 - len(code))

    # --- Funzione 2: print_str @ 0x140001080 ---
    # sub rsp, 0x38
    code += b"\x48\x83\xec\x38"
    # lea r9, [rip + VAR_WRITTEN_VA]  (4c 8d 0d disp32)
    code += b"\x4c\x8d\x0d" + _rip_disp(cur_va(), 7, VAR_WRITTEN_VA)
    # mov qword ptr [rsp+0x20], 0  (48 c7 44 24 20 00 00 00 00)
    code += b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00"
    # call qword ptr [rip + IAT_WRITE_FILE]
    code += b"\xff\x15" + _rip_disp(cur_va(), 6, IAT_WRITE_FILE)
    # add rsp, 0x38; ret
    code += b"\x48\x83\xc4\x38\xc3"

    code += b"\x00" * (0x200 - len(code))
    return bytes(code)


def build_pe64(out_path: Path) -> None:
    buf = bytearray(0x800)

    # 1. DOS Header
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # 2. PE Signature + COFF Header (Machine=AMD64, 3 sections, OptSize=0xF0, Executable+LargeAddr)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x8664, 3, 0, 0, 0, 0xF0, 0x0022)

    # 3. Optional Header PE32+
    opt = e_lfanew + 24
    struct.pack_into("<H", buf, opt, 0x20B)                       # Magic PE32+
    struct.pack_into("<I", buf, opt + 16, TEXT_RVA)               # AddressOfEntryPoint
    struct.pack_into("<Q", buf, opt + 24, IMAGE_BASE)             # ImageBase
    struct.pack_into("<II", buf, opt + 32, 0x1000, 0x200)         # SectionAlignment, FileAlignment
    struct.pack_into("<HHHH", buf, opt + 40, 6, 0, 0, 0)          # OSVersion 6.0
    struct.pack_into("<HH", buf, opt + 48, 6, 0)                  # SubsystemVersion 6.0
    struct.pack_into("<II", buf, opt + 56, 0x4000, 0x200)         # SizeOfImage, SizeOfHeaders
    struct.pack_into("<HH", buf, opt + 68, 3, 0x0100)             # Subsystem=CUI(3), NX_COMPAT(0x100)
    struct.pack_into("<QQQQ", buf, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<I", buf, opt + 108, 16)                    # NumberOfRvaAndSizes
    # DataDirectory[1] = Import Table (RVA 0x2000, size 40)
    struct.pack_into("<II", buf, opt + 112 + 8, RDATA_RVA, 40)
    # DataDirectory[12] = IAT (RVA 0x2050, size 32)
    struct.pack_into("<II", buf, opt + 112 + 12 * 8, RDATA_RVA + 0x50, 32)

    # 4. Section Headers
    sec_off = opt + 0xF0
    # .text  (R|X|CODE)
    struct.pack_into("<8sIIIIIIHHI", buf, sec_off, b".text\x00\x00\x00", 0x200, TEXT_RVA, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    # .rdata (R|W|INIT_DATA per IAT binding)
    struct.pack_into("<8sIIIIIIHHI", buf, sec_off + 40, b".rdata\x00\x00", 0x200, RDATA_RVA, 0x200, 0x400, 0, 0, 0, 0, 0xC0000040)
    # .data  (R|W|INIT_DATA)
    struct.pack_into("<8sIIIIIIHHI", buf, sec_off + 80, b".data\x00\x00\x00", 0x200, DATA_RVA, 0x200, 0x600, 0, 0, 0, 0, 0xC0000040)

    # 5. .text @ 0x200
    buf[0x200:0x400] = build_text_section()

    # 6. .rdata @ 0x400 (Import Descriptor + ILT + IAT + Hint/Name + Stringhe, zero sovrapposizioni)
    # Import Descriptor: OrigFirstThunk=0x2028, NameRVA=0x2070, FirstThunk=0x2050
    struct.pack_into("<IIIII", buf, 0x400, RDATA_RVA + 0x28, 0, 0, RDATA_RVA + 0x70, RDATA_RVA + 0x50)
    # ILT @ 0x428 (RVA 0x2028..0x2048) & IAT @ 0x450 (RVA 0x2050..0x2070)
    hn_getstd = RDATA_RVA + 0x80
    hn_write  = RDATA_RVA + 0x90
    hn_exit   = RDATA_RVA + 0xA0
    for table_off in (0x428, 0x450):
        struct.pack_into("<QQQQ", buf, table_off, hn_getstd, hn_write, hn_exit, 0)

    buf[0x470 : 0x470 + 13] = b"KERNEL32.dll\x00"
    buf[0x480 : 0x480 + 15] = b"\x00\x00GetStdHandle\x00"
    buf[0x490 : 0x490 + 12] = b"\x00\x00WriteFile\x00"
    buf[0x4A0 : 0x4A0 + 14] = b"\x00\x00ExitProcess\x00"

    buf[0x4B0 : 0x4B0 + len(MSG_BANNER)] = MSG_BANNER
    buf[0x4F0 : 0x4F0 + len(MSG_LOCKED)] = MSG_LOCKED
    buf[0x540 : 0x540 + len(MSG_UNLOCK)] = MSG_UNLOCK

    # 7. .data @ 0x600 (access_flag = 0, bytes_written = 0)
    struct.pack_into("<II", buf, 0x600, 0, 0)

    out_path.write_bytes(bytes(buf))
    out_path.chmod(0o755)


if __name__ == "__main__":
    dst = Path(__file__).resolve().parent / "hello_win64.exe"
    build_pe64(dst)
    print(f"Generato: {dst} ({dst.stat().st_size} byte)")
