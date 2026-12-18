"""Motore GEF Toolkit ispirato a `bata24/gef` per Kitsune (pure Python + GDB JSON-framed).

Fornisce:
- Telescope (catena di dereferenziazione puntatori multi-livello con simboli e stringhe ASCII)
- Stack Canary live (x86-64 fs:0x28 / x86 gs:0x14)
- GOT / Dynamic live inspection
- Heap Summary ([heap] + primi chunk glibc malloc)
- De Bruijn Cyclic Pattern generator & offset finder (ASCII + hex little-endian)
- Linux x86-64 Syscall Search (nome, numero o regex)
"""

from __future__ import annotations

import re
import struct
from typing import Dict, List, Optional, Tuple

from gdb_backend.mi_parser import GdbMIParser


# Tabella compatta delle syscall Linux x86-64 più comuni nelle CTF e nel reversing
LINUX_X64_SYSCALLS: Tuple[Tuple[int, str, str], ...] = (
    (0, "read", "(fd, buf, count)"),
    (1, "write", "(fd, buf, count)"),
    (2, "open", "(filename, flags, mode)"),
    (3, "close", "(fd)"),
    (4, "stat", "(filename, statbuf)"),
    (5, "fstat", "(fd, statbuf)"),
    (8, "lseek", "(fd, offset, whence)"),
    (9, "mmap", "(addr, len, prot, flags, fd, off)"),
    (10, "mprotect", "(start, len, prot)"),
    (11, "munmap", "(addr, len)"),
    (12, "brk", "(brk)"),
    (13, "rt_sigaction", "(sig, act, oact, sigsetsize)"),
    (15, "rt_sigreturn", "()"),
    (16, "ioctl", "(fd, cmd, arg)"),
    (21, "access", "(filename, mode)"),
    (22, "pipe", "(fildes)"),
    (32, "dup", "(fildes)"),
    (33, "dup2", "(oldfd, newfd)"),
    (35, "nanosleep", "(rqtp, rmtp)"),
    (39, "getpid", "()"),
    (41, "socket", "(family, type, protocol)"),
    (42, "connect", "(fd, uservaddr, addrlen)"),
    (43, "accept", "(fd, upeer_sockaddr, upeer_addrlen)"),
    (49, "bind", "(fd, umyaddr, addrlen)"),
    (50, "listen", "(fd, backlog)"),
    (56, "clone", "(flags, newsp, parent_tidptr, child_tidptr, tls)"),
    (57, "fork", "()"),
    (59, "execve", "(filename, argv, envp)"),
    (60, "exit", "(error_code)"),
    (61, "wait4", "(upid, stat_addr, options, ru)"),
    (62, "kill", "(pid, sig)"),
    (79, "getcwd", "(buf, size)"),
    (80, "chdir", "(filename)"),
    (87, "unlink", "(pathname)"),
    (90, "chmod", "(filename, mode)"),
    (101, "ptrace", "(request, pid, addr, data)"),
    (102, "getuid", "()"),
    (105, "setuid", "(uid)"),
    (157, "prctl", "(option, arg2, arg3, arg4, arg5)"),
    (158, "arch_prctl", "(code, addr)"),
    (217, "getdents64", "(fd, dirent, count)"),
    (231, "exit_group", "(error_code)"),
    (257, "openat", "(dfd, filename, flags, mode)"),
    (317, "seccomp", "(op, flags, uargs)"),
    (318, "getrandom", "(buf, count, flags)"),
    (319, "memfd_create", "(uname, flags)"),
    (322, "execveat", "(fd, filename, argv, envp, flags)"),
)


class GefEngine:
    """Motore di utilità dinamiche e pwn/CTF stile `bata24/gef`."""

    MARKER_START = "===GUI_GEF_JSON==="
    MARKER_END = "===GUI_GEF_END==="

    @staticmethod
    def pattern_create(length: int) -> str:
        """Genera un pattern ciclico univoco (stile Metasploit/GEF) di lunghezza `length`."""
        n = max(1, min(int(length), 20280))
        out: List[str] = []
        upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        lower = "abcdefghijklmnopqrstuvwxyz"
        digits = "0123456789"
        for u in upper:
            for l in lower:
                for d in digits:
                    out.append(u + l + d)
                    if len(out) * 3 >= n:
                        return "".join(out)[:n]
        return "".join(out)[:n]

    @classmethod
    def pattern_offset(cls, query: str, max_len: int = 20280) -> Optional[int]:
        """Trova l'offset di una sottostringa ASCII o di un intero esadecimale (little-endian) nel pattern."""
        s = (query or "").strip()
        if not s:
            return None
        pat = cls.pattern_create(max_len)

        # 1. Prova prima match diretto ASCII
        idx = pat.find(s)
        if idx != -1:
            return idx

        # 2. Se sembra un valore esadecimale (es. 0x41306141 o 61616164), decodifica in little-endian
        hex_s = s[2:] if s.lower().startswith("0x") else s
        if len(hex_s) in (8, 16) and all(c in "0123456789abcdefABCDEF" for c in hex_s):
            try:
                val = int(hex_s, 16)
                fmt = "<I" if len(hex_s) == 8 else "<Q"
                needle = struct.pack(fmt, val).decode("latin1")
                idx = pat.find(needle)
                if idx != -1:
                    return idx
                # Prova anche big-endian
                fmt_be = ">I" if len(hex_s) == 8 else ">Q"
                needle_be = struct.pack(fmt_be, val).decode("latin1")
                idx = pat.find(needle_be)
                if idx != -1:
                    return idx
            except Exception:
                pass
        return None

    @staticmethod
    def search_syscalls_x64(query: str = "") -> List[Tuple[int, str, str]]:
        """Cerca syscall Linux x86-64 per numero, nome o regex (stile `syscall-search` di bata24/gef)."""
        q = (query or "").strip()
        if not q:
            return list(LINUX_X64_SYSCALLS)
        if q.isdigit():
            num = int(q)
            return [row for row in LINUX_X64_SYSCALLS if row[0] == num]
        try:
            rx = re.compile(q, re.IGNORECASE)
            return [row for row in LINUX_X64_SYSCALLS if rx.search(row[1]) or rx.search(row[2])]
        except re.error:
            ql = q.lower()
            return [row for row in LINUX_X64_SYSCALLS if ql in row[1].lower() or ql in row[2].lower()]

    @staticmethod
    def build_gdb_bypass_ptrace_commands() -> List[str]:
        """Comandi GDB per bypassare automaticamente anti-debug ptrace(PTRACE_TRACEME) (sia libc sia syscall)."""
        return [
            "catch syscall ptrace",
            "commands\nsilent\nfinish\nset $rax = 0\ncontinue\nend",
        ]

    @staticmethod
    def smart_decode(text: str) -> str:
        """Mini-CyberChef CTF: prova Base64, Hex->ASCII, ROT13, Reverse e XOR 1-byte brute-force."""
        import base64
        import codecs

        raw_s = (text or "").strip()
        if not raw_s:
            return "Inserisci una stringa o sequenza hex da decodificare (es. aGlme3Rlc3R9 o 6869667b746573747d)."

        lines: List[str] = [f"🔓 Smart Decode CTF su: {raw_s!r}", "─" * 56]

        # 1. Base64
        try:
            pad = "=" * (-len(raw_s) % 4)
            b64_raw = base64.b64decode(raw_s + pad, validate=False)
            if b64_raw and sum(32 <= b <= 126 for b in b64_raw) / len(b64_raw) >= 0.75:
                lines.append(f"  [Base64]  {b64_raw.decode('utf-8', errors='replace')}")
        except Exception:
            pass

        # 2. Hex -> ASCII
        hex_clean = re.sub(r"[^0-9a-fA-F]", "", raw_s[2:] if raw_s.lower().startswith("0x") else raw_s)
        raw_bytes = raw_s.encode("utf-8", errors="ignore")
        if len(hex_clean) >= 4 and len(hex_clean) % 2 == 0 and len(hex_clean) >= len(raw_s.replace(" ", "")) * 0.8:
            try:
                hb = bytes.fromhex(hex_clean)
                raw_bytes = hb
                if hb and sum(32 <= b <= 126 for b in hb) / len(hb) >= 0.65:
                    lines.append(f"  [Hex→TXT] {hb.decode('utf-8', errors='replace')}")
                if len(hb) in (4, 8):
                    lines.append(f"  [Hex→LE]  {hb[::-1].decode('utf-8', errors='replace')}")
            except Exception:
                pass

        # 3. ROT13 & Reverse
        lines.append(f"  [ROT13]   {codecs.decode(raw_s, 'rot_13')}")
        lines.append(f"  [Reverse] {raw_s[::-1]}")

        # 4. XOR single-byte brute-force (evidenzia subito eventuali flag!)
        xor_hits: List[Tuple[int, int, str]] = []  # (priority, key, decoded)
        if 3 <= len(raw_bytes) <= 256:
            flag_markers = ("hif{", "flag{", "ctf{", "kitsune{", "picoctf{", "htb{")
            for k in range(1, 256):
                dec = bytes(b ^ k for b in raw_bytes)
                printable = sum(32 <= b <= 126 for b in dec) / len(dec)
                if printable >= 0.90:
                    s_dec = dec.decode("ascii", errors="replace")
                    low = s_dec.lower()
                    prio = 2 if any(m in low for m in flag_markers) else (1 if ("{" in s_dec and "}" in s_dec) else 0)
                    if prio > 0 or (printable == 1.0 and sum(c.isalnum() for c in s_dec) >= len(s_dec) * 0.7):
                        xor_hits.append((prio, k, s_dec))
        if xor_hits:
            xor_hits.sort(key=lambda x: (-x[0], x[1]))
            lines.append("\n  [XOR 1-byte migliori risultati]:")
            for prio, k, s_dec in xor_hits[:10]:
                badge = "🚩" if prio >= 2 else ("★" if prio == 1 else " ")
                lines.append(f"    {badge} key=0x{k:02x} ({k:3d}): {s_dec}")

        return "\n".join(lines)

    @classmethod
    def build_gdb_telescope_command(
        cls,
        expr: str = "$rsp",
        count: int = 12,
        depth: int = 4,
        marker_start: Optional[str] = None,
        marker_end: Optional[str] = None,
    ) -> str:
        """Costruisce comando GDB Python per dereferenziare una catena di puntatori (stile GEF `telescope`)."""
        cnt = max(1, min(int(count), 64))
        dep = max(1, min(int(depth), 6))
        py_body = f"""
import gdb, struct
inf = gdb.selected_inferior()
if not inf.pid:
    _out = {{'ok': False, 'error': 'Nessun processo attivo in GDB.'}}
else:
    ptr_sz = gdb.lookup_type('void').pointer().sizeof
    fmt = '<Q' if ptr_sz == 8 else '<I'
    base = int(gdb.parse_and_eval({expr!r})) & ((1 << (ptr_sz * 8)) - 1)
    lines = []
    for i in range({cnt}):
        slot_addr = base + i * ptr_sz
        chain = [f'0x{{slot_addr:0{{ptr_sz*2}}x}}']
        cur_addr = slot_addr
        seen = {{cur_addr}}
        note = ''
        for _d in range({dep}):
            try:
                raw = bytes(inf.read_memory(cur_addr, ptr_sz))
            except Exception:
                break
            val = struct.unpack(fmt, raw)[0]
            chain.append(f'0x{{val:x}}')
            if val < 0x1000 or val in seen:
                break
            seen.add(val)
            # Prova a risolvere simbolo o stringa ASCII al target
            try:
                sym = gdb.execute(f'info symbol {{hex(val)}}', to_string=True).strip()
                if sym and 'No symbol matches' not in sym:
                    note = f'<{{sym.splitlines()[0]}}>'
                    break
            except Exception:
                pass
            try:
                sraw = bytes(inf.read_memory(val, 32))
                nul = sraw.find(b'\\x00')
                sl = sraw[:nul] if nul != -1 else sraw
                if len(sl) >= 3 and all(32 <= b <= 126 for b in sl):
                    note = repr(sl.decode('ascii', errors='replace'))
                    break
            except Exception:
                pass
            cur_addr = val
        line_str = f'+0x{{i*ptr_sz:02x}} | ' + ' ──▸ '.join(chain) + (f'  {{note}}' if note else '')
        lines.append(line_str)
    _out = {{'ok': True, 'action': 'telescope', 'title': '🔭 Telescope @ ' + {expr!r} + f' ({{hex(base)}})', 'lines': lines}}
"""
        return GdbMIParser.build_python_json_command(marker_start or cls.MARKER_START, marker_end or cls.MARKER_END, py_body)

    @classmethod
    def build_gdb_canary_command(
        cls,
        marker_start: Optional[str] = None,
        marker_end: Optional[str] = None,
    ) -> str:
        """Legge il Stack Canary live da TLS (fs:0x28 su x86-64 / gs:0x14 su x86)."""
        py_body = """
import gdb, struct
inf = gdb.selected_inferior()
if not inf.pid:
    _out = {'ok': False, 'error': 'Nessun processo attivo in GDB.'}
else:
    ptr_sz = gdb.lookup_type('void').pointer().sizeof
    lines = []
    try:
        if ptr_sz == 8:
            fs_base = int(gdb.parse_and_eval('$fs_base')) & 0xFFFFFFFFFFFFFFFF
            if fs_base:
                raw = bytes(inf.read_memory(fs_base + 0x28, 8))
                val = struct.unpack('<Q', raw)[0]
                lines.append(f'Arch: x86-64 | $fs_base = {hex(fs_base)}')
                lines.append(f'Canary @ fs:0x28 ({hex(fs_base + 0x28)}) = {hex(val)}')
                lines.append(f'Bytes (LE): {raw.hex()}')
            else:
                lines.append('$fs_base == 0 (processo non ancora inizializzato o remoto).')
        else:
            gs_base = int(gdb.parse_and_eval('$gs_base')) & 0xFFFFFFFF
            if gs_base:
                raw = bytes(inf.read_memory(gs_base + 0x14, 4))
                val = struct.unpack('<I', raw)[0]
                lines.append(f'Arch: x86 | $gs_base = {hex(gs_base)}')
                lines.append(f'Canary @ gs:0x14 ({hex(gs_base + 0x14)}) = {hex(val)}')
    except Exception as _ce:
        lines.append(f'Impossibile leggere TLS canary: {_ce}')
    _out = {'ok': True, 'action': 'canary', 'title': '🐤 Stack Canary Live (TLS)', 'lines': lines}
"""
        return GdbMIParser.build_python_json_command(marker_start or cls.MARKER_START, marker_end or cls.MARKER_END, py_body)

    @classmethod
    def build_gdb_got_command(
        cls,
        got_entries: List[Tuple[str, int]],
        marker_start: Optional[str] = None,
        marker_end: Optional[str] = None,
    ) -> str:
        """Legge gli indirizzi risolti a runtime nella GOT (stile comando `got` di GEF)."""
        import json as _json

        entries_json = _json.dumps(got_entries[:80])
        py_body = f"""
import gdb, json, struct
inf = gdb.selected_inferior()
if not inf.pid:
    _out = {{'ok': False, 'error': 'Nessun processo attivo in GDB.'}}
else:
    ptr_sz = gdb.lookup_type('void').pointer().sizeof
    fmt = '<Q' if ptr_sz == 8 else '<I'
    items = json.loads({entries_json!r})
    lines = []
    for name, gaddr in items:
        try:
            raw = bytes(inf.read_memory(int(gaddr), ptr_sz))
            val = struct.unpack(fmt, raw)[0]
            sym = ''
            try:
                s = gdb.execute(f'info symbol {{hex(val)}}', to_string=True).strip()
                if s and 'No symbol matches' not in s:
                    sym = s.splitlines()[0]
            except Exception:
                pass
            lines.append(f'[{{hex(int(gaddr))}}] {{name:<24}} ──▸ {{hex(val)}}  {{sym}}')
        except Exception:
            lines.append(f'[{{hex(int(gaddr))}}] {{name:<24}} ──▸ (non leggibile)')
    if not lines:
        lines.append('Nessuna voce GOT/IAT disponibile per questo binario.')
    _out = {{'ok': True, 'action': 'got', 'title': f'📋 GOT / IAT Live ({{len(lines)}} voci)', 'lines': lines}}
"""
        return GdbMIParser.build_python_json_command(marker_start or cls.MARKER_START, marker_end or cls.MARKER_END, py_body)

    @classmethod
    def build_gdb_heap_command(
        cls,
        marker_start: Optional[str] = None,
        marker_end: Optional[str] = None,
    ) -> str:
        """Ispeziona la regione [heap] e i primi chunk glibc malloc (stile `heap chunks` di bata24/gef)."""
        py_body = """
import gdb, os, struct
inf = gdb.selected_inferior()
pid = inf.pid
if not pid:
    _out = {'ok': False, 'error': 'Nessun processo attivo in GDB.'}
else:
    ptr_sz = gdb.lookup_type('void').pointer().sizeof
    fmt = '<Q' if ptr_sz == 8 else '<I'
    heap_rng = None
    maps_p = f'/proc/{pid}/maps'
    if os.path.exists(maps_p):
        with open(maps_p, 'r', errors='ignore') as mf:
            for ln in mf:
                if '[heap]' in ln:
                    rng = ln.split()[0].split('-')
                    heap_rng = (int(rng[0], 16), int(rng[1], 16))
                    break
    lines = []
    if not heap_rng:
        lines.append('Nessuna regione [heap] attiva (malloc non ancora chiamata o target remoto).')
    else:
        h_start, h_end = heap_rng
        lines.append(f'[heap] {hex(h_start)} - {hex(h_end)} ({(h_end - h_start) // 1024} KB)')
        cur = h_start
        for _i in range(24):
            if cur + ptr_sz * 2 > h_end:
                break
            try:
                raw = bytes(inf.read_memory(cur, ptr_sz * 2))
            except Exception:
                break
            _prev_sz, sz_field = struct.unpack(fmt * 2, raw)
            flags = []
            if sz_field & 1: flags.append('PREV_INUSE')
            if sz_field & 2: flags.append('IS_MMAPPED')
            if sz_field & 4: flags.append('NON_MAIN_ARENA')
            chunk_sz = sz_field & ~7
            if chunk_sz < ptr_sz * 2 or cur + chunk_sz > h_end:
                lines.append(f'Chunk({hex(cur)}): size={hex(chunk_sz)} [TOP / END]')
                break
            lines.append(f'Chunk({hex(cur)}): size={hex(chunk_sz):<8} flags={",".join(flags) or "NONE"}')
            cur += chunk_sz
    _out = {'ok': True, 'action': 'heap', 'title': '📦 Heap Chunks (glibc)', 'lines': lines}
"""
        return GdbMIParser.build_python_json_command(marker_start or cls.MARKER_START, marker_end or cls.MARKER_END, py_body)
