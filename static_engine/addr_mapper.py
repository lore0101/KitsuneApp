from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ElfSegment:
    file_offset: int
    vaddr: int
    filesz: int
    memsz: int
    flags: str  # es. "R E", "R  ", "RW "

    @property
    def is_exec(self) -> bool:
        return "E" in self.flags

    @property
    def is_writable(self) -> bool:
        return "W" in self.flags

    @property
    def end_vaddr(self) -> int:
        return self.vaddr + max(self.memsz, self.filesz)


@dataclass(frozen=True, slots=True)
class ElfSection:
    name: str
    sh_type: int
    vaddr: int
    file_offset: int
    size: int
    flags: str  # es. "AX", "WA", "A"

    @property
    def is_exec(self) -> bool:
        return "X" in self.flags

    @property
    def is_alloc(self) -> bool:
        return "A" in self.flags

    @property
    def is_writable(self) -> bool:
        return "W" in self.flags

    @property
    def end_vaddr(self) -> int:
        return self.vaddr + self.size


class AddressMapper:
    """
    Conversione centralizzata PIE/ASLR-aware tra:
      - file_offset (su disco nell'ELF)
      - static_vaddr (indirizzo virtuale statico ELF / offset relativo PIE)
      - runtime_addr (indirizzo reale in RAM durante l'esecuzione in GDB)
    """

    PT_LOAD = 1
    ET_EXEC = 2
    ET_DYN = 3

    PF_X = 0x1
    PF_W = 0x2
    PF_R = 0x4

    SHF_WRITE = 0x1
    SHF_ALLOC = 0x2
    SHF_EXECINSTR = 0x4
    MAX_BINARY_BYTES = 256 * 1024 * 1024  # 256 MB cap anti-OOM
    MAX_ELF_PHNUM = 4096
    MAX_ELF_SHNUM = 8192
    MAX_PE_SECTIONS = 512
    MAX_PE_IMPORT_DESCS = 512

    def __init__(self) -> None:
        self.binary_path: str = ""
        self.binary_format: str = "elf"  # "elf" | "pe"
        self.is_pie: bool = False
        self.pie_base: int = 0
        self.image_base: int = 0
        self.runtime_base_delta: int = 0
        self.is_64bit: bool = True
        self.entry_static: int | None = None
        self.segments: list[ElfSegment] = []
        self.sections: list[ElfSection] = []
        self.pe_info: dict = {}
        self.raw_elf: bytes = b""
        self.min_vaddr: int = 0
        self.max_vaddr: int = 0

    def reset(self) -> None:
        self.binary_path = ""
        self.binary_format = "elf"
        self.is_pie = False
        self.pie_base = 0
        self.image_base = 0
        self.runtime_base_delta = 0
        self.is_64bit = True
        self.entry_static = None
        self.segments = []
        self.sections = []
        self.pe_info = {}
        self.raw_elf = b""
        self.min_vaddr = 0
        self.max_vaddr = 0

    def load_binary(self, binary_path: str, raw_bytes: bytes | None = None) -> None:
        """Carica e parsa automaticamente un binario ELF (Linux) oppure PE32/PE32+ (Windows .exe/.dll)."""
        self.reset()
        self.binary_path = str(binary_path)
        if raw_bytes is not None:
            data = raw_bytes
        else:
            p = Path(binary_path)
            st_size = p.stat().st_size
            if st_size > self.MAX_BINARY_BYTES:
                raise ValueError(
                    f"Il file '{binary_path}' è troppo grande ({st_size // (1024 * 1024)} MB; "
                    f"massimo supportato {self.MAX_BINARY_BYTES // (1024 * 1024)} MB)."
                )
            data = p.read_bytes()
        self.raw_elf = data

        if len(data) >= 52 and data[:4] == b"\x7fELF":
            self._parse_elf_data(binary_path, data)
            return
        if len(data) >= 64 and data[:2] == b"MZ":
            self._parse_pe_data(binary_path, data)
            return
        raise ValueError(f"Il file '{binary_path}' non è un eseguibile ELF (Linux) né PE (Windows) valido.")

    def load_elf(self, binary_path: str, raw_bytes: bytes | None = None) -> None:
        """Alias retrocompatibile di load_binary (supporta ELF e PE32/PE32+)."""
        self.load_binary(binary_path, raw_bytes=raw_bytes)

    def _parse_elf_data(self, binary_path: str, data: bytes) -> None:
        """Parsa direttamente l'header binario ELF64/ELF32, i segmenti PT_LOAD e le sezioni."""
        self.binary_format = "elf"
        if len(data) < 52 or data[:4] != b"\x7fELF":
            raise ValueError(f"Il file '{binary_path}' non è un eseguibile ELF valido.")

        ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
        ei_data = data[5]   # 1 = little-endian, 2 = big-endian
        endian = "<" if ei_data == 1 else ">"
        self.is_64bit = ei_class == 2

        if self.is_64bit:
            if len(data) < 64:
                raise ValueError("Header ELF64 troncato.")
            (
                e_type,
                _e_machine,
                _e_version,
                e_entry,
                e_phoff,
                e_shoff,
                _e_flags,
                _e_ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                e_shstrndx,
            ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)
        else:
            (
                e_type,
                _e_machine,
                _e_version,
                e_entry,
                e_phoff,
                e_shoff,
                _e_flags,
                _e_ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                e_shstrndx,
            ) = struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, 16)

        self.is_pie = e_type == self.ET_DYN
        self.entry_static = e_entry if e_entry else None

        # 1. Parsing Program Headers (PT_LOAD)
        segments: list[ElfSegment] = []
        min_ph = 56 if self.is_64bit else 32
        if e_phoff and e_phnum and e_phentsize >= min_ph:
            for idx in range(min(e_phnum, self.MAX_ELF_PHNUM)):
                off = e_phoff + idx * e_phentsize
                if self.is_64bit:
                    if off + 56 > len(data):
                        break
                    p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
                        struct.unpack_from(f"{endian}IIQQQQQQ", data, off)
                    )
                else:
                    if off + 32 > len(data):
                        break
                    p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = (
                        struct.unpack_from(f"{endian}IIIIIIII", data, off)
                    )
                if p_type == self.PT_LOAD:
                    flg = (
                        ("R" if (p_flags & self.PF_R) else " ")
                        + ("W" if (p_flags & self.PF_W) else " ")
                        + ("E" if (p_flags & self.PF_X) else " ")
                    )
                    segments.append(
                        ElfSegment(
                            file_offset=p_offset,
                            vaddr=p_vaddr,
                            filesz=p_filesz,
                            memsz=p_memsz,
                            flags=flg,
                        )
                    )

        self.segments = sorted(segments, key=lambda s: s.vaddr)
        if self.segments:
            self.min_vaddr = min(s.vaddr for s in self.segments)
            self.max_vaddr = max(s.end_vaddr for s in self.segments)

        # 2. Parsing Section Headers + shstrtab
        raw_sections: list[tuple[int, int, int, int, int, int]] = []
        min_sh = 64 if self.is_64bit else 40
        if e_shoff and e_shnum and e_shentsize >= min_sh:
            for idx in range(min(e_shnum, self.MAX_ELF_SHNUM)):
                off = e_shoff + idx * e_shentsize
                if self.is_64bit:
                    if off + 64 > len(data):
                        break
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, *_ = struct.unpack_from(
                        f"{endian}IIQQQQIIQQ", data, off
                    )
                else:
                    if off + 40 > len(data):
                        break
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, *_ = struct.unpack_from(
                        f"{endian}IIIIIIIIII", data, off
                    )
                raw_sections.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))

        shstrtab = b""
        if 0 <= e_shstrndx < len(raw_sections):
            _, _, _, _, str_off, str_sz = raw_sections[e_shstrndx]
            if str_off + str_sz <= len(data):
                shstrtab = data[str_off : str_off + str_sz]

        sections: list[ElfSection] = []
        for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size in raw_sections:
            name = self._read_cstring(shstrtab, sh_name) if shstrtab else ""
            if not name:
                continue
            flg = (
                ("A" if (sh_flags & self.SHF_ALLOC) else "")
                + ("W" if (sh_flags & self.SHF_WRITE) else "")
                + ("X" if (sh_flags & self.SHF_EXECINSTR) else "")
            )
            sections.append(
                ElfSection(
                    name=name,
                    sh_type=sh_type,
                    vaddr=sh_addr,
                    file_offset=sh_offset,
                    size=sh_size,
                    flags=flg,
                )
            )
        self.sections = sections

    def _parse_pe_data(self, binary_path: str, data: bytes) -> None:
        """Parsa nativamente header DOS, PE32/PE32+, sezioni, Import Table (IAT) ed Export Table."""
        self.binary_format = "pe"
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError(f"Firma 'PE\\0\\0' non valida in '{binary_path}'.")

        coff_off = e_lfanew + 4
        machine, num_sections, time_stamp, _sym_ptr, _num_syms, opt_size, characteristics = struct.unpack_from(
            "<HHIIIHH", data, coff_off
        )
        opt_off = coff_off + 20
        if opt_off + 2 > len(data):
            raise ValueError("Optional Header PE troncato.")

        magic = struct.unpack_from("<H", data, opt_off)[0]
        if magic == 0x20B:
            if opt_off + 72 > len(data):
                raise ValueError("Optional Header PE32+ troncato.")
            self.is_64bit = True
            entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
            image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
            subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
            num_rvas = struct.unpack_from("<I", data, opt_off + 108)[0] if (opt_off + 112 <= len(data)) else 0
            dd_off = opt_off + 112
        elif magic == 0x10B:
            if opt_off + 72 > len(data):
                raise ValueError("Optional Header PE32 troncato.")
            self.is_64bit = False
            entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
            image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
            subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
            num_rvas = struct.unpack_from("<I", data, opt_off + 92)[0] if (opt_off + 96 <= len(data)) else 0
            dd_off = opt_off + 96
        else:
            raise ValueError(f"Optional Header PE non supportato (Magic=0x{magic:x}).")

        self.image_base = image_base
        self.is_pie = False  # Gli indirizzi statici PE includono già ImageBase
        self.entry_static = (image_base + entry_rva) if entry_rva else None

        # Data Directories (0=Export, 1=Import)
        data_dirs: list[tuple[int, int]] = []
        max_dirs = min(16, num_rvas)
        for idx in range(max_dirs):
            d_pos = dd_off + idx * 8
            if d_pos + 8 <= len(data):
                data_dirs.append(struct.unpack_from("<II", data, d_pos))
            else:
                data_dirs.append((0, 0))

        # Section Headers
        sec_table_off = opt_off + opt_size
        sections: list[ElfSection] = []
        segments: list[ElfSegment] = []
        for idx in range(min(num_sections, self.MAX_PE_SECTIONS)):
            soff = sec_table_off + idx * 40
            if soff + 40 > len(data):
                break
            raw_name, virt_size, virt_addr, raw_size, raw_ptr, _rel, _ln, _nr, _nl, s_chars = struct.unpack_from(
                "<8sIIIIIIHHI", data, soff
            )
            name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace") or f".sec{idx}"
            is_exec = bool(s_chars & 0x20000000) or bool(s_chars & 0x00000020)
            is_read = bool(s_chars & 0x40000000)
            is_write = bool(s_chars & 0x80000000)
            vaddr = image_base + virt_addr
            mem_sz = max(virt_size, raw_size)
            sec_flg = "A" + ("W" if is_write else "") + ("X" if is_exec else "")
            seg_flg = ("R" if is_read else " ") + ("W" if is_write else " ") + ("E" if is_exec else " ")

            sections.append(
                ElfSection(
                    name=name,
                    sh_type=s_chars,
                    vaddr=vaddr,
                    file_offset=raw_ptr,
                    size=mem_sz,
                    flags=sec_flg,
                )
            )
            segments.append(
                ElfSegment(
                    file_offset=raw_ptr,
                    vaddr=vaddr,
                    filesz=raw_size,
                    memsz=mem_sz,
                    flags=seg_flg,
                )
            )

        self.sections = sections
        self.segments = sorted(segments, key=lambda s: s.vaddr)
        if self.segments:
            self.min_vaddr = min(s.vaddr for s in self.segments)
            self.max_vaddr = max(s.end_vaddr for s in self.segments)

        def _rva_to_off(rva: int) -> int | None:
            if rva <= 0:
                return None
            return self.vaddr_to_file_offset(image_base + rva, 1)

        # Estrazione Import Table (IMAGE_DIRECTORY_ENTRY_IMPORT = index 1)
        imports: list[dict] = []
        dlls: list[str] = []
        if len(data_dirs) > 1 and data_dirs[1][0] > 0:
            imp_off = _rva_to_off(data_dirs[1][0])
            if imp_off is not None:
                ptr_sz = 8 if self.is_64bit else 4
                ptr_fmt = "<Q" if self.is_64bit else "<I"
                ord_flag = (1 << 63) if self.is_64bit else (1 << 31)
                desc_pos = imp_off
                desc_count = 0
                while desc_pos + 20 <= len(data) and desc_count < self.MAX_PE_IMPORT_DESCS:
                    desc_count += 1
                    orig_ft, _ts, _fc, name_rva, first_thunk = struct.unpack_from("<IIIII", data, desc_pos)
                    if orig_ft == 0 and name_rva == 0 and first_thunk == 0:
                        break
                    desc_pos += 20
                    dll_off = _rva_to_off(name_rva)
                    dll_name = self._read_cstring(data, dll_off) if dll_off is not None else "unknown.dll"
                    if dll_name and dll_name not in dlls:
                        dlls.append(dll_name)

                    lookup_rva = orig_ft if orig_ft else first_thunk
                    lookup_off = _rva_to_off(lookup_rva)
                    if lookup_off is None:
                        continue
                    slot_idx = 0
                    while lookup_off + slot_idx * ptr_sz + ptr_sz <= len(data):
                        val = struct.unpack_from(ptr_fmt, data, lookup_off + slot_idx * ptr_sz)[0]
                        if val == 0:
                            break
                        iat_vaddr = (image_base + first_thunk + slot_idx * ptr_sz) if first_thunk else None
                        if val & ord_flag:
                            fn_name = f"Ordinal#{val & 0xFFFF}"
                        else:
                            hint_off = _rva_to_off(val & 0x7FFFFFFF)
                            fn_name = (
                                self._read_cstring(data, hint_off + 2)
                                if (hint_off is not None and hint_off + 2 < len(data))
                                else f"imp_{slot_idx}"
                            )
                        imports.append({
                            "dll": dll_name,
                            "name": fn_name,
                            "full_name": f"{dll_name}!{fn_name}",
                            "iat_vaddr": iat_vaddr,
                        })
                        slot_idx += 1
                        if slot_idx > 4096:
                            break

        # Estrazione Export Table (IMAGE_DIRECTORY_ENTRY_EXPORT = index 0)
        exports: list[dict] = []
        if len(data_dirs) > 0 and data_dirs[0][0] > 0:
            exp_off = _rva_to_off(data_dirs[0][0])
            if exp_off is not None and exp_off + 40 <= len(data):
                (
                    _eflg, _ets, _emaj, _emin, _ename_rva, ord_base,
                    num_funcs, num_names, addr_funcs_rva, addr_names_rva, addr_ords_rva
                ) = struct.unpack_from("<IIHHIIIIIII", data, exp_off)
                funcs_off = _rva_to_off(addr_funcs_rva)
                names_off = _rva_to_off(addr_names_rva)
                ords_off = _rva_to_off(addr_ords_rva)
                if funcs_off is not None and names_off is not None and ords_off is not None:
                    for i in range(min(num_names, 4096)):
                        if names_off + i * 4 + 4 > len(data) or ords_off + i * 2 + 2 > len(data):
                            break
                        n_rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
                        ord_idx = struct.unpack_from("<H", data, ords_off + i * 2)[0]
                        if ord_idx >= num_funcs or funcs_off + ord_idx * 4 + 4 > len(data):
                            continue
                        f_rva = struct.unpack_from("<I", data, funcs_off + ord_idx * 4)[0]
                        n_off = _rva_to_off(n_rva)
                        exp_name = self._read_cstring(data, n_off) if n_off is not None else f"exp_{ord_idx}"
                        exports.append({
                            "name": exp_name,
                            "vaddr": image_base + f_rva,
                            "ordinal": ord_base + ord_idx,
                        })

        self.pe_info = {
            "machine": machine,
            "is_dll": bool(characteristics & 0x2000),
            "timestamp": time_stamp,
            "image_base": image_base,
            "entry_rva": entry_rva,
            "subsystem": subsystem,
            "dll_characteristics": dll_chars,
            "aslr": bool(dll_chars & 0x0040),
            "high_entropy_va": bool(dll_chars & 0x0020),
            "dep_nx": bool(dll_chars & 0x0100),
            "no_seh": bool(dll_chars & 0x0400),
            "guard_cf": bool(dll_chars & 0x4000),
            "dlls": dlls,
            "imports": imports,
            "exports": exports,
        }

    @staticmethod
    def _read_cstring(buf: bytes, offset: int) -> str:
        if offset < 0 or offset >= len(buf):
            return ""
        end = buf.find(b"\x00", offset)
        raw = buf[offset:] if end == -1 else buf[offset:end]
        return raw.decode("utf-8", errors="replace")

    def set_pie_base(self, pie_base: int) -> None:
        if self.binary_format == "pe":
            self.pie_base = 0
            self.runtime_base_delta = (int(pie_base) - self.image_base) if (pie_base and self.image_base) else 0
            return
        self.pie_base = int(pie_base) if (self.is_pie and pie_base > 0) else 0
        self.runtime_base_delta = 0

    @staticmethod
    def parse_address(value: str | int | None) -> int | None:
        if value is None:
            return None
        if isinstance(value, int):
            return value
        txt = str(value).strip()
        if not txt:
            return None
        try:
            return int(txt, 16) if txt.lower().startswith("0x") else int(txt, 16)
        except ValueError:
            return None

    def is_valid_static_vaddr(self, static_vaddr: int) -> bool:
        if static_vaddr < 0:
            return False
        if not self.segments:
            return True
        for seg in self.segments:
            if seg.vaddr <= static_vaddr < max(seg.end_vaddr, seg.vaddr + 1):
                return True
        return False

    def is_exec_static_vaddr(self, static_vaddr: int) -> bool:
        for sec in self.sections:
            if sec.is_exec and sec.vaddr <= static_vaddr < sec.end_vaddr:
                return True
        for seg in self.segments:
            if seg.is_exec and seg.vaddr <= static_vaddr < seg.end_vaddr:
                return True
        return False

    def section_at_vaddr(self, static_vaddr: int) -> ElfSection | None:
        for sec in self.sections:
            if sec.is_alloc and sec.size > 0 and sec.vaddr <= static_vaddr < sec.end_vaddr:
                return sec
        return None

    def static_to_runtime(self, static_vaddr: int) -> int:
        if self.binary_format == "pe" and self.runtime_base_delta:
            return static_vaddr + self.runtime_base_delta
        if self.is_pie and self.pie_base > 0:
            return static_vaddr + self.pie_base
        return static_vaddr

    def static_hex_to_runtime_hex(self, static_hex: str | None) -> str:
        addr = self.parse_address(static_hex)
        if addr is None:
            return "N/D"
        return hex(self.static_to_runtime(addr))

    def runtime_to_static(self, runtime_addr: int) -> int | None:
        """
        Converte un indirizzo runtime di GDB nell'indirizzo virtuale statico ELF/PE.
        Ritorna None se l'indirizzo cade fuori dai segmenti del binario (es. libc/ntdll, stack, vdso).
        """
        if self.binary_format == "pe" and self.runtime_base_delta:
            cand = runtime_addr - self.runtime_base_delta
        elif self.is_pie:
            if self.pie_base > 0:
                cand = runtime_addr - self.pie_base
            else:
                cand = runtime_addr
        else:
            cand = runtime_addr

        if self.is_valid_static_vaddr(cand):
            return cand
        return None

    def runtime_hex_to_static_hex(self, runtime_hex: str | None) -> str | None:
        addr = self.parse_address(runtime_hex)
        if addr is None:
            return None
        st = self.runtime_to_static(addr)
        return hex(st) if st is not None else None

    def normalize_address(self, addr_val: int) -> tuple[int | None, int]:
        """
        Accetta indifferentemente un indirizzo statico o runtime (es. da Ctrl+G o tabelle)
        e restituisce (static_vaddr | None, runtime_addr).
        """
        if self.is_pie and self.pie_base > 0 and addr_val >= self.pie_base:
            st = self.runtime_to_static(addr_val)
            if st is not None:
                return st, addr_val
        if self.is_valid_static_vaddr(addr_val):
            return addr_val, self.static_to_runtime(addr_val)
        return None, addr_val

    def vaddr_to_file_offset(self, static_vaddr: int, size: int = 1) -> int | None:
        for seg in self.segments:
            if seg.vaddr <= static_vaddr and (static_vaddr + size) <= (seg.vaddr + seg.filesz):
                return seg.file_offset + (static_vaddr - seg.vaddr)
        return None

    def file_offset_to_vaddr(self, file_offset: int) -> int | None:
        for seg in self.segments:
            if seg.file_offset <= file_offset < (seg.file_offset + seg.filesz):
                return seg.vaddr + (file_offset - seg.file_offset)
        return None

    def read_original_bytes(self, static_vaddr: int, size: int) -> bytes | None:
        if size <= 0 or not self.raw_elf:
            return None
        foff = self.vaddr_to_file_offset(static_vaddr, size)
        if foff is None or foff + size > len(self.raw_elf):
            return None
        return self.raw_elf[foff : foff + size]
