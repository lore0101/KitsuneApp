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

    def __init__(self) -> None:
        self.binary_path: str = ""
        self.is_pie: bool = False
        self.pie_base: int = 0
        self.is_64bit: bool = True
        self.entry_static: int | None = None
        self.segments: list[ElfSegment] = []
        self.sections: list[ElfSection] = []
        self.raw_elf: bytes = b""
        self.min_vaddr: int = 0
        self.max_vaddr: int = 0

    def reset(self) -> None:
        self.binary_path = ""
        self.is_pie = False
        self.pie_base = 0
        self.is_64bit = True
        self.entry_static = None
        self.segments = []
        self.sections = []
        self.raw_elf = b""
        self.min_vaddr = 0
        self.max_vaddr = 0

    def load_elf(self, binary_path: str, raw_bytes: bytes | None = None) -> None:
        """Parsa direttamente l'header binario ELF64/ELF32, i segmenti PT_LOAD e le sezioni."""
        self.reset()
        self.binary_path = str(binary_path)
        data = raw_bytes if raw_bytes is not None else Path(binary_path).read_bytes()
        self.raw_elf = data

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
        if e_phoff and e_phnum and e_phentsize:
            for idx in range(e_phnum):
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
        if e_shoff and e_shnum and e_shentsize:
            for idx in range(e_shnum):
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

    @staticmethod
    def _read_cstring(buf: bytes, offset: int) -> str:
        if offset < 0 or offset >= len(buf):
            return ""
        end = buf.find(b"\x00", offset)
        raw = buf[offset:] if end == -1 else buf[offset:end]
        return raw.decode("utf-8", errors="replace")

    def set_pie_base(self, pie_base: int) -> None:
        self.pie_base = int(pie_base) if (self.is_pie and pie_base > 0) else 0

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
        Converte un indirizzo runtime di GDB nell'indirizzo virtuale statico ELF.
        Ritorna None se l'indirizzo cade fuori dai segmenti del binario (es. libc, stack, vdso).
        """
        if self.is_pie:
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
