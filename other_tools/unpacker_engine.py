"""Motore Unpacker & Packer Analyzer (stile Detect It Easy + UPX + OEP RAM Dumper) per Kitsune.

Funzionalità CTF & Reverse Engineering:
- Calcolo entropia di Shannon (0.00 - 8.00) per ogni sezione ELF/PE e complessiva
- Rilevamento firme packer (UPX, UPX con header corrotto, PyInstaller, MPRESS, ASPack, VMProtect, PECompact, RWX)
- Unpack automatico UPX (`upx -d` su copia sicura, senza mai sovrascrivere l'originale)
- Helper dinamico GDB: breakpoint OEP (`mprotect`/`mmap`/`VirtualAlloc`) e dump di regioni RAM decriptate su disco
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import os
from pathlib import Path
import shutil
import subprocess
from typing import Dict, List, Optional, Tuple

from gdb_backend.mi_parser import GdbMIParser


@dataclass
class SectionEntropy:
    name: str
    vaddr: int
    size: int
    flags: str
    entropy: float
    status: str  # "PACKED" | "ALTA" | "NORMALE" | "VUOTA"

    @property
    def addr_hex(self) -> str:
        return hex(self.vaddr)


@dataclass
class PackerReport:
    binary_path: str
    overall_entropy: float
    max_section_entropy: float
    detected_packers: List[str] = field(default_factory=list)
    is_packed: bool = False
    has_rwx: bool = False
    upx_available: bool = False
    upx_broken_header: bool = False
    verdict: str = ""
    hint: str = ""
    sections: List[SectionEntropy] = field(default_factory=list)


class UnpackerEngine:
    """Analisi statica packer/entropia + unpack UPX + comandi GDB per dump OEP."""

    MARKER_DUMP_START = "===GUI_UNPACK_DUMP_JSON==="
    MARKER_DUMP_END = "===GUI_UNPACK_DUMP_END==="
    MARKER_REBUILD_START = "===GUI_UNPACK_REBUILD_JSON==="
    MARKER_REBUILD_END = "===GUI_UNPACK_REBUILD_END==="

    _SECTION_SIGNATURES: Dict[str, str] = {
        "UPX0": "UPX",
        "UPX1": "UPX",
        "UPX2": "UPX",
        ".UPX0": "UPX",
        ".UPX1": "UPX",
        ".MPRESS1": "MPRESS",
        ".MPRESS2": "MPRESS",
        ".aspack": "ASPack",
        ".adata": "ASPack",
        ".vmp0": "VMProtect",
        ".vmp1": "VMProtect",
        ".vmp2": "VMProtect",
        ".themida": "Themida",
        ".enigma1": "Enigma Protector",
        ".enigma2": "Enigma Protector",
        ".pec1": "PECompact",
        "PEC2": "PECompact",
        ".petite": "Petite",
        "MEW": "MEW",
        ".fsg": "FSG",
        ".packed": "Custom Packer (.packed)",
    }

    _RAW_SIGNATURES: Tuple[Tuple[bytes, str], ...] = (
        (b"UPX!", "UPX"),
        (b"$Info: This file is packed with the UPX", "UPX"),
        (b"MEI\x0c\x0b\x0a\x0b\x0e", "PyInstaller"),
        (b"pyi-runtime-tmpdir", "PyInstaller"),
        (b"MPRESS", "MPRESS"),
        (b"ASPack", "ASPack"),
        (b"ConfuserEx", "ConfuserEx (.NET)"),
        (b"Enigma protector", "Enigma Protector"),
        (b"memfd_create", "Fileless Loader (memfd)"),
    )

    @staticmethod
    def shannon_entropy(data: bytes) -> float:
        """Calcola l'entropia di Shannon in bit/byte (0.0 = uniforme, 8.0 = casuale/compresso/criptato)."""
        n = len(data)
        if n == 0:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        ent = 0.0
        for c in counts:
            if c:
                p = c / n
                ent -= p * math.log2(p)
        return round(ent, 3)

    @staticmethod
    def classify_entropy(ent: float, size: int) -> str:
        if size <= 0:
            return "VUOTA"
        if ent >= 7.2:
            return "🔴 PACKED"
        if ent >= 6.5:
            return "🟠 ALTA"
        return "🟢 NORMALE"

    @classmethod
    def analyze_binary(cls, binary_path: str, addr_mapper=None) -> PackerReport:
        """Analizza entropia e firme packer di un binario ELF o Windows PE."""
        p = Path(binary_path)
        raw = b""
        if p.is_file():
            try:
                # Legge fino a 16 MB per analisi rapida senza bloccare la GUI
                with p.open("rb") as f:
                    raw = f.read(16 * 1024 * 1024)
            except OSError:
                raw = b""

        overall_ent = cls.shannon_entropy(raw) if raw else 0.0
        detected: List[str] = []
        sec_entries: List[SectionEntropy] = []
        has_rwx = False
        max_ent = overall_ent

        if addr_mapper is not None:
            for sec in getattr(addr_mapper, "sections", []) or []:
                fl = getattr(sec, "flags", "") or ""
                if "W" in fl and "X" in fl:
                    has_rwx = True
                sname = sec.name or ""
                if sname in cls._SECTION_SIGNATURES:
                    pk = cls._SECTION_SIGNATURES[sname]
                    if pk not in detected:
                        detected.append(pk)

                sec_bytes = b""
                if raw and sec.size > 0 and sec.file_offset >= 0 and sec.file_offset < len(raw):
                    sec_bytes = raw[sec.file_offset : sec.file_offset + min(sec.size, 4 * 1024 * 1024)]
                ent = cls.shannon_entropy(sec_bytes) if sec_bytes else 0.0
                if ent > max_ent:
                    max_ent = ent
                sec_entries.append(
                    SectionEntropy(
                        name=sname or "(anon)",
                        vaddr=sec.vaddr,
                        size=sec.size,
                        flags=fl,
                        entropy=ent,
                        status=cls.classify_entropy(ent, len(sec_bytes)),
                    )
                )

        # Firme raw sul file
        for sig, name in cls._RAW_SIGNATURES:
            if sig in raw and name not in detected:
                detected.append(name)

        # Euristica CTF: header UPX modificato (manca "UPX!" ma sono presenti stringhe tipiche UPX / stub)
        upx_broken = False
        if "UPX" not in detected and raw:
            if b"PROT_EXEC|PROT_WRITE failed." in raw or b"$Id: UPX" in raw:
                detected.append("UPX (Header Corrotto / CTF)")
                upx_broken = True

        # Euristica generica alta entropia o sezione RWX
        if not detected and (max_ent >= 7.2 or (has_rwx and max_ent >= 6.6)):
            detected.append("Packer / Crypter Generico (Alta Entropia)")

        is_packed = bool(detected) or max_ent >= 7.2
        upx_bin = shutil.which("upx") is not None

        if any("UPX" in d for d in detected):
            verdict = f"🔴 PACKED: {', '.join(detected)} (Entropia max {max_ent:.2f})"
            if upx_broken:
                hint = (
                    "Header UPX modificato (classico trucco CTF)! Prova '🔓 Unpack UPX' "
                    "(tenta la riparazione automatica) oppure usa '🎯 Break OEP' in GDB."
                )
            elif upx_bin:
                hint = "UPX rilevato e `upx` è installato: premi '🔓 Unpack UPX' per decomprimerlo in 1 click!"
            else:
                hint = "UPX rilevato! Installa `upx` (`sudo dnf install upx`) oppure usa il Dumper OEP via GDB."
        elif is_packed:
            verdict = f"🟠 SOSPETTO PACKED: {', '.join(detected) or 'Alta entropia'} (Max {max_ent:.2f})"
            hint = (
                "Usa '🎯 Break OEP (mprotect/mmap)' in GDB, esegui con F9 finché il payload viene decriptato "
                "in memoria, poi usa '💾 Dumpa RAM → File'."
            )
        else:
            verdict = f"🟢 NON PACKED (Entropia globale {overall_ent:.2f}, max {max_ent:.2f})"
            hint = "Nessun packer noto rilevato. Il binario sembra analizzabile direttamente."

        return PackerReport(
            binary_path=str(p),
            overall_entropy=overall_ent,
            max_section_entropy=max_ent,
            detected_packers=detected,
            is_packed=is_packed,
            has_rwx=has_rwx,
            upx_available=upx_bin,
            upx_broken_header=upx_broken,
            verdict=verdict,
            hint=hint,
            sections=sec_entries,
        )

    @classmethod
    def unpack_upx(cls, binary_path: str, out_path: Optional[str] = None) -> Tuple[bool, str, Optional[str]]:
        """Decomprime un binario UPX creando una copia pulita `<nome>_unpacked` (senza toccare l'originale)."""
        upx_bin = shutil.which("upx")
        if not upx_bin:
            return False, "Tool `upx` non trovato nel sistema. Installalo con: sudo dnf install upx (o apt install upx-ucl).", None

        src = Path(binary_path).resolve()
        if not src.is_file():
            return False, f"File non trovato: {src}", None

        if out_path:
            dst = Path(out_path).resolve()
        else:
            stem = src.stem
            suffix = src.suffix
            dst = src.with_name(f"{stem}_unpacked{suffix}")

        if dst.exists():
            try:
                dst.unlink()
            except OSError:
                pass

        try:
            proc = subprocess.run(
                [upx_bin, "-d", "-o", str(dst), str(src)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and dst.is_file():
                try:
                    os.chmod(dst, os.stat(src).st_mode)
                except OSError:
                    pass
                return True, f"Binario UPX decompresso con successo in:\n{dst}", str(dst)

            err_txt = (proc.stderr or proc.stdout or "Errore sconosciuto UPX").strip()
            return False, f"upx -d fallito:\n{err_txt}", None
        except Exception as exc:
            return False, f"Errore esecuzione upx: {exc}", None

    @classmethod
    def build_gdb_oep_breakpoints_commands(cls, is_pe: bool = False) -> List[str]:
        """
        Comandi GDB per catturare l'unpacking dinamico anche su binari statici/stripped o aggressivi:
        - ELF Linux: `catch syscall mprotect / mmap / memfd_create` (intercetta anche syscall dirette senza libc!)
          + breakpoint simbolici `mprotect` / `mmap`
        - Windows PE: `VirtualAlloc`, `VirtualProtect`, `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`
        """
        if is_pe:
            return [
                "set breakpoint pending on",
                "break VirtualAlloc",
                "break VirtualProtect",
                "break NtAllocateVirtualMemory",
                "break NtProtectVirtualMemory",
            ]
        return [
            "set breakpoint pending on",
            "catch syscall mprotect",
            "catch syscall mmap",
            "catch syscall memfd_create",
            "break mprotect",
        ]

    @classmethod
    def select_packed_sections(
        cls,
        report: PackerReport,
        addr_mapper,
        only_section_name: Optional[str] = None,
    ) -> List[Tuple[str, int, int, int]]:
        """
        Seleziona le sezioni da leggere in RAM per la ricostruzione ELF/PE:
        ritorna [(sec_name, runtime_vaddr, file_offset, size), ...].
        Se `only_section_name` è specificato, prende solo quella; altrimenti tutte quelle
        con entropia >= 6.5, permessi WX o eseguibili (.text / UPX).
        """
        if addr_mapper is None:
            return []
        ent_by_name = {s.name: s.entropy for s in (report.sections if report else [])}
        chosen: List[Tuple[str, int, int, int]] = []
        for sec in getattr(addr_mapper, "sections", []) or []:
            if sec.size <= 0 or sec.file_offset < 0:
                continue
            sname = sec.name or ""
            fl = getattr(sec, "flags", "") or ""
            ent = ent_by_name.get(sname, 0.0)
            if only_section_name:
                if sname != only_section_name:
                    continue
            else:
                is_suspicious = (ent >= 6.5) or ("W" in fl and "X" in fl) or (sname in cls._SECTION_SIGNATURES)
                if not is_suspicious:
                    continue
            rt_vaddr = addr_mapper.static_to_runtime(sec.vaddr)
            chosen.append((sname, rt_vaddr, sec.file_offset, min(sec.size, 8 * 1024 * 1024)))
        return chosen

    @classmethod
    def build_gdb_rebuild_read_command(
        cls,
        regions: List[Tuple[str, int, int, int]],
        out_path: str,
        marker_start: Optional[str] = None,
        marker_end: Optional[str] = None,
    ) -> str:
        """
        Legge dalla RAM live di GDB tutte le sezioni specificate e restituisce i byte
        incorniciati in JSON per ricostruire il file ELF/PE completo su disco.
        """
        import json as _json

        regs_json = _json.dumps(regions)
        abs_out = os.path.abspath(out_path)
        py_body = f"""
import gdb, json
inf = gdb.selected_inferior()
if not inf.pid:
    _out = {{'ok': False, 'error': 'Nessun processo attivo in GDB.'}}
else:
    regs = json.loads({regs_json!r})
    dumps = []
    for sname, rt_vaddr, foff, sz in regs:
        try:
            raw = bytes(inf.read_memory(int(rt_vaddr), int(sz)))
            dumps.append({{'name': sname, 'rt_vaddr': int(rt_vaddr), 'file_offset': int(foff), 'hex': raw.hex()}})
        except Exception as _re:
            dumps.append({{'name': sname, 'rt_vaddr': int(rt_vaddr), 'file_offset': int(foff), 'error': str(_re)}})
    oep = None
    for reg in ('$rip', '$eip'):
        try:
            oep = int(gdb.parse_and_eval(reg)) & 0xFFFFFFFFFFFFFFFF
            break
        except Exception:
            continue
    _out = {{'ok': True, 'out_path': {abs_out!r}, 'oep': oep, 'dumps': dumps}}
"""
        return GdbMIParser.build_python_json_command(
            marker_start or cls.MARKER_REBUILD_START,
            marker_end or cls.MARKER_REBUILD_END,
            py_body,
        )

    @classmethod
    def rebuild_unpacked_binary(
        cls,
        src_path: str,
        out_path: str,
        section_dumps: List[Tuple[str, int, bytes]],
    ) -> Tuple[bool, str, int]:
        """
        Ricostruisce un binario ELF/PE completo su disco a partire dall'originale,
        scrivendo agli offset esatti le sezioni decriptate lette dalla RAM live.
        """
        src = Path(src_path).resolve()
        dst = Path(out_path).resolve()
        if not src.is_file():
            return False, f"Binario sorgente non trovato: {src}", 0
        if not section_dumps:
            return False, "Nessuna sezione decriptata disponibile per la ricostruzione.", 0

        try:
            buf = bytearray(src.read_bytes())
            max_rebuild_size = max(len(buf) + 64 * 1024 * 1024, 128 * 1024 * 1024)
            total_written = 0
            applied_names: List[str] = []
            for sname, foff, raw in section_dumps:
                if foff < 0 or not raw:
                    continue
                end = foff + len(raw)
                if end > max_rebuild_size:
                    continue
                if end > len(buf):
                    buf.extend(b"\x00" * (end - len(buf)))
                buf[foff:end] = raw
                total_written += len(raw)
                applied_names.append(f"{sname} ({len(raw)}B)")

            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(bytes(buf))
            try:
                os.chmod(dst, os.stat(src).st_mode)
            except OSError:
                pass
            return (
                True,
                f"Binario unpacked ricostruito ({total_written} byte aggiornati in {', '.join(applied_names)}):\n{dst}",
                total_written,
            )
        except Exception as exc:
            return False, f"Errore ricostruzione binario unpacked: {exc}", 0

    @classmethod
    def build_gdb_dump_memory_command(cls, start_expr: str, size_bytes: int, out_path: str) -> str:
        """Costruisce un comando GDB Python JSON-framed che dumpa `size_bytes` dalla RAM live su disco."""
        sz = max(1, min(int(size_bytes), 64 * 1024 * 1024))
        abs_out = os.path.abspath(out_path)
        py_body = f"""
import gdb
inf = gdb.selected_inferior()
if not inf.pid:
    _out = {{'ok': False, 'error': 'Nessun processo attivo in GDB.'}}
else:
    addr = int(gdb.parse_and_eval({start_expr!r})) & 0xFFFFFFFFFFFFFFFF
    raw = bytes(inf.read_memory(addr, {sz}))
    with open({abs_out!r}, 'wb') as _df:
        _df.write(raw)
    _out = {{'ok': True, 'addr': addr, 'size': len(raw), 'path': {abs_out!r}}}
"""
        return GdbMIParser.build_python_json_command(cls.MARKER_DUMP_START, cls.MARKER_DUMP_END, py_body)
