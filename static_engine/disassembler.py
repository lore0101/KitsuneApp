from __future__ import annotations

import bisect
import hashlib
import math
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .addr_mapper import AddressMapper


def _c_env() -> dict[str, str]:
    """Forza output POSIX/inglese per readelf/objdump indipendentemente dalla lingua di sistema."""
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


@dataclass(slots=True)
class InsnRecord:
    addr: int
    addr_hex: str
    size: int
    raw_bytes: bytes
    mnemonic: str
    operands: str
    code: str
    section: str
    func_addr: int
    branch_kind: str  # "seq" | "cond" | "uncond" | "call" | "ret"
    target_addr: int | None = None
    target_label: str = ""
    rip_rel_addr: int | None = None
    imm_addrs: tuple[int, ...] = ()
    # Tuple di (raw_match, canonical_key, base_reg, signed_offset), es. ("[rbp-0x14]", "rbp-0x14", "rbp", -20)
    stack_refs: tuple[tuple[str, str, str, int], ...] = ()
    next_addr: int | None = None


@dataclass(slots=True)
class FunctionRecord:
    start_addr: int
    end_addr: int
    orig_name: str
    section: str
    is_plt: bool = False
    is_synthetic: bool = False
    insn_addrs: list[int] = field(default_factory=list)

    @property
    def start_hex(self) -> str:
        return hex(self.start_addr)

    @property
    def size_bytes(self) -> int:
        return max(0, self.end_addr - self.start_addr)


@dataclass(slots=True)
class StringRecord:
    file_offset: int
    vaddr: int | None
    section: str
    value: str

    @property
    def addr_hex(self) -> str:
        return hex(self.vaddr) if self.vaddr is not None else hex(self.file_offset)


@dataclass(slots=True)
class ImportRecord:
    name: str
    versioned_name: str
    plt_addr: int | None
    got_addr: int | None
    stype: str = "FUNC"
    bind: str = "GLOBAL"

    @property
    def plt_hex(self) -> str:
        return hex(self.plt_addr) if self.plt_addr is not None else "N/D"

    @property
    def got_hex(self) -> str:
        return hex(self.got_addr) if self.got_addr is not None else "N/D"


@dataclass(slots=True)
class DataSymbolRecord:
    addr: int
    orig_name: str
    section: str
    kind: str = "DATA"  # "DATA" | "BSS" | "RODATA" | "FUNC_PTR" | "GOT"
    size: int = 0
    is_func_ptr: bool = False

    @property
    def addr_hex(self) -> str:
        return hex(self.addr)


@dataclass
class StaticProgram:
    binary_path: str
    is_pie: bool
    entry_addr: int | None
    arch: str
    is_stripped: bool
    insns_by_addr: dict[int, InsnRecord] = field(default_factory=dict)
    sorted_addrs: list[int] = field(default_factory=list)
    functions_by_addr: dict[int, FunctionRecord] = field(default_factory=dict)
    func_addr_by_orig_name: dict[str, int] = field(default_factory=dict)
    sorted_functions: list[FunctionRecord] = field(default_factory=list)
    _sorted_func_starts: list[int] = field(default_factory=list)
    data_symbols_by_addr: dict[int, DataSymbolRecord] = field(default_factory=dict)
    sorted_data_symbols: list[DataSymbolRecord] = field(default_factory=list)
    strings_by_vaddr: dict[int, StringRecord] = field(default_factory=dict)
    strings_list: list[StringRecord] = field(default_factory=list)
    imports: list[ImportRecord] = field(default_factory=list)
    imports_by_plt: dict[int, ImportRecord] = field(default_factory=dict)
    imports_by_got: dict[int, ImportRecord] = field(default_factory=dict)
    imports_by_name: dict[str, ImportRecord] = field(default_factory=dict)

    def finalize_indices(self) -> None:
        self.sorted_addrs = sorted(self.insns_by_addr.keys())
        self.sorted_functions = sorted(self.functions_by_addr.values(), key=lambda f: f.start_addr)
        self._sorted_func_starts = [f.start_addr for f in self.sorted_functions]
        self.sorted_data_symbols = sorted(self.data_symbols_by_addr.values(), key=lambda d: d.addr)

    def find_function_containing(self, static_addr: int) -> FunctionRecord | None:
        if static_addr in self.functions_by_addr:
            return self.functions_by_addr[static_addr]
        if not self._sorted_func_starts:
            return None
        idx = bisect.bisect_right(self._sorted_func_starts, static_addr) - 1
        if idx >= 0:
            fn = self.sorted_functions[idx]
            if fn.start_addr <= static_addr <= max(fn.end_addr, fn.start_addr):
                return fn
        return None

    def find_insn_containing(self, static_addr: int) -> InsnRecord | None:
        exact = self.insns_by_addr.get(static_addr)
        if exact is not None:
            return exact
        if not self.sorted_addrs:
            return None
        idx = bisect.bisect_right(self.sorted_addrs, static_addr) - 1
        if idx >= 0:
            ins = self.insns_by_addr[self.sorted_addrs[idx]]
            if ins.addr <= static_addr < ins.addr + max(ins.size, 1):
                return ins
        return None


class StaticAnalyzer:
    """Analisi completa ELF, indicizzazione disassemblato statico, stringhe, PLT/GOT e parser GDB."""

    COND_JUMPS = {
        "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle",
        "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno", "jp", "jnp",
        "jc", "jnc", "jna", "jnae", "jnb", "jnbe", "jng", "jnge", "jnl", "jnle",
        "jpe", "jpo", "jrcxz", "jecxz", "loop", "loope", "loopne",
    }
    UNCOND_JUMPS = {"jmp"}
    CALLS = {"call"}
    RETS = {"ret", "retq", "iretd", "iretq"}

    _PATCH_DISASM_CACHE: dict[tuple[int, bytes], list[tuple[int, bytes, str]]] = {}

    _RIP_REL_RE = re.compile(r"\[rip\s*(?:([+-])\s*(0x[0-9a-fA-F]+|\d+))?\]", re.IGNORECASE)
    _STACK_REF_RE = re.compile(r"\[(rbp|rsp|ebp|esp)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", re.IGNORECASE)
    _MEM_BRACKET_RE = re.compile(r"\[[^\]]+\]")
    _HEX_IMM_RE = re.compile(r"\b0x([0-9a-fA-F]+)\b")

    @staticmethod
    def check_tools() -> tuple[bool, str]:
        for tool in ("readelf", "objdump"):
            if shutil.which(tool) is None:
                return False, f"Manca '{tool}'. Installa con: sudo dnf install binutils"
        return True, "OK"

    @staticmethod
    def _get_overview(binary_path: str) -> dict:
        info = {
            "entry_point": None,
            "entry_int": None,
            "is_pie": False,
            "arch": "Sconosciuta",
            "is_stripped": True,
            "format": "elf",
        }
        try:
            with open(binary_path, "rb") as f:
                magic2 = f.read(2)
        except OSError:
            magic2 = b""

        if magic2 == b"MZ":
            try:
                m = AddressMapper()
                m.load_binary(binary_path)
                info["format"] = "pe"
                info["entry_int"] = m.entry_static
                info["entry_point"] = hex(m.entry_static) if m.entry_static is not None else None
                info["is_pie"] = False
                info["arch"] = "PE32+ x86-64 (Win64)" if m.is_64bit else "PE32 x86 (Win32)"
                info["is_stripped"] = not bool(m.pe_info.get("exports"))
                return info
            except Exception:
                return info

        env = _c_env()
        abs_bin = os.path.abspath(binary_path)
        try:
            res_h = subprocess.run(["readelf", "-h", abs_bin], capture_output=True, text=True, timeout=15, env=env)
        except subprocess.TimeoutExpired:
            res_h = None
        if res_h is not None and res_h.returncode == 0:
            for line in res_h.stdout.splitlines():
                if "Entry point address:" in line:
                    m = re.search(r"(0x[0-9a-fA-F]+)", line)
                    if m:
                        info["entry_int"] = int(m.group(1), 16)
                        info["entry_point"] = hex(info["entry_int"])
                elif "Type:" in line and "DYN" in line:
                    info["is_pie"] = True
                elif "Machine:" in line:
                    info["arch"] = line.split(":", 1)[1].strip()

        try:
            res_s = subprocess.run(["readelf", "-S", "-W", abs_bin], capture_output=True, text=True, timeout=15, env=env)
        except subprocess.TimeoutExpired:
            res_s = None
        if res_s is not None and res_s.returncode == 0 and re.search(r"\.symtab\s+SYMTAB", res_s.stdout):
            info["is_stripped"] = False
        return info

    @staticmethod
    def _extract_strings(binary_path: str, min_len: int = 4) -> list[tuple[str, str]]:
        if shutil.which("strings") is None:
            return []
        try:
            res = subprocess.run(
                ["strings", "-t", "x", "-n", str(min_len), os.path.abspath(binary_path)],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=20,
                env=_c_env(),
            )
        except subprocess.TimeoutExpired:
            return []
        if res.returncode != 0:
            return []
        out = []
        for line in res.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                try:
                    off_val = int(parts[0], 16)
                    out.append((hex(off_val), parts[1]))
                except ValueError:
                    continue
        return out

    @staticmethod
    def _run_readelf(path: str, flags: list[str]) -> str:
        try:
            proc = subprocess.run(
                ["readelf", *flags, os.path.abspath(path)],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=15,
                env=_c_env(),
            )
            return proc.stdout or ""
        except Exception:
            return ""

    @staticmethod
    def _shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        length = len(data)
        ent = 0.0
        for c in counts:
            if c:
                p = c / length
                ent -= p * math.log2(p)
        return ent

    @classmethod
    def analyze_elf_details(cls, path: str) -> dict:
        """Estrae Checksec, Hash (MD5/SHA256), Sezioni + Entropia di Shannon, Librerie, Import ed Export."""
        p = Path(path)
        try:
            raw_file = p.read_bytes()
        except Exception:
            raw_file = b""

        file_size = len(raw_file)
        md5_hex = hashlib.md5(raw_file).hexdigest() if raw_file else "N/D"
        sha256_hex = hashlib.sha256(raw_file).hexdigest() if raw_file else "N/D"
        global_entropy = cls._shannon_entropy(raw_file)

        if raw_file[:2] == b"MZ":
            return cls._analyze_pe_details(path, raw_file, md5_hex, sha256_hex, global_entropy)

        out_h = cls._run_readelf(path, ["-h"])
        out_l = cls._run_readelf(path, ["-l", "-W"])
        out_d = cls._run_readelf(path, ["-d", "-W"])
        out_s = cls._run_readelf(path, ["-S", "-W"])
        out_dyn = cls._run_readelf(path, ["--dyn-syms", "-W"])

        m_class = re.search(r"Class:\s+(.+)", out_h)
        m_mach = re.search(r"Machine:\s+(.+)", out_h)
        m_type = re.search(r"Type:\s+(.+)", out_h)

        elf_class = m_class.group(1).strip() if m_class else "N/D"
        elf_mach = m_mach.group(1).strip() if m_mach else "N/D"
        elf_type = m_type.group(1).strip() if m_type else "N/D"

        is_pie = "DYN" in elf_type
        pie_status = "Attivo (PIE / DYN)" if is_pie else "Disattivo (No-PIE / EXEC)"

        nx_status = "N/D"
        for line in out_l.splitlines():
            if "GNU_STACK" in line:
                if re.search(r"\bRWE\b", line):
                    nx_status = "DISATTIVO (Stack Eseguibile!)"
                else:
                    nx_status = "Attivo (Stack non eseguibile)"
                break

        has_relro = "GNU_RELRO" in out_l
        has_bind_now = ("BIND_NOW" in out_d) or bool(re.search(r"\(FLAGS_1\).*\bNOW\b", out_d))
        if has_relro and has_bind_now:
            relro_status = "Full RELRO"
        elif has_relro:
            relro_status = "Partial RELRO"
        else:
            relro_status = "Nessuno (No RELRO)"

        has_canary = ("__stack_chk_fail" in out_dyn) or ("__intel_security_cookie" in out_dyn)
        canary_status = "Attivo (__stack_chk_fail)" if has_canary else "Assente"

        has_symtab = bool(re.search(r"\.symtab\s+SYMTAB", out_s))
        stripped_status = "No (Simboli presenti)" if has_symtab else "Sì (Stripped)"

        sections = []
        sec_re = re.compile(
            r"^\s*\[\s*\d+\]\s+(\S+)\s+([A-Z0-9_+-]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+([A-Za-z]*)\s+\d+\s+\d+\s+\d+"
        )
        high_entropy_secs = []

        for line in out_s.splitlines():
            m = sec_re.match(line)
            if not m:
                continue
            name, stype, addr_s, off_s, size_s, flg = m.groups()
            off_int = int(off_s, 16)
            size_int = int(size_s, 16)

            perms = (
                ("R" if "A" in flg else "-")
                + ("W" if "W" in flg else "-")
                + ("X" if "X" in flg else "-")
            )

            if stype == "NOBITS" or size_int == 0 or off_int + size_int > file_size:
                ent_str = "0.00"
            else:
                ent_val = cls._shannon_entropy(raw_file[off_int : off_int + size_int])
                if ent_val >= 7.2:
                    ent_str = f"{ent_val:.2f} ⚠ Alta"
                    high_entropy_secs.append(name)
                else:
                    ent_str = f"{ent_val:.2f}"

            sections.append({
                "name": name,
                "addr": hex(int(addr_s, 16)),
                "offset": hex(off_int),
                "size": f"{size_int} B",
                "perms": perms,
                "entropy": ent_str,
            })

        ent_note = f"{global_entropy:.2f} / 8.00"
        if high_entropy_secs or global_entropy >= 7.2:
            ent_note += f" ⚠ Possibile packer/cifratura ({', '.join(high_entropy_secs) or 'file'})"

        security_rows = [
            ("File", p.name),
            ("Dimensione", f"{file_size:,} byte"),
            ("Architettura", f"{elf_class} — {elf_mach}"),
            ("Tipo ELF", elf_type),
            ("PIE", pie_status),
            ("NX (DEP)", nx_status),
            ("RELRO", relro_status),
            ("Stack Canary", canary_status),
            ("Stripped", stripped_status),
            ("Entropia Globale", ent_note),
            ("MD5", md5_hex),
            ("SHA256", sha256_hex),
        ]

        imports_exports = []
        for m_lib in re.finditer(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", out_d):
            imports_exports.append(("LIB", m_lib.group(1), "Libreria condivisa"))

        sym_re = re.compile(
            r"^\s*\d+:\s+([0-9a-fA-F]+)\s+\d+\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)\s+(\S+)"
        )
        seen_syms = set()
        for line in out_dyn.splitlines():
            m = sym_re.match(line)
            if not m:
                continue
            val_hex, stype, bind, ndx, name = m.groups()
            if not name or (ndx, name) in seen_syms:
                continue
            seen_syms.add((ndx, name))

            if ndx == "UND" and stype in ("FUNC", "NOTYPE", "OBJECT", "IFUNC"):
                imports_exports.append(("IMPORT", name, f"{stype} ({bind})"))
            elif ndx != "UND" and bind in ("GLOBAL", "WEAK") and stype in ("FUNC", "OBJECT", "IFUNC"):
                addr_clean = hex(int(val_hex, 16))
                imports_exports.append(("EXPORT", name, f"{addr_clean} ({stype})"))

        return {
            "security": security_rows,
            "sections": sections,
            "symbols": imports_exports,
        }

    @classmethod
    def _analyze_pe_details(
        cls,
        path: str,
        raw_file: bytes,
        md5_hex: str,
        sha256_hex: str,
        global_entropy: float,
    ) -> dict:
        """Estrae Checksec Windows PE (ASLR, DEP/NX, CFG, No-SEH), Sezioni + Entropia, DLL, IAT ed Export."""
        m = AddressMapper()
        m.load_binary(path, raw_bytes=raw_file)
        pi = m.pe_info
        subsys_names = {
            1: "Native / Driver",
            2: "Windows GUI",
            3: "Windows Console (CUI)",
            10: "EFI Application",
        }
        subsys_lbl = subsys_names.get(pi.get("subsystem", 0), f"Subsystem {pi.get('subsystem', 0)}")
        pe_kind = "DLL (Libreria Dinamica)" if pi.get("is_dll") else "EXE (Eseguibile Windows)"
        fmt_lbl = "PE32+ (x86-64 / Win64)" if m.is_64bit else "PE32 (x86 / Win32)"

        security = [
            ("Formato", fmt_lbl),
            ("Tipo", f"{pe_kind} — {subsys_lbl}"),
            ("ImageBase", hex(m.image_base)),
            ("Entry Point", hex(m.entry_static) if m.entry_static is not None else "N/D"),
            ("ASLR (DynamicBase)", "Attivo (DYNAMIC_BASE)" if pi.get("aslr") else "Disattivo"),
            ("DEP / NX", "Attivo (NX_COMPAT)" if pi.get("dep_nx") else "Disattivo"),
            ("Control Flow Guard", "Attivo (GUARD_CF)" if pi.get("guard_cf") else "Assente"),
            ("SEH Protection", "NO_SEH attivo" if pi.get("no_seh") else "SEH abilitato"),
            ("Dimensione File", f"{len(raw_file):,} byte"),
            ("Entropia Globale", f"{global_entropy:.2f} / 8.00" + (" (Possibile Packer!)" if global_entropy > 7.1 else "")),
            ("MD5", md5_hex),
            ("SHA-256", sha256_hex),
        ]

        sections = []
        for sec in m.sections:
            s_bytes = (
                raw_file[sec.file_offset : sec.file_offset + sec.size]
                if (sec.file_offset < len(raw_file) and sec.size > 0)
                else b""
            )
            ent = cls._shannon_entropy(s_bytes)
            ent_lbl = f"{ent:.2f}" + (" [PACKED]" if ent > 7.2 else "")
            sections.append({
                "name": sec.name,
                "addr": hex(sec.vaddr),
                "offset": hex(sec.file_offset),
                "size": hex(sec.size),
                "perms": sec.flags or "-",
                "entropy": ent_lbl,
            })

        symbols = []
        for dll in pi.get("dlls", []):
            symbols.append(("DLL", dll, "Libreria Windows importata"))
        for exp in pi.get("exports", []):
            symbols.append(("EXPORT", exp["name"], f"{hex(exp['vaddr'])} (Ord #{exp['ordinal']})"))
        for imp in pi.get("imports", []):
            iat_s = hex(imp["iat_vaddr"]) if imp.get("iat_vaddr") is not None else "N/D"
            symbols.append(("IMPORT", imp["full_name"], f"IAT {iat_s}"))

        return {
            "security": security,
            "sections": sections,
            "symbols": symbols,
        }

    @classmethod
    def build_static_program(
        cls,
        binary_path: str,
        mapper: AddressMapper,
        overview: dict | None = None,
        raw_strings: list[tuple[str, str]] | None = None,
    ) -> StaticProgram:
        """
        Indicizza l'intero codice eseguibile dell'ELF (tutte le sezioni eseguibili),
        sintetizza funzioni sub_<hex> sui binari stripped, mappa le stringhe su vaddr
        ed estrae gli import PLT/GOT.
        """
        ov = overview or cls._get_overview(binary_path)
        prog = StaticProgram(
            binary_path=binary_path,
            is_pie=bool(mapper.is_pie),
            entry_addr=mapper.entry_static if mapper.entry_static is not None else ov.get("entry_int"),
            arch=ov.get("arch", "x86-64"),
            is_stripped=bool(ov.get("is_stripped", True)),
        )

        # 1. Estrazione disassemblato completo con byte raw tramite objdump (ELF + PE32/PE32+)
        try:
            proc = subprocess.run(
                ["objdump", "--insn-width=16", "-d", "-M", "intel", os.path.abspath(binary_path)],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=90,
                env=_c_env(),
            )
            lines = (proc.stdout or "").splitlines()
        except Exception:
            lines = []

        # Fallback automatico su sezioni eseguibili raw per PE con header insoliti o binutils senza target pei
        if mapper.binary_format == "pe" and not any(":\t" in ln for ln in lines):
            arch_flag = "i386:x86-64" if mapper.is_64bit else "i386"
            lines = []
            for sec in mapper.sections:
                if not sec.is_exec or sec.size <= 0 or sec.file_offset >= len(mapper.raw_elf):
                    continue
                raw_sec = mapper.raw_elf[sec.file_offset : sec.file_offset + sec.size]
                if not raw_sec:
                    continue
                with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
                    tf.write(raw_sec)
                    tmp_sec_path = tf.name
                try:
                    p_sec = subprocess.run(
                        [
                            "objdump", "--insn-width=16", "-D", "-b", "binary",
                            "-m", arch_flag, "-M", "intel",
                            f"--adjust-vma={hex(sec.vaddr)}", tmp_sec_path,
                        ],
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=60,
                        env=_c_env(),
                    )
                    lines.append(f"Disassembly of section {sec.name}:")
                    lines.extend((p_sec.stdout or "").splitlines())
                except Exception:
                    pass
                finally:
                    try:
                        os.unlink(tmp_sec_path)
                    except OSError:
                        pass

        sec_hdr_re = re.compile(r"^Disassembly of section\s+([^\s:]+):", re.IGNORECASE)
        func_hdr_re = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
        insn_line_re = re.compile(r"^\s*([0-9a-fA-F]+):\t([0-9a-fA-F]{2}(?: [0-9a-fA-F]{2})*)\s*(?:\t(.*))?$")
        direct_tgt_re = re.compile(r"^(?:0x)?([0-9a-fA-F]+)(?:\s+<([^>]+)>)?$")
        cmt_tgt_re = re.compile(r"#\s*(?:0x)?([0-9a-fA-F]+)(?:\s+<([^>]+)>)?")

        current_section = ".text"
        explicit_func_headers: dict[int, tuple[str, str]] = {}  # addr -> (name, section)
        ordered_insns: list[InsnRecord] = []

        for line in lines:
            m_sec = sec_hdr_re.match(line.strip())
            if m_sec:
                current_section = m_sec.group(1).strip()
                continue

            m_fn = func_hdr_re.match(line)
            if m_fn:
                faddr = int(m_fn.group(1), 16)
                fname = m_fn.group(2).strip()
                # Ignora pseudo-header di sezione o offset negativi tipo <.text> o <putchar@plt-0x10>
                if not fname.startswith(".") and "-0x" not in fname:
                    explicit_func_headers[faddr] = (fname, current_section)
                elif "-0x" in fname:
                    explicit_func_headers.setdefault(faddr, ("_plt_init", current_section))
                continue

            m_in = insn_line_re.match(line)
            if not m_in:
                continue

            addr_int = int(m_in.group(1), 16)
            raw_b = bytes.fromhex(m_in.group(2))
            asm_part = (m_in.group(3) or "").strip()

            if not asm_part:
                # Riga di continuazione byte di un'istruzione > 16 byte (rarissimo su x86-64)
                if ordered_insns and ordered_insns[-1].addr + ordered_insns[-1].size == addr_int:
                    prev = ordered_insns[-1]
                    prev.raw_bytes = prev.raw_bytes + raw_b
                    prev.size = len(prev.raw_bytes)
                continue

            code = re.sub(r"\s+", " ", asm_part)
            if code == "...":
                continue

            parts = code.split(None, 1)
            mnem = parts[0].lower() if parts else ""
            ops = parts[1].strip() if len(parts) > 1 else ""

            # Rimuove eventuali prefissi rep/lock per classificare il branch/ret
            effective_mnem = mnem
            if mnem in {"bnd", "notrack", "rep", "repz", "repnz", "lock"} and ops:
                sub_parts = ops.split(None, 1)
                effective_mnem = sub_parts[0].lower()

            kind = "seq"
            if effective_mnem in cls.COND_JUMPS:
                kind = "cond"
            elif effective_mnem in cls.UNCOND_JUMPS:
                kind = "uncond"
            elif effective_mnem in cls.CALLS:
                kind = "call"
            elif effective_mnem in cls.RETS:
                kind = "ret"

            tgt_addr: int | None = None
            tgt_lbl = ""
            ops_for_tgt = ops.split(None, 1)[1].strip() if (mnem != effective_mnem and " " in ops) else ops
            if kind in ("cond", "uncond", "call"):
                m_d = direct_tgt_re.match(ops_for_tgt)
                if m_d:
                    tgt_addr = int(m_d.group(1), 16)
                    tgt_lbl = m_d.group(2) or ""
                else:
                    m_c = cmt_tgt_re.search(ops)
                    if m_c and "[rip" not in ops.lower():
                        tgt_addr = int(m_c.group(1), 16)
                        tgt_lbl = m_c.group(2) or ""

            # Calcolo indirizzo RIP-relative esatto: addr + size + disp
            rip_rel_addr: int | None = None
            code_no_cmt = ops.split("#", 1)[0]
            m_rip = cls._RIP_REL_RE.search(code_no_cmt)
            if m_rip:
                sign = m_rip.group(1) or "+"
                disp_txt = m_rip.group(2) or "0"
                disp_val = int(disp_txt, 0) * (-1 if sign == "-" else 1)
                mask = 0xFFFFFFFFFFFFFFFF if mapper.is_64bit else 0xFFFFFFFF
                rip_rel_addr = (addr_int + len(raw_b) + disp_val) & mask
            elif "#" in ops:
                m_c = cmt_tgt_re.search(ops)
                if m_c and tgt_addr is None:
                    rip_rel_addr = int(m_c.group(1), 16)

            # Estrazione riferimenti stack [rbp-0x14], [rsp+0x8]
            stack_refs_list: list[tuple[str, str, str, int]] = []
            seen_stack_raw: set[str] = set()
            for m_st in cls._STACK_REF_RE.finditer(code_no_cmt):
                raw_tok = m_st.group(0)
                if raw_tok in seen_stack_raw:
                    continue
                seen_stack_raw.add(raw_tok)
                base_reg = m_st.group(1).lower()
                sign = m_st.group(2)
                off_val = int(m_st.group(3), 0)
                signed_off = -off_val if sign == "-" else off_val
                canon = f"{base_reg}{'-' if signed_off < 0 else '+'}{hex(abs(signed_off))}"
                stack_refs_list.append((raw_tok, canon, base_reg, signed_off))

            # Estrazione immediati che puntano a vaddr validi dell'ELF (fondamentale su binari No-PIE!)
            imm_list: list[int] = []
            ops_outside_brackets = cls._MEM_BRACKET_RE.sub(" ", code_no_cmt)
            _META_SECS = {".interp", ".note.gnu.build-id", ".note.ABI-tag", ".gnu.hash", ".hash", ".dynsym", ".dynstr", ".gnu.version", ".gnu.version_r", ".rela.dyn", ".rela.plt", ".eh_frame_hdr", ".eh_frame"}
            for m_imm in cls._HEX_IMM_RE.finditer(ops_outside_brackets):
                val = int(m_imm.group(1), 16)
                if val == tgt_addr or val == rip_rel_addr:
                    continue
                # Su PIE gli indirizzi dati/codice usano RIP-relative: esclude costanti < 0x1000 o sezioni header metadata
                min_threshold = max(mapper.min_vaddr, 0x1000 if mapper.is_pie else 1)
                if min_threshold <= val < mapper.max_vaddr and mapper.is_valid_static_vaddr(val):
                    if mapper.is_pie:
                        sec_cand = mapper.section_at_vaddr(val)
                        if sec_cand is None or sec_cand.name in _META_SECS:
                            continue
                    if val not in imm_list:
                        imm_list.append(val)

            rec = InsnRecord(
                addr=addr_int,
                addr_hex=hex(addr_int),
                size=len(raw_b),
                raw_bytes=raw_b,
                mnemonic=mnem,
                operands=ops,
                code=code,
                section=current_section,
                func_addr=0,
                branch_kind=kind,
                target_addr=tgt_addr,
                target_label=tgt_lbl,
                rip_rel_addr=rip_rel_addr,
                imm_addrs=tuple(imm_list),
                stack_refs=tuple(stack_refs_list),
            )
            ordered_insns.append(rec)
            prog.insns_by_addr[addr_int] = rec

        # Collega next_addr sequenziale nella stessa sezione
        for idx in range(len(ordered_insns) - 1):
            cur_i = ordered_insns[idx]
            nxt_i = ordered_insns[idx + 1]
            if cur_i.section == nxt_i.section:
                cur_i.next_addr = nxt_i.addr

        # 2. Indicizzazione Import (IAT per PE Windows, PLT/GOT per ELF Linux)
        if mapper.binary_format == "pe":
            for exp in mapper.pe_info.get("exports", []):
                ev = exp["vaddr"]
                if ev in prog.insns_by_addr:
                    explicit_func_headers.setdefault(ev, (exp["name"], prog.insns_by_addr[ev].section))
            for imp in mapper.pe_info.get("imports", []):
                irec = ImportRecord(
                    name=imp["name"],
                    versioned_name=imp["full_name"],
                    plt_addr=None,
                    got_addr=imp.get("iat_vaddr"),
                    stype="IAT",
                    bind=imp["dll"],
                )
                prog.imports.append(irec)
                if irec.got_addr is not None:
                    prog.imports_by_got[irec.got_addr] = irec
                prog.imports_by_name.setdefault(irec.name, irec)
                prog.imports_by_name.setdefault(irec.versioned_name, irec)
        else:
            cls._extract_imports_plt_got(binary_path, prog, explicit_func_headers)

        # 3. Sintesi funzioni (fondamentale per binari stripped e completezza sezioni)
        cls._discover_and_assign_functions(prog, ordered_insns, explicit_func_headers)

        # 4. Indicizzazione Stringhe su vaddr reali
        s_raw = raw_strings if raw_strings is not None else cls._extract_strings(binary_path)
        for off_hex, val in s_raw:
            try:
                foff = int(off_hex, 16)
            except ValueError:
                continue
            vaddr = mapper.file_offset_to_vaddr(foff)
            sec_obj = mapper.section_at_vaddr(vaddr) if vaddr is not None else None
            sec_name = sec_obj.name if sec_obj else "(file)"
            srec = StringRecord(file_offset=foff, vaddr=vaddr, section=sec_name, value=val)
            prog.strings_list.append(srec)
            if vaddr is not None and vaddr not in prog.strings_by_vaddr:
                prog.strings_by_vaddr[vaddr] = srec

        # 5. Scoperta automatica di Dati, Variabili Globali (.data/.bss) e Puntatori a Funzione
        cls._discover_data_symbols(binary_path, mapper, prog)

        prog.finalize_indices()
        # Pre-carica la cache del demangler C++ in un'unica invocazione batch c++filt
        if prog.functions_by_addr or prog.data_symbols_by_addr:
            from .cpp_struct_engine import CppDemangler

            all_syms = [fn.orig_name for fn in prog.functions_by_addr.values()] + [
                ds.orig_name for ds in prog.data_symbols_by_addr.values()
            ]
            CppDemangler.demangle_batch(all_syms)
        return prog

    @classmethod
    def _discover_data_symbols(cls, binary_path: str, mapper: AddressMapper, prog: StaticProgram) -> None:
        """
        Individua simboli nella sezione dati (.data, .bss, .rodata/.rdata, .got):
        1. Simboli OBJECT/NOTYPE dalla tabella simboli ELF (se presente)
        2. Variabili globali e puntatori a funzione (es. `call [rip+...]`) referenziati dal codice anche su binari stripped.
        """
        # 1. Simboli dati dalla tabella simboli ELF (readelf -sW)
        if mapper.binary_format == "elf":
            try:
                proc = subprocess.run(
                    ["readelf", "-sW", os.path.abspath(binary_path)],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=10,
                    env=_c_env(),
                )
                sym_re = re.compile(
                    r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+|0x[0-9a-fA-F]+)\s+(OBJECT|NOTYPE)\s+\S+\s+\S+\s+(\S+)\s+(\S+)"
                )
                skip_names = {
                    "__bss_start", "_edata", "_end", "__data_start", "data_start",
                    "__dso_handle", "_IO_stdin_used", "__TMC_END__", "completed.0",
                    "__init_array_start", "__init_array_end", "_DYNAMIC", "_GLOBAL_OFFSET_TABLE_",
                }
                for ln in (proc.stdout or "").splitlines():
                    m = sym_re.match(ln)
                    if not m:
                        continue
                    va = int(m.group(1), 16)
                    if va == 0 or va in prog.functions_by_addr:
                        continue
                    sec_idx = m.group(4)
                    if sec_idx in ("UND", "ABS"):
                        continue
                    sname = m.group(5).split("@", 1)[0]
                    if not sname or sname in skip_names or sname.startswith("."):
                        continue
                    sec_obj = mapper.section_at_vaddr(va)
                    if sec_obj is None or sec_obj.is_exec:
                        continue
                    sec_name = sec_obj.name
                    if not any(
                        sec_name.startswith(p)
                        for p in (".data", ".bss", ".rodata", ".rdata", ".got", ".tdata", ".tbss")
                    ):
                        continue
                    sz_raw = m.group(2)
                    sz = int(sz_raw, 16) if sz_raw.startswith("0x") else int(sz_raw)
                    kind = "BSS" if "bss" in sec_name else ("RODATA" if "rodata" in sec_name or "rdata" in sec_name else "DATA")
                    prog.data_symbols_by_addr[va] = DataSymbolRecord(
                        addr=va,
                        orig_name=sname,
                        section=sec_name,
                        kind=kind,
                        size=sz,
                        is_func_ptr=False,
                    )
            except Exception:
                pass

        # 2. Riferimenti statici dal codice (trova variabili globali anonime DAT_<hex> e puntatori a funzione salvati in variabili!)
        for ins in prog.insns_by_addr.values():
            va = ins.rip_rel_addr
            if va is None or va == 0 or va in prog.functions_by_addr:
                continue
            sec_obj = mapper.section_at_vaddr(va)
            if sec_obj is None or sec_obj.is_exec:
                continue
            sec_name = sec_obj.name
            mnem = ins.mnemonic.lower()
            is_fp = mnem in ("call", "jmp") and ("[" in ins.operands)
            is_writable = any(sec_name.startswith(p) for p in (".data", ".bss", ".got", ".idata"))
            # Salta stringhe read-only pure (già nella tab Stringhe), ma tieni sempre .data/.bss e puntatori a funzione
            if not is_writable and not is_fp and va in prog.strings_by_vaddr:
                continue
            if not is_writable and not is_fp and not any(sec_name.startswith(p) for p in (".rodata", ".rdata")):
                continue

            existing = prog.data_symbols_by_addr.get(va)
            if existing is not None:
                if is_fp:
                    existing.is_func_ptr = True
                    existing.kind = "FUNC_PTR"
                continue

            imp = prog.imports_by_got.get(va)
            if imp is not None:
                orig_name = f"ptr_{imp.name}"
                kind = "FUNC_PTR" if is_fp else "GOT"
            else:
                orig_name = f"fptr_{va:x}" if is_fp else f"DAT_{va:x}"
                kind = (
                    "FUNC_PTR"
                    if is_fp
                    else ("BSS" if "bss" in sec_name else ("RODATA" if "rodata" in sec_name or "rdata" in sec_name else "DATA"))
                )
            prog.data_symbols_by_addr[va] = DataSymbolRecord(
                addr=va,
                orig_name=orig_name,
                section=sec_name,
                kind=kind,
                size=8 if is_fp else 0,
                is_func_ptr=is_fp,
            )

    @classmethod
    def _discover_and_assign_functions(
        cls,
        prog: StaticProgram,
        ordered_insns: list[InsnRecord],
        explicit_headers: dict[int, tuple[str, str]],
    ) -> None:
        if not ordered_insns:
            return

        func_starts: dict[int, tuple[str, str, bool]] = {}  # addr -> (name, section, is_synthetic)
        for addr, (name, sec) in explicit_headers.items():
            if addr in prog.insns_by_addr:
                func_starts[addr] = (name, sec, False)

        # Entry point _start
        if prog.entry_addr is not None and prog.entry_addr in prog.insns_by_addr:
            if prog.entry_addr not in func_starts:
                ins = prog.insns_by_addr[prog.entry_addr]
                func_starts[prog.entry_addr] = ("_start", ins.section, True)

        # Euristica glibc _start -> rdi passato a __libc_start_main è main() sui binari stripped!
        if prog.entry_addr in prog.insns_by_addr and "main" not in {n for n, _, _ in func_starts.values()}:
            last_rdi_target: int | None = None
            for ins in ordered_insns:
                if ins.addr < (prog.entry_addr or 0):
                    continue
                if ins.addr > (prog.entry_addr or 0) + 0x60:
                    break
                ops_low = ins.operands.lower()
                if ops_low.startswith(("rdi,", "edi,")):
                    if ins.rip_rel_addr and ins.rip_rel_addr in prog.insns_by_addr:
                        last_rdi_target = ins.rip_rel_addr
                    elif ins.imm_addrs and ins.imm_addrs[0] in prog.insns_by_addr:
                        last_rdi_target = ins.imm_addrs[0]
                if ins.branch_kind == "call" and last_rdi_target:
                    is_lsm = "__libc_start_main" in ins.code
                    if not is_lsm and ins.rip_rel_addr in prog.imports_by_got:
                        is_lsm = prog.imports_by_got[ins.rip_rel_addr].name == "__libc_start_main"
                    if is_lsm:
                        if last_rdi_target not in func_starts:
                            t_ins = prog.insns_by_addr[last_rdi_target]
                            func_starts[last_rdi_target] = ("main", t_ins.section, True)
                        break

        # Tutte le destinazioni dirette di 'call' dentro sezioni eseguibili diventano sub_<hex>
        for ins in ordered_insns:
            if ins.branch_kind == "call" and ins.target_addr is not None:
                tgt = ins.target_addr
                if tgt in prog.insns_by_addr and tgt not in func_starts:
                    t_ins = prog.insns_by_addr[tgt]
                    func_starts[tgt] = (f"sub_{tgt:x}", t_ins.section, True)

        # Se una sezione (es. .text su stripped) inizia senza header funzione, crea un punto d'inizio
        seen_sections: set[str] = set()
        for ins in ordered_insns:
            if ins.section not in seen_sections:
                seen_sections.add(ins.section)
                if ins.addr not in func_starts:
                    clean_sec = ins.section.lstrip(".") or "sec"
                    func_starts[ins.addr] = (f"_{clean_sec}_{ins.addr:x}", ins.section, True)

        # Euristica prologo post-ret sui binari stripped (cattura funzioni chiamate via puntatore)
        if prog.is_stripped:
            max_local_fwd_branch = 0
            prev_terminated = False
            for idx, ins in enumerate(ordered_insns):
                if ins.branch_kind in ("cond", "uncond") and ins.target_addr and ins.target_addr > ins.addr:
                    if ins.target_addr - ins.addr < 0x2000:
                        max_local_fwd_branch = max(max_local_fwd_branch, ins.target_addr)

                if prev_terminated and ins.addr > max_local_fwd_branch and ins.addr not in func_starts:
                    if ins.mnemonic in ("nop", "int3", "xchg") and "ax,ax" in ins.operands.replace(" ", ""):
                        continue
                    if ins.mnemonic == "nop" or ins.mnemonic == "int3":
                        continue
                    is_prologue = ins.mnemonic == "endbr64" or (
                        ins.mnemonic == "push" and ins.operands.strip().lower() in ("rbp", "r15", "r14", "r13", "r12", "rbx")
                    )
                    if is_prologue:
                        func_starts[ins.addr] = (f"sub_{ins.addr:x}", ins.section, True)
                    prev_terminated = False

                if ins.branch_kind == "ret" or ins.mnemonic in ("hlt", "ud2"):
                    prev_terminated = True
                elif ins.mnemonic not in ("nop", "int3"):
                    prev_terminated = False

        # Assegna ogni istruzione alla sua FunctionRecord
        cur_fn: FunctionRecord | None = None
        for ins in ordered_insns:
            if ins.addr in func_starts or cur_fn is None or cur_fn.section != ins.section:
                if ins.addr in func_starts:
                    fname, fsec, is_syn = func_starts[ins.addr]
                else:
                    fname, fsec, is_syn = (f"sub_{ins.addr:x}", ins.section, True)
                is_plt = "@plt" in fname or fsec.startswith(".plt")
                cur_fn = FunctionRecord(
                    start_addr=ins.addr,
                    end_addr=ins.addr + ins.size,
                    orig_name=fname,
                    section=fsec,
                    is_plt=is_plt,
                    is_synthetic=is_syn,
                )
                prog.functions_by_addr[ins.addr] = cur_fn
                prog.func_addr_by_orig_name.setdefault(fname, ins.addr)

            ins.func_addr = cur_fn.start_addr
            cur_fn.insn_addrs.append(ins.addr)
            cur_fn.end_addr = ins.addr + ins.size

    @classmethod
    def _extract_imports_plt_got(
        cls,
        binary_path: str,
        prog: StaticProgram,
        explicit_headers: dict[int, tuple[str, str]] | None = None,
    ) -> None:
        out_r = cls._run_readelf(binary_path, ["-r", "-W"])
        out_dyn = cls._run_readelf(binary_path, ["--dyn-syms", "-W"])

        got_by_base: dict[str, tuple[int, str]] = {}  # base_name -> (got_vaddr, versioned)
        reloc_re = re.compile(
            r"^\s*([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+(R_X86_64_(?:JUMP_SLOT|GLOB_DAT|IRELATIVE|64|COPY)|\S+)\s+[0-9a-fA-F]+\s+(\S+)"
        )
        for line in out_r.splitlines():
            m = reloc_re.match(line)
            if not m:
                continue
            got_addr = int(m.group(1), 16)
            ver_sym = m.group(3).strip()
            base_sym = ver_sym.split("@", 1)[0]
            if base_sym:
                got_by_base[base_sym] = (got_addr, ver_sym)

        plt_by_base: dict[str, int] = {}
        headers_src = explicit_headers or {a: (f.orig_name, f.section) for a, f in prog.functions_by_addr.items()}
        for faddr, (fname, _fsec) in headers_src.items():
            if fname.endswith("@plt"):
                base = fname[:-4]
                plt_by_base[base] = faddr
                if base not in got_by_base:
                    ins = prog.insns_by_addr.get(faddr) or prog.insns_by_addr.get(faddr + 4)
                    if ins and ins.rip_rel_addr:
                        got_by_base[base] = (ins.rip_rel_addr, base)

        sym_re = re.compile(
            r"^\s*\d+:\s+([0-9a-fA-F]+)\s+\d+\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)\s+(\S+)"
        )
        seen_base: set[str] = set()
        for line in out_dyn.splitlines():
            m = sym_re.match(line)
            if not m:
                continue
            _val_hex, stype, bind, ndx, ver_name = m.groups()
            if ndx != "UND":
                continue
            base = ver_name.split("@", 1)[0]
            if not base or base in seen_base:
                continue
            seen_base.add(base)
            plt_a = plt_by_base.get(base)
            got_a, ver_from_rel = got_by_base.get(base, (None, ver_name))
            irec = ImportRecord(
                name=base,
                versioned_name=ver_name if "@" in ver_name else ver_from_rel,
                plt_addr=plt_a,
                got_addr=got_a,
                stype=stype,
                bind=bind,
            )
            prog.imports.append(irec)
            prog.imports_by_name[base] = irec
            if plt_a is not None:
                prog.imports_by_plt[plt_a] = irec
            if got_a is not None:
                prog.imports_by_got[got_a] = irec

        # Aggiunge eventuali stub @plt non elencati come UND
        for base, plt_a in plt_by_base.items():
            if base in seen_base:
                continue
            got_a, ver_n = got_by_base.get(base, (None, base))
            irec = ImportRecord(name=base, versioned_name=ver_n, plt_addr=plt_a, got_addr=got_a)
            prog.imports.append(irec)
            prog.imports_by_name[base] = irec
            prog.imports_by_plt[plt_a] = irec
            if got_a is not None:
                prog.imports_by_got[got_a] = irec

    @classmethod
    def disassemble_bytes(cls, raw_bytes: bytes, base_vaddr: int = 0) -> list[tuple[int, bytes, str]]:
        """
        Disassembla al volo un buffer di byte x86-64 all'indirizzo virtuale base_vaddr.
        Usato per visualizzare istantaneamente nella Vista Statica le istruzioni patchate.
        """
        if not raw_bytes:
            return []
        cache_key = (base_vaddr, bytes(raw_bytes))
        cached = cls._PATCH_DISASM_CACHE.get(cache_key)
        if cached is not None:
            return cached

        out: list[tuple[int, bytes, str]] = []
        insn_re = re.compile(r"^\s*([0-9a-fA-F]+):\t([0-9a-fA-F]{2}(?: [0-9a-fA-F]{2})*)\s*\t(.*)$")
        try:
            with tempfile.NamedTemporaryFile(prefix="kitsune_patch_", suffix=".bin", delete=False) as tf:
                tf.write(raw_bytes)
                tmp_path = tf.name
            try:
                proc = subprocess.run(
                    [
                        "objdump",
                        "--insn-width=16",
                        "-D",
                        "-b",
                        "binary",
                        "-m",
                        "i386:x86-64",
                        "-M",
                        "intel",
                        f"--adjust-vma={hex(base_vaddr)}",
                        tmp_path,
                    ],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=5,
                    env=_c_env(),
                )
                for line in (proc.stdout or "").splitlines():
                    m = insn_re.match(line)
                    if m:
                        ia = int(m.group(1), 16)
                        ib = bytes.fromhex(m.group(2))
                        ic = re.sub(r"\s+", " ", m.group(3).strip())
                        out.append((ia, ib, ic))
            finally:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        except Exception:
            pass

        if out:
            cls._PATCH_DISASM_CACHE[cache_key] = out
        return out

    @classmethod
    def export_patched_elf(
        cls,
        binary_path: str,
        output_path: str,
        patches: list,
    ) -> tuple[int, list[str]]:
        """
        Applica le patch attive su una copia del file ELF traducendo
        gli indirizzi virtuali in offset reali tramite i segmenti PT_LOAD.
        Supporta sia il formato legacy a 4 campi sia dict/PatchEntry con flag 'enabled'.
        """
        src = Path(binary_path)
        dst = Path(output_path)
        data = bytearray(src.read_bytes())

        mapper = AddressMapper()
        mapper.load_elf(binary_path, bytes(data))
        if not mapper.segments:
            raise RuntimeError("Nessun segmento PT_LOAD trovato nell'ELF.")

        applied = 0
        skipped: list[str] = []

        for row in patches:
            if isinstance(row, dict):
                if not row.get("enabled", True):
                    continue
                pos_key = row.get("addr", "")
                hex_payload = row.get("patch_hex", "")
                label = row.get("label", "patch")
            elif hasattr(row, "enabled"):
                if not row.enabled:
                    continue
                pos_key = hex(row.static_addr)
                hex_payload = row.patch_hex
                label = row.label
            else:
                if len(row) >= 6 and not bool(row[5]):
                    continue
                pos_key, hex_payload, label = row[0], row[1], row[2]

            try:
                vaddr_target = int(str(pos_key).strip(), 16)
                raw = bytes.fromhex(hex_payload)
            except ValueError:
                skipped.append(f"{pos_key} ({label}): indirizzo non statico")
                continue

            file_off = mapper.vaddr_to_file_offset(vaddr_target, len(raw))
            if file_off is None or file_off + len(raw) > len(data):
                skipped.append(f"{pos_key} ({label}): fuori dai segmenti su disco (RAM/BSS/Stack)")
                continue

            data[file_off : file_off + len(raw)] = raw
            applied += 1

        dst.write_bytes(data)
        try:
            shutil.copymode(src, dst)
        except Exception:
            dst.chmod(0o755)

        return applied, skipped

    @classmethod
    def file_offset_to_vaddr(cls, binary_path: str, file_offset: int) -> int | None:
        """Traduce un offset su disco nel corrispondente indirizzo virtuale ELF."""
        try:
            mapper = AddressMapper()
            mapper.load_elf(binary_path)
            return mapper.file_offset_to_vaddr(file_offset)
        except Exception:
            return None

    @classmethod
    def parse_gdb_disassembly(cls, lines: list[str]) -> tuple[list[dict], list[tuple[str, str]]]:
        """Converte il disassembly live di GDB (processo in RAM) in righe strutturate 1:1 con $rip."""
        raw_items = []
        functions = []
        seen_funcs = set()

        inst_re = re.compile(r"^\s*(?:=>)?\s*(0x[0-9a-fA-F]+)(?:\s+<([^>]+)>)?:\s+(.*)$")
        direct_tgt_re = re.compile(r"^(0x[0-9a-fA-F]+)(?:\s+<([^>]+)>)?$")
        cmt_tgt_re = re.compile(r"#\s*(0x[0-9a-fA-F]+)(?:\s+<([^>]+)>)?")

        current_fname = ""
        for line in lines:
            m = inst_re.match(line)
            if not m:
                continue

            addr = hex(int(m.group(1), 16))
            sym = (m.group(2) or "").strip()
            code = m.group(3).strip()

            if sym:
                fname = sym.split("+", 1)[0]
                current_fname = fname
                if (sym.endswith("+0") or "+" not in sym) and (addr, fname) not in seen_funcs:
                    seen_funcs.add((addr, fname))
                    functions.append((addr, fname))
                    raw_items.append({
                        "type": "func_header",
                        "addr": addr,
                        "name": fname,
                        "text": f"\n; === FUNZIONE: {fname} ({addr}) ===",
                    })

            parts = code.split(None, 1)
            mnem = parts[0].lower() if parts else ""
            ops = parts[1].strip() if len(parts) > 1 else ""

            kind = "seq"
            if mnem in cls.COND_JUMPS:
                kind = "cond"
            elif mnem in cls.UNCOND_JUMPS:
                kind = "uncond"
            elif mnem in cls.CALLS:
                kind = "call"

            tgt_addr, tgt_lbl = None, ""
            if kind != "seq":
                m_d = direct_tgt_re.match(ops)
                if m_d:
                    tgt_addr = hex(int(m_d.group(1), 16))
                    tgt_lbl = m_d.group(2) or ""
                else:
                    m_c = cmt_tgt_re.search(ops)
                    if m_c:
                        tgt_addr = hex(int(m_c.group(1), 16))
                        tgt_lbl = m_c.group(2) or ""

            raw_items.append({
                "type": "instruction",
                "addr": addr,
                "func_name": current_fname,
                "mnemonic": mnem,
                "branch_kind": kind,
                "code": code,
                "target_addr": tgt_addr,
                "target_label": tgt_lbl,
                "next_addr": None,
                "text": f"    {addr:<16} {code}",
            })

        instr_indices = [i for i, it in enumerate(raw_items) if it["type"] == "instruction"]
        for pos, idx in enumerate(instr_indices):
            if pos + 1 < len(instr_indices):
                raw_items[idx]["next_addr"] = raw_items[instr_indices[pos + 1]]["addr"]

        return raw_items, functions

    @classmethod
    def disassemble_static(cls, binary_path: str) -> tuple[list[dict], list[tuple[str, str]]]:
        """Metodo legacy mantenuto per retrocompatibilità: delega a build_static_program."""
        mapper = AddressMapper()
        mapper.load_elf(binary_path)
        prog = cls.build_static_program(binary_path, mapper)

        raw_items: list[dict] = []
        functions: list[tuple[str, str]] = []
        for fn in prog.sorted_functions:
            fhex = hex(fn.start_addr)
            functions.append((fhex, fn.orig_name))
            raw_items.append({
                "type": "func_header",
                "addr": fhex,
                "name": fn.orig_name,
                "section": fn.section,
                "text": f"\n; === FUNZIONE: {fn.orig_name} ({fhex}) [{fn.section}] ===",
            })
            for iaddr in fn.insn_addrs:
                ins = prog.insns_by_addr[iaddr]
                raw_items.append({
                    "type": "instruction",
                    "addr": ins.addr_hex,
                    "func_addr": fn.start_addr,
                    "mnemonic": ins.mnemonic,
                    "branch_kind": ins.branch_kind,
                    "code": ins.code,
                    "raw_bytes": ins.raw_bytes,
                    "size": ins.size,
                    "target_addr": hex(ins.target_addr) if ins.target_addr is not None else None,
                    "target_label": ins.target_label,
                    "next_addr": hex(ins.next_addr) if ins.next_addr is not None else None,
                    "text": f"    {ins.addr_hex:<16} {ins.code}",
                })
        return raw_items, functions
