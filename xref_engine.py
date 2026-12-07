from __future__ import annotations

import bisect
from dataclasses import dataclass

from static_engine import ImportRecord, StaticProgram, StringRecord


@dataclass(frozen=True, slots=True)
class XrefEntry:
    from_addr: int
    from_func_addr: int
    to_addr: int
    kind: str  # "CALL" | "JMP" | "JCC" | "LEA" | "DATA"


class XrefEngine:
    """
    Motore Cross-References (XREFs) statico O(1) per codice (call/jmp/jcc),
    dati RIP-relative ([rip +/- disp]), puntatori immediati, stringhe (.rodata)
    e funzioni importate (PLT/GOT, incluso codice compilato con -fno-plt).
    """

    def __init__(self) -> None:
        self.xrefs_to: dict[int, list[XrefEntry]] = {}
        self.xrefs_from: dict[int, list[XrefEntry]] = {}
        self._sorted_target_addrs: list[int] = []
        self._static_prog: StaticProgram | None = None
        self._string_cache: dict[int, list[XrefEntry]] = {}
        self._import_cache: dict[str, list[XrefEntry]] = {}

    def clear(self) -> None:
        self.xrefs_to.clear()
        self.xrefs_from.clear()
        self._sorted_target_addrs.clear()
        self._string_cache.clear()
        self._import_cache.clear()
        self._static_prog = None

    def build(self, prog: StaticProgram) -> None:
        self.clear()
        self._static_prog = prog

        for addr in prog.sorted_addrs:
            ins = prog.insns_by_addr[addr]
            seen_targets: set[tuple[int, str]] = set()

            # 1. Code XREFs: target diretti di call / jmp / jcc
            if ins.target_addr is not None and ins.target_addr != ins.addr:
                if ins.branch_kind == "call":
                    kind = "CALL"
                elif ins.branch_kind == "uncond":
                    kind = "JMP"
                elif ins.branch_kind == "cond":
                    kind = "JCC"
                else:
                    kind = "DATA"
                seen_targets.add((ins.target_addr, kind))

            # 2. RIP-relative XREFs: [rip +/- 0x...] (stringhe, globali, GOT call/jmp)
            if ins.rip_rel_addr is not None and ins.rip_rel_addr != ins.addr:
                if ins.branch_kind == "call":
                    r_kind = "CALL"
                elif ins.branch_kind == "uncond":
                    r_kind = "JMP"
                elif ins.mnemonic == "lea":
                    r_kind = "LEA"
                else:
                    r_kind = "DATA"
                if not any(t == ins.rip_rel_addr for t, _ in seen_targets):
                    seen_targets.add((ins.rip_rel_addr, r_kind))

            # 3. Immediate / Absolute Data XREFs (es. mov edi, 0x402010 su No-PIE)
            for imm_a in ins.imm_addrs:
                if imm_a != ins.addr and not any(t == imm_a for t, _ in seen_targets):
                    i_kind = "LEA" if ins.mnemonic == "lea" else "DATA"
                    seen_targets.add((imm_a, i_kind))

            for tgt_addr, x_kind in seen_targets:
                entry = XrefEntry(
                    from_addr=ins.addr,
                    from_func_addr=ins.func_addr,
                    to_addr=tgt_addr,
                    kind=x_kind,
                )
                self.xrefs_to.setdefault(tgt_addr, []).append(entry)
                self.xrefs_from.setdefault(ins.addr, []).append(entry)

        self._sorted_target_addrs = sorted(self.xrefs_to.keys())

        # Pre-calcola in background gli XREFs di tutte le stringhe e gli import per filtro UI istantaneo O(1)
        for srec in prog.strings_list:
            if srec.vaddr is not None:
                self._string_cache[srec.file_offset] = self._compute_string_xrefs(srec)
        for irec in prog.imports:
            self._import_cache[irec.name] = self._compute_import_xrefs(irec)

    def get_xrefs_to(self, static_addr: int) -> list[XrefEntry]:
        """Restituisce tutti i riferimenti a static_addr (unificando stub PLT e slot GOT se applicabile)."""
        direct = list(self.xrefs_to.get(static_addr, ()))
        if not self._static_prog:
            return direct

        # Se static_addr è uno stub PLT o uno slot GOT di un import, unifica tutti i chiamanti reali
        imp = self._static_prog.imports_by_plt.get(static_addr) or self._static_prog.imports_by_got.get(static_addr)
        if imp is not None:
            return self.get_import_xrefs(imp)
        return direct

    def count_xrefs_to(self, static_addr: int) -> int:
        return len(self.get_xrefs_to(static_addr))

    def get_string_xrefs(self, srec: StringRecord) -> list[XrefEntry]:
        cached = self._string_cache.get(srec.file_offset)
        if cached is not None:
            return cached
        return self._compute_string_xrefs(srec)

    def _compute_string_xrefs(self, srec: StringRecord) -> list[XrefEntry]:
        """
        Trova tutti gli XREFs a una stringa in .rodata/.data, inclusi riferimenti a
        sotto-stringhe interne (tail-merging del linker C: str_vaddr <= ref <= str_vaddr + len).
        """
        if srec.vaddr is None or not self._sorted_target_addrs:
            return []
        start_v = srec.vaddr
        # Lunghezza in byte UTF-8 + terminatore null
        end_v = start_v + max(1, len(srec.value.encode("utf-8", errors="replace")))

        lo = bisect.bisect_left(self._sorted_target_addrs, start_v)
        hi = bisect.bisect_right(self._sorted_target_addrs, end_v)
        if lo >= hi:
            return []

        out: list[XrefEntry] = []
        seen_from: set[int] = set()
        for idx in range(lo, hi):
            t_addr = self._sorted_target_addrs[idx]
            for xr in self.xrefs_to.get(t_addr, ()):
                if xr.from_addr not in seen_from:
                    seen_from.add(xr.from_addr)
                    out.append(xr)
        return out

    def get_import_xrefs(self, irec: ImportRecord) -> list[XrefEntry]:
        cached = self._import_cache.get(irec.name)
        if cached is not None:
            return cached
        return self._compute_import_xrefs(irec)

    def _compute_import_xrefs(self, irec: ImportRecord) -> list[XrefEntry]:
        """
        Restituisce tutti i punti nel codice che invocano o referenziano una funzione importata
        (sia tramite stub .plt/.plt.sec sia direttamente tramite slot .got), escludendo
        il salto interno dello stub PLT stesso verso il proprio GOT.
        """
        out: list[XrefEntry] = []
        seen_from: set[int] = set()

        if irec.plt_addr is not None:
            for xr in self.xrefs_to.get(irec.plt_addr, ()):
                if xr.from_addr not in seen_from:
                    seen_from.add(xr.from_addr)
                    out.append(xr)

        if irec.got_addr is not None:
            for xr in self.xrefs_to.get(irec.got_addr, ()):
                # Esclude lo stub PLT stesso (che fa jmp QWORD PTR [rip+...] sul proprio GOT)
                if irec.plt_addr is not None and xr.from_func_addr == irec.plt_addr:
                    continue
                if xr.from_addr not in seen_from:
                    seen_from.add(xr.from_addr)
                    out.append(xr)

        return out
