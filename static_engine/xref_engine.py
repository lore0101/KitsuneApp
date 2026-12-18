from __future__ import annotations

import bisect
from dataclasses import dataclass

from .disassembler import ImportRecord, InsnRecord, StaticProgram, StringRecord


@dataclass(frozen=True, slots=True)
class XrefEntry:
    from_addr: int
    from_func_addr: int
    to_addr: int
    kind: str  # "CALL" | "JMP" | "JCC" | "LEA" | "DATA"


@dataclass(frozen=True, slots=True)
class DataAccessRecord:
    insn_addr: int
    func_addr: int
    target_addr: int | None
    access_kind: str   # "MODIFY" | "WRITE" | "COMPARE" | "READ" | "ADDR"
    badge: str         # "⚡ MODIFICA" | "✏ SCRIVE" | "⚖ CONFRONTA" | "👁 LEGGE" | "🔗 PUNTATORE"
    detail: str        # es. "Incrementa (+1)", "Scrive valore", "Legge valore"


_WRITE_MNEMS = {
    "mov", "movabs", "movb", "movw", "movl", "movq", "movups", "movaps", "movdqa", "movdqu",
    "movss", "movsd", "movnti", "movntdq", "pop",
    "sete", "setne", "setz", "setnz", "setg", "setge", "setl", "setle",
    "seta", "setae", "setb", "setbe", "sets", "setns", "seto", "setno",
}
_MODIFY_MNEMS = {
    "inc", "dec", "add", "sub", "adc", "sbb", "xor", "and", "or", "neg", "not",
    "shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr",
    "xchg", "xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "bts", "btr", "btc",
}
_COMPARE_MNEMS = {"cmp", "test", "bt", "ucomiss", "ucomisd", "comiss", "comisd"}
_PREFIX_MNEMS = {"lock", "rep", "repz", "repnz", "bnd", "notrack"}


def classify_memory_access(ins: InsnRecord, match_substring: str | None = None) -> tuple[str, str, str]:
    """
    Classifica semanticamente come un'istruzione x86-64 (sintassi Intel) tocca una variabile:
    ritorna (access_kind, badge, detail).
    """
    from errors.catalog import get_error_language
    from other_tools.i18n import Translator

    t = Translator(get_error_language()).t

    mnem = ins.mnemonic.lower()
    ops = ins.operands.split("#", 1)[0].strip()

    if mnem in _PREFIX_MNEMS and ops:
        parts = ops.split(None, 1)
        mnem = parts[0].lower()
        ops = parts[1].strip() if len(parts) > 1 else ""

    if mnem == "lea":
        return "ADDR", t("acc_badge_addr"), t("acc_det_lea")

    # Separa primo operando (destinazione in sintassi Intel) e secondo operando (sorgente)
    op_parts = [p.strip() for p in ops.split(",")] if ops else []
    dst_op = op_parts[0] if op_parts else ""

    if match_substring:
        mem_in_dst = match_substring.lower() in dst_op.lower()
    else:
        mem_in_dst = ("[" in dst_op and "]" in dst_op)

    if mnem in _COMPARE_MNEMS:
        lbl = t("acc_det_cmp") if mnem == "cmp" else t("acc_det_test")
        return "COMPARE", t("acc_badge_compare"), lbl

    if mnem in _MODIFY_MNEMS and mem_in_dst:
        if mnem == "inc":
            return "MODIFY", t("acc_badge_modify"), t("acc_det_inc")
        if mnem == "dec":
            return "MODIFY", t("acc_badge_modify"), t("acc_det_dec")
        if mnem == "add":
            return "MODIFY", t("acc_badge_modify"), t("acc_det_add")
        if mnem == "sub":
            return "MODIFY", t("acc_badge_modify"), t("acc_det_sub")
        if mnem == "xor":
            return "MODIFY", t("acc_badge_modify"), t("acc_det_xor")
        if mnem == "xchg":
            return "MODIFY", t("acc_badge_modify"), t("acc_det_xchg")
        return "MODIFY", t("acc_badge_modify"), t("acc_det_mod", mnem=mnem.upper())

    if mnem in _WRITE_MNEMS and mem_in_dst:
        if mnem.startswith("set"):
            return "WRITE", t("acc_badge_write"), t("acc_det_setcc", mnem=mnem.upper())
        return "WRITE", t("acc_badge_write"), t("acc_det_write", mnem=mnem.upper())

    # Se non c'è alcun operando memoria tra parentesi (es. mov edi, 0x404010), sta passando il puntatore
    if "[" not in ops and "]" not in ops and mnem in ("mov", "movabs", "push"):
        return "ADDR", t("acc_badge_addr"), t("acc_det_addr", mnem=mnem.upper())

    return "READ", t("acc_badge_read"), t("acc_det_read", mnem=mnem.upper())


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

    # ------------------------------------------------------------------
    # Analisi Semantica "Chi tocca questa variabile?" (Globali + Stack)
    # ------------------------------------------------------------------
    def find_global_var_accesses(self, static_addr: int, size_bytes: int = 8) -> list[DataAccessRecord]:
        """Trova tutte le istruzioni che leggono, scrivono, modificano o referenziano [static_addr..+size)."""
        if not self._static_prog or not self._sorted_target_addrs:
            return []
        end_a = static_addr + max(1, int(size_bytes)) - 1
        lo = bisect.bisect_left(self._sorted_target_addrs, static_addr)
        hi = bisect.bisect_right(self._sorted_target_addrs, end_a)

        records: list[DataAccessRecord] = []
        seen_insns: set[int] = set()
        for idx in range(lo, hi):
            t_addr = self._sorted_target_addrs[idx]
            for xr in self.xrefs_to.get(t_addr, ()):
                if xr.from_addr in seen_insns:
                    continue
                ins = self._static_prog.insns_by_addr.get(xr.from_addr)
                if ins is None or ins.branch_kind in ("call", "cond", "uncond"):
                    continue
                seen_insns.add(xr.from_addr)
                akind, badge, detail = classify_memory_access(ins)
                records.append(
                    DataAccessRecord(
                        insn_addr=ins.addr,
                        func_addr=ins.func_addr,
                        target_addr=t_addr,
                        access_kind=akind,
                        badge=badge,
                        detail=detail,
                    )
                )
        records.sort(key=lambda r: r.insn_addr)
        return records

    def find_stack_var_accesses(self, func_addr: int, canonical_stack_key: str) -> list[DataAccessRecord]:
        """Trova tutte le istruzioni dentro `func_addr` che toccano la variabile locale (es. 'rbp-0x14')."""
        if not self._static_prog:
            return []
        fn = self._static_prog.functions_by_addr.get(func_addr)
        if fn is None:
            return []

        target_key = canonical_stack_key.strip().lower()
        records: list[DataAccessRecord] = []
        for iaddr in fn.insn_addrs:
            ins = self._static_prog.insns_by_addr.get(iaddr)
            if ins is None or not ins.stack_refs:
                continue
            matched_raw = None
            for raw_tok, canon_k, _base, _off in ins.stack_refs:
                if canon_k.lower() == target_key:
                    matched_raw = raw_tok
                    break
            if matched_raw is None:
                continue
            akind, badge, detail = classify_memory_access(ins, match_substring=matched_raw)
            records.append(
                DataAccessRecord(
                    insn_addr=ins.addr,
                    func_addr=ins.func_addr,
                    target_addr=None,
                    access_kind=akind,
                    badge=badge,
                    detail=detail,
                )
            )
        return records
