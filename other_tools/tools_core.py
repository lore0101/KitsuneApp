"""Helper puri (zero GUI) per Console Python (Mini-IDAPython) e Data Inspector semantico."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import ast
import io
import operator
import os
from pathlib import Path
import re
import struct
import sys
import time
import traceback
from typing import Any, Callable, Dict, List, Optional, Tuple

PYTHON_CONSOLE_SNIPPETS: Dict[str, str] = {
    "Lista Funzioni (Demangled)": (
        "# Elenca le prime 30 funzioni del binario con nome demangled C++\n"
        "if not prog:\n"
        "    print('Nessun binario caricato.')\n"
        "else:\n"
        "    for fn in list(prog.functions_by_addr.values())[:30]:\n"
        "        dm = demangle(fn.orig_name)\n"
        "        print(f'{fn.start_hex:>12}  ({len(fn.insn_addrs):3d} insn)  {dm}')\n"
    ),
    "Top 20 Stringhe + XREFs": (
        "# Mostra le prime 20 stringhe con il numero di riferimenti statici\n"
        "if not prog:\n"
        "    print('Nessun binario caricato.')\n"
        "else:\n"
        "    for s in prog.strings_list[:20]:\n"
        "        refs = xrefs.get_xrefs_to(s.vaddr) if (xrefs and s.vaddr is not None) else []\n"
        "        print(f'{s.addr_hex}  [xrefs={len(refs):2d}]  {s.value[:60]!r}')\n"
    ),
    "Statistiche CFG Corrente": (
        "# Analizza i Basic Block e gli archi della funzione selezionata\n"
        "if not cfg:\n"
        "    print('Nessun CFG attivo. Apri una funzione prima.')\n"
        "else:\n"
        "    print(f'Funzione: {demangle(cfg.func_name)} | Blocchi: {len(cfg.blocks)} | Archi: {len(cfg.edges)}')\n"
        "    for blk in list(cfg.blocks.values())[:15]:\n"
        "        print(f'  BB 0x{blk.start_addr:x} -> 0x{blk.end_addr:x} ({len(blk.insn_addrs)} insn)')\n"
    ),
    "Cerca Pattern AOB (es. 55 48 89 e5)": (
        "# Cerca un pattern di byte con wildcard (??) nel binario caricato\n"
        "if not mapper:\n"
        "    print('Nessun binario caricato.')\n"
        "else:\n"
        "    hits = hex_eng.search_bytes(mapper, db, '55 48 89 e5', mode='hex', max_hits=20)\n"
        "    print(f'Trovati {len(hits)} prologhi x86-64 (push rbp; mov rbp, rsp):')\n"
        "    for addr, sec, preview in hits:\n"
        "        print(f'  0x{addr:x}  [{sec}]  {preview}')\n"
    ),
    "Lista Struct Definite": (
        "# Stampa tutte le struct personalizzate salvate in Kitsune\n"
        "for st in structs.list_structs():\n"
        "    print(f'struct {st.name} (size={st.total_size} bytes):')\n"
        "    for f in st.fields:\n"
        "        print(f'  +0x{f.offset:02x}  {f.ftype:<8} {f.name}')\n"
    ),
}


def execute_kitsune_script(
    code: str,
    namespace: Dict[str, Any],
    timeout_sec: float = 5.0,
) -> Tuple[bool, str]:
    """Esegue uno snippet Python nel namespace Kitsune con timeout di sicurezza (evita freeze GUI su loop infiniti)."""
    buf = io.StringIO()
    ok = True
    deadline = time.monotonic() + max(0.1, float(timeout_sec))
    prev_trace = sys.gettrace()

    def _deadline_trace(frame, event, arg):
        if time.monotonic() > deadline:
            raise TimeoutError(f"Timeout script superato ({timeout_sec:.1f}s) — possibile ciclo infinito.")
        return _deadline_trace

    try:
        with redirect_stdout(buf), redirect_stderr(buf):
            compiled = compile(code, "<kitsune-console>", "exec")
            sys.settrace(_deadline_trace)
            try:
                exec(compiled, namespace, namespace)
            finally:
                sys.settrace(prev_trace)
    except Exception:
        ok = False
        buf.write(traceback.format_exc())
    output = buf.getvalue()
    if not output.strip():
        output = "(eseguito senza output)\n" if ok else "(errore senza messaggio)\n"
    return ok, output


def build_data_inspector_report(
    raw_bytes: bytes,
    static_addr: int,
    runtime_addr: int,
    name: str,
    orig_name: str,
    section: str,
    kind: str,
    size: int,
    is_func_ptr: bool,
    accesses: List[Any],
    prog=None,
    project_db=None,
    source_label: str = "OFFLINE (ELF/PE)",
    tr=None,
) -> Dict[str, Any]:
    """Costruisce il report completo su una variabile globale/dato (decodifica multi-tipo + cosa fa / non fa)."""
    from other_tools.i18n import Translator

    t = tr.t if tr is not None else Translator("it").t

    decoded: List[Tuple[str, str, str]] = []
    if not raw_bytes:
        decoded.append(("Raw", t("di_unmapped"), t("di_start_gdb_hint")))
    else:
        hex_line = " ".join(f"{b:02x}" for b in raw_bytes[:16])
        decoded.append(("Raw Hex (16B)", hex_line, t("di_bytes_read", n=len(raw_bytes))))
        if len(raw_bytes) >= 1:
            u8 = raw_bytes[0]
            i8 = struct.unpack_from("<b", raw_bytes, 0)[0]
            ch = chr(u8) if 32 <= u8 <= 126 else "."
            decoded.append(("int8 / uint8", f"{i8} / {u8} (0x{u8:02x})", f"ASCII: '{ch}'"))
        if len(raw_bytes) >= 2:
            i16, u16 = struct.unpack_from("<h", raw_bytes, 0)[0], struct.unpack_from("<H", raw_bytes, 0)[0]
            decoded.append(("int16 / uint16", f"{i16} / {u16}", f"0x{u16:04x}"))
        if len(raw_bytes) >= 4:
            i32, u32 = struct.unpack_from("<i", raw_bytes, 0)[0], struct.unpack_from("<I", raw_bytes, 0)[0]
            f32 = struct.unpack_from("<f", raw_bytes, 0)[0]
            decoded.append(("int32 / uint32", f"{i32} / {u32}", f"0x{u32:08x}"))
            decoded.append(("float (f32)", f"{f32:.6g}", "IEEE-754 32-bit"))
        if len(raw_bytes) >= 8:
            i64, u64 = struct.unpack_from("<q", raw_bytes, 0)[0], struct.unpack_from("<Q", raw_bytes, 0)[0]
            f64 = struct.unpack_from("<d", raw_bytes, 0)[0]
            decoded.append(("int64 / uint64", f"{i64} / {u64}", f"0x{u64:016x}"))
            decoded.append(("double (f64)", f"{f64:.8g}", "IEEE-754 64-bit"))

            def _resolve_ptr(val: int) -> Tuple[bool, str, str]:
                if val == 0:
                    return False, "null", t("di_ptr_null")
                if prog is not None:
                    if val in prog.functions_by_addr:
                        fn = prog.functions_by_addr[val]
                        fn_disp = project_db.display_func_name(fn.orig_name, fn.start_addr) if project_db else fn.orig_name
                        return True, "func", t("di_ptr_func", name=fn_disp)
                    if val in prog.strings_by_vaddr:
                        s_val = prog.strings_by_vaddr[val].value[:50]
                        return True, "str", t("di_ptr_str", val=s_val)
                    if val in prog.data_symbols_by_addr:
                        ds2 = prog.data_symbols_by_addr[val]
                        d_disp = project_db.display_data_name(ds2.orig_name, ds2.addr) if project_db else ds2.orig_name
                        return True, "data", t("di_ptr_data", name=d_disp)
                if 0x10000 <= val <= 0x00007FFFFFFFFFFF:
                    if (runtime_addr and abs(val - runtime_addr) < 0x4000000) or (
                        static_addr and abs(val - static_addr) < 0x4000000
                    ):
                        return True, "near", t("di_ptr_near")
                return False, "scalar", t("di_ptr_scalar")

            is_p0, _k0, ptr0_note = _resolve_ptr(u64)
            decoded.append(("Pointer (64-bit)", f"0x{u64:x}", ptr0_note))

            found_ptrs: List[Tuple[int, int, str, str]] = []
            if is_p0:
                found_ptrs.append((0, u64, _k0, ptr0_note))
            for off in range(8, len(raw_bytes) - 7, 8):
                qv = struct.unpack_from("<Q", raw_bytes, off)[0]
                ok_p, pk, pnote = _resolve_ptr(qv)
                if ok_p:
                    found_ptrs.append((off, qv, pk, pnote))
                    decoded.append((f"Pointer (+0x{off:02x})", f"0x{qv:x}", pnote))

            ptr_kinds = [pk for _, _, pk, _ in found_ptrs]
            nul_pos = raw_bytes.find(b"\x00")
            s_pref = raw_bytes[:nul_pos] if nul_pos != -1 else raw_bytes[:32]
            is_ascii_str = len(s_pref) >= 4 and all(32 <= b <= 126 for b in s_pref)

            sec_low = (section or "").lower()
            if kind == "GOT" or sec_low.startswith((".got", ".idata")):
                struct_guess = t("di_guess_got", sec=section or "GOT")
            elif len(found_ptrs) >= 3 and all(pk == "func" for pk in ptr_kinds[:3]):
                struct_guess = t("di_guess_vtable", n=len(found_ptrs))
            elif len(found_ptrs) >= 3 and all(pk == "str" for pk in ptr_kinds[:3]):
                struct_guess = t("di_guess_strarr", n=len(found_ptrs))
            elif len(found_ptrs) >= 2 and any(pk in ("data", "near") for pk in ptr_kinds):
                offs_s = ", ".join(f"+0x{o:02x}" for o, _, _, _ in found_ptrs[:4])
                struct_guess = t("di_guess_node", n=len(found_ptrs), offs=offs_s)
            elif len(found_ptrs) == 1:
                o0, _, _, n0 = found_ptrs[0]
                struct_guess = t("di_guess_ptr", off=o0, note=n0)
            elif is_ascii_str:
                struct_guess = t("di_guess_ascii", val=s_pref.decode("ascii", errors="replace")[:32])
            else:
                uniq = len(set(raw_bytes[:32]))
                if len(raw_bytes) >= 16 and uniq >= 14:
                    struct_guess = t("di_guess_hash", n=uniq)
                else:
                    struct_guess = t("di_guess_scalar")
            decoded.insert(0, (t("di_struct_lbl"), struct_guess, t("di_struct_hint")))

        nul = raw_bytes.find(b"\x00")
        s_slice = raw_bytes[:nul] if nul != -1 else raw_bytes
        printable = "".join(chr(b) if 32 <= b <= 126 else "." for b in s_slice[:32])
        decoded.append((t("di_ascii_lbl"), f'"{printable}"', t("di_bytes_until_nul", n=len(s_slice))))

    counts = {"READ": 0, "WRITE": 0, "MODIFY": 0, "COMPARE": 0, "ADDR": 0}
    funcs_touching: List[str] = []
    access_rows: List[Tuple[str, str, str, str, str]] = []
    for rec in accesses:
        k = getattr(rec, "access_kind", "READ")
        counts[k] = counts.get(k, 0) + 1
        fn_addr = getattr(rec, "func_addr", None)
        fn_obj = prog.functions_by_addr.get(fn_addr) if (prog is not None and fn_addr is not None) else None
        fn_name = fn_obj.orig_name if fn_obj is not None else (hex(fn_addr) if fn_addr is not None else "?")
        if project_db is not None and fn_addr is not None:
            fn_name = project_db.display_func_name(fn_name, fn_addr)
        if fn_name not in funcs_touching:
            funcs_touching.append(fn_name)
        ins_obj = prog.insns_by_addr.get(rec.insn_addr) if prog is not None else None
        insn_txt = ins_obj.code if ins_obj is not None else ""
        access_rows.append((
            getattr(rec, "badge", k),
            fn_name,
            hex(rec.insn_addr),
            insn_txt,
            getattr(rec, "detail", ""),
        ))

    does_lines: List[str] = []
    does_not_lines: List[str] = []

    if is_func_ptr:
        does_lines.append(t("di_does_fptr"))
    else:
        does_not_lines.append(t("di_not_fptr"))

    if counts["WRITE"] or counts["MODIFY"]:
        does_lines.append(t("di_does_write", tot=counts["WRITE"] + counts["MODIFY"], w=counts["WRITE"], m=counts["MODIFY"]))
    else:
        does_not_lines.append(t("di_not_write"))

    if counts["READ"]:
        does_lines.append(t("di_does_read", n=counts["READ"]))
    else:
        does_not_lines.append(t("di_not_read"))

    if counts["COMPARE"]:
        does_lines.append(t("di_does_cmp", n=counts["COMPARE"]))
    else:
        does_not_lines.append(t("di_not_cmp"))

    if counts["ADDR"]:
        does_lines.append(t("di_does_addr", n=counts["ADDR"]))

    if funcs_touching:
        fn_list = ", ".join(funcs_touching[:8]) + ("…" if len(funcs_touching) > 8 else "")
        does_lines.append(t("di_does_funcs", n=len(funcs_touching), funcs=fn_list))
    else:
        does_not_lines.append(t("di_not_refs"))

    return {
        "name": name,
        "orig_name": orig_name,
        "static_addr": static_addr,
        "runtime_addr": runtime_addr,
        "section": section,
        "kind": kind,
        "size": size,
        "is_func_ptr": is_func_ptr,
        "source_label": source_label,
        "decoded": decoded,
        "does": does_lines,
        "does_not": does_not_lines,
        "access_rows": access_rows,
    }


# =============================================================================
# VALUTATORE SICURO ESPRESSIONI REVERSE ENGINEERING (AST, anti-DoS)
# =============================================================================

_MAX_RE_EXPR_LEN = 512
_MAX_RE_AST_NODES = 64
_MAX_RE_BIT_LENGTH = 4096


def _rol32(val: int, n: int) -> int:
    n &= 31
    v = val & 0xFFFFFFFF
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _ror32(val: int, n: int) -> int:
    n &= 31
    v = val & 0xFFFFFFFF
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF


def _rol64(val: int, n: int) -> int:
    n &= 63
    v = val & 0xFFFFFFFFFFFFFFFF
    return ((v << n) | (v >> (64 - n))) & 0xFFFFFFFFFFFFFFFF


def _ror64(val: int, n: int) -> int:
    n &= 63
    v = val & 0xFFFFFFFFFFFFFFFF
    return ((v >> n) | (v << (64 - n))) & 0xFFFFFFFFFFFFFFFF


def _bswap16(v: int) -> int:
    return int.from_bytes((v & 0xFFFF).to_bytes(2, "big"), "little")


def _bswap32(v: int) -> int:
    return int.from_bytes((v & 0xFFFFFFFF).to_bytes(4, "big"), "little")


def _bswap64(v: int) -> int:
    return int.from_bytes((v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big"), "little")


def _i32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def _i64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - 0x10000000000000000 if v >= 0x8000000000000000 else v


_SAFE_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Div: operator.floordiv,
    ast.Mod: operator.mod,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.Pow: operator.pow,
}

_SAFE_UNOPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Invert: operator.invert,
}

_SAFE_FUNCS: Dict[str, Callable[..., Any]] = {
    "rol32": _rol32,
    "ror32": _ror32,
    "rol64": _rol64,
    "ror64": _ror64,
    "bswap16": _bswap16,
    "bswap32": _bswap32,
    "bswap64": _bswap64,
    "u32": lambda x: int(x) & 0xFFFFFFFF,
    "u64": lambda x: int(x) & 0xFFFFFFFFFFFFFFFF,
    "i32": _i32,
    "i64": _i64,
    "abs": abs,
    "ord": ord,
    "len": len,
}


def safe_eval_re_expression(expr: str, regs: Optional[Dict[str, Any]] = None) -> int:
    """Valuta in modo sicuro un'espressione aritmetica/bitwise RE con limiti anti-DoS."""
    raw = (expr or "").strip()
    if not raw:
        raise ValueError("Espressione vuota")
    if len(raw) > _MAX_RE_EXPR_LEN:
        raise ValueError(f"Espressione troppo lunga (max {_MAX_RE_EXPR_LEN} caratteri)")

    cleaned = re.sub(r"\$([a-zA-Z_][a-zA-Z0-9_]*)", r"\1", raw)
    reg_env: Dict[str, int] = {}
    if regs:
        for k, v in regs.items():
            try:
                reg_env[k.lower().lstrip("$")] = int(v, 16) if isinstance(v, str) else int(v)
            except (ValueError, TypeError):
                pass

    tree = ast.parse(cleaned, mode="eval")
    if sum(1 for _ in ast.walk(tree)) > _MAX_RE_AST_NODES:
        raise ValueError(f"Espressione troppo complessa (max {_MAX_RE_AST_NODES} nodi AST)")

    def _check_int_bounds(val: int) -> int:
        if val.bit_length() > _MAX_RE_BIT_LENGTH:
            raise ValueError(f"Valore intero oltre il limite di sicurezza ({_MAX_RE_BIT_LENGTH} bit)")
        return val

    def _eval(node: ast.AST) -> Any:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                raise ValueError(f"Costante non supportata: {node.value!r}")
            if isinstance(node.value, int):
                return _check_int_bounds(node.value)
            if isinstance(node.value, str):
                if len(node.value) > 64:
                    raise ValueError("Costante stringa troppo lunga")
                return node.value
            raise ValueError(f"Costante non supportata: {node.value!r}")
        if isinstance(node, ast.Name):
            key = node.id.lower()
            if key in reg_env:
                return _check_int_bounds(reg_env[key])
            raise ValueError(f"Simbolo/registro sconosciuto: {node.id}")
        if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BINOPS:
            lv, rv = int(_eval(node.left)), int(_eval(node.right))
            op = node.op
            if isinstance(op, ast.LShift):
                if rv < 0 or rv > 256:
                    raise ValueError("Shift sinistro fuori intervallo (0..256)")
                if lv != 0 and lv.bit_length() + rv > _MAX_RE_BIT_LENGTH:
                    raise ValueError("Risultato shift troppo grande")
            elif isinstance(op, ast.RShift):
                if rv < 0 or rv > _MAX_RE_BIT_LENGTH:
                    raise ValueError("Shift destro fuori intervallo")
            elif isinstance(op, ast.Pow):
                if rv < 0 or rv > 128:
                    raise ValueError("Esponente fuori intervallo (0..128)")
                if abs(lv) > 1 and lv.bit_length() * rv > _MAX_RE_BIT_LENGTH:
                    raise ValueError("Potenza oltre il limite di sicurezza")
            elif isinstance(op, ast.Mult):
                if lv != 0 and rv != 0 and lv.bit_length() + rv.bit_length() > _MAX_RE_BIT_LENGTH:
                    raise ValueError("Moltiplicazione oltre il limite di sicurezza")
            elif isinstance(op, (ast.FloorDiv, ast.Div, ast.Mod)) and rv == 0:
                raise ValueError("Divisione per zero")
            try:
                out = _SAFE_BINOPS[type(op)](lv, rv)
            except (ZeroDivisionError, OverflowError) as exc:
                raise ValueError(f"Errore aritmetico: {exc}") from exc
            return _check_int_bounds(int(out))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_UNOPS:
            return _check_int_bounds(int(_SAFE_UNOPS[type(node.op)](int(_eval(node.operand)))))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.keywords:
                raise ValueError("Argomenti keyword non supportati")
            fn = _SAFE_FUNCS.get(node.func.id.lower())
            if fn is None:
                raise ValueError(f"Funzione non consentita: {node.func.id}")
            args = [_eval(a) for a in node.args]
            res_fn = fn(*args)
            return _check_int_bounds(res_fn) if isinstance(res_fn, int) else res_fn
        raise ValueError("Costrutto non supportato nell'espressione")

    res = _eval(tree)
    if isinstance(res, str):
        if len(res) == 1:
            return ord(res)
        return int.from_bytes(res.encode("latin-1", errors="replace")[:8], "little")
    return _check_int_bounds(int(res))


# =============================================================================
# PARSER VMMAP GDB & RILEVAMENTO PIE BASE (ZERO DIPENDENZE GUI)
# =============================================================================

def parse_vmmap_line(ln: str) -> Optional[Tuple[str, str, str, str, str, str]]:
    """Parsa una riga di `info proc mappings` (sia 5 colonne sia 6 colonne GDB >= 11).

    Ritorna `(start, end, size, offset, perms, obj)` oppure `None` se non è una riga valida.
    """
    parts = ln.split(None, 5)
    if len(parts) < 4 or not parts[0].startswith("0x") or not parts[1].startswith("0x"):
        return None
    start_s, end_s, size_s, off_s = parts[0], parts[1], parts[2], parts[3]
    perms = ""
    obj = ""
    if len(parts) >= 6:
        perms, obj = parts[4], parts[5].strip()
    elif len(parts) == 5:
        if re.fullmatch(r"[rwxsp-]+", parts[4]):
            perms = parts[4]
        else:
            obj = parts[4].strip()
    return start_s, end_s, size_s, off_s, perms, obj


def extract_pie_base_from_vmmap(lines: List[str], binary_path: str = "", binary_name: str = "") -> Optional[int]:
    """Estrae l'indirizzo base di caricamento del binario dall'output `info proc mappings` di GDB."""
    target_real = os.path.realpath(binary_path) if binary_path else ""
    target_name = binary_name or (Path(binary_path).name if binary_path else "")
    if not target_real and not target_name:
        return None
    best_zero_off: Optional[int] = None
    best_any: Optional[int] = None
    for ln in lines:
        parsed = parse_vmmap_line(ln)
        if not parsed:
            continue
        start_s, _end_s, _size_s, off_s, _perms, obj = parsed
        if not obj or obj.startswith("["):
            continue
        obj_match = False
        if target_real and obj == target_real:
            obj_match = True
        elif target_real:
            try:
                if os.path.realpath(obj) == target_real:
                    obj_match = True
            except OSError:
                pass
        if not obj_match and target_name and Path(obj).name == target_name:
            obj_match = True
        if not obj_match:
            continue
        try:
            start_addr = int(start_s, 16)
            off_val = int(off_s, 16)
        except ValueError:
            continue
        if off_val == 0:
            if best_zero_off is None or start_addr < best_zero_off:
                best_zero_off = start_addr
        if best_any is None or start_addr < best_any:
            best_any = start_addr
    return best_zero_off if best_zero_off is not None else best_any
