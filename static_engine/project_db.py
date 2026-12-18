from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
try:
    import tkinter as tk
    from tkinter import ttk
except ImportError:
    tk = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]

_TkToplevel = tk.Toplevel if tk is not None else object

from .addr_mapper import AddressMapper
from .disassembler import InsnRecord, StaticProgram


@dataclass
class PatchEntry:
    static_addr: int
    patch_hex: str
    orig_hex: str
    label: str
    is_pie_rel: bool = False
    enabled: bool = True

    @property
    def addr_hex(self) -> str:
        return hex(self.static_addr)

    @property
    def patch_bytes(self) -> bytes:
        return bytes.fromhex(self.patch_hex)

    @property
    def orig_bytes(self) -> bytes:
        return bytes.fromhex(self.orig_hex) if self.orig_hex else b""

    @property
    def size(self) -> int:
        return len(self.patch_hex) // 2

    def to_dict(self) -> dict:
        return {
            "addr": hex(self.static_addr),
            "patch_hex": self.patch_hex,
            "orig_hex": self.orig_hex,
            "label": self.label,
            "is_pie_rel": self.is_pie_rel,
            "enabled": self.enabled,
        }

    def to_legacy_row(self) -> list:
        return [hex(self.static_addr), self.patch_hex, self.label, self.is_pie_rel]


@dataclass
class WatchpointEntry:
    expr: str
    static_addr: int | None = None
    mode: str = "write"  # "write" | "read" | "access"
    size: int = 8        # 1 | 2 | 4 | 8
    enabled: bool = True
    note: str = ""

    def gdb_cmd_verb(self) -> str:
        return {"write": "watch", "read": "rwatch", "access": "awatch"}.get(self.mode, "watch")

    def c_type_for_size(self) -> str:
        return {1: "unsigned char", 2: "unsigned short", 4: "unsigned int", 8: "unsigned long"}.get(
            int(self.size), "unsigned long"
        )

    def to_gdb_command(self, mapper: AddressMapper | None = None) -> str:
        verb = self.gdb_cmd_verb()
        if self.static_addr is not None:
            rt_addr = mapper.static_to_runtime(self.static_addr) if mapper is not None else self.static_addr
            ctype = self.c_type_for_size()
            return f"{verb} *({ctype} *){hex(rt_addr)}"
        clean = re.sub(r"[\r\n;\x00]", "", self.expr).strip()
        if not clean:
            return ""
        # Gestisce sia "0x7ffff7ffe3c8" sia "*0x7ffff7ffe3c8" e "0x401000 + 4" con parentesi di precedenza C!
        no_star = clean.lstrip("*").strip()
        if not no_star:
            return ""
        if no_star.startswith("0x") or no_star.startswith("0X"):
            ctype = self.c_type_for_size()
            if any(ch in no_star for ch in (" ", "+", "-", "*", "/")):
                return f"{verb} *({ctype} *)({no_star})"
            return f"{verb} *({ctype} *){no_star}"
        return f"{verb} {clean}"

    def to_dict(self) -> dict:
        return {
            "expr": self.expr,
            "static_addr": hex(self.static_addr) if self.static_addr is not None else None,
            "mode": self.mode,
            "size": int(self.size),
            "enabled": bool(self.enabled),
            "note": self.note,
        }


class ProjectDB:
    """
    Database persistente per singolo binario ELF (PIE/ASLR-aware, basato su offset statici).
    Unifica e sostituisce SymbolManager + patches_*.json mantenendo piena retrocompatibilità.
    """

    _STACK_PAT = re.compile(r"\[(rbp|rsp|ebp|esp)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", re.IGNORECASE)
    _GDB_LINE_ADDR_RE = re.compile(r"(0x[0-9a-fA-F]+)")

    def __init__(self, conf_dir: Path, mapper: AddressMapper) -> None:
        self.conf_dir = Path(conf_dir)
        self.mapper = mapper
        self.static_prog: StaticProgram | None = None
        self.binary_name: str = ""

        # Indirizzi salvati come interi statici (offset relativi su PIE, vaddr su No-PIE)
        self.func_names_by_addr: dict[int, str] = {}        # func_static_addr -> new_name
        self.func_renames: dict[str, str] = {}              # orig_func_name -> new_name (compat Ghidra/GDB)
        self.labels_by_addr: dict[int, str] = {}            # target/global static_addr -> label_name
        self.stack_vars: dict[int, dict[str, str]] = {}     # func_static_addr -> {"rbp-0x14": "user_input"}
        self.comments_by_addr: dict[int, str] = {}          # insn_static_addr -> commento
        self.bookmarks: dict[int, str] = {}                 # static_addr -> nota segnalibro
        self.var_renames: dict[str, str] = {}               # variabili C Ghidra
        self.asm_aliases: dict[str, str] = {}               # legacy global operand aliases
        self.breakpoints_static: set[int] = set()           # breakpoint statici persistenti/pendenti
        self.watchpoints: list[WatchpointEntry] = []        # watchpoint hardware/software persistenti
        self.patches: list[PatchEntry] = []                 # patch ordinate
        self._patch_undo_stack: list[list[dict]] = []
        self._patch_redo_stack: list[list[dict]] = []
        self._func_tag_re: re.Pattern | None = None
        self._func_hdr_re: re.Pattern | None = None

    def bind_context(self, mapper: AddressMapper, static_prog: StaticProgram | None) -> None:
        self.mapper = mapper
        self.static_prog = static_prog
        self._sync_func_maps()
        self._backfill_patch_orig_bytes()

    def _safe_name(self) -> str:
        clean = re.sub(r"[^a-zA-Z0-9._-]", "_", self.binary_name or "")
        return clean.replace("..", "_").strip(".") or "unnamed"

    def _project_file(self) -> Path | None:
        if not self.binary_name:
            return None
        return self.conf_dir / f"project_{self._safe_name()}.json"

    def _legacy_symbols_file(self) -> Path | None:
        if not self.binary_name:
            return None
        return self.conf_dir / f"symbols_{self._safe_name()}.json"

    def _legacy_patches_file(self) -> Path | None:
        if not self.binary_name:
            return None
        return self.conf_dir / f"patches_{self._safe_name()}.json"

    def clear(self) -> None:
        self.func_names_by_addr.clear()
        self.func_renames.clear()
        self.labels_by_addr.clear()
        self.stack_vars.clear()
        self.comments_by_addr.clear()
        self.bookmarks.clear()
        self.var_renames.clear()
        self.asm_aliases.clear()
        self.breakpoints_static.clear()
        self.watchpoints.clear()
        self.patches.clear()
        self._patch_undo_stack.clear()
        self._patch_redo_stack.clear()
        self._func_tag_re = None
        self._func_hdr_re = None

    def _rebuild_func_regex(self) -> None:
        valid = {k: v for k, v in self.func_renames.items() if k and v}
        if not valid:
            self._func_tag_re = None
            self._func_hdr_re = None
            return
        ordered = sorted(valid.keys(), key=len, reverse=True)
        alt = "|".join(re.escape(k) for k in ordered)
        self._func_tag_re = re.compile(rf"<({alt})(?=[+>@])")
        self._func_hdr_re = re.compile(rf"; === FUNZIONE: ({alt}) \(")

    def load_for_binary(
        self,
        binary_name: str,
        mapper: AddressMapper | None = None,
        static_prog: StaticProgram | None = None,
    ) -> None:
        self.binary_name = binary_name
        if mapper is not None:
            self.mapper = mapper
        if static_prog is not None:
            self.static_prog = static_prog
        self.clear()

        proj_fp = self._project_file()
        loaded_project = False
        if proj_fp and proj_fp.is_file():
            try:
                data = json.loads(proj_fp.read_text(encoding="utf-8"))
                self._load_from_project_dict(data)
                loaded_project = True
            except json.JSONDecodeError:
                try:
                    shutil.copy2(proj_fp, proj_fp.with_suffix(".json.corrupt.bak"))
                except OSError:
                    pass
                loaded_project = False
            except Exception:
                loaded_project = False

        # Migrazione trasparente da symbols_<bin>.json se non presente in project_<bin>.json
        sym_fp = self._legacy_symbols_file()
        if not loaded_project and sym_fp and sym_fp.is_file():
            try:
                sdata = json.loads(sym_fp.read_text(encoding="utf-8"))
                self.func_renames.update(sdata.get("func_renames", {}))
                self.var_renames.update(sdata.get("var_renames", {}))
                self.asm_aliases.update(sdata.get("asm_aliases", {}))
            except Exception:
                pass

        # Migrazione / caricamento retrocompatibile da patches_<bin>.json
        pat_fp = self._legacy_patches_file()
        if (not loaded_project or not self.patches) and pat_fp and pat_fp.is_file():
            try:
                pdata = json.loads(pat_fp.read_text(encoding="utf-8"))
                if isinstance(pdata, list):
                    self._import_legacy_patches_list(pdata)
            except Exception:
                pass

        self._sync_func_maps()
        self._backfill_patch_orig_bytes()
        if not loaded_project and (self.func_renames or self.var_renames or self.asm_aliases or self.patches):
            self.save()

    def _load_from_project_dict(self, data: dict) -> None:
        for k, v in data.get("functions_by_offset", {}).items():
            try:
                self.func_names_by_addr[int(k, 16)] = str(v)
            except ValueError:
                pass
        self.func_renames.update(data.get("func_renames", {}))

        for k, v in data.get("labels", {}).items():
            try:
                self.labels_by_addr[int(k, 16)] = str(v)
            except ValueError:
                pass

        for fk, sv_map in data.get("stack_vars", {}).items():
            try:
                faddr = int(fk, 16)
                if isinstance(sv_map, dict):
                    self.stack_vars[faddr] = {str(sk): str(sv) for sk, sv in sv_map.items() if sv}
            except ValueError:
                pass

        for k, v in data.get("comments", {}).items():
            try:
                if str(v).strip():
                    self.comments_by_addr[int(k, 16)] = str(v).strip()
            except ValueError:
                pass

        for k, v in data.get("bookmarks", {}).items():
            try:
                self.bookmarks[int(k, 16)] = str(v).strip() or "Bookmark"
            except ValueError:
                pass

        self.var_renames.update(data.get("var_renames", {}))
        self.asm_aliases.update(data.get("asm_aliases", {}))

        for bp_hex in data.get("breakpoints", []):
            try:
                self.breakpoints_static.add(int(str(bp_hex), 16))
            except ValueError:
                pass

        for wp_item in data.get("watchpoints", []):
            if not isinstance(wp_item, dict):
                continue
            expr = str(wp_item.get("expr", "")).strip()
            if not expr:
                continue
            st_raw = wp_item.get("static_addr")
            st_int = None
            if st_raw is not None:
                try:
                    st_int = int(str(st_raw), 16)
                except ValueError:
                    st_int = None
            mode = str(wp_item.get("mode", "write"))
            if mode not in ("write", "read", "access"):
                mode = "write"
            try:
                sz = int(wp_item.get("size", 8))
                if sz not in (1, 2, 4, 8):
                    sz = 8
            except (ValueError, TypeError):
                sz = 8
            self.watchpoints.append(
                WatchpointEntry(
                    expr=expr,
                    static_addr=st_int,
                    mode=mode,
                    size=sz,
                    enabled=bool(wp_item.get("enabled", True)),
                    note=str(wp_item.get("note", "")),
                )
            )

        for p_item in data.get("patches", []):
            if isinstance(p_item, dict):
                try:
                    st_a = int(str(p_item["addr"]), 16)
                    p_hex = str(p_item["patch_hex"]).strip().lower()
                    o_hex = str(p_item.get("orig_hex", "")).strip().lower()
                    # Valida che siano byte hex validi (impedisce crash su file .kitsune corrotti/malevoli)
                    if not p_hex:
                        continue
                    bytes.fromhex(p_hex)
                    if o_hex:
                        bytes.fromhex(o_hex)
                    self.patches.append(
                        PatchEntry(
                            static_addr=st_a,
                            patch_hex=p_hex,
                            orig_hex=o_hex,
                            label=str(p_item.get("label", "patch")),
                            is_pie_rel=bool(p_item.get("is_pie_rel", self.mapper.is_pie)),
                            enabled=bool(p_item.get("enabled", True)),
                        )
                    )
                except (KeyError, ValueError):
                    continue
            elif isinstance(p_item, list):
                self._import_legacy_patches_list([p_item])

    def _import_legacy_patches_list(self, rows: list) -> None:
        seen = {p.static_addr for p in self.patches}
        for row in rows:
            if not isinstance(row, list) or len(row) < 4:
                continue
            pos_key, hex_payload, label, is_pie_rel = row[0], row[1], row[2], bool(row[3])
            orig_hex = str(row[4]).strip().lower() if len(row) >= 5 and row[4] else ""
            enabled = bool(row[5]) if len(row) >= 6 else True
            try:
                st_addr = int(str(pos_key).strip(), 16)
                p_hex = str(hex_payload).strip().lower()
                if not p_hex:
                    continue
                bytes.fromhex(p_hex)
                if orig_hex:
                    bytes.fromhex(orig_hex)
            except ValueError:
                continue
            if st_addr in seen:
                continue
            seen.add(st_addr)
            self.patches.append(
                PatchEntry(
                    static_addr=st_addr,
                    patch_hex=p_hex,
                    orig_hex=orig_hex,
                    label=str(label),
                    is_pie_rel=is_pie_rel,
                    enabled=enabled,
                )
            )

    def _sync_func_maps(self) -> None:
        """Allinea bidirezionalmente func_names_by_addr (offset) <-> func_renames (nome originale)."""
        if not self.static_prog:
            return
        for faddr, alias in list(self.func_names_by_addr.items()):
            fn = self.static_prog.functions_by_addr.get(faddr)
            if fn and alias and alias != fn.orig_name:
                self.func_renames[fn.orig_name] = alias
        for orig_name, alias in list(self.func_renames.items()):
            faddr = self.static_prog.func_addr_by_orig_name.get(orig_name)
            if faddr is not None and alias:
                self.func_names_by_addr[faddr] = alias
        self._rebuild_func_regex()

    def _backfill_patch_orig_bytes(self) -> None:
        """Recupera automaticamente i byte originali dall'ELF su disco per le vecchie patch."""
        if not self.mapper or not self.mapper.raw_elf:
            return
        for p in self.patches:
            if not p.orig_hex or len(p.orig_hex) != len(p.patch_hex):
                orig_b = self.mapper.read_original_bytes(p.static_addr, p.size)
                if orig_b is not None:
                    p.orig_hex = orig_b.hex()

    def save(self) -> None:
        proj_fp = self._project_file()
        if not proj_fp:
            return
        self.conf_dir.mkdir(parents=True, exist_ok=True)

        payload = {
            "version": 2,
            "binary_name": self.binary_name,
            "is_pie": bool(self.mapper.is_pie),
            "functions_by_offset": {hex(k): v for k, v in sorted(self.func_names_by_addr.items())},
            "func_renames": self.func_renames,
            "labels": {hex(k): v for k, v in sorted(self.labels_by_addr.items())},
            "stack_vars": {
                hex(fk): sv for fk, sv in sorted(self.stack_vars.items()) if sv
            },
            "comments": {hex(k): v for k, v in sorted(self.comments_by_addr.items()) if v},
            "bookmarks": {hex(k): v for k, v in sorted(self.bookmarks.items())},
            "var_renames": self.var_renames,
            "asm_aliases": self.asm_aliases,
            "breakpoints": [hex(b) for b in sorted(self.breakpoints_static)],
            "watchpoints": [w.to_dict() for w in self.watchpoints],
            "patches": [p.to_dict() for p in self.patches],
        }
        proj_tmp = proj_fp.with_suffix(".json.tmp")
        proj_tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(proj_tmp, proj_fp)

        # Sincronizza atomicamente anche patches_<bin>.json per retrocompatibilità
        pat_fp = self._legacy_patches_file()
        if pat_fp:
            if self.patches or pat_fp.is_file():
                legacy_rows = [
                    [hex(p.static_addr), p.patch_hex, p.label, p.is_pie_rel, p.orig_hex, p.enabled]
                    for p in self.patches
                ]
                pat_tmp = pat_fp.with_suffix(".json.tmp")
                pat_tmp.write_text(json.dumps(legacy_rows, indent=2, ensure_ascii=False), encoding="utf-8")
                os.replace(pat_tmp, pat_fp)

    # ------------------------------------------------------------------
    # API Rinomina Funzioni, Stack Variables, Labels e Commenti
    # ------------------------------------------------------------------
    def resolve_original_func(self, displayed_name: str) -> str:
        for orig, alias in self.func_renames.items():
            if alias == displayed_name:
                return orig
        if self.static_prog:
            for faddr, alias in self.func_names_by_addr.items():
                if alias == displayed_name and faddr in self.static_prog.functions_by_addr:
                    return self.static_prog.functions_by_addr[faddr].orig_name
        return displayed_name

    def resolve_original_var(self, displayed_name: str) -> str:
        for orig, alias in self.var_renames.items():
            if alias == displayed_name:
                return orig
        return displayed_name

    def display_func_name(self, orig_name: str, func_static_addr: int | None = None) -> str:
        if func_static_addr is not None and func_static_addr in self.func_names_by_addr:
            return self.func_names_by_addr[func_static_addr]
        if orig_name.endswith("@plt"):
            base = orig_name[:-4]
            if base in self.func_renames:
                return f"{self.func_renames[base]}@plt"
            from .cpp_struct_engine import CppDemangler

            dm = CppDemangler.demangle(base)
            return f"{dm}@plt" if dm != base else orig_name
        if orig_name in self.func_renames:
            return self.func_renames[orig_name]
        if self.static_prog and orig_name in self.static_prog.func_addr_by_orig_name:
            fa = self.static_prog.func_addr_by_orig_name[orig_name]
            if fa in self.func_names_by_addr:
                return self.func_names_by_addr[fa]
        from .cpp_struct_engine import CppDemangler

        return CppDemangler.demangle(orig_name)

    def display_data_name(self, orig_name: str, static_addr: int) -> str:
        if static_addr in self.labels_by_addr:
            return self.labels_by_addr[static_addr]
        from .cpp_struct_engine import CppDemangler

        return CppDemangler.demangle(orig_name)

    def get_symbol_or_label(self, static_addr: int) -> str | None:
        if static_addr in self.func_names_by_addr:
            return self.func_names_by_addr[static_addr]
        if static_addr in self.labels_by_addr:
            return self.labels_by_addr[static_addr]
        if self.static_prog and static_addr in self.static_prog.functions_by_addr:
            fn = self.static_prog.functions_by_addr[static_addr]
            return self.display_func_name(fn.orig_name, fn.start_addr)
        if self.static_prog and static_addr in self.static_prog.data_symbols_by_addr:
            ds = self.static_prog.data_symbols_by_addr[static_addr]
            return self.display_data_name(ds.orig_name, ds.addr)
        return None

    def rename_function(
        self,
        current_name: str,
        new_name: str,
        func_static_addr: int | None = None,
    ) -> None:
        orig = self.resolve_original_func(current_name)
        if func_static_addr is None and self.static_prog:
            func_static_addr = self.static_prog.func_addr_by_orig_name.get(orig)
        if not orig and func_static_addr is not None and self.static_prog:
            fn = self.static_prog.functions_by_addr.get(func_static_addr)
            orig = fn.orig_name if fn else f"sub_{func_static_addr:x}"

        clean = new_name.strip()
        if not clean or clean == orig:
            if orig:
                self.func_renames.pop(orig, None)
            if func_static_addr is not None:
                self.func_names_by_addr.pop(func_static_addr, None)
        else:
            if orig:
                self.func_renames[orig] = clean
            if func_static_addr is not None:
                self.func_names_by_addr[func_static_addr] = clean
        self._rebuild_func_regex()
        self.save()

    def set_label(self, static_addr: int, new_label: str) -> None:
        clean = new_label.strip()
        # Se quell'indirizzo è l'inizio di una funzione, rinomina direttamente la funzione!
        if self.static_prog and static_addr in self.static_prog.functions_by_addr:
            fn = self.static_prog.functions_by_addr[static_addr]
            self.rename_function(fn.orig_name, clean, func_static_addr=static_addr)
            return
        if not clean or clean in (hex(static_addr), f"loc_{static_addr:x}"):
            self.labels_by_addr.pop(static_addr, None)
        else:
            self.labels_by_addr[static_addr] = clean
        self.save()

    @classmethod
    def canonicalize_stack_expr(cls, expr: str) -> str | None:
        m = cls._STACK_PAT.search(expr)
        if not m:
            return None
        base = m.group(1).lower()
        sign = m.group(2)
        off = int(m.group(3), 0)
        signed = -off if sign == "-" else off
        return f"{base}{'-' if signed < 0 else '+'}{hex(abs(signed))}"

    def set_stack_var(self, func_static_addr: int, stack_key: str, var_name: str) -> None:
        canon = self.canonicalize_stack_expr(f"[{stack_key}]") or stack_key.strip().lower()
        clean = var_name.strip()
        f_vars = self.stack_vars.setdefault(func_static_addr, {})
        if not clean or clean == canon:
            f_vars.pop(canon, None)
            if not f_vars:
                self.stack_vars.pop(func_static_addr, None)
        else:
            f_vars[canon] = clean
        self.save()

    def get_stack_var(self, func_static_addr: int | None, stack_key: str) -> str | None:
        if func_static_addr is None:
            return None
        f_vars = self.stack_vars.get(func_static_addr)
        if not f_vars:
            return None
        return f_vars.get(stack_key)

    def set_comment(self, static_addr: int, comment: str) -> None:
        clean = comment.strip()
        if not clean:
            self.comments_by_addr.pop(static_addr, None)
        else:
            self.comments_by_addr[static_addr] = clean
        self.save()

    def get_comment(self, static_addr: int | None) -> str:
        if static_addr is None:
            return ""
        return self.comments_by_addr.get(static_addr, "")

    # ------------------------------------------------------------------
    # Segnalibri (Bookmarks) & Export/Import Progetto (.kitsune)
    # ------------------------------------------------------------------
    def set_bookmark(self, static_addr: int, note: str = "") -> None:
        self.bookmarks[int(static_addr)] = (note or "").strip() or f"Bookmark @ 0x{int(static_addr):x}"
        self.save()

    def remove_bookmark(self, static_addr: int) -> None:
        if int(static_addr) in self.bookmarks:
            self.bookmarks.pop(int(static_addr), None)
            self.save()

    def get_bookmark(self, static_addr: int | None) -> str:
        if static_addr is None:
            return ""
        return self.bookmarks.get(int(static_addr), "")

    def export_project_bundle(self, dest_path: str | Path, extra_structs: list[dict] | None = None) -> Path:
        """Esporta l'intero progetto (rinomine, commenti, bookmark, patch, BP/WP, struct) in un file .kitsune."""
        out_p = Path(dest_path)
        payload = {
            "format": "kitsune_project",
            "version": 3,
            "binary_name": self.binary_name,
            "is_pie": bool(self.mapper.is_pie),
            "functions_by_offset": {hex(k): v for k, v in sorted(self.func_names_by_addr.items())},
            "func_renames": dict(self.func_renames),
            "labels": {hex(k): v for k, v in sorted(self.labels_by_addr.items())},
            "stack_vars": {hex(fk): dict(sv) for fk, sv in sorted(self.stack_vars.items()) if sv},
            "comments": {hex(k): v for k, v in sorted(self.comments_by_addr.items()) if v},
            "bookmarks": {hex(k): v for k, v in sorted(self.bookmarks.items())},
            "var_renames": dict(self.var_renames),
            "asm_aliases": dict(self.asm_aliases),
            "breakpoints": [hex(b) for b in sorted(self.breakpoints_static)],
            "watchpoints": [w.to_dict() for w in self.watchpoints],
            "patches": [p.to_dict() for p in self.patches],
            "structs": list(extra_structs or []),
        }
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return out_p

    def import_project_bundle(self, src_path: str | Path) -> dict:
        """Importa un bundle .kitsune ripristinando tutti i simboli, commenti, bookmark e patch."""
        p = Path(src_path)
        if p.stat().st_size > 32 * 1024 * 1024:
            raise ValueError("File .kitsune troppo grande (max 32 MB).")
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("File .kitsune non valido.")
        self.clear()
        self._load_from_project_dict(data)
        self._sync_func_maps()
        self._backfill_patch_orig_bytes()
        self.save()
        return data

    def rename_c_variable(self, current_name: str, new_name: str) -> None:
        orig = self.resolve_original_var(current_name)
        clean = new_name.strip()
        if not clean or clean == orig:
            self.var_renames.pop(orig, None)
        else:
            self.var_renames[orig] = clean
        self.save()

    def set_asm_alias(self, asm_expr: str, new_name: str) -> None:
        expr = asm_expr.strip()
        clean = new_name.strip()
        if not expr:
            return
        if not clean or clean == expr:
            self.asm_aliases.pop(expr, None)
        else:
            self.asm_aliases[expr] = clean
        self.save()

    # ------------------------------------------------------------------
    # Gestione Patch Persistenti con Byte Originali & Toggle ON/OFF
    # ------------------------------------------------------------------
    def get_patch_at(self, static_addr: int) -> PatchEntry | None:
        for p in self.patches:
            if p.static_addr == static_addr:
                return p
        return None

    def get_patch_covering(self, static_addr: int) -> PatchEntry | None:
        for p in self.patches:
            if p.static_addr <= static_addr < p.static_addr + max(p.size, 1):
                return p
        return None

    def _snapshot_patches_state(self) -> list[dict]:
        return [p.to_dict() for p in self.patches]

    def _restore_patches_state(self, state: list[dict]) -> None:
        restored: list[PatchEntry] = []
        for p_item in state:
            try:
                restored.append(
                    PatchEntry(
                        static_addr=int(str(p_item["addr"]), 16),
                        patch_hex=str(p_item["patch_hex"]).lower(),
                        orig_hex=str(p_item.get("orig_hex", "")).lower(),
                        label=str(p_item.get("label", "patch")),
                        is_pie_rel=bool(p_item.get("is_pie_rel", self.mapper.is_pie)),
                        enabled=bool(p_item.get("enabled", True)),
                    )
                )
            except (KeyError, ValueError):
                continue
        self.patches = restored
        self.save()

    def _push_patch_undo(self) -> None:
        self._patch_undo_stack.append(self._snapshot_patches_state())
        if len(self._patch_undo_stack) > 50:
            self._patch_undo_stack.pop(0)
        self._patch_redo_stack.clear()

    def can_undo_patch(self) -> bool:
        return bool(self._patch_undo_stack)

    def can_redo_patch(self) -> bool:
        return bool(self._patch_redo_stack)

    def undo_patch(self) -> bool:
        if not self._patch_undo_stack:
            return False
        self._patch_redo_stack.append(self._snapshot_patches_state())
        prev = self._patch_undo_stack.pop()
        self._restore_patches_state(prev)
        return True

    def redo_patch(self) -> bool:
        if not self._patch_redo_stack:
            return False
        self._patch_undo_stack.append(self._snapshot_patches_state())
        nxt = self._patch_redo_stack.pop()
        self._restore_patches_state(nxt)
        return True

    def upsert_patch(
        self,
        static_addr: int,
        patch_bytes: bytes | list[int],
        label: str,
        orig_bytes: bytes | list[int] | None = None,
        enabled: bool = True,
    ) -> PatchEntry:
        self._push_patch_undo()
        p_raw = bytes(patch_bytes)
        p_hex = p_raw.hex()

        existing = self.get_patch_at(static_addr)
        if orig_bytes is not None and len(bytes(orig_bytes)) == len(p_raw):
            o_hex = bytes(orig_bytes).hex()
        elif existing and len(existing.orig_bytes) == len(p_raw):
            o_hex = existing.orig_hex
        else:
            disk_orig = self.mapper.read_original_bytes(static_addr, len(p_raw))
            o_hex = disk_orig.hex() if disk_orig else ""

        entry = PatchEntry(
            static_addr=static_addr,
            patch_hex=p_hex,
            orig_hex=o_hex,
            label=label,
            is_pie_rel=bool(self.mapper.is_pie),
            enabled=enabled,
        )
        for idx, ex in enumerate(self.patches):
            if ex.static_addr == static_addr:
                self.patches[idx] = entry
                break
        else:
            self.patches.append(entry)
            self.patches.sort(key=lambda x: x.static_addr)

        self.save()
        return entry

    def set_patch_enabled(self, index: int, enabled: bool) -> PatchEntry | None:
        if not (0 <= index < len(self.patches)):
            return None
        self._push_patch_undo()
        self.patches[index].enabled = bool(enabled)
        self.save()
        return self.patches[index]

    def remove_patches_by_indices(self, indices: list[int]) -> list[PatchEntry]:
        valid = [idx for idx in sorted(set(indices), reverse=True) if 0 <= idx < len(self.patches)]
        if not valid:
            return []
        self._push_patch_undo()
        removed: list[PatchEntry] = []
        for idx in valid:
            removed.append(self.patches.pop(idx))
        self.save()
        return removed

    def clear_all_patches(self) -> list[PatchEntry]:
        if not self.patches:
            return []
        self._push_patch_undo()
        removed = list(self.patches)
        self.patches.clear()
        self.save()
        return removed

    # ------------------------------------------------------------------
    # Gestione Watchpoint Persistenti (Offline & Live GDB)
    # ------------------------------------------------------------------
    def add_watchpoint(
        self,
        expr: str,
        static_addr: int | None = None,
        mode: str = "write",
        size: int = 8,
        note: str = "",
        enabled: bool = True,
    ) -> WatchpointEntry:
        clean_expr = expr.strip()
        if mode not in ("write", "read", "access"):
            mode = "write"
        if size not in (1, 2, 4, 8):
            size = 8
        entry = WatchpointEntry(
            expr=clean_expr,
            static_addr=static_addr,
            mode=mode,
            size=size,
            enabled=enabled,
            note=note.strip(),
        )
        for idx, ex in enumerate(self.watchpoints):
            same_target = (
                (static_addr is not None and ex.static_addr == static_addr)
                or (static_addr is None and ex.expr == clean_expr)
            )
            if same_target and ex.mode == mode:
                self.watchpoints[idx] = entry
                self.save()
                return entry
        self.watchpoints.append(entry)
        self.save()
        return entry

    def set_watchpoint_enabled(self, index: int, enabled: bool) -> WatchpointEntry | None:
        if not (0 <= index < len(self.watchpoints)):
            return None
        self.watchpoints[index].enabled = bool(enabled)
        self.save()
        return self.watchpoints[index]

    def remove_watchpoint(self, index: int) -> WatchpointEntry | None:
        if not (0 <= index < len(self.watchpoints)):
            return None
        removed = self.watchpoints.pop(index)
        self.save()
        return removed

    # ------------------------------------------------------------------
    # Formattazione e Propagazione Automatica su Codice C, Statico e GDB
    # ------------------------------------------------------------------
    def apply_to_c_code(self, code: str) -> str:
        out = code
        merged = {**self.var_renames, **self.func_renames}
        for faddr, alias in self.func_names_by_addr.items():
            merged[f"FUN_{faddr:08x}"] = alias
            merged[f"sub_{faddr:x}"] = alias
        for laddr, lbl in self.labels_by_addr.items():
            merged[f"DAT_{laddr:08x}"] = lbl
            merged[f"LAB_{laddr:08x}"] = lbl
        for orig, alias in sorted(merged.items(), key=lambda kv: len(kv[0]), reverse=True):
            if orig and alias:
                out = re.sub(rf"\b{re.escape(orig)}\b", alias, out)
        return out

    def format_static_insn(self, ins: InsnRecord, override_code: str | None = None) -> str:
        """Formatta un'istruzione statica applicando funzioni, label, stack vars scoped, stringhe e commenti."""
        out = override_code if override_code is not None else ins.code

        # 1. Rinomina simboli <func> / <func+0x...> con singola passata regex precompilata O(1)
        if self._func_tag_re is not None:
            out = self._func_tag_re.sub(lambda m: f"<{self.func_renames[m.group(1)]}", out)

        # 2. Sostituisce / annota target di branch o call (es. call 0x401230 -> call 0x401230 <check_password>)
        if ins.target_addr is not None:
            sym = self.get_symbol_or_label(ins.target_addr)
            if sym:
                if "<" in out and ">" in out:
                    out = re.sub(r"<[^>]+>", f"<{sym}>", out, count=1)
                else:
                    out = f"{out} <{sym}>"

        # 3. Variabili locali di stack scoped alla funzione corrente: [rbp-0x14 /* user_input */]
        f_vars = self.stack_vars.get(ins.func_addr)
        if f_vars:
            def _repl_stack(m: re.Match) -> str:
                raw_b = m.group(0)
                canon = self.canonicalize_stack_expr(raw_b)
                if canon and canon in f_vars:
                    inner = raw_b[1:-1].strip()
                    return f"[{inner} /* {f_vars[canon]} */]"
                return raw_b

            out = self._STACK_PAT.sub(_repl_stack, out)

        # 4. Riferimenti RIP-relative (globali, GOT, stringhe .rodata)
        auto_notes: list[str] = []
        if ins.rip_rel_addr is not None:
            r_addr = ins.rip_rel_addr
            lbl = self.labels_by_addr.get(r_addr)
            if lbl:
                if "#" in out:
                    out = re.sub(r"#.*$", f"# {hex(r_addr)} <{lbl}>", out)
                else:
                    out = f"{out}  # {hex(r_addr)} <{lbl}>"
            elif self.static_prog:
                if r_addr in self.static_prog.strings_by_vaddr:
                    s_val = self.static_prog.strings_by_vaddr[r_addr].value
                    short_s = (s_val[:34] + "...") if len(s_val) > 37 else s_val
                    auto_notes.append(f'"{short_s}"')
                elif r_addr in self.static_prog.imports_by_got:
                    imp = self.static_prog.imports_by_got[r_addr]
                    d_imp = self.display_func_name(imp.name)
                    auto_notes.append(f"GOT:{d_imp}")

        # 5. Immediati globali / stringhe (tipico dei binari No-PIE: mov edi, 0x402010)
        for imm_a in ins.imm_addrs:
            lbl = self.get_symbol_or_label(imm_a)
            if lbl:
                auto_notes.append(f"{hex(imm_a)}={lbl}")
            elif self.static_prog and imm_a in self.static_prog.strings_by_vaddr:
                s_val = self.static_prog.strings_by_vaddr[imm_a].value
                short_s = (s_val[:34] + "...") if len(s_val) > 37 else s_val
                auto_notes.append(f'"{short_s}"')

        # 6. Legacy asm_aliases globali
        for expr, alias in sorted(self.asm_aliases.items(), key=lambda kv: len(kv[0]), reverse=True):
            if expr in out:
                out = out.replace(expr, alias)

        # Compatta gli spazi superflui (es. tabulazioni di objdump) per una vista densa e leggibile
        out = re.sub(r"\s{2,}", " ", out).strip()

        if auto_notes:
            note_txt = " | ".join(auto_notes)
            if "#" in out:
                out = f"{out} ({note_txt})"
            else:
                out = f"{out} # {note_txt}"

        # 7. Commento inline personalizzato dall'utente (tasto ';')
        ucmt = self.comments_by_addr.get(ins.addr)
        if ucmt:
            out = f"{out} ; {ucmt}"

        return out

    def apply_to_asm_line(self, line: str, func_static_addr: int | None = None, insn_static_addr: int | None = None) -> str:
        """
        Formatta una riga disassemblata live di GDB propagando automaticamente funzioni rinominate,
        etichette di salto/globali, variabili di stack scoped e commenti inline.
        """
        trailing_nl = "\n" if line.endswith("\n") else ""
        out = line.rstrip("\n")

        # Tenta di ricavare l'indirizzo statico dall'indirizzo runtime a inizio riga GDB
        if insn_static_addr is None:
            m_rt = self._GDB_LINE_ADDR_RE.search(out)
            if m_rt:
                try:
                    rt_val = int(m_rt.group(1), 16)
                    insn_static_addr = self.mapper.runtime_to_static(rt_val)
                except ValueError:
                    pass

        if func_static_addr is None and insn_static_addr is not None and self.static_prog:
            fn = self.static_prog.find_function_containing(insn_static_addr)
            if fn:
                func_static_addr = fn.start_addr

        # 1. Rinomina funzioni per nome originale (<func>, <func+12>, intestazioni) con regex precompilata
        if self._func_hdr_re is not None:
            out = self._func_hdr_re.sub(lambda m: f"; === FUNZIONE: {self.func_renames[m.group(1)]} (", out)
        if self._func_tag_re is not None:
            out = self._func_tag_re.sub(lambda m: f"<{self.func_renames[m.group(1)]}", out)

        # 2. Se GDB mostra un indirizzo runtime senza simbolo (es. binario stripped: call 0x555555555230),
        # risolve l'indirizzo runtime -> statico e annota funzione o label!
        code_after_colon = out.split(":", 1)[1] if ":" in out else out
        for m_hex in list(self._GDB_LINE_ADDR_RE.finditer(code_after_colon)):
            rt_cand = int(m_hex.group(1), 16)
            st_cand = self.mapper.runtime_to_static(rt_cand)
            if st_cand is not None:
                sym = self.get_symbol_or_label(st_cand)
                if sym and f"<{sym}" not in out:
                    out = f"{out} <{sym}>"
                    break

        # 3. Variabili locali di stack scoped alla funzione proprietaria
        f_vars = self.stack_vars.get(func_static_addr) if func_static_addr is not None else None
        if f_vars:
            def _repl_stack(m: re.Match) -> str:
                raw_b = m.group(0)
                canon = self.canonicalize_stack_expr(raw_b)
                if canon and canon in f_vars:
                    inner = raw_b[1:-1].strip()
                    return f"[{inner} /* {f_vars[canon]} */]"
                return raw_b

            out = self._STACK_PAT.sub(_repl_stack, out)

        # 4. Legacy global asm_aliases
        for expr, alias in sorted(self.asm_aliases.items(), key=lambda kv: len(kv[0]), reverse=True):
            if expr in out:
                out = out.replace(expr, alias)

        # 5. Commento inline personalizzato sull'indirizzo statico corrispondente
        if insn_static_addr is not None:
            ucmt = self.comments_by_addr.get(insn_static_addr)
            if ucmt and f"; {ucmt}" not in out:
                out = f"{out}  ; {ucmt}"

        return out + trailing_nl


class SmartRenameDialog(_TkToplevel):
    """
    Finestra contestuale rapida (stile IDA/Ghidra, scorciatoia 'N') che rileva tutti
    gli elementi rinominabili sulla riga corrente:
      - Funzione chiamata / corrente
      - Variabile locale di stack scoped ([rbp-0x14])
      - Etichetta di salto o puntatore globale (loc_... / g_...)
    """

    def __init__(
        self,
        parent: tk.Tk,
        candidates: list[dict],
        on_commit,
        tr=None,
    ) -> None:
        super().__init__(parent)
        t = tr.t if tr else None
        self.title(t("dlg_rename_title") if t else "Rinomina Simbolo / Variabile / Etichetta [N]")
        self.minsize(540, 230)
        self.resizable(True, False)
        self.configure(bg=parent.cget("bg"))
        self.transient(parent)
        self.lift()
        self.focus_force()

        self.candidates = candidates
        self.on_commit = on_commit
        self.choice_var = tk.IntVar(value=0)
        self.name_var = tk.StringVar(value=candidates[0]["current"] if candidates else "")

        frm = ttk.Frame(self, padding=14)
        frm.pack(fill="both", expand=True)

        ttk.Label(
            frm,
            text=(t("dlg_rename_hdr") if t else "Seleziona l'elemento da rinominare (lascia vuoto per ripristinare l'originale):"),
            font=("Sans", 9, "bold"),
        ).pack(anchor="w", pady=(0, 8))

        for idx, cand in enumerate(candidates):
            rb = ttk.Radiobutton(
                frm,
                text=cand["description"],
                variable=self.choice_var,
                value=idx,
                command=self._on_choice_changed,
            )
            rb.pack(anchor="w", pady=2)

        in_row = ttk.Frame(frm)
        in_row.pack(fill="x", pady=(10, 10))
        ttk.Label(in_row, text=(t("dlg_rename_new") if t else "Nuovo nome:"), width=13).pack(side="left")
        self.ent = ttk.Entry(in_row, textvariable=self.name_var, font=("Monospace", 10))
        self.ent.pack(side="left", fill="x", expand=True)
        self.ent.focus_set()
        self.ent.selection_range(0, "end")
        self.ent.bind("<Return>", lambda _e: self._submit())

        btns = ttk.Frame(frm)
        btns.pack(fill="x", side="bottom")
        ttk.Button(btns, text=(t("dlg_rename_reset") if t else "Ripristina Originale"), command=self._reset_orig).pack(side="left")
        ttk.Button(btns, text=(t("btn_save") if t else "Salva [Invio]"), style="Accent.TButton", command=self._submit).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text=(t("btn_cancel") if t else "Annulla [Esc]"), command=self.destroy).pack(side="right")

        self.bind("<Escape>", lambda _e: self.destroy())

    def _on_choice_changed(self) -> None:
        idx = self.choice_var.get()
        if 0 <= idx < len(self.candidates):
            self.name_var.set(self.candidates[idx]["current"])
            self.ent.focus_set()
            self.ent.selection_range(0, "end")

    def _reset_orig(self) -> None:
        self.name_var.set("")
        self._submit()

    def _submit(self) -> None:
        idx = self.choice_var.get()
        if 0 <= idx < len(self.candidates):
            self.on_commit(self.candidates[idx], self.name_var.get().strip())
        self.destroy()
