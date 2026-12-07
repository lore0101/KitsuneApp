from __future__ import annotations

import re
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

from static_engine import ImportRecord, StaticAnalyzer, StringRecord
from xref_engine import XrefEntry


class XrefsDialog(tk.Toplevel):
    """Finestra risultati XREFs con filtro live e salto diretto nella Vista Statica / Dinamica."""

    def __init__(self, parent: tk.Tk, title_target: str, mode_label: str, results: list[dict], on_jump, tr=None):
        super().__init__(parent)
        t = tr.t if tr else None
        hdr_txt = (
            t("dlg_xrefs_hdr", mode=mode_label, target=title_target, count=len(results))
            if t
            else f"[{mode_label}] Riferimenti a: {title_target}  ({len(results)} trovati)"
        )
        self.title(f"XREFs — {hdr_txt}")
        self.geometry("840x450")
        self.minsize(600, 320)
        self.configure(bg=parent.cget("bg"))
        self.transient(parent)
        self.lift()
        self.focus_force()

        self.all_results = results
        self.on_jump = on_jump
        self.filter_var = tk.StringVar()

        frm = ttk.Frame(self, padding=10)
        frm.pack(fill="both", expand=True)

        top = ttk.Frame(frm)
        top.pack(fill="x", pady=(0, 6))
        ttk.Label(
            top,
            text=hdr_txt,
            font=("Monospace", 9, "bold"),
        ).pack(side="left")

        ttk.Entry(top, textvariable=self.filter_var, width=22).pack(side="right")
        ttk.Label(top, text=(t("lbl_filter") if t else "Filtra:")).pack(side="right", padx=(0, 5))
        self.filter_var.trace_add("write", lambda *_: self._render_rows())

        tree_wrap = ttk.Frame(frm)
        tree_wrap.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(tree_wrap, columns=("addr", "func", "kind", "insn"), show="headings")
        for col, lbl, w, anc in [
            ("addr", (t("col_addr") if t else "Indirizzo"), 125, "w"),
            ("func", (t("col_func") if t else "Funzione Chiamante"), 160, "w"),
            ("kind", (t("col_kind") if t else "Tipo"), 75, "center"),
            ("insn", "ASM", 420, "w"),
        ]:
            self.tree.heading(col, text=lbl)
            self.tree.column(col, width=w, anchor=anc)
        vs = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vs.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", self._on_double_click)
        self.tree.bind("<Return>", self._on_double_click)

        bottom = ttk.Frame(frm, padding=(0, 6, 0, 0))
        bottom.pack(fill="x")
        ttk.Label(
            bottom,
            text=(t("dlg_xrefs_hint") if t else "Doppio click (o Invio) su una riga per saltare direttamente all'istruzione."),
            font=("Sans", 8, "italic"),
        ).pack(side="left")
        ttk.Button(bottom, text=(t("dlg_xrefs_close") if t else "Chiudi [Esc]"), command=self.destroy).pack(side="right")
        ttk.Button(
            bottom,
            text=(t("dlg_xrefs_jump") if t else "Vai all'istruzione"),
            style="Accent.TButton",
            command=self._jump_selected,
        ).pack(side="right", padx=(0, 6))

        self.bind("<Escape>", lambda _e: self.destroy())
        self._render_rows()
        children = self.tree.get_children()
        if children:
            self.tree.selection_set(children[0])
            self.tree.focus(children[0])
            self.tree.focus_set()

    def _render_rows(self):
        flt = self.filter_var.get().strip().lower()
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        for row in self.all_results:
            vals = (row["addr"], row["func"], row["kind"], row["insn"])
            if not flt or any(flt in str(v).lower() for v in vals):
                self.tree.insert("", "end", values=vals)

    def _jump_selected(self):
        sel = self.tree.selection()
        if not sel:
            return
        addr = self.tree.item(sel[0], "values")[0]
        if addr:
            self.on_jump(addr)

    def _on_double_click(self, _e):
        self._jump_selected()


class XrefsMixin:
    def _format_xref_entries(self, entries: list[XrefEntry]) -> list[dict]:
        """Converte XrefEntry statici in righe pronte per la UI (adattando indirizzi a Static/Dynamic)."""
        results: list[dict] = []
        if not self.static_prog:
            return results

        is_dyn = self.view_mode == "dynamic"
        for xr in entries:
            ins = self.static_prog.insns_by_addr.get(xr.from_addr)
            fn = self.static_prog.functions_by_addr.get(xr.from_func_addr)
            func_disp = (
                self.project_db.display_func_name(fn.orig_name, fn.start_addr)
                if fn
                else hex(xr.from_func_addr)
            )
            disp_addr = (
                hex(self.addr_mapper.static_to_runtime(xr.from_addr))
                if is_dyn
                else hex(xr.from_addr)
            )
            insn_disp = self.project_db.format_static_insn(ins) if ins else ""
            results.append({
                "addr": disp_addr,
                "static_addr": xr.from_addr,
                "func": func_disp,
                "kind": xr.kind,
                "insn": insn_disp,
            })
        return results

    def _find_xrefs(self, target_addr: str | int | None = None, target_name: str | None = None) -> list[dict]:
        """Interroga l'indice O(1) XrefEngine (con fallback legacy se static_prog non è disponibile)."""
        if self.static_prog and hasattr(self, "xref_engine"):
            st_target: int | None = None
            if target_addr is not None:
                parsed = self.addr_mapper.parse_address(target_addr)
                if parsed is not None:
                    st_target, _ = self.addr_mapper.normalize_address(parsed)

            if target_name:
                base = re.sub(r"@plt$", "", target_name.split("+", 1)[0].strip())
                orig = self.project_db.resolve_original_func(base)
                if orig in self.static_prog.imports_by_name:
                    imp = self.static_prog.imports_by_name[orig]
                    return self._format_xref_entries(self.xref_engine.get_import_xrefs(imp))
                if st_target is None and orig in self.static_prog.func_addr_by_orig_name:
                    st_target = self.static_prog.func_addr_by_orig_name[orig]

            if st_target is not None:
                entries = self.xref_engine.get_xrefs_to(st_target)
                return self._format_xref_entries(entries)

        # Fallback scansione lineare legacy
        items = self.static_raw_items if self.view_mode == "static" else self.dyn_raw_items
        if not items:
            return []
        target_int = self.addr_mapper.parse_address(target_addr)
        norm_addr = hex(target_int) if target_int is not None else None
        results = []
        current_func = "(sconosciuta)"
        for item in items:
            if item["type"] == "func_header":
                current_func = item.get("name") or "(sconosciuta)"
                continue
            if item["type"] != "instruction":
                continue
            if norm_addr and item.get("target_addr") == norm_addr:
                results.append({
                    "addr": item["addr"],
                    "func": self.project_db.display_func_name(current_func),
                    "kind": item.get("mnemonic", "REF").upper(),
                    "insn": self.project_db.apply_to_asm_line(item.get("code", "")),
                })
        return results

    def _open_xrefs_window(
        self,
        label: str,
        target_addr: str | int | None = None,
        target_name: str | None = None,
        prebuilt_entries: list[XrefEntry] | None = None,
    ):
        if not self.static_prog and not self.dyn_raw_items:
            messagebox.showinfo("XREFs", "Carica prima un binario per cercare i riferimenti incrociati.", parent=self.root)
            return

        mode_lbl = self.tr.t("mode_static") if self.view_mode == "static" else self.tr.t("mode_dynamic")
        if prebuilt_entries is not None:
            results = self._format_xref_entries(prebuilt_entries)
        else:
            results = self._find_xrefs(target_addr=target_addr, target_name=target_name)

        if not results:
            messagebox.showinfo(
                self.tr.t("dlg_xrefs_none_title"),
                self.tr.t("dlg_xrefs_none_msg", target=label),
                parent=self.root,
            )
            return

        XrefsDialog(self.root, label, mode_lbl, results, self._jump_or_load_map_address, tr=self.tr)

    def _ctx_xrefs_from_map(self):
        # 1. Intestazione funzione "; === FUNZIONE: ... ==="
        if getattr(self, "selected_header", None):
            hdr = self.selected_header
            t_addr = hdr.get("static_addr") or hdr.get("addr")
            t_name = hdr.get("name")
            disp = self.project_db.display_func_name(t_name, hdr.get("static_addr")) if t_name else str(t_addr)
            self._open_xrefs_window(f"{disp} ({hdr.get('addr')})", target_addr=t_addr, target_name=t_name)
            return

        if not self.selected_item:
            return
        it = self.selected_item
        st_addr = it.get("static_addr")
        if st_addr is None:
            st_addr, _ = self.addr_mapper.normalize_address(int(it["addr"], 16))
        ins = self.static_prog.insns_by_addr.get(st_addr) if (self.static_prog and st_addr is not None) else None

        # Priorità intelligente: 1) call/jmp target  2) RIP-rel (stringa/globale/GOT)  3) immediato dati  4) indirizzo riga / funzione
        if ins and ins.target_addr is not None:
            sym = self.project_db.get_symbol_or_label(ins.target_addr)
            lbl = f"{sym} ({hex(ins.target_addr)})" if sym else hex(ins.target_addr)
            self._open_xrefs_window(lbl, target_addr=ins.target_addr)
            return

        if ins and ins.rip_rel_addr is not None:
            ra = ins.rip_rel_addr
            sym = self.project_db.get_symbol_or_label(ra)
            if not sym and self.static_prog and ra in self.static_prog.imports_by_got:
                imp = self.static_prog.imports_by_got[ra]
                self._open_xrefs_window(
                    f"Import {imp.name} ({imp.got_hex})",
                    prebuilt_entries=self.xref_engine.get_import_xrefs(imp),
                )
                return
            lbl = f"{sym} ({hex(ra)})" if sym else hex(ra)
            self._open_xrefs_window(lbl, target_addr=ra)
            return

        if ins and ins.imm_addrs:
            ia = ins.imm_addrs[0]
            sym = self.project_db.get_symbol_or_label(ia)
            lbl = f"{sym} ({hex(ia)})" if sym else hex(ia)
            self._open_xrefs_window(lbl, target_addr=ia)
            return

        if st_addr is not None:
            direct = self.xref_engine.get_xrefs_to(st_addr)
            if not direct and ins and ins.func_addr and ins.func_addr != st_addr:
                # Se questa singola riga non ha label/salti diretti, mostra gli XREFs alla funzione contenitrice
                fn = self.static_prog.functions_by_addr.get(ins.func_addr) if self.static_prog else None
                f_disp = self.project_db.display_func_name(fn.orig_name, fn.start_addr) if fn else hex(ins.func_addr)
                self._open_xrefs_window(f"{f_disp} ({hex(ins.func_addr)})", target_addr=ins.func_addr)
                return
            sym = self.project_db.get_symbol_or_label(st_addr)
            lbl = f"{sym} ({hex(st_addr)})" if sym else hex(st_addr)
            self._open_xrefs_window(lbl, target_addr=st_addr)

    def _ctx_xrefs_from_c_func(self):
        sel = self.c_func_tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if not (0 <= idx < len(self.c_functions)):
            return
        fn = self.c_functions[idx]
        st_addr = fn["rel_start_int"]
        orig_name = fn["name"]
        disp_name = self.project_db.display_func_name(orig_name, st_addr)
        self._open_xrefs_window(f"{disp_name} ({fn['rel_start']})", target_addr=st_addr, target_name=orig_name)

    # ------------------------------------------------------------------
    # Navigatore Stringhe (.rodata / .data)
    # ------------------------------------------------------------------
    def _get_selected_string_record(self) -> StringRecord | None:
        sel = self.str_tree.selection()
        if not sel or not self.static_prog:
            return None
        iid = sel[0]
        if iid.startswith("raw_"):
            return None
        try:
            idx = int(iid)
            if 0 <= idx < len(self.static_prog.strings_list):
                return self.static_prog.strings_list[idx]
        except ValueError:
            pass
        return None

    def _on_str_right_click(self, e):
        row = self.str_tree.identify_row(e.y)
        if row:
            self.str_tree.selection_set(row)
            self.str_menu.tk_popup(e.x_root, e.y_root)

    def _on_str_double_click(self, _e):
        srec = self._get_selected_string_record()
        if not srec:
            return
        xrefs = self.xref_engine.get_string_xrefs(srec)
        if len(xrefs) == 1:
            target = (
                self.addr_mapper.static_to_runtime(xrefs[0].from_addr)
                if self.view_mode == "dynamic"
                else xrefs[0].from_addr
            )
            self._jump_or_load_map_address(hex(target))
        elif len(xrefs) > 1:
            short = srec.value if len(srec.value) <= 32 else srec.value[:29] + "..."
            self._open_xrefs_window(f'"{short}" ({srec.addr_hex})', prebuilt_entries=xrefs)
        else:
            self._ctx_dump_string()

    def _ctx_xrefs_from_string(self):
        srec = self._get_selected_string_record()
        if not srec:
            return
        xrefs = self.xref_engine.get_string_xrefs(srec)
        short_txt = srec.value if len(srec.value) <= 32 else srec.value[:29] + "..."
        self._open_xrefs_window(f'"{short_txt}" ({srec.addr_hex})', prebuilt_entries=xrefs)

    def _ctx_rename_string_label(self):
        srec = self._get_selected_string_record()
        if not srec or srec.vaddr is None:
            return
        cur = self.project_db.labels_by_addr.get(srec.vaddr, f"str_{srec.vaddr:x}")
        new_lbl = simpledialog.askstring(
            "Rinomina Etichetta Stringa [N]",
            f"Nome simbolico per la stringa a {hex(srec.vaddr)}:\n\"{srec.value[:48]}\"",
            initialvalue=cur,
            parent=self.root,
        )
        if new_lbl is not None:
            self.project_db.set_label(srec.vaddr, new_lbl)
            self._render_strings_table()
            self._refresh_views_after_rename()

    def _ctx_dump_string(self):
        srec = self._get_selected_string_record()
        if not srec or srec.vaddr is None:
            return
        rt_addr = self.addr_mapper.static_to_runtime(srec.vaddr)
        self.dump_addr_var.set(hex(rt_addr))
        self._focus_hexdump_tab()
        if self.gdb.alive and self.program_running:
            self.refresh_all()

    # ------------------------------------------------------------------
    # Navigatore Import (PLT / GOT)
    # ------------------------------------------------------------------
    def _get_selected_import_record(self) -> ImportRecord | None:
        if not hasattr(self, "imp_tree") or not self.static_prog:
            return None
        sel = self.imp_tree.selection()
        if not sel:
            return None
        try:
            idx = int(sel[0])
            if 0 <= idx < len(self.static_prog.imports):
                return self.static_prog.imports[idx]
        except ValueError:
            pass
        return None

    def _on_imp_right_click(self, e):
        row = self.imp_tree.identify_row(e.y)
        if row:
            self.imp_tree.selection_set(row)
            self.imp_menu.tk_popup(e.x_root, e.y_root)

    def _on_imp_double_click(self, _e):
        irec = self._get_selected_import_record()
        if not irec:
            return
        xrefs = self.xref_engine.get_import_xrefs(irec)
        if len(xrefs) == 1:
            target = (
                self.addr_mapper.static_to_runtime(xrefs[0].from_addr)
                if self.view_mode == "dynamic"
                else xrefs[0].from_addr
            )
            self._jump_or_load_map_address(hex(target))
        elif len(xrefs) > 1:
            self._open_xrefs_window(f"Import {irec.name} ({irec.plt_hex})", prebuilt_entries=xrefs)
        elif irec.plt_addr is not None:
            self._ctx_jump_import_plt()

    def _ctx_xrefs_from_import(self):
        irec = self._get_selected_import_record()
        if not irec:
            return
        xrefs = self.xref_engine.get_import_xrefs(irec)
        self._open_xrefs_window(f"Import {irec.name} (PLT: {irec.plt_hex}, GOT: {irec.got_hex})", prebuilt_entries=xrefs)

    def _ctx_jump_import_plt(self):
        irec = self._get_selected_import_record()
        if not irec or irec.plt_addr is None:
            messagebox.showinfo("Stub PLT assente", "Questo simbolo è invocato direttamente tramite GOT (-fno-plt).", parent=self.root)
            return
        target = (
            self.addr_mapper.static_to_runtime(irec.plt_addr)
            if self.view_mode == "dynamic"
            else irec.plt_addr
        )
        self._jump_or_load_map_address(hex(target))

    def _ctx_bp_import_plt(self):
        irec = self._get_selected_import_record()
        if irec and irec.plt_addr is not None:
            self._toggle_breakpoint_at(irec.plt_addr)
