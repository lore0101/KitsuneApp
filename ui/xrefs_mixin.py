from __future__ import annotations

import re
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

from static_engine import DataAccessRecord, ImportRecord, StaticAnalyzer, StringRecord, XrefEntry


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


class VariableAccessDialog(tk.Toplevel):
    """
    Finestra dedicata 'Chi tocca questa variabile?' (Stile Cheat Engine + x64dbg):
    - Scheda 1 (Statico): tutte le istruzioni del binario che SCRIVONO, INCREMENTANO/MODIFICANO,
      LEGGONO, CONFRONTANO o prendono l'indirizzo (LEA) della variabile (globale o di stack).
    - Scheda 2 (Live GDB): monitor in tempo reale basato su Hardware Watchpoint con contatore
      di hit, istruzione ($rip) e cambio valore (Old -> New).
    """

    def __init__(
        self,
        parent: tk.Tk,
        target_title: str,
        watch_expr: str,
        static_rows: list[dict],
        on_jump,
        on_toggle_bp,
        on_nop_addr,
        on_start_monitor,
        on_stop_monitor,
        on_close_cb=None,
        live_available: bool = False,
        size_bytes: int = 4,
    ):
        super().__init__(parent)
        self.title(f"🔎 Chi tocca: {target_title}")
        self.geometry("940x520")
        self.minsize(680, 380)
        self.configure(bg=parent.cget("bg"))
        self.transient(parent)
        self.lift()

        self.target_title = target_title
        self.watch_expr = watch_expr
        self.static_rows = static_rows
        self.on_jump = on_jump
        self.on_toggle_bp = on_toggle_bp
        self.on_nop_addr = on_nop_addr
        self.on_start_monitor = on_start_monitor
        self.on_stop_monitor = on_stop_monitor
        self.on_close_cb = on_close_cb
        self.size_bytes = size_bytes if size_bytes in (1, 2, 4, 8) else 4

        self.filter_kind_var = tk.StringVar(value="ALL")
        self.search_var = tk.StringVar()
        self.live_status_var = tk.StringVar(
            value=(
                "Pronto: avvia il Monitor Live per catturare ogni accesso/modifica in esecuzione (Hardware Watchpoint)."
                if live_available
                else "GDB offline: l'analisi statica è già completa! Avvia il processo per attivare il Monitor Live."
            )
        )
        # Mappa insn_addr_hex -> {"count", "kind", "addr", "func", "asm", "change"}
        self.live_hits: dict[str, dict] = {}
        self.active_monitor_mode: str | None = None

        self._build_ui(live_available)
        self.protocol("WM_DELETE_WINDOW", self._handle_close)
        self.bind("<Escape>", lambda _e: self._handle_close())
        self._render_static_rows()

    def _build_ui(self, live_available: bool) -> None:
        frm = ttk.Frame(self, padding=10)
        frm.pack(fill="both", expand=True)

        # Intestazione riassuntiva con contatori semantici
        n_mod = sum(1 for r in self.static_rows if r["kind"] in ("WRITE", "MODIFY"))
        n_rd = sum(1 for r in self.static_rows if r["kind"] in ("READ", "COMPARE"))
        n_ptr = sum(1 for r in self.static_rows if r["kind"] == "ADDR")

        hdr = ttk.Frame(frm)
        hdr.pack(fill="x", pady=(0, 8))
        ttk.Label(
            hdr,
            text=f"🔎 Variabile: {self.target_title}",
            font=("Monospace", 10, "bold"),
        ).pack(side="left")
        ttk.Label(
            hdr,
            text=f"✏ {n_mod} Scritture/Modifiche   •   👁 {n_rd} Letture/Confronti   •   🔗 {n_ptr} Puntatori",
            font=("Sans", 9, "bold"),
        ).pack(side="right")

        self.nb = ttk.Notebook(frm)
        self.nb.pack(fill="both", expand=True)

        # --- TAB 1: ACCESSI STATICI ---
        tab_st = ttk.Frame(self.nb, padding=6)
        self.nb.add(tab_st, text=f"📘 Accessi Statici ({len(self.static_rows)})")

        fbar = ttk.Frame(tab_st)
        fbar.pack(fill="x", pady=(0, 6))
        for fval, flbl in (
            ("ALL", "Tutti"),
            ("WRITES", "✏ Scrive / Modifica"),
            ("READS", "👁 Legge / Confronta"),
            ("ADDR", "🔗 Puntatore (LEA)"),
        ):
            ttk.Radiobutton(
                fbar,
                text=flbl,
                variable=self.filter_kind_var,
                value=fval,
                command=self._render_static_rows,
            ).pack(side="left", padx=(0, 10))

        ttk.Entry(fbar, textvariable=self.search_var, width=20).pack(side="right")
        ttk.Label(fbar, text="Filtra:").pack(side="right", padx=(0, 5))
        self.search_var.trace_add("write", lambda *_: self._render_static_rows())

        st_wrap = ttk.Frame(tab_st)
        st_wrap.pack(fill="both", expand=True)
        self.st_tree = ttk.Treeview(
            st_wrap,
            columns=("badge", "detail", "addr", "func", "asm"),
            show="headings",
        )
        for col, lbl, w, anc in (
            ("badge", "Tipo", 115, "center"),
            ("detail", "Azione", 170, "w"),
            ("addr", "Indirizzo", 125, "w"),
            ("func", "Funzione", 140, "w"),
            ("asm", "Istruzione Assembly", 340, "w"),
        ):
            self.st_tree.heading(col, text=lbl)
            self.st_tree.column(col, width=w, anchor=anc)
        st_vs = ttk.Scrollbar(st_wrap, orient="vertical", command=self.st_tree.yview)
        self.st_tree.configure(yscrollcommand=st_vs.set)
        self.st_tree.pack(side="left", fill="both", expand=True)
        st_vs.pack(side="right", fill="y")
        self.st_tree.bind("<Double-1>", lambda _e: self._jump_selected(self.st_tree, 2))
        self.st_tree.bind("<Return>", lambda _e: self._jump_selected(self.st_tree, 2))

        # --- TAB 2: MONITOR LIVE (GDB HARDWARE WATCHPOINT) ---
        tab_lv = ttk.Frame(self.nb, padding=6)
        self.nb.add(tab_lv, text="⚡ Monitor Live (Watchpoint)")

        lbar = ttk.Frame(tab_lv)
        lbar.pack(fill="x", pady=(0, 6))
        self.btn_mon_all = ttk.Button(
            lbar,
            text="▶ Monitora Tutti gli Accessi (R/W)",
            style="Accent.TButton",
            command=lambda: self._start_live("access"),
        )
        self.btn_mon_all.pack(side="left", padx=(0, 6))
        self.btn_mon_wr = ttk.Button(
            lbar,
            text="▶ Solo Scritture (Write)",
            command=lambda: self._start_live("write"),
        )
        self.btn_mon_wr.pack(side="left", padx=(0, 6))
        self.btn_mon_stop = ttk.Button(
            lbar,
            text="⏹ Ferma",
            command=self._stop_live,
            state="disabled",
        )
        self.btn_mon_stop.pack(side="left", padx=(0, 6))
        ttk.Button(lbar, text="🧹 Pulisci", command=self._clear_live).pack(side="right")

        ttk.Label(tab_lv, textvariable=self.live_status_var, font=("Sans", 8, "italic")).pack(anchor="w", pady=(0, 5))

        lv_wrap = ttk.Frame(tab_lv)
        lv_wrap.pack(fill="both", expand=True)
        self.lv_tree = ttk.Treeview(
            lv_wrap,
            columns=("count", "kind", "addr", "func", "asm", "change"),
            show="headings",
        )
        for col, lbl, w, anc in (
            ("count", "Hit", 55, "center"),
            ("kind", "Accesso", 95, "center"),
            ("addr", "Indirizzo ($rip)", 135, "w"),
            ("func", "Funzione", 130, "w"),
            ("asm", "Istruzione", 290, "w"),
            ("change", "Cambio Valore", 175, "w"),
        ):
            self.lv_tree.heading(col, text=lbl)
            self.lv_tree.column(col, width=w, anchor=anc)
        lv_vs = ttk.Scrollbar(lv_wrap, orient="vertical", command=self.lv_tree.yview)
        self.lv_tree.configure(yscrollcommand=lv_vs.set)
        self.lv_tree.pack(side="left", fill="both", expand=True)
        lv_vs.pack(side="right", fill="y")
        self.lv_tree.bind("<Double-1>", lambda _e: self._jump_selected(self.lv_tree, 2))
        self.lv_tree.bind("<Return>", lambda _e: self._jump_selected(self.lv_tree, 2))

        if not self.static_rows and live_available:
            self.nb.select(tab_lv)

        # Barra azioni rapide in basso (funziona sulla scheda attiva)
        bottom = ttk.Frame(frm, padding=(0, 8, 0, 0))
        bottom.pack(fill="x")
        ttk.Button(bottom, text="↗ Vai all'istruzione", style="Accent.TButton", command=self._act_jump).pack(side="left", padx=(0, 6))
        ttk.Button(bottom, text="● Breakpoint [F2]", command=self._act_bp).pack(side="left", padx=(0, 6))
        ttk.Button(bottom, text="⊘ NOP Istruzione", command=self._act_nop).pack(side="left", padx=(0, 6))
        ttk.Button(bottom, text="Chiudi [Esc]", command=self._handle_close).pack(side="right")

    def _active_tree_and_addr(self) -> str | None:
        cur_tab = self.nb.index(self.nb.select())
        tree = self.st_tree if cur_tab == 0 else self.lv_tree
        sel = tree.selection()
        if not sel:
            return None
        vals = tree.item(sel[0], "values")
        return str(vals[2]) if len(vals) >= 3 else None

    def _jump_selected(self, tree: ttk.Treeview, addr_col_idx: int) -> None:
        sel = tree.selection()
        if not sel:
            return
        vals = tree.item(sel[0], "values")
        if len(vals) > addr_col_idx and vals[addr_col_idx]:
            self.on_jump(str(vals[addr_col_idx]))

    def _act_jump(self) -> None:
        addr = self._active_tree_and_addr()
        if addr:
            self.on_jump(addr)

    def _act_bp(self) -> None:
        addr = self._active_tree_and_addr()
        if addr:
            self.on_toggle_bp(addr)

    def _act_nop(self) -> None:
        addr = self._active_tree_and_addr()
        if addr:
            self.on_nop_addr(addr)

    def _render_static_rows(self) -> None:
        flt = self.search_var.get().strip().lower()
        mode = self.filter_kind_var.get()
        for iid in self.st_tree.get_children():
            self.st_tree.delete(iid)
        for row in self.static_rows:
            k = row["kind"]
            if mode == "WRITES" and k not in ("WRITE", "MODIFY"):
                continue
            if mode == "READS" and k not in ("READ", "COMPARE"):
                continue
            if mode == "ADDR" and k != "ADDR":
                continue
            vals = (row["badge"], row["detail"], row["addr"], row["func"], row["asm"])
            if not flt or any(flt in str(v).lower() for v in vals):
                self.st_tree.insert("", "end", values=vals)

    def _start_live(self, mode: str) -> None:
        if not self.watch_expr:
            messagebox.showwarning("Indirizzo non disponibile", "Questa variabile non ha un indirizzo RAM monitorabile.", parent=self)
            return
        ok, msg = self.on_start_monitor(self.watch_expr, mode, self.size_bytes, self.target_title)
        self.live_status_var.set(msg)
        if ok:
            self.active_monitor_mode = mode
            self.btn_mon_stop.config(state="normal")

    def _stop_live(self) -> None:
        self.on_stop_monitor(self.watch_expr)
        self.active_monitor_mode = None
        self.btn_mon_stop.config(state="disabled")
        self.live_status_var.set("Monitor Live fermato.")

    def _clear_live(self) -> None:
        self.live_hits.clear()
        for iid in self.lv_tree.get_children():
            self.lv_tree.delete(iid)

    def record_live_hit(self, access_badge: str, insn_addr: str, func_name: str, asm_code: str, change_txt: str) -> None:
        key = insn_addr or asm_code
        entry = self.live_hits.get(key)
        if entry is None:
            entry = {
                "count": 1,
                "kind": access_badge,
                "addr": insn_addr,
                "func": func_name,
                "asm": asm_code,
                "change": change_txt,
            }
            self.live_hits[key] = entry
        else:
            entry["count"] += 1
            entry["kind"] = access_badge
            if change_txt:
                entry["change"] = change_txt
            if asm_code:
                entry["asm"] = asm_code

        for iid in self.lv_tree.get_children():
            self.lv_tree.delete(iid)
        ordered = sorted(self.live_hits.values(), key=lambda e: (-e["count"], e["addr"]))
        for e in ordered:
            self.lv_tree.insert(
                "",
                "end",
                values=(str(e["count"]), e["kind"], e["addr"], e["func"], e["asm"], e["change"]),
            )
        total_hits = sum(e["count"] for e in self.live_hits.values())
        self.nb.tab(1, text=f"⚡ Monitor Live ({total_hits} hit)")
        self.live_status_var.set(f"Ultimo accesso catturato @ {insn_addr} ({func_name}): {change_txt or access_badge}")

    def _handle_close(self) -> None:
        if self.on_close_cb:
            self.on_close_cb(self)
        self.destroy()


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

    # ------------------------------------------------------------------
    # "Chi tocca questa variabile?" (Analisi Statica + Monitor Live)
    # ------------------------------------------------------------------
    def _format_access_records(self, records: list[DataAccessRecord]) -> list[dict]:
        out: list[dict] = []
        if not self.static_prog:
            return out
        is_dyn = self.view_mode == "dynamic"
        for rec in records:
            ins = self.static_prog.insns_by_addr.get(rec.insn_addr)
            fn = self.static_prog.functions_by_addr.get(rec.func_addr)
            func_disp = (
                self.project_db.display_func_name(fn.orig_name, fn.start_addr)
                if fn
                else hex(rec.func_addr)
            )
            disp_addr = (
                hex(self.addr_mapper.static_to_runtime(rec.insn_addr))
                if is_dyn
                else hex(rec.insn_addr)
            )
            asm_disp = self.project_db.format_static_insn(ins) if ins else ""
            out.append({
                "kind": rec.access_kind,
                "badge": rec.badge,
                "detail": rec.detail,
                "addr": disp_addr,
                "static_addr": rec.insn_addr,
                "func": func_disp,
                "asm": asm_disp,
            })
        return out

    def _open_variable_access_dialog(
        self,
        title_label: str,
        static_addr: int | None = None,
        runtime_expr: str | None = None,
        stack_func_addr: int | None = None,
        stack_key: str | None = None,
        size_bytes: int = 4,
    ) -> None:
        records: list[DataAccessRecord] = []
        if stack_func_addr is not None and stack_key and hasattr(self, "xref_engine"):
            records = self.xref_engine.find_stack_var_accesses(stack_func_addr, stack_key)
        elif static_addr is not None and hasattr(self, "xref_engine"):
            records = self.xref_engine.find_global_var_accesses(static_addr, size_bytes=size_bytes)

        rows = self._format_access_records(records)
        watch_expr = runtime_expr or (
            hex(self.addr_mapper.static_to_runtime(static_addr))
            if static_addr is not None
            else ""
        )
        live_ok = bool(self.gdb.alive and self.program_running)

        if not hasattr(self, "_open_var_access_dialogs"):
            self._open_var_access_dialogs: list[VariableAccessDialog] = []

        def _nop_at(addr_str: str) -> None:
            parsed = self.addr_mapper.parse_address(addr_str)
            if parsed is None:
                return
            st_a, _ = self.addr_mapper.normalize_address(parsed)
            ins = self.static_prog.insns_by_addr.get(st_a) if (self.static_prog and st_a is not None) else None
            sz = ins.size if ins else 1
            live_ram = bool(self.gdb.alive and self.program_running)
            self._apply_instruction_patch(addr_str, [0x90] * sz, f"nop x{sz}", persist=(not live_ram or self.view_mode == "static"))

        def _start_mon(w_expr: str, mode: str, sz: int, note: str) -> tuple[bool, str]:
            self._create_watchpoint(w_expr, mode, sz, f"Monitor: {note}")
            if self.gdb.alive and self.program_running:
                return True, f"Monitor Live attivo ({mode}) su {w_expr} — premi F9/F8 per catturare gli accessi!"
            return True, f"Watchpoint salvato offline ({mode}) su {w_expr} — si attiverà all'avvio di GDB."

        def _stop_mon(w_expr: str) -> None:
            parsed = self.addr_mapper.parse_address(w_expr)
            st_a = self.addr_mapper.normalize_address(parsed)[0] if parsed is not None else None
            for idx in range(len(self.project_db.watchpoints) - 1, -1, -1):
                wp = self.project_db.watchpoints[idx]
                if (st_a is not None and wp.static_addr == st_a) or wp.expr == w_expr:
                    self.project_db.remove_watchpoint(idx)
            if self.gdb.alive and self.program_running:
                self.refresh_all()
            else:
                self._render_offline_bp_watchpoints()

        def _on_close(d: VariableAccessDialog) -> None:
            if d in self._open_var_access_dialogs:
                self._open_var_access_dialogs.remove(d)

        dlg = VariableAccessDialog(
            self.root,
            target_title=title_label,
            watch_expr=watch_expr,
            static_rows=rows,
            on_jump=self._jump_or_load_map_address,
            on_toggle_bp=self._toggle_breakpoint_at,
            on_nop_addr=_nop_at,
            on_start_monitor=_start_mon,
            on_stop_monitor=_stop_mon,
            on_close_cb=_on_close,
            live_available=live_ok,
            size_bytes=size_bytes,
        )
        self._open_var_access_dialogs.append(dlg)

    def _dispatch_live_var_access_hit(
        self,
        access_badge: str,
        insn_addr: str,
        func_name: str,
        asm_code: str,
        change_txt: str,
        var_label: str = "var",
    ) -> None:
        # 1. Aggiorna sempre la scheda permanente dedicata "👁 Accessi Var" nella GUI principale!
        self._record_var_access_in_tab(access_badge, var_label, insn_addr, func_name, asm_code, change_txt)

        # 2. Aggiorna anche eventuali finestre popup VariableAccessDialog aperte
        dlgs = getattr(self, "_open_var_access_dialogs", None)
        if not dlgs:
            return
        alive: list[VariableAccessDialog] = []
        for d in dlgs:
            try:
                if d.winfo_exists():
                    d.record_live_hit(access_badge, insn_addr, func_name, asm_code, change_txt)
                    alive.append(d)
            except Exception:
                continue
        self._open_var_access_dialogs = alive

    def _record_var_access_in_tab(
        self,
        access_badge: str,
        var_label: str,
        insn_addr: str,
        func_name: str,
        asm_code: str,
        change_txt: str,
    ) -> None:
        if not hasattr(self, "var_summary_tree"):
            return
        key = (var_label, insn_addr or asm_code)
        entry = self.var_access_summary.get(key)
        if entry is None:
            entry = {
                "hits": 1,
                "kind": access_badge,
                "var": var_label,
                "change": change_txt or "-",
                "func": func_name,
                "addr": insn_addr,
                "asm": asm_code,
            }
            self.var_access_summary[key] = entry
        else:
            entry["hits"] += 1
            entry["kind"] = access_badge
            if change_txt:
                entry["change"] = change_txt
            if asm_code:
                entry["asm"] = asm_code

        seq_no = len(self.var_access_events) + 1
        ev = {
            "seq": seq_no,
            "kind": access_badge,
            "var": var_label,
            "change": change_txt or "-",
            "func": func_name,
            "addr": insn_addr,
        }
        self.var_access_events.append(ev)

        # Aggiorna tabella aggregata "Chi & Quante volte" (ordinata per numero di Hit decrescente)
        for iid in self.var_summary_tree.get_children():
            self.var_summary_tree.delete(iid)
        ordered = sorted(self.var_access_summary.values(), key=lambda e: (-e["hits"], e["addr"]))
        for e in ordered:
            self.var_summary_tree.insert(
                "",
                "end",
                values=(str(e["hits"]), e["kind"], e["var"], e["change"], e["func"], e["addr"], e["asm"]),
            )

        # Inserisce l'ultimo evento in cima alla cronologia
        self.var_log_tree.insert(
            "",
            0,
            values=(f"#{ev['seq']}", ev["kind"], ev["var"], ev["change"], ev["func"], ev["addr"]),
        )

        # Banner visivo evidente + badge contatore sulla scheda + auto-apertura opzionale
        p = self.palette
        chg_part = f"  •  {change_txt}" if change_txt else ""
        alert_txt = (
            f"⚡ VARIABILE TOCCATA ({entry['hits']}x): {var_label}{chg_part}  •  "
            f"da {func_name} @ {insn_addr}"
        )
        self.var_alert_var.set(alert_txt)
        self.var_alert_frame.config(bg=p["orange_soft"], highlightbackground=p["orange"])
        self.lbl_var_alert.config(bg=p["orange_soft"], fg=p["orange_fg"])
        self.status_var.set(alert_txt)

        if hasattr(self, "top_right_nb") and hasattr(self, "tab_var_watch_frame"):
            vw_base = self.tr.t("tab_var_watch")
            self.top_right_nb.tab(self.tab_var_watch_frame, text=f"👁 {vw_base} ({seq_no})")
            if self.var_auto_focus_var.get():
                self.top_right_nb.select(self.tab_var_watch_frame)

    def _clear_var_access_tab(self) -> None:
        self.var_access_summary.clear()
        self.var_access_events.clear()
        if hasattr(self, "var_summary_tree"):
            for iid in self.var_summary_tree.get_children():
                self.var_summary_tree.delete(iid)
        if hasattr(self, "var_log_tree"):
            for iid in self.var_log_tree.get_children():
                self.var_log_tree.delete(iid)
        p = self.palette
        self.var_alert_var.set("In attesa di accessi ai Watchpoint… (crea un Watchpoint e premi F9)")
        if hasattr(self, "var_alert_frame"):
            self.var_alert_frame.config(bg=p["bg_header"], highlightbackground=p["border"])
            self.lbl_var_alert.config(bg=p["bg_header"], fg=p["text_muted"])
        if hasattr(self, "top_right_nb") and hasattr(self, "tab_var_watch_frame"):
            self.top_right_nb.tab(self.tab_var_watch_frame, text=f"👁 {self.tr.t('tab_var_watch')}")

    def _vw_selected_addr(self) -> str | None:
        if hasattr(self, "var_summary_tree"):
            sel = self.var_summary_tree.selection()
            if sel:
                vals = self.var_summary_tree.item(sel[0], "values")
                if len(vals) >= 6 and vals[5]:
                    return str(vals[5])
        if hasattr(self, "var_log_tree"):
            sel = self.var_log_tree.selection()
            if sel:
                vals = self.var_log_tree.item(sel[0], "values")
                if len(vals) >= 6 and vals[5]:
                    return str(vals[5])
        return None

    def _vw_selected_var_addr(self) -> str | None:
        if not hasattr(self, "var_summary_tree"):
            return None
        sel = self.var_summary_tree.selection()
        if not sel:
            return None
        vals = self.var_summary_tree.item(sel[0], "values")
        if vals and len(vals) >= 3:
            var_txt = str(vals[2])
            m = re.search(r"(0x[0-9a-fA-F]+)", var_txt)
            if m:
                return m.group(1)
        return None

    def _on_vw_right_click(self, e) -> None:
        if not hasattr(self, "var_summary_tree"):
            return
        row = self.var_summary_tree.identify_row(e.y)
        if not row:
            return
        self.var_summary_tree.selection_set(row)
        if not hasattr(self, "vw_ctx_menu"):
            self.vw_ctx_menu = tk.Menu(self.root, tearoff=0)
            self.vw_ctx_menu.add_command(
                label="🔍 Vedi Target / Flag in Memoria (Hex Dump)",
                command=self._vw_view_target_hex,
            )
            self.vw_ctx_menu.add_command(
                label="📋 Ispeziona Target Live (ASCII / Hex / Puntatori)",
                command=self._vw_inspect_target_live,
            )
            self.vw_ctx_menu.add_separator()
            self.vw_ctx_menu.add_command(label="↗ Vai a questa istruzione nel Disassembly", command=self._vw_jump_selected)
            self.vw_ctx_menu.add_command(label="● Breakpoint su questa istruzione", command=self._vw_bp_selected)
            self.vw_ctx_menu.add_command(label="⊘ Sostituisci istruzione con NOP", command=self._vw_nop_selected)
        self.vw_ctx_menu.tk_popup(e.x_root, e.y_root)

    def _vw_view_target_hex(self) -> None:
        t_addr = self._vw_selected_var_addr()
        if not t_addr:
            return
        self._focus_hexdump_tab()
        self._inspect_hex_dump(t_addr)

    def _vw_inspect_target_live(self) -> None:
        t_addr = self._vw_selected_var_addr()
        if not t_addr:
            return
        try:
            a_int = int(t_addr, 16)
        except ValueError:
            return
        st_a, _ = self.addr_mapper.normalize_address(a_int)
        target_st = st_a if st_a is not None else a_int
        if hasattr(self, "open_data_inspector_dialog"):
            self.open_data_inspector_dialog(target_st)
            if self.gdb.alive and not getattr(self, "inferior_busy", False) and hasattr(self, "_request_live_data_inspect"):
                self._request_live_data_inspect(target_st, a_int)

    def _vw_jump_selected(self) -> None:
        addr = self._vw_selected_addr()
        if addr:
            self._jump_or_load_map_address(addr)

    def _vw_jump_from_log(self) -> None:
        sel = self.var_log_tree.selection()
        if not sel:
            return
        vals = self.var_log_tree.item(sel[0], "values")
        if len(vals) >= 6 and vals[5]:
            self._jump_or_load_map_address(str(vals[5]))

    def _vw_bp_selected(self) -> None:
        addr = self._vw_selected_addr()
        if addr:
            self._toggle_breakpoint_at(addr)

    def _vw_nop_selected(self) -> None:
        addr = self._vw_selected_addr()
        if not addr:
            return
        parsed = self.addr_mapper.parse_address(addr)
        if parsed is None:
            return
        st_a, _ = self.addr_mapper.normalize_address(parsed)
        ins = self.static_prog.insns_by_addr.get(st_a) if (self.static_prog and st_a is not None) else None
        sz = ins.size if ins else 1
        live_ram = bool(self.gdb.alive and self.program_running)
        self._apply_instruction_patch(
            addr,
            [0x90] * sz,
            f"nop x{sz}",
            persist=(not live_ram or self.view_mode == "static"),
        )

    def _ctx_who_touches_from_code(self) -> None:
        if not self.selected_item:
            return
        it = self.selected_item
        st_a = it.get("static_addr")
        func_a = it.get("func_addr")
        ins = self.static_prog.insns_by_addr.get(st_a) if (self.static_prog and st_a is not None) else None

        # 1. Variabile globale RIP-relative (es. [rip+0x1fc8] -> access_flag @ 0x140003000)
        if ins and ins.rip_rel_addr is not None:
            ga = ins.rip_rel_addr
            lbl = self.project_db.get_symbol_or_label(ga) or f"var_{ga:x}"
            self._open_variable_access_dialog(f"{lbl} ({hex(ga)})", static_addr=ga, size_bytes=8)
            return

        # 2. Variabile locale di stack ([rbp-0x14] / [rsp+0x20])
        if ins and ins.stack_refs and func_a is not None:
            raw_tok, canon_k, _b, _o = ins.stack_refs[0]
            alias = self.project_db.get_stack_var(func_a, canon_k)
            fn = self.static_prog.functions_by_addr.get(func_a) if self.static_prog else None
            fn_disp = self.project_db.display_func_name(fn.orig_name, func_a) if fn else hex(func_a)
            title = f"{alias} ({raw_tok}) in {fn_disp}" if alias else f"{raw_tok} in {fn_disp}"
            # Espressione runtime GDB per stack var: ($rbp-0x14)
            rt_expr = f"(${canon_k})" if canon_k.startswith(("rbp", "rsp", "ebp", "esp")) else ""
            self._open_variable_access_dialog(
                title,
                runtime_expr=rt_expr,
                stack_func_addr=func_a,
                stack_key=canon_k,
                size_bytes=8,
            )
            return

        # 3. Indirizzo globale immediato (No-PIE)
        if ins and ins.imm_addrs:
            ga = ins.imm_addrs[0]
            lbl = self.project_db.get_symbol_or_label(ga) or f"var_{ga:x}"
            self._open_variable_access_dialog(f"{lbl} ({hex(ga)})", static_addr=ga, size_bytes=8)
            return

        # 4. Fallback: chiedi indirizzo manuale o usa l'indirizzo selezionato
        ask = simpledialog.askstring(
            "Chi tocca questa variabile?",
            "Inserisci l'indirizzo hex della variabile (es. 0x140003000):",
            initialvalue=it.get("addr", ""),
            parent=self.root,
        )
        if not ask or not ask.strip():
            return
        parsed = self.addr_mapper.parse_address(ask.strip())
        if parsed is None:
            return
        st_v, rt_v = self.addr_mapper.normalize_address(parsed)
        lbl = self.project_db.get_symbol_or_label(st_v) if st_v is not None else None
        self._open_variable_access_dialog(
            f"{lbl or 'var'} ({hex(st_v if st_v is not None else rt_v)})",
            static_addr=st_v,
            runtime_expr=hex(rt_v),
            size_bytes=8,
        )

    def _ctx_who_touches_from_dump(self) -> None:
        addr_expr, sel_bytes = self._pending_dump_patch
        parsed = self.addr_mapper.parse_address(addr_expr)
        if parsed is None:
            return
        st_v, rt_v = self.addr_mapper.normalize_address(parsed)
        sz = len(sel_bytes) if len(sel_bytes) in (1, 2, 4, 8) else 4
        lbl = self.project_db.get_symbol_or_label(st_v) if st_v is not None else None
        disp = hex(st_v) if st_v is not None else hex(rt_v)
        self._open_variable_access_dialog(
            f"{lbl} ({disp})" if lbl else disp,
            static_addr=st_v,
            runtime_expr=hex(rt_v),
            size_bytes=sz,
        )

    def _ctx_who_touches_from_reg(self) -> None:
        sel = self.reg_tree.selection()
        if not sel:
            return
        rname, rhex, _ = self.reg_tree.item(sel[0], "values")
        parsed = self.addr_mapper.parse_address(rhex)
        if parsed is None:
            return
        st_v, rt_v = self.addr_mapper.normalize_address(parsed)
        self._open_variable_access_dialog(
            f"${rname} → {hex(rt_v)}",
            static_addr=st_v,
            runtime_expr=hex(rt_v),
            size_bytes=8,
        )
