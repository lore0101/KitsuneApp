import os
import re
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog

from ghidra_backend import GhidraDecompiler
from ui.theme import highlight_asm_line, highlight_c_code


class GhidraMixin:
    def _set_c_placeholder(self):
        status = (
            f"Ghidra: {self.ghidra_headless_path}"
            if self.ghidra_headless_path
            else "Ghidra non configurato (usa '⚙ Impostazioni' o 'Percorso Ghidra...')"
        )
        msg = (
            "// Scheda Decompilatore C (Ghidra Headless)\n"
            f"// {status}\n\n"
            "// 1. Carica un binario ELF\n"
            "// 2. Clicca su '⚙ Decompila (Ghidra)' per estrarre TUTTE le funzioni in C\n"
            "// 3. Gli indirizzi di Ghidra vengono allineati al processo live di GDB.\n"
        )
        self._render_c_raw(msg)

    def _render_c_raw(self, code: str):
        self.c_text.config(state="normal")
        self.c_text.delete("1.0", "end")
        self.c_text.insert("1.0", code)
        highlight_c_code(self.c_text, code)
        self.c_text.config(state="disabled")

    def _render_c_function(self, func_obj: dict):
        self.active_c_func = func_obj
        disp_name = self.symbols.display_func_name(func_obj["name"])
        rt_start = self._to_runtime_hex(func_obj["rel_start"])
        rt_end = self._to_runtime_hex(func_obj["rel_end"])
        header = f"// Funzione: {disp_name}  |  RAM: {rt_start} .. {rt_end}\n"
        raw_body = "\n".join(line_obj["t"] for line_obj in func_obj["lines"])
        body = self.symbols.apply_to_c_code(raw_body)
        self._render_c_raw(header + body)
        self._highlight_current_c_line()

    def _populate_c_func_tree(self):
        for iid in self.c_func_tree.get_children():
            self.c_func_tree.delete(iid)
        for idx, fn in enumerate(self.c_functions):
            disp_name = self.symbols.display_func_name(fn["name"])
            self.c_func_tree.insert("", "end", iid=str(idx), values=(disp_name, self._to_runtime_hex(fn["rel_start"])))
        self.c_count_var.set(f"{len(self.c_functions)} funzioni")

    def _highlight_current_c_line(self):
        self.c_text.config(state="normal")
        self.c_text.tag_remove("current_c_line", "1.0", "end")

        if self.active_c_func and self.current_runtime_rip:
            rip_int = int(self.current_runtime_rip, 16)
            rel_rip = hex(rip_int - self.pie_base) if (self.pie_base and rip_int >= self.pie_base) else self.current_runtime_rip
            matched_line = None
            for idx, line_obj in enumerate(self.active_c_func["lines"], start=2):
                if rel_rip in line_obj["a"]:
                    matched_line = idx
                    break
            if matched_line is not None:
                self.c_text.tag_add("current_c_line", f"{matched_line}.0", f"{matched_line}.end")
                self.c_text.see(f"{max(1, matched_line - 3)}.0")
                self.c_text.see(f"{matched_line}.0")

        self.c_text.config(state="disabled")

    def _pick_ghidra_dir(self):
        folder = filedialog.askdirectory(title="Seleziona la cartella principale di Ghidra (es. ghidra_11.x_PUBLIC)")
        if not folder:
            return
        found = GhidraDecompiler.find_analyze_headless(folder)
        if found:
            self.ghidra_headless_path = found
            self.config.set("ghidra_path", found)
            self._log_gdb(f"[GHIDRA] Salvato in conf/settings.json: {found}\n", "sys")
            self._set_c_placeholder()
        else:
            messagebox.showerror("Ghidra non trovato", "In questa cartella non esiste 'support/analyzeHeadless'.")

    def _get_active_ghidra_profile(self):
        if hasattr(self, "ghidra_profiles") and hasattr(self, "ghidra_profile_var"):
            return self.ghidra_profiles.get_by_name(self.ghidra_profile_var.get())
        return None

    def _on_ghidra_profile_changed(self, _e=None):
        prof = self._get_active_ghidra_profile()
        if prof is not None:
            self.config.set("ghidra_profile", prof.profile_id)
            self.status_var.set(f"Profilo Ghidra selezionato: {prof.name} — {prof.description}")
            if self.binary_path:
                cached = GhidraDecompiler.load_cached(self.binary_path, self.config.conf_dir, profile_id=prof.profile_id)
                if cached is not None:
                    self._on_ghidra_done(True, cached, from_cache=True)

    def _open_ghidra_profiles_dialog(self):
        """Finestra di gestione e creazione dei profili di configurazione Ghidra."""
        from ghidra_backend.decompiler import GhidraProfile
        from ui.theme import get_palette
        import tkinter as tk
        from tkinter import ttk

        dlg = tk.Toplevel(self.root)
        dlg.title("⚙ Profili Configurazione Ghidra")
        dlg.geometry("600x560")
        dlg.transient(self.root)
        dlg.grab_set()
        p = get_palette(getattr(self, "theme_name", "dark"))
        dlg.configure(bg=p["bg_app"])

        cur = self._get_active_ghidra_profile() or self.ghidra_profiles.get("clean_ctf")

        top = tk.Frame(dlg, bg=p["bg_app"], padx=12, pady=8)
        top.pack(fill=tk.X)
        tk.Label(top, text="Profilo:", bg=p["bg_app"], fg=p["text_main"], font=("Sans", 9, "bold")).pack(side=tk.LEFT)
        sel_var = tk.StringVar(value=cur.name)
        combo = ttk.Combobox(
            top,
            textvariable=sel_var,
            values=[pr.name for pr in self.ghidra_profiles.list_profiles()],
            state="readonly",
            width=30,
        )
        combo.pack(side=tk.LEFT, padx=(6, 6))

        name_var = tk.StringVar(value=cur.name)
        desc_var = tk.StringVar(value=cur.description)
        v_nocast = tk.BooleanVar(value=cur.no_cast_printing)
        v_elim = tk.BooleanVar(value=cur.eliminate_unreachable)
        v_pred = tk.BooleanVar(value=cur.simplify_predication)
        v_ro = tk.BooleanVar(value=cur.respect_readonly)
        v_warn = tk.BooleanVar(value=cur.warn_unreachable)
        v_inplace = tk.BooleanVar(value=cur.in_place_ops)
        v_nullp = tk.BooleanVar(value=cur.null_printing)
        v_conv = tk.BooleanVar(value=cur.convention_print)
        v_intfmt = tk.StringVar(value=cur.integer_format)
        v_style = tk.StringVar(value=cur.simplification_style)
        v_maxw = tk.IntVar(value=cur.max_width)
        v_to = tk.IntVar(value=cur.func_timeout_sec)

        def _load_prof(_e=None):
            pr = self.ghidra_profiles.get_by_name(sel_var.get())
            name_var.set(pr.name)
            desc_var.set(pr.description)
            v_nocast.set(pr.no_cast_printing)
            v_elim.set(pr.eliminate_unreachable)
            v_pred.set(pr.simplify_predication)
            v_ro.set(pr.respect_readonly)
            v_warn.set(pr.warn_unreachable)
            v_inplace.set(pr.in_place_ops)
            v_nullp.set(pr.null_printing)
            v_conv.set(pr.convention_print)
            v_intfmt.set(pr.integer_format)
            v_style.set(pr.simplification_style)
            v_maxw.set(pr.max_width)
            v_to.set(pr.func_timeout_sec)

        combo.bind("<<ComboboxSelected>>", _load_prof)

        def _new_custom():
            name_var.set("Profilo Custom")
            desc_var.set("Configurazione personalizzata utente")
            v_nocast.set(True)
            v_elim.set(True)
            v_pred.set(True)
            v_ro.set(True)
            v_warn.set(False)
            v_inplace.set(True)
            v_nullp.set(True)
            v_conv.set(False)
            v_intfmt.set("best")
            v_style.set("decompile")
            v_maxw.set(130)
            v_to.set(25)

        ttk.Button(top, text="+ Nuovo", command=_new_custom).pack(side=tk.LEFT, padx=2)

        def _del_prof():
            pr = self.ghidra_profiles.get_by_name(sel_var.get())
            if pr.builtin:
                messagebox.showinfo("Profilo integrato", "I profili integrati non possono essere eliminati.", parent=dlg)
                return
            self.ghidra_profiles.delete(pr.profile_id)
            names = [x.name for x in self.ghidra_profiles.list_profiles()]
            combo["values"] = names
            self.ghidra_profile_combo["values"] = names
            sel_var.set(names[0])
            _load_prof()

        ttk.Button(top, text="✕ Elimina", command=_del_prof).pack(side=tk.LEFT, padx=2)

        body = tk.Frame(dlg, bg=p["bg_surface"], padx=12, pady=10)
        body.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 8))

        r1 = tk.Frame(body, bg=p["bg_surface"])
        r1.pack(fill=tk.X, pady=(0, 6))
        tk.Label(r1, text="Nome profilo:", bg=p["bg_surface"], fg=p["text_muted"], width=14, anchor="w").pack(side=tk.LEFT)
        tk.Entry(r1, textvariable=name_var, bg=p["bg_elevated"], fg=p["text_main"], insertbackground=p["text_main"], relief=tk.FLAT).pack(side=tk.LEFT, fill=tk.X, expand=True)

        r2 = tk.Frame(body, bg=p["bg_surface"])
        r2.pack(fill=tk.X, pady=(0, 8))
        tk.Label(r2, text="Descrizione:", bg=p["bg_surface"], fg=p["text_muted"], width=14, anchor="w").pack(side=tk.LEFT)
        tk.Entry(r2, textvariable=desc_var, bg=p["bg_elevated"], fg=p["text_main"], insertbackground=p["text_main"], relief=tk.FLAT).pack(side=tk.LEFT, fill=tk.X, expand=True)

        for lbl, var in (
            ("✨ Nascondi cast superflui (NoCastPrinting — codice molto più pulito)", v_nocast),
            ("⚡ Operatori compatti +=, ^=, *= (InPlaceOps)", v_inplace),
            ("🎯 Stampa NULL al posto di (void *)0x0 (NullPrinting)", v_nullp),
            ("🏷 Mostra convenzioni di chiamata __cdecl/__fastcall (ConventionPrint)", v_conv),
            ("🧹 Elimina codice non raggiungibile (EliminateUnreachable)", v_elim),
            ("🔀 Semplifica predicati / if-else (SimplifyPredication)", v_pred),
            ("📘 Risolvi costanti e stringhe read-only (RespectReadOnly)", v_ro),
            ("⚠ Mostra commenti di warning su codice morto (WarnUnreachable)", v_warn),
        ):
            ttk.Checkbutton(body, text=lbl, variable=var).pack(anchor="w", pady=2)

        r3 = tk.Frame(body, bg=p["bg_surface"])
        r3.pack(fill=tk.X, pady=(8, 4))
        tk.Label(r3, text="Formato Numeri:", bg=p["bg_surface"], fg=p["text_muted"]).pack(side=tk.LEFT)
        ttk.Combobox(r3, textvariable=v_intfmt, values=("best", "hex", "dec"), state="readonly", width=8).pack(side=tk.LEFT, padx=(6, 14))
        tk.Label(r3, text="Stile:", bg=p["bg_surface"], fg=p["text_muted"]).pack(side=tk.LEFT)
        ttk.Combobox(r3, textvariable=v_style, values=("decompile", "normalize", "register", "firstpass"), state="readonly", width=11).pack(side=tk.LEFT, padx=(6, 0))

        r4 = tk.Frame(body, bg=p["bg_surface"])
        r4.pack(fill=tk.X, pady=(4, 0))
        tk.Label(r4, text="Larghezza riga (col):", bg=p["bg_surface"], fg=p["text_muted"]).pack(side=tk.LEFT)
        ttk.Spinbox(r4, from_=80, to=220, increment=10, textvariable=v_maxw, width=6).pack(side=tk.LEFT, padx=(6, 14))
        tk.Label(r4, text="Timeout/funz (sec):", bg=p["bg_surface"], fg=p["text_muted"]).pack(side=tk.LEFT)
        ttk.Spinbox(r4, from_=5, to=120, increment=5, textvariable=v_to, width=6).pack(side=tk.LEFT, padx=(6, 0))

        btns = tk.Frame(dlg, bg=p["bg_app"], padx=12, pady=8)
        btns.pack(fill=tk.X)

        def _save_and_use(decompile_now: bool = False):
            nm = name_var.get().strip() or "Custom"
            existing = self.ghidra_profiles.get_by_name(nm)
            pid = existing.profile_id if existing.name == nm else re.sub(r"[^a-z0-9_]+", "_", nm.lower()).strip("_") or "custom"
            prof = GhidraProfile(
                profile_id=pid,
                name=nm,
                description=desc_var.get().strip(),
                no_cast_printing=v_nocast.get(),
                eliminate_unreachable=v_elim.get(),
                simplify_predication=v_pred.get(),
                respect_readonly=v_ro.get(),
                warn_unreachable=v_warn.get(),
                in_place_ops=v_inplace.get(),
                null_printing=v_nullp.get(),
                convention_print=v_conv.get(),
                integer_format=v_intfmt.get() or "best",
                max_width=int(v_maxw.get()),
                func_timeout_sec=int(v_to.get()),
                simplification_style=v_style.get() or "decompile",
                builtin=existing.builtin if existing.name == nm else False,
            )
            self.ghidra_profiles.upsert(prof)
            names = [x.name for x in self.ghidra_profiles.list_profiles()]
            self.ghidra_profile_combo["values"] = names
            self.ghidra_profile_var.set(prof.name)
            self.config.set("ghidra_profile", prof.profile_id)
            dlg.destroy()
            if decompile_now and self.binary_path:
                self._start_ghidra_decompile(force_refresh=True)

        ttk.Button(btns, text="Chiudi", command=dlg.destroy).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(btns, text="💾 Salva e Usa", command=lambda: _save_and_use(False)).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(btns, text="⚙ Salva & Decompila Ora", style="Accent.TButton", command=lambda: _save_and_use(True)).pack(side=tk.RIGHT)

    def _start_ghidra_decompile(self, force_refresh: bool = False):
        if not self.binary_path:
            messagebox.showwarning("Nessun binario", "Carica prima un file binario.")
            return
        if self.decompiling:
            return

        prof = self._get_active_ghidra_profile()
        pid = prof.profile_id if prof else "standard"
        if not force_refresh:
            cached = GhidraDecompiler.load_cached(self.binary_path, self.config.conf_dir, profile_id=pid)
            if cached is not None:
                self._on_ghidra_done(True, cached, from_cache=True)
                return

        if not self.ghidra_headless_path or not os.path.isfile(self.ghidra_headless_path):
            auto_found = GhidraDecompiler.find_analyze_headless()
            if auto_found:
                self.ghidra_headless_path = auto_found
                self.config.set("ghidra_path", auto_found)
            else:
                self._pick_ghidra_dir()
                if not self.ghidra_headless_path or not os.path.isfile(self.ghidra_headless_path):
                    return

        self.decompiling = True
        self.btn_decompile.config(state="disabled")
        if hasattr(self, "cfg_view") and self.cfg_view is not None:
            self.cfg_view.set_ghidra_busy(True)
        pname = prof.name if prof else "Standard"
        self.status_var.set(f"Analisi CFG + Decompilazione C con Ghidra ({pname}) in corso...")
        self._render_c_raw(f"// Analisi CFG + Decompilazione Ghidra [{pname}] in corso...\n// Puoi continuare a usare GDB e il Grafo CFG statico nel frattempo.\n")

        timeout_sec = int(self.config.get("ghidra_timeout", 120))
        threading.Thread(
            target=self._ghidra_worker,
            args=(self.binary_path, self.ghidra_headless_path, self.is_pie, timeout_sec, force_refresh, prof),
            daemon=True,
            name="Ghidra-Worker",
        ).start()

    def _ghidra_worker(
        self,
        bin_path: str,
        headless_bin: str,
        is_pie: bool,
        timeout_sec: int,
        force_refresh: bool = False,
        profile=None,
    ):
        ok, payload = GhidraDecompiler.decompile_binary(
            bin_path,
            headless_bin,
            is_pie=is_pie,
            timeout=timeout_sec,
            cache_dir=self.config.conf_dir,
            force_refresh=force_refresh,
            profile=profile,
        )
        self.root.after(0, self._on_ghidra_done, ok, payload, False)

    @staticmethod
    def normalize_ghidra_functions(payload: list[dict]) -> list[dict]:
        normalized = []
        for fn in payload:
            rs_int = int(fn["rel_start"], 16) if isinstance(fn["rel_start"], str) else int(fn["rel_start"])
            re_int = int(fn["rel_end"], 16) if isinstance(fn["rel_end"], str) else int(fn["rel_end"])
            rs = hex(rs_int)
            re_hex = hex(re_int)
            norm_lines = []
            for lo in fn.get("lines", []):
                addrs = []
                for x in lo.get("a", []):
                    try:
                        addrs.append(hex(int(x, 16) if isinstance(x, str) else int(x)))
                    except (ValueError, TypeError):
                        continue
                norm_lines.append({"t": lo.get("t", ""), "a": addrs})

            norm_blocks = []
            for blk in fn.get("blocks", []):
                try:
                    b_start = int(blk["start"], 16) if isinstance(blk["start"], str) else int(blk["start"])
                    b_end = int(blk["end"], 16) if isinstance(blk["end"], str) else int(blk["end"])
                except (KeyError, ValueError, TypeError):
                    continue
                succs = []
                for s in blk.get("succs", []):
                    try:
                        to_int = int(s["to"], 16) if isinstance(s["to"], str) else int(s["to"])
                    except (KeyError, ValueError, TypeError):
                        continue
                    kind = s.get("kind", "jmp")
                    if kind not in ("true", "false", "jmp"):
                        kind = "jmp"
                    succs.append({"to": to_int, "kind": kind})
                norm_blocks.append({"start": b_start, "end": b_end, "succs": succs})

            normalized.append({
                "name": fn["name"],
                "rel_start": rs,
                "rel_end": re_hex,
                "rel_start_int": rs_int,
                "rel_end_int": re_int,
                "lines": norm_lines,
                "blocks": norm_blocks,
            })
        normalized.sort(key=lambda x: x["rel_start_int"])
        return normalized

    def _try_autoload_ghidra_cache(self, binary_path: str) -> bool:
        prof = self._get_active_ghidra_profile()
        pid = prof.profile_id if prof else "standard"
        cached = GhidraDecompiler.load_cached(binary_path, self.config.conf_dir, profile_id=pid)
        if cached is None and pid != "standard":
            cached = GhidraDecompiler.load_cached(binary_path, self.config.conf_dir, profile_id="standard")
        if cached is None:
            return False
        self._on_ghidra_done(True, cached, from_cache=True)
        return True

    def find_ghidra_func_for_addr(self, static_addr: int | None) -> dict | None:
        if static_addr is None or not self.c_functions:
            return None
        for fn in self.c_functions:
            if fn["rel_start_int"] == static_addr:
                return fn
        for fn in self.c_functions:
            if fn["rel_start_int"] <= static_addr <= fn["rel_end_int"]:
                return fn
        return None

    def _on_ghidra_done(self, ok: bool, payload, from_cache: bool = False):
        self.decompiling = False
        self.btn_decompile.config(state="normal")
        if hasattr(self, "cfg_view") and self.cfg_view is not None:
            self.cfg_view.set_ghidra_busy(False)
        if not ok:
            self._render_c_raw(f"// ERRORE GHIDRA:\n// {payload}\n")
            self.status_var.set("Errore durante la decompilazione Ghidra.")
            return

        self.c_functions = self.normalize_ghidra_functions(payload)
        self._populate_c_func_tree()
        src_tag = "cache disco" if from_cache else "Ghidra Headless"
        self.status_var.set(f"Ghidra pronto ({src_tag}): {len(self.c_functions)} funzioni C + CFG.")

        if not self._sync_c_view_with_rip() and self.c_functions:
            main_idx = next((i for i, f in enumerate(self.c_functions) if f["name"] == "main"), 0)
            self.c_func_tree.selection_set(str(main_idx))
            self.c_func_tree.see(str(main_idx))
            self._render_c_function(self.c_functions[main_idx])

        if hasattr(self, "_refresh_cfg_view"):
            self._refresh_cfg_view(preserve_camera=True)

    def _on_c_func_tree_select(self, _e):
        if getattr(self, "_syncing_c_tree", False):
            return
        sel = self.c_func_tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if 0 <= idx < len(self.c_functions):
            fn = self.c_functions[idx]
            self._render_c_function(fn)
            self._jump_or_load_map_address(self._to_runtime_hex(fn["rel_start"]))

    def _sync_c_view_with_addr(self, static_addr: int | None) -> bool:
        """Sincronizza in tempo reale la vista Codice C di Ghidra con l'istruzione/funzione selezionata nel Disassembly."""
        if static_addr is None or not self.c_functions:
            return False
        target_fn = None
        target_idx = None
        for idx, fn in enumerate(self.c_functions):
            if fn["rel_start_int"] <= static_addr <= fn["rel_end_int"]:
                target_fn = fn
                target_idx = idx
                break
        if target_fn is None:
            return False

        if self.active_c_func is not target_fn:
            self._syncing_c_tree = True
            try:
                self.c_func_tree.selection_set(str(target_idx))
                self.c_func_tree.see(str(target_idx))
                self._render_c_function(target_fn)
            finally:
                self._syncing_c_tree = False

        # Evidenzia e centra la riga C esatta corrispondente a static_addr
        self.c_text.tag_remove("selected_inspect", "1.0", "end")
        best_line = None
        best_dist = None
        for l_idx, l_obj in enumerate(target_fn.get("lines", []), start=1):
            for a_hex in l_obj.get("a", []):
                try:
                    a_int = int(a_hex, 16)
                except ValueError:
                    continue
                if a_int == static_addr:
                    best_line = l_idx
                    best_dist = 0
                    break
                d = abs(a_int - static_addr)
                if d <= 16 and (best_dist is None or d < best_dist):
                    best_dist = d
                    best_line = l_idx
            if best_dist == 0:
                break
        if best_line is not None:
            self.c_text.tag_add("selected_inspect", f"{best_line}.0", f"{best_line}.end")
            self.c_text.see(f"{best_line}.0")
        return True

    def _sync_c_view_with_rip(self) -> bool:
        if not self.current_runtime_rip or not self.c_functions:
            return False
        rip_int = int(self.current_runtime_rip, 16)
        rel_int = (rip_int - self.pie_base) if (self.pie_base and rip_int >= self.pie_base) else rip_int

        for idx, fn in enumerate(self.c_functions):
            if fn["rel_start_int"] <= rel_int <= fn["rel_end_int"]:
                if self.active_c_func is not fn:
                    self.c_func_tree.selection_set(str(idx))
                    self.c_func_tree.see(str(idx))
                    self._render_c_function(fn)
                else:
                    self._highlight_current_c_line()
                return True
        return False

    def _refresh_views_after_rename(self):
        if self.c_functions:
            self._populate_c_func_tree()
            if self.active_c_func:
                self._render_c_function(self.active_c_func)
        if self.static_prog or self.proc_raw_items:
            self._render_process_map(preserve_pos=True)
        if self.state_buf.get("disas"):
            self.disas_text.config(state="normal")
            self.disas_text.delete("1.0", "end")
            for idx, l in enumerate(self.state_buf["disas"], start=1):
                disp_l = self.symbols.apply_to_asm_line(l)
                self.disas_text.insert("end", disp_l)
                highlight_asm_line(self.disas_text, idx, disp_l, self.active_bp_addrs)
            self.disas_text.config(state="disabled")
        if hasattr(self, "_render_saves_table"):
            self._render_saves_table()
        if hasattr(self, "_render_imports_table"):
            self._render_imports_table()
        if hasattr(self, "_refresh_cfg_view"):
            self._refresh_cfg_view(preserve_camera=True)

    def _on_c_func_right_click(self, e):
        row = self.c_func_tree.identify_row(e.y)
        if row:
            self.c_func_tree.selection_set(row)
            self.c_func_menu.tk_popup(e.x_root, e.y_root)

    def _ctx_rename_c_func(self):
        sel = self.c_func_tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if not (0 <= idx < len(self.c_functions)):
            return
        orig_name = self.c_functions[idx]["name"]
        cur_disp = self.symbols.display_func_name(orig_name)
        new_name = simpledialog.askstring(
            "Rinomina Funzione (Ghidra + GDB)",
            f"Nuovo nome per '{cur_disp}' (originale: {orig_name}):",
            initialvalue=cur_disp,
            parent=self.root,
        )
        if new_name is not None:
            self.symbols.rename_function(orig_name, new_name)
            self._log_gdb(f"[SIMBOLI] Funzione {orig_name} -> {new_name or orig_name}\n", "sys")
            self._refresh_views_after_rename()

    def _get_word_or_selection(self, widget, click_pos: str) -> str:
        try:
            sel = widget.get("sel.first", "sel.last").strip()
            if sel:
                return sel
        except tk.TclError:
            pass
        ln, col = map(int, click_pos.split("."))
        line_txt = widget.get(f"{ln}.0", f"{ln}.end")
        for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", line_txt):
            if m.start() <= col <= m.end():
                return m.group(0)
        return ""

    def _resolve_c_symbol_target(self, sym: str, click_line_1based: int | None = None) -> dict:
        """
        Risolve un simbolo/variabile cliccato nel Codice C di Ghidra verso:
        - funzione (static_addr)
        - variabile globale ELF/PE (static_addr tramite DAT_*, simboli ELF, o indirizzi ASM della riga C)
        - variabile locale di stack (func_addr + stack_key tramite istruzioni ASM della riga C)
        - fallback C-only (occorrenze testuali nel decompilato Ghidra)
        """
        orig_var = self.symbols.resolve_original_var(sym)
        orig_func = self.symbols.resolve_original_func(sym)
        res = {
            "sym": sym,
            "orig_name": orig_var,
            "kind": "c_only",
            "static_addr": None,
            "func_addr": None,
            "stack_key": None,
        }

        # 1. Funzione (in StaticProgram, Import o c_functions)
        if self.static_prog:
            for cand in (orig_func, sym):
                if cand in self.static_prog.func_addr_by_orig_name:
                    res["kind"] = "func"
                    res["static_addr"] = self.static_prog.func_addr_by_orig_name[cand]
                    res["orig_name"] = cand
                    return res
                if cand in self.static_prog.imports_by_name:
                    imp = self.static_prog.imports_by_name[cand]
                    res["kind"] = "func"
                    res["static_addr"] = imp.plt_addr if imp.plt_addr is not None else imp.got_addr
                    res["orig_name"] = imp.name
                    return res
        for fn in self.c_functions:
            if fn["name"] in (orig_func, sym):
                res["kind"] = "func"
                res["static_addr"] = fn["rel_start_int"]
                res["orig_name"] = fn["name"]
                return res

        # 2. Nome Ghidra con indirizzo esplicito: DAT_0040302c / LAB_... / FUN_... / sub_...
        m_hex = re.fullmatch(r"(?:DAT|LAB|FUN|sub)_([0-9a-fA-F]+)", orig_var) or re.fullmatch(
            r"(?:DAT|LAB|FUN|sub)_([0-9a-fA-F]+)", sym
        )
        if m_hex:
            raw_a = int(m_hex.group(1), 16)
            if self.is_pie and raw_a >= 0x100000 and not self.addr_mapper.is_valid_static_vaddr(raw_a):
                cand_rel = raw_a - 0x100000
                if self.addr_mapper.is_valid_static_vaddr(cand_rel):
                    raw_a = cand_rel
            st_a, _ = self.addr_mapper.normalize_address(raw_a)
            res["kind"] = "func" if sym.startswith(("FUN_", "sub_")) else "global"
            res["static_addr"] = st_a if st_a is not None else raw_a
            return res

        # 3. Etichetta utente in ProjectDB o simbolo globale ELF/PE (es. player_hp @ 0x40302c)
        for l_addr, lbl in self.project_db.labels_by_addr.items():
            if lbl in (sym, orig_var):
                res["kind"] = "global"
                res["static_addr"] = l_addr
                return res
        for _skind, sname, sinfo in getattr(self, "elf_symbols_cache", ()):
            if sname in (sym, orig_var):
                m_a = re.search(r"0x[0-9a-fA-F]+", str(sinfo))
                if m_a:
                    st_a, _ = self.addr_mapper.normalize_address(int(m_a.group(0), 16))
                    res["kind"] = "global"
                    res["static_addr"] = st_a if st_a is not None else int(m_a.group(0), 16)
                    return res

        # 4. Risoluzione diretta dalla riga C cliccata tramite la mappa indirizzi ASM di Ghidra (line_obj["a"])
        if (
            click_line_1based is not None
            and self.active_c_func
            and self.static_prog
            and 2 <= click_line_1based <= len(self.active_c_func["lines"]) + 1
        ):
            line_obj = self.active_c_func["lines"][click_line_1based - 2]
            fallback_global = None
            fallback_stack = None
            for a_hex in line_obj.get("a", []):
                try:
                    a_int = int(a_hex, 16)
                except ValueError:
                    continue
                ins = self.static_prog.find_insn_containing(a_int)
                if ins is None:
                    continue
                if ins.rip_rel_addr is not None:
                    if f"<{sym}>" in ins.code or f"<{orig_var}>" in ins.code:
                        res["kind"] = "global"
                        res["static_addr"] = ins.rip_rel_addr
                        return res
                    if fallback_global is None:
                        fallback_global = ins.rip_rel_addr
                elif ins.imm_addrs and fallback_global is None:
                    fallback_global = ins.imm_addrs[0]
                if ins.stack_refs and fallback_stack is None:
                    fallback_stack = (ins.func_addr, ins.stack_refs[0][1])

            if fallback_global is not None and not sym.startswith(("local_", "uStack", "iStack", "param_")):
                res["kind"] = "global"
                res["static_addr"] = fallback_global
                return res
            if fallback_stack is not None:
                res["kind"] = "stack"
                res["func_addr"], res["stack_key"] = fallback_stack
                return res

        return res

    def _find_c_text_occurrences(self, sym: str) -> list[dict]:
        """Fallback: trova tutte le righe C decompilate da Ghidra che citano `sym` e classifica lettura/scrittura."""
        if not sym or not self.c_functions:
            return []
        pat = re.compile(rf"\b{re.escape(sym)}\b")
        write_pat = re.compile(rf"\b{re.escape(sym)}\b\s*(?:=[^=]|(?:\+\+|--|\+=|-=|\*=|/=|\|=|&=|\^=))")
        mod_pat = re.compile(rf"\b{re.escape(sym)}\b\s*(?:\+\+|--|\+=|-=|\*=|/=|\|=|&=|\^=)")
        cmp_pat = re.compile(rf"(?:\b{re.escape(sym)}\b\s*(?:==|!=|<=|>=|<|>)|(?:==|!=|<=|>=|<|>)\s*\b{re.escape(sym)}\b)")

        rows: list[dict] = []
        for fn in self.c_functions:
            fn_disp = self.symbols.display_func_name(fn["name"], fn["rel_start_int"])
            for lo in fn.get("lines", []):
                txt = self.symbols.apply_to_c_code(lo.get("t", "")).strip()
                if not txt or not pat.search(txt):
                    continue
                addrs = lo.get("a", [])
                st_addr = int(addrs[0], 16) if addrs else fn["rel_start_int"]
                disp_a = (
                    hex(self.addr_mapper.static_to_runtime(st_addr))
                    if self.view_mode == "dynamic"
                    else hex(st_addr)
                )
                if mod_pat.search(txt):
                    kind, badge, detail = "MODIFY", "⚡ MODIFICA", "Modifica in C (Ghidra)"
                elif write_pat.search(txt):
                    kind, badge, detail = "WRITE", "✏ SCRIVE", "Assegnazione in C (Ghidra)"
                elif cmp_pat.search(txt):
                    kind, badge, detail = "COMPARE", "⚖ CONFRONTA", "Confronto in C (Ghidra)"
                else:
                    kind, badge, detail = "READ", "👁 LEGGE", "Uso / Lettura in C (Ghidra)"
                rows.append({
                    "kind": kind,
                    "badge": badge,
                    "detail": detail,
                    "addr": disp_a,
                    "static_addr": st_addr,
                    "func": fn_disp,
                    "asm": txt,
                })
        return rows

    def _on_c_code_right_click(self, e):
        click_pos = self.c_text.index(f"@{e.x},{e.y}")
        self._pending_c_symbol = self._get_word_or_selection(self.c_text, click_pos)
        if not self._pending_c_symbol:
            return
        click_ln = int(click_pos.split(".")[0])
        self._pending_c_target = self._resolve_c_symbol_target(self._pending_c_symbol, click_line_1based=click_ln)

        # Calcola anteprima rapida del conteggio riferimenti da mostrare direttamente nel menu
        sym = self._pending_c_symbol
        tgt = self._pending_c_target
        cnt = 0
        if tgt["kind"] == "global" and tgt["static_addr"] is not None and hasattr(self, "xref_engine"):
            cnt = len(self.xref_engine.find_global_var_accesses(tgt["static_addr"], size_bytes=8))
        elif tgt["kind"] == "stack" and tgt["func_addr"] is not None and tgt["stack_key"] and hasattr(self, "xref_engine"):
            cnt = len(self.xref_engine.find_stack_var_accesses(tgt["func_addr"], tgt["stack_key"]))
        elif tgt["kind"] == "func" and tgt["static_addr"] is not None and hasattr(self, "xref_engine"):
            cnt = self.xref_engine.count_xrefs_to(tgt["static_addr"])
        if cnt == 0:
            cnt = len(self._find_c_text_occurrences(sym))

        cnt_str = f" ({cnt})" if cnt else ""
        self.c_code_menu.entryconfig(0, label=f"🔎 Chi tocca '{sym}'?{cnt_str}")
        self.c_code_menu.entryconfig(1, label=f"🔍 Trova XREFs a '{sym}'{cnt_str} [X]")
        can_wp = tgt["kind"] in ("global", "stack") and (tgt["static_addr"] is not None or tgt["stack_key"] is not None)
        self.c_code_menu.entryconfig(
            2,
            label=f"👁 Aggiungi Watchpoint su '{sym}'",
            state="normal" if can_wp else "disabled",
        )
        self.c_code_menu.entryconfig(4, label=f"✏ Rinomina '{sym}' (C + GDB)")
        self.c_code_menu.tk_popup(e.x_root, e.y_root)

    def _ctx_c_symbol_who_touches(self):
        sym = getattr(self, "_pending_c_symbol", "")
        tgt = getattr(self, "_pending_c_target", None)
        if not sym or not tgt:
            return

        if tgt["kind"] == "func":
            self._ctx_c_symbol_xrefs()
            return
        if tgt["kind"] == "global" and tgt["static_addr"] is not None:
            ga = tgt["static_addr"]
            self._open_variable_access_dialog(f"{sym} ({hex(ga)})", static_addr=ga, size_bytes=8)
            return
        if tgt["kind"] == "stack" and tgt["func_addr"] is not None and tgt["stack_key"]:
            ck = tgt["stack_key"]
            rt_expr = f"(${ck})" if ck.startswith(("rbp", "rsp", "ebp", "esp")) else ""
            self._open_variable_access_dialog(
                f"{sym} ([{ck}])",
                runtime_expr=rt_expr,
                stack_func_addr=tgt["func_addr"],
                stack_key=ck,
                size_bytes=8,
            )
            return

        # Fallback: mostra tutte le occorrenze nel Codice C decompilato da Ghidra
        c_rows = self._find_c_text_occurrences(sym)
        from ui.xrefs_mixin import VariableAccessDialog

        if not hasattr(self, "_open_var_access_dialogs"):
            self._open_var_access_dialogs = []

        def _noop_mon(*_a):
            return False, "Variabile in registro/C: nessun indirizzo RAM fisso per Watchpoint."

        dlg = VariableAccessDialog(
            self.root,
            target_title=f"{sym} (Ghidra C)",
            watch_expr="",
            static_rows=c_rows,
            on_jump=self._jump_or_load_map_address,
            on_toggle_bp=self._toggle_breakpoint_at,
            on_nop_addr=lambda _a: None,
            on_start_monitor=_noop_mon,
            on_stop_monitor=lambda _e: None,
            live_available=False,
        )
        self._open_var_access_dialogs.append(dlg)

    def _ctx_c_symbol_xrefs(self):
        sym = getattr(self, "_pending_c_symbol", "")
        tgt = getattr(self, "_pending_c_target", None)
        if not sym or not tgt:
            return
        if tgt["static_addr"] is not None:
            self._open_xrefs_window(
                f"{sym} ({hex(tgt['static_addr'])})",
                target_addr=hex(tgt["static_addr"]),
                target_name=tgt.get("orig_name"),
            )
        else:
            self._ctx_c_symbol_who_touches()

    def _ctx_c_symbol_watchpoint(self):
        sym = getattr(self, "_pending_c_symbol", "")
        tgt = getattr(self, "_pending_c_target", None)
        if not sym or not tgt:
            return
        if tgt["static_addr"] is not None:
            rt_a = self.addr_mapper.static_to_runtime(tgt["static_addr"])
            expr = hex(rt_a) if (self.gdb.alive and self.program_running) else hex(tgt["static_addr"])
            self._open_watchpoint_dialog(expr, suggested_size=4)
        elif tgt["stack_key"]:
            ck = tgt["stack_key"]
            self._open_watchpoint_dialog(f"(${ck})", suggested_size=4)

    def _ctx_rename_c_symbol(self):
        sym = getattr(self, "_pending_c_symbol", "")
        if not sym:
            return
        known_funcs = {f["name"] for f in self.c_functions} | {name for _, name in self.proc_raw_funcs}
        orig_func = self.symbols.resolve_original_func(sym)
        is_func = orig_func in known_funcs

        new_name = simpledialog.askstring(
            "Rinomina Simbolo (Ghidra + GDB)",
            f"Nuovo nome per '{sym}':",
            initialvalue=sym,
            parent=self.root,
        )
        if new_name is None:
            return

        if is_func:
            self.symbols.rename_function(orig_func, new_name)
            self._log_gdb(f"[SIMBOLI] Funzione {orig_func} -> {new_name or orig_func}\n", "sys")
        else:
            self.symbols.rename_c_variable(sym, new_name)
            self._log_gdb(f"[SIMBOLI] Variabile C {sym} -> {new_name or sym}\n", "sys")
        self._refresh_views_after_rename()

    def _ctx_rename_asm_operand(self):
        if not self.selected_item:
            return

        default_expr = ""
        try:
            default_expr = self.static_text.get("sel.first", "sel.last").strip()
        except tk.TclError:
            pass

        code_txt = self.selected_item.get("code", "")
        if not default_expr:
            m_ptr = re.search(r"(?:[A-Z]+\s+PTR\s+)?\[[^\]]+\]", code_txt, re.IGNORECASE)
            if m_ptr:
                default_expr = m_ptr.group(0).strip()
            else:
                m_fn = re.search(r"<([^+>]+)", code_txt)
                if m_fn:
                    default_expr = m_fn.group(1).strip()

        expr = simpledialog.askstring(
            "Operando / Variabile da rinominare",
            "Espressione Assembly (es. DWORD PTR [rbp-0x4] o nome funzione):",
            initialvalue=default_expr,
            parent=self.root,
        )
        if not expr or not expr.strip():
            return
        expr = expr.strip()

        known_funcs = {f["name"] for f in self.c_functions} | {name for _, name in self.proc_raw_funcs}
        orig_func = self.symbols.resolve_original_func(expr)

        new_name = simpledialog.askstring(
            "Nuovo Nome Variabile / Funzione",
            f"Come vuoi chiamare '{expr}'?",
            initialvalue=self.symbols.asm_aliases.get(expr, ""),
            parent=self.root,
        )
        if new_name is None:
            return

        if orig_func in known_funcs:
            self.symbols.rename_function(orig_func, new_name)
        else:
            self.symbols.set_asm_alias(expr, new_name)
        self._log_gdb(f"[SIMBOLI] {expr} -> {new_name or '(originale)'}\n", "sys")
        self._refresh_views_after_rename()