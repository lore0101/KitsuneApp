import re
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog

from ghidra_engine import GhidraDecompiler
from theme import highlight_asm_line, highlight_c_code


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

    def _start_ghidra_decompile(self):
        if not self.binary_path:
            messagebox.showwarning("Nessun binario", "Carica prima un file binario.")
            return
        if self.decompiling:
            return
        if not self.ghidra_headless_path:
            self._pick_ghidra_dir()
            if not self.ghidra_headless_path:
                return

        self.decompiling = True
        self.btn_decompile.config(state="disabled")
        self.status_var.set("Decompilazione C con Ghidra in corso in background...")
        self._render_c_raw("// Decompilazione Ghidra in corso...\n// Puoi continuare a usare GDB nel frattempo.\n")

        timeout_sec = int(self.config.get("ghidra_timeout", 120))
        threading.Thread(
            target=self._ghidra_worker,
            args=(self.binary_path, self.ghidra_headless_path, self.is_pie, timeout_sec),
            daemon=True,
            name="Ghidra-Worker",
        ).start()

    def _ghidra_worker(self, bin_path: str, headless_bin: str, is_pie: bool, timeout_sec: int):
        ok, payload = GhidraDecompiler.decompile_binary(bin_path, headless_bin, is_pie=is_pie, timeout=timeout_sec)
        self.root.after(0, self._on_ghidra_done, ok, payload)

    def _on_ghidra_done(self, ok: bool, payload):
        self.decompiling = False
        self.btn_decompile.config(state="normal")
        if not ok:
            self._render_c_raw(f"// ERRORE GHIDRA:\n// {payload}\n")
            self.status_var.set("Errore durante la decompilazione Ghidra.")
            return

        self.c_functions = []
        for fn in payload:
            rs = hex(int(fn["rel_start"], 16))
            re_hex = hex(int(fn["rel_end"], 16))
            norm_lines = [
                {"t": lo.get("t", ""), "a": [hex(int(x, 16)) for x in lo.get("a", [])]}
                for lo in fn.get("lines", [])
            ]
            self.c_functions.append({
                "name": fn["name"],
                "rel_start": rs,
                "rel_end": re_hex,
                "rel_start_int": int(rs, 16),
                "rel_end_int": int(re_hex, 16),
                "lines": norm_lines,
            })

        self.c_functions.sort(key=lambda x: x["rel_start_int"])
        self._populate_c_func_tree()
        self.status_var.set(f"Ghidra completato: {len(self.c_functions)} funzioni decompilate in C.")

        if not self._sync_c_view_with_rip() and self.c_functions:
            main_idx = next((i for i, f in enumerate(self.c_functions) if f["name"] == "main"), 0)
            self.c_func_tree.selection_set(str(main_idx))
            self.c_func_tree.see(str(main_idx))
            self._render_c_function(self.c_functions[main_idx])

    def _on_c_func_tree_select(self, _e):
        sel = self.c_func_tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if 0 <= idx < len(self.c_functions):
            fn = self.c_functions[idx]
            self._render_c_function(fn)
            self._jump_or_load_map_address(self._to_runtime_hex(fn["rel_start"]))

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

    def _on_c_code_right_click(self, e):
        click_pos = self.c_text.index(f"@{e.x},{e.y}")
        self._pending_c_symbol = self._get_word_or_selection(self.c_text, click_pos)
        if not self._pending_c_symbol:
            return
        self.c_code_menu.entryconfig(0, label=f"✏ Rinomina '{self._pending_c_symbol}' (C + GDB)")
        self.c_code_menu.tk_popup(e.x_root, e.y_root)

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