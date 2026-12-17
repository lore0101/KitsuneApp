import os
import queue
import re
import struct
import threading
import time
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog

from errors import (
    build_lib_search_dirs,
    classify_gdb_error_line,
    detect_missing_libraries,
    get_error_info,
)
from other_tools import ProtonRunner
from static_engine import AddressMapper, SmartRenameDialog, StaticAnalyzer, XrefEngine
from ui.panels import format_hexdump_from_gdb
from ui.theme import highlight_asm_line
from ui.virtual_disasm import DisasmRow


class GdbMixin:
    def _on_open_dialog(self):
        if self.loading_binary:
            return
        init_dir = self.config.get("last_binary_dir") or str(Path.home())
        path = filedialog.askopenfilename(
            title="Seleziona eseguibile Linux ELF o Windows PE (.exe / .dll)",
            initialdir=init_dir,
            filetypes=[
                ("Tutti i binari (ELF / PE .exe / .dll)", "*"),
                ("Windows PE (*.exe, *.dll)", "*.exe *.dll *.EXE *.DLL"),
                ("Linux ELF", "*"),
            ],
        )
        if path:
            self.config.set("last_binary_dir", str(Path(path).parent))
            self._start_async_load(path)

    @staticmethod
    def _validate_elf_file(path: str) -> tuple[bool, str]:
        """Valida eseguibili Linux ELF (x86/x86-64) e Windows PE32/PE32+ (.exe/.dll x86/x86-64)."""
        p = Path(path)
        if not p.exists():
            return False, f"Il file non esiste:\n{path}"
        if not p.is_file():
            return False, f"Il percorso selezionato non è un file regolare:\n{path}"
        if not os.access(p, os.R_OK):
            return False, f"Permessi di lettura insufficienti sul file:\n{path}"
        try:
            sz = p.stat().st_size
            if sz < 52:
                return False, f"File troppo piccolo ({sz} byte): non è un binario ELF o PE valido."
            with open(p, "rb") as f:
                hdr = f.read(64)
        except OSError as exc:
            return False, f"Impossibile leggere il file:\n{exc}"

        if hdr[:4] == b"\x7fELF":
            ei_data = hdr[5]
            endian = "<" if ei_data == 1 else ">"
            e_machine = struct.unpack_from(f"{endian}H", hdr, 18)[0]
            if e_machine not in (62, 3):  # 62 = EM_X86_64, 3 = EM_386
                return False, f"Architettura ELF non x86/x86-64 (e_machine={e_machine})."
            return True, "OK"

        if hdr[:2] == b"MZ" and sz >= 64:
            e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
            if e_lfanew + 24 > sz:
                return False, "Header DOS/PE troncato o non valido."
            try:
                with open(p, "rb") as f:
                    f.seek(e_lfanew)
                    pe_hdr = f.read(24)
            except OSError as exc:
                return False, f"Impossibile leggere header PE:\n{exc}"
            if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
                return False, "Firma 'PE\\0\\0' assente: non è un eseguibile Windows PE valido."
            machine = struct.unpack_from("<H", pe_hdr, 4)[0]
            if machine not in (0x8664, 0x014C):  # AMD64 / I386
                return False, f"Architettura PE non x86/x86-64 (Machine=0x{machine:x})."
            return True, "OK"

        return False, "Formato non riconosciuto: seleziona un binario Linux ELF (\\x7fELF) o Windows PE (.exe / .dll)."

    _validate_binary_file = _validate_elf_file

    def _start_async_load(self, path: str):
        ok_elf, err_elf = self._validate_elf_file(path)
        if not ok_elf:
            messagebox.showerror(self.tr.t("err_invalid_elf_title"), err_elf, parent=self.root)
            return

        ok, msg = StaticAnalyzer.check_tools()
        if not ok:
            messagebox.showerror("Binutils", msg, parent=self.root)
            return

        self.loading_binary = True
        self.btn_open.config(state="disabled")
        self.status_var.set(self.tr.t("msg_loading_bin", name=Path(path).name))
        threading.Thread(target=self._load_worker, args=(path,), daemon=True, name="Meta-Loader").start()

    def _load_worker(self, path: str):
        try:
            mapper = AddressMapper()
            mapper.load_elf(path)
            overview = StaticAnalyzer._get_overview(path)
            strings_list = StaticAnalyzer._extract_strings(path)
            elf_info = StaticAnalyzer.analyze_elf_details(path)
            static_prog = StaticAnalyzer.build_static_program(
                path,
                mapper,
                overview=overview,
                raw_strings=strings_list,
            )
            xref_eng = XrefEngine()
            xref_eng.build(static_prog)
            # Costruisce anche la lista compatibile legacy per mixin esterni
            static_items = []
            static_funcs = []
            for fn in static_prog.sorted_functions:
                fhex = hex(fn.start_addr)
                static_funcs.append((fhex, fn.orig_name))
                static_items.append({
                    "type": "func_header",
                    "addr": fhex,
                    "static_addr": fn.start_addr,
                    "name": fn.orig_name,
                    "section": fn.section,
                    "text": f"\n; === FUNZIONE: {fn.orig_name} ({fhex}) [{fn.section}] ===",
                })
                for iaddr in fn.insn_addrs:
                    ins = static_prog.insns_by_addr[iaddr]
                    static_items.append({
                        "type": "instruction",
                        "addr": ins.addr_hex,
                        "static_addr": ins.addr,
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

            self.root.after(
                0,
                self._on_load_done,
                path,
                {
                    "mapper": mapper,
                    "overview": overview,
                    "strings": strings_list,
                    "elf_info": elf_info,
                    "static_prog": static_prog,
                    "xref_engine": xref_eng,
                    "static_disas": (static_items, static_funcs),
                },
                None,
            )
        except Exception as exc:
            self.root.after(0, self._on_load_done, path, None, str(exc))

    def _on_load_done(self, path: str, result: dict | None, err: str | None):
        self.loading_binary = False
        self.btn_open.config(state="normal")
        if err or not result:
            messagebox.showerror("Errore", err or "Errore sconosciuto")
            return

        ov = result["overview"]
        self.addr_mapper = result["mapper"]
        self.static_prog = result["static_prog"]
        self.xref_engine = result["xref_engine"]
        self.binary_path = path
        self.binary_name = Path(path).name
        self.is_pie = self.addr_mapper.is_pie
        self.pie_base = 0
        self.static_entry_int = self.addr_mapper.entry_static or ov.get("entry_int")
        self.runtime_entry_int = None
        self.exec_sections.clear()
        self.current_runtime_rip = None
        self.current_arrow_line = None
        self.active_bp_addrs.clear()
        self.active_bp_static.clear()
        self.pending_bp_static.clear()
        self.bp_num_by_static.clear()
        self.bp_num_by_runtime.clear()
        self._managed_gdb_bp_nums.clear()
        self._pending_run_until_static = None
        self.last_termination_signal = ""
        self._last_paused_signal = ""
        self.ram_only_patches.clear()

        self.project_db.load_for_binary(
            self.binary_name,
            mapper=self.addr_mapper,
            static_prog=self.static_prog,
        )
        self.pending_bp_static = set(self.project_db.breakpoints_static)
        self._load_persistent_patches()

        self.static_raw_items, self.static_raw_funcs = result.get("static_disas") or ([], [])
        self.dyn_raw_items, self.dyn_raw_funcs = [], []
        self.c_functions.clear()
        self.active_c_func = None
        self._populate_c_func_tree()
        self._set_c_placeholder()
        if hasattr(self, "cfg_view"):
            self.cfg_view.clear()
        if hasattr(self, "_clear_var_access_tab"):
            self._clear_var_access_tab()
        if hasattr(self, "_clear_state_snapshot"):
            self._clear_state_snapshot()

        self.all_strings_cache = result["strings"]
        self._render_strings_table()
        self._render_imports_table()
        self._populate_elf_info(result.get("elf_info", {}))

        self.prog_io_text.config(state="normal")
        self.prog_io_text.delete("1.0", "end")
        self.prog_io_text.insert("1.0", f"--- Terminale dedicato per {self.binary_name} ---\n")
        self.prog_io_text.config(state="disabled")

        if self.addr_mapper.binary_format == "pe":
            fmt_lbl = "PE32+ Win64" if self.addr_mapper.is_64bit else "PE32 Win32"
        else:
            fmt_lbl = "PIE" if self.is_pie else "No-PIE"
        self.entry_var.set(f"📦 {self.binary_name}  •  {fmt_lbl}")
        self._show_welcome_state(False)

        # Mostra immediatamente il programma completo nella Vista Statica
        self._render_process_map()
        if self.static_prog:
            main_fn = next((f for f in self.static_prog.sorted_functions if f.orig_name == "main"), None)
            jump_target = main_fn.start_addr if main_fn else (self.static_entry_int or 0)
            if jump_target:
                self.disasm_view.jump_to_address(jump_target, select=True, push_history=False)

        # Popola subito l'Hex Editor offline e la tabella Breakpoint/Watchpoint pendenti
        self._last_offline_dump_addr = None
        if hasattr(self, "_render_offline_hex_dump"):
            self._render_offline_hex_dump()
        self._render_offline_bp_watchpoints()
        if hasattr(self, "_refresh_unpacker_report"):
            self._refresh_unpacker_report()

        # Se esiste già una cache SHA-256 di Ghidra per questo binario, la carica istantaneamente (< 2 ms)
        loaded_ghidra_cache = self._try_autoload_ghidra_cache(path)
        if getattr(self, "studio_subview", "disasm") == "cfg":
            self._refresh_cfg_view(preserve_camera=False)

        if self.addr_mapper.binary_format == "pe":
            is_dll = bool(self.addr_mapper.pe_info.get("is_dll"))
            proton_rt = ProtonRunner.find_runtime(self.config.get("proton_path"))
            if is_dll or proton_rt is None:
                reason = (
                    "DLL Windows (analisi statica/CFG/Hex/Ghidra pronta)"
                    if is_dll
                    else "Proton/Wine non rilevato — imposta il percorso in '⚙ Impostazioni' per il debug live"
                )
                self.entry_var.set(f"📦 {self.binary_name}  •  {fmt_lbl}  •  Statico")
                self._log_gdb(f"[WINDOWS PE] {reason}.\n", "sys")
                self._refresh_control_states()
                return
            self.status_var.set(f"Avvio {self.binary_name} sotto {proton_rt.name} (primo avvio prefix può richiedere qualche secondo)...")
            self.root.update_idletasks()
            ok_g, msg_g = self.gdb.start_proton_session(
                path,
                proton_rt,
                self.config.conf_dir / "proton_pfx",
                is_64bit=self.addr_mapper.is_64bit,
                args=self.args_var.get().strip(),
            )
            if not ok_g:
                self.entry_var.set(f"📦 {self.binary_name}  •  {fmt_lbl}  •  Statico")
                self._log_gdb(f"[PROTON] {msg_g} — Modalità statica PE pronta.\n", "err")
                self._refresh_control_states()
                return
            self.entry_var.set(f"📦 {self.binary_name}  •  {fmt_lbl}  •  {proton_rt.name}")
        else:
            # Controllo proattivo librerie condivise mancanti (evita loop/blocchi su CTF con .so custom!)
            if getattr(self, "_custom_libs_for_bin", None) != path:
                self.custom_lib_files = []
                self.custom_lib_dirs = []
                self._custom_libs_for_bin = path

            missing_libs = detect_missing_libraries(path, extra_lib_dirs=self.custom_lib_dirs)
            if missing_libs:
                einfo = get_error_info("MISSING_SHARED_LIB")
                libs_txt = ", ".join(missing_libs)
                self.entry_var.set(f"📦 {self.binary_name}  •  {fmt_lbl}  •  Statico (lib mancanti)")
                self._log_gdb(f"[{einfo.code}] {einfo.title}: {libs_txt}\n", "err")
                self._log_gdb(f"[SUGGERIMENTO] {einfo.recovery_hint}\n", "sys")
                self.status_var.set(f"Statico pronto — Librerie mancanti: {libs_txt}")
                self._refresh_control_states()

                if messagebox.askyesno(
                    f"⚠ {einfo.title}",
                    f"Il binario '{self.binary_name}' richiede librerie non trovate sul sistema:\n\n"
                    f"  • " + "\n  • ".join(missing_libs) + "\n\n"
                    "Il file è comunque caricato in modalità Statica (Disassembly, CFG, Hex, Ghidra).\n\n"
                    "Ce l'hai una o più librerie idonee (.so) da importare ora per avviare GDB?",
                    parent=self.root,
                ):
                    self.open_custom_libs_dialog(missing_libs=missing_libs)
                return

            ok_g, msg_g = self.gdb.start_session(path, extra_lib_dirs=getattr(self, "custom_lib_dirs", None))
            if not ok_g:
                self.entry_var.set(f"📦 {self.binary_name}  •  {fmt_lbl}  •  Offline")
                self._log_gdb(f"[STATICO] GDB non disponibile ({msg_g}). Vista statica pronta.\n", "err")
                self._refresh_control_states()
                return

        n_insns = len(self.static_prog.insns_by_addr) if self.static_prog else 0
        n_funcs = len(self.static_prog.sorted_functions) if self.static_prog else 0
        self._log_gdb(
            f"[SISTEMA] {msg_g} | Disassemblato statico completo: {n_insns} istruzioni, {n_funcs} funzioni\n",
            "sys",
        )
        self.status_var.set(f"Avvio processo {self.binary_name} in GDB...")
        self._init_to_entry_point(already_started=(self.addr_mapper.binary_format == "pe"))

        if not loaded_ghidra_cache and self.config.get("auto_decompile", False) and self.ghidra_headless_path:
            self._start_ghidra_decompile()

    def open_custom_libs_dialog(self, missing_libs: list[str] | None = None):
        """Finestra per selezionare 1 o più librerie .so custom (CTF) e avviare/ricaricare GDB con LD_LIBRARY_PATH."""
        if not self.binary_path:
            messagebox.showinfo("Librerie (.so)", "Carica prima un binario ELF.", parent=self.root)
            return

        from tkinter import ttk
        from ui.theme import get_palette

        dlg = tk.Toplevel(self.root)
        dlg.title(f"📚 Librerie Condivise (.so) — {self.binary_name}")
        dlg.geometry("620x420")
        dlg.transient(self.root)
        dlg.grab_set()
        p = get_palette(getattr(self, "theme_name", "dark"))
        dlg.configure(bg=p["bg_app"])

        selected_files: list[str] = list(getattr(self, "custom_lib_files", []))

        if missing_libs:
            tk.Label(
                dlg,
                text="⚠ Librerie mancanti rilevate: " + ", ".join(missing_libs),
                bg=p["bg_header"],
                fg=p["orange_fg"],
                font=("Sans", 9, "bold"),
                anchor="w",
                padx=10,
                pady=6,
                wraplength=590,
                justify="left",
            ).pack(fill="x")

        tk.Label(
            dlg,
            text="Seleziona uno o più file libreria (.so / .so.*) anche da cartelle diverse (puoi aggiungerli a gruppi):",
            bg=p["bg_app"],
            fg=p["text_muted"],
            anchor="w",
            padx=10,
            pady=6,
        ).pack(fill="x")

        lb_frame = tk.Frame(dlg, bg=p["bg_app"], padx=10)
        lb_frame.pack(fill="both", expand=True)
        lb = tk.Listbox(
            lb_frame,
            bg=p["bg_surface"],
            fg=p["text_main"],
            selectbackground=p["tree_sel_bg"],
            selectforeground=p["tree_sel_fg"],
            relief="flat",
            font=("Monospace", 9),
        )
        lb.pack(fill="both", expand=True)

        def _refresh_lb():
            lb.delete(0, "end")
            for f in selected_files:
                lb.insert("end", f)

        _refresh_lb()

        def _add_files():
            init_d = str(Path(self.binary_path).parent)
            files = filedialog.askopenfilenames(
                title="Seleziona una o più librerie (.so)",
                initialdir=init_d,
                filetypes=[("Librerie condivise Linux (*.so*)", "*.so*"), ("Tutti i file", "*")],
                parent=dlg,
            )
            for f in files or ():
                if f not in selected_files:
                    selected_files.append(f)
            _refresh_lb()

        def _remove_sel():
            sel = lb.curselection()
            for idx in reversed(sel):
                if 0 <= idx < len(selected_files):
                    selected_files.pop(idx)
            _refresh_lb()

        def _apply_and_start():
            self.custom_lib_files = list(selected_files)
            self.custom_lib_dirs = build_lib_search_dirs(self.custom_lib_files)
            self._custom_libs_for_bin = self.binary_path
            dlg.destroy()
            ok_g, msg_g = self.gdb.start_session(self.binary_path, extra_lib_dirs=self.custom_lib_dirs)
            if not ok_g:
                messagebox.showerror("Errore GDB", msg_g, parent=self.root)
                return
            self._log_gdb(f"[LIBRERIE] {msg_g}\n", "sys")
            self._init_to_entry_point()

        bar = tk.Frame(dlg, bg=p["bg_header"], padx=10, pady=8)
        bar.pack(fill="x")
        ttk.Button(bar, text="+ Aggiungi File (.so)…", command=_add_files).pack(side="left", padx=2)
        ttk.Button(bar, text="✕ Rimuovi", command=_remove_sel).pack(side="left", padx=2)
        ttk.Button(bar, text="Annulla", command=dlg.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(bar, text="▶ Applica & Avvia GDB", style="Accent.TButton", command=_apply_and_start).pack(side="right")

    def _init_to_entry_point(self, already_started: bool = False):
        if self.inferior_busy and self.gdb.alive:
            self.gdb.interrupt()
        self.inferior_busy = False
        # Sanifica argomenti CLI contro caratteri di controllo o newline che romperebbero lo stream GDB
        raw_args = self.args_var.get()
        args = re.sub(r"[\r\n\x00]", " ", raw_args).strip()

        if self.addr_mapper.binary_format == "pe":
            if not self.binary_path:
                return
            if not already_started or not self.gdb.alive or not self.gdb.is_remote_proton:
                proton_rt = ProtonRunner.find_runtime(self.config.get("proton_path"))
                if proton_rt is None:
                    messagebox.showinfo(
                        "Proton / Wine non configurato",
                        "Per eseguire e debuggare file Windows (.exe) su Linux, installa Steam Proton o Wine "
                        "oppure imposta il percorso in '⚙ Impostazioni → Proton / Wine'.\n\n"
                        "L'analisi statica (Disassembly, CFG, Ghidra, Hex Editor, Patching ed Export .exe) "
                        "è comunque già attiva!",
                        parent=self.root,
                    )
                    return
                self.status_var.set(f"Avvio {self.binary_name} sotto {proton_rt.name}...")
                self.root.update_idletasks()
                ok_g, msg_g = self.gdb.start_proton_session(
                    self.binary_path,
                    proton_rt,
                    self.config.conf_dir / "proton_pfx",
                    is_64bit=self.addr_mapper.is_64bit,
                    args=args,
                )
                if not ok_g:
                    messagebox.showerror("Errore Proton / Wine", msg_g, parent=self.root)
                    return
                self._log_gdb(f"[PROTON] {msg_g}\n", "sys")

            self.ram_only_patches.clear()
            self.last_termination_signal = ""
            self._last_paused_signal = ""
            self.fetching_proc_map = False
            self.capture_mode = None
            self.current_section = None
            pc_reg = "$rip" if self.addr_mapper.is_64bit else "$eip"

            # Legge subito lo stato iniziale mentre winedbg --gdb --no-start tiene il processo fermo,
            # evitando race/desync prima di arrivare all'Entry Point reale del .exe
            init_cmds: list[str] = [
                f"echo {self.M_INIT_FILES}\\n", "info files",
                f"echo {self.M_INIT_MAP}\\n", "info sharedlibrary",
                f"echo {self.M_INIT_RIP}\\n", f"p/x {pc_reg}",
                f"echo {self.M_INIT_END}\\n",
            ]
            for c in init_cmds:
                self.gdb.send_raw(c)
            return

        if not self.gdb.alive:
            if not self.binary_path:
                return
            ok_g, msg_g = self.gdb.start_session(self.binary_path, extra_lib_dirs=getattr(self, "custom_lib_dirs", None))
            if not ok_g:
                messagebox.showerror("Errore GDB", msg_g)
                return
            self._log_gdb(f"[SISTEMA] {msg_g}\n", "sys")

        self.ram_only_patches.clear()
        self.last_termination_signal = ""
        self._last_paused_signal = ""
        self.fetching_proc_map = False
        self.capture_mode = None
        self.current_section = None
        start_cmd = f"starti {args}" if args else "starti"
        for c in (
            start_cmd,
            f"echo {self.M_INIT_FILES}\\n", "info files",
            f"echo {self.M_INIT_MAP}\\n", "info proc mappings",
            f"echo {self.M_INIT_RIP}\\n", "p/x $rip",
            f"echo {self.M_INIT_END}\\n",
        ):
            self.gdb.send_raw(c)

    def _on_bt_double_click(self, _e):
        sel = self.bt_tree.selection()
        if not sel:
            return
        addr = self.bt_tree.item(sel[0], "values")[1]
        if addr and addr.startswith("0x"):
            self._jump_or_load_map_address(addr)

    def _on_vmmap_double_click(self, _e):
        sel = self.vmmap_tree.selection()
        if not sel:
            return
        start_addr = self.vmmap_tree.item(sel[0], "values")[0]
        if start_addr and start_addr.startswith("0x"):
            self.dump_addr_var.set(start_addr)
            self._focus_hexdump_tab()
            self.refresh_all()

    def _finish_entry_init(self):
        self.program_running = True
        self.exec_sections = []

        rt_entry = None
        sec_re = re.compile(r"^\s*(0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)\s+is\s+(\.(?:init|plt|plt\.got|plt\.sec|text|fini))\s*$")
        for l in self.init_buf["files"]:
            if "Entry point:" in l:
                m_e = re.search(r"(0x[0-9a-fA-F]+)", l)
                if m_e:
                    rt_entry = int(m_e.group(1), 16)
            m_s = sec_re.match(l)
            if m_s:
                self.exec_sections.append((int(m_s.group(1), 16), int(m_s.group(2), 16), m_s.group(3)))

        if self.addr_mapper.binary_format == "pe":
            # Rileva eventuale rilocazione ASLR del .exe su Wine/Windows da info sharedlibrary
            bname_low = (self.binary_name or "").lower()
            pe_rt_base = None
            for l in self.init_buf["map"]:
                if bname_low and bname_low in l.lower():
                    m_b = re.search(r"(0x[0-9a-fA-F]+)", l)
                    if m_b:
                        cand = int(m_b.group(1), 16) & ~0xFFF
                        if cand > 0:
                            pe_rt_base = cand
                            break
            if pe_rt_base is not None and self.addr_mapper.image_base:
                self.pie_base = pe_rt_base - self.addr_mapper.image_base
                self.addr_mapper.set_pie_base(self.pie_base)
            # Su Wine target remote, info files / info proc mappings possono essere vuoti: usa direttamente le sezioni PE reali!
            if not self.exec_sections:
                self.exec_sections = [
                    (
                        self.addr_mapper.static_to_runtime(s.vaddr),
                        self.addr_mapper.static_to_runtime(s.end_vaddr),
                        s.name,
                    )
                    for s in self.addr_mapper.sections
                    if s.is_exec and s.size > 0
                ]
            if rt_entry is None and self.static_entry_int is not None:
                rt_entry = self.addr_mapper.static_to_runtime(self.static_entry_int)
        elif self.is_pie and rt_entry is not None and self.static_entry_int is not None and rt_entry >= self.static_entry_int:
            self.pie_base = rt_entry - self.static_entry_int
        else:
            self.pie_base = 0
            if self.is_pie:
                for l in self.init_buf["map"]:
                    if self.binary_name in l:
                        m = re.search(r"(0x[0-9a-fA-F]+)", l)
                        if m:
                            self.pie_base = int(m.group(1), 16)
                            break

        self.addr_mapper.set_pie_base(self.pie_base)
        if rt_entry is None and self.static_entry_int is not None:
            rt_entry = self.addr_mapper.static_to_runtime(self.static_entry_int)

        self.runtime_entry_int = rt_entry
        if self.addr_mapper.binary_format == "pe":
            pie_lbl = "PE32+ Win64 (Wine)" if self.addr_mapper.is_64bit else "PE32 Win32 (Wine)"
        else:
            pie_lbl = "PIE" if self.is_pie else "No-PIE"
        ep_txt = hex(rt_entry) if rt_entry else "N/D"
        self.entry_var.set(f"📦 {self.binary_name}  •  {pie_lbl}  •  Entry {ep_txt}")

        if self.c_functions:
            self._populate_c_func_tree()

        cur_rip = None
        for l in self.init_buf["rip"]:
            m = re.search(r"(0x[0-9a-fA-F]+)", l)
            if m:
                cur_rip = int(m.group(1), 16)
                break

        # Su ELF Linux preferisci fermarti direttamente su `main` (se presente) anziché su `_start` (0x555555555140)
        stop_target = rt_entry
        if self.addr_mapper.binary_format != "pe" and self.static_prog:
            st_main = self.static_prog.func_addr_by_orig_name.get("main")
            if st_main is not None:
                stop_target = self.addr_mapper.static_to_runtime(st_main)

        if stop_target is not None and cur_rip is not None and cur_rip != stop_target:
            # Su Windows PE/Proton usa thbreak (hardware breakpoint temporaneo): funziona anche prima
            # che il loader di Wine/Proton completi la protezione delle pagine del .exe!
            if self.addr_mapper.binary_format == "pe":
                self.gdb.send_raw(f"thbreak *{hex(stop_target)}")
            else:
                self.gdb.send_raw(f"tbreak *{hex(stop_target)}")
            self.gdb.send_raw("continue")

        # Applica tutti i breakpoint e watchpoint statici/pendenti tradotti con pie_base corrente
        self._apply_pending_breakpoints_to_gdb()
        self._apply_pending_watchpoints_to_gdb()
        self._reapply_persistent_patches()
        self._render_saves_table()

        # Se l'utente aveva chiesto "Corri fino a qui" da processo spento, esegue ora in modo deterministico!
        run_until_st = self._pending_run_until_static
        self._pending_run_until_static = None
        if run_until_st is not None:
            rt_target = self.addr_mapper.static_to_runtime(run_until_st)
            self.gdb.send_raw(f"tbreak *{hex(rt_target)}")
            self.gdb.send_raw("continue")

        self._fetch_process_disassembly(center_addr=rt_entry or cur_rip)
        self.refresh_all()

    def _fetch_process_disassembly(self, center_addr: int | None = None):
        if not self.gdb.alive or self.fetching_proc_map:
            return
        self.fetching_proc_map = True
        self._proc_fetch_started_at = time.monotonic()

        ranges = [(s_start, s_end) for s_start, s_end, _ in self.exec_sections if s_end > s_start]
        if not ranges and center_addr is not None:
            ranges.append((center_addr, center_addr + 0x4000))

        self.gdb.send_raw(f"echo {self.M_PROC_DISAS}\\n")
        for r_start, r_end in ranges:
            self.gdb.send_raw(f"disassemble {hex(r_start)}, {hex(r_end)}")
        self.gdb.send_raw(f"echo {self.M_PROC_END}\\n")

    def _populate_process_map(self):
        self.fetching_proc_map = False
        self.dyn_raw_items, self.dyn_raw_funcs = StaticAnalyzer.parse_gdb_disassembly(self.proc_disas_buf)
        if self.view_mode == "dynamic":
            self._render_process_map()

    def _build_static_disasm_rows(self) -> list[DisasmRow]:
        if not self.static_prog:
            return []
        rows: list[DisasmRow] = []
        last_sec = None
        for fn in self.static_prog.sorted_functions:
            if last_sec is not None:
                rows.append(DisasmRow(kind="blank", body_text=""))
            last_sec = fn.section
            disp_fn = self.project_db.display_func_name(fn.orig_name, fn.start_addr)
            fhex = hex(fn.start_addr)
            fn_cmt = self.project_db.get_comment(fn.start_addr)
            hdr_cmt = f"  ; {fn_cmt}" if (fn_cmt and fn.insn_addrs and fn.start_addr not in self.project_db.comments_by_addr) else ""
            hdr_dict = {
                "type": "func_header",
                "addr": fhex,
                "static_addr": fn.start_addr,
                "name": fn.orig_name,
                "section": fn.section,
            }
            rows.append(
                DisasmRow(
                    kind="func_header",
                    body_text=f"; === FUNZIONE: {disp_fn} ({fhex}) [{fn.section} | {fn.size_bytes} B] ==={hdr_cmt}",
                    static_addr=fn.start_addr,
                    display_addr=fn.start_addr,
                    func_addr=fn.start_addr,
                    orig_func_name=fn.orig_name,
                    item_dict=hdr_dict,
                )
            )
            for iaddr in fn.insn_addrs:
                ins = self.static_prog.insns_by_addr[iaddr]

                # Etichetta personalizzata su questo indirizzo (es. access_granted:)
                if iaddr != fn.start_addr and iaddr in self.project_db.labels_by_addr:
                    lbl_txt = self.project_db.labels_by_addr[iaddr]
                    rows.append(
                        DisasmRow(
                            kind="label",
                            body_text=f"  {lbl_txt}:",
                            static_addr=iaddr,
                            display_addr=iaddr,
                            func_addr=fn.start_addr,
                            orig_func_name=fn.orig_name,
                        )
                    )

                orig_hex_sp = " ".join(f"{b:02x}" for b in ins.raw_bytes)
                patch = self.project_db.get_patch_at(ins.addr) or self.ram_only_patches.get(ins.addr)
                covering = None
                if patch is None:
                    covering = self.project_db.get_patch_covering(ins.addr)
                    if covering is None:
                        for rp in self.ram_only_patches.values():
                            if rp.static_addr <= ins.addr < rp.static_addr + max(rp.size, 1):
                                covering = rp
                                break

                patch_state = ""
                effective_code = ins.code
                badge_suffix = ""
                tip_lines = [f"Sezione: {ins.section}  |  Offset ELF: {ins.addr_hex}"]

                if patch is not None:
                    p_hex_sp = " ".join(patch.patch_hex[i:i + 2] for i in range(0, len(patch.patch_hex), 2))
                    o_hex_sp = (
                        " ".join(patch.orig_hex[i:i + 2] for i in range(0, len(patch.orig_hex), 2))
                        if patch.orig_hex
                        else orig_hex_sp
                    )
                    decoded = StaticAnalyzer.disassemble_bytes(patch.patch_bytes, ins.addr)
                    patched_asm = " ; ".join(c for _, _, c in decoded) if decoded else patch.label
                    if patch.enabled:
                        patch_state = "on"
                        effective_code = patched_asm
                        badge_suffix = "  [PATCH ON]"
                        tip_lines.append(f"Originale ({len(ins.raw_bytes)}B): {o_hex_sp}  ->  {ins.code}")
                        tip_lines.append(f"Patch ON  ({patch.size}B): {p_hex_sp}  ->  {patched_asm}")
                    else:
                        patch_state = "off"
                        badge_suffix = f"  [PATCH OFF: {patched_asm}]"
                        tip_lines.append(f"Attivo (Originale): {o_hex_sp}  ->  {ins.code}")
                        tip_lines.append(f"Patch disattivata : {p_hex_sp}  ->  {patched_asm}")
                elif covering is not None and covering.enabled:
                    patch_state = "on"
                    effective_code = f"; [coperto da patch @ {covering.addr_hex}] (orig: {ins.code})"
                    badge_suffix = "  [PATCH ON]"
                    tip_lines.append(f"Istruzione originale ({ins.size}B): {orig_hex_sp}  ->  {ins.code}")
                    tip_lines.append(f"Sovrascritta dalla patch attiva a {covering.addr_hex}")
                else:
                    tip_lines.append(f"Byte ({ins.size}): {orig_hex_sp}")

                fmt_code = self.project_db.format_static_insn(
                    ins,
                    override_code=effective_code if effective_code != ins.code else None,
                )
                if badge_suffix:
                    fmt_code = f"{fmt_code}{badge_suffix}"

                it_dict = {
                    "type": "instruction",
                    "addr": ins.addr_hex,
                    "static_addr": ins.addr,
                    "func_addr": fn.start_addr,
                    "mnemonic": ins.mnemonic,
                    "branch_kind": ins.branch_kind,
                    "code": effective_code if (patch and patch.enabled) else ins.code,
                    "orig_code": ins.code,
                    "raw_bytes": ins.raw_bytes,
                    "size": ins.size,
                    "target_addr": hex(ins.target_addr) if ins.target_addr is not None else None,
                    "target_label": ins.target_label,
                    "next_addr": hex(ins.next_addr) if ins.next_addr is not None else None,
                }
                rows.append(
                    DisasmRow(
                        kind="instruction",
                        body_text=f"{ins.addr_hex:<9} {fmt_code}",
                        static_addr=ins.addr,
                        display_addr=ins.addr,
                        func_addr=fn.start_addr,
                        orig_func_name=fn.orig_name,
                        item_dict=it_dict,
                        patch_state=patch_state,
                        tooltip="\n".join(tip_lines),
                    )
                )
        return rows

    def _build_dynamic_disasm_rows(self) -> list[DisasmRow]:
        rows: list[DisasmRow] = []
        cur_faddr: int | None = None
        cur_fname = ""
        for idx, item in enumerate(self.dyn_raw_items):
            if item["type"] == "func_header":
                if idx > 0:
                    rows.append(DisasmRow(kind="blank", body_text=""))
                rt_int = int(item["addr"], 16)
                st_int = self.addr_mapper.runtime_to_static(rt_int)
                cur_faddr = st_int
                cur_fname = item.get("name", "")
                disp_fn = self.project_db.display_func_name(cur_fname, st_int)
                hdr_dict = {**item, "static_addr": st_int}
                rows.append(
                    DisasmRow(
                        kind="func_header",
                        body_text=f"; === FUNZIONE: {disp_fn} ({item['addr']}) ===",
                        static_addr=st_int,
                        display_addr=rt_int,
                        func_addr=st_int,
                        orig_func_name=cur_fname,
                        item_dict=hdr_dict,
                    )
                )
            elif item["type"] == "instruction":
                rt_int = int(item["addr"], 16)
                st_int = self.addr_mapper.runtime_to_static(rt_int)
                if st_int is not None and st_int != cur_faddr and st_int in self.project_db.labels_by_addr:
                    rows.append(
                        DisasmRow(
                            kind="label",
                            body_text=f"  {self.project_db.labels_by_addr[st_int]}:",
                            static_addr=st_int,
                            display_addr=rt_int,
                            func_addr=cur_faddr,
                            orig_func_name=cur_fname,
                        )
                    )
                fmt_code = self.project_db.apply_to_asm_line(
                    item["code"],
                    func_static_addr=cur_faddr,
                    insn_static_addr=st_int,
                )
                patch = self.project_db.get_patch_covering(st_int) if st_int is not None else None
                p_state = "on" if (patch and patch.enabled) else ("off" if patch else "")
                if p_state == "on":
                    fmt_code = f"{fmt_code}  [PATCH ON]"
                it_dict = {**item, "static_addr": st_int, "func_addr": cur_faddr}
                rows.append(
                    DisasmRow(
                        kind="instruction",
                        body_text=f"{item['addr']:<11} {fmt_code}",
                        static_addr=st_int,
                        display_addr=rt_int,
                        func_addr=cur_faddr,
                        orig_func_name=cur_fname,
                        item_dict=it_dict,
                        patch_state=p_state,
                    )
                )
        return rows

    def _render_func_sidebar(self):
        if not hasattr(self, "func_tree"):
            return
        flt = self.func_filter_var.get().strip().lower()
        for iid in self.func_tree.get_children():
            self.func_tree.delete(iid)

        is_static = self.view_mode == "static"
        entries: list[tuple[str, str, str, str]] = []  # (iid, disp_name, disp_addr, size_txt)

        if is_static and self.static_prog:
            for fn in self.static_prog.sorted_functions:
                disp_name = self.project_db.display_func_name(fn.orig_name, fn.start_addr)
                addr_str = hex(fn.start_addr)
                x_cnt = self.xref_engine.count_xrefs_to(fn.start_addr)
                if not flt or flt in disp_name.lower() or flt in fn.orig_name.lower() or flt in addr_str.lower() or flt in fn.section.lower():
                    entries.append((addr_str, disp_name, addr_str, str(x_cnt)))
        else:
            for addr_str, orig_name in self.proc_raw_funcs:
                st_hex = self.addr_mapper.runtime_hex_to_static_hex(addr_str)
                st_int = int(st_hex, 16) if st_hex else None
                disp_name = self.project_db.display_func_name(orig_name, st_int)
                x_txt = str(self.xref_engine.count_xrefs_to(st_int)) if st_int is not None else "-"
                if not flt or flt in disp_name.lower() or flt in orig_name.lower() or flt in addr_str.lower():
                    entries.append((addr_str, disp_name, addr_str, x_txt))

        for iid, dname, daddr, sz in entries:
            self.func_tree.insert("", "end", iid=iid, values=(dname, daddr, sz))

        # Sezione Dati & Variabili Globali (.data, .bss, puntatori a funzione) subito sotto le funzioni
        data_entries: list[tuple[str, str, str, str, str]] = []
        if self.static_prog and self.static_prog.sorted_data_symbols:
            for ds in self.static_prog.sorted_data_symbols:
                disp_name = self.project_db.display_data_name(ds.orig_name, ds.addr)
                disp_addr = ds.addr_hex if is_static else hex(self.addr_mapper.static_to_runtime(ds.addr))
                x_cnt = self.xref_engine.count_xrefs_to(ds.addr)
                if (
                    not flt
                    or flt in disp_name.lower()
                    or flt in ds.orig_name.lower()
                    or flt in disp_addr.lower()
                    or flt in ds.section.lower()
                    or flt in ds.kind.lower()
                ):
                    icon = "⚡ " if ds.is_func_ptr else "📦 "
                    tag = "data_ptr" if ds.is_func_ptr else "data_item"
                    data_entries.append((f"DATA:{ds.addr_hex}", f"{icon}{disp_name}", disp_addr, str(x_cnt), tag))

            if data_entries:
                self.func_tree.insert(
                    "",
                    "end",
                    iid="DATA_SECTION_HEADER",
                    values=(f"━━ 📦 DATI & GLOBALI ({len(data_entries)}) ━━", "", ""),
                    tags=("data_hdr",),
                )
                for iid, dname, daddr, sz, tag in data_entries:
                    self.func_tree.insert("", "end", iid=iid, values=(dname, daddr, sz), tags=(tag,))

        if data_entries:
            self.func_count_var.set(f"{len(entries)} {self.tr.t('unit_funcs')} • {len(data_entries)} dati")
        else:
            self.func_count_var.set(f"{len(entries)} {self.tr.t('unit_funcs')}")

    def _get_selected_sidebar_data(self) -> tuple[int | None, str | None]:
        sel = self.func_tree.selection()
        if sel and sel[0].startswith("DATA:"):
            addr_hex = sel[0][5:]
            try:
                return int(addr_hex, 16), addr_hex
            except ValueError:
                pass
        cached = getattr(self, "_ctx_sidebar_data_addr", None)
        if cached is not None:
            return cached, hex(cached)
        return None, None

    def _ensure_data_side_menu(self):
        if not hasattr(self, "data_side_menu"):
            self.data_side_menu = tk.Menu(self.root, tearoff=0)
            self.data_side_menu.add_command(
                label="📋 Dettagli & Contenuto Completo...",
                command=self._ctx_inspect_sidebar_data,
            )
            self.data_side_menu.add_separator()
            self.data_side_menu.add_command(label="🏷 Rinomina Dato / Puntatore [N]", command=self._ctx_rename_sidebar_data)
            self.data_side_menu.add_command(label="🔎 Chi tocca questa variabile?", command=self._ctx_who_touches_sidebar_data)
            self.data_side_menu.add_command(label="🔍 Trova Xrefs [X]", command=self._ctx_xrefs_sidebar_data)
            self.data_side_menu.add_separator()
            self.data_side_menu.add_command(label="👁 Aggiungi Watchpoint", command=self._ctx_watchpoint_sidebar_data)
            self.data_side_menu.add_command(label="🔢 Apri in Hex Editor", command=self._ctx_dump_sidebar_data)

    def _ctx_inspect_sidebar_data(self):
        st_addr, _ = self._get_selected_sidebar_data()
        if st_addr is not None:
            self.open_data_inspector_dialog(st_addr)

    def _on_func_sidebar_select(self, _e):
        if getattr(self, "_syncing_sidebar", False):
            return
        sel = self.func_tree.selection()
        if not sel:
            return
        iid = sel[0]
        if iid == "DATA_SECTION_HEADER":
            return
        if iid.startswith("DATA:"):
            try:
                self._ctx_sidebar_data_addr = int(iid[5:], 16)
            except ValueError:
                self._ctx_sidebar_data_addr = None
            st_int, addr_hex = self._get_selected_sidebar_data()
            if st_int is not None and addr_hex:
                ds = self.static_prog.data_symbols_by_addr.get(st_int) if self.static_prog else None
                disp = self.project_db.display_data_name(ds.orig_name if ds else f"DAT_{st_int:x}", st_int)
                self.status_var.set(f"Dato selezionato: {disp} @ {addr_hex}  (Doppio click o Tasto Destro → Dettagli / Hex Editor)")
            return
        self._ctx_sidebar_data_addr = None
        self._jump_or_load_map_address(iid)

    def _on_func_sidebar_right_click(self, e):
        row = self.func_tree.identify_row(e.y)
        if not row or row == "DATA_SECTION_HEADER":
            return
        self._syncing_sidebar = True
        try:
            self.func_tree.selection_set(row)
        finally:
            self._syncing_sidebar = False
        if row.startswith("DATA:"):
            try:
                self._ctx_sidebar_data_addr = int(row[5:], 16)
            except ValueError:
                self._ctx_sidebar_data_addr = None
            self._ensure_data_side_menu()
            self.data_side_menu.tk_popup(e.x_root, e.y_root)
        else:
            self._ctx_sidebar_data_addr = None
            self.func_side_menu.tk_popup(e.x_root, e.y_root)

    def _ctx_rename_sidebar_data(self):
        st_addr, addr_hex = self._get_selected_sidebar_data()
        if st_addr is None or not addr_hex:
            return
        ds = self.static_prog.data_symbols_by_addr.get(st_addr) if self.static_prog else None
        orig = ds.orig_name if ds else f"DAT_{st_addr:x}"
        cur_disp = self.project_db.display_data_name(orig, st_addr)
        new_name = simpledialog.askstring(
            "Rinomina Dato / Variabile Globale [N]",
            f"Nuovo nome per '{cur_disp}' (originale: {orig} @ {addr_hex}):",
            initialvalue=cur_disp,
            parent=self.root,
        )
        if new_name is not None:
            self.project_db.set_label(st_addr, new_name)
            self._log_gdb(f"[SIMBOLI] Dato {orig} ({addr_hex}) -> {new_name or orig}\n", "sys")
            self._refresh_views_after_rename()

    def _ctx_who_touches_sidebar_data(self):
        st_addr, addr_hex = self._get_selected_sidebar_data()
        if st_addr is None or not addr_hex:
            return
        ds = self.static_prog.data_symbols_by_addr.get(st_addr) if self.static_prog else None
        disp = self.project_db.display_data_name(ds.orig_name if ds else f"DAT_{st_addr:x}", st_addr)
        rt_addr = self.addr_mapper.static_to_runtime(st_addr)
        sz = (ds.size if (ds and ds.size in (1, 2, 4, 8)) else (8 if (ds and ds.is_func_ptr) else 4))
        self._open_variable_access_dialog(
            title_label=f"{disp} ({addr_hex})",
            static_addr=st_addr,
            runtime_expr=hex(rt_addr),
            size_bytes=sz,
        )

    def _ctx_xrefs_sidebar_data(self):
        st_addr, addr_hex = self._get_selected_sidebar_data()
        if st_addr is None or not addr_hex:
            return
        ds = self.static_prog.data_symbols_by_addr.get(st_addr) if self.static_prog else None
        orig = ds.orig_name if ds else None
        disp = self.project_db.display_data_name(orig or f"DAT_{st_addr:x}", st_addr)
        self._open_xrefs_window(f"{disp} ({addr_hex})", target_addr=addr_hex, target_name=orig)

    def _ctx_watchpoint_sidebar_data(self):
        st_addr, _ = self._get_selected_sidebar_data()
        if st_addr is None:
            return
        ds = self.static_prog.data_symbols_by_addr.get(st_addr) if self.static_prog else None
        rt_addr = self.addr_mapper.static_to_runtime(st_addr)
        sz = 8 if (ds and ds.is_func_ptr) else 4
        self._open_watchpoint_dialog(initial_expr=f"*{hex(rt_addr)}", suggested_size=sz)

    def _ctx_dump_sidebar_data(self):
        st_addr, _ = self._get_selected_sidebar_data()
        if st_addr is None:
            return
        rt_addr = self.addr_mapper.static_to_runtime(st_addr)
        target_hex = hex(rt_addr if self.gdb.alive else st_addr)
        self._focus_hexdump_tab()
        self._inspect_hex_dump(target_hex)

    def _get_selected_sidebar_func(self) -> tuple[str | None, str | None]:
        sel = self.func_tree.selection()
        if not sel:
            return None, None
        addr_hex = sel[0]
        if addr_hex == "DATA_SECTION_HEADER" or addr_hex.startswith("DATA:"):
            return None, None
        vals = self.func_tree.item(addr_hex, "values")
        disp_name = vals[0] if vals else None
        orig_name = self.symbols.resolve_original_func(disp_name) if disp_name else None
        return addr_hex, orig_name

    def _ctx_rename_sidebar_func(self):
        if self._get_selected_sidebar_data()[0] is not None:
            self._ctx_rename_sidebar_data()
            return
        addr_hex, orig_name = self._get_selected_sidebar_func()
        if not addr_hex:
            return
        st_addr, _ = self.addr_mapper.normalize_address(int(addr_hex, 16))
        fn = self.static_prog.functions_by_addr.get(st_addr) if (self.static_prog and st_addr is not None) else None
        real_orig = fn.orig_name if fn else (orig_name or f"sub_{int(addr_hex, 16):x}")
        cur_disp = self.project_db.display_func_name(real_orig, st_addr)
        new_name = simpledialog.askstring(
            "Rinomina Funzione [N]",
            f"Nuovo nome per '{cur_disp}' (originale: {real_orig} @ {addr_hex}):",
            initialvalue=cur_disp,
            parent=self.root,
        )
        if new_name is not None:
            self.project_db.rename_function(real_orig, new_name, func_static_addr=st_addr)
            self._log_gdb(f"[SIMBOLI] Funzione {real_orig} ({addr_hex}) -> {new_name or real_orig}\n", "sys")
            self._refresh_views_after_rename()

    def _ctx_sidebar_func_to_dynamic(self):
        addr_hex, _ = self._get_selected_sidebar_func()
        if not addr_hex:
            return
        st_addr, rt_addr = self.addr_mapper.normalize_address(int(addr_hex, 16))
        if self.view_mode != "dynamic":
            self.view_mode = "dynamic"
            self._update_mode_switch_style()
            self._render_process_map()
        self._jump_or_load_map_address(hex(rt_addr if rt_addr else (st_addr or 0)))

    def _ctx_xrefs_sidebar_func(self):
        if self._get_selected_sidebar_data()[0] is not None:
            self._ctx_xrefs_sidebar_data()
            return
        addr_hex, orig_name = self._get_selected_sidebar_func()
        if not addr_hex:
            return
        disp = self.symbols.display_func_name(orig_name) if orig_name else addr_hex
        self._open_xrefs_window(f"{disp} ({addr_hex})", target_addr=addr_hex, target_name=orig_name)

    def _ctx_bp_sidebar_func(self):
        addr_hex, _ = self._get_selected_sidebar_func()
        if addr_hex:
            self._toggle_breakpoint_at(addr_hex)

    def _ctx_dump_sidebar_func(self):
        addr_hex, _ = self._get_selected_sidebar_func()
        if not addr_hex:
            return
        addr_int = int(addr_hex, 16)
        _, rt_int = self.addr_mapper.normalize_address(addr_int)
        self.dump_addr_var.set(hex(rt_int))
        self._focus_hexdump_tab()
        self.refresh_all()

    def _ctx_open_sidebar_func_cfg(self):
        addr_hex, _ = self._get_selected_sidebar_func()
        if not addr_hex:
            return
        st_addr, _ = self.addr_mapper.normalize_address(int(addr_hex, 16))
        if st_addr is not None:
            self._set_studio_subview("cfg")
            self._refresh_cfg_view(func_addr=st_addr, preserve_camera=False, push_history=True)

    def _render_process_map(self, preserve_pos: bool = False):
        is_static = self.view_mode == "static"
        self.proc_raw_items = self.static_raw_items if is_static else self.dyn_raw_items
        self.proc_raw_funcs = self.static_raw_funcs if is_static else self.dyn_raw_funcs

        self.proc_line_to_item.clear()
        self.proc_line_to_header.clear()
        self.proc_addr_to_line.clear()
        self.current_arrow_line = None

        if self.binary_path:
            self._show_welcome_state(False)
        self._update_mode_switch_style()
        rows = self._build_static_disasm_rows() if is_static else self._build_dynamic_disasm_rows()

        self.func_map = {
            f"{self.symbols.display_func_name(name)} ({addr})": addr
            for addr, name in self.proc_raw_funcs
        }
        self.func_combo["values"] = list(self.func_map.keys())
        if self.func_map and not self.func_select_var.get():
            self.func_combo.current(0)

        for idx, r in enumerate(rows):
            if r.display_addr is not None and r.kind == "instruction":
                self.proc_addr_to_line[hex(r.display_addr)] = idx + 1

        self.disasm_view.set_rows(rows, preserve_position=preserve_pos)
        self._render_func_sidebar()

        lbl_mode = self.tr.t("mode_static") if is_static else self.tr.t("mode_dynamic")
        n_ins = len(self.disasm_view.display_addr_to_row)
        self.status_var.set(self.tr.t("msg_view_ready", mode=lbl_mode, count=n_ins))
        self._sync_rip_arrow()
        if getattr(self, "studio_subview", "disasm") == "cfg":
            self._refresh_cfg_view(preserve_camera=True)

    def _on_follow_rip_toggled(self):
        if self.follow_rip_var.get() and self.current_runtime_rip:
            self._sync_rip_arrow()

    def _sync_rip_arrow(self):
        rip_rt_int: int | None = None
        rip_st_int: int | None = None
        if self.current_runtime_rip:
            try:
                rip_rt_int = int(self.current_runtime_rip, 16)
                rip_st_int = self.addr_mapper.runtime_to_static(rip_rt_int)
            except ValueError:
                pass

        act_bp_rt_ints = {int(a, 16) for a in self.active_bp_addrs}
        self.disasm_view.update_execution_markers(
            rip_static=rip_st_int,
            rip_runtime=rip_rt_int,
            active_bp_static=self.active_bp_static,
            active_bp_runtime=act_bp_rt_ints,
            pending_bp_static=self.pending_bp_static,
        )
        if hasattr(self, "cfg_view") and self.cfg_view is not None:
            # Se "Segui RIP" è attivo e $rip entra in una nuova funzione mentre siamo sul Grafo CFG, aprila automaticamente!
            if (
                self.follow_rip_var.get()
                and rip_st_int is not None
                and self.static_prog is not None
                and getattr(self, "studio_subview", "disasm") == "cfg"
            ):
                rip_fn = self.static_prog.find_function_containing(rip_st_int)
                if rip_fn is not None and self.cfg_view.current_func_addr != rip_fn.start_addr:
                    self._refresh_cfg_view(func_addr=rip_fn.start_addr, preserve_camera=False, push_history=True)
            self.cfg_view.update_execution_state(
                rip_static=rip_st_int,
                active_bp_static=self.active_bp_static,
                pending_bp_static=self.pending_bp_static,
                follow_rip=bool(self.follow_rip_var.get()),
            )

        if self.current_runtime_rip and rip_rt_int is not None:
            if rip_st_int is not None and rip_st_int != rip_rt_int:
                self.rip_var.set(f"● RIP {self.current_runtime_rip} (ELF {hex(rip_st_int)})")
            else:
                self.rip_var.set(f"● RIP {self.current_runtime_rip}")

            target_for_view = rip_st_int if self.view_mode == "static" else rip_rt_int
            row_idx = None
            if target_for_view is not None:
                row_idx = (
                    self.disasm_view.static_addr_to_row.get(target_for_view)
                    if self.view_mode == "static"
                    else self.disasm_view.display_addr_to_row.get(target_for_view)
                )

            if row_idx is not None:
                row = self.disasm_view.rows[row_idx]
                rip_changed = self.current_runtime_rip != getattr(self, "_last_synced_rip_val", None)
                self._last_synced_rip_val = self.current_runtime_rip
                if self.follow_rip_var.get() and rip_changed:
                    self.disasm_view.select_row_index(row_idx, scroll=True, center=True)
                if self._last_paused_signal:
                    self.next_action_var.set(
                        self.tr.t("msg_sig_paused", sig=self._last_paused_signal, rip=self.current_runtime_rip)
                    )
                elif row.item_dict and row.kind == "instruction":
                    self._update_next_action(row.item_dict)
                self._sync_c_view_with_rip()
            else:
                in_binary = any(s <= rip_rt_int <= e for s, e, _ in self.exec_sections)
                if self.view_mode == "dynamic" and in_binary and not self.fetching_proc_map:
                    self._fetch_process_disassembly(center_addr=rip_rt_int)
                elif self._last_paused_signal:
                    self.next_action_var.set(
                        self.tr.t("msg_sig_paused", sig=self._last_paused_signal, rip=self.current_runtime_rip)
                    )
                else:
                    self.next_action_var.set(self.tr.t("msg_ext_lib", rip=self.current_runtime_rip))
        else:
            if not self.gdb.alive and self.disasm_view.rows:
                self.rip_var.set(self.tr.t("gdb_offline"))
                self.next_action_var.set(self.tr.t("msg_static_ready"))
            elif self.last_termination_signal:
                self.rip_var.set(self.tr.t("proc_signal", sig=self.last_termination_signal))
                self.next_action_var.set(self.tr.t("msg_sig_killed", sig=self.last_termination_signal))
            elif not self.program_running and self.disasm_view.rows:
                self.rip_var.set(self.tr.t("proc_terminated"))
                self.next_action_var.set(self.tr.t("msg_proc_ended"))
            elif not self.binary_path:
                self.rip_var.set(self.tr.t("gdb_inactive"))
            else:
                self.rip_var.set(self.tr.t("proc_terminated"))
                self.next_action_var.set(self.tr.t("msg_proc_ended"))
        if hasattr(self, "_refresh_control_states"):
            self._refresh_control_states()

    def _update_next_action(self, item: dict):
        addr, code = item["addr"], item["code"]
        nxt, tgt, kind = item.get("next_addr") or "end", item.get("target_addr") or "?", item.get("branch_kind")
        if kind == "call":
            self.next_action_var.set(self.tr.t("msg_stop_call", addr=addr, code=code, nxt=nxt, tgt=tgt))
        elif kind == "cond":
            self.next_action_var.set(self.tr.t("msg_stop_cond", addr=addr, code=code, nxt=nxt, tgt=tgt))
        else:
            self.next_action_var.set(self.tr.t("msg_stop_seq", addr=addr, code=code, nxt=nxt))

    def _on_func_selected(self, _e):
        addr = self.func_map.get(self.func_select_var.get())
        if addr:
            self._jump_or_load_map_address(addr)

    def _search_next(self):
        term = self.search_var.get().strip()
        if not term:
            return
        row = self.disasm_view.search_next(term)
        if not row:
            self.status_var.set(self.tr.t("msg_no_match", term=term))

    def _goto_address_dialog(self):
        addr = simpledialog.askstring(
            self.tr.t("dlg_goto_title"),
            self.tr.t("dlg_goto_prompt"),
            parent=self.root,
        )
        if not addr:
            return
        try:
            norm = hex(int(addr.strip(), 16))
        except ValueError:
            messagebox.showwarning(self.tr.t("dlg_goto_title"), self.tr.t("dlg_invalid_addr"), parent=self.root)
            return
        self._jump_or_load_map_address(norm)

    def _jump_or_load_map_address(self, addr_str: str):
        try:
            val = int(addr_str, 16)
        except ValueError:
            return

        st_addr, rt_addr = self.addr_mapper.normalize_address(val)
        target_int = (st_addr if st_addr is not None else val) if self.view_mode == "static" else rt_addr

        row = self.disasm_view.jump_to_address(target_int, select=True, push_history=True)
        if getattr(self, "studio_subview", "disasm") == "cfg" and st_addr is not None and self.static_prog:
            fn = self.static_prog.find_function_containing(st_addr)
            if fn is not None:
                same_fn = (self.cfg_view.current_func_addr == fn.start_addr)
                self._refresh_cfg_view(func_addr=fn.start_addr, preserve_camera=same_fn, push_history=not same_fn)
                self.cfg_view.selected_insn_addr = st_addr
                if self.cfg_view.current_cfg:
                    blk = self.cfg_view.current_cfg.find_block_for_addr(st_addr)
                    if blk is not None:
                        self.cfg_view.selected_block_addr = blk.start_addr
                        self.cfg_view.center_on_block(blk)
                return
        if row is not None:
            return

        # Fallback: se in vista dinamica l'indirizzo appartiene al binario ma non è ancora in cache
        if self.view_mode == "dynamic" and any(s <= rt_addr <= e for s, e, _ in self.exec_sections):
            self._fetch_process_disassembly(center_addr=rt_addr)
        else:
            self._log_gdb(f"[NAVIGAZIONE] Indirizzo {addr_str} fuori dalle sezioni eseguibili correnti.\n", "sys")

    def _on_disasm_row_selected(self, row: DisasmRow):
        if row.kind == "func_header":
            self.selected_header = row.item_dict
            self.selected_item = None
            return

        if row.kind != "instruction" or not row.item_dict:
            return

        self.selected_header = None
        item = row.item_dict
        self.selected_item = item

        # Sincronizza la selezione nella sidebar funzioni senza causare jump ricorsivi
        # (non sovrascrive mai la selezione se l'utente sta ispezionando i DATI & GLOBALI!)
        f_key = hex(row.func_addr) if (self.view_mode == "static" and row.func_addr is not None) else None
        if f_key and hasattr(self, "func_tree") and self.func_tree.exists(f_key):
            cur_sel = self.func_tree.selection()
            is_data_sel = bool(cur_sel and (cur_sel[0].startswith("DATA:") or cur_sel[0] == "DATA_SECTION_HEADER"))
            if not is_data_sel and (not cur_sel or cur_sel[0] != f_key):
                self._syncing_sidebar = True
                try:
                    self.func_tree.selection_set(f_key)
                    self.func_tree.see(f_key)
                finally:
                    self._syncing_sidebar = False

        nxt = item.get("next_addr") or "end"
        if item.get("target_addr"):
            self.branch_info_var.set(
                self.tr.t("msg_row_branch", addr=item["addr"], code=item["code"], tgt=item["target_addr"], nxt=nxt)
            )
        else:
            self.branch_info_var.set(self.tr.t("msg_row_seq", addr=item["addr"], code=item["code"], nxt=nxt))

        # Sync live della vista Codice C di Ghidra con la riga selezionata nel Disassembly
        if getattr(self, "c_functions", None) and row.static_addr is not None:
            self._sync_c_view_with_addr(row.static_addr)

    def _on_disasm_row_double_click(self, row: DisasmRow) -> bool:
        if row.kind == "instruction" and row.item_dict and row.item_dict.get("target_addr"):
            self._jump_or_load_map_address(row.item_dict["target_addr"])
            return True
        return False

    def _on_disasm_row_right_click(self, row: DisasmRow, e):
        t = self.tr.t
        ci = self.ctx_idx
        other_lbl = t("ctx_go_dyn") if self.view_mode == "static" else t("ctx_go_stat")

        if row.kind == "func_header" and row.item_dict:
            self.selected_header = row.item_dict
            self.selected_item = None
            faddr = row.item_dict["addr"]
            self.ctx_menu.entryconfig(ci["bp_here"], label=f"{t('ctx_bp_add')} ({faddr}) [F2]", state="normal")
            self.ctx_menu.entryconfig(ci["bp_next"], state="disabled")
            self.ctx_menu.entryconfig(ci["go_true"], state="disabled")
            self.ctx_menu.entryconfig(ci["go_false"], state="disabled")
            self.ctx_menu.entryconfig(ci["go_other_view"], label=other_lbl, state="normal")
            self.ctx_menu.entryconfig(ci["go_hexdump"], state="normal")
            self.ctx_menu.entryconfig(ci["go_rip"], state="normal" if self.current_runtime_rip else "disabled")
            self.ctx_menu.entryconfig(ci["run_here"], state="normal" if self.binary_path else "disabled")
            self.ctx_menu.entryconfig(ci["rename"], state="normal")
            self.ctx_menu.entryconfig(ci["comment"], state="normal")
            self.ctx_menu.entryconfig(ci["patch"], state="disabled")
            self.ctx_menu.entryconfig(ci["nop"], state="disabled")
            self.ctx_menu.entryconfig(ci["xrefs"], state="normal")
            self.ctx_menu.tk_popup(e.x_root, e.y_root)
            return

        it = self.selected_item
        if not it:
            return

        st_a = it.get("static_addr")
        has_bp = (
            (st_a is not None and (st_a in self.active_bp_static or st_a in self.pending_bp_static))
            or (it["addr"] in self.active_bp_addrs)
        )
        bp_verb = t("ctx_bp_remove") if has_bp else t("ctx_bp_add")

        self.ctx_menu.entryconfig(ci["bp_here"], label=f"{bp_verb} ({it['addr']}) [F2]", state="normal")
        self.ctx_menu.entryconfig(ci["bp_next"], state="normal" if it.get("next_addr") else "disabled")
        self.ctx_menu.entryconfig(
            ci["go_true"],
            label=f"{t('ctx_go_true')} ({it.get('target_addr') or 'N/D'})",
            state="normal" if it.get("target_addr") else "disabled",
        )
        self.ctx_menu.entryconfig(
            ci["go_false"],
            label=f"{t('ctx_go_false')} ({it.get('next_addr') or 'N/D'})",
            state="normal" if it.get("next_addr") else "disabled",
        )
        self.ctx_menu.entryconfig(ci["go_other_view"], label=other_lbl, state="normal")
        self.ctx_menu.entryconfig(ci["go_hexdump"], state="normal")
        self.ctx_menu.entryconfig(ci["go_rip"], state="normal" if self.current_runtime_rip else "disabled")
        self.ctx_menu.entryconfig(ci["run_here"], state="normal" if self.binary_path else "disabled")
        self.ctx_menu.entryconfig(ci["rename"], state="normal")
        self.ctx_menu.entryconfig(ci["comment"], state="normal")
        can_patch = bool(self.static_prog or (self.gdb.alive and self.program_running))
        self.ctx_menu.entryconfig(ci["patch"], state="normal" if can_patch else "disabled")
        self.ctx_menu.entryconfig(ci["nop"], state="normal" if can_patch else "disabled")
        self.ctx_menu.entryconfig(ci["xrefs"], state="normal")
        self.ctx_menu.tk_popup(e.x_root, e.y_root)

    def _get_active_target_addr_str(self) -> str | None:
        if self.selected_item:
            return self.selected_item.get("addr")
        if self.selected_header:
            return self.selected_header.get("addr")
        return None

    def _ctx_bp_here(self):
        addr = self._get_active_target_addr_str()
        if addr:
            self._toggle_breakpoint_at(addr)

    def _ctx_bp_next(self):
        if self.selected_item and self.selected_item.get("next_addr"):
            self._toggle_breakpoint_at(self.selected_item["next_addr"], force_add=True)

    def _ctx_go_true(self):
        if self.selected_item and self.selected_item.get("target_addr"):
            self._jump_or_load_map_address(self.selected_item["target_addr"])

    def _ctx_go_false(self):
        if self.selected_item and self.selected_item.get("next_addr"):
            self._jump_or_load_map_address(self.selected_item["next_addr"])

    def _ctx_go_rip(self):
        if self.current_runtime_rip:
            self._jump_or_load_map_address(self.current_runtime_rip)
            if getattr(self, "studio_subview", "disasm") == "cfg" and hasattr(self, "cfg_view"):
                self.cfg_view.center_on_rip()

    # ------------------------------------------------------------------
    # Integrazione Control Flow Graph (CFG) Interattivo + Ghidra
    # ------------------------------------------------------------------
    def _resolve_active_cfg_func_addr(self) -> int | None:
        if not self.static_prog:
            return None

        # 1. Se una riga o un header funzione è attualmente selezionato, usa quella funzione
        if self.selected_item:
            fa = self.selected_item.get("func_addr")
            if fa is not None and fa in self.static_prog.functions_by_addr:
                return fa
            sa = self.selected_item.get("static_addr")
            if sa is not None:
                fn = self.static_prog.find_function_containing(sa)
                if fn is not None:
                    return fn.start_addr

        if self.selected_header:
            ha = self.selected_header.get("static_addr")
            if ha is not None:
                fn = self.static_prog.find_function_containing(ha)
                if fn is not None:
                    return fn.start_addr

        # 2. Se $rip è attivo dentro il binario, usa la funzione di $rip
        if self.current_runtime_rip:
            try:
                rip_st = self.addr_mapper.runtime_to_static(int(self.current_runtime_rip, 16))
                if rip_st is not None:
                    fn = self.static_prog.find_function_containing(rip_st)
                    if fn is not None:
                        return fn.start_addr
            except ValueError:
                pass

        # 3. Altrimenti funzione selezionata nella sidebar o 'main'
        if hasattr(self, "func_tree"):
            sel = self.func_tree.selection()
            if sel:
                try:
                    st_a, _ = self.addr_mapper.normalize_address(int(sel[0], 16))
                    if st_a is not None and st_a in self.static_prog.functions_by_addr:
                        return st_a
                except ValueError:
                    pass

        main_fn = next((f for f in self.static_prog.sorted_functions if f.orig_name == "main"), None)
        if main_fn is not None:
            return main_fn.start_addr
        return self.static_prog.sorted_functions[0].start_addr if self.static_prog.sorted_functions else None

    def _refresh_cfg_view(
        self,
        func_addr: int | None = None,
        preserve_camera: bool = True,
        push_history: bool = False,
    ) -> None:
        if not self.static_prog or not hasattr(self, "cfg_view") or self.cfg_view is None:
            return
        target_faddr = func_addr
        if target_faddr is None:
            target_faddr = self.cfg_view.current_func_addr or self._resolve_active_cfg_func_addr()
        if target_faddr is None:
            return

        gfunc = self.find_ghidra_func_for_addr(target_faddr) if hasattr(self, "find_ghidra_func_for_addr") else None
        ram_p = {
            p.static_addr: (p.patch_bytes, p.label)
            for p in self.ram_only_patches.values()
            if p.enabled
        }
        self.cfg_view.load_function(
            func_addr=target_faddr,
            static_prog=self.static_prog,
            project_db=self.project_db,
            ghidra_func=gfunc,
            pie_base=self.pie_base,
            ram_patches=ram_p,
            preserve_camera=preserve_camera,
            push_history=push_history,
        )
        rip_st = None
        if self.current_runtime_rip:
            try:
                rip_st = self.addr_mapper.runtime_to_static(int(self.current_runtime_rip, 16))
            except ValueError:
                rip_st = None
        self.cfg_view.update_execution_state(
            rip_static=rip_st,
            active_bp_static=self.active_bp_static,
            pending_bp_static=self.pending_bp_static,
            follow_rip=False,
        )

    def _on_cfg_insn_selected(self, static_addr: int) -> None:
        g_idx = self.disasm_view.static_addr_to_row.get(static_addr)
        if g_idx is None:
            rt_a = self.addr_mapper.static_to_runtime(static_addr)
            g_idx = self.disasm_view.display_addr_to_row.get(rt_a)
        if g_idx is not None:
            self.disasm_view.select_row_index(g_idx, scroll=False)

    def _on_cfg_insn_right_click(self, static_addr: int, event) -> None:
        g_idx = self.disasm_view.static_addr_to_row.get(static_addr)
        if g_idx is None:
            rt_a = self.addr_mapper.static_to_runtime(static_addr)
            g_idx = self.disasm_view.display_addr_to_row.get(rt_a)
        if g_idx is not None and 0 <= g_idx < len(self.disasm_view.rows):
            row = self.disasm_view.select_row_index(g_idx, scroll=False)
            if row is not None:
                self._on_disasm_row_right_click(row, event)

    def _on_cfg_navigate_func(self, target_static_addr: int, push_history: bool = True) -> None:
        if not self.static_prog:
            return
        fn = self.static_prog.find_function_containing(target_static_addr)
        if fn is None:
            return
        self._refresh_cfg_view(func_addr=fn.start_addr, preserve_camera=False, push_history=push_history)
        disp_target = fn.start_addr if self.view_mode == "static" else self.addr_mapper.static_to_runtime(fn.start_addr)
        self.disasm_view.jump_to_address(disp_target, select=True, push_history=push_history)

    def _on_cfg_jump_to_listing(self, static_addr: int) -> None:
        self._set_studio_subview("disasm")
        disp_target = static_addr if self.view_mode == "static" else self.addr_mapper.static_to_runtime(static_addr)
        self.disasm_view.jump_to_address(disp_target, select=True, push_history=True)

    def _ctx_jump_other_view(self):
        addr = self._get_active_target_addr_str()
        if not addr:
            return
        st_addr, rt_addr = self.addr_mapper.normalize_address(int(addr, 16))
        if self.view_mode == "static":
            if not self.dyn_raw_items and self.gdb.alive and self.program_running:
                self._fetch_process_disassembly(center_addr=rt_addr)
            self.view_mode = "dynamic"
            self._update_mode_switch_style()
            self._render_process_map()
            self._jump_or_load_map_address(hex(rt_addr))
        else:
            self.view_mode = "static"
            self._update_mode_switch_style()
            self._render_process_map()
            if st_addr is not None:
                self._jump_or_load_map_address(hex(st_addr))

    def _ctx_follow_insn_in_dump(self):
        addr = self._get_active_target_addr_str()
        if not addr:
            return
        st_addr, rt_addr = self.addr_mapper.normalize_address(int(addr, 16))
        live_ram = bool(self.gdb.alive and self.program_running)
        target_hex = hex(rt_addr) if live_ram else hex(st_addr if st_addr is not None else rt_addr)
        self._quick_inspect_dump(target_hex)

    def _ctx_run_here(self):
        addr = self._get_active_target_addr_str()
        if not addr:
            return
        st_addr, rt_addr = self.addr_mapper.normalize_address(int(addr, 16))
        if not self.gdb.alive or not self.program_running:
            # Accoda il target statico: verrà eseguito da _finish_entry_init dopo pie_base e patch!
            self._pending_run_until_static = st_addr if st_addr is not None else rt_addr
            self._init_to_entry_point()
            return
        self._last_paused_signal = ""
        self.gdb.send_raw(f"tbreak *{hex(rt_addr)}")
        self.gdb.send_raw("continue")
        self.refresh_all()

    def _apply_pending_breakpoints_to_gdb(self):
        if not self.gdb.alive:
            return
        # Elimina SOLO i breakpoint precedentemente gestiti da Kitsune, preservando quelli manuali dell'utente!
        for old_num in sorted(self._managed_gdb_bp_nums, key=lambda x: int(x) if x.isdigit() else 0):
            self.gdb.send_raw(f"delete {old_num}")
        self._managed_gdb_bp_nums.clear()

        for st_bp in sorted(self.pending_bp_static):
            rt_bp = self.addr_mapper.static_to_runtime(st_bp)
            self.gdb.send_raw(f"break *{hex(rt_bp)}")
        if self.pending_bp_static:
            self._log_gdb(
                f"[BP SYNC] Applicati {len(self.pending_bp_static)} breakpoint statici in GDB (base PIE: {hex(self.pie_base)}).\n",
                "sys",
            )

    def _apply_pending_watchpoints_to_gdb(self):
        if not self.gdb.alive or not self.project_db.watchpoints:
            return
        # Elimina eventuali vecchi watchpoint gestiti prima di ri-armarli al riavvio (evita numeri 1..260!)
        old_wps = getattr(self, "_managed_gdb_wp_nums", set())
        for old_num in sorted(old_wps, key=lambda x: int(x) if str(x).isdigit() else 0):
            self.gdb.send_raw(f"delete {old_num}")
        self._managed_gdb_wp_nums = set()

        armed = 0
        seen_cmds: set[str] = set()
        for wp in self.project_db.watchpoints:
            if not wp.enabled:
                continue
            cmd = wp.to_gdb_command(self.addr_mapper)
            if cmd in seen_cmds:
                continue
            seen_cmds.add(cmd)
            self.gdb.send_raw(cmd)
            armed += 1
        if armed:
            self._log_gdb(
                f"[WATCHPOINT SYNC] Armati {armed}/{len(self.project_db.watchpoints)} watchpoint in GDB (base PIE: {hex(self.pie_base)}).\n",
                "sys",
            )

    def _open_watchpoint_dialog(self, initial_expr: str | None = None, suggested_size: int = 4):
        if not self.binary_path:
            messagebox.showwarning("Nessun binario", "Carica prima un binario ELF.", parent=self.root)
            return
        from ui.panels import WatchpointDialog

        expr = (initial_expr or "").strip()
        if not expr:
            expr = self._get_active_target_addr_str() or self.dump_addr_var.get().strip() or ""
        live_ram = bool(self.gdb.alive and self.program_running)
        dlg = WatchpointDialog(
            self.root,
            initial_expr=expr,
            on_create=self._create_watchpoint,
            live_ram_available=live_ram,
        )
        if suggested_size in (1, 2, 4, 8):
            dlg.size_var.set(suggested_size)

    def _create_watchpoint(self, expr: str, mode: str, size: int, note: str):
        clean_expr = expr.strip().lstrip("*").strip()
        parsed = self.addr_mapper.parse_address(clean_expr)
        st_addr = None
        if parsed is not None:
            # Solo se l'indirizzo appartiene davvero all'ELF/PE statico lo normalizziamo a static_addr
            st_cand, _ = self.addr_mapper.normalize_address(parsed)
            if st_cand is not None and self.addr_mapper.section_at_vaddr(st_cand) is not None:
                st_addr = st_cand

        # Evita duplicati dello stesso watchpoint (stesso indirizzo/espressione e modalità)
        for existing in self.project_db.watchpoints:
            ex_clean = existing.expr.strip().lstrip("*").strip()
            if (
                existing.enabled
                and existing.mode == mode
                and ((st_addr is not None and existing.static_addr == st_addr) or ex_clean.lower() == clean_expr.lower())
            ):
                self._log_gdb(f"[WATCHPOINT] Watchpoint già attivo su {clean_expr} ({mode}) — nessun duplicato creato.\n", "sys")
                return

        wp = self.project_db.add_watchpoint(
            expr=clean_expr,
            static_addr=st_addr,
            mode=mode,
            size=size,
            note=note,
            enabled=True,
        )
        if self.gdb.alive:
            cmd = wp.to_gdb_command(self.addr_mapper)
            self.gdb.send_raw(cmd)
            self._log_gdb(f"[WATCHPOINT] Armato live: {cmd}\n", "sys")
            self.refresh_all()
        else:
            self._log_gdb(
                f"[WATCHPOINT] Salvato offline ({mode}, {size}B) su {clean_expr} — verrà armato all'avvio di GDB.\n",
                "sys",
            )
            self._render_offline_bp_watchpoints()
            if hasattr(self, "_update_dock_badges"):
                self._update_dock_badges()

    def _render_offline_bp_watchpoints(self):
        """Popola la tabella Breakpoint & Watchpoint anche in modalità offline (senza GDB attivo)."""
        if not hasattr(self, "bp_tree"):
            return
        if self.gdb.alive and self.program_running:
            return
        for i in self.bp_tree.get_children():
            self.bp_tree.delete(i)

        mode_badges = {"write": "👁 WRITE", "read": "👁 READ", "access": "👁 R/W"}
        for idx, st_bp in enumerate(sorted(self.pending_bp_static), start=1):
            sym = self.project_db.get_symbol_or_label(st_bp) or ""
            self.bp_tree.insert(
                "",
                "end",
                iid=f"off_bp:{st_bp}",
                values=(f"P{idx}", "● BP", "Pendente", hex(st_bp), sym or "Breakpoint statico (pre-avvio)"),
            )

        for idx, wp in enumerate(self.project_db.watchpoints):
            disp_addr = hex(wp.static_addr) if wp.static_addr is not None else wp.expr
            state_lbl = "Pendente" if wp.enabled else "Off"
            what_txt = f"{wp.note} ({wp.size}B)" if wp.note else f"{wp.expr} ({wp.size}B)"
            self.bp_tree.insert(
                "",
                "end",
                iid=f"off_wp:{idx}",
                values=(
                    f"W{idx + 1}",
                    mode_badges.get(wp.mode, "👁 WRITE"),
                    state_lbl,
                    disp_addr,
                    what_txt,
                ),
            )
        if hasattr(self, "_update_dock_badges"):
            self._update_dock_badges()

    @staticmethod
    def parse_gdb_breakpoints_and_watchpoints(lines: list[str]) -> list[dict]:
        """Parsa sia Breakpoint che Hardware/Software Watchpoint dall'output di 'info breakpoints'."""
        entries: list[dict] = []
        wp_re = re.compile(
            r"^(\d+)\s+(hw\s+watchpoint|acc\s+watchpoint|read\s+watchpoint|watchpoint)\s+\S+\s+([yn])\s+(.*)$"
        )
        bp_re = re.compile(r"^(\d+)\s+(?:hw\s+)?breakpoint\s+\S+\s+([yn])\s+(0x[0-9a-fA-F]+)\s*(.*)$")
        hex_re = re.compile(r"0x[0-9a-fA-F]+")

        for raw in lines:
            s = raw.strip()
            if not s:
                continue
            mw = wp_re.match(s)
            if mw:
                num, wtype, enb, what = mw.groups()
                kind = "wp_write"
                if "read" in wtype:
                    kind = "wp_read"
                elif "acc" in wtype:
                    kind = "wp_access"
                m_h = hex_re.search(what)
                addr_hex = hex(int(m_h.group(0), 16)) if m_h else what.strip()
                entries.append({
                    "num": num,
                    "kind": kind,
                    "enabled": enb == "y",
                    "addr": addr_hex,
                    "what": what.strip(),
                })
                continue

            mb = bp_re.match(s)
            if mb:
                num, enb, addr, what = mb.groups()
                entries.append({
                    "num": num,
                    "kind": "bp",
                    "enabled": enb == "y",
                    "addr": hex(int(addr, 16)),
                    "what": what.strip(),
                })
        return entries

    def _toggle_breakpoint_at(self, addr_expr: str | int, force_add: bool = False):
        addr_int = self.addr_mapper.parse_address(addr_expr)
        if addr_int is None:
            return
        st_addr, rt_addr = self.addr_mapper.normalize_address(addr_int)
        rt_hex = hex(rt_addr)

        is_currently_set = (
            (st_addr is not None and (st_addr in self.active_bp_static or st_addr in self.pending_bp_static))
            or (rt_hex in self.active_bp_addrs)
        )

        if is_currently_set and not force_add:
            if st_addr is not None:
                self.pending_bp_static.discard(st_addr)
                self.active_bp_static.discard(st_addr)
                self.project_db.breakpoints_static.discard(st_addr)
                self.project_db.save()
            bp_num = (
                self.bp_num_by_static.get(st_addr)
                if st_addr is not None and st_addr in self.bp_num_by_static
                else self.bp_num_by_runtime.get(rt_hex)
            )
            if self.gdb.alive and bp_num:
                self.gdb.send_raw(f"delete {bp_num}")
                self._log_gdb(f"[BP] Rimosso breakpoint #{bp_num} ({hex(st_addr) if st_addr else rt_hex})\n", "sys")
                self.refresh_all()
            else:
                self._log_gdb(f"[BP] Rimosso breakpoint statico su {hex(st_addr) if st_addr else rt_hex}\n", "sys")
                self._render_offline_bp_watchpoints()
                self._sync_rip_arrow()
            return

        # Aggiunta breakpoint (immediato in GDB se attivo, oppure pendente per il prossimo start)
        if st_addr is not None:
            self.pending_bp_static.add(st_addr)
            self.project_db.breakpoints_static.add(st_addr)
            self.project_db.save()

        if self.gdb.alive and (not self.is_pie or self.pie_base > 0):
            self.gdb.send_raw(f"break *{rt_hex}")
            st_note = f" (ELF {hex(st_addr)})" if st_addr is not None and st_addr != rt_addr else ""
            self._log_gdb(f"[BP] Impostato su {rt_hex}{st_note}\n", "sys")
            self.refresh_all()
        else:
            disp_a = hex(st_addr) if st_addr is not None else rt_hex
            self._log_gdb(
                f"[BP PENDENTE] Breakpoint registrato su {disp_a} — verrà attivato automaticamente all'avvio in GDB.\n",
                "sys",
            )
            self._render_offline_bp_watchpoints()
            self._sync_rip_arrow()

    def _ctx_watchpoint_here(self):
        addr = self._get_active_target_addr_str()
        self._open_watchpoint_dialog(addr or "")

    def _ctx_watchpoint_from_reg(self):
        sel = self.reg_tree.selection()
        if not sel:
            return
        rname, rhex, _ = self.reg_tree.item(sel[0], "values")
        expr = rhex if str(rhex).startswith("0x") else f"${rname}"
        self._open_watchpoint_dialog(expr, suggested_size=8)

    def _set_bp(self, rt_addr: str):
        self._toggle_breakpoint_at(rt_addr, force_add=True)

    # ------------------------------------------------------------------
    # Scorciatoie Globali Contestuali (F2, N, ;, X) & Smart Rename
    # ------------------------------------------------------------------
    def _shortcut_toggle_bp(self):
        focus_w = self.root.focus_get()
        if focus_w is getattr(self, "func_tree", None):
            self._ctx_bp_sidebar_func()
            return
        self._ctx_bp_here()

    def _shortcut_rename(self):
        focus_w = self.root.focus_get()
        if focus_w is getattr(self, "func_tree", None):
            self._ctx_rename_sidebar_func()
            return
        if focus_w is getattr(self, "c_func_tree", None):
            self._ctx_rename_c_func()
            return
        self._ctx_smart_rename()

    def _shortcut_comment(self):
        self._ctx_edit_comment()

    def _shortcut_xrefs(self):
        focus_w = self.root.focus_get()
        if focus_w is getattr(self, "func_tree", None):
            self._ctx_xrefs_sidebar_func()
            return
        if focus_w is getattr(self, "c_func_tree", None):
            self._ctx_xrefs_from_c_func()
            return
        if focus_w is getattr(self, "str_tree", None):
            self._ctx_xrefs_from_string()
            return
        if focus_w is getattr(self, "imp_tree", None):
            self._ctx_xrefs_from_import()
            return
        self._ctx_xrefs_from_map()

    def _ctx_edit_comment(self):
        st_addr: int | None = None
        disp_addr = ""
        if self.selected_item:
            disp_addr = self.selected_item["addr"]
            st_addr = self.selected_item.get("static_addr")
            if st_addr is None:
                st_addr, _ = self.addr_mapper.normalize_address(int(disp_addr, 16))
        elif self.selected_header:
            disp_addr = self.selected_header["addr"]
            st_addr = self.selected_header.get("static_addr")
            if st_addr is None:
                st_addr, _ = self.addr_mapper.normalize_address(int(disp_addr, 16))

        if st_addr is None:
            return

        cur_cmt = self.project_db.get_comment(st_addr)
        new_cmt = simpledialog.askstring(
            self.tr.t("dlg_cmt_title", addr=hex(st_addr)),
            self.tr.t("dlg_cmt_prompt", addr=hex(st_addr)),
            initialvalue=cur_cmt,
            parent=self.root,
        )
        if new_cmt is not None:
            self.project_db.set_comment(st_addr, new_cmt)
            self._refresh_views_after_rename()

    def _ctx_smart_rename(self):
        candidates: list[dict] = []

        # Caso 1: click / selezione su intestazione funzione
        if self.selected_header:
            hdr = self.selected_header
            st_faddr = hdr.get("static_addr")
            if st_faddr is None:
                st_faddr, _ = self.addr_mapper.normalize_address(int(hdr["addr"], 16))
            orig_fn = hdr.get("name") or (f"sub_{st_faddr:x}" if st_faddr else "")
            cur_name = self.project_db.display_func_name(orig_fn, st_faddr)
            candidates.append({
                "kind": "func",
                "func_addr": st_faddr,
                "orig_name": orig_fn,
                "current": cur_name,
                "description": f"Funzione: {cur_name} ({hex(st_faddr) if st_faddr else hdr['addr']})",
            })
            SmartRenameDialog(self.root, candidates, self._commit_smart_rename, tr=self.tr)
            return

        if not self.selected_item:
            return

        it = self.selected_item
        st_addr = it.get("static_addr")
        if st_addr is None:
            st_addr, _ = self.addr_mapper.normalize_address(int(it["addr"], 16))

        func_addr = it.get("func_addr")
        if func_addr is None and st_addr is not None and self.static_prog:
            fn_obj = self.static_prog.find_function_containing(st_addr)
            func_addr = fn_obj.start_addr if fn_obj else None

        ins = self.static_prog.insns_by_addr.get(st_addr) if (self.static_prog and st_addr is not None) else None

        # 1. Se è una call verso una funzione -> priorità massima alla funzione chiamata
        if it.get("target_addr"):
            t_val = int(it["target_addr"], 16)
            t_st, _ = self.addr_mapper.normalize_address(t_val)
            if t_st is not None:
                if self.static_prog and t_st in self.static_prog.functions_by_addr:
                    tfn = self.static_prog.functions_by_addr[t_st]
                    cur_n = self.project_db.display_func_name(tfn.orig_name, t_st)
                    candidates.append({
                        "kind": "func",
                        "func_addr": t_st,
                        "orig_name": tfn.orig_name,
                        "current": cur_n,
                        "description": f"Funzione target: {cur_n} ({hex(t_st)})",
                    })
                else:
                    cur_lbl = self.project_db.labels_by_addr.get(t_st, f"loc_{t_st:x}")
                    candidates.append({
                        "kind": "label",
                        "addr": t_st,
                        "current": cur_lbl,
                        "description": f"Etichetta di salto: {cur_lbl} ({hex(t_st)})",
                    })

        # 2. Variabili locali di stack scoped alla funzione corrente ([rbp-0x14], [rsp+0x8])
        stack_refs = ins.stack_refs if ins else ()
        if not stack_refs and func_addr is not None:
            for m_st in re.finditer(r"\[(rbp|rsp|ebp|esp)\s*[+-]\s*(?:0x[0-9a-fA-F]+|\d+)\]", it.get("code", ""), re.I):
                raw_t = m_st.group(0)
                canon = self.project_db.canonicalize_stack_expr(raw_t)
                if canon:
                    stack_refs = (*stack_refs, (raw_t, canon, "", 0))

        if func_addr is not None:
            fn_owner = self.static_prog.functions_by_addr.get(func_addr) if self.static_prog else None
            owner_disp = self.project_db.display_func_name(fn_owner.orig_name, func_addr) if fn_owner else hex(func_addr)
            for raw_tok, canon_key, _, _ in stack_refs:
                cur_sv = self.project_db.get_stack_var(func_addr, canon_key) or ""
                candidates.append({
                    "kind": "stack_var",
                    "func_addr": func_addr,
                    "stack_key": canon_key,
                    "current": cur_sv,
                    "description": f"Variabile stack {raw_tok} in {owner_disp} ({cur_sv or 'nessun alias'})",
                })

        # 3. Indirizzo globale RIP-relative o immediato dati
        if ins and ins.rip_rel_addr is not None:
            ga = ins.rip_rel_addr
            cur_g = self.project_db.get_symbol_or_label(ga) or f"g_{ga:x}"
            sec = self.addr_mapper.section_at_vaddr(ga)
            sec_lbl = f" [{sec.name}]" if sec else ""
            candidates.append({
                "kind": "label",
                "addr": ga,
                "current": cur_g,
                "description": f"Simbolo globale / RIP-rel: {hex(ga)}{sec_lbl} ({cur_g})",
            })
        if ins:
            for imm_a in ins.imm_addrs:
                cur_g = self.project_db.get_symbol_or_label(imm_a) or f"g_{imm_a:x}"
                sec = self.addr_mapper.section_at_vaddr(imm_a)
                sec_lbl = f" [{sec.name}]" if sec else ""
                candidates.append({
                    "kind": "label",
                    "addr": imm_a,
                    "current": cur_g,
                    "description": f"Indirizzo globale / Dati: {hex(imm_a)}{sec_lbl} ({cur_g})",
                })

        # 4. Etichetta sull'indirizzo dell'istruzione corrente + Funzione proprietaria
        if st_addr is not None:
            if self.static_prog and st_addr in self.static_prog.functions_by_addr:
                sfn = self.static_prog.functions_by_addr[st_addr]
                cur_n = self.project_db.display_func_name(sfn.orig_name, st_addr)
                if not any(c["kind"] == "func" and c.get("func_addr") == st_addr for c in candidates):
                    candidates.append({
                        "kind": "func",
                        "func_addr": st_addr,
                        "orig_name": sfn.orig_name,
                        "current": cur_n,
                        "description": f"Funzione a questo indirizzo: {cur_n} ({hex(st_addr)})",
                    })
            else:
                cur_here = self.project_db.labels_by_addr.get(st_addr, f"loc_{st_addr:x}")
                candidates.append({
                    "kind": "label",
                    "addr": st_addr,
                    "current": cur_here,
                    "description": f"Etichetta su questa riga ({hex(st_addr)})",
                })

        if func_addr is not None and self.static_prog and func_addr in self.static_prog.functions_by_addr:
            ofn = self.static_prog.functions_by_addr[func_addr]
            if not any(c["kind"] == "func" and c.get("func_addr") == func_addr for c in candidates):
                cur_on = self.project_db.display_func_name(ofn.orig_name, func_addr)
                candidates.append({
                    "kind": "func",
                    "func_addr": func_addr,
                    "orig_name": ofn.orig_name,
                    "current": cur_on,
                    "description": f"Funzione corrente: {cur_on} ({hex(func_addr)})",
                })

        if candidates:
            SmartRenameDialog(self.root, candidates, self._commit_smart_rename, tr=self.tr)

    def _commit_smart_rename(self, cand: dict, new_name: str):
        kind = cand["kind"]
        if kind == "func":
            faddr = cand.get("func_addr")
            orig = cand.get("orig_name") or ""
            self.project_db.rename_function(orig, new_name, func_static_addr=faddr)
            self._log_gdb(f"[SIMBOLI] Funzione {orig or hex(faddr or 0)} -> {new_name or '(originale)'}\n", "sys")
        elif kind == "stack_var":
            self.project_db.set_stack_var(cand["func_addr"], cand["stack_key"], new_name)
            self._log_gdb(
                f"[SIMBOLI] Stack var [{cand['stack_key']}] @ {hex(cand['func_addr'])} -> {new_name or '(originale)'}\n",
                "sys",
            )
        elif kind == "label":
            self.project_db.set_label(cand["addr"], new_name)
            self._log_gdb(f"[SIMBOLI] Etichetta {hex(cand['addr'])} -> {new_name or '(originale)'}\n", "sys")

        self._refresh_views_after_rename()

    def _on_toggle_cpu_flag(self, flag_name: str, mask: int):
        if not self.gdb.alive or not self.program_running:
            return
        self.gdb.send_raw(f"set $eflags = $eflags ^ {hex(mask)}")
        self._log_gdb(f"[FLAGS] Invertito {flag_name}\n", "sys")
        self.refresh_all()

    def _on_edit_register(self, _e):
        if not self.gdb.alive or not self.program_running:
            return
        sel = self.reg_tree.selection()
        if not sel:
            return
        rname, rhex, _ = self.reg_tree.item(sel[0], "values")
        val = simpledialog.askstring("Modifica Registro", f"Nuovo valore per ${rname}:", initialvalue=rhex, parent=self.root)
        if val and val.strip():
            self.gdb.send_raw(f"set ${rname} = {val.strip()}")
            self._log_gdb(f"[REG] ${rname} = {val.strip()}\n", "sys")
            self.refresh_all()

    def _on_reg_right_click(self, e):
        row = self.reg_tree.identify_row(e.y)
        if row:
            self.reg_tree.selection_set(row)
            self.reg_menu.tk_popup(e.x_root, e.y_root)

    def _ctx_follow_reg_in_dump(self):
        sel = self.reg_tree.selection()
        if not sel:
            return
        rname = self.reg_tree.item(sel[0], "values")[0]
        self.dump_addr_var.set(f"${rname}")
        self._focus_hexdump_tab()
        self.refresh_all()

    def _send_program_stdin(self):
        if not self.gdb.alive:
            return
        text = self.prog_stdin_var.get()
        self.prog_stdin_var.set("")
        self.gdb.send_program_input(text)

    def _append_prog_io(self, text: str):
        self.prog_io_text.config(state="normal")
        self.prog_io_text.insert("end", text)
        self.prog_io_text.see("end")
        self.prog_io_text.config(state="disabled")

    def _cmd_continue(self):
        if not self.gdb.alive:
            if self.binary_path:
                self._init_to_entry_point()
            return
        if not self.program_running:
            self._init_to_entry_point()
            return
        if self.inferior_busy:
            self.status_var.set("⏳ Programma già in esecuzione (invia input su STDIN oppure premi ⏸ Pausa [F6]).")
            return
        self._last_paused_signal = ""
        self.inferior_busy = True
        self.rip_var.set("▶ IN ESECUZIONE (F6 = Pausa)")
        self.status_var.set("▶ Programma in esecuzione… invia input nel Terminale Programma o premi ⏸ Pausa [F6].")
        self.gdb.send_raw("continue")
        self.refresh_all()

    def _cmd_pause(self):
        if not self.gdb.alive or not self.program_running:
            return
        if self.gdb.interrupt():
            self._log_gdb("[PAUSA] Inviato SIGINT al processo per fermare l'esecuzione.\n", "sys")
            self.status_var.set("⏸ Interruzione (SIGINT) inviata al processo…")
            if not self.inferior_busy:
                self.refresh_all()

    def _cmd_finish(self):
        if not self.gdb.alive or not self.program_running:
            return
        if self.inferior_busy:
            self.status_var.set("⏳ Programma in esecuzione: premi prima ⏸ Pausa [F6].")
            return
        self._last_paused_signal = ""
        self.inferior_busy = True
        self.rip_var.set("⤴ USCITA FUNZIONE… (F6 = Pausa)")
        self.gdb.send_raw("finish")
        self.refresh_all()

    def _cmd_nexti(self):
        if not self.gdb.alive:
            if self.binary_path:
                self._init_to_entry_point()
            return
        if not self.program_running:
            self._init_to_entry_point()
            return
        if self.inferior_busy:
            self.status_var.set("⏳ Programma ancora in esecuzione (es. attesa STDIN / libc): premi ⏸ Pausa [F6].")
            return
        self._last_paused_signal = ""
        self.inferior_busy = True
        self.gdb.send_raw("nexti")
        self.refresh_all()

    def _cmd_stepi(self):
        if not self.gdb.alive:
            if self.binary_path:
                self._init_to_entry_point()
            return
        if not self.program_running:
            self._init_to_entry_point()
            return
        if self.inferior_busy:
            self.status_var.set("⏳ Programma ancora in esecuzione (es. attesa STDIN / libc): premi ⏸ Pausa [F6].")
            return
        self._last_paused_signal = ""
        self.inferior_busy = True
        self.gdb.send_raw("stepi")
        self.refresh_all()

    def _clear_all_watchpoints(self):
        """Rimuove e ferma immediatamente TUTTI i watchpoint attivi sia in GDB sia in ProjectDB."""
        if self.gdb.alive and hasattr(self, "bp_tree"):
            for iid in self.bp_tree.get_children():
                vals = self.bp_tree.item(iid, "values")
                if len(vals) >= 2 and "👁" in str(vals[1]) and str(vals[0]).isdigit():
                    self.gdb.send_raw(f"delete {vals[0]}")
        for num in list(getattr(self, "_managed_gdb_wp_nums", set())):
            if self.gdb.alive and str(num).isdigit():
                self.gdb.send_raw(f"delete {num}")
        self._managed_gdb_wp_nums = set()
        self.project_db.watchpoints.clear()
        self.project_db.save()
        self._log_gdb("[WATCHPOINT] Tutti i watchpoint sono stati rimossi e fermati.\n", "sys")
        if self.gdb.alive:
            self.refresh_all()
        else:
            self._render_offline_bp_watchpoints()
            if hasattr(self, "_update_dock_badges"):
                self._update_dock_badges()

    def _manage_bp(self, action: str):
        sel_ids = list(self.bp_tree.selection())
        if not sel_ids:
            return

        live_gdb = bool(self.gdb.alive)
        need_gdb_refresh = False
        wp_del_indices: list[int] = []

        for iid in sel_ids:
            if iid.startswith("off_bp:"):
                st_val = int(iid.split(":", 1)[1])
                if action == "delete":
                    self.pending_bp_static.discard(st_val)
                    self.active_bp_static.discard(st_val)
                    self.project_db.breakpoints_static.discard(st_val)
                    self.project_db.save()
                continue
            if iid.startswith("off_wp:"):
                w_idx = int(iid.split(":", 1)[1])
                if action == "delete":
                    wp_del_indices.append(w_idx)
                elif action == "enable":
                    self.project_db.set_watchpoint_enabled(w_idx, True)
                elif action == "disable":
                    self.project_db.set_watchpoint_enabled(w_idx, False)
                continue

            vals = self.bp_tree.item(iid, "values")
            if len(vals) < 4:
                continue
            bp_num, kind_lbl, _, addr_col = vals[0], str(vals[1]), vals[2], str(vals[3])
            m_addr_col = re.search(r"(0x[0-9a-fA-F]+)", addr_col)
            col_hex = m_addr_col.group(1).lower() if m_addr_col else ""
            if action == "delete":
                if "👁" in kind_lbl:
                    st_hex = self.addr_mapper.runtime_hex_to_static_hex(col_hex) if col_hex else None
                    st_v = int(st_hex, 16) if st_hex else None
                    for idx, wp in enumerate(self.project_db.watchpoints):
                        wp_clean = wp.expr.strip().lstrip("*").strip().lower()
                        if (
                            (st_v is not None and wp.static_addr == st_v)
                            or (col_hex and col_hex in wp_clean)
                            or wp_clean == addr_col.strip().lower()
                        ):
                            wp_del_indices.append(idx)
                    if hasattr(self, "_managed_gdb_wp_nums"):
                        self._managed_gdb_wp_nums.discard(str(bp_num))
                elif col_hex:
                    st_int = self.addr_mapper.runtime_hex_to_static_hex(col_hex)
                    if st_int is not None:
                        st_val = int(st_int, 16)
                        self.pending_bp_static.discard(st_val)
                        self.active_bp_static.discard(st_val)
                        self.project_db.breakpoints_static.discard(st_val)
                        self.project_db.save()
            elif action in ("enable", "disable") and "👁" in kind_lbl:
                for idx, wp in enumerate(self.project_db.watchpoints):
                    wp_clean = wp.expr.strip().lstrip("*").strip().lower()
                    if (col_hex and col_hex in wp_clean) or wp_clean == addr_col.strip().lower():
                        self.project_db.set_watchpoint_enabled(idx, action == "enable")

            if live_gdb and str(bp_num).isdigit():
                self.gdb.send_raw(f"{action} {bp_num}")
                need_gdb_refresh = True

        for w_idx in sorted(set(wp_del_indices), reverse=True):
            self.project_db.remove_watchpoint(w_idx)

        if need_gdb_refresh:
            self.refresh_all()
        else:
            self._render_offline_bp_watchpoints()
            self._sync_rip_arrow()

    def _send_manual_cmd(self):
        cmd = self.manual_cmd_var.get().strip()
        if not cmd or not self.gdb.alive:
            return
        self._log_gdb(f"(gdb) {cmd}\n", "sys")
        self.gdb.send_raw(cmd)
        self.manual_cmd_var.set("")
        if cmd.split()[0] in {"r", "run", "c", "continue", "ni", "nexti", "si", "stepi", "b", "break", "watch", "rwatch", "awatch", "delete", "disable", "enable", "set", "fin", "finish"}:
            self.refresh_all()

    def refresh_all(self):
        if not self.gdb.alive:
            return
        raw_dump = self.dump_addr_var.get()
        # Sanifica l'espressione Hex Dump contro newline, ';' o caratteri di controllo
        dump_expr = re.sub(r"[\r\n;\x00]", "", raw_dump).strip() or "$rsp"
        pc_reg = "$rip" if self.addr_mapper.is_64bit else "$eip"
        sp_reg = "$rsp" if self.addr_mapper.is_64bit else "$esp"
        if self.gdb.is_remote_proton:
            if self.addr_mapper.is_64bit:
                regs_cmd = "info registers rax rbx rcx rdx rsi rdi rbp rsp rip eflags"
                str_cmds = ('printf "RCX: "', "x/s $rcx", 'printf "RDX: "', "x/s $rdx", 'printf "RAX: "', "x/s $rax")
                stack_cmd = f"x/12gx {sp_reg}"
            else:
                regs_cmd = "info registers eax ebx ecx edx esi edi ebp esp eip eflags"
                str_cmds = ('printf "ECX: "', "x/s $ecx", 'printf "EDX: "', "x/s $edx", 'printf "EAX: "', "x/s $eax")
                stack_cmd = f"x/12wx {sp_reg}"
            cmds = (
                f"echo {self.M_RIP}\\n", f"p/x {pc_reg}",
                f"echo {self.M_DISAS}\\n", f"x/8i {pc_reg}",
                f"echo {self.M_REGS}\\n", regs_cmd,
                f"echo {self.M_STRS}\\n", *str_cmds,
                f"echo {self.M_STACK}\\n", stack_cmd,
                f"echo {self.M_DUMP}\\n", f"x/128bx {dump_expr}",
                f"echo {self.M_BPS}\\n", "info breakpoints",
                f"echo {self.M_BT}\\n", "bt 20",
                f"echo {self.M_VMMAP}\\n", "info sharedlibrary",
                f"echo {self.M_END}\\n",
            )
        else:
            cmds = (
                f"echo {self.M_RIP}\\n", "p/x $rip",
                f"echo {self.M_DISAS}\\n", "x/8i $rip",
                f"echo {self.M_REGS}\\n", "info registers rax rbx rcx rdx rsi rdi rbp rsp rip eflags",
                f"echo {self.M_STRS}\\n", 'printf "RDI: "', "x/s $rdi", 'printf "RSI: "', "x/s $rsi", 'printf "RAX: "', "x/s $rax",
                f"echo {self.M_STACK}\\n", "x/12gx $rsp",
                f"echo {self.M_DUMP}\\n", f"x/128bx {dump_expr}",
                f"echo {self.M_BPS}\\n", "info breakpoints",
                f"echo {self.M_BT}\\n", "bt 20",
                f"echo {self.M_VMMAP}\\n", "info proc mappings",
                f"echo {self.M_END}\\n",
            )
        for c in cmds:
            self.gdb.send_raw(c)

    def _poll_queues(self):
        try:
            while True:
                self._process_gdb_line(self.gdb_queue.get_nowait())
        except queue.Empty:
            pass
        try:
            while True:
                self._append_prog_io(self.prog_io_queue.get_nowait())
        except queue.Empty:
            pass

        # Watchdog anti-deadlock: se un errore GDB ha interrotto una sezione catturata prima del marker END
        now = time.monotonic()
        if self.capture_mode is not None and self._capture_started_at and (now - self._capture_started_at > 6.0):
            self._log_gdb(f"[WATCHDOG] Timeout sezione GDB '{self.capture_mode}': ripristino automatico parser.\n", "err")
            self.capture_mode = None
            self.current_section = None
            self._capture_started_at = 0.0
        if self.fetching_proc_map and self._proc_fetch_started_at and (now - self._proc_fetch_started_at > 6.0):
            self.fetching_proc_map = False
            self._proc_fetch_started_at = 0.0

        self.root.after(30, self._poll_queues)

    def _process_gdb_line(self, line: str):
        clean = line.replace("(gdb) ", "")

        # 0. Chiusura inattesa / crash del processo GDB stesso
        if "===GUI_GDB_EOF===" in clean:
            self.capture_mode = self.current_section = None
            self.fetching_proc_map = False
            self.program_running = False
            self.inferior_busy = False
            self.current_runtime_rip = None
            if hasattr(self, "_scan_set_busy"):
                self._scan_set_busy(False)
            self._log_gdb("[SISTEMA] Sessione GDB chiusa.\n", "err")
            self._sync_rip_arrow()
            return

        # 1. Rilevamento terminazione normale, per codice di uscita, chiusura remota Wine o segnale fatale
        if (
            "exited normally" in clean
            or "exited with code" in clean
            or "exited with status" in clean
            or "Remote connection closed" in clean
            or "Remote communication error" in clean
        ):
            self.program_running = False
            self.inferior_busy = False
            self.current_runtime_rip = None
            self.last_termination_signal = ""
            self._last_paused_signal = ""
            if "Remote connection closed" in clean or "Remote communication error" in clean:
                self._sync_rip_arrow()
        elif "terminated with signal" in clean:
            self.program_running = False
            self.inferior_busy = False
            self.current_runtime_rip = None
            self._last_paused_signal = ""
            m_sig = re.search(r"signal\s+([A-Z0-9_+-]+)", clean)
            self.last_termination_signal = m_sig.group(1) if m_sig else "SIG"
            self._log_gdb(f"[CRASH] {clean.strip()}\n", "err")
        elif "The program no longer exists" in clean or "The program is not being run" in clean:
            if self.program_running:
                self.program_running = False
                self.current_runtime_rip = None
        elif "Program received signal" in clean:
            self.inferior_busy = False
            m_psig = re.search(r"Program received signal\s+([A-Z0-9_+-]+)", clean)
            if m_psig:
                self._last_paused_signal = m_psig.group(1)
            self._log_gdb(f"[SEGNALE] {clean.strip()}\n", "err")
        elif re.match(r"^(?:Temporary\s+)?Breakpoint\s+\d+,", clean.strip()):
            self.inferior_busy = False

        # Classificazione errori runtime SOLO fuori dai blocchi di cattura stato (dove `x/s $rdi` su argc=1 è normale!)
        if self.capture_mode is None:
            err_hit = classify_gdb_error_line(clean)
            if err_hit is not None:
                ecode, edetail = err_hit
                einfo = get_error_info(ecode)
                if ecode in ("MISSING_SHARED_LIB", "GLIBC_VERSION_MISMATCH", "PERMISSION_DENIED", "ARCH_MISMATCH"):
                    self.inferior_busy = False
                    self.program_running = False
                if ecode != "MEM_ACCESS_DENIED":
                    self._log_gdb(f"[{einfo.code}] {einfo.title}: {edetail}\n[HINT] {einfo.recovery_hint}\n", "err")

        # Cattura live degli hit Hardware/Software Watchpoint (Old value -> New value)
        s_clean = clean.strip()
        if re.match(r"^(?:Hardware\s+(?:access\s+\(read/write\)\s+|read\s+)?)?[Ww]atchpoint\s+\d+:", s_clean):
            low = s_clean.lower()
            badge = "👁 READ" if "read watchpoint" in low else ("⚡ R/W" if "access" in low else "✏ WRITE")
            expr_part = s_clean.split(":", 1)[1].strip() if ":" in s_clean else "var"
            self._pending_wp_hit = {"badge": badge, "expr": expr_part, "old": "", "new": "", "triggered": False}
        elif getattr(self, "_pending_wp_hit", None) is not None:
            if s_clean.startswith("Old value ="):
                self._pending_wp_hit["old"] = s_clean.split("=", 1)[1].strip()
                self._pending_wp_hit["triggered"] = True
            elif s_clean.startswith("New value ="):
                self._pending_wp_hit["new"] = s_clean.split("=", 1)[1].strip()
                self._pending_wp_hit["triggered"] = True
            elif s_clean.startswith("Value ="):
                self._pending_wp_hit["new"] = s_clean.split("=", 1)[1].strip()
                self._pending_wp_hit["triggered"] = True

        if self.M_INIT_END in clean:
            self.capture_mode = self.current_section = None
            self._capture_started_at = 0.0
            self._finish_entry_init()
            return
        if self.M_PROC_DISAS in clean:
            self.capture_mode = "proc"
            self._capture_started_at = time.monotonic()
            self.proc_disas_buf.clear()
            return
        if self.M_PROC_END in clean:
            self.capture_mode = None
            self._capture_started_at = 0.0
            self._proc_fetch_started_at = 0.0
            self._populate_process_map()
            return
        if self.M_END in clean:
            self.capture_mode = self.current_section = None
            self._capture_started_at = 0.0
            self._render_state()
            return

        # Frame JSON strutturati (Scanner RAM & Lettura Struct Live)
        if self.mem_scanner.MARKER_START in clean:
            self.capture_mode = "scan_json"
            self._json_frame_buf = []
            return
        if self.mem_scanner.MARKER_END in clean:
            self.capture_mode = None
            from gdb_backend.mi_parser import GdbMIParser

            payload = GdbMIParser.parse_json_payload("\n".join(self._json_frame_buf))
            self._json_frame_buf = []
            if payload is not None:
                self._on_scan_json_received(payload)
            return
        if self.STRUCT_MARKER_START in clean:
            self.capture_mode = "struct_json"
            self._json_frame_buf = []
            return
        if self.STRUCT_MARKER_END in clean:
            self.capture_mode = None
            from gdb_backend.mi_parser import GdbMIParser

            payload = GdbMIParser.parse_json_payload("\n".join(self._json_frame_buf))
            self._json_frame_buf = []
            if payload is not None:
                self._on_struct_json_received(payload)
            return
        if self.DATA_INSPECT_MARKER_START in clean:
            self.capture_mode = "data_inspect_json"
            self._json_frame_buf = []
            return
        if self.DATA_INSPECT_MARKER_END in clean:
            self.capture_mode = None
            from gdb_backend.mi_parser import GdbMIParser

            payload = GdbMIParser.parse_json_payload("\n".join(self._json_frame_buf))
            self._json_frame_buf = []
            if payload is not None:
                self._on_data_inspect_json_received(payload)
            return
        from other_tools.unpacker_engine import UnpackerEngine

        if UnpackerEngine.MARKER_DUMP_START in clean:
            self.capture_mode = "unpack_dump_json"
            self._json_frame_buf = []
            return
        if UnpackerEngine.MARKER_DUMP_END in clean:
            self.capture_mode = None
            from gdb_backend.mi_parser import GdbMIParser

            payload = GdbMIParser.parse_json_payload("\n".join(self._json_frame_buf))
            self._json_frame_buf = []
            if payload is not None:
                self._on_unpack_dump_json_received(payload)
            return
        if UnpackerEngine.MARKER_REBUILD_START in clean:
            self.capture_mode = "unpack_rebuild_json"
            self._json_frame_buf = []
            return
        if UnpackerEngine.MARKER_REBUILD_END in clean:
            self.capture_mode = None
            from gdb_backend.mi_parser import GdbMIParser

            payload = GdbMIParser.parse_json_payload("\n".join(self._json_frame_buf))
            self._json_frame_buf = []
            if payload is not None:
                self._on_unpack_rebuild_json_received(payload)
            return
        from other_tools.gef_engine import GefEngine

        if GefEngine.MARKER_START in clean:
            self.capture_mode = "gef_json"
            self._json_frame_buf = []
            return
        if GefEngine.MARKER_END in clean:
            self.capture_mode = None
            from gdb_backend.mi_parser import GdbMIParser

            payload = GdbMIParser.parse_json_payload("\n".join(self._json_frame_buf))
            self._json_frame_buf = []
            if payload is not None:
                self._on_gef_json_received(payload)
            return

        m_init = {self.M_INIT_FILES: "files", self.M_INIT_MAP: "map", self.M_INIT_RIP: "rip"}
        for mk, sec in m_init.items():
            if mk in clean:
                if sec == "files":
                    self.init_buf = {"files": [], "map": [], "rip": []}
                    self._capture_started_at = time.monotonic()
                self.capture_mode, self.current_section = "init", sec
                return

        m_state = {
            self.M_RIP: "rip", self.M_DISAS: "disas", self.M_REGS: "regs",
            self.M_STRS: "strs", self.M_STACK: "stack", self.M_DUMP: "dump",
            self.M_BPS: "bps", self.M_BT: "bt", self.M_VMMAP: "vmmap",
        }

        for mk, sec in m_state.items():
            if mk in clean:
                if sec == "rip":
                    self.state_buf = {k: [] for k in self.state_buf}
                    self._capture_started_at = time.monotonic()
                self.capture_mode, self.current_section = "state", sec
                return

        # Filtra notifiche asincrone di GDB capitate dentro una sezione di stato per non inquinare i parser
        _ASYNC_PREFIXES = (
            "[Thread ", "[New Thread", "[Inferior ", "Switching to Thread",
            "Breakpoint ", "Temporary breakpoint ", "Hardware watchpoint ", "Watchpoint ",
            "warning:", "Program received signal", "Program terminated with signal",
        )
        if self.capture_mode in ("state", "proc") and clean.lstrip().startswith(_ASYNC_PREFIXES):
            self._log_gdb(clean, "err" if "signal" in clean or "warning:" in clean else "sys")
            return

        if self.capture_mode in ("scan_json", "struct_json", "data_inspect_json", "unpack_dump_json", "unpack_rebuild_json", "gef_json"):
            self._json_frame_buf.append(clean)
        elif self.capture_mode == "init" and self.current_section:
            self.init_buf[self.current_section].append(clean)
        elif self.capture_mode == "proc":
            self.proc_disas_buf.append(clean)
        elif self.capture_mode == "state" and self.current_section:
            self.state_buf[self.current_section].append(clean)
        elif clean.strip():
            tag = "err" if any(w in clean for w in ("ERRORE", "Cannot", "No symbol", "signal", "Segmentation")) else None
            self._log_gdb(clean, tag)

    def _render_state(self):
        self.inferior_busy = False
        new_rip = None
        for l in self.state_buf["rip"]:
            m = re.search(r"(0x[0-9a-fA-F]+)", l)
            if m:
                new_rip = hex(int(m.group(1), 16))
                break
        self.current_runtime_rip = new_rip

        # Se GDB si è appena fermato su un Watchpoint reale (triggered=True), notifica la scheda "👁 Accessi Var"!
        wp_hit = getattr(self, "_pending_wp_hit", None)
        if wp_hit is not None:
            self._pending_wp_hit = None
            if wp_hit.get("triggered") and new_rip:
                rip_int = int(new_rip, 16)
                st_rip = self.addr_mapper.runtime_to_static(rip_int)
                fn_name = "(esterno)"
                asm_txt = ""
                disp_insn_addr = new_rip

                # Su x86-64 l'Hardware Watchpoint scatta DOPO l'istruzione che ha scritto:
                # individua l'istruzione precedente (chi ha effettivamente toccato la variabile!)
                if st_rip is not None and self.static_prog:
                    import bisect
                    idx = bisect.bisect_left(self.static_prog.sorted_addrs, st_rip)
                    target_ins = None
                    if idx > 0:
                        prev_ins = self.static_prog.insns_by_addr[self.static_prog.sorted_addrs[idx - 1]]
                        if prev_ins.addr + prev_ins.size == st_rip:
                            target_ins = prev_ins
                    if target_ins is None:
                        target_ins = self.static_prog.find_insn_containing(st_rip)
                    if target_ins is not None:
                        disp_insn_addr = (
                            hex(self.addr_mapper.static_to_runtime(target_ins.addr))
                            if self.view_mode == "dynamic"
                            else hex(target_ins.addr)
                        )
                        asm_txt = self.project_db.format_static_insn(target_ins)
                        fn_rec = self.static_prog.functions_by_addr.get(target_ins.func_addr)
                        if fn_rec is not None:
                            fn_name = self.project_db.display_func_name(fn_rec.orig_name, fn_rec.start_addr)

                if not asm_txt and self.state_buf.get("disas"):
                    asm_txt = self.state_buf["disas"][0].strip()

                raw_expr = wp_hit.get("expr", "var")
                m_hx = re.search(r"0x[0-9a-fA-F]+", raw_expr)
                var_lbl = raw_expr
                if m_hx:
                    wa_int = int(m_hx.group(0), 16)
                    st_wa = self.addr_mapper.runtime_to_static(wa_int)
                    sym_wa = self.project_db.get_symbol_or_label(st_wa) if st_wa is not None else None
                    # Cerca eventuale nota salvata sul Watchpoint in ProjectDB
                    wp_note = next(
                        (
                            w.note
                            for w in self.project_db.watchpoints
                            if w.note and ((st_wa is not None and w.static_addr == st_wa) or w.expr == m_hx.group(0))
                        ),
                        "",
                    )
                    lbl_name = sym_wa or wp_note
                    var_lbl = f"{lbl_name} ({m_hx.group(0)})" if lbl_name else m_hx.group(0)

                old_v, new_v = wp_hit.get("old", ""), wp_hit.get("new", "")
                chg = f"{old_v} → {new_v}" if (old_v and new_v) else (f"= {new_v}" if new_v else "")
                if hasattr(self, "_dispatch_live_var_access_hit"):
                    self._dispatch_live_var_access_hit(
                        wp_hit["badge"], disp_insn_addr, fn_name, asm_txt, chg, var_label=var_lbl
                    )

        for i in self.bp_tree.get_children():
            self.bp_tree.delete(i)
        self.active_bp_addrs.clear()
        self.active_bp_static.clear()
        self.bp_num_by_static.clear()
        self.bp_num_by_runtime.clear()
        self._managed_gdb_wp_nums = set()
        kind_badges = {
            "bp": "● BP",
            "wp_write": "👁 WRITE",
            "wp_read": "👁 READ",
            "wp_access": "👁 R/W",
        }
        for entry in self.parse_gdb_breakpoints_and_watchpoints(self.state_buf["bps"]):
            num = entry["num"]
            kind = entry["kind"]
            enb = entry["enabled"]
            addr = entry["addr"]
            what = entry["what"]
            if kind.startswith("wp_"):
                self._managed_gdb_wp_nums.add(str(num))
            if kind == "bp" and addr.startswith("0x"):
                rt_int = int(addr, 16)
                rt_hex = hex(rt_int)
                st_int = self.addr_mapper.runtime_to_static(rt_int)
                self.bp_num_by_runtime[rt_hex] = num
                if st_int is not None:
                    self.bp_num_by_static[st_int] = num
                    if st_int in self.pending_bp_static:
                        self._managed_gdb_bp_nums.add(num)
                if enb:
                    self.active_bp_addrs.add(rt_hex)
                    if st_int is not None:
                        self.active_bp_static.add(st_int)
            self.bp_tree.insert(
                "",
                "end",
                iid=f"gdb:{num}",
                values=(num, kind_badges.get(kind, "● BP"), "Attivo" if enb else "Off", addr, what),
            )

        self._sync_rip_arrow()

        self.disas_text.config(state="normal")
        self.disas_text.delete("1.0", "end")
        for idx, l in enumerate(self.state_buf["disas"], start=1):
            disp_l = self.symbols.apply_to_asm_line(l)
            self.disas_text.insert("end", disp_l)
            highlight_asm_line(self.disas_text, idx, disp_l, self.active_bp_addrs)
        self.disas_text.config(state="disabled")

        str_map = {}
        for l in self.state_buf["strs"]:
            if "Cannot access" not in l and "No registers" not in l and ":" in l:
                k, v = l.split(":", 1)
                str_map[k.strip().lower()] = v.strip()

        for i in self.reg_tree.get_children():
            self.reg_tree.delete(i)
        eflags_val = None
        cur_regs_map: dict[str, str] = {}
        base_snap = self.snapshot_mgr.active_baseline if hasattr(self, "snapshot_mgr") else None
        reg_re = re.compile(r"^([a-z]+)\s+(0x[0-9a-fA-F]+)\s+(.*)$")
        for l in self.state_buf["regs"]:
            m = reg_re.match(l.strip())
            if m:
                rname, rhex, rrest = m.groups()
                cur_regs_map[rname] = rhex
                if rname == "eflags":
                    eflags_val = int(rhex, 16)
                extra = str_map.get(rname, rrest.strip())
                tags = ()
                if base_snap is not None:
                    prev_hex = base_snap.regs.get(rname.lower())
                    if prev_hex is not None and prev_hex.lower() != rhex.lower():
                        extra = f"Δ prima: {prev_hex}  |  {extra}" if extra else f"Δ prima: {prev_hex}"
                        tags = ("reg_changed",)
                self.reg_tree.insert("", "end", values=(rname, rhex, extra), tags=tags)
        self._last_regs_map = cur_regs_map
        self._last_eflags_int = eflags_val
        self.flags_bar.update_from_eflags(eflags_val)

        self.dump_text.config(state="normal")
        self.dump_text.delete("1.0", "end")
        self.dump_text.insert("1.0", format_hexdump_from_gdb(self.state_buf["dump"]))
        self.dump_text.config(state="disabled")
        if hasattr(self, "_set_dump_source_badge"):
            self._set_dump_source_badge(True)

        self.stack_text.config(state="normal")
        self.stack_text.delete("1.0", "end")
        self.stack_text.insert("1.0", "".join(self.state_buf["stack"]).strip() or "(Stack non disponibile)")
        self.stack_text.config(state="disabled")

        # --- CALL STACK (bt) ---
        if hasattr(self, "bt_tree"):
            for i in self.bt_tree.get_children():
                self.bt_tree.delete(i)
            bt_re = re.compile(r"^#(\d+)\s+(?:(0x[0-9a-fA-F]+)\s+in\s+)?(\S+)\s*(.*)$")
            for l in self.state_buf.get("bt", []):
                m = bt_re.match(l.strip())
                if not m:
                    continue
                fnum, faddr, ffunc, frest = m.groups()
                if faddr:
                    addr_disp = hex(int(faddr, 16))
                elif fnum == "0" and self.current_runtime_rip:
                    addr_disp = self.current_runtime_rip
                else:
                    addr_disp = "N/D"
                func_disp = self.symbols.display_func_name(ffunc)
                self.bt_tree.insert("", "end", values=(f"#{fnum}", addr_disp, func_disp, frest.strip()))

        # --- MEMORY MAP (vmmap) ---
        if hasattr(self, "vmmap_tree"):
            for i in self.vmmap_tree.get_children():
                self.vmmap_tree.delete(i)
            vm_re = re.compile(
                r"^\s*(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(?:([rwxps-]{4})\s*)?(.*)$"
            )
            for l in self.state_buf.get("vmmap", []):
                m = vm_re.match(l)
                if not m:
                    continue
                s_addr, e_addr, sz, _off, perms, obj = m.groups()
                obj_clean = obj.strip() or "[anon]"
                self.vmmap_tree.insert(
                    "",
                    "end",
                    values=(
                        hex(int(s_addr, 16)),
                        hex(int(e_addr, 16)),
                        hex(int(sz, 16)),
                        perms or "----",
                        obj_clean,
                    ),
                )

    def _log_gdb(self, text: str, tag: str | None = None):
        self.console_text.config(state="normal")
        self.console_text.insert("end", text, tag) if tag else self.console_text.insert("end", text)
        self.console_text.see("end")
        self.console_text.config(state="disabled")

    # ------------------------------------------------------------------
    # Snapshot & Diff Stato (Registri, Flag CPU, Memoria Hex Dump)
    # ------------------------------------------------------------------
    def _take_state_snapshot(self):
        dump_txt = self.dump_text.get("1.0", "end") if hasattr(self, "dump_text") else ""
        if not self._last_regs_map and not dump_txt.strip():
            messagebox.showinfo(
                "Snapshot Stato",
                "Avvia il programma (o apri un dump memoria) prima di salvare uno snapshot.",
                parent=self.root,
            )
            return
        snap = self.snapshot_mgr.capture(
            rip=self.current_runtime_rip or "offline",
            regs=self._last_regs_map,
            eflags=self._last_eflags_int,
            dump_addr=self.dump_addr_var.get().strip(),
            dump_text=dump_txt,
        )
        self.snap_status_var.set(f"Base: {snap.label}")
        self._log_gdb(
            f"[SNAPSHOT] Salvato {snap.label} ({len(snap.regs)} reg, {len(snap.dump_bytes)} byte dump)\n",
            "sys",
        )
        self.status_var.set(f"Snapshot salvato: {snap.label} — i registri modificati si evidenzieranno in arancione.")

    def _open_snapshot_diff_dialog(self):
        if not self.snapshot_mgr.snapshots or self.snapshot_mgr.active_baseline is None:
            messagebox.showinfo(
                "Nessuno Snapshot",
                "Salva prima uno snapshot cliccando '📸 Snapshot' (es. prima di premere F8 su una call).",
                parent=self.root,
            )
            return
        from ui.panels import SnapshotDiffDialog

        dump_txt = self.dump_text.get("1.0", "end") if hasattr(self, "dump_text") else ""

        def _compute_for(snap):
            return self.snapshot_mgr.compute_diff(
                snap,
                self._last_regs_map,
                self._last_eflags_int,
                dump_txt,
                current_label=f"Attuale @ {self.current_runtime_rip or 'offline'}",
            )

        diff = _compute_for(self.snapshot_mgr.active_baseline)
        SnapshotDiffDialog(self.root, diff, self.snapshot_mgr.snapshots, on_recompute=_compute_for)

    def _clear_state_snapshot(self):
        if hasattr(self, "snapshot_mgr"):
            self.snapshot_mgr.clear()
        if hasattr(self, "snap_status_var"):
            self.snap_status_var.set("Nessuno snapshot")