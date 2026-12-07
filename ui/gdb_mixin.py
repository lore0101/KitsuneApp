import os
import queue
import re
import struct
import threading
import time
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog

from addr_mapper import AddressMapper
from project_db import SmartRenameDialog
from static_engine import StaticAnalyzer
from theme import highlight_asm_line
from ui.virtual_disasm import DisasmRow
from ui_panels import format_hexdump_from_gdb
from xref_engine import XrefEngine


class GdbMixin:
    def _on_open_dialog(self):
        if self.loading_binary:
            return
        init_dir = self.config.get("last_binary_dir") or str(Path.home())
        path = filedialog.askopenfilename(title="Seleziona eseguibile ELF", initialdir=init_dir)
        if path:
            self.config.set("last_binary_dir", str(Path(path).parent))
            self._start_async_load(path)

    @staticmethod
    def _validate_elf_file(path: str) -> tuple[bool, str]:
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
                return False, f"File troppo piccolo ({sz} byte): non è un eseguibile ELF valido."
            with open(p, "rb") as f:
                hdr = f.read(20)
        except OSError as exc:
            return False, f"Impossibile leggere il file:\n{exc}"

        if hdr[:4] != b"\x7fELF":
            return False, "Firma magica '\\x7fELF' assente: seleziona un eseguibile o libreria ELF Linux."
        ei_data = hdr[5]
        endian = "<" if ei_data == 1 else ">"
        e_machine = struct.unpack_from(f"{endian}H", hdr, 18)[0]
        if e_machine not in (62, 3):  # 62 = EM_X86_64, 3 = EM_386
            return False, f"Architettura ELF non x86/x86-64 (e_machine={e_machine}). Kitsune supporta binari Linux x86-64."
        return True, "OK"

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

        self.all_strings_cache = result["strings"]
        self._render_strings_table()
        self._render_imports_table()
        self._populate_elf_info(result.get("elf_info", {}))

        self.prog_io_text.config(state="normal")
        self.prog_io_text.delete("1.0", "end")
        self.prog_io_text.insert("1.0", f"--- Terminale dedicato per {self.binary_name} ---\n")
        self.prog_io_text.config(state="disabled")

        pie_lbl = "PIE" if self.is_pie else "No-PIE"
        self.entry_var.set(f"📦 {self.binary_name}  •  {pie_lbl}")
        self._show_welcome_state(False)

        # Mostra immediatamente il programma completo nella Vista Statica
        self._render_process_map()
        if self.static_prog:
            main_fn = next((f for f in self.static_prog.sorted_functions if f.orig_name == "main"), None)
            jump_target = main_fn.start_addr if main_fn else (self.static_entry_int or 0)
            if jump_target:
                self.disasm_view.jump_to_address(jump_target, select=True, push_history=False)

        ok_g, msg_g = self.gdb.start_session(path)
        if not ok_g:
            pie_lbl = "PIE" if self.is_pie else "No-PIE"
            self.entry_var.set(f"📦 {self.binary_name}  •  {pie_lbl}  •  Offline")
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
        self._init_to_entry_point()

        if self.config.get("auto_decompile", False) and self.ghidra_headless_path:
            self._start_ghidra_decompile()

    def _init_to_entry_point(self):
        if not self.gdb.alive:
            if not self.binary_path:
                return
            ok_g, msg_g = self.gdb.start_session(self.binary_path)
            if not ok_g:
                messagebox.showerror("Errore GDB", msg_g)
                return
            self._log_gdb(f"[SISTEMA] {msg_g}\n", "sys")

        # Sanifica argomenti CLI contro caratteri di controllo o newline che romperebbero lo stream GDB
        raw_args = self.args_var.get()
        args = re.sub(r"[\r\n\x00]", " ", raw_args).strip()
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

        if self.is_pie and rt_entry is not None and self.static_entry_int is not None and rt_entry >= self.static_entry_int:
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

        if rt_entry is not None and cur_rip is not None and cur_rip != rt_entry:
            self.gdb.send_raw(f"tbreak *{hex(rt_entry)}")
            self.gdb.send_raw("continue")

        # Applica tutti i breakpoint statici/pendenti tradotti con pie_base corrente
        self._apply_pending_breakpoints_to_gdb()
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
                        body_text=f"{ins.addr_hex:<14} {fmt_code}",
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
                        body_text=f"{item['addr']:<16} {fmt_code}",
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

        self.func_count_var.set(f"{len(entries)} {self.tr.t('unit_funcs')}")

    def _on_func_sidebar_select(self, _e):
        if getattr(self, "_syncing_sidebar", False):
            return
        sel = self.func_tree.selection()
        if not sel:
            return
        addr_hex = sel[0]
        self._jump_or_load_map_address(addr_hex)

    def _on_func_sidebar_right_click(self, e):
        row = self.func_tree.identify_row(e.y)
        if row:
            self._syncing_sidebar = True
            try:
                self.func_tree.selection_set(row)
            finally:
                self._syncing_sidebar = False
            self.func_side_menu.tk_popup(e.x_root, e.y_root)

    def _get_selected_sidebar_func(self) -> tuple[str | None, str | None]:
        sel = self.func_tree.selection()
        if not sel:
            return None, None
        addr_hex = sel[0]
        vals = self.func_tree.item(addr_hex, "values")
        disp_name = vals[0] if vals else None
        orig_name = self.symbols.resolve_original_func(disp_name) if disp_name else None
        return addr_hex, orig_name

    def _ctx_rename_sidebar_func(self):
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
                if self.follow_rip_var.get():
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
        f_key = hex(row.func_addr) if (self.view_mode == "static" and row.func_addr is not None) else None
        if f_key and hasattr(self, "func_tree") and self.func_tree.exists(f_key):
            cur_sel = self.func_tree.selection()
            if not cur_sel or cur_sel[0] != f_key:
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
        _, rt_addr = self.addr_mapper.normalize_address(int(addr, 16))
        self.dump_addr_var.set(hex(rt_addr))
        self._focus_hexdump_tab()
        if self.gdb.alive and self.program_running:
            self.refresh_all()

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
            self._sync_rip_arrow()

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
        else:
            self._last_paused_signal = ""
            self.gdb.send_raw("continue")
            self.refresh_all()

    def _cmd_nexti(self):
        if not self.gdb.alive:
            if self.binary_path:
                self._init_to_entry_point()
            return
        if not self.program_running:
            self._init_to_entry_point()
        else:
            self._last_paused_signal = ""
            self.gdb.send_raw("nexti")
            self.refresh_all()

    def _cmd_stepi(self):
        if not self.gdb.alive:
            if self.binary_path:
                self._init_to_entry_point()
            return
        if not self.program_running:
            self._init_to_entry_point()
        else:
            self._last_paused_signal = ""
            self.gdb.send_raw("stepi")
            self.refresh_all()

    def _manage_bp(self, action: str):
        for iid in self.bp_tree.selection():
            vals = self.bp_tree.item(iid, "values")
            bp_num, _, rt_hex = vals[0], vals[1], vals[2]
            if action == "delete":
                st_int = self.addr_mapper.runtime_hex_to_static_hex(rt_hex)
                if st_int is not None:
                    st_val = int(st_int, 16)
                    self.pending_bp_static.discard(st_val)
                    self.active_bp_static.discard(st_val)
                    self.project_db.breakpoints_static.discard(st_val)
                    self.project_db.save()
            self.gdb.send_raw(f"{action} {bp_num}")
        self.refresh_all()

    def _send_manual_cmd(self):
        cmd = self.manual_cmd_var.get().strip()
        if not cmd or not self.gdb.alive:
            return
        self._log_gdb(f"(gdb) {cmd}\n", "sys")
        self.gdb.send_raw(cmd)
        self.manual_cmd_var.set("")
        if cmd.split()[0] in {"r", "run", "c", "continue", "ni", "nexti", "si", "stepi", "b", "break", "delete", "disable", "enable", "set", "fin", "finish"}:
            self.refresh_all()

    def refresh_all(self):
        if not self.gdb.alive:
            return
        raw_dump = self.dump_addr_var.get()
        # Sanifica l'espressione Hex Dump contro newline, ';' o caratteri di controllo
        dump_expr = re.sub(r"[\r\n;\x00]", "", raw_dump).strip() or "$rsp"
        for c in (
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
        ):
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
            self.current_runtime_rip = None
            self._log_gdb("[SISTEMA] Sessione GDB chiusa.\n", "err")
            self._sync_rip_arrow()
            return

        # 1. Rilevamento terminazione normale, per codice di uscita o per segnale fatale (SIGSEGV, SIGABRT, ecc.)
        if "exited normally" in clean or "exited with code" in clean:
            self.program_running = False
            self.current_runtime_rip = None
            self.last_termination_signal = ""
            self._last_paused_signal = ""
        elif "terminated with signal" in clean:
            self.program_running = False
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
            m_psig = re.search(r"Program received signal\s+([A-Z0-9_+-]+)", clean)
            if m_psig:
                self._last_paused_signal = m_psig.group(1)
            self._log_gdb(f"[SEGNALE] {clean.strip()}\n", "err")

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

        if self.capture_mode == "init" and self.current_section:
            self.init_buf[self.current_section].append(clean)
        elif self.capture_mode == "proc":
            self.proc_disas_buf.append(clean)
        elif self.capture_mode == "state" and self.current_section:
            self.state_buf[self.current_section].append(clean)
        elif clean.strip():
            tag = "err" if any(w in clean for w in ("ERRORE", "Cannot", "No symbol", "signal", "Segmentation")) else None
            self._log_gdb(clean, tag)

    def _render_state(self):
        new_rip = None
        for l in self.state_buf["rip"]:
            m = re.search(r"(0x[0-9a-fA-F]+)", l)
            if m:
                new_rip = hex(int(m.group(1), 16))
                break
        self.current_runtime_rip = new_rip

        for i in self.bp_tree.get_children():
            self.bp_tree.delete(i)
        self.active_bp_addrs.clear()
        self.active_bp_static.clear()
        self.bp_num_by_static.clear()
        self.bp_num_by_runtime.clear()
        bp_re = re.compile(r"^(\d+)\s+\S+\s+\S+\s+([yn])\s+(0x[0-9a-fA-F]+)\s*(.*)$")
        for l in self.state_buf["bps"]:
            m = bp_re.match(l.strip())
            if m:
                num, enb, addr, what = m.groups()
                rt_int = int(addr, 16)
                rt_hex = hex(rt_int)
                st_int = self.addr_mapper.runtime_to_static(rt_int)
                self.bp_num_by_runtime[rt_hex] = num
                if st_int is not None:
                    self.bp_num_by_static[st_int] = num
                    if st_int in self.pending_bp_static:
                        self._managed_gdb_bp_nums.add(num)
                if enb == "y":
                    self.active_bp_addrs.add(rt_hex)
                    if st_int is not None:
                        self.active_bp_static.add(st_int)
                self.bp_tree.insert("", "end", values=(num, "Attivo" if enb == "y" else "Off", rt_hex, what.strip()))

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
        reg_re = re.compile(r"^([a-z]+)\s+(0x[0-9a-fA-F]+)\s+(.*)$")
        for l in self.state_buf["regs"]:
            m = reg_re.match(l.strip())
            if m:
                rname, rhex, rrest = m.groups()
                if rname == "eflags":
                    eflags_val = int(rhex, 16)
                extra = str_map.get(rname, rrest.strip())
                self.reg_tree.insert("", "end", values=(rname, rhex, extra))
        self.flags_bar.update_from_eflags(eflags_val)

        self.dump_text.config(state="normal")
        self.dump_text.delete("1.0", "end")
        self.dump_text.insert("1.0", format_hexdump_from_gdb(self.state_buf["dump"]))
        self.dump_text.config(state="disabled")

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