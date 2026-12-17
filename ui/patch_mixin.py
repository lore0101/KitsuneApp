import errno
import json
import re
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

from static_engine import HexInspector, InstructionPatchDialog, PatchEntry, StaticAnalyzer
from ui.panels import MemoryPatchDialog, WatchpointDialog


class PatchMixin:
    def _parse_dump_selection(self, click_pos: str | None = None) -> tuple[str | None, list[int]]:
        """Ricava indirizzo esatto e byte selezionati dalle celle Hex o ASCII dell'Hex Dump."""
        base_addr = None
        selected_bytes = []

        try:
            sel_start = self.dump_text.index("sel.first")
            sel_end = self.dump_text.index("sel.last")
            start_line = int(sel_start.split(".")[0])
            end_line = int(sel_end.split(".")[0])

            for ln in range(start_line, end_line + 1):
                line_txt = self.dump_text.get(f"{ln}.0", f"{ln}.end")
                m_addr = re.match(r"^\s*(0x[0-9a-fA-F]+)", line_txt)
                if not m_addr:
                    continue
                row_addr = int(m_addr.group(1), 16)

                pipe1 = line_txt.find("|")
                pipe2 = line_txt.find("|", pipe1 + 1) if pipe1 != -1 else -1
                if pipe1 == -1 or pipe2 == -1:
                    continue

                l_start = f"{ln}.0" if ln > start_line else sel_start
                l_end = f"{ln}.end" if ln < end_line else sel_end
                s_col = int(l_start.split(".")[1])
                e_col = int(l_end.split(".")[1])

                hex_matches = list(re.finditer(r"\b([0-9a-fA-F]{2})\b", line_txt[pipe1 + 1 : pipe2]))
                row_bytes = [int(m.group(1), 16) for m in hex_matches]

                line_picked = False
                for byte_idx, m_b in enumerate(hex_matches):
                    b_start = pipe1 + 1 + m_b.start(1)
                    b_end = pipe1 + 1 + m_b.end(1)
                    if max(s_col, b_start) < min(e_col, b_end):
                        b_addr = row_addr + byte_idx
                        if base_addr is None:
                            base_addr = b_addr
                        selected_bytes.append(row_bytes[byte_idx])
                        line_picked = True

                ascii_start = pipe2 + 3
                if not line_picked and e_col > ascii_start:
                    a_s = max(0, s_col - ascii_start)
                    a_e = min(len(row_bytes), e_col - ascii_start)
                    for byte_idx in range(a_s, a_e):
                        b_addr = row_addr + byte_idx
                        if base_addr is None:
                            base_addr = b_addr
                        selected_bytes.append(row_bytes[byte_idx])
        except tk.TclError:
            pass

        if base_addr is None and click_pos:
            ln = int(click_pos.split(".")[0])
            line_txt = self.dump_text.get(f"{ln}.0", f"{ln}.end")
            m_addr = re.match(r"^\s*(0x[0-9a-fA-F]+)", line_txt)
            if m_addr:
                base_addr = int(m_addr.group(1), 16)

        return (hex(base_addr) if base_addr is not None else None), selected_bytes

    def _highlight_addr_in_code_views(self, target_hex: str | None, jump_to_map: bool = False):
        if hasattr(self, "disasm_view"):
            self.disasm_view.highlight_hex_reference(target_hex, jump_to_first=jump_to_map)

        self.disas_text.config(state="normal")
        self.disas_text.tag_remove("hex_ref_hit", "1.0", "end")
        if target_hex:
            short_hex = hex(int(target_hex, 16)).lower()
            idx = "1.0"
            while True:
                pos = self.disas_text.search(short_hex, idx, stopindex="end", nocase=True)
                if not pos:
                    break
                end_pos = f"{pos}+{len(short_hex)}c"
                self.disas_text.tag_add("hex_ref_hit", pos, end_pos)
                idx = end_pos
        self.disas_text.config(state="disabled")

    def _get_selected_insn_size(self, item: dict) -> int | None:
        if item.get("size") and 0 < int(item["size"]) <= 15:
            return int(item["size"])
        if item.get("raw_bytes") and 0 < len(item["raw_bytes"]) <= 15:
            return len(item["raw_bytes"])
        if not item.get("addr") or not item.get("next_addr"):
            return None
        diff = int(item["next_addr"], 16) - int(item["addr"], 16)
        return diff if 0 < diff <= 15 else None

    def _resolve_symbol_for_assembler(self, sym_name: str, use_runtime: bool) -> int | None:
        clean = sym_name.strip()
        if not clean:
            return None
        # Cerca tra funzioni rinominate / originali e label
        for faddr, alias in self.project_db.func_names_by_addr.items():
            if alias == clean:
                return self.addr_mapper.static_to_runtime(faddr) if use_runtime else faddr
        for laddr, lbl in self.project_db.labels_by_addr.items():
            if lbl == clean:
                return self.addr_mapper.static_to_runtime(laddr) if use_runtime else laddr
        if self.static_prog:
            faddr = self.static_prog.func_addr_by_orig_name.get(clean)
            if faddr is not None:
                return self.addr_mapper.static_to_runtime(faddr) if use_runtime else faddr
        return None

    def _ctx_patch_instruction(self):
        if not self.selected_item:
            return
        live_ram = bool(self.gdb.alive and self.program_running)
        if not live_ram and not self.static_prog:
            return
        it = self.selected_item
        orig_size = self._get_selected_insn_size(it)
        use_rt = self.view_mode == "dynamic"
        InstructionPatchDialog(
            self.root,
            it["addr"],
            it["code"],
            orig_size,
            self._apply_instruction_patch,
            default_persist=(self.view_mode == "static" or not live_ram),
            live_ram_available=live_ram,
            symbol_resolver=lambda s: self._resolve_symbol_for_assembler(s, use_runtime=use_rt),
            tr=self.tr,
        )

    def _ctx_nop_instruction(self):
        if not self.selected_item:
            return
        live_ram = bool(self.gdb.alive and self.program_running)
        if not live_ram and not self.static_prog:
            return
        it = self.selected_item
        orig_size = self._get_selected_insn_size(it) or 1
        persist = (self.view_mode == "static") or (not live_ram)
        self._apply_instruction_patch(it["addr"], [0x90] * orig_size, f"nop x{orig_size}", persist=persist)

    def _gdb_write_memory(self, addr_expr: str, raw_bytes: list[int]):
        hex_payload = "".join(f"{b:02x}" for b in raw_bytes)
        safe_py = (
            "python\n"
            "try:\n"
            f"    gdb.selected_inferior().write_memory(int(gdb.parse_and_eval({addr_expr!r})), bytes.fromhex('{hex_payload}'))\n"
            "except Exception as _ke:\n"
            "    print(f'[ERRORE MEMORIA GDB] {_ke}')\n"
            "end"
        )
        self.gdb.send_raw(safe_py)

    def _patches_file_path(self) -> Path | None:
        if not self.binary_name:
            return None
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", self.binary_name)
        return self.config.conf_dir / f"patches_{safe_name}.json"

    def _load_persistent_patches(self):
        # ProjectDB ha già caricato e migrato eventuali patches_<bin>.json popolando anche orig_hex
        self._sync_legacy_patches_cache()
        self._render_saves_table()

    def _save_persistent_patches(self):
        self.project_db.save()
        self._sync_legacy_patches_cache()

    def _record_persistent_patch(self, addr_expr: str, raw_bytes: list[int], label: str):
        parsed = self.addr_mapper.parse_address(addr_expr)
        if parsed is None:
            return
        st_addr, _ = self.addr_mapper.normalize_address(parsed)
        if st_addr is None:
            st_addr = parsed
        self.project_db.upsert_patch(st_addr, raw_bytes, label, enabled=True)
        self._sync_legacy_patches_cache()
        self._render_saves_table()

    def _reapply_persistent_patches(self):
        if not self.gdb.alive or not self.project_db.patches:
            return
        applied_cnt = 0
        for p in self.project_db.patches:
            if not p.enabled:
                continue
            rt_target = hex(self.addr_mapper.static_to_runtime(p.static_addr))
            self._gdb_write_memory(rt_target, list(p.patch_bytes))
            applied_cnt += 1
        if applied_cnt:
            self._log_gdb(
                f"[PATCH PERSISTENTI] Riapplicate {applied_cnt}/{len(self.project_db.patches)} patch attive (ON) in RAM.\n",
                "sys",
            )

    @staticmethod
    def _short_hex_preview(hex_str: str, max_bytes: int = 4) -> str:
        if not hex_str:
            return "?"
        pairs = [hex_str[i:i + 2] for i in range(0, len(hex_str), 2)]
        if len(pairs) > max_bytes:
            return " ".join(pairs[:max_bytes]) + "…"
        return " ".join(pairs)

    def _render_saves_table(self):
        if not hasattr(self, "saves_tree"):
            return
        prev_sel = set(self.saves_tree.selection())
        for iid in self.saves_tree.get_children():
            self.saves_tree.delete(iid)

        is_dyn = self.view_mode == "dynamic"
        for idx, p in enumerate(self.project_db.patches):
            state_txt = "● ON" if p.enabled else "○ OFF"
            disp_addr = (
                hex(self.addr_mapper.static_to_runtime(p.static_addr))
                if (is_dyn and (not self.is_pie or self.pie_base > 0))
                else hex(p.static_addr)
            )
            orig_p = self._short_hex_preview(p.orig_hex)
            new_p = self._short_hex_preview(p.patch_hex)
            diff_txt = f"{orig_p} → {new_p}"
            iid = str(idx)
            self.saves_tree.insert("", "end", iid=iid, values=(state_txt, disp_addr, p.label, diff_txt))
            if iid in prev_sel:
                self.saves_tree.selection_add(iid)
        if hasattr(self, "_update_dock_badges"):
            self._update_dock_badges()

    def _on_saves_click_toggle_col(self, e):
        row_id = self.saves_tree.identify_row(e.y)
        col_id = self.saves_tree.identify_column(e.x)
        # Colonna #1 = "state" (● ON / ○ OFF): debounce 280ms per evitare doppio toggle su doppio click!
        if row_id and col_id == "#1":
            now = time.monotonic()
            last_t, last_r = getattr(self, "_last_patch_toggle_ev", (0.0, ""))
            if row_id == last_r and (now - last_t) < 0.28:
                return
            self._last_patch_toggle_ev = (now, row_id)
            self._toggle_patch_indices([int(row_id)])

    def _toggle_selected_patches(self):
        sel = self.saves_tree.selection()
        if not sel:
            return
        self._toggle_patch_indices([int(iid) for iid in sel])

    def _toggle_patch_indices(self, indices: list[int]):
        live_ram = bool(self.gdb.alive and self.program_running)
        last_rt_addr: int | None = None
        need_restart = False

        for idx in indices:
            if not (0 <= idx < len(self.project_db.patches)):
                continue
            cur = self.project_db.patches[idx]
            new_state = not cur.enabled
            self.project_db.set_patch_enabled(idx, new_state)
            rt_addr = self.addr_mapper.static_to_runtime(cur.static_addr)
            last_rt_addr = rt_addr

            if live_ram:
                if new_state:
                    self._gdb_write_memory(hex(rt_addr), list(cur.patch_bytes))
                    self._log_gdb(
                        f"[PATCH ON] Attivata in RAM @ {hex(rt_addr)} (ELF {cur.addr_hex}): {cur.label}\n",
                        "sys",
                    )
                else:
                    if cur.orig_bytes:
                        self._gdb_write_memory(hex(rt_addr), list(cur.orig_bytes))
                        self._log_gdb(
                            f"[PATCH OFF] Ripristinati byte originali in RAM @ {hex(rt_addr)} (ELF {cur.addr_hex})\n",
                            "sys",
                        )
                    else:
                        need_restart = True

        self._sync_legacy_patches_cache()
        self._render_saves_table()
        self._render_process_map(preserve_pos=True)

        if live_ram:
            if need_restart:
                self._log_gdb("[PATCH OFF] Byte originali non presenti su disco: riavvio processo...\n", "sys")
                self._init_to_entry_point()
            else:
                if last_rt_addr is not None:
                    self._fetch_process_disassembly(center_addr=last_rt_addr)
                self.refresh_all()

    def _on_save_double_click(self, e):
        if self.saves_tree.identify_column(e.x) == "#1":
            return
        sel = self.saves_tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if 0 <= idx < len(self.project_db.patches):
            p = self.project_db.patches[idx]
            target = (
                self.addr_mapper.static_to_runtime(p.static_addr)
                if self.view_mode == "dynamic"
                else p.static_addr
            )
            self._jump_or_load_map_address(hex(target))

    def _delete_selected_patch(self):
        sel = self.saves_tree.selection()
        if not sel:
            return
        indices = [int(iid) for iid in sel]
        removed = self.project_db.remove_patches_by_indices(indices)
        self._sync_legacy_patches_cache()
        self._render_saves_table()

        live_ram = bool(self.gdb.alive and self.program_running)
        need_restart = False
        last_rt: int | None = None
        if live_ram:
            for p in removed:
                if not p.enabled:
                    continue
                rt_addr = self.addr_mapper.static_to_runtime(p.static_addr)
                last_rt = rt_addr
                if p.orig_bytes:
                    self._gdb_write_memory(hex(rt_addr), list(p.orig_bytes))
                else:
                    need_restart = True

        self._render_process_map(preserve_pos=True)
        if live_ram:
            if need_restart:
                self._log_gdb(f"[SALVATAGGI] Rimosse {len(removed)} patch. Riavvio processo...\n", "sys")
                self._init_to_entry_point()
            else:
                self._log_gdb(
                    f"[SALVATAGGI] Rimosse {len(removed)} patch e ripristinati i byte originali in RAM senza riavvio.\n",
                    "sys",
                )
                if last_rt is not None:
                    self._fetch_process_disassembly(center_addr=last_rt)
                self.refresh_all()

    def _reset_all_patches(self):
        if not self.project_db.patches and not self.ram_only_patches:
            return
        total_cnt = len(self.project_db.patches) + len(self.ram_only_patches)
        if not messagebox.askyesno(
            "Reset Patch",
            f"Eliminare tutte le {total_cnt} modifiche per {self.binary_name} e ripristinare i byte originali?",
            parent=self.root,
        ):
            return

        removed = self.project_db.clear_all_patches()
        ram_removed = list(self.ram_only_patches.values())
        self.ram_only_patches.clear()
        self._sync_legacy_patches_cache()
        self._render_saves_table()

        live_ram = bool(self.gdb.alive and self.program_running)
        need_restart = False
        if live_ram:
            for p in (*removed, *ram_removed):
                if not p.enabled:
                    continue
                if p.orig_bytes:
                    rt_a = self.addr_mapper.static_to_runtime(p.static_addr)
                    self._gdb_write_memory(hex(rt_a), list(p.orig_bytes))
                else:
                    need_restart = True

        self._render_process_map(preserve_pos=True)
        if live_ram:
            if need_restart:
                self._init_to_entry_point()
            else:
                self._log_gdb("[SALVATAGGI] Tutte le patch rimosse e byte originali ripristinati in RAM.\n", "sys")
                self._fetch_process_disassembly(center_addr=self.runtime_entry_int)
                self.refresh_all()

    def _export_patched_elf(self):
        if not self.binary_path:
            messagebox.showwarning("Nessun binario", "Carica prima un file ELF.", parent=self.root)
            return
        if not self.project_db.patches:
            messagebox.showinfo(
                "Nessuna patch salvata",
                "Non ci sono modifiche persistenti da esportare.\nUsa 'Modifica istruzione (Patch Assembly)' per crearne una.",
                parent=self.root,
            )
            return

        active_patches = [p for p in self.project_db.patches if p.enabled]
        disabled_cnt = len(self.project_db.patches) - len(active_patches)
        if not active_patches:
            messagebox.showinfo(
                "Nessuna patch attiva (ON)",
                f"Tutte le {disabled_cnt} patch salvate sono attualmente impostate su OFF.\n"
                "Attiva (● ON) nella scheda Salvataggi le patch che vuoi includere nell'ELF esportato.",
                parent=self.root,
            )
            return

        src = Path(self.binary_path)
        default_name = f"{src.stem}_patched{src.suffix}"
        out_path = filedialog.asksaveasfilename(
            title="Esporta eseguibile patchato (ELF / PE)",
            initialdir=str(src.parent),
            initialfile=default_name,
            parent=self.root,
        )
        if not out_path:
            return

        if Path(out_path).resolve() == src.resolve():
            if not messagebox.askyesno(
                "Sovrascrivere il binario originale?",
                "Hai scelto lo stesso file attualmente aperto. Vuoi davvero sovrascriverlo?",
                parent=self.root,
            ):
                return

        try:
            applied, skipped = StaticAnalyzer.export_patched_elf(
                self.binary_path,
                out_path,
                active_patches,
            )
        except OSError as exc:
            if exc.errno == errno.ETXTBSY:
                if messagebox.askyesno(
                    self.tr.t("err_busy_elf_title"),
                    self.tr.t("err_busy_elf_ask", path=out_path),
                    parent=self.root,
                ):
                    self.gdb.stop_session()
                    self.program_running = False
                    self.current_runtime_rip = None
                    try:
                        applied, skipped = StaticAnalyzer.export_patched_elf(
                            self.binary_path,
                            out_path,
                            active_patches,
                        )
                    except Exception as retry_exc:
                        messagebox.showerror("Export ELF", str(retry_exc), parent=self.root)
                        return
                    self._sync_rip_arrow()
                else:
                    return
            elif isinstance(exc, PermissionError) or exc.errno == errno.EACCES:
                messagebox.showerror(
                    "Permesso negato",
                    f"Permessi insufficienti per scrivere in:\n{out_path}\n\nScegli una cartella scrivibile dall'utente.",
                    parent=self.root,
                )
                return
            else:
                messagebox.showerror("Errore esportazione ELF", str(exc), parent=self.root)
                return
        except Exception as exc:
            messagebox.showerror("Errore esportazione ELF", str(exc), parent=self.root)
            return

        self._log_gdb(
            f"[EXPORT ELF] Salvato '{out_path}' ({applied} patch ON applicate, {disabled_cnt} OFF escluse).\n",
            "sys",
        )
        msg = f"Binario esportato con successo:\n{out_path}\n\nPatch attive (ON) applicate su disco: {applied}"
        if disabled_cnt:
            msg += f"\nPatch disattivate (OFF) escluse: {disabled_cnt}"
        if skipped:
            msg += f"\n\nPatch saltate ({len(skipped)}):\n• " + "\n• ".join(skipped[:8])
        messagebox.showinfo("Esportazione completata", msg, parent=self.root)

    def _apply_memory_patch(self, addr_expr: str, raw_bytes: list[int], persist: bool = False):
        live_ram = bool(self.gdb.alive and self.program_running)
        parsed = self.addr_mapper.parse_address(addr_expr)
        st_addr, rt_addr = self.addr_mapper.normalize_address(parsed) if parsed is not None else (None, 0)

        if live_ram:
            target_expr = hex(rt_addr) if parsed is not None else addr_expr
            self._gdb_write_memory(target_expr, raw_bytes)

        if persist or not live_ram:
            if st_addr is not None:
                self.project_db.upsert_patch(st_addr, raw_bytes, "mem_patch", enabled=True)
                self._sync_legacy_patches_cache()
                self._render_saves_table()
        elif st_addr is not None:
            orig_b = self.addr_mapper.read_original_bytes(st_addr, len(raw_bytes)) or b""
            self.ram_only_patches[st_addr] = PatchEntry(
                static_addr=st_addr,
                patch_hex=bytes(raw_bytes).hex(),
                orig_hex=orig_b.hex(),
                label="mem_patch (RAM)",
                is_pie_rel=bool(self.is_pie),
                enabled=True,
            )

        tag = " (persistente)" if (persist or not live_ram) else " (solo RAM)"
        self._log_gdb(f"[PATCH MEM] {len(raw_bytes)} byte su {addr_expr}{tag}\n", "sys")
        self._render_process_map(preserve_pos=True)
        if live_ram:
            self.refresh_all()
        else:
            self._render_offline_hex_dump()

    def _apply_instruction_patch(self, addr_hex: str, raw_bytes: list[int], label: str, persist: bool = False):
        live_ram = bool(self.gdb.alive and self.program_running)
        addr_int = int(addr_hex, 16)
        st_addr, rt_addr = self.addr_mapper.normalize_address(addr_int)

        if live_ram:
            self._gdb_write_memory(hex(rt_addr), raw_bytes)

        effective_persist = bool(persist or not live_ram)
        if effective_persist and st_addr is not None:
            self.ram_only_patches.pop(st_addr, None)
            self.project_db.upsert_patch(st_addr, raw_bytes, label, enabled=True)
            self._sync_legacy_patches_cache()
            self._render_saves_table()
        elif st_addr is not None:
            orig_b = self.addr_mapper.read_original_bytes(st_addr, len(raw_bytes)) or b""
            self.ram_only_patches[st_addr] = PatchEntry(
                static_addr=st_addr,
                patch_hex=bytes(raw_bytes).hex(),
                orig_hex=orig_b.hex(),
                label=f"{label} (RAM)",
                is_pie_rel=bool(self.is_pie),
                enabled=True,
            )

        hex_str = " ".join(f"{b:02x}" for b in raw_bytes)
        tag = " (persistente)" if effective_persist else " (solo RAM)"
        disp_target = f"{hex(rt_addr)} (ELF {hex(st_addr)})" if (st_addr is not None and st_addr != rt_addr) else addr_hex
        self._log_gdb(f"[PATCH ASM] {disp_target} -> '{label}' ({hex_str}){tag}\n", "sys")
        self._render_process_map(preserve_pos=True)
        if live_ram:
            self._fetch_process_disassembly(center_addr=rt_addr)
            self.refresh_all()

    def _sync_legacy_patches_cache(self):
        self.persistent_patches = [
            [hex(p.static_addr), p.patch_hex, p.label, p.is_pie_rel, p.orig_hex, p.enabled]
            for p in self.project_db.patches
        ]

    def _set_dump_source_badge(self, is_live: bool):
        if not hasattr(self, "lbl_dump_source"):
            return
        p = self.palette
        if is_live:
            self.lbl_dump_source.config(
                text=self.tr.t("hex_src_live"),
                bg=p["orange_soft"],
                fg=p["orange_fg"],
                highlightbackground=p["orange"],
            )
        else:
            self.lbl_dump_source.config(
                text=self.tr.t("hex_src_offline"),
                bg=p["accent_soft"],
                fg=p["accent_fg"],
                highlightbackground=p["accent"],
            )

    def _render_offline_hex_dump(self, start_vaddr: int | None = None):
        if not self.addr_mapper.raw_elf:
            self.dump_text.config(state="normal")
            self.dump_text.delete("1.0", "end")
            self.dump_text.insert("1.0", "(Apri un binario ELF per ispezionare e modificare i byte offline)")
            self.dump_text.config(state="disabled")
            self._set_dump_source_badge(False)
            return

        expr = self.dump_addr_var.get().strip()
        target_va = start_vaddr
        if target_va is None:
            target_va = HexInspector.resolve_address_expr(self.addr_mapper, self.project_db, expr)
        if target_va is None:
            target_va = self._last_offline_dump_addr
        if target_va is None:
            for sec_name in (".rodata", ".data", ".text"):
                target_va = HexInspector.resolve_address_expr(self.addr_mapper, self.project_db, sec_name)
                if target_va is not None:
                    break
        if target_va is None:
            target_va = self.addr_mapper.entry_static or self.addr_mapper.min_vaddr

        self._last_offline_dump_addr = target_va
        actual_va, raw_b, patched_offs = HexInspector.read_effective_bytes(
            self.addr_mapper,
            self.project_db,
            target_va,
            length=256,
            ram_patches=self.ram_only_patches,
        )
        dump_txt, hl_spans = HexInspector.format_hexdump_bytes(actual_va, raw_b, patched_offs)

        self.dump_text.config(state="normal")
        self.dump_text.delete("1.0", "end")
        self.dump_text.insert("1.0", dump_txt)
        self.dump_text.tag_remove("hex_patched", "1.0", "end")
        p = self.palette
        self.dump_text.tag_configure("hex_patched", background=p["patch_bg"], foreground=p["patch_fg"])
        for ln, c0, c1 in hl_spans:
            self.dump_text.tag_add("hex_patched", f"{ln}.{c0}", f"{ln}.{c1}")
        self.dump_text.config(state="disabled")
        self._set_dump_source_badge(False)

    def _inspect_hex_dump(self, expr: str | None = None):
        if expr is not None:
            self.dump_addr_var.set(expr)
        cur = self.dump_addr_var.get().strip()
        live_ram = bool(self.gdb.alive)

        if cur.startswith("$"):
            if live_ram:
                self.refresh_all()
            else:
                self._render_offline_hex_dump()
                self.status_var.set("GDB inattivo: i registri ($rsp/$rip) richiedono il processo avviato; mostrato ELF offline.")
            return

        if live_ram:
            # Se l'indirizzo è già un indirizzo runtime valido (es. stack/heap/ld.so 0x7ffff7ffe3c8),
            # leggilo direttamente dalla RAM live di GDB senza passare dal file ELF su disco!
            parsed_raw = self.addr_mapper.parse_address(cur)
            if parsed_raw is not None and self.addr_mapper.section_at_vaddr(parsed_raw) is None:
                self.dump_addr_var.set(hex(parsed_raw))
                self.refresh_all()
                return
            resolved_st = HexInspector.resolve_address_expr(self.addr_mapper, self.project_db, cur)
            if resolved_st is not None:
                rt_hex = hex(self.addr_mapper.static_to_runtime(resolved_st))
                self.dump_addr_var.set(rt_hex)
            self.refresh_all()
        else:
            resolved_st = HexInspector.resolve_address_expr(self.addr_mapper, self.project_db, cur)
            if resolved_st is not None:
                self.dump_addr_var.set(hex(resolved_st))
                self._render_offline_hex_dump(resolved_st)
            else:
                self._render_offline_hex_dump()

    def _page_hex_dump(self, delta: int):
        cur = self.dump_addr_var.get().strip()
        live_ram = bool(self.gdb.alive and self.program_running)
        if live_ram and cur.startswith("$"):
            base_expr = cur
            sign = "+" if delta >= 0 else "-"
            self.dump_addr_var.set(f"({base_expr}){sign}{abs(delta)}")
            self.refresh_all()
            return

        parsed = self.addr_mapper.parse_address(cur)
        if parsed is None:
            parsed = self._last_offline_dump_addr
        if parsed is None:
            parsed = HexInspector.resolve_address_expr(self.addr_mapper, self.project_db, cur)
        if parsed is None:
            return
        nxt = max(0, parsed + delta)
        self.dump_addr_var.set(hex(nxt))
        if live_ram:
            self.refresh_all()
        else:
            self._render_offline_hex_dump(nxt)

    def _search_hex_pattern(self):
        q = self.hex_search_var.get().strip()
        if not q:
            return
        if not self.addr_mapper.raw_elf:
            messagebox.showwarning("Nessun binario", "Carica prima un binario ELF.", parent=self.root)
            return

        if q != self._hex_search_query or not self._hex_search_hits:
            self._hex_search_hits = HexInspector.search_bytes(self.addr_mapper, self.project_db, q, mode="auto")
            self._hex_search_query = q
            self._hex_search_idx = -1

        if not self._hex_search_hits:
            self.status_var.set(f"Nessun match Hex/ASCII trovato per '{q}'.")
            return

        self._hex_search_idx = (self._hex_search_idx + 1) % len(self._hex_search_hits)
        st_va, sec_name, prev_hex = self._hex_search_hits[self._hex_search_idx]
        self._inspect_hex_dump(hex(st_va))
        self.status_var.set(
            f"Match Hex/AOB {self._hex_search_idx + 1}/{len(self._hex_search_hits)}: {hex(st_va)} [{sec_name}] ({prev_hex})"
        )

    def _on_dump_selection_changed(self, e):
        click_pos = self.dump_text.index(f"@{e.x},{e.y}")
        addr_hex, sel_bytes = self._parse_dump_selection(click_pos)
        self.dump_inspector_var.set(HexInspector.decode_data_inspector(sel_bytes))
        self._highlight_addr_in_code_views(addr_hex, jump_to_map=False)

    def _on_dump_right_click(self, e):
        click_pos = self.dump_text.index(f"@{e.x},{e.y}")
        addr_hex, sel_bytes = self._parse_dump_selection(click_pos)
        self._pending_dump_patch = (addr_hex or self.dump_addr_var.get().strip() or "$rsp", sel_bytes)
        self.dump_inspector_var.set(HexInspector.decode_data_inspector(sel_bytes))
        self._highlight_addr_in_code_views(addr_hex, jump_to_map=False)
        self.dump_menu.tk_popup(e.x_root, e.y_root)

    def _ctx_highlight_dump_in_code(self):
        addr_hex, _ = self._pending_dump_patch
        self._highlight_addr_in_code_views(addr_hex, jump_to_map=True)

    def _ctx_edit_dump_cells(self):
        live_ram = bool(self.gdb.alive and self.program_running)
        if not live_ram and not self.addr_mapper.raw_elf:
            messagebox.showwarning("Nessun binario", "Carica prima un binario ELF per modificare i byte.", parent=self.root)
            return
        addr_expr, sel_bytes = self._pending_dump_patch
        MemoryPatchDialog(
            self.root,
            addr_expr,
            sel_bytes,
            self._apply_memory_patch,
            default_persist=(not live_ram),
            live_ram_available=live_ram,
        )

    def _ctx_watchpoint_from_dump(self):
        addr_expr, sel_bytes = self._pending_dump_patch
        if hasattr(self, "_open_watchpoint_dialog"):
            self._open_watchpoint_dialog(addr_expr, suggested_size=len(sel_bytes) if len(sel_bytes) in (1, 2, 4, 8) else 4)