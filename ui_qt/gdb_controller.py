"""Controller Qt6 per Sessione GDB Live, Queue Polling, Scanner RAM, GEF Toolkit, Console Python, Watchpoint & Snapshot."""

from __future__ import annotations

import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Set

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QColor, QTextCursor, QTextFormat
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QInputDialog,
    QMenu,
    QMessageBox,
    QTextEdit,
    QTreeWidgetItem,
)

from errors import (
    build_lib_search_dirs,
    classify_binary_load_error,
    classify_gdb_error_line,
    detect_missing_libraries,
    get_error_info,
)
from gdb_backend import GdbMIParser
from ghidra_backend import GhidraDecompiler
from ghidra_backend.decompiler import GhidraDecompiler as GhidraMixin
from other_tools import (
    GefEngine,
    NetworkGlobalsAnalyzer,
    ProtonRunner,
    UnpackerEngine,
)
from other_tools.theme_palette import get_palette
from other_tools.tools_core import (
    PYTHON_CONSOLE_SNIPPETS,
    build_data_inspector_report,
    execute_kitsune_script,
)
from static_engine import (
    CfgBuilder,
    CppDemangler,
    HexInspector,
    StaticAnalyzer,
)
from ui_qt.dialogs import (
    DataInspectorQtDialog,
    GhidraProfilesQtDialog,
    MemoryWriteQtDialog,
    PatchAsmQtDialog,
    SettingsQtDialog,
    SnapshotDiffQtDialog,
    StructEditorQtDialog,
    VariableAccessQtDialog,
    WatchpointQtDialog,
    XRefsQtDialog,
)
from ui_qt.disasm_widget import evaluate_x86_branch
from ui_qt.essential_dialogs import (
    BookmarksQtDialog,
    EvalCalcQtDialog,
    GlobalSearchQtDialog,
    MissingLibsQtDialog,
)


def _clean_gdb_line(val: str, strip_semicolon: bool = False) -> str:
    """Rimuove caratteri di controllo (CR/LF/NUL e opzionalmente ';') prima dell'invio a GDB."""
    pat = r"[\r\n;\x00]" if strip_semicolon else r"[\r\n\x00]"
    return re.sub(pat, "", val or "").strip()


def parse_vmmap_line(ln: str) -> Optional[tuple[str, str, str, str, str, str]]:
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


class GdbControllerMixin:
    """Gestisce esecuzione GDB live, polling coda, framing JSON, Scanner RAM, GEF, Watchpoint e Snapshot."""

    def _set_scan_busy(self, busy: bool) -> None:
        if busy:
            self.scan_prog.setRange(0, 0)
        else:
            self.scan_prog.setRange(0, 100)
            self.scan_prog.setValue(100)

    def _run_first_scan(self) -> None:
        val = self.scan_val_ed.text().strip()
        vt = self.scan_type_cb.currentText()
        try:
            self.mem_scanner.encode_value(val, vt)
        except Exception as exc:
            QMessageBox.warning(self, self.tr.t("sc_err_val"), str(exc))
            return
        if self.gdb.alive and not self.inferior_busy:
            self._set_scan_busy(True)
            cmd = self.mem_scanner.build_gdb_first_scan_command(val, vt, include_readonly=self.chk_sc_all_ram.isChecked())
            self.gdb.send_raw(cmd)
            return
        if self.addr_mapper:
            hits = self.mem_scanner.scan_offline(self.addr_mapper, self.project_db, val, vt)
            self._render_scan_hits(hits)
            self.lbl_sc_status.setText(f"[OFFLINE] {len(hits)} hits")

    def _run_unknown_scan(self) -> None:
        vt = self.scan_type_cb.currentText()
        if self.gdb.alive and not self.inferior_busy:
            self._set_scan_busy(True)
            self.gdb.send_raw(self.mem_scanner.build_gdb_unknown_scan_command(vt))
            return
        if self.addr_mapper:
            tot = self.mem_scanner.unknown_scan_offline(self.addr_mapper, self.project_db, vt)
            self.lbl_sc_status.setText(f"[OFFLINE] Unknown ready ({tot // 1024} KB)")

    def _run_next_scan(self) -> None:
        mode = self.scan_mode_cb.currentText()
        val = self.scan_val_ed.text().strip()
        vt = self.scan_type_cb.currentText()
        if self.gdb.alive and not self.inferior_busy:
            self._set_scan_busy(True)
            cmd = (
                self.mem_scanner.build_gdb_unknown_next_command(mode, val, vt)
                if self.mem_scanner.unknown_active
                else self.mem_scanner.build_gdb_next_scan_command(mode, val, vt)
            )
            self.gdb.send_raw(cmd)
            return
        if self.addr_mapper:
            hits = (
                self.mem_scanner.unknown_next_offline(self.addr_mapper, self.project_db, mode, val, vt)
                if self.mem_scanner.unknown_active
                else self.mem_scanner.scan_offline(self.addr_mapper, self.project_db, val, vt, mode=mode, is_next=True)
            )
            self._render_scan_hits(hits)

    def _reset_scan(self) -> None:
        self.mem_scanner.reset()
        self.scan_tree.clear()
        self.scan_prog.setRange(0, 100)
        self.scan_prog.setValue(0)
        self.lbl_sc_status.setText(self.tr.t("sc_status_reset"))

    def _render_scan_hits(self, hits) -> None:
        self.scan_tree.clear()
        for h in hits[:500]:
            it = QTreeWidgetItem(self.scan_tree, [h.addr_hex, h.value_str, h.prev_value_str, h.vtype, h.region])
            it.setData(0, Qt.ItemDataRole.UserRole, h.address)

    def _on_scan_hit_dbl(self, item: QTreeWidgetItem, _col: int) -> None:
        a = item.data(0, Qt.ItemDataRole.UserRole)
        if a is not None:
            self._inspect_hex_addr(int(a))

    # --- Python Console ---
    def _py_load_snippet(self) -> None:
        k = self.py_snip_cb.currentText()
        if k in PYTHON_CONSOLE_SNIPPETS:
            self.py_editor.setPlainText(PYTHON_CONSOLE_SNIPPETS[k])

    def _py_run_script(self) -> None:
        ns = {
            "app": self,
            "prog": self.static_prog,
            "xrefs": self.xref_engine,
            "mapper": self.addr_mapper,
            "db": self.project_db,
            "hex_eng": HexInspector,
            "cfg": self.cfg_view.current_cfg,
            "gdb": self.gdb,
            "demangle": CppDemangler.demangle,
            "structs": self.struct_mgr,
            "scan": self.mem_scanner,
        }
        _ok, out = execute_kitsune_script(self.py_editor.toPlainText(), ns)
        self.py_output.setPlainText(out)

    # --- GEF ---
    def _gef_send(self, cmd: str) -> None:
        if not self.gdb.alive or self.inferior_busy:
            self.gef_output.setPlainText("Pause/start GDB first.")
            return
        self.gdb.send_raw(cmd)

    def _gef_telescope(self) -> None:
        expr = self.gef_tele_ed.text().strip() or "$rsp"
        self._gef_send(
            GefEngine.build_gdb_telescope_command(
                expr,
                count=12,
                marker_start=self.GEF_MARKER_START,
                marker_end=self.GEF_MARKER_END,
            )
        )

    def _gef_got(self) -> None:
        entries = []
        if self.static_prog and self.static_prog.imports_by_got and self.addr_mapper:
            for ga, imp in sorted(self.static_prog.imports_by_got.items()):
                entries.append((imp.name, self.addr_mapper.static_to_runtime(ga)))
        self._gef_send(
            GefEngine.build_gdb_got_command(
                entries,
                marker_start=self.GEF_MARKER_START,
                marker_end=self.GEF_MARKER_END,
            )
        )

    def _gef_bypass_ptrace(self) -> None:
        if not self.gdb.alive:
            return
        for c in GefEngine.build_gdb_bypass_ptrace_commands():
            self.gdb.send_raw(c)
        self.gef_output.setPlainText("🛡 ptrace bypass armed in GDB.")

    def _gef_pattern_create(self) -> None:
        try:
            n = int(self.gef_in_ed.text().strip(), 0)
        except ValueError:
            n = 128
        self.gef_output.setPlainText(GefEngine.pattern_create(max(8, min(n, 4096))))

    def _gef_pattern_offset(self) -> None:
        q = self.gef_in_ed.text().strip()
        off = GefEngine.pattern_offset(q)
        self.gef_output.setPlainText(f"Offset({q}) = {off}" if off is not None else f"Not found: {q}")

    def _gef_syscall(self) -> None:
        hits = GefEngine.search_syscalls_x64(self.gef_in_ed.text().strip())
        self.gef_output.setPlainText("\n".join(f"{num:3d}  {nm:<20s}  {sig}" for num, nm, sig in hits) or "No match.")

    def _gef_decode(self) -> None:
        self.gef_output.setPlainText(GefEngine.smart_decode(self.gef_in_ed.text().strip()))

    # --- Ghidra (Profili, Sincronizzazione Bidirezionale Disasm <-> C, Rinomina/Reset Variabili, Chi Tocca) ---

    def _open_watchpoint_dialog(self, initial_expr: str = "") -> None:
        dlg = WatchpointQtDialog(self, self.tr, initial_expr=initial_expr, gdb_alive=self.gdb.alive)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.result_data:
            d = dlg.result_data
            clean_expr = _clean_gdb_line(str(d.get("expr", "")), strip_semicolon=True)
            if not clean_expr:
                return
            mode_map = {
                "awatch": "access",
                "watch": "write",
                "rwatch": "read",
                "access": "access",
                "write": "write",
                "read": "read",
            }
            wp_mode = mode_map.get(str(d.get("mode", "watch")), "write")
            wp_size = int(d.get("size", 4))
            wp_note = str(d.get("note", "")).strip()

            st_addr: Optional[int] = None
            raw_target = clean_expr.lstrip("*").strip()
            if re.fullmatch(r"0[xX][0-9a-fA-F]+", raw_target):
                try:
                    parsed_addr = int(raw_target, 16)
                    if self.addr_mapper:
                        norm_st, _ = self.addr_mapper.normalize_address(parsed_addr)
                        st_addr = norm_st if norm_st is not None else parsed_addr
                    else:
                        st_addr = parsed_addr
                except ValueError:
                    st_addr = None

            entry = self.project_db.add_watchpoint(
                expr=clean_expr,
                static_addr=st_addr,
                mode=wp_mode,
                size=wp_size,
                note=wp_note,
            )
            cmd = entry.to_gdb_command(self.addr_mapper)
            if cmd and self.gdb.alive:
                self.gdb.send_raw(cmd)
                self._request_gdb_state()

    def _clear_all_watchpoints(self) -> None:
        if self.project_db.watchpoints:
            self.project_db.watchpoints.clear()
            self.project_db.save()
        if self.gdb.alive:
            self.gdb.send_raw(
                "python _wt={getattr(gdb,k,-99) for k in "
                "('BP_WATCHPOINT','BP_HARDWARE_WATCHPOINT','BP_READ_WATCHPOINT','BP_ACCESS_WATCHPOINT')}; "
                "[bp.delete() for bp in (gdb.breakpoints() or []) if bp.type in _wt]"
            )
            self._request_gdb_state()

    def _clear_var_events(self) -> None:
        self._var_access_events.clear()
        self.var_log_tree.clear()

    def _delete_selected_bp(self) -> None:
        it = self.bp_tree.currentItem()
        if it and self.gdb.alive:
            num = it.text(0).strip()
            if num.isdigit():
                self.gdb.send_raw(f"delete {num}")
                self._request_gdb_state()

    def _take_snapshot(self) -> None:
        rip_s = hex(self.current_rip) if self.current_rip else "0x0"
        self.snapshot_mgr.capture(rip_s, dict(self._last_regs), self._last_eflags, "", self.hex_view.to_plain_text())
        self.lbl_status.setText(f"📸 Snapshot #{len(self.snapshot_mgr.snapshots)} @ {rip_s}")

    def _show_snapshot_diff(self) -> None:
        if not self.snapshot_mgr.snapshots:
            QMessageBox.information(self, self.tr.t("btn_snap_diff"), "Nessuno snapshot salvato. Premi prima 'Snapshot'.")
            return
        dlg = SnapshotDiffQtDialog(
            self,
            self.tr,
            self.snapshot_mgr,
            dict(self._last_regs),
            self._last_eflags,
            self.hex_view.to_plain_text(),
            on_changed=lambda: self.lbl_status.setText(f"📸 Snapshots: {len(self.snapshot_mgr.snapshots)}"),
        )
        dlg.exec()

    # --- Menu contestuali (Registri, Stringhe, Import, Var Watch) ---
    def _on_reg_ctx_menu(self, pos) -> None:
        it = self.reg_tree.itemAt(pos)
        if not it:
            return
        rname = it.text(0).strip()
        rhex = it.text(1).strip()
        try:
            rval = int(rhex, 16)
        except ValueError:
            rval = None
        t = self.tr.t
        menu = QMenu(self)
        if rval is not None and rval > 0x1000:
            menu.addAction(f"🔎 {t('ctx_go_dump')} ({rhex})", lambda: self._inspect_hex_addr(rval))
            menu.addAction(f"🔬 {t('ctx_data_inspect')} ({rhex})", lambda: self.open_data_inspector(rval))
            menu.addAction(f"👁 {t('ctx_watchpoint')} (*{rhex})", lambda: self._open_watchpoint_dialog(f"*{rhex}"))
            menu.addAction(f"🔍 {t('ctx_who_touches')} ({rhex})", lambda: self.open_who_touches_for_addr(rval))
            menu.addSeparator()
        menu.addAction(f"✏ Modifica {rname}", lambda: self._on_edit_reg(it, 1))
        menu.exec(self.reg_tree.viewport().mapToGlobal(pos))

    def _on_str_ctx_menu(self, pos) -> None:
        it = self.str_tree.itemAt(pos)
        if not it:
            return
        try:
            addr = int(it.text(0), 16)
        except ValueError:
            return
        txt_preview = it.text(3)[:32]
        t = self.tr.t
        menu = QMenu(self)
        menu.addAction(f"🔍 {t('ctx_xrefs')}", lambda: self._open_xrefs_for_addr(addr, f'"{txt_preview}"'))
        menu.addAction(f"🔎 {t('ctx_go_dump')}", lambda: self._inspect_hex_addr(addr))
        menu.addAction(f"🔬 {t('ctx_data_inspect')}", lambda: self.open_data_inspector(addr))
        menu.addAction(f"✏ {t('ctx_rename_any')}", lambda: self._rename_data(addr))
        menu.exec(self.str_tree.viewport().mapToGlobal(pos))

    def _on_imp_ctx_menu(self, pos) -> None:
        it = self.imp_tree.itemAt(pos)
        if not it:
            return
        fname = it.text(0).strip()
        plt_s = it.text(1).strip()
        try:
            plt_addr = int(plt_s, 16)
        except ValueError:
            plt_addr = None
        t = self.tr.t
        menu = QMenu(self)
        if plt_addr is not None:
            menu.addAction(f"🔍 {t('ctx_xrefs')}", lambda: self._open_xrefs_for_addr(plt_addr, fname))
            menu.addAction(f"↗ Vai a PLT ({plt_s})", lambda: self.disasm_view.jump_to_address(plt_addr))
            menu.addAction(f"● Breakpoint su {fname}", lambda: self._toggle_bp_at(plt_addr))
        menu.exec(self.imp_tree.viewport().mapToGlobal(pos))

    def _on_var_log_ctx_menu(self, pos) -> None:
        it = self.var_log_tree.itemAt(pos)
        if not it:
            return
        var_s = it.text(1).strip()
        rip_s = it.text(3).strip()
        try:
            rip_a = int(rip_s, 16)
        except ValueError:
            rip_a = None
        var_a = None
        m = re.search(r"0x[0-9a-fA-F]+", var_s)
        if m:
            try:
                var_a = int(m.group(0), 16)
            except ValueError:
                pass
        t = self.tr.t
        menu = QMenu(self)
        if rip_a is not None:
            st_rip = self.addr_mapper.runtime_to_static(rip_a)
            menu.addAction(f"↗ Vai all'istruzione ({rip_s})", lambda: self.disasm_view.jump_to_address(st_rip))
            menu.addAction(f"● {t('ctx_bp_here')}", lambda: self._toggle_bp_at(st_rip))
            menu.addAction(f"⊘ {t('ctx_nop')}", lambda: self._nop_at_addr(st_rip))
        if var_a is not None:
            menu.addSeparator()
            menu.addAction(f"🔎 {t('ctx_go_dump')} (0x{var_a:x})", lambda: self._inspect_hex_addr(var_a))
            menu.addAction(f"🔬 {t('ctx_data_inspect')} (0x{var_a:x})", lambda: self.open_data_inspector(var_a))
        menu.exec(self.var_log_tree.viewport().mapToGlobal(pos))


    # =========================================================================
    # GDB LIVE CONTROL & QUEUE POLLING (30ms)
    # =========================================================================
    def _ensure_gdb_session_for_elf(self) -> bool:
        """Avvia la sessione GDB su richiesta esplicita dell'utente (mai automaticamente all'apertura)."""
        if self.gdb.alive:
            return True
        if not self.binary_path or not self.addr_mapper:
            return False
        if self.addr_mapper.binary_format != "elf":
            QMessageBox.information(self, "GDB", "Per eseguibili Windows PE usa Proton / Wine o Remote GDB.")
            return False
        path = self.binary_path
        if not os.access(path, os.X_OK):
            if QMessageBox.question(self, "chmod +x", f"'{self.binary_name}' is not executable. Add +x?") == QMessageBox.StandardButton.Yes:
                try:
                    os.chmod(path, os.stat(path).st_mode | 0o111)
                except OSError:
                    pass
            else:
                return False
        missing = detect_missing_libraries(path, extra_lib_dirs=self.custom_lib_dirs)
        if missing:
            info = get_error_info("MISSING_SHARED_LIB", lang=self.tr.lang)
            self._log_gdb(f"[{info.code}] {', '.join(missing)}\n")
            dlg = MissingLibsQtDialog(self, self.tr, self.binary_name, missing)
            if dlg.exec() == QDialog.DialogCode.Accepted and dlg.selected_paths:
                extra_dirs = build_lib_search_dirs(dlg.selected_paths)
                for d in extra_dirs:
                    if d not in self.custom_lib_dirs:
                        self.custom_lib_dirs.append(d)
                self._log_gdb(f"[SISTEMA] LD_LIBRARY_PATH += {', '.join(extra_dirs)}\n")
            else:
                self.lbl_status.setText(f"Statico — Missing libs: {', '.join(missing)}")
                return False
        ok, msg = self.gdb.start_session(path, extra_lib_dirs=self.custom_lib_dirs)
        self._log_gdb(f"[GDB] {msg}\n")
        if ok:
            self.program_running = True
        return ok

    def _gdb_restart(self) -> None:
        if not self.gdb.alive:
            if not self._ensure_gdb_session_for_elf():
                return
        args = _clean_gdb_line(self.args_ed.text())
        if args:
            self.gdb.send_raw(f"set args {args}")
        # `starti` ferma alla 1a istruzione PRIMA di .init_array / costruttori / main (sicuro anche su malware e binari stripped!)
        self.gdb.send_raw("starti")
        self._log_gdb("[🛡 SAFE START] Processo fermato alla 1ª istruzione (starti, prima di .init_array/main).\n")
        self._request_gdb_state()

    def _gdb_continue(self) -> None:
        if self.gdb.alive:
            self.inferior_busy = True
            self.gdb.send_raw("continue")
            self._request_gdb_state()

    def _gdb_pause(self) -> None:
        if self.gdb.alive:
            self.gdb.interrupt()

    def _gdb_step(self, cmd: str) -> None:
        if self.gdb.alive:
            self.gdb.send_raw(cmd)
            self._request_gdb_state()

    def _on_toggle_flag(self, _fname: str, bit: int) -> None:
        if self.gdb.alive:
            new_ef = self._last_eflags ^ (1 << bit)
            self.gdb.send_raw(f"set $eflags = 0x{new_ef:x}")
            self._request_gdb_state()

    def _on_edit_reg(self, item: QTreeWidgetItem, _col: int) -> None:
        if not self.gdb.alive:
            return
        rname = item.text(0)
        val, ok = QInputDialog.getText(
            self,
            self.tr.t("dlg_edit_reg_title"),
            self.tr.t("dlg_edit_reg_prompt", reg=f"${rname}"),
            text=item.text(1),
        )
        if ok and val.strip():
            clean_val = _clean_gdb_line(val, strip_semicolon=True)
            if clean_val:
                self.gdb.send_raw(f"set ${rname} = {clean_val}")
                self._request_gdb_state()

    def _send_prog_stdin(self) -> None:
        txt = self.prog_stdin_ed.text()
        self.prog_stdin_ed.clear()
        self.gdb.send_program_input(txt)
        self.prog_io_view.appendPlainText(f"> {txt}")

    def _send_gdb_cmd(self) -> None:
        cmd = self.gdb_cmd_ed.text().strip()
        self.gdb_cmd_ed.clear()
        if cmd and self.gdb.alive:
            self.gdb.send_raw(cmd)
            self._log_gdb(f"(gdb) {cmd}\n")

    def _request_gdb_state(self) -> None:
        if not self.gdb.alive:
            return
        for c in (
            f"echo {self.M_RIP}\\n", "p/x $rip",
            f"echo {self.M_REGS}\\n", "info registers",
            f"echo {self.M_STACK}\\n", "x/16gx $rsp",
            f"echo {self.M_BPS}\\n", "info breakpoints",
            f"echo {self.M_BT}\\n", "bt 16",
            f"echo {self.M_VMMAP}\\n", "info proc mappings",
            f"echo {self.M_END}\\n",
        ):
            self.gdb.send_raw(c)

    def _log_gdb(self, text: str) -> None:
        self.gdb_console.appendPlainText(text.rstrip("\n"))

    def _poll_queues(self) -> None:
        for _ in range(120):
            try:
                chunk = self.prog_io_queue.get_nowait()
                self.prog_io_view.appendPlainText(chunk.rstrip("\n"))
            except queue.Empty:
                break

        for _ in range(200):
            try:
                line = self.gdb_queue.get_nowait()
            except queue.Empty:
                break
            self._process_gdb_line(line)

    def _process_gdb_line(self, line: str) -> None:
        clean = line.replace("(gdb) ", "")
        if "===GUI_GDB_EOF===" in clean:
            self.program_running = False
            self.inferior_busy = False
            self._set_scan_busy(False)
            self.lbl_rip.setText(self.tr.t("gdb_inactive"))
            return

        # Frame JSON strutturati con marker crittografici per sessione (anti marker-spoofing)
        for mk_s, mk_e, mode in (
            (self.mem_scanner.MARKER_START, self.mem_scanner.MARKER_END, "scan"),
            (self.GEF_MARKER_START, self.GEF_MARKER_END, "gef"),
            (self.STRUCT_MARKER_START, self.STRUCT_MARKER_END, "struct"),
            (self.DATA_INSPECT_MARKER_START, self.DATA_INSPECT_MARKER_END, "data"),
            (self.REBUILD_MARKER_START, self.REBUILD_MARKER_END, "rebuild"),
        ):
            if mk_s in clean:
                self._capture_mode = mode
                self._json_buf = []
                return
            if mk_e in clean:
                self._capture_mode = None
                pl = GdbMIParser.parse_json_payload("\n".join(self._json_buf))
                self._json_buf = []
                if pl is not None:
                    self._dispatch_json_payload(mode, pl)
                elif mode == "scan":
                    self._set_scan_busy(False)
                    self.lbl_sc_status.setText("❌ Scan payload non valido")
                return

        if self._capture_mode in ("scan", "gef", "struct", "data", "rebuild"):
            self._json_buf.append(clean)
            return

        # State markers
        for mk, sec in (
            (self.M_RIP, "rip"), (self.M_REGS, "regs"), (self.M_STACK, "stack"),
            (self.M_BPS, "bps"), (self.M_BT, "bt"), (self.M_VMMAP, "vmmap"),
        ):
            if mk in clean:
                if sec == "rip":
                    self._state_buf = {k: [] for k in self._state_buf}
                self._capture_mode = "state"
                self._capture_sec = sec
                return
        if self.M_END in clean:
            self._capture_mode = self._capture_sec = None
            self.inferior_busy = False
            self._render_gdb_state()
            return

        if self._capture_mode == "state" and self._capture_sec:
            self._state_buf[self._capture_sec].append(clean)
            return

        # Watchpoint hit detection
        sc = clean.strip()
        if "watchpoint" in sc.lower() and ":" in sc:
            self._pending_wp_hit = {"var": sc.split(":", 1)[1].strip(), "val": ""}
        elif self._pending_wp_hit and (sc.startswith("New value =") or sc.startswith("Value =")):
            self._pending_wp_hit["val"] = sc.split("=", 1)[1].strip()
            self._var_access_events.append(self._pending_wp_hit)
            wp_item = QTreeWidgetItem(
                self.var_log_tree,
                [str(len(self._var_access_events)), self._pending_wp_hit["var"], self._pending_wp_hit["val"], hex(self.current_rip or 0)],
            )
            self._last_wp_log_item = wp_item
            self._pending_wp_hit = None
            self._request_gdb_state()

        if sc:
            self._log_gdb(sc)

    def _dispatch_json_payload(self, mode: str, pl: Dict[str, Any]) -> None:
        if mode == "scan":
            self._set_scan_busy(False)
            ok, msg, hits = self.mem_scanner.apply_gdb_scan_payload(pl)
            self._render_scan_hits(hits)
            self.lbl_sc_status.setText(f"{'✅' if ok else '❌'} {msg}")
        elif mode == "gef":
            lines = pl.get("lines") or [pl.get("error", "GEF error")]
            title = pl.get("title", "GEF")
            self.gef_output.setPlainText(f"{title}\n" + "\n".join(str(x) for x in lines))
        elif mode == "struct" and pl.get("ok"):
            expected_st = getattr(self, "_pending_struct_name", None)
            got_name = str(pl.get("name", ""))
            if expected_st and got_name == expected_st:
                self._pending_struct_name = None
                st = self.struct_mgr.get(got_name)
                if st:
                    try:
                        self._render_struct_rows(st, bytes.fromhex(pl.get("hex", "")), int(pl.get("addr", 0)))
                    except ValueError:
                        pass
        elif mode == "data" and pl.get("ok") and self._active_data_inspector:
            st_a, dlg = self._active_data_inspector
            if int(pl.get("st_addr", -1)) == st_a:
                try:
                    raw = bytes.fromhex(pl.get("hex", ""))
                except ValueError:
                    return
                ds = self.static_prog.data_symbols_by_addr.get(st_a) if self.static_prog else None
                orig = ds.orig_name if ds else f"DAT_{st_a:x}"
                rep = build_data_inspector_report(
                    raw_bytes=raw,
                    static_addr=st_a,
                    runtime_addr=int(pl.get("rt_addr", st_a)),
                    name=self.project_db.display_data_name(orig, st_a),
                    orig_name=orig,
                    section=ds.section if ds else "(RAM)",
                    kind=ds.kind if ds else "DATA",
                    size=ds.size if ds else 0,
                    is_func_ptr=bool(ds.is_func_ptr) if ds else False,
                    accesses=self.xref_engine.find_global_var_accesses(st_a, 8) if self.xref_engine else [],
                    prog=self.static_prog,
                    project_db=self.project_db,
                    source_label="⚡ RAM LIVE (GDB)",
                    tr=self.tr,
                )
                try:
                    dlg.update_report(rep)
                except RuntimeError:
                    self._active_data_inspector = None
        elif mode == "rebuild" and pl.get("ok") and self.binary_path:
            # Sicurezza: usa ESCLUSIVAMENTE il percorso scelto dall'utente via QFileDialog (mai pl["out_path"]!)
            out_p = getattr(self, "_pending_rebuild_out_path", None)
            self._pending_rebuild_out_path = None
            if not out_p:
                return
            try:
                sec_dumps = [(d["name"], int(d["file_offset"]), bytes.fromhex(d["hex"])) for d in pl.get("dumps", []) if "hex" in d]
            except (ValueError, KeyError, TypeError):
                return
            ok, msg, _ = UnpackerEngine.rebuild_unpacked_binary(self.binary_path, out_p, sec_dumps)
            QMessageBox.information(self, "Unpacker", msg)

    def _render_gdb_state(self) -> None:
        # 0. VMMAP prima di RIP: aggiorna pie_base / runtime_base_delta PRIMA di normalizzare $rip!
        vmmap_lines = self._state_buf["vmmap"]
        if self.addr_mapper and vmmap_lines:
            detected_base = extract_pie_base_from_vmmap(vmmap_lines, self.binary_path or "", self.binary_name or "")
            if detected_base is not None:
                self.addr_mapper.set_pie_base(detected_base)

        # 1. RIP
        for ln in self._state_buf["rip"]:
            m = re.search(r"0x[0-9a-fA-F]+", ln)
            if m:
                rt_rip = int(m.group(0), 16)
                st_rip = rt_rip
                if self.addr_mapper:
                    norm_st, _ = self.addr_mapper.normalize_address(rt_rip)
                    if norm_st is not None:
                        st_rip = norm_st
                self.current_rip = st_rip
                self.lbl_rip.setText(f"▶ $rip = {hex(rt_rip)}")
                self.disasm_view.disasm_model.update_markers(rip_addr=st_rip)
                self.disasm_view.jump_to_address(st_rip, push_history=False)
                last_wp = getattr(self, "_last_wp_log_item", None)
                if last_wp is not None:
                    try:
                        if last_wp.text(3) in ("0x0", ""):
                            last_wp.setText(3, hex(rt_rip))
                    except RuntimeError:
                        pass
                    self._last_wp_log_item = None
                break

        # 2. Registri + EFLAGS
        self.reg_tree.clear()
        self._last_regs.clear()
        for ln in self._state_buf["regs"]:
            parts = ln.split()
            if len(parts) >= 2 and parts[1].startswith("0x"):
                rname, rhex = parts[0], parts[1]
                rinfo = " ".join(parts[2:])
                self._last_regs[rname] = rhex
                if rname == "eflags":
                    try:
                        self._last_eflags = int(rhex, 16)
                        self.flags_bar.update_eflags(self._last_eflags)
                    except ValueError:
                        pass
                QTreeWidgetItem(self.reg_tree, [rname, rhex, rinfo])

        # 3. Stack
        self.stack_text.setPlainText("".join(self._state_buf["stack"]).strip())

        # 4. Breakpoints
        self.bp_tree.clear()
        for ln in self._state_buf["bps"]:
            m = re.match(r"^\s*(\d+)\s+(\S+)\s+\S+\s+(\S+)\s+(0x[0-9a-fA-F]+)?\s*(.*)$", ln)
            if m:
                QTreeWidgetItem(self.bp_tree, [m.group(1), m.group(2), m.group(3), m.group(4) or "", m.group(5).strip()])

        # 5. Backtrace & vmmap
        self.bt_tree.clear()
        for ln in self._state_buf["bt"]:
            m = re.match(r"^#(\d+)\s+(?:(0x[0-9a-fA-F]+)\s+in\s+)?(.+)$", ln.strip())
            if m:
                QTreeWidgetItem(self.bt_tree, [f"#{m.group(1)}", m.group(2) or "", m.group(3)])

        self.vmmap_tree.clear()
        for ln in vmmap_lines:
            parsed = parse_vmmap_line(ln)
            if parsed:
                start_s, end_s, size_s, _off_s, perms, obj = parsed
                QTreeWidgetItem(self.vmmap_tree, [start_s, end_s, size_s, perms, obj])

