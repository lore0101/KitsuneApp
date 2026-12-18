"""Controller Qt6 per Analisi Statica, CFG, Patching, Unpacker, Rete, Hex Editor, Structs e Tool Essenziali."""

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


class AnalysisControllerMixin:
    """Gestisce disassembly, CFG, patching, Data Inspector, ELF/Unpacker, Rete, Hex, Structs e Bookmarks."""

    # =========================================================================
    # DISASSEMBLY AZIONI, CFG, PATCH, XREF, DATA INSPECTOR
    # =========================================================================
    def _on_disasm_double_click(self, row: Dict[str, Any]) -> None:
        tgt = row.get("target_addr")
        if tgt is not None:
            self.disasm_view.jump_to_address(int(tgt))

    def _on_disasm_ctx(self, row: Dict[str, Any], gpos) -> None:
        addr = row.get("static_addr")
        if addr is None:
            return
        t = self.tr.t
        menu = QMenu(self)
        tgt = row.get("target_addr")
        nxt = row.get("next_addr")
        bkind = row.get("branch_kind", "seq")
        if tgt is not None:
            menu.addAction(
                f"↗ {t('ctx_go_true')} (0x{int(tgt):x})",
                lambda a=int(tgt): self.disasm_view.jump_to_address(a),
            )
        if nxt is not None and bkind in ("cond", "call"):
            menu.addAction(
                f"↓ {t('ctx_go_false')} (0x{int(nxt):x})",
                lambda a=int(nxt): self.disasm_view.jump_to_address(a),
            )
        if tgt is not None or (nxt is not None and bkind in ("cond", "call")):
            menu.addSeparator()
        menu.addAction(f"{t('ctx_bp_here')} [F2]", lambda: self._toggle_bp_at(addr))
        if self.gdb.alive:
            menu.addAction(f"▶ {t('ctx_run_here')}", lambda: self._run_until_addr(addr))
        menu.addAction(t("ctx_watchpoint"), lambda: self._open_watchpoint_dialog(f"*{hex(addr)}"))
        menu.addSeparator()
        menu.addAction(t("ctx_rename_any"), self._action_rename_current)
        menu.addAction(t("ctx_comment"), self._action_comment_current)
        menu.addAction("★ Segnalibro [Ctrl+D]", self._action_toggle_bookmark)
        menu.addAction(t("ctx_xrefs"), self._action_xrefs_current)
        menu.addAction(t("ctx_who_touches"), self._action_who_touches_current)
        menu.addSeparator()
        menu.addAction(t("ctx_patch_asm"), self._action_patch_current)
        menu.addAction(t("ctx_nop"), self._action_nop_current)
        menu.addAction(t("ctx_open_cfg"), self._toggle_studio_subview)
        menu.addAction(t("ctx_go_dump"), lambda: self._inspect_hex_addr(addr))
        menu.exec(gpos)

    def _run_until_addr(self, static_addr: int) -> None:
        if not self.gdb.alive:
            return
        rt = self.addr_mapper.static_to_runtime(static_addr)
        self.gdb.send_raw(f"tbreak *0x{rt:x}")
        self.gdb.send_raw("continue")

    def _jump_branch_target(self, addr: Optional[int]) -> None:
        if addr is not None:
            self.disasm_view.jump_to_address(int(addr))

    def _on_cfg_block_clicked(self, start_addr: int) -> None:
        self.studio_subview = "disasm"
        self.studio_stack.setCurrentWidget(self.disasm_view)
        self.disasm_view.jump_to_address(int(start_addr))

    def _on_cfg_line_selected(self, static_addr: int) -> None:
        """Click su una riga del Grafo CFG: sincronizza Disassembly + Ghidra C senza uscire dal grafo."""
        st_int = int(static_addr)
        self._syncing_c_disasm = True
        try:
            self.disasm_view.jump_to_address(st_int, push_history=False)
        finally:
            self._syncing_c_disasm = False
        if hasattr(self, "_sync_ghidra_to_addr"):
            self._sync_ghidra_to_addr(st_int)

    def _refresh_cfg_for_current(self, force: bool = False) -> None:
        row = self.disasm_view.current_row_dict()
        addr = row.get("static_addr") if row else None
        if addr is not None:
            self._refresh_cfg_for_addr(int(addr), force=force)

    def _refresh_cfg_for_addr(self, addr: int, force: bool = False) -> None:
        if not self.static_prog:
            return
        fn = self.static_prog.find_function_containing(addr) or self.static_prog.functions_by_addr.get(addr)
        if not fn:
            return
        if (
            not force
            and getattr(self, "_active_cfg_func_addr", None) == fn.start_addr
            and self.cfg_view.current_cfg is not None
        ):
            if self.cfg_view.current_rip != self.current_rip:
                self.cfg_view.set_cfg(self.cfg_view.current_cfg, self.current_rip, preserve_view=True)
            return
        _gname, gfn = self._find_ghidra_func_for_static(fn) if hasattr(self, "_find_ghidra_func_for_static") else (None, self.c_functions.get(fn.orig_name))
        cfg = CfgBuilder.build_for_function(fn.start_addr, self.static_prog, self.project_db, ghidra_func=gfn)
        self._active_cfg_func_addr = fn.start_addr
        self.cfg_view.set_cfg(cfg, self.current_rip)

    def _action_goto_addr(self) -> None:
        txt, ok = QInputDialog.getText(self, self.tr.t("dlg_goto_title"), self.tr.t("dlg_goto_prompt"))
        if not ok or not txt.strip():
            return
        q = txt.strip()
        if self.static_prog:
            for fn in self.static_prog.sorted_functions:
                if fn.orig_name == q or self.project_db.display_func_name(fn.orig_name, fn.start_addr) == q:
                    self.disasm_view.jump_to_address(fn.start_addr)
                    return
        try:
            a = int(q, 16) if q.startswith("0x") else int(q, 16)
            self.disasm_view.jump_to_address(a)
        except ValueError:
            QMessageBox.warning(self, self.tr.t("dlg_goto_title"), self.tr.t("dlg_invalid_addr"))

    def _action_toggle_bp_current(self) -> None:
        row = self.disasm_view.current_row_dict()
        if row and row.get("static_addr") is not None:
            self._toggle_bp_at(int(row["static_addr"]))

    def _toggle_bp_at(self, st_addr: int) -> None:
        if st_addr in self._bp_addrs:
            self._bp_addrs.discard(st_addr)
            self.project_db.breakpoints_static.discard(st_addr)
            if self.gdb.alive and self.addr_mapper:
                rt = self.addr_mapper.static_to_runtime(st_addr)
                self.gdb.send_raw(f"clear *{hex(rt)}")
        else:
            self._bp_addrs.add(st_addr)
            self.project_db.breakpoints_static.add(st_addr)
            if self.gdb.alive and self.addr_mapper:
                rt = self.addr_mapper.static_to_runtime(st_addr)
                self.gdb.send_raw(f"break *{hex(rt)}")
        self.project_db.save()
        self.disasm_view.disasm_model.update_markers(bp_addrs=self._bp_addrs)
        if self.gdb.alive:
            self._request_gdb_state()

    def _action_rename_current(self) -> None:
        row = self.disasm_view.current_row_dict()
        if not row or not self.static_prog:
            return
        addr = row.get("static_addr")
        if addr is None:
            return
        st_int = int(addr)
        fn = self.static_prog.find_function_containing(st_int) or self.static_prog.functions_by_addr.get(st_int)

        # Rinomina sensibile al contesto su istruzione: variabile stack -> dato globale -> target call/jmp -> funzione
        if row.get("kind") == "insn":
            ins = self.static_prog.insns_by_addr.get(st_int)
            if ins is not None:
                stack_key = self.project_db.canonicalize_stack_expr(ins.code)
                if stack_key and fn is not None:
                    cur_sv = self.project_db.get_stack_var(fn.start_addr, stack_key) or stack_key
                    new_nm, ok = QInputDialog.getText(
                        self,
                        self.tr.t("dlg_ren_sym_title"),
                        self.tr.t("dlg_ren_sym_prompt", name=cur_sv, fn=self.project_db.display_func_name(fn.orig_name, fn.start_addr)),
                        text=cur_sv,
                    )
                    if ok:
                        self.project_db.set_stack_var(fn.start_addr, stack_key, new_nm)
                        self._populate_disasm_static()
                        self.disasm_view.jump_to_address(st_int, push_history=False)
                        if getattr(self, "_active_cfg_func_addr", None) == fn.start_addr:
                            self._refresh_cfg_for_addr(fn.start_addr, force=True)
                    return
                if ins.rip_rel_addr is not None:
                    self._rename_data(int(ins.rip_rel_addr))
                    return
                if ins.target_addr is not None:
                    tgt = int(ins.target_addr)
                    if tgt in self.static_prog.functions_by_addr:
                        self._rename_func(tgt)
                        return
                    if tgt in self.static_prog.data_symbols_by_addr:
                        self._rename_data(tgt)
                        return

        if fn:
            self._rename_func(fn.start_addr)

    def _rename_func(self, fn_addr: int) -> None:
        if not self.static_prog:
            return
        fn = self.static_prog.functions_by_addr.get(fn_addr)
        if not fn:
            return
        cur = self.project_db.display_func_name(fn.orig_name, fn_addr)
        new_nm, ok = QInputDialog.getText(
            self,
            self.tr.t("dlg_ren_func_title"),
            self.tr.t("dlg_ren_func_prompt", name=cur, addr=hex(fn_addr)),
            text=cur,
        )
        if ok:
            cur_row = self.disasm_view.current_row_dict()
            keep_addr = cur_row.get("static_addr") if cur_row else fn_addr
            self.project_db.rename_function(fn.orig_name, new_nm, func_static_addr=fn_addr)
            self._populate_disasm_static()
            if keep_addr is not None:
                self.disasm_view.jump_to_address(int(keep_addr), push_history=False)
            self._render_sidebar_tree()
            self._refresh_globals_and_network()
            if getattr(self, "_active_cfg_func_addr", None) is not None:
                self._refresh_cfg_for_addr(int(self._active_cfg_func_addr), force=True)
            if self._active_c_func_name:
                self._render_active_c_function(self._active_c_func_name)

    def _rename_data(self, st_addr: int) -> None:
        ds = self.static_prog.data_symbols_by_addr.get(st_addr) if self.static_prog else None
        orig = ds.orig_name if ds else f"DAT_{st_addr:x}"
        cur = self.project_db.display_data_name(orig, st_addr)
        new_nm, ok = QInputDialog.getText(
            self,
            self.tr.t("dlg_ren_data_title"),
            self.tr.t("dlg_ren_data_prompt", name=cur, addr=hex(st_addr)),
            text=cur,
        )
        if ok:
            cur_row = self.disasm_view.current_row_dict()
            keep_addr = cur_row.get("static_addr") if cur_row else None
            self.project_db.set_label(st_addr, new_nm)
            self._populate_disasm_static()
            if keep_addr is not None:
                self.disasm_view.jump_to_address(int(keep_addr), push_history=False)
            self._render_sidebar_tree()
            self._refresh_globals_and_network()
            if getattr(self, "_active_cfg_func_addr", None) is not None:
                self._refresh_cfg_for_addr(int(self._active_cfg_func_addr), force=True)
            if self._active_c_func_name:
                self._render_active_c_function(self._active_c_func_name)

    def _action_comment_current(self) -> None:
        row = self.disasm_view.current_row_dict()
        if not row or row.get("static_addr") is None:
            return
        st_addr = int(row["static_addr"])
        cur = self.project_db.comments_by_addr.get(st_addr, "")
        txt, ok = QInputDialog.getText(
            self,
            self.tr.t("dlg_cmt_title", addr=hex(st_addr)),
            self.tr.t("dlg_cmt_prompt", addr=hex(st_addr)),
            text=cur,
        )
        if ok:
            self.project_db.set_comment(st_addr, txt)
            self.disasm_view.disasm_model.update_markers(comments=self.project_db.comments_by_addr)

    def _action_xrefs_current(self) -> None:
        row = self.disasm_view.current_row_dict()
        if not row or row.get("static_addr") is None:
            return
        self._open_xrefs_for_addr(int(row["static_addr"]))

    def _open_xrefs_for_addr(self, addr: int, label: str = "") -> None:
        if not self.xref_engine:
            return
        refs = self.xref_engine.get_xrefs_to(addr) or []
        if not refs:
            QMessageBox.information(self, self.tr.t("dlg_xrefs_none_title"), self.tr.t("dlg_xrefs_none_msg", target=label or hex(addr)))
            return
        xrows = []
        for r in refs:
            fn = self.static_prog.find_function_containing(r.from_addr) if self.static_prog else None
            fn_name = self.project_db.display_func_name(fn.orig_name, fn.start_addr) if fn else "?"
            xrows.append((str(r.kind).upper(), fn_name, f"0x{r.from_addr:x}", r.context or ""))
        dlg = XRefsQtDialog(
            self,
            self.tr,
            target_label=label or f"0x{addr:x}",
            xref_rows=xrows,
            on_jump=lambda a: self.disasm_view.jump_to_address(a),
            on_bp=lambda a: self._toggle_bp_at(a),
            on_nop=lambda a: self._nop_at_addr(a),
        )
        dlg.exec()

    def _action_patch_current(self) -> None:
        row = self.disasm_view.current_row_dict()
        if not row or row.get("kind") != "insn" or row.get("static_addr") is None:
            return
        addr = int(row["static_addr"])
        dlg = PatchAsmQtDialog(self, self.tr, addr, row.get("code", ""), int(row.get("size") or 1))
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.assembled_bytes:
            self._apply_patch_bytes(addr, dlg.assembled_bytes, dlg.new_asm, dlg.persist)

    def _action_nop_current(self) -> None:
        row = self.disasm_view.current_row_dict()
        if not row or row.get("kind") != "insn" or row.get("static_addr") is None:
            return
        self._nop_at_addr(int(row["static_addr"]), int(row.get("size") or 1))

    def _nop_at_addr(self, addr: int, size: Optional[int] = None) -> None:
        if size is None and self.static_prog:
            ins = self.static_prog.insns_by_addr.get(addr)
            size = int(ins.size) if ins else 1
        sz = max(1, int(size or 1))
        self._apply_patch_bytes(addr, [0x90] * sz, "nop", True)

    def _apply_patch_bytes(self, st_addr: int, raw: List[int], label: str, persist: bool) -> None:
        if persist:
            self.project_db.upsert_patch(st_addr, raw, label)
        if self.gdb.alive and self.addr_mapper:
            rt = self.addr_mapper.static_to_runtime(st_addr)
            for i, b in enumerate(raw):
                self.gdb.send_raw(f"set *(unsigned char*){hex(rt + i)} = 0x{b:02x}")
        self._populate_disasm_static()
        self._render_patches_table()

    def open_data_inspector(self, st_addr: int) -> None:
        if not self.addr_mapper or not self.static_prog:
            return
        ds = self.static_prog.data_symbols_by_addr.get(st_addr)
        orig = ds.orig_name if ds else f"DAT_{st_addr:x}"
        disp = self.project_db.display_data_name(orig, st_addr)
        rt_addr = self.addr_mapper.static_to_runtime(st_addr)
        _, raw_bytes, _ = HexInspector.read_effective_bytes(self.addr_mapper, self.project_db, st_addr, 64)
        accesses = self.xref_engine.find_global_var_accesses(st_addr, size_bytes=max(ds.size if ds else 8, 8)) if self.xref_engine else []
        rep = build_data_inspector_report(
            raw_bytes=raw_bytes or b"",
            static_addr=st_addr,
            runtime_addr=rt_addr,
            name=disp,
            orig_name=orig,
            section=ds.section if ds else "",
            kind=ds.kind if ds else "DATA",
            size=ds.size if ds else 0,
            is_func_ptr=bool(ds.is_func_ptr) if ds else False,
            accesses=accesses,
            prog=self.static_prog,
            project_db=self.project_db,
            source_label="OFFLINE (ELF/PE)",
            tr=self.tr,
        )
        dlg = DataInspectorQtDialog(
            self,
            rep,
            self.tr,
            on_jump=lambda a: self.disasm_view.jump_to_address(a),
            on_rename=lambda: self._rename_data(st_addr),
            on_watchpoint=lambda: self._open_watchpoint_dialog(f"*{hex(rt_addr)}"),
            on_hex=lambda: self._inspect_hex_addr(st_addr),
            on_refresh=lambda: self._request_live_data_inspect(st_addr, rt_addr),
        )
        self._active_data_inspector = (st_addr, dlg)
        if self.gdb.alive and not self.inferior_busy:
            self._request_live_data_inspect(st_addr, rt_addr)
        dlg.show()

    def _request_live_data_inspect(self, st_addr: int, rt_addr: int) -> None:
        if not self.gdb.alive or self.inferior_busy:
            return
        py = (
            "import gdb\n"
            f"raw = bytes(gdb.selected_inferior().read_memory({rt_addr}, 64))\n"
            f"_out = {{'ok': True, 'st_addr': {st_addr}, 'rt_addr': {rt_addr}, 'hex': raw.hex()}}\n"
        )
        self.gdb.send_raw(GdbMIParser.build_python_json_command(self.DATA_INSPECT_MARKER_START, self.DATA_INSPECT_MARKER_END, py))

    # =========================================================================
    # INFO ELF + UNPACKER + VARIABILI GLOBALI + RETE + HEX + STRUCTS + SCANNER + GEF + PYTHON
    # =========================================================================
    def _populate_elf_info(self, info: Dict[str, Any]) -> None:
        self.elf_sec_tree.clear()
        for k, v in info.get("security", []) + info.get("overview", []):
            QTreeWidgetItem(self.elf_sec_tree, [str(k), str(v)])
        self.elf_sym_tree.clear()
        for kind, name, det in info.get("ldd_libs", []):
            QTreeWidgetItem(self.elf_sym_tree, [str(kind), str(name), str(det)])
        for kind, name, det in info.get("libs_and_syms", [])[:400]:
            QTreeWidgetItem(self.elf_sym_tree, [str(kind), str(name), str(det)])

    def _refresh_unpacker_report(self) -> None:
        if not self.binary_path:
            return
        rep = UnpackerEngine.analyze_binary(self.binary_path, self.addr_mapper)
        self._last_packer_report = rep
        self.lbl_unp_verdict.setText(rep.verdict)
        self.lbl_unp_hint.setText(rep.hint)
        self.unpack_tree.clear()
        chart_data = []
        for s in rep.sections:
            QTreeWidgetItem(self.unpack_tree, [s.name, s.addr_hex, f"{s.size} B", s.flags or "-", f"{s.entropy:.3f}", s.status])
            chart_data.append((s.name, s.entropy, s.size))
        self.entropy_chart.set_sections(chart_data)

    def _action_unpack_upx(self) -> None:
        if not self.binary_path:
            return
        ok, msg, out_p = UnpackerEngine.unpack_upx(self.binary_path)
        if not ok:
            QMessageBox.warning(self, "UPX", msg)
            return
        if out_p and QMessageBox.question(self, "UPX", f"{msg}\n\nLoad now?") == QMessageBox.StandardButton.Yes:
            self.load_binary_async(out_p)

    def _action_oep_bps(self) -> None:
        if not self.gdb.alive:
            return
        is_pe = bool(self.addr_mapper and self.addr_mapper.binary_format == "pe")
        for c in UnpackerEngine.build_gdb_oep_breakpoints_commands(is_pe=is_pe):
            self.gdb.send_raw(c)
        self._log_gdb("[UNPACKER] OEP breakpoints armed.\n")

    def _action_rebuild_unpacked(self) -> None:
        if not self.binary_path or not self.gdb.alive or self.inferior_busy:
            QMessageBox.information(self, "Unpacker", "Pause GDB after decryption (OEP Break + F9) first.")
            return
        rep = self._last_packer_report or UnpackerEngine.analyze_binary(self.binary_path, self.addr_mapper)
        regs = UnpackerEngine.select_packed_sections(rep, self.addr_mapper)
        if not regs:
            return
        out_p, _ = QFileDialog.getSaveFileName(self, "Export Unpacked", f"{self.binary_path}_unpacked")
        if out_p:
            abs_out = os.path.abspath(out_p)
            self._pending_rebuild_out_path = abs_out
            self.gdb.send_raw(
                UnpackerEngine.build_gdb_rebuild_read_command(
                    regs,
                    abs_out,
                    marker_start=self.REBUILD_MARKER_START,
                    marker_end=self.REBUILD_MARKER_END,
                )
            )

    def _action_add_libs(self) -> None:
        fps, _ = QFileDialog.getOpenFileNames(self, self.tr.t("btn_add_libs"))
        if fps:
            self.custom_lib_dirs = build_lib_search_dirs(fps)
            if self.binary_path:
                self.load_binary_async(self.binary_path)

    def _refresh_globals_and_network(self) -> None:
        if not self.static_prog:
            return
        self._ng_globals_cache = NetworkGlobalsAnalyzer.analyze_globals(self.static_prog, self.xref_engine, self.project_db)
        self._ng_net_report = NetworkGlobalsAnalyzer.analyze_network(self.static_prog, self.xref_engine, self.project_db)
        self._render_globals_table()
        self._render_network_table()

    def _render_globals_table(self) -> None:
        self.glob_tree.clear()
        flt = self.glob_filter_ed.text().strip().lower()
        n = 0
        for g in self._ng_globals_cache:
            if flt and flt not in g.name.lower() and flt not in g.funcs_display.lower():
                continue
            it = QTreeWidgetItem(self.glob_tree, [g.name, g.addr_hex, g.section, g.ops_badge, str(g.total_refs), g.funcs_display])
            it.setData(0, Qt.ItemDataRole.UserRole, g.addr)
            n += 1
        self.lbl_glob_status.setText(self.tr.t("ng_glob_status", n=n))

    def _render_network_table(self) -> None:
        self.net_tree.clear()
        rep = self._ng_net_report
        if rep is None:
            self.lbl_net_status.setText(self.tr.t("ng_net_idle"))
            return
        if not rep.findings:
            self.lbl_net_status.setText(self.tr.t("ng_net_none"))
            return
        for idx, f in enumerate(rep.findings):
            cat_lbl = self.tr.t(f"ng_cat_{f.category}", default=f.category)
            it = QTreeWidgetItem(self.net_tree, [cat_lbl, f.source, f.indicator, f.addr_hex, f.funcs_display, f.detail])
            it.setData(0, Qt.ItemDataRole.UserRole, idx)
        cats_s = ", ".join(self.tr.t(f"ng_cat_{c}", default=c) for c in sorted(rep.categories_found))
        t_s = ", ".join(rep.targets[:3]) if rep.targets else "—"
        self.lbl_net_status.setText(self.tr.t("ng_net_summary", n=len(rep.findings), cats=cats_s, t=t_s))

    def _on_glob_double_click(self, item: QTreeWidgetItem, _col: int) -> None:
        addr = item.data(0, Qt.ItemDataRole.UserRole)
        if addr is not None:
            self.open_data_inspector(int(addr))

    def _on_net_double_click(self, item: QTreeWidgetItem, _col: int) -> None:
        idx = item.data(0, Qt.ItemDataRole.UserRole)
        if idx is None or not self._ng_net_report:
            return
        f = self._ng_net_report.findings[int(idx)]
        tgt = f.functions[0][1] if f.functions else f.addr
        if tgt is not None:
            self.disasm_view.jump_to_address(int(tgt))

    def _action_net_breakpoints(self) -> None:
        if not self.gdb.alive:
            QMessageBox.information(self, self.tr.t("subtab_network"), self.tr.t("ng_bp_need_gdb"))
            return
        is_pe = bool(self.addr_mapper and self.addr_mapper.binary_format == "pe")
        for c in NetworkGlobalsAnalyzer.build_gdb_net_breakpoints_commands(is_pe=is_pe):
            self.gdb.send_raw(c)
        self.lbl_net_status.setText(self.tr.t("ng_bp_placed"))

    def _render_strings_table(self) -> None:
        self.str_tree.clear()
        if not self.static_prog:
            return
        flt = self.str_filter_ed.text().strip().lower()
        for s in self.static_prog.strings_list[:1500]:
            if flt and flt not in s.value.lower():
                continue
            xr = len(self.xref_engine.get_xrefs_to(s.vaddr)) if (self.xref_engine and s.vaddr is not None) else 0
            it = QTreeWidgetItem(self.str_tree, [s.addr_hex, s.section, str(xr), s.value[:120]])
            it.setData(0, Qt.ItemDataRole.UserRole, s.vaddr)

    def _on_str_double_click(self, item: QTreeWidgetItem, _col: int) -> None:
        vaddr = item.data(0, Qt.ItemDataRole.UserRole)
        if vaddr is not None:
            self._inspect_hex_addr(int(vaddr))

    def _render_imports_table(self) -> None:
        self.imp_tree.clear()
        if not self.static_prog:
            return
        flt = self.imp_filter_ed.text().strip().lower()
        for imp in self.static_prog.imports_by_got.values():
            if flt and flt not in imp.name.lower():
                continue
            xr = len(self.xref_engine.get_xrefs_to(imp.plt_addr or imp.got_addr or 0)) if self.xref_engine else 0
            it = QTreeWidgetItem(self.imp_tree, [imp.name, hex(imp.plt_addr) if imp.plt_addr else "—", hex(imp.got_addr) if imp.got_addr else "—", str(xr)])
            it.setData(0, Qt.ItemDataRole.UserRole, imp.plt_addr or imp.got_addr)

    def _on_imp_double_click(self, item: QTreeWidgetItem, _col: int) -> None:
        a = item.data(0, Qt.ItemDataRole.UserRole)
        if a:
            self.disasm_view.jump_to_address(int(a))

    def _render_patches_table(self) -> None:
        self.patch_tree.clear()
        for idx, p in enumerate(self.project_db.patches):
            it = QTreeWidgetItem(
                self.patch_tree,
                ["✅ ON" if p.enabled else "⏸ OFF", hex(p.static_addr), p.label, f"{p.orig_hex} → {p.patch_hex}"],
            )
            it.setData(0, Qt.ItemDataRole.UserRole, idx)

    def _write_bytes_to_gdb_ram(self, st_addr: int, raw: bytes) -> None:
        if self.gdb.alive and self.addr_mapper and raw:
            rt = self.addr_mapper.static_to_runtime(st_addr)
            for i, b in enumerate(raw):
                self.gdb.send_raw(f"set *(unsigned char*){hex(rt + i)} = 0x{b:02x}")

    def _on_patch_ctx_menu(self, pos) -> None:
        it = self.patch_tree.itemAt(pos)
        if not it:
            return
        self.patch_tree.setCurrentItem(it)
        idx = it.data(0, Qt.ItemDataRole.UserRole)
        if idx is None or not (0 <= int(idx) < len(self.project_db.patches)):
            return
        p = self.project_db.patches[int(idx)]
        t = self.tr.t
        menu = QMenu(self)
        menu.addAction(t("btn_save_toggle"), self._action_toggle_selected_patch)
        menu.addAction(f"↗ {t('btn_goto')} ({hex(p.static_addr)})", lambda: self.disasm_view.jump_to_address(p.static_addr))
        menu.addAction(t("btn_save_del"), self._action_delete_selected_patch)
        menu.exec(self.patch_tree.viewport().mapToGlobal(pos))

    def _action_toggle_selected_patch(self) -> None:
        it = self.patch_tree.currentItem()
        if not it:
            return
        idx = it.data(0, Qt.ItemDataRole.UserRole)
        if idx is None or not (0 <= int(idx) < len(self.project_db.patches)):
            return
        p = self.project_db.patches[int(idx)]
        new_state = not p.enabled
        self.project_db.set_patch_enabled(int(idx), new_state)
        self._write_bytes_to_gdb_ram(p.static_addr, p.patch_bytes if new_state else p.orig_bytes)
        cur_addr = p.static_addr
        self._populate_disasm_static()
        self.disasm_view.jump_to_address(cur_addr, push_history=False)
        self._render_patches_table()

    def _action_delete_selected_patch(self) -> None:
        it = self.patch_tree.currentItem()
        if not it:
            return
        idx = it.data(0, Qt.ItemDataRole.UserRole)
        if idx is None:
            return
        removed = self.project_db.remove_patches_by_indices([int(idx)])
        for p in removed:
            self._write_bytes_to_gdb_ram(p.static_addr, p.orig_bytes)
        self._populate_disasm_static()
        self._render_patches_table()

    def _action_export_patched(self) -> None:
        if not self.binary_path:
            return
        out_p, _ = QFileDialog.getSaveFileName(self, self.tr.t("btn_save_export"), f"{self.binary_path}_patched")
        if out_p:
            applied, warns = StaticAnalyzer.export_patched_elf(self.binary_path, out_p, self.project_db.patches)
            QMessageBox.information(self, "Export", f"Applied {applied} patches.\n" + "\n".join(warns))

    def _action_reset_patches(self) -> None:
        removed = self.project_db.clear_all_patches()
        for p in removed:
            self._write_bytes_to_gdb_ram(p.static_addr, p.orig_bytes)
        self._populate_disasm_static()
        self._render_patches_table()

    def _inspect_hex_from_bar(self) -> None:
        txt = self.hex_addr_ed.text().strip()
        if not txt:
            return
        try:
            a = int(txt, 16)
            self._inspect_hex_addr(a)
        except ValueError:
            if self.gdb.alive:
                safe_txt = re.sub(r"[\r\n;\x00]", "", txt).strip()
                if safe_txt:
                    self.gdb.send_raw(f"x/64xb {safe_txt}")

    def _find_next_mapped_addr(self, target_addr: int, direction: int) -> Optional[int]:
        """Trova la prossima (direction > 0) o precedente (direction < 0) regione mappata valida nel binario."""
        if not self.addr_mapper:
            return None
        ranges: List[tuple[int, int]] = []
        for sec in getattr(self.addr_mapper, "sections", []) or []:
            if getattr(sec, "size", 0) > 0 and getattr(sec, "vaddr", 0) > 0 and getattr(sec, "file_offset", -1) >= 0:
                ranges.append((int(sec.vaddr), int(sec.vaddr + sec.size)))
        for seg in getattr(self.addr_mapper, "segments", []) or []:
            fsz = getattr(seg, "filesz", 0)
            if fsz > 0 and getattr(seg, "vaddr", 0) > 0:
                ranges.append((int(seg.vaddr), int(seg.vaddr + fsz)))
        if not ranges:
            return None
        ranges.sort(key=lambda r: r[0])
        if direction >= 0:
            for s, e in ranges:
                if s <= target_addr < e:
                    return target_addr
                if s > target_addr:
                    return s
            return None
        # Indietro: cerca l'ultima regione che inizia prima di target_addr
        best: Optional[int] = None
        for s, e in ranges:
            if s <= target_addr < e:
                return target_addr
            if e <= target_addr:
                best = max(s, e - 256)
        return best

    def _step_hex_page(self, delta: int) -> None:
        nxt = max(0, (self._hex_cur_addr or 0) + delta)
        if self.addr_mapper and getattr(self, "chk_hex_skip_unmapped", None) and self.chk_hex_skip_unmapped.isChecked():
            _, probe, _ = HexInspector.read_effective_bytes(self.addr_mapper, self.project_db, nxt, 16)
            if not probe:
                found = self._find_next_mapped_addr(nxt, 1 if delta >= 0 else -1)
                if found is not None:
                    nxt = found
                    self.lbl_status.setText(f"⏭ Saltata area unmapped → {hex(nxt)}")
        self._inspect_hex_addr(nxt)

    def _on_hex_table_ctx_menu(self, addr: int, sel_txt: str, fmt_hint: str, gpos) -> None:
        t = self.tr.t
        menu = QMenu(self)
        lbl_ov = f"✏ Sovrascrivi ({hex(addr)})" + (f" [{sel_txt[:18]}]" if sel_txt else "")
        menu.addAction(lbl_ov, lambda: self._action_hex_write_bytes(init_addr=hex(addr), init_val=sel_txt, init_fmt=fmt_hint))
        menu.addAction(f"{t('ctx_data_details')} ({hex(addr)})", lambda: self.open_data_inspector(addr))
        menu.addAction(f"{t('ctx_wp_add')} ({hex(addr)})", lambda: self._open_watchpoint_dialog(f"*{hex(self.addr_mapper.static_to_runtime(addr) if self.addr_mapper else addr)}"))
        menu.addAction(f"{t('ctx_dump_highlight')} ({hex(addr)})", lambda: self.disasm_view.jump_to_address(addr))
        menu.exec(gpos)

    def _action_hex_search(self) -> None:
        q = self.hex_search_ed.text().strip()
        if not q or not self.addr_mapper:
            return
        mode = self.hex_search_mode.currentData() or "hex"
        try:
            hits = HexInspector.search_bytes(self.addr_mapper, self.project_db, q, mode=mode, max_hits=30)
        except ValueError:
            if mode == "hex":
                # Fallback intelligente ad ASCII se l'utente digita una parola (es. "flag") con il filtro su Hex AOB
                mode = "ascii"
                self.hex_search_mode.setCurrentIndex(1)
                hits = HexInspector.search_bytes(self.addr_mapper, self.project_db, q, mode="ascii", max_hits=30)
            else:
                self.lbl_status.setText(self.tr.t("sc_err_val"))
                return
        if not hits:
            self.lbl_status.setText(self.tr.t("msg_no_match", term=q))
            return
        if len(hits) == 1:
            self._inspect_hex_addr(hits[0][0])
            return
        lines = [f"0x{a:x}  [{sec}]  {prev}" for a, sec, prev in hits]
        choice, ok = QInputDialog.getItem(self, f"Hex Search ({len(hits)})", q, lines, 0, False)
        if ok and choice:
            self._inspect_hex_addr(int(choice.split()[0], 16))

    def _action_hex_write_bytes(self, init_addr: str = "", init_val: str = "", init_fmt: str = "hex") -> None:
        init_a = init_addr or self.hex_addr_ed.text().strip() or (hex(self._hex_cur_addr) if self._hex_cur_addr else "")
        dlg = MemoryWriteQtDialog(self, self.tr, initial_addr=init_a)
        if init_fmt == "ascii":
            dlg.fmt_cb.setCurrentIndex(1)
        if init_val:
            dlg.val_ed.setText(init_val)
            dlg.val_ed.selectAll()
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.result_data:
            d = dlg.result_data
            self._apply_patch_bytes(d["addr"], d["bytes"], d["label"], d["persist"])
            self._inspect_hex_addr(d["addr"])

    def _inspect_hex_addr(self, addr: int) -> None:
        self.right_tabs.setCurrentWidget(self.tab_hex)
        self._hex_cur_addr = max(0, int(addr))
        self.hex_addr_ed.setText(hex(self._hex_cur_addr))
        if not self.addr_mapper:
            return
        base, data, _ = HexInspector.read_effective_bytes(self.addr_mapper, self.project_db, self._hex_cur_addr, self._hex_page_size)
        self.lbl_hex_src.setText(f"{self.tr.t('hex_src_offline')} ({len(data or b'')} B)")
        self.hex_view.set_data(base, data or b"")

    # --- Structs ---
    def _reload_struct_combo(self) -> None:
        self.struct_cb.clear()
        for st in self.struct_mgr.list_structs():
            self.struct_cb.addItem(st.name)

    def _struct_new(self) -> None:
        dlg = StructEditorQtDialog(self, self.tr, None)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.result_struct:
            self.struct_mgr.save_struct(dlg.result_struct)
            self._reload_struct_combo()

    def _struct_edit(self) -> None:
        st = self.struct_mgr.get(self.struct_cb.currentText())
        if not st:
            return
        old_name = st.name
        dlg = StructEditorQtDialog(self, self.tr, st)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.result_struct:
            if dlg.result_struct.name != old_name:
                self.struct_mgr.delete_struct(old_name)
            self.struct_mgr.save_struct(dlg.result_struct)
            self._reload_struct_combo()

    def _struct_delete(self) -> None:
        nm = self.struct_cb.currentText()
        if nm:
            self.struct_mgr.delete_struct(nm)
            self._reload_struct_combo()

    def _inspect_struct(self) -> None:
        st = self.struct_mgr.get(self.struct_cb.currentText())
        expr = self.struct_addr_ed.text().strip()
        if not st or not expr:
            return
        if self.gdb.alive and not self.inferior_busy:
            read_sz = max(1, min(int(st.total_size), getattr(self.struct_mgr, "MAX_STRUCT_SIZE", 65536)))
            self._pending_struct_name = st.name
            py = (
                "import gdb\n"
                f"a = int(gdb.parse_and_eval({expr!r})) & 0xFFFFFFFFFFFFFFFF\n"
                f"raw = bytes(gdb.selected_inferior().read_memory(a, {read_sz}))\n"
                f"_out = {{'ok': True, 'name': {st.name!r}, 'addr': a, 'hex': raw.hex()}}\n"
            )
            self.gdb.send_raw(GdbMIParser.build_python_json_command(self.STRUCT_MARKER_START, self.STRUCT_MARKER_END, py))
            return
        if self.addr_mapper:
            try:
                a = int(expr, 16)
                _, raw, _ = HexInspector.read_effective_bytes(self.addr_mapper, self.project_db, a, st.total_size)
                self._render_struct_rows(st, raw or b"", a)
            except ValueError:
                pass

    def _render_struct_rows(self, st, raw: bytes, base_addr: int) -> None:
        self.struct_tree.clear()
        for row in self.struct_mgr.decode_struct(st, raw, base_addr):
            QTreeWidgetItem(self.struct_tree, [f"+0x{row['offset']:02x}", hex(row["addr"]), row["name"], row["ftype"], row["value"], row["raw_hex"]])

    # --- RAM Scanner ---

    def _action_reset_all_variables(self) -> None:
        """Azzera tutte le rinomine di variabili, etichette e funzioni ripristinando i nomi originali."""
        self._c_var_renames.clear()
        self.project_db.func_names_by_addr.clear()
        self.project_db.func_renames.clear()
        self.project_db.labels_by_addr.clear()
        self.project_db.stack_vars.clear()
        self.project_db.var_renames.clear()
        self.project_db.asm_aliases.clear()
        self.project_db._rebuild_func_regex()
        self.project_db.save()
        self._populate_disasm_static()
        self._render_sidebar_tree()
        self._render_bookmarks_panel()
        self._refresh_globals_and_network()
        if self._active_c_func_name:
            self._render_active_c_function(self._active_c_func_name)
        self.lbl_status.setText("↺ Tutte le variabili e rinomine ripristinate ai nomi originali.")

    def _action_who_touches_current(self) -> None:
        row = self.disasm_view.current_row_dict()
        if row and self.static_prog and row.get("static_addr") is not None:
            ins = self.static_prog.insns_by_addr.get(int(row["static_addr"]))
            if ins is not None:
                cand = getattr(ins, "rip_rel_addr", None)
                if cand is None and getattr(ins, "target_addr", None) in self.static_prog.data_symbols_by_addr:
                    cand = ins.target_addr
                if cand is not None:
                    self.open_who_touches_for_addr(int(cand))
                    return
        ask, ok = QInputDialog.getText(self, self.tr.t("dlg_who_title"), self.tr.t("dlg_who_prompt"))
        if ok and ask.strip():
            try:
                self.open_who_touches_for_addr(int(ask.strip(), 16))
            except ValueError:
                pass

    def open_who_touches_for_addr(self, st_addr: int) -> None:
        if not self.static_prog or not self.xref_engine:
            return
        ds = self.static_prog.data_symbols_by_addr.get(st_addr)
        disp = self.project_db.display_data_name(ds.orig_name if ds else f"DAT_{st_addr:x}", st_addr)
        rt_addr = self.addr_mapper.static_to_runtime(st_addr) if self.addr_mapper else st_addr
        accesses = self.xref_engine.find_global_var_accesses(st_addr, size_bytes=max(ds.size if ds else 8, 8))
        rows = []
        for rec in accesses:
            fn_obj = self.static_prog.functions_by_addr.get(rec.func_addr) if rec.func_addr is not None else None
            fn_nm = self.project_db.display_func_name(fn_obj.orig_name, fn_obj.start_addr) if fn_obj else "?"
            ins = self.static_prog.insns_by_addr.get(rec.insn_addr)
            rows.append((rec.access_kind, rec.badge, fn_nm, hex(rec.insn_addr), ins.code if ins else "", rec.detail))

        def _arm_wp(mode: str):
            if self.gdb.alive:
                self.gdb.send_raw(f"{mode} *(int*){hex(rt_addr)}")
                self._request_gdb_state()
                self.right_tabs.setCurrentWidget(self.tab_var_watch)

        dlg = VariableAccessQtDialog(
            self,
            self.tr,
            title_label=f"{disp} ({hex(st_addr)})",
            access_rows=rows,
            on_jump=lambda a: self.disasm_view.jump_to_address(a),
            on_bp=lambda a: self._toggle_bp_at(a),
            on_nop=lambda a: self._apply_patch_bytes(a, [0x90] * max(1, self.static_prog.insns_by_addr[a].size if a in self.static_prog.insns_by_addr else 1), "nop", True),
            on_watch_all=lambda: _arm_wp("awatch"),
            on_watch_write=lambda: _arm_wp("watch"),
        )
        dlg.show()

    # --- Watchpoint & Snapshot & Settings ---

    # =========================================================================
    # FUNZIONI ESSENZIALI: RICERCA GLOBALE, SEGNALIBRI, CALCOLATRICE, UNDO/REDO, .KITSUNE
    # =========================================================================
    def _action_global_search(self) -> None:
        entries: List[Tuple[str, str, int, str]] = []
        if self.static_prog:
            for fn in self.static_prog.sorted_functions:
                disp = self.project_db.display_func_name(fn.orig_name, fn.start_addr)
                entries.append(("Funzione", disp, fn.start_addr, f"{fn.section} | {len(fn.insn_addrs)} insn"))
            for s in getattr(self.static_prog, "strings_list", []):
                if s.vaddr is not None:
                    entries.append(("Stringa", s.section, int(s.vaddr), str(s.value)[:90]))
            for imp in self.static_prog.imports_by_got.values():
                a = imp.plt_addr or imp.got_addr or 0
                plt_s = f"0x{imp.plt_addr:x}" if imp.plt_addr else "—"
                got_s = f"0x{imp.got_addr:x}" if imp.got_addr else "—"
                entries.append(("Import", imp.name, int(a), f"PLT={plt_s} GOT={got_s}"))
            for d in getattr(self.static_prog, "data_symbols_by_addr", {}).values():
                lbl = self.project_db.labels_by_addr.get(d.addr) or getattr(d, "orig_name", "") or f"DAT_{d.addr:x}"
                entries.append(("Dato", lbl, int(d.addr), f"{d.section} ({d.size}B)"))
            for ins in self.static_prog.insns_by_addr.values():
                entries.append(("ASM", ins.mnemonic, ins.addr, ins.code))
        for addr, cmt in self.project_db.comments_by_addr.items():
            entries.append(("Commento", f"0x{addr:x}", addr, cmt))
        for addr, note in self.project_db.bookmarks.items():
            entries.append(("Bookmark", f"★ 0x{addr:x}", addr, note))

        dlg = GlobalSearchQtDialog(
            self,
            self.tr,
            entries=entries,
            on_jump_disasm=lambda a: self.disasm_view.jump_to_address(a),
            on_jump_hex=lambda a: self._inspect_hex_addr(a),
        )
        dlg.exec()

    def _action_toggle_bookmark(self) -> None:
        row = self.disasm_view.current_row_dict()
        if not row or row.get("static_addr") is None:
            self._action_open_bookmarks()
            return
        addr = int(row["static_addr"])
        existing = self.project_db.get_bookmark(addr)
        note, ok = QInputDialog.getText(
            self,
            "★ Segnalibro",
            f"Nota segnalibro @ 0x{addr:x} (lascia vuoto per rimuovere):",
            text=existing or row.get("code", ""),
        )
        if not ok:
            return
        if note.strip():
            self.project_db.set_bookmark(addr, note.strip())
            self.lbl_status.setText(f"★ Segnalibro salvato @ 0x{addr:x}")
        else:
            self.project_db.remove_bookmark(addr)
            self.lbl_status.setText(f"Segnalibro rimosso @ 0x{addr:x}")
        self.disasm_view.disasm_model.update_markers(bookmark_addrs=set(self.project_db.bookmarks.keys()))
        self._render_bookmarks_panel()

    def _render_bookmarks_panel(self) -> None:
        if not hasattr(self, "bm_tree"):
            return
        self.bm_tree.clear()
        flt = self.func_filter_ed.text().strip().lower() if hasattr(self, "func_filter_ed") else ""
        total = len(self.project_db.bookmarks)
        for addr, note in sorted(self.project_db.bookmarks.items()):
            ah = f"0x{addr:x}"
            if flt and flt not in ah.lower() and flt not in note.lower():
                continue
            it = QTreeWidgetItem(self.bm_tree, [ah, note])
            it.setData(0, Qt.ItemDataRole.UserRole, addr)
        idx = self.side_tabs.indexOf(self.tab_bookmarks_side)
        if idx >= 0:
            self.side_tabs.setTabText(idx, f"★ Segnalibri ({total})" if total else "★ Segnalibri")

    def _on_bm_panel_jump(self, item: QTreeWidgetItem, _col: int) -> None:
        addr = item.data(0, Qt.ItemDataRole.UserRole)
        if addr is not None:
            self.disasm_view.jump_to_address(int(addr))

    def _bm_panel_edit(self) -> None:
        it = self.bm_tree.currentItem()
        if not it:
            return
        addr = int(it.data(0, Qt.ItemDataRole.UserRole))
        note, ok = QInputDialog.getText(self, "Modifica Segnalibro", f"Nota per 0x{addr:x}:", text=it.text(1))
        if ok:
            if note.strip():
                self.project_db.set_bookmark(addr, note.strip())
            else:
                self.project_db.remove_bookmark(addr)
            self.disasm_view.disasm_model.update_markers(bookmark_addrs=set(self.project_db.bookmarks.keys()))
            self._render_bookmarks_panel()

    def _bm_panel_delete(self) -> None:
        it = self.bm_tree.currentItem()
        if not it:
            return
        addr = int(it.data(0, Qt.ItemDataRole.UserRole))
        self.project_db.remove_bookmark(addr)
        self.disasm_view.disasm_model.update_markers(bookmark_addrs=set(self.project_db.bookmarks.keys()))
        self._render_bookmarks_panel()

    def _on_bm_panel_ctx(self, pos) -> None:
        it = self.bm_tree.itemAt(pos)
        if not it:
            return
        self.bm_tree.setCurrentItem(it)
        addr = int(it.data(0, Qt.ItemDataRole.UserRole))
        menu = QMenu(self)
        menu.addAction(f"↗ Vai a 0x{addr:x}", lambda: self.disasm_view.jump_to_address(addr))
        menu.addAction("🔎 Vai in Hex Dump", lambda: self._inspect_hex_addr(addr))
        menu.addAction("✏ Modifica nota", self._bm_panel_edit)
        menu.addAction("🗑 Elimina segnalibro", self._bm_panel_delete)
        menu.exec(self.bm_tree.viewport().mapToGlobal(pos))

    def _action_open_bookmarks(self) -> None:
        row = self.disasm_view.current_row_dict()
        cur_addr = int(row["static_addr"]) if (row and row.get("static_addr") is not None) else None
        def _sync_bm():
            self.disasm_view.disasm_model.update_markers(bookmark_addrs=set(self.project_db.bookmarks.keys()))
            self._render_bookmarks_panel()
        dlg = BookmarksQtDialog(
            self,
            self.tr,
            self.project_db,
            current_addr=cur_addr,
            on_jump=lambda a: self.disasm_view.jump_to_address(a),
            on_changed=_sync_bm,
        )
        dlg.exec()

    def _action_open_eval_calc(self) -> None:
        def _gdb_eval(expr: str) -> None:
            if self.gdb.alive:
                safe_expr = re.sub(r"[\r\n;\x00]", "", expr).strip()
                if safe_expr:
                    self.gdb.send_raw(f"print /x {safe_expr}")
                    self.bottom_tabs.setCurrentWidget(self.tab_gdb)
            else:
                self.lbl_status.setText("GDB non attivo: valutazione locale completata.")

        dlg = EvalCalcQtDialog(
            self,
            self.tr,
            regs=dict(self._last_regs),
            on_gdb_eval=_gdb_eval if self.gdb.alive else None,
        )
        dlg.exec()

    def _sync_patch_diff_to_gdb_ram(self, before_patches: List[Any], after_patches: List[Any]) -> None:
        """Sincronizza nella RAM live di GDB le differenze tra lo stato patch prima e dopo Undo/Redo."""
        if not (self.gdb.alive and self.addr_mapper):
            return
        before_map = {p.static_addr: p for p in before_patches}
        after_map = {p.static_addr: p for p in after_patches}
        for addr in set(before_map.keys()) | set(after_map.keys()):
            old_p = before_map.get(addr)
            new_p = after_map.get(addr)
            if new_p is None:
                if old_p and old_p.enabled and old_p.orig_bytes:
                    self._write_bytes_to_gdb_ram(addr, old_p.orig_bytes)
            elif not new_p.enabled:
                if (old_p is None or old_p.enabled) and new_p.orig_bytes:
                    self._write_bytes_to_gdb_ram(addr, new_p.orig_bytes)
            else:
                if old_p is None or not old_p.enabled or old_p.patch_hex != new_p.patch_hex:
                    self._write_bytes_to_gdb_ram(addr, new_p.patch_bytes)

    def _action_patch_undo(self) -> None:
        before = list(self.project_db.patches)
        if not self.project_db.undo_patch():
            self.lbl_status.setText("Nessuna patch da annullare (Undo vuoto).")
            return
        self._sync_patch_diff_to_gdb_ram(before, list(self.project_db.patches))
        self._populate_disasm_static()
        self._render_patches_table()
        self.lbl_status.setText("↶ Undo patch applicato.")

    def _action_patch_redo(self) -> None:
        before = list(self.project_db.patches)
        if not self.project_db.redo_patch():
            self.lbl_status.setText("Nessuna patch da ripristinare (Redo vuoto).")
            return
        self._sync_patch_diff_to_gdb_ram(before, list(self.project_db.patches))
        self._populate_disasm_static()
        self._render_patches_table()
        self.lbl_status.setText("↷ Redo patch applicato.")

    def _action_export_project(self) -> None:
        default_name = f"{self.binary_name or 'project'}.kitsune"
        fp, _ = QFileDialog.getSaveFileName(self, "Esporta Progetto Kitsune", default_name, "Kitsune Project (*.kitsune);;JSON (*.json)")
        if not fp:
            return
        structs_dump = [s.to_dict() for s in self.struct_mgr.structs.values()] if hasattr(self.struct_mgr, "structs") else []
        out_p = self.project_db.export_project_bundle(fp, extra_structs=structs_dump)
        self.lbl_status.setText(f"📦 Progetto esportato: {out_p.name}")

    def _action_import_project(self) -> None:
        fp, _ = QFileDialog.getOpenFileName(self, "Importa Progetto Kitsune", "", "Kitsune Project (*.kitsune *.json);;All Files (*)")
        if not fp:
            return
        try:
            data = self.project_db.import_project_bundle(fp)
            for s_dict in data.get("structs", []):
                try:
                    from static_engine.cpp_struct_engine import StructDef
                    sd = StructDef.from_dict(s_dict)
                    self.struct_mgr.upsert_struct(sd)
                except Exception:
                    pass
            self._populate_disasm_static()
            self._render_sidebar_tree()
            self._render_bookmarks_panel()
            self._render_patches_table()
            self._reload_struct_combo()
            self.lbl_status.setText(
                f"📥 Progetto importato: {len(self.project_db.patches)} patch, "
                f"{len(self.project_db.comments_by_addr)} commenti, {len(self.project_db.bookmarks)} segnalibri."
            )
        except Exception as exc:
            QMessageBox.critical(self, "Errore Importazione", str(exc))

    def _action_open_settings(self) -> None:
        dlg = SettingsQtDialog(self, self.config, self.tr)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.theme_name = self.config.get("theme", "dark")
            self.font_size = int(self.config.get("font_size", 10))
            self.tr.set_language(self.config.get("language", "it"))
            self.apply_theme_live()
            self.apply_language_live()

