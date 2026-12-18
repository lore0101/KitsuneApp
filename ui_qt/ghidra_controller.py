"""Controller Qt6 per Ghidra Headless, Profili Decompilatore e Sync bidirezionale Disassembly <-> Codice C."""

from __future__ import annotations

import html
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


class GhidraControllerMixin:
    """Gestisce profili Ghidra, decompilazione asincrona, rendering C e sync cursore bidirezionale."""

    def _open_ghidra_profiles_dialog(self) -> None:
        cur_pid = self.ghidra_prof_cb.currentData() or "clean_ctf"
        dlg = GhidraProfilesQtDialog(self, self.tr, self.ghidra_profiles, active_profile_id=cur_pid)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.selected_profile:
            self.ghidra_prof_cb.clear()
            sel_i = 0
            for i, pr in enumerate(self.ghidra_profiles.list_profiles()):
                self.ghidra_prof_cb.addItem(pr.name, pr.profile_id)
                if pr.profile_id == dlg.selected_profile.profile_id:
                    sel_i = i
            self.ghidra_prof_cb.setCurrentIndex(sel_i)
            self.config.set("ghidra_profile", dlg.selected_profile.profile_id)
            if dlg.decompile_now and self.binary_path:
                self._start_ghidra_decompile(force_refresh=True)

    def _start_ghidra_decompile(self, force_refresh: bool = False) -> None:
        if not self.binary_path:
            return
        headless = self.config.get("ghidra_path") or GhidraDecompiler.find_analyze_headless()
        if not headless:
            QMessageBox.warning(self, "Ghidra", get_error_info("GHIDRA_NOT_FOUND", lang=self.tr.lang).recovery_hint)
            return
        prof = self.ghidra_profiles.get(self.ghidra_prof_cb.currentData() or "clean_ctf")
        bin_path = self.binary_path
        is_pie = bool(self.addr_mapper and self.addr_mapper.is_pie)
        timeout_sec = int(self.config.get("ghidra_timeout", 180))
        cache_dir = self.config.conf_dir
        gen = getattr(self, "_ghidra_gen", 0) + 1
        self._ghidra_gen = gen
        self.btn_decompile.setEnabled(False)
        self.lbl_status.setText("⏳ Ghidra Headless...")

        def _w():
            ok, data_or_err = GhidraDecompiler.decompile_binary(
                bin_path,
                headless,
                is_pie=is_pie,
                cache_dir=cache_dir,
                timeout=timeout_sec,
                force_refresh=force_refresh,
                profile=prof,
            )
            if ok:
                self.ghidraFinished.emit(gen, bin_path, data_or_err, None)
            else:
                self.ghidraFinished.emit(gen, bin_path, None, str(data_or_err))

        threading.Thread(target=_w, daemon=True, name="Qt-Ghidra").start()

    def _on_ghidra_finished(self, gen: int, bin_path: str, data: Any, err: Optional[str]) -> None:
        # Scarta risultati obsoleti se nel frattempo l'utente ha cambiato binario o rilanciato Ghidra
        if gen != getattr(self, "_ghidra_gen", gen) or (bin_path and self.binary_path and bin_path != self.binary_path):
            return
        self.btn_decompile.setEnabled(True)
        if err or not data:
            self.c_editor.setPlainText(f"// Ghidra Error:\n// {err}")
            return
        fn_map: Dict[str, Dict[str, Any]] = {}
        raw_list: Optional[List[Dict[str, Any]]] = None
        if isinstance(data, list):
            raw_list = data
        elif isinstance(data, dict):
            raw_f = data.get("functions", data)
            if isinstance(raw_f, dict):
                fn_map = raw_f
            elif isinstance(raw_f, list):
                raw_list = raw_f

        if raw_list is not None:
            if any(isinstance(e, dict) and "rel_start" in e for e in raw_list):
                try:
                    raw_list = GhidraDecompiler.normalize_ghidra_functions(raw_list)
                except Exception:
                    pass
            for entry in raw_list:
                if isinstance(entry, dict) and entry.get("name"):
                    fn_map[str(entry["name"])] = entry

        self.c_functions = fn_map
        self.c_func_tree.clear()
        main_item = None
        first_item = None
        for nm, fdata in sorted(self.c_functions.items()):
            addr_disp = str(fdata.get("rel_start") or fdata.get("addr") or "")
            it = QTreeWidgetItem(self.c_func_tree, [nm, addr_disp])
            if first_item is None:
                first_item = it
            if nm == "main":
                main_item = it
        pick = main_item or first_item
        if pick is not None:
            self.c_func_tree.setCurrentItem(pick)
            self._render_active_c_function(pick.text(0))
        self._refresh_cfg_for_current(force=True)
        self.lbl_status.setText(f"Ghidra OK: {len(self.c_functions)} functions")

    def _find_ghidra_func_for_static(self, fn) -> tuple[Optional[str], Optional[Dict[str, Any]]]:
        """Trova la funzione Ghidra corrispondente a `fn` per nome originale o per indirizzo `rel_start_int`."""
        if not fn or not self.c_functions:
            return None, None
        if fn.orig_name in self.c_functions:
            return fn.orig_name, self.c_functions[fn.orig_name]
        for gname, gdata in self.c_functions.items():
            rs = gdata.get("rel_start_int")
            if rs is None and gdata.get("rel_start"):
                try:
                    rs = int(str(gdata["rel_start"]), 16)
                except ValueError:
                    rs = None
            if rs is not None and int(rs) == int(fn.start_addr):
                return gname, gdata
        return None, None

    def _render_active_c_function(self, fn_name: str, highlight_line: Optional[int] = None) -> None:
        fdata = self.c_functions.get(fn_name)
        if not fdata:
            return
        self._active_c_func_name = fn_name
        raw_objs = fdata.get("lines", [])

        def _transform_line(txt: str) -> str:
            out = self.project_db.apply_to_c_code(txt) if self.project_db is not None else txt
            for orig_tok, new_nm in self._c_var_renames.get(fn_name, {}).items():
                if orig_tok and new_nm and orig_tok != new_nm:
                    out = re.sub(rf"\b{re.escape(orig_tok)}\b", new_nm, out)
            return out

        # Costruisce la mappatura ESATTA blocco-editor <-> riga-Ghidra (1-based), immune a qualsiasi `\n` interno!
        block_lines: List[str] = []
        block_to_gh: List[int] = []
        gh_to_blocks: Dict[int, List[int]] = {}
        if raw_objs:
            for g_idx, ln in enumerate(raw_objs, start=1):
                rendered = _transform_line(str(ln.get("t", "")).replace("\r\n", "\n").replace("\r", "\n"))
                sub_lines = rendered.split("\n")
                for sub in sub_lines:
                    b_idx = len(block_lines)
                    block_lines.append(sub)
                    block_to_gh.append(g_idx)
                    gh_to_blocks.setdefault(g_idx, []).append(b_idx)
            code = "\n".join(block_lines)
        else:
            code = _transform_line(str(fdata.get("code", "")))
            for idx_b in range(code.count("\n") + 1):
                block_to_gh.append(idx_b + 1)
                gh_to_blocks[idx_b + 1] = [idx_b]

        self._c_block_to_ghidra_line = block_to_gh
        self._ghidra_line_to_c_blocks = gh_to_blocks

        self._syncing_c_disasm = True
        try:
            self.c_editor.setPlainText(code)
            if highlight_line is not None and highlight_line >= 1:
                self._highlight_c_line(highlight_line, move_cursor=True)
        finally:
            self._syncing_c_disasm = False

    def _ghidra_line_for_block(self, block_0based: int) -> int:
        bmap = getattr(self, "_c_block_to_ghidra_line", None)
        if bmap and 0 <= block_0based < len(bmap):
            return bmap[block_0based]
        return block_0based + 1

    def _highlight_c_line(self, line_1based: int, move_cursor: bool = True) -> None:
        doc = self.c_editor.document()
        gmap = getattr(self, "_ghidra_line_to_c_blocks", None)
        target_blocks = gmap.get(line_1based) if gmap else None
        if not target_blocks:
            target_blocks = [max(0, line_1based - 1)]
        first_blk = doc.findBlockByNumber(target_blocks[0])
        if not first_blk.isValid():
            return
        if move_cursor:
            cur = QTextCursor(first_blk)
            self.c_editor.setTextCursor(cur)
            self.c_editor.centerCursor()
        p = get_palette(self.theme_name)
        sels: List[QTextEdit.ExtraSelection] = []
        for b_num in target_blocks:
            blk = doc.findBlockByNumber(b_num)
            if not blk.isValid():
                continue
            sel = QTextEdit.ExtraSelection()
            sel.format.setBackground(QColor(p["sel_bg"]))
            sel.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
            sel.cursor = QTextCursor(blk)
            sels.append(sel)
        self.c_editor.setExtraSelections(sels)

    def _on_c_func_selected(self, item: QTreeWidgetItem, _col: int) -> None:
        fn_name = item.text(0)
        self._render_active_c_function(fn_name)
        fdata = self.c_functions.get(fn_name) or {}
        fn_addr: Optional[int] = None
        if fdata.get("rel_start_int") is not None:
            fn_addr = int(fdata["rel_start_int"])
        elif fdata.get("rel_start"):
            try:
                fn_addr = int(str(fdata["rel_start"]), 16)
            except ValueError:
                fn_addr = None
        if fn_addr is None and self.static_prog is not None:
            fn_addr = self.static_prog.func_addr_by_orig_name.get(fn_name)
        if fn_addr is not None:
            self._syncing_c_disasm = True
            try:
                self.disasm_view.jump_to_address(fn_addr, push_history=False)
            finally:
                self._syncing_c_disasm = False
            self._refresh_cfg_for_addr(fn_addr, force=True)
            self.cfg_view.select_address(fn_addr, center=(self.studio_subview == "cfg"))

    def _update_branch_info_bar(self, row: Dict[str, Any]) -> None:
        """Aggiorna la barra di flusso salti (VERO / FALSO / JMP / CALL + predizione live EFLAGS)."""
        self._branch_true_target = None
        self._branch_false_target = None
        self.btn_go_true.setVisible(False)
        self.btn_go_false.setVisible(False)

        if not row or row.get("kind") != "insn":
            title = html.escape(str(row.get("title", "—") if row else "—"))
            self.lbl_branch_info.setText(f"<b>{title}</b>")
            return

        addr_hex = html.escape(str(row.get("addr_hex", "")))
        code = html.escape(str(row.get("code", "")))
        mnem = row.get("mnemonic", "")
        bkind = row.get("branch_kind", "seq")
        tgt = row.get("target_addr")
        nxt = row.get("next_addr")
        st_addr = row.get("static_addr")

        def _fmt_target(a: int) -> str:
            if self.static_prog:
                fn = self.static_prog.functions_by_addr.get(a)
                if fn:
                    safe_fn = html.escape(self.project_db.display_func_name(fn.orig_name, fn.start_addr))
                    return f"0x{a:x} &lt;{safe_fn}&gt;"
            return f"0x{a:x}"

        if bkind == "cond" and tgt is not None:
            self._branch_true_target = int(tgt)
            self._branch_false_target = int(nxt) if nxt is not None else None
            self.btn_go_true.setText(f"↗ VERO (0x{int(tgt):x})")
            self.btn_go_true.setVisible(True)
            if nxt is not None:
                self.btn_go_false.setText(f"↓ FALSO (0x{int(nxt):x})")
                self.btn_go_false.setVisible(True)
            live_badge = ""
            if self.current_rip is not None and st_addr is not None:
                rt_a = self.addr_mapper.static_to_runtime(int(st_addr))
                if self.current_rip in (int(st_addr), rt_a):
                    taken = evaluate_x86_branch(mnem, self._last_eflags)
                    if taken is True:
                        live_badge = " &nbsp; <span style='color:#22C55E;font-weight:700;'>[⚡ LIVE: VERO → SALTO PRESO]</span>"
                    elif taken is False:
                        live_badge = " &nbsp; <span style='color:#EF4444;font-weight:700;'>[⚡ LIVE: FALSO → PROSEGUE]</span>"
            nxt_s = _fmt_target(int(nxt)) if nxt is not None else "end"
            self.lbl_branch_info.setText(
                f"🔀 <b>{addr_hex}</b> <code>{code}</code> &nbsp;│&nbsp; "
                f"<span style='color:#22C55E;font-weight:700;'>● VERO ↗ {_fmt_target(int(tgt))}</span> &nbsp;│&nbsp; "
                f"<span style='color:#EF4444;font-weight:700;'>● FALSO ↓ {nxt_s}</span>{live_badge}"
            )
        elif bkind == "uncond" and tgt is not None:
            self._branch_true_target = int(tgt)
            self.btn_go_true.setText(f"↪ JMP (0x{int(tgt):x})")
            self.btn_go_true.setVisible(True)
            self.lbl_branch_info.setText(
                f"↪ <b>{addr_hex}</b> <code>{code}</code> &nbsp;│&nbsp; "
                f"<span style='color:#38BDF8;font-weight:700;'>● JMP ↗ {_fmt_target(int(tgt))}</span>"
            )
        elif bkind == "call" and tgt is not None:
            self._branch_true_target = int(tgt)
            self._branch_false_target = int(nxt) if nxt is not None else None
            self.btn_go_true.setText(f"📞 CALL (0x{int(tgt):x})")
            self.btn_go_true.setVisible(True)
            if nxt is not None:
                self.btn_go_false.setText(f"↩ RET (0x{int(nxt):x})")
                self.btn_go_false.setVisible(True)
            nxt_s = _fmt_target(int(nxt)) if nxt is not None else "end"
            self.lbl_branch_info.setText(
                f"📞 <b>{addr_hex}</b> <code>{code}</code> &nbsp;│&nbsp; "
                f"<span style='color:#A855F7;font-weight:700;'>● CALL ↗ {_fmt_target(int(tgt))}</span> &nbsp;│&nbsp; "
                f"<span style='color:#94A3B8;'>↩ RET ↓ {nxt_s}</span>"
            )
        else:
            nxt_s = f"0x{int(nxt):x}" if nxt is not None else "end"
            self.lbl_branch_info.setText(
                f"▸ <b>{addr_hex}</b> <code>{code}</code> &nbsp;│&nbsp; next → {nxt_s}"
            )

    def _sync_ghidra_to_addr(self, st_int: int) -> None:
        """Sincronizza il pannello Ghidra C (funzione + riga esatta) su `st_int` (usato sia dal testuale sia dal dinamico/CFG)."""
        if not self.c_functions or not self.static_prog:
            return
        fn = self.static_prog.find_function_containing(st_int) or self.static_prog.functions_by_addr.get(st_int)
        if not fn:
            return
        gname, fdata = self._find_ghidra_func_for_static(fn)
        if not gname or not fdata:
            return
        c_line = GhidraMixin.find_c_line_for_addr(fdata, st_int, static_prog=self.static_prog)
        if self._active_c_func_name != gname:
            for i in range(self.c_func_tree.topLevelItemCount()):
                it = self.c_func_tree.topLevelItem(i)
                if it.text(0) == gname:
                    self.c_func_tree.blockSignals(True)
                    try:
                        self.c_func_tree.setCurrentItem(it)
                    finally:
                        self.c_func_tree.blockSignals(False)
                    break
            self._render_active_c_function(gname, highlight_line=c_line)
        elif c_line is not None:
            self._syncing_c_disasm = True
            try:
                self._highlight_c_line(c_line, move_cursor=True)
            finally:
                self._syncing_c_disasm = False

    def _on_disasm_row_selected(self, row: Dict[str, Any]) -> None:
        """Aggiorna barra salti VERO/FALSO, sincronizza CFG (funzione + riga) e Disassembly → Ghidra C."""
        self._update_branch_info_bar(row)
        if not self.static_prog:
            return
        st_addr = row.get("static_addr")
        if st_addr is None:
            return
        st_int = int(st_addr)
        fn = self.static_prog.find_function_containing(st_int) or self.static_prog.functions_by_addr.get(st_int)
        if not fn:
            return

        # Cambia automaticamente il contesto del grafo CFG e seleziona la riga esatta
        if getattr(self, "_active_cfg_func_addr", None) != fn.start_addr:
            self._refresh_cfg_for_addr(fn.start_addr)
        self.cfg_view.select_address(st_int, center=False)

        if self._syncing_c_disasm:
            return
        self._sync_ghidra_to_addr(st_int)

    def _on_c_cursor_moved(self) -> None:
        """Sincronizzazione Ghidra C → Disassembly + Grafo CFG: centra sull'istruzione ESATTA senza cancellare la selezione."""
        if self._syncing_c_disasm or not self._active_c_func_name:
            return
        fdata = self.c_functions.get(self._active_c_func_name)
        if not fdata:
            return
        cur = self.c_editor.textCursor()
        doc = self.c_editor.document()
        if cur.hasSelection():
            lo_blk = doc.findBlock(cur.selectionStart()).blockNumber()
            hi_blk = doc.findBlock(cur.selectionEnd()).blockNumber()
            g_lo = self._ghidra_line_for_block(lo_blk)
            g_hi = self._ghidra_line_for_block(hi_blk)
            start_ln, end_ln = min(g_lo, g_hi), max(g_lo, g_hi)
        else:
            start_ln = end_ln = self._ghidra_line_for_block(cur.blockNumber())
        best_addr = GhidraMixin.find_best_addr_for_c_line(
            fdata,
            start_ln,
            end_ln,
            static_prog=self.static_prog,
        )
        if best_addr is None:
            return
        self._syncing_c_disasm = True
        try:
            # move_cursor=False preserva intatta la selezione del testo effettuata dall'utente in Ghidra!
            self._highlight_c_line(start_ln, move_cursor=False)
            self.disasm_view.jump_to_address(best_addr, push_history=False)
            self._refresh_cfg_for_addr(best_addr)
            self.cfg_view.select_address(best_addr, center=(self.studio_subview == "cfg"))
        finally:
            self._syncing_c_disasm = False

    @staticmethod
    def _extract_c_identifier(cur: QTextCursor) -> str:
        """Estrae l'identificatore C completo (inclusi underscore come `var_0`, `local_18`, `flag`) dalla selezione o dal cursore."""
        if cur.hasSelection():
            sel = cur.selectedText().replace("\u2029", "\n").strip()
            m = re.search(r"[A-Za-z_][A-Za-z0-9_]*", sel)
            return m.group(0) if m else ""
        line_txt = cur.block().text()
        if not line_txt:
            return ""
        col = max(0, min(cur.positionInBlock(), len(line_txt)))
        # Se il cursore è subito dopo l'ultimo carattere di un identificatore (es. fine parola), guarda a sinistra
        if col == len(line_txt) or not (line_txt[col].isalnum() or line_txt[col] == "_"):
            if col > 0 and (line_txt[col - 1].isalnum() or line_txt[col - 1] == "_"):
                col -= 1
            else:
                return ""
        lo = col
        while lo > 0 and (line_txt[lo - 1].isalnum() or line_txt[lo - 1] == "_"):
            lo -= 1
        hi = col + 1
        while hi < len(line_txt) and (line_txt[hi].isalnum() or line_txt[hi] == "_"):
            hi += 1
        tok = line_txt[lo:hi]
        return tok if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tok) else ""

    def _c_word_under_cursor(self) -> str:
        return self._extract_c_identifier(self.c_editor.textCursor())

    def _on_c_editor_ctx_menu(self, pos) -> None:
        # Preserva l'eventuale selezione attiva dell'utente (es. `var_0` o `flag`) senza resettare il cursore!
        cur = self.c_editor.textCursor()
        tok = self._extract_c_identifier(cur) if cur.hasSelection() else ""
        if not tok:
            click_cur = self.c_editor.cursorForPosition(pos)
            tok = self._extract_c_identifier(click_cur)
        t = self.tr.t
        menu = QMenu(self)
        if tok:
            menu.addAction(f"{t('ctx_c_sym_rename')} ({tok})", lambda: self._rename_c_symbol(tok))
            menu.addAction(f"{t('ctx_who_touches')} ({tok})", lambda: self._who_touches_c_symbol(tok))
            menu.addAction(f"{t('ctx_c_sym_wp')} ({tok})", lambda: self._open_watchpoint_dialog(tok))
            menu.addSeparator()
        menu.addAction(f"↺ {t('btn_save_reset')} (Variables)", self._action_reset_all_variables)
        menu.exec(self.c_editor.viewport().mapToGlobal(pos))

    def _rename_c_symbol(self, tok: str) -> None:
        if not tok or not self._active_c_func_name:
            return
        fn_nm = self._active_c_func_name
        new_nm, ok = QInputDialog.getText(
            self,
            self.tr.t("dlg_ren_sym_title"),
            self.tr.t("dlg_ren_sym_prompt", name=tok, fn=fn_nm),
            text=tok,
        )
        if not ok or not new_nm.strip():
            return
        clean_new = new_nm.strip()
        matched_global_or_func = False
        if self.static_prog:
            # 1. Controlla se è un dato globale noto
            for st_a, ds in self.static_prog.data_symbols_by_addr.items():
                if ds.orig_name == tok or self.project_db.display_data_name(ds.orig_name, st_a) == tok:
                    self.project_db.set_label(st_a, clean_new)
                    matched_global_or_func = True
                    break
            # 2. Altrimenti controlla se è una funzione nota
            if not matched_global_or_func:
                for fn in self.static_prog.sorted_functions:
                    if fn.orig_name == tok or self.project_db.display_func_name(fn.orig_name, fn.start_addr) == tok:
                        self.project_db.rename_function(fn.orig_name, clean_new, func_static_addr=fn.start_addr)
                        matched_global_or_func = True
                        break
        # 3. Salva sempre in project_db (persistente!) + mappa locale per la funzione C corrente
        fmap = self._c_var_renames.setdefault(fn_nm, {})
        orig_key = next((k for k, v in fmap.items() if v == tok), tok)
        fmap[orig_key] = clean_new
        if not matched_global_or_func:
            self.project_db.rename_c_variable(orig_key, clean_new)

        # 4. Propaga immediatamente a Disassembly, Sidebar, Globali, CFG e Codice C
        cur_row = self.disasm_view.current_row_dict()
        cur_disasm_addr = cur_row.get("static_addr") if cur_row else None
        self._populate_disasm_static()
        if cur_disasm_addr is not None:
            self._syncing_c_disasm = True
            try:
                self.disasm_view.jump_to_address(int(cur_disasm_addr), push_history=False)
            finally:
                self._syncing_c_disasm = False
        self._render_sidebar_tree()
        self._refresh_globals_and_network()
        cur_ln = self._ghidra_line_for_block(self.c_editor.textCursor().blockNumber())
        self._render_active_c_function(fn_nm, highlight_line=cur_ln)
        if getattr(self, "_active_cfg_func_addr", None) is not None:
            self._refresh_cfg_for_addr(int(self._active_cfg_func_addr), force=True)

    def _who_touches_c_symbol(self, tok: str) -> None:
        if not self.static_prog:
            return
        # Cerca corrispondenza tra simboli globali/dati o usa l'indirizzo della riga C corrente
        for st_a, ds in self.static_prog.data_symbols_by_addr.items():
            if ds.orig_name == tok or self.project_db.display_data_name(ds.orig_name, st_a) == tok:
                self.open_who_touches_for_addr(st_a)
                return
        # Fallback: chiedi indirizzo hex o usa riga corrente
        self._action_who_touches_current()

