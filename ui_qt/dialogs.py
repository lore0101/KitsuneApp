"""Dialoghi nativi Qt6 per Kitsune (Impostazioni, Data Inspector, Watchpoint, Patch ASM, Struct Editor, Profili Ghidra, XREFs)."""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ghidra_backend.decompiler import GhidraProfile
from other_tools.i18n import LANGUAGES
from static_engine.asm_patcher import AsmPatcher
from static_engine.cpp_struct_engine import StructDef, StructField
from other_tools.theme_palette import get_mono_font_family


class SettingsQtDialog(QDialog):
    """Finestra Impostazioni Qt6 (Tema Dark/Light, 20 lingue, Font, Percorsi Ghidra & Proton)."""

    def __init__(self, parent: QWidget, config, tr):
        super().__init__(parent)
        self.config = config
        self.tr = tr
        t = tr.t
        self.setWindowTitle(t("set_title"))
        self.resize(520, 380)

        lay = QVBoxLayout(self)
        form = QFormLayout()
        form.setSpacing(8)

        self.theme_cb = QComboBox()
        self.theme_cb.addItem(t("set_dark"), "dark")
        self.theme_cb.addItem(t("set_light"), "light")
        idx_th = 0 if config.get("theme", "dark") == "dark" else 1
        self.theme_cb.setCurrentIndex(idx_th)
        form.addRow(t("set_theme"), self.theme_cb)

        self.lang_cb = QComboBox()
        cur_lang = config.get("language", "it")
        cur_idx = 0
        for i, (code, name) in enumerate(LANGUAGES.items()):
            self.lang_cb.addItem(f"{name} ({code})", code)
            if code == cur_lang:
                cur_idx = i
        self.lang_cb.setCurrentIndex(cur_idx)
        form.addRow(t("set_lang"), self.lang_cb)

        self.font_sp = QSpinBox()
        self.font_sp.setRange(8, 18)
        self.font_sp.setValue(int(config.get("font_size", 10)))
        form.addRow(t("set_font"), self.font_sp)

        self.ghidra_ed = QLineEdit(str(config.get("ghidra_path", "") or ""))
        gh_row = QHBoxLayout()
        gh_row.addWidget(self.ghidra_ed, 1)
        b_gh = QPushButton(t("set_browse"))
        b_gh.clicked.connect(self._browse_ghidra)
        gh_row.addWidget(b_gh)
        form.addRow("Ghidra:", gh_row)

        self.proton_ed = QLineEdit(str(config.get("proton_path", "") or ""))
        pr_row = QHBoxLayout()
        pr_row.addWidget(self.proton_ed, 1)
        b_pr = QPushButton(t("set_browse"))
        b_pr.clicked.connect(self._browse_proton)
        pr_row.addWidget(b_pr)
        form.addRow("Proton / Wine:", pr_row)

        self.timeout_sp = QSpinBox()
        self.timeout_sp.setRange(30, 600)
        self.timeout_sp.setSingleStep(30)
        self.timeout_sp.setValue(int(config.get("ghidra_timeout", 180)))
        form.addRow(t("set_timeout"), self.timeout_sp)

        lay.addLayout(form)
        lay.addStretch()

        btns = QHBoxLayout()
        btns.addStretch()
        b_cancel = QPushButton(t("btn_cancel"))
        b_cancel.clicked.connect(self.reject)
        b_save = QPushButton(t("btn_save"))
        b_save.setObjectName("AccentBtn")
        b_save.clicked.connect(self._save)
        btns.addWidget(b_cancel)
        btns.addWidget(b_save)
        lay.addLayout(btns)

    def _browse_ghidra(self) -> None:
        fp, _ = QFileDialog.getOpenFileName(self, "analyzeHeadless")
        if fp:
            self.ghidra_ed.setText(fp)

    def _browse_proton(self) -> None:
        dp = QFileDialog.getExistingDirectory(self, "Proton / Wine")
        if dp:
            self.proton_ed.setText(dp)

    def _save(self) -> None:
        self.config.set("theme", self.theme_cb.currentData())
        self.config.set("language", self.lang_cb.currentData())
        self.config.set("font_size", int(self.font_sp.value()))
        self.config.set("ghidra_path", self.ghidra_ed.text().strip())
        self.config.set("proton_path", self.proton_ed.text().strip())
        self.config.set("ghidra_timeout", int(self.timeout_sp.value()))
        self.accept()


class DataInspectorQtDialog(QDialog):
    """Finestra Data Inspector Qt6 con decodifica multi-tipo, struttura rilevata, comportamento e XREF."""

    def __init__(
        self,
        parent: QWidget,
        report: Dict[str, Any],
        tr,
        on_jump: Callable[[int], None],
        on_rename: Callable[[], None],
        on_watchpoint: Callable[[], None],
        on_hex: Callable[[], None],
        on_refresh: Callable[[], None],
    ):
        super().__init__(parent)
        self.tr = tr
        self.on_jump = on_jump
        t = tr.t
        self.setWindowTitle(t("di_title", name=report["name"], addr=hex(report["static_addr"])))
        self.resize(760, 560)

        lay = QVBoxLayout(self)
        self.lbl_meta = QLabel()
        self.lbl_meta.setObjectName("MutedLabel")
        lay.addWidget(self.lbl_meta)

        self.val_tree = QTreeWidget()
        self.val_tree.setHeaderLabels([t("di_col_type"), t("di_col_val"), t("di_col_note")])
        self.val_tree.setColumnWidth(0, 170)
        self.val_tree.setColumnWidth(1, 220)
        lay.addWidget(self.val_tree, 2)

        self.beh_text = QPlainTextEdit()
        self.beh_text.setReadOnly(True)
        self.beh_text.setMaximumHeight(125)
        lay.addWidget(self.beh_text)

        self.acc_tree = QTreeWidget()
        self.acc_tree.setHeaderLabels([t("va_col_action"), t("di_col_func"), t("di_col_addr"), t("di_col_insn"), t("di_col_desc")])
        self.acc_tree.itemDoubleClicked.connect(self._on_acc_dbl)
        lay.addWidget(self.acc_tree, 2)

        brow = QHBoxLayout()
        for label, cb in (
            (t("di_btn_refresh"), on_refresh),
            (t("di_btn_rename"), on_rename),
            (t("di_btn_wp"), on_watchpoint),
            (t("di_btn_hex"), on_hex),
        ):
            b = QPushButton(label)
            b.clicked.connect(cb)
            brow.addWidget(b)
        brow.addStretch()
        b_close = QPushButton(t("di_btn_close"))
        b_close.clicked.connect(self.accept)
        brow.addWidget(b_close)
        lay.addLayout(brow)

        self.update_report(report)

    def update_report(self, report: Dict[str, Any]) -> None:
        t = self.tr.t
        self.lbl_meta.setText(
            t(
                "di_meta_fmt",
                orig=report["orig_name"],
                st=hex(report["static_addr"]),
                rt=hex(report["runtime_addr"]),
                sec=report["section"] or "?",
                sz=f"{report['size']} B" if report["size"] else "?",
            )
            + f"  |  {report['source_label']}"
        )
        self.val_tree.clear()
        for k, v, note in report.get("decoded", []):
            QTreeWidgetItem(self.val_tree, [str(k), str(v), str(note)])

        does = "\n".join(report.get("does", [])) or t("di_none_op")
        does_not = "\n".join(report.get("does_not", [])) or t("di_all_active")
        self.beh_text.setPlainText(f"{t('di_does_hdr')}\n{does}\n\n{t('di_does_not_hdr')}\n{does_not}")

        self.acc_tree.clear()
        for row in report.get("access_rows", []):
            QTreeWidgetItem(self.acc_tree, [str(x) for x in row])

    def _on_acc_dbl(self, item: QTreeWidgetItem, _col: int) -> None:
        try:
            addr = int(item.text(2), 16)
            self.on_jump(addr)
        except ValueError:
            pass


class WatchpointQtDialog(QDialog):
    """Dialogo Qt6 per creare un Hardware Watchpoint (watch / rwatch / awatch)."""

    def __init__(self, parent: QWidget, tr, initial_expr: str = "", suggested_size: int = 4, gdb_alive: bool = False):
        super().__init__(parent)
        t = tr.t
        self.result_data: Optional[Dict[str, Any]] = None
        self.setWindowTitle(t("wp_title"))
        self.resize(440, 230)

        lay = QVBoxLayout(self)
        hint = QLabel(t("wp_live_hint") if gdb_alive else t("wp_offline_hint"))
        hint.setWordWrap(True)
        hint.setObjectName("MutedLabel")
        lay.addWidget(hint)

        form = QFormLayout()
        self.expr_ed = QLineEdit(initial_expr)
        form.addRow(t("wp_lbl_expr"), self.expr_ed)

        self.mode_cb = QComboBox()
        self.mode_cb.addItem(t("wp_mode_access"), "awatch")
        self.mode_cb.addItem(t("wp_mode_write"), "watch")
        self.mode_cb.addItem(t("wp_mode_read"), "rwatch")
        form.addRow(t("wp_lbl_mode"), self.mode_cb)

        self.size_cb = QComboBox()
        for sz in (1, 2, 4, 8):
            self.size_cb.addItem(f"{sz} byte", sz)
        idx = {1: 0, 2: 1, 4: 2, 8: 3}.get(suggested_size, 2)
        self.size_cb.setCurrentIndex(idx)
        form.addRow(t("wp_lbl_size"), self.size_cb)

        self.note_ed = QLineEdit()
        form.addRow(t("wp_lbl_note"), self.note_ed)
        lay.addLayout(form)

        brow = QHBoxLayout()
        brow.addStretch()
        b_c = QPushButton(t("btn_cancel"))
        b_c.clicked.connect(self.reject)
        b_ok = QPushButton(t("wp_btn_create"))
        b_ok.setObjectName("AccentBtn")
        b_ok.clicked.connect(self._on_ok)
        brow.addWidget(b_c)
        brow.addWidget(b_ok)
        lay.addLayout(brow)

    def _on_ok(self) -> None:
        expr = self.expr_ed.text().strip()
        if not expr:
            QMessageBox.warning(self, "Watchpoint", "Missing expression")
            return
        self.result_data = {
            "expr": expr,
            "mode": self.mode_cb.currentData(),
            "size": int(self.size_cb.currentData()),
            "note": self.note_ed.text().strip(),
        }
        self.accept()


class PatchAsmQtDialog(QDialog):
    """Dialogo Qt6 per assemblare e applicare una patch Assembly x86-64 live / persistente con azioni rapide."""

    _INVERT_MAP = {
        "je": "jne", "jne": "je", "jz": "jnz", "jnz": "jz",
        "jg": "jle", "jle": "jg", "jge": "jl", "jl": "jge",
        "ja": "jbe", "jbe": "ja", "jae": "jb", "jb": "jae",
        "jc": "jnc", "jnc": "jc", "js": "jns", "jns": "js",
        "jo": "jno", "jno": "jo", "jp": "jnp", "jnp": "jp",
    }

    def __init__(self, parent: QWidget, tr, addr: int, orig_code: str, orig_size: int):
        super().__init__(parent)
        t = tr.t
        self.addr = addr
        self.orig_size = max(1, orig_size)
        self.assembled_bytes: Optional[List[int]] = None
        self.new_asm: str = ""
        self.persist: bool = True

        # Pulisce eventuali suffissi `<main+0x12>` dall'istruzione iniziale così il patching diretto funziona subito
        clean_init = re.sub(r"\s*(?:<[^>]+>|#.*|;.*)$", "", orig_code or "").strip()
        parts = clean_init.split(None, 1)
        orig_mnem = parts[0].lower() if parts else ""
        orig_ops = parts[1].strip() if len(parts) > 1 else ""

        self.setWindowTitle(t("dlg_patch_title", addr=hex(addr)))
        self.resize(520, 260)
        lay = QVBoxLayout(self)

        lay.addWidget(QLabel(f"{hex(addr)}  ({self.orig_size} B):  {orig_code}"))
        self.asm_ed = QLineEdit(clean_init)
        self.asm_ed.textChanged.connect(self._update_preview)
        lay.addWidget(self.asm_ed)

        # Opzioni rapide (come nella vecchia UI: Inverti Salto, Forza JMP, NOP, Return 1/0)
        qrow = QHBoxLayout()
        qrow.setSpacing(4)
        inv_mnem = self._INVERT_MAP.get(orig_mnem)
        if inv_mnem and orig_ops:
            b_inv = QPushButton(f"⇄ {orig_mnem.upper()} → {inv_mnem.upper()}")
            b_inv.setObjectName("AccentBtn")
            b_inv.clicked.connect(lambda: self.asm_ed.setText(f"{inv_mnem} {orig_ops}"))
            qrow.addWidget(b_inv)
        if (orig_mnem in self._INVERT_MAP or orig_mnem == "call") and orig_ops:
            b_jmp = QPushButton("↪ Forza JMP")
            b_jmp.clicked.connect(lambda: self.asm_ed.setText(f"jmp {orig_ops}"))
            qrow.addWidget(b_jmp)

        b_nop = QPushButton("⊘ NOP")
        b_nop.clicked.connect(lambda: self.asm_ed.setText("nop"))
        qrow.addWidget(b_nop)
        b_ret = QPushButton("ret")
        b_ret.clicked.connect(lambda: self.asm_ed.setText("ret"))
        qrow.addWidget(b_ret)
        b_r1 = QPushButton("mov eax, 1")
        b_r1.clicked.connect(lambda: self.asm_ed.setText("mov eax, 1"))
        qrow.addWidget(b_r1)
        b_r0 = QPushButton("xor eax, eax")
        b_r0.clicked.connect(lambda: self.asm_ed.setText("xor eax, eax"))
        qrow.addWidget(b_r0)
        qrow.addStretch()
        lay.addLayout(qrow)

        self.lbl_prev = QLabel()
        self.lbl_prev.setObjectName("MutedLabel")
        lay.addWidget(self.lbl_prev)

        self.chk_persist = QCheckBox(t("dlg_patch_persist"))
        self.chk_persist.setChecked(True)
        lay.addWidget(self.chk_persist)

        brow = QHBoxLayout()
        brow.addStretch()
        b_c = QPushButton(t("btn_cancel"))
        b_c.clicked.connect(self.reject)
        b_ok = QPushButton(t("dlg_patch_apply"))
        b_ok.setObjectName("AccentBtn")
        b_ok.clicked.connect(self._on_apply)
        brow.addWidget(b_c)
        brow.addWidget(b_ok)
        lay.addLayout(brow)
        self._update_preview()

    def _update_preview(self) -> None:
        code = self.asm_ed.text().strip()
        if not code:
            self.lbl_prev.setText("—")
            return
        ok, res = AsmPatcher.assemble(code, self.addr, orig_size=self.orig_size)
        if ok and isinstance(res, list):
            hx = " ".join(f"{b:02x}" for b in res)
            if len(res) > self.orig_size:
                self.lbl_prev.setText(f"⚠ {len(res)} B > {self.orig_size} B (overflow!): {hx}")
            elif len(res) < self.orig_size:
                pad_n = self.orig_size - len(res)
                self.lbl_prev.setText(f"✅ {len(res)} B (+{pad_n} NOP pad = {self.orig_size} B): {hx}")
            else:
                self.lbl_prev.setText(f"✅ {len(res)} B (exact match): {hx}")
        else:
            self.lbl_prev.setText(f"❌ {str(res).splitlines()[0]}")

    def _on_apply(self) -> None:
        code = self.asm_ed.text().strip()
        ok, res = AsmPatcher.assemble(code, self.addr, orig_size=self.orig_size)
        if not ok or not isinstance(res, list):
            QMessageBox.critical(self, "Patch ASM", str(res))
            return
        if len(res) > self.orig_size:
            QMessageBox.warning(
                self,
                "Patch ASM",
                f"Nuova istruzione troppo lunga ({len(res)} B > {self.orig_size} B originali).\n"
                "Usa un salto corto/invertito o NOP.",
            )
            return
        padded = list(res)
        if len(padded) < self.orig_size:
            padded.extend([0x90] * (self.orig_size - len(padded)))
        self.assembled_bytes = padded
        self.new_asm = code
        self.persist = self.chk_persist.isChecked()
        self.accept()


class StructEditorQtDialog(QDialog):
    """Editor Struct C nativo Qt6."""

    def __init__(self, parent: QWidget, tr, existing: Optional[StructDef] = None):
        super().__init__(parent)
        t = tr.t
        self.result_struct: Optional[StructDef] = None
        self.setWindowTitle(f"{t('st_ed_title')} — {existing.name if existing else t('st_ed_new')}")
        self.resize(480, 360)

        lay = QVBoxLayout(self)
        form = QFormLayout()
        self.name_ed = QLineEdit(existing.name if existing else "MyStruct")
        form.addRow(t("st_ed_name"), self.name_ed)
        lay.addLayout(form)

        self.spec_ed = QPlainTextEdit()
        self.spec_ed.setObjectName("CodeView")
        self.spec_ed.setPlainText(
            existing.to_spec_text() if existing else "u64 id\nu32 hp\nu32 gold\nptr next\ncstr name"
        )
        lay.addWidget(self.spec_ed, 1)

        brow = QHBoxLayout()
        brow.addStretch()
        b_c = QPushButton(t("btn_cancel"))
        b_c.clicked.connect(self.reject)
        b_s = QPushButton(t("st_ed_save"))
        b_s.setObjectName("AccentBtn")
        b_s.clicked.connect(self._save)
        brow.addWidget(b_c)
        brow.addWidget(b_s)
        lay.addLayout(brow)

    def _save(self) -> None:
        nm = self.name_ed.text().strip()
        if not nm:
            return
        try:
            self.result_struct = StructDef.from_spec_text(nm, self.spec_ed.toPlainText())
            self.accept()
        except Exception as exc:
            QMessageBox.critical(self, "Struct", str(exc))


class MemoryWriteQtDialog(QDialog):
    """Dialogo Qt6 per modificare/scrivere byte Hex o stringhe ASCII in RAM live o ELF offline."""

    def __init__(self, parent: QWidget, tr, initial_addr: str = ""):
        super().__init__(parent)
        t = tr.t
        self.result_data: Optional[Dict[str, Any]] = None
        self.setWindowTitle(t("mp_title"))
        self.resize(450, 220)

        lay = QVBoxLayout(self)
        form = QFormLayout()
        self.addr_ed = QLineEdit(initial_addr)
        form.addRow(t("mp_lbl_addr"), self.addr_ed)

        self.fmt_cb = QComboBox()
        self.fmt_cb.addItem(t("mp_fmt_hex"), "hex")
        self.fmt_cb.addItem(t("mp_fmt_ascii"), "ascii")
        form.addRow(t("mp_lbl_fmt"), self.fmt_cb)

        self.val_ed = QLineEdit()
        self.val_ed.setPlaceholderText("es. 90 90 90  oppure  hello")
        form.addRow(t("mp_lbl_val"), self.val_ed)
        lay.addLayout(form)

        self.chk_nul = QCheckBox(t("mp_chk_nul"))
        self.chk_nul.setChecked(True)
        self.chk_persist = QCheckBox(t("mp_chk_persist"))
        self.chk_persist.setChecked(True)
        lay.addWidget(self.chk_nul)
        lay.addWidget(self.chk_persist)

        brow = QHBoxLayout()
        brow.addStretch()
        b_c = QPushButton(t("btn_cancel"))
        b_c.clicked.connect(self.reject)
        b_ok = QPushButton(t("mp_btn_apply"))
        b_ok.setObjectName("AccentBtn")
        b_ok.clicked.connect(self._on_apply)
        brow.addWidget(b_c)
        brow.addWidget(b_ok)
        lay.addLayout(brow)

    def _on_apply(self) -> None:
        addr_s = self.addr_ed.text().strip()
        val_s = self.val_ed.text()
        if not addr_s or not val_s:
            return
        try:
            addr = int(addr_s, 16)
        except ValueError:
            QMessageBox.warning(self, "Hex", f"Invalid address: {addr_s}")
            return
        if self.fmt_cb.currentData() == "hex":
            try:
                raw = list(bytes.fromhex(val_s.replace(",", " ").replace("0x", "")))
            except ValueError:
                QMessageBox.warning(self, "Hex", "Use valid hex bytes (e.g. 90 90 c3).")
                return
        else:
            raw = list(val_s.encode("utf-8"))
            if self.chk_nul.isChecked():
                raw.append(0)
        if not raw:
            return
        self.result_data = {
            "addr": addr,
            "bytes": raw,
            "label": f"mem:{val_s[:24]}",
            "persist": self.chk_persist.isChecked(),
        }
        self.accept()


class GhidraProfilesQtDialog(QDialog):
    """Studio Profili Ghidra Qt6 moderno a 2 colonne: lista profili + aggressività + Full Log + anteprima C live."""

    def __init__(self, parent: QWidget, tr, profile_mgr, active_profile_id: str = "clean_ctf"):
        super().__init__(parent)
        self.tr = tr
        self.profile_mgr = profile_mgr
        self.selected_profile: Optional[GhidraProfile] = None
        self.decompile_now: bool = False
        self._aggr: str = "balanced"
        t = tr.t

        self.setWindowTitle(t("gp_title"))
        self.resize(900, 620)
        root_lay = QVBoxLayout(self)
        root_lay.setContentsMargins(0, 0, 0, 0)
        root_lay.setSpacing(0)

        # Header brand stile Kitsune
        from ui_qt.theme_qss import DualSoulBar
        from ui_qt.tools_panels import CSyntaxHighlighter

        theme_name = getattr(parent, "theme_name", "dark")
        root_lay.addWidget(DualSoulBar(theme_name))
        hdr = QFrame()
        hdr.setObjectName("HeaderBar")
        hl = QHBoxLayout(hdr)
        hl.setContentsMargins(14, 10, 14, 10)
        lbl_h = QLabel(f"⚙ {t('gp_title')}")
        lbl_h.setStyleSheet("font-size: 12pt; font-weight: 800;")
        lbl_sub = QLabel("Preset aggressività • Full Log • Anteprima C live")
        lbl_sub.setObjectName("MutedLabel")
        hl.addWidget(lbl_h)
        hl.addStretch()
        hl.addWidget(lbl_sub)
        root_lay.addWidget(hdr)

        # Corpo Master-Detail (2 colonne)
        body_wrap = QWidget()
        bl = QVBoxLayout(body_wrap)
        bl.setContentsMargins(12, 10, 12, 10)
        bl.setSpacing(10)
        root_lay.addWidget(body_wrap, 1)

        split = QSplitter(Qt.Orientation.Horizontal)
        bl.addWidget(split, 1)

        # --- Colonna Sinistra: Lista Profili ---
        left_card = QFrame()
        left_card.setObjectName("SurfacePanel")
        ll = QVBoxLayout(left_card)
        ll.setContentsMargins(8, 8, 8, 8)
        ll.setSpacing(6)

        lbl_lp = QLabel(t("gp_lbl_prof").upper())
        lbl_lp.setObjectName("MutedLabel")
        lbl_lp.setStyleSheet("font-weight: 800; font-size: 8.5pt;")
        ll.addWidget(lbl_lp)

        self.prof_list = QListWidget()
        self.prof_list.currentRowChanged.connect(self._on_list_row_changed)
        ll.addWidget(self.prof_list, 1)

        lbtns = QHBoxLayout()
        b_new = QPushButton(t("gp_btn_new"))
        b_new.setObjectName("AccentBtn")
        b_new.clicked.connect(self._new_custom)
        b_dup = QPushButton("📋")
        b_dup.setToolTip("Duplica profilo corrente")
        b_dup.setFixedWidth(34)
        b_dup.clicked.connect(self._duplicate_selected)
        b_del = QPushButton(t("gp_btn_del"))
        b_del.clicked.connect(self._delete_selected)
        lbtns.addWidget(b_new)
        lbtns.addWidget(b_dup)
        lbtns.addWidget(b_del)
        ll.addLayout(lbtns)
        split.addWidget(left_card)

        # --- Colonna Destra: Configurazione + Anteprima C Live ---
        right_card = QFrame()
        right_card.setObjectName("SurfacePanel")
        rl = QVBoxLayout(right_card)
        rl.setContentsMargins(12, 10, 12, 10)
        rl.setSpacing(8)

        # 1. Identità
        id_form = QFormLayout()
        id_form.setSpacing(6)
        self.name_ed = QLineEdit()
        self.desc_ed = QLineEdit()
        id_form.addRow(t("gp_lbl_name"), self.name_ed)
        id_form.addRow(t("gp_lbl_desc"), self.desc_ed)
        rl.addLayout(id_form)

        # 2. Selettore Aggressività (3 pulsanti segmentati) + Full Log
        aggr_row = QHBoxLayout()
        aggr_row.setSpacing(6)
        lbl_ag = QLabel("Aggressività:")
        lbl_ag.setStyleSheet("font-weight: 700;")
        aggr_row.addWidget(lbl_ag)
        self.btn_ag_light = QPushButton("🪶 Leggero")
        self.btn_ag_bal = QPushButton("⚖ Bilanciato")
        self.btn_ag_deep = QPushButton("🔥 Aggressivo")
        for btn, val in ((self.btn_ag_light, "light"), (self.btn_ag_bal, "balanced"), (self.btn_ag_deep, "aggressive")):
            btn.clicked.connect(lambda _=False, v=val: self._set_aggressiveness(v))
            aggr_row.addWidget(btn)
        aggr_row.addStretch()
        rl.addLayout(aggr_row)

        # 3. Griglia 2x5 pulita per tutte le opzioni (incluse Full Log, Commenti, Switch)
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(5)
        self.chk_nocast = QCheckBox("✨ NoCastPrinting (niente cast superflui)")
        self.chk_inplace = QCheckBox("⚡ InPlaceOps (+=, ^=, *=)")
        self.chk_nullp = QCheckBox("🎯 NullPrinting (NULL invece di 0x0)")
        self.chk_conv = QCheckBox("🏷 ConventionPrint (__cdecl/__fastcall)")
        self.chk_elim = QCheckBox("🧹 EliminateUnreachable (rimuovi codice morto)")
        self.chk_pred = QCheckBox("🔀 SimplifyPredication (semplifica if/else)")
        self.chk_ro = QCheckBox("📘 RespectReadOnly (risolvi costanti RO)")
        self.chk_warn = QCheckBox("⚠ WarnUnreachable (warning codice morto)")
        self.chk_vlog = QCheckBox("📜 Full Log Ghidra (tutti i log + timing)")
        self.chk_cmt = QCheckBox("💬 Includi commenti & annotazioni Ghidra")
        self.chk_sw = QCheckBox("🧭 Recupero Switch / Jump Table")

        all_chks = [
            self.chk_nocast, self.chk_inplace,
            self.chk_nullp, self.chk_conv,
            self.chk_elim, self.chk_pred,
            self.chk_ro, self.chk_warn,
            self.chk_vlog, self.chk_cmt,
            self.chk_sw,
        ]
        for idx, chk in enumerate(all_chks):
            chk.stateChanged.connect(self._update_preview)
            grid.addWidget(chk, idx // 2, idx % 2)
        rl.addLayout(grid)

        # 4. Parametri numerici su una riga compatta
        prow = QHBoxLayout()
        prow.setSpacing(8)
        prow.addWidget(QLabel(t("gp_lbl_intfmt")))
        self.intfmt_cb = QComboBox()
        for v in ("best", "hex", "dec"):
            self.intfmt_cb.addItem(v, v)
        self.intfmt_cb.currentIndexChanged.connect(self._update_preview)
        prow.addWidget(self.intfmt_cb)

        prow.addWidget(QLabel(t("gp_lbl_style")))
        self.style_cb = QComboBox()
        for v in ("decompile", "normalize", "register", "firstpass"):
            self.style_cb.addItem(v, v)
        self.style_cb.currentIndexChanged.connect(self._update_preview)
        prow.addWidget(self.style_cb)

        prow.addWidget(QLabel(t("gp_lbl_width")))
        self.maxw_sp = QSpinBox()
        self.maxw_sp.setRange(80, 220)
        self.maxw_sp.setSingleStep(10)
        self.maxw_sp.valueChanged.connect(self._update_preview)
        prow.addWidget(self.maxw_sp)

        prow.addWidget(QLabel(t("gp_lbl_timeout")))
        self.to_sp = QSpinBox()
        self.to_sp.setRange(5, 180)
        self.to_sp.setSingleStep(5)
        self.to_sp.valueChanged.connect(self._update_preview)
        prow.addWidget(self.to_sp)
        rl.addLayout(prow)

        # 5. Anteprima C Live (con syntax highlighting!)
        lbl_pv = QLabel("👁 ANTEPRIMA STILE OUTPUT C:")
        lbl_pv.setObjectName("MutedLabel")
        lbl_pv.setStyleSheet("font-weight: 800; font-size: 8.5pt;")
        rl.addWidget(lbl_pv)
        self.preview_ed = QPlainTextEdit()
        self.preview_ed.setObjectName("CodeView")
        self.preview_ed.setReadOnly(True)
        self.preview_ed.setMaximumHeight(135)
        self._pv_hl = CSyntaxHighlighter(self.preview_ed.document(), theme_name)
        rl.addWidget(self.preview_ed)

        split.addWidget(right_card)
        split.setSizes([255, 620])

        # Footer con flags CLI live + pulsanti azione
        foot = QFrame()
        foot.setObjectName("FooterBar")
        fl = QHBoxLayout(foot)
        fl.setContentsMargins(12, 8, 12, 8)
        self.lbl_flags = QLabel()
        self.lbl_flags.setObjectName("MutedLabel")
        fl.addWidget(self.lbl_flags, 1)

        b_close = QPushButton(t("di_btn_close"))
        b_close.clicked.connect(self.reject)
        b_save = QPushButton(t("gp_btn_save"))
        b_save.clicked.connect(lambda: self._save(False))
        b_run = QPushButton(t("gp_btn_run"))
        b_run.setObjectName("AccentBtn")
        b_run.clicked.connect(lambda: self._save(True))
        fl.addWidget(b_close)
        fl.addWidget(b_save)
        fl.addWidget(b_run)
        root_lay.addWidget(foot)

        self._reload_list(active_profile_id)

    def _reload_list(self, select_pid: str = "") -> None:
        self.prof_list.blockSignals(True)
        self.prof_list.clear()
        sel_row = 0
        for i, pr in enumerate(self.profile_mgr.list_profiles()):
            badge = " [Custom]" if not pr.builtin else ""
            it = QListWidgetItem(f"{pr.name}{badge}")
            it.setData(Qt.ItemDataRole.UserRole, pr.profile_id)
            self.prof_list.addItem(it)
            if pr.profile_id == select_pid:
                sel_row = i
        self.prof_list.setCurrentRow(sel_row)
        self.prof_list.blockSignals(False)
        self._on_list_row_changed(sel_row)

    def _on_list_row_changed(self, row: int) -> None:
        it = self.prof_list.item(row)
        if not it:
            return
        pid = it.data(Qt.ItemDataRole.UserRole) or "clean_ctf"
        pr = self.profile_mgr.get(pid)
        self.name_ed.setText(pr.name)
        self.desc_ed.setText(pr.description)
        self.chk_nocast.setChecked(pr.no_cast_printing)
        self.chk_inplace.setChecked(pr.in_place_ops)
        self.chk_nullp.setChecked(pr.null_printing)
        self.chk_conv.setChecked(pr.convention_print)
        self.chk_elim.setChecked(pr.eliminate_unreachable)
        self.chk_pred.setChecked(pr.simplify_predication)
        self.chk_ro.setChecked(pr.respect_readonly)
        self.chk_warn.setChecked(pr.warn_unreachable)
        self.chk_vlog.setChecked(getattr(pr, "verbose_logs", False))
        self.chk_cmt.setChecked(getattr(pr, "include_comments", True))
        self.chk_sw.setChecked(getattr(pr, "recover_switches", True))
        self._set_aggressiveness(getattr(pr, "analysis_aggressiveness", "balanced"), apply_defaults=False)
        self.intfmt_cb.setCurrentIndex(max(0, self.intfmt_cb.findData(pr.integer_format)))
        self.style_cb.setCurrentIndex(max(0, self.style_cb.findData(pr.simplification_style)))
        self.maxw_sp.setValue(int(pr.max_width))
        self.to_sp.setValue(int(pr.func_timeout_sec))
        self._update_preview()

    def _set_aggressiveness(self, level: str, apply_defaults: bool = True) -> None:
        self._aggr = level
        for btn, val in ((self.btn_ag_light, "light"), (self.btn_ag_bal, "balanced"), (self.btn_ag_deep, "aggressive")):
            btn.setObjectName("AccentBtn" if val == level else "")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        if apply_defaults:
            if level == "light":
                self.style_cb.setCurrentIndex(max(0, self.style_cb.findData("firstpass")))
                self.chk_elim.setChecked(False)
                self.chk_pred.setChecked(False)
                self.chk_sw.setChecked(False)
                self.to_sp.setValue(15)
            elif level == "balanced":
                self.style_cb.setCurrentIndex(max(0, self.style_cb.findData("decompile")))
                self.chk_elim.setChecked(True)
                self.chk_pred.setChecked(True)
                self.chk_sw.setChecked(True)
                self.to_sp.setValue(25)
            else:
                self.style_cb.setCurrentIndex(max(0, self.style_cb.findData("decompile")))
                self.chk_elim.setChecked(True)
                self.chk_pred.setChecked(True)
                self.chk_ro.setChecked(True)
                self.chk_sw.setChecked(True)
                self.to_sp.setValue(60)
        self._update_preview()

    def _update_preview(self) -> None:
        conv = "__cdecl " if self.chk_conv.isChecked() else ""
        null_s = "NULL" if self.chk_nullp.isChecked() else "(void *)0x0"
        num_s = "0x1337" if self.intfmt_cb.currentData() == "hex" else "4919"
        if self.chk_nocast.isChecked():
            op = f"acc ^= {num_s};" if self.chk_inplace.isChecked() else f"acc = acc ^ {num_s};"
        else:
            op = f"acc = (uint)((int)acc ^ (int){num_s});"
        lines = []
        if self.chk_vlog.isChecked():
            lines.append("// [FULL LOG] Headless verbose + decompiler warnings + timing ON")
        if self.chk_cmt.isChecked():
            lines.append(f"// Aggressiveness: {self._aggr} | Style: {self.style_cb.currentData()} | Timeout: {self.to_sp.value()}s")
        lines.append(f"int {conv}check_flag(char *buf) {{")
        lines.append(f"    if (buf == {null_s}) return 0;")
        lines.append(f"    {op}")
        if self.chk_warn.isChecked():
            lines.append("    /* WARNING: unreachable block preserved */")
        lines.append("    return acc;")
        lines.append("}")
        self.preview_ed.setPlainText("\n".join(lines))
        self.lbl_flags.setText(
            f"aggr={self._aggr} • style={self.style_cb.currentData()} • int={self.intfmt_cb.currentData()} • "
            f"vlog={'ON' if self.chk_vlog.isChecked() else 'off'} • timeout={self.to_sp.value()}s"
        )

    def _new_custom(self) -> None:
        self.name_ed.setText("🧩 Mio Profilo")
        self.desc_ed.setText("Profilo personalizzato utente")
        self._set_aggressiveness("balanced", apply_defaults=True)
        self.chk_nocast.setChecked(True)
        self.chk_inplace.setChecked(True)
        self.chk_nullp.setChecked(True)
        self.chk_vlog.setChecked(False)
        self._update_preview()

    def _duplicate_selected(self) -> None:
        base_nm = self.name_ed.text().strip() or "Profilo"
        self.name_ed.setText(f"{base_nm} (Copia)")
        self._update_preview()

    def _delete_selected(self) -> None:
        it = self.prof_list.currentItem()
        if not it:
            return
        pid = it.data(Qt.ItemDataRole.UserRole)
        pr = self.profile_mgr.get(pid)
        if pr.builtin:
            QMessageBox.information(self, self.tr.t("gp_title"), self.tr.t("gp_err_builtin"))
            return
        self.profile_mgr.delete(pr.profile_id)
        self._reload_list("clean_ctf")

    def _save(self, decompile_now: bool) -> None:
        nm = self.name_ed.text().strip() or "Custom"
        existing = self.profile_mgr.get_by_name(nm)
        pid = existing.profile_id if existing.name == nm else re.sub(r"[^a-z0-9_]+", "_", nm.lower()).strip("_") or "custom"
        prof = GhidraProfile(
            profile_id=pid,
            name=nm,
            description=self.desc_ed.text().strip(),
            no_cast_printing=self.chk_nocast.isChecked(),
            eliminate_unreachable=self.chk_elim.isChecked(),
            simplify_predication=self.chk_pred.isChecked(),
            respect_readonly=self.chk_ro.isChecked(),
            warn_unreachable=self.chk_warn.isChecked(),
            in_place_ops=self.chk_inplace.isChecked(),
            null_printing=self.chk_nullp.isChecked(),
            convention_print=self.chk_conv.isChecked(),
            integer_format=self.intfmt_cb.currentData() or "best",
            max_width=int(self.maxw_sp.value()),
            func_timeout_sec=int(self.to_sp.value()),
            simplification_style=self.style_cb.currentData() or "decompile",
            analysis_aggressiveness=self._aggr,
            verbose_logs=self.chk_vlog.isChecked(),
            include_comments=self.chk_cmt.isChecked(),
            recover_switches=self.chk_sw.isChecked(),
            builtin=existing.builtin if existing.name == nm else False,
        )
        self.profile_mgr.upsert(prof)
        self.selected_profile = prof
        self.decompile_now = decompile_now
        self.accept()


class VariableAccessQtDialog(QDialog):
    """Finestra 'Chi tocca questa variabile?' Qt6: accessi statici filtrabili + avvio Watchpoint live + azioni rapide."""

    def __init__(
        self,
        parent: QWidget,
        tr,
        title_label: str,
        access_rows: List[tuple[str, str, str, str, str, str]],  # (kind, badge, func, addr_hex, asm, detail)
        on_jump: Callable[[int], None],
        on_bp: Callable[[int], None],
        on_nop: Callable[[int], None],
        on_watch_all: Callable[[], None],
        on_watch_write: Callable[[], None],
    ):
        super().__init__(parent)
        self.tr = tr
        self.all_rows = access_rows
        self.on_jump = on_jump
        self.on_bp = on_bp
        self.on_nop = on_nop
        t = tr.t

        self.setWindowTitle(t("va_var_lbl", target=title_label))
        self.resize(820, 500)
        lay = QVBoxLayout(self)

        n_mod = sum(1 for r in access_rows if r[0] in ("WRITE", "MODIFY"))
        n_rd = sum(1 for r in access_rows if r[0] in ("READ", "COMPARE"))
        n_ptr = sum(1 for r in access_rows if r[0] == "ADDR")
        lbl_sum = QLabel(t("va_summary", mod=n_mod, rd=n_rd, ptr=n_ptr))
        lbl_sum.setStyleSheet("font-weight: 700;")
        lay.addWidget(lbl_sum)

        fbar = QHBoxLayout()
        fbar.addWidget(QLabel(t("va_lbl_filter")))
        self.flt_cb = QComboBox()
        self.flt_cb.addItem(t("va_flt_all"), "ALL")
        self.flt_cb.addItem(t("va_flt_writes"), "WRITES")
        self.flt_cb.addItem(t("va_flt_reads"), "READS")
        self.flt_cb.addItem(t("va_flt_addr"), "ADDR")
        self.flt_cb.currentIndexChanged.connect(self._render)
        fbar.addWidget(self.flt_cb)
        fbar.addStretch()

        b_mon_all = QPushButton(t("va_btn_mon_all"))
        b_mon_all.setObjectName("AccentBtn")
        b_mon_all.clicked.connect(on_watch_all)
        b_mon_wr = QPushButton(t("va_btn_mon_wr"))
        b_mon_wr.clicked.connect(on_watch_write)
        fbar.addWidget(b_mon_all)
        fbar.addWidget(b_mon_wr)
        lay.addLayout(fbar)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([t("va_col_action"), t("di_col_func"), t("di_col_addr"), t("va_col_asm"), t("di_col_desc")])
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.setColumnWidth(0, 105)
        self.tree.setColumnWidth(1, 130)
        self.tree.setColumnWidth(2, 100)
        self.tree.setColumnWidth(3, 240)
        self.tree.itemDoubleClicked.connect(self._jump_sel)
        lay.addWidget(self.tree, 1)

        brow = QHBoxLayout()
        b_j = QPushButton(t("va_btn_jump"))
        b_j.clicked.connect(self._jump_sel)
        b_bp = QPushButton(t("va_btn_bp"))
        b_bp.clicked.connect(self._bp_sel)
        b_nop = QPushButton(t("va_btn_nop"))
        b_nop.clicked.connect(self._nop_sel)
        brow.addWidget(b_j)
        brow.addWidget(b_bp)
        brow.addWidget(b_nop)
        brow.addStretch()
        b_cl = QPushButton(t("va_btn_close"))
        b_cl.clicked.connect(self.accept)
        brow.addWidget(b_cl)
        lay.addLayout(brow)

        self._render()

    def _render(self) -> None:
        self.tree.clear()
        mode = self.flt_cb.currentData() or "ALL"
        for kind, badge, fn, addr_hex, asm, det in self.all_rows:
            if mode == "WRITES" and kind not in ("WRITE", "MODIFY"):
                continue
            if mode == "READS" and kind not in ("READ", "COMPARE"):
                continue
            if mode == "ADDR" and kind != "ADDR":
                continue
            QTreeWidgetItem(self.tree, [badge, fn, addr_hex, asm, det])

    def _sel_addr(self) -> Optional[int]:
        it = self.tree.currentItem()
        if not it:
            return None
        try:
            return int(it.text(2), 16)
        except ValueError:
            return None

    def _jump_sel(self) -> None:
        a = self._sel_addr()
        if a is not None:
            self.on_jump(a)

    def _bp_sel(self) -> None:
        a = self._sel_addr()
        if a is not None:
            self.on_bp(a)

    def _nop_sel(self) -> None:
        a = self._sel_addr()
        if a is not None:
            self.on_nop(a)


class XRefsQtDialog(QDialog):
    """Finestra XREF Qt6 interattiva (Chi chiama / referenzia questo indirizzo o simbolo) con filtro, doppio click e BP/NOP."""

    def __init__(
        self,
        parent: QWidget,
        tr,
        target_label: str,
        xref_rows: List[tuple[str, str, str, str]],  # (kind, func, addr_hex, asm)
        on_jump: Callable[[int], None],
        on_bp: Callable[[int], None],
        on_nop: Callable[[int], None],
    ):
        super().__init__(parent)
        self.tr = tr
        self.all_rows = xref_rows
        self.on_jump = on_jump
        self.on_bp = on_bp
        self.on_nop = on_nop
        t = tr.t

        self.setWindowTitle(f"🔍 XREF — {target_label} ({len(xref_rows)})")
        self.resize(780, 460)
        lay = QVBoxLayout(self)

        hdr = QHBoxLayout()
        lbl = QLabel(f"🔍 {target_label}  —  {len(xref_rows)} XREF")
        lbl.setStyleSheet("font-weight: 700;")
        hdr.addWidget(lbl)
        hdr.addStretch()
        self.flt_ed = QLineEdit()
        self.flt_ed.setPlaceholderText("🔍 Filter...")
        self.flt_ed.setMaximumWidth(240)
        self.flt_ed.textChanged.connect(self._render)
        hdr.addWidget(self.flt_ed)
        lay.addLayout(hdr)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Tipo", t("di_col_func"), t("di_col_addr"), t("va_col_asm")])
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.setColumnWidth(0, 90)
        self.tree.setColumnWidth(1, 150)
        self.tree.setColumnWidth(2, 110)
        self.tree.itemDoubleClicked.connect(self._jump_sel)
        lay.addWidget(self.tree, 1)

        brow = QHBoxLayout()
        b_j = QPushButton(t("va_btn_jump"))
        b_j.setObjectName("AccentBtn")
        b_j.clicked.connect(self._jump_sel)
        b_bp = QPushButton(t("va_btn_bp"))
        b_bp.clicked.connect(self._bp_sel)
        b_nop = QPushButton(t("va_btn_nop"))
        b_nop.clicked.connect(self._nop_sel)
        brow.addWidget(b_j)
        brow.addWidget(b_bp)
        brow.addWidget(b_nop)
        brow.addStretch()
        b_cl = QPushButton(t("va_btn_close"))
        b_cl.clicked.connect(self.accept)
        brow.addWidget(b_cl)
        lay.addLayout(brow)
        self._render()

    def _render(self) -> None:
        self.tree.clear()
        q = self.flt_ed.text().strip().lower()
        for kind, fn, addr_hex, asm in self.all_rows:
            if q and q not in f"{kind} {fn} {addr_hex} {asm}".lower():
                continue
            QTreeWidgetItem(self.tree, [kind, fn, addr_hex, asm])

    def _sel_addr(self) -> Optional[int]:
        it = self.tree.currentItem()
        if not it:
            return None
        try:
            return int(it.text(2), 16)
        except ValueError:
            return None

    def _jump_sel(self) -> None:
        a = self._sel_addr()
        if a is not None:
            self.on_jump(a)
            self.accept()

    def _bp_sel(self) -> None:
        a = self._sel_addr()
        if a is not None:
            self.on_bp(a)

    def _nop_sel(self) -> None:
        a = self._sel_addr()
        if a is not None:
            self.on_nop(a)


class SnapshotDiffQtDialog(QDialog):
    """Finestra Snapshot & Diff Qt6: seleziona snapshot, visualizza diff Registri/Flags/Hex e cancella singoli o tutti."""

    def __init__(
        self,
        parent: QWidget,
        tr,
        snapshot_mgr,
        cur_regs: Dict[str, Any],
        cur_eflags: int,
        cur_hex: str,
        on_changed: Callable[[], None],
    ):
        super().__init__(parent)
        self.tr = tr
        self.snapshot_mgr = snapshot_mgr
        self.cur_regs = cur_regs
        self.cur_eflags = cur_eflags
        self.cur_hex = cur_hex
        self.on_changed = on_changed
        t = tr.t

        self.setWindowTitle(f"📸 {t('btn_snap_diff')}")
        self.resize(840, 520)
        lay = QVBoxLayout(self)

        top = QHBoxLayout()
        top.addWidget(QLabel("Snapshot:"))
        self.snap_cb = QComboBox()
        self.snap_cb.currentIndexChanged.connect(self._render_diff)
        top.addWidget(self.snap_cb, 1)

        b_del_one = QPushButton("🗑 Elimina selezionato")
        b_del_one.clicked.connect(self._delete_selected)
        b_del_all = QPushButton("🧹 Elimina tutti")
        b_del_all.clicked.connect(self._delete_all)
        top.addWidget(b_del_one)
        top.addWidget(b_del_all)
        lay.addLayout(top)

        self.out = QPlainTextEdit()
        self.out.setReadOnly(True)
        self.out.setFont(QFont(get_mono_font_family(), 10))
        lay.addWidget(self.out, 1)

        bb = QHBoxLayout()
        bb.addStretch()
        b_cl = QPushButton(t("va_btn_close"))
        b_cl.clicked.connect(self.accept)
        bb.addWidget(b_cl)
        lay.addLayout(bb)

        self._reload_combo()

    def _reload_combo(self) -> None:
        self.snap_cb.blockSignals(True)
        self.snap_cb.clear()
        for idx, s in enumerate(self.snapshot_mgr.snapshots):
            self.snap_cb.addItem(f"#{idx + 1}  {s.label}  ({s.timestamp})", idx)
        if self.snap_cb.count() > 0:
            self.snap_cb.setCurrentIndex(self.snap_cb.count() - 1)
        self.snap_cb.blockSignals(False)
        self._render_diff()

    def _render_diff(self) -> None:
        idx = self.snap_cb.currentData()
        if idx is None or not (0 <= idx < len(self.snapshot_mgr.snapshots)):
            self.out.setPlainText("(Nessuno snapshot salvato)")
            return
        base = self.snapshot_mgr.snapshots[idx]
        diff = self.snapshot_mgr.compute_diff(base, self.cur_regs, self.cur_eflags, "", self.cur_hex)
        lines = [f"=== DIFF vs #{idx + 1} {base.label} ({base.timestamp}) ===\n"]
        if diff.changed_regs:
            lines.append("[REGISTRI MODIFICATI]")
            for r, old_v, new_v, delta in diff.changed_regs:
                d_s = f"  ({delta})" if delta else ""
                lines.append(f"  {r:<8s}: {old_v}  →  {new_v}{d_s}")
            lines.append("")
        if diff.changed_flags:
            lines.append("[CPU FLAGS MODIFICATI]")
            for f_name, old_f, new_f in diff.changed_flags:
                lines.append(f"  {f_name:<4s}: {old_f}  →  {new_f}")
            lines.append("")
        if diff.changed_mem:
            lines.append("[MEMORIA / HEX MODIFICATA]")
            for addr_h, old_b, new_b, asc_c in diff.changed_mem[:80]:
                lines.append(f"  {addr_h}: {old_b}  →  {new_b}  {asc_c}")
        if not diff.changed_regs and not diff.changed_flags and not diff.changed_mem:
            lines.append("Nessuna differenza rispetto allo snapshot selezionato.")
        self.out.setPlainText("\n".join(lines))

    def _delete_selected(self) -> None:
        idx = self.snap_cb.currentData()
        if idx is not None and 0 <= idx < len(self.snapshot_mgr.snapshots):
            self.snapshot_mgr.snapshots.pop(idx)
            self.on_changed()
            self._reload_combo()

    def _delete_all(self) -> None:
        self.snapshot_mgr.clear()
        self.on_changed()
        self._reload_combo()
