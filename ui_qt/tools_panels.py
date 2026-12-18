"""Pannelli specializzati Qt6 riutilizzabili per Kitsune:
- EntropyChartQtWidget (grafico a barre vettoriale QPainter per Sezioni & Entropia)
- CpuFlagsQtBar (flag CPU cliccabili live)
- CSyntaxHighlighter (syntax highlighting nativo C per Ghidra)
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from PySide6.QtCore import QItemSelection, QItemSelectionModel, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPen, QSyntaxHighlighter, QTextCharFormat
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from other_tools.theme_palette import get_mono_font_family, get_palette


class EntropyChartQtWidget(QWidget):
    """Grafico a barre vettoriale Qt6 dell'entropia Shannon (0-8 bit/byte) per sezione."""

    def __init__(self, theme_name: str = "dark", parent: QWidget | None = None):
        super().__init__(parent)
        self.theme_name = theme_name
        self.sections: List[Tuple[str, float, int]] = []
        self.setMinimumHeight(180)

    def set_theme(self, theme_name: str) -> None:
        self.theme_name = theme_name
        self.update()

    def set_sections(self, sections: List[Tuple[str, float, int]]) -> None:
        self.sections = list(sections)
        self.update()

    def paintEvent(self, _event) -> None:
        p = get_palette(self.theme_name)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor(p["bg_surface"]))

        w, h = self.width(), self.height()
        if not self.sections:
            painter.setPen(QColor(p["text_muted"]))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "—")
            painter.end()
            return

        pad_l, pad_r, pad_t, pad_b = 42, 16, 22, 46
        plot_w = max(80, w - pad_l - pad_r)
        plot_h = max(60, h - pad_t - pad_b)

        # Griglia orizzontale (0, 2, 4, 6, 7.2 soglia packer, 8)
        font_sm = QFont(get_mono_font_family(), 8)
        painter.setFont(font_sm)
        for val in (0, 2, 4, 6, 8):
            y = pad_t + plot_h * (1.0 - val / 8.0)
            painter.setPen(QPen(QColor(p["border"]), 1, Qt.PenStyle.DotLine))
            painter.drawLine(int(pad_l), int(y), int(pad_l + plot_w), int(y))
            painter.setPen(QColor(p["text_muted"]))
            painter.drawText(4, int(y + 4), f"{val:.0f}")

        # Linea soglia Packer (7.2)
        y_th = pad_t + plot_h * (1.0 - 7.2 / 8.0)
        painter.setPen(QPen(QColor("#EF4444"), 1.2, Qt.PenStyle.DashLine))
        painter.drawLine(int(pad_l), int(y_th), int(pad_l + plot_w), int(y_th))

        n = len(self.sections)
        step = plot_w / max(1, n)
        bar_w = max(10.0, min(42.0, step * 0.65))

        for i, (name, ent, _sz) in enumerate(self.sections):
            ent_c = max(0.0, min(8.0, float(ent)))
            bh = plot_h * (ent_c / 8.0)
            bx = pad_l + i * step + (step - bar_w) / 2.0
            by = pad_t + plot_h - bh

            if ent_c >= 7.2:
                col = QColor("#EF4444")
            elif ent_c >= 6.5:
                col = QColor("#F97316")
            else:
                col = QColor(p["accent"])

            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QBrush(col))
            painter.drawRoundedRect(QRectF(bx, by, bar_w, max(2.0, bh)), 3, 3)

            painter.setPen(QColor(p["text_main"]))
            painter.drawText(QRectF(bx - 6, by - 16, bar_w + 12, 14), Qt.AlignmentFlag.AlignCenter, f"{ent_c:.1f}")

            painter.setPen(QColor(p["text_muted"]))
            short = name[:10]
            painter.drawText(
                QRectF(pad_l + i * step, pad_t + plot_h + 6, step, 32),
                Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop,
                short,
            )

        painter.end()


class CpuFlagsQtBar(QFrame):
    """Barra compatta dei flag CPU (CF, ZF, SF, OF, PF, AF) cliccabili per invertirli live in GDB."""

    flagToggled = Signal(str, int)

    FLAG_BITS = (("CF", 0), ("PF", 2), ("AF", 4), ("ZF", 6), ("SF", 7), ("OF", 11))

    def __init__(self, theme_name: str = "dark", parent: QWidget | None = None):
        super().__init__(parent)
        self.theme_name = theme_name
        self.eflags_val: int = 0
        self.btns: Dict[str, QPushButton] = {}
        self.setObjectName("ElevatedBar")

        lay = QHBoxLayout(self)
        lay.setContentsMargins(6, 3, 6, 3)
        lay.setSpacing(4)
        lbl = QLabel("EFLAGS:")
        lbl.setObjectName("MutedLabel")
        lbl.setStyleSheet("font-weight: 700;")
        lay.addWidget(lbl)

        for fname, bit in self.FLAG_BITS:
            b = QPushButton(f"{fname}=0")
            b.setFixedHeight(22)
            b.clicked.connect(lambda _=False, fn=fname, bt=bit: self.flagToggled.emit(fn, bt))
            lay.addWidget(b)
            self.btns[fname] = b
        lay.addStretch()

    def update_eflags(self, eflags: int) -> None:
        self.eflags_val = int(eflags)
        p = get_palette(self.theme_name)
        for fname, bit in self.FLAG_BITS:
            is_set = bool((self.eflags_val >> bit) & 1)
            btn = self.btns[fname]
            btn.setText(f"{fname}={1 if is_set else 0}")
            if is_set:
                btn.setStyleSheet(
                    f"background-color: {p['flag_on_bg']}; color: {p['flag_on_fg']}; border: 1px solid {p['flag_on_fg']}; font-weight: 700; padding: 1px 6px;"
                )
            else:
                btn.setStyleSheet(
                    f"background-color: {p['flag_off_bg']}; color: {p['flag_off_fg']}; border: 1px solid {p['border']}; padding: 1px 6px;"
                )


class CSyntaxHighlighter(QSyntaxHighlighter):
    """Syntax highlighter C leggero per il decompilato Ghidra."""

    def __init__(self, doc, theme_name: str = "dark"):
        super().__init__(doc)
        self.theme_name = theme_name
        self._build_rules()

    def set_theme(self, theme_name: str) -> None:
        self.theme_name = theme_name
        self._build_rules()
        self.rehighlight()

    def _build_rules(self) -> None:
        p = get_palette(self.theme_name)
        self.rules: List[Tuple[re.Pattern, QTextCharFormat]] = []

        def _fmt(color: str, bold: bool = False) -> QTextCharFormat:
            f = QTextCharFormat()
            f.setForeground(QColor(color))
            if bold:
                f.setFontWeight(QFont.Weight.Bold)
            return f

        kw_re = re.compile(
            r"\b(?:if|else|while|for|do|switch|case|default|break|continue|return|goto|struct|union|enum|typedef|sizeof|const|static|extern|volatile|NULL|true|false)\b"
        )
        type_re = re.compile(
            r"\b(?:void|char|short|int|long|float|double|unsigned|signed|bool|size_t|uint\d+_t|int\d+_t|undefined\d*|byte|ushort|uint|ulong|ulonglong|longlong)\b"
        )
        num_re = re.compile(r"\b(?:0x[0-9a-fA-F]+|\d+)\b")
        str_re = re.compile(r'"(?:\\.|[^"\\])*"')
        cmt_re = re.compile(r"//[^\n]*")

        self.rules.append((kw_re, _fmt(p["c_kw"], bold=True)))
        self.rules.append((type_re, _fmt(p["c_type"])))
        self.rules.append((num_re, _fmt(p["c_num"])))
        self.rules.append((str_re, _fmt(p["c_str"])))
        self.rules.append((cmt_re, _fmt(p["c_cmt"])))

    def highlightBlock(self, text: str) -> None:
        for rx, fmt in self.rules:
            for m in rx.finditer(text):
                self.setFormat(m.start(), m.end() - m.start(), fmt)


class _LinearHexTable(QTableWidget):
    """QTableWidget con selezione lineare contigua a flusso (come testo / HxD), mai a rettangolo."""

    linearSelectionChanged = Signal(int, int)  # (anchor_off, cursor_off)

    def __init__(self, rows: int, cols: int, parent=None):
        super().__init__(rows, cols, parent)
        self._anchor_off: Optional[int] = None
        self._dragging: bool = False

    def _offset_at(self, pos, clamp: bool = False) -> Optional[int]:
        if self.rowCount() == 0:
            return None
        pt = pos
        if clamp:
            vp = self.viewport().rect()
            if pt.y() < vp.top():
                sb = self.verticalScrollBar()
                sb.setValue(sb.value() - 1)
            elif pt.y() > vp.bottom():
                sb = self.verticalScrollBar()
                sb.setValue(sb.value() + 1)
            cx = max(vp.left() + 1, min(pt.x(), vp.right() - 1))
            cy = max(vp.top() + 1, min(pt.y(), vp.bottom() - 1))
            from PySide6.QtCore import QPoint
            pt = QPoint(cx, cy)
        idx = self.indexAt(pt)
        if not idx.isValid():
            if not clamp:
                return None
            r = self.rowAt(pt.y())
            if r < 0:
                r = self.rowCount() - 1 if pt.y() > 0 else 0
            c = self.columnAt(pt.x())
            if c < 0:
                c = 15 if pt.x() > 0 else 0
            return r * 16 + c
        return idx.row() * 16 + idx.column()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            off = self._offset_at(event.position().toPoint(), clamp=False)
            if off is not None:
                if (event.modifiers() & Qt.KeyboardModifier.ShiftModifier) and self._anchor_off is not None:
                    self._dragging = True
                    self.linearSelectionChanged.emit(self._anchor_off, off)
                else:
                    self._anchor_off = off
                    self._dragging = True
                    self.linearSelectionChanged.emit(off, off)
                event.accept()
                return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if self._dragging and (event.buttons() & Qt.MouseButton.LeftButton) and self._anchor_off is not None:
            off = self._offset_at(event.position().toPoint(), clamp=True)
            if off is not None:
                self.linearSelectionChanged.emit(self._anchor_off, off)
                event.accept()
                return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._dragging = False
        super().mouseReleaseEvent(event)


class HexEditorQtWidget(QWidget):
    """Hex Editor a 2 tabelle sincronizzate (Hex 16 colonne | ASCII 16 colonne) stile HxD / ImHex.

    Supporta selezione lineare a flusso (da A a fine riga → righe intermedie → inizio riga B),
    sincronizzata in tempo reale tra Hex e ASCII, con scroll verticale sincronizzato e tasto destro.
    """

    contextMenuRequested = Signal(int, str, str, object)  # (addr, selected_text, fmt_hint, global_pos)
    cellDoubleClicked = Signal(int, str, str)             # (addr, selected_text, fmt_hint)

    def __init__(self, theme_name: str = "dark", font_size: int = 10, parent: QWidget | None = None):
        super().__init__(parent)
        self.theme_name = theme_name
        self.font_size = font_size
        self.base_addr: int = 0
        self.raw_bytes: bytes = b""
        self._syncing: bool = False
        self._sel_range: Optional[tuple[int, int]] = None
        self._mono = get_mono_font_family()

        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        lay.addWidget(self.splitter, 1)

        compact_qss = (
            "QTableWidget { border: none; gridline-color: transparent; }"
            "QTableWidget::item { padding: 0px; margin: 0px; border: none; }"
            "QHeaderView::section { padding: 1px 2px; border: none; }"
        )

        # Tabella 1: Hex (16 colonne 00..0F compatte, selezione lineare)
        self.hex_table = _LinearHexTable(0, 16)
        self.hex_table.setStyleSheet(compact_qss)
        self.hex_table.setHorizontalHeaderLabels([f"{i:02X}" for i in range(16)])
        self.hex_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.hex_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.hex_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectItems)
        self.hex_table.setShowGrid(False)
        self.hex_table.setWordWrap(False)
        self.hex_table.horizontalHeader().setMinimumSectionSize(16)
        self.hex_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        for c in range(16):
            self.hex_table.setColumnWidth(c, 22)
        self.hex_table.verticalHeader().setMinimumSectionSize(15)
        self.hex_table.verticalHeader().setDefaultSectionSize(17)
        self.hex_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.splitter.addWidget(self.hex_table)

        # Tabella 2: ASCII (16 colonne attaccate come testo leggibile, selezione lineare)
        self.ascii_table = _LinearHexTable(0, 16)
        self.ascii_table.setStyleSheet(compact_qss)
        self.ascii_table.setHorizontalHeaderLabels([f"{i:X}" for i in range(16)])
        self.ascii_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.ascii_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.ascii_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectItems)
        self.ascii_table.setShowGrid(False)
        self.ascii_table.setWordWrap(False)
        self.ascii_table.verticalHeader().setVisible(False)
        self.ascii_table.horizontalHeader().setMinimumSectionSize(8)
        self.ascii_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        for c in range(16):
            self.ascii_table.setColumnWidth(c, 10)
        self.ascii_table.verticalHeader().setMinimumSectionSize(15)
        self.ascii_table.verticalHeader().setDefaultSectionSize(17)
        self.ascii_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.splitter.addWidget(self.ascii_table)
        self.splitter.setSizes([445, 175])

        # Sincronizzazione scroll verticale bidirezionale
        self.hex_table.verticalScrollBar().valueChanged.connect(self.ascii_table.verticalScrollBar().setValue)
        self.ascii_table.verticalScrollBar().valueChanged.connect(self.hex_table.verticalScrollBar().setValue)

        # Selezione lineare a flusso sincronizzata istantaneamente su entrambe le tabelle
        self.hex_table.linearSelectionChanged.connect(self.select_linear_range)
        self.ascii_table.linearSelectionChanged.connect(self.select_linear_range)

        # Menu contestuale & doppio click su entrambe le tabelle
        self.hex_table.customContextMenuRequested.connect(lambda pos: self._emit_ctx(self.hex_table, "hex", pos))
        self.ascii_table.customContextMenuRequested.connect(lambda pos: self._emit_ctx(self.ascii_table, "ascii", pos))
        self.hex_table.cellDoubleClicked.connect(lambda r, c: self._emit_dbl("hex", r, c))
        self.ascii_table.cellDoubleClicked.connect(lambda r, c: self._emit_dbl("ascii", r, c))

    def select_linear_range(self, start_off: int, end_off: int) -> None:
        """Seleziona in modo lineare tutti i byte da min(start, end) a max(start, end) su Hex e ASCII."""
        if not self.raw_bytes:
            return
        max_off = len(self.raw_bytes) - 1
        lo = max(0, min(start_off, end_off))
        hi = min(max_off, max(start_off, end_off))
        if lo > hi:
            return
        self._sel_range = (lo, hi)

        r1, c1 = divmod(lo, 16)
        r2, c2 = divmod(hi, 16)

        self._syncing = True
        try:
            for tbl in (self.hex_table, self.ascii_table):
                tbl._anchor_off = start_off
                mdl = tbl.model()
                sel = QItemSelection()
                if r1 == r2:
                    sel.select(mdl.index(r1, c1), mdl.index(r2, c2))
                else:
                    # 1. Da (r1, c1) fino a fine riga r1
                    sel.select(mdl.index(r1, c1), mdl.index(r1, 15))
                    # 2. Tutte le righe intermedie complete
                    if r2 - r1 > 1:
                        sel.select(mdl.index(r1 + 1, 0), mdl.index(r2 - 1, 15))
                    # 3. Da inizio riga r2 fino a (r2, c2)
                    sel.select(mdl.index(r2, 0), mdl.index(r2, c2))
                tbl.selectionModel().select(sel, QItemSelectionModel.SelectionFlag.ClearAndSelect)
        finally:
            self._syncing = False

    def set_theme(self, theme_name: str, font_size: int) -> None:
        self.theme_name = theme_name
        self.font_size = font_size
        if self.raw_bytes:
            self.set_data(self.base_addr, self.raw_bytes)

    def set_data(self, base_addr: int, data: bytes) -> None:
        self.base_addr = int(base_addr)
        self.raw_bytes = bytes(data or b"")
        self._syncing = True
        try:
            self.hex_table.clearContents()
            self.ascii_table.clearContents()
            n_rows = (len(self.raw_bytes) + 15) // 16
            self.hex_table.setRowCount(n_rows)
            self.ascii_table.setRowCount(n_rows)

            p = get_palette(self.theme_name)
            f_mono = QFont(self._mono, max(8, self.font_size - 1))
            c_zero = QColor(p["text_muted"])
            c_norm = QColor(p["text_main"])
            c_print = QColor(p["accent_fg"])

            vlabels = []
            for r in range(n_rows):
                row_addr = self.base_addr + r * 16
                vlabels.append(f"0x{row_addr:08x}")
                for c in range(16):
                    idx = r * 16 + c
                    if idx >= len(self.raw_bytes):
                        continue
                    b = self.raw_bytes[idx]
                    hi = QTableWidgetItem(f"{b:02x}")
                    hi.setFont(f_mono)
                    hi.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    hi.setForeground(c_zero if b == 0 else (c_print if 32 <= b <= 126 else c_norm))
                    self.hex_table.setItem(r, c, hi)

                    ch = chr(b) if 32 <= b <= 126 else "."
                    ai = QTableWidgetItem(ch)
                    ai.setFont(f_mono)
                    ai.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    ai.setForeground(c_print if 32 <= b <= 126 else c_zero)
                    self.ascii_table.setItem(r, c, ai)
            self.hex_table.setVerticalHeaderLabels(vlabels)
        finally:
            self._syncing = False

    def _sync_selection(self, src: QTableWidget, dst: QTableWidget) -> None:
        if self._syncing:
            return
        self._syncing = True
        try:
            dst_sm = dst.selectionModel()
            dst_sm.clearSelection()
            for idx in src.selectedIndexes():
                m_idx = dst.model().index(idx.row(), idx.column())
                dst_sm.select(m_idx, QItemSelectionModel.SelectionFlag.Select)
        finally:
            self._syncing = False

    def get_selection_payload(self, fmt_hint: str = "hex") -> tuple[Optional[int], str]:
        """Restituisce `(indirizzo_iniziale, testo_selezionato)` dai byte selezionati."""
        idxs = sorted({(i.row() * 16 + i.column()) for i in self.hex_table.selectedIndexes() if (i.row() * 16 + i.column()) < len(self.raw_bytes)})
        if not idxs:
            return (self.base_addr if self.raw_bytes else None), ""
        start_off = idxs[0]
        sel_bytes = bytes(self.raw_bytes[i] for i in idxs)
        if fmt_hint == "ascii":
            txt = "".join(chr(b) if 32 <= b <= 126 else "." for b in sel_bytes)
        else:
            txt = " ".join(f"{b:02x}" for b in sel_bytes)
        return self.base_addr + start_off, txt

    def _emit_ctx(self, tbl: QTableWidget, fmt_hint: str, pos) -> None:
        it = tbl.itemAt(pos)
        if it and not it.isSelected():
            off = it.row() * 16 + it.column()
            self.select_linear_range(off, off)
        addr, txt = self.get_selection_payload(fmt_hint)
        if addr is not None:
            self.contextMenuRequested.emit(addr, txt, fmt_hint, tbl.viewport().mapToGlobal(pos))

    def _emit_dbl(self, fmt_hint: str, r: int, c: int) -> None:
        off = r * 16 + c
        if off < len(self.raw_bytes):
            addr, txt = self.get_selection_payload(fmt_hint)
            self.cellDoubleClicked.emit(addr if addr is not None else self.base_addr + off, txt, fmt_hint)

    def to_plain_text(self) -> str:
        lines = []
        for off in range(0, len(self.raw_bytes), 16):
            chunk = self.raw_bytes[off:off + 16]
            hx = " ".join(f"{b:02x}" for b in chunk)
            asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            lines.append(f"0x{self.base_addr + off:08x}  {hx:<47s}  |{asc}|")
        return "\n".join(lines)
