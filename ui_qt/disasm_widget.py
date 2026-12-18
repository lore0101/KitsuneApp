"""Widget Disassembly virtualizzato Qt6 ad alte prestazioni (QAbstractTableModel + QTableView).

Supporta decine di migliaia di istruzioni a 60 FPS senza lag, con:
- Evidenziazione $rip (verde), Breakpoint (rosso ●), Patch ASM (viola ✎), intestazioni funzione
- Colorazione mnemonici (call, branch, ret, nop) e commenti inline
- Cronologia navigazione (Backspace / Alt+Left), salto indirizzo, doppio click su call/jmp
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPointF, QRect, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QFontMetrics, QKeySequence, QPainter, QPen, QPolygonF, QShortcut
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QStyle, QStyledItemDelegate, QTableView, QWidget

from other_tools.theme_palette import get_mono_font_family, get_palette


_ASM_TOKEN_RE = re.compile(
    r"(?P<hex>0x[0-9a-fA-F]+)"
    r"|(?P<reg>\b(?:r[a-d]x|e[a-d]x|[a-d]x|[a-d][hl]|r[sd]i|e[sd]i|[sd]i|[sd]il|r[bs]p|e[bs]p|[bs]p|[bs]pl|rip|eip|r(?:[89]|1[0-5])[dwb]?|xmm\d+|ymm\d+|fs|gs|cs|ds|es|ss)\b)"
    r"|(?P<kw>\b(?:QWORD|DWORD|WORD|BYTE|XMMWORD|PTR)\b)"
    r"|(?P<num>\b\d+\b)"
)

_MNEM_CAT = {
    "push": "stack_param", "pop": "stack_param", "leave": "stack_param", "enter": "stack_param",
    "mov": "data_move", "movzx": "data_move", "movsx": "data_move", "movsxd": "data_move",
    "movabs": "data_move", "lea": "data_move", "xchg": "data_move", "cmove": "data_move", "cmovne": "data_move",
    "add": "alu_logic", "sub": "alu_logic", "imul": "alu_logic", "mul": "alu_logic", "div": "alu_logic",
    "idiv": "alu_logic", "inc": "alu_logic", "dec": "alu_logic", "neg": "alu_logic", "not": "alu_logic",
    "xor": "alu_logic", "and": "alu_logic", "or": "alu_logic", "shl": "alu_logic", "shr": "alu_logic",
    "sar": "alu_logic", "sal": "alu_logic", "rol": "alu_logic", "ror": "alu_logic", "cdqe": "alu_logic",
    "cmp": "compare", "test": "compare", "ucomiss": "compare", "ucomisd": "compare", "bt": "compare",
    "call": "control_flow", "jmp": "control_flow", "ret": "control_flow", "retn": "control_flow",
    "syscall": "control_flow", "int": "control_flow", "hlt": "control_flow",
}


@dataclass(slots=True)
class JumpArc:
    src_row: int
    dst_row: int
    kind: str      # "cond" | "uncond"
    is_loop: bool  # True se salto all'indietro (dst_row < src_row)
    lane: int = 0


def evaluate_x86_branch(mnemonic: str, eflags: int) -> Optional[bool]:
    """Valuta live se un salto condizionale x86/x64 verrà PRESO (True) o NON PRESO (False) dai flag CPU."""
    m = (mnemonic or "").strip().lower()
    if not m:
        return None
    cf = bool(eflags & (1 << 0))
    pf = bool(eflags & (1 << 2))
    zf = bool(eflags & (1 << 6))
    sf = bool(eflags & (1 << 7))
    of = bool(eflags & (1 << 11))
    table = {
        "je": zf, "jz": zf,
        "jne": not zf, "jnz": not zf,
        "ja": (not cf) and (not zf), "jnbe": (not cf) and (not zf),
        "jae": not cf, "jnb": not cf, "jnc": not cf,
        "jb": cf, "jnae": cf, "jc": cf,
        "jbe": cf or zf, "jna": cf or zf,
        "jg": (not zf) and (sf == of), "jnle": (not zf) and (sf == of),
        "jge": sf == of, "jnl": sf == of,
        "jl": sf != of, "jnge": sf != of,
        "jle": zf or (sf != of), "jng": zf or (sf != of),
        "js": sf, "jns": not sf,
        "jo": of, "jno": not of,
        "jp": pf, "jpe": pf, "jnp": not pf, "jpo": not pf,
    }
    return table.get(m)


def compute_jump_arcs(
    rows: List[Dict[str, Any]],
    addr_to_row: Dict[int, int],
    max_lanes: int = 6,
    max_span_rows: int = 600,
) -> List[JumpArc]:
    """Calcola gli archi di salto intra-funzione con corsie verticali non sovrapposte."""
    by_func: Dict[Any, List[JumpArc]] = {}
    for idx, r in enumerate(rows):
        if r.get("kind") != "insn":
            continue
        bkind = r.get("branch_kind", "seq")
        if bkind not in ("cond", "uncond"):
            continue
        tgt = r.get("target_addr")
        if tgt is None:
            continue
        try:
            tgt_int = int(tgt, 16) if isinstance(tgt, str) else int(tgt)
        except (ValueError, TypeError):
            continue
        dst_idx = addr_to_row.get(tgt_int)
        if dst_idx is None or dst_idx == idx:
            continue
        if abs(dst_idx - idx) > max_span_rows:
            continue
        fa_src = r.get("func_addr")
        fa_dst = rows[dst_idx].get("func_addr")
        if fa_src is not None and fa_dst is not None and fa_src != fa_dst:
            continue
        fkey = fa_src if fa_src is not None else "global"
        by_func.setdefault(fkey, []).append(
            JumpArc(src_row=idx, dst_row=dst_idx, kind=bkind, is_loop=(dst_idx < idx))
        )

    all_arcs: List[JumpArc] = []
    for f_arcs in by_func.values():
        f_arcs.sort(key=lambda a: (abs(a.dst_row - a.src_row), min(a.src_row, a.dst_row)))
        lane_intervals: List[List[Tuple[int, int]]] = [[] for _ in range(max_lanes)]
        for arc in f_arcs:
            lo = min(arc.src_row, arc.dst_row)
            hi = max(arc.src_row, arc.dst_row)
            chosen = max_lanes - 1
            for ln_i in range(max_lanes):
                if all(hi < o_lo or lo > o_hi for o_lo, o_hi in lane_intervals[ln_i]):
                    chosen = ln_i
                    break
            arc.lane = chosen
            lane_intervals[chosen].append((lo, hi))
        all_arcs.extend(f_arcs)
    return all_arcs


class _JumpGutterWidget(QWidget):
    """Margine sinistro del Disassembly che disegna le frecce di salto (Verde=Cond, Arancio=Loop, Blu=JMP)."""

    GUTTER_WIDTH = 56

    def __init__(self, view: "DisasmQtView"):
        super().__init__(view)
        self._view = view
        self._click_targets: List[Tuple[float, int]] = []
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        model = self._view.disasm_model
        p = get_palette(model.theme_name)
        rect = self.rect()
        painter.fillRect(rect, QColor(p["bg_header"]))
        painter.setPen(QPen(QColor(p["border"]), 1))
        painter.drawLine(rect.right(), rect.top(), rect.right(), rect.bottom())

        self._click_targets.clear()
        arcs = model.jump_arcs
        if not arcs or not model.rows:
            return

        vp_h = self._view.viewport().height()
        top_row = self._view.rowAt(0)
        if top_row < 0:
            top_row = 0
        bot_row = self._view.rowAt(max(0, vp_h - 1))
        if bot_row < 0:
            bot_row = len(model.rows) - 1

        vis_arcs = [
            a for a in arcs
            if max(a.src_row, a.dst_row) >= top_row and min(a.src_row, a.dst_row) <= bot_row
        ]
        if not vis_arcs:
            return

        is_dark = model.theme_name == "dark"
        col_loop = QColor("#FB923C" if is_dark else "#EA580C")
        col_cond = QColor("#22C55E" if is_dark else "#16A34A")
        col_jmp = QColor("#38BDF8" if is_dark else "#2563EB")
        col_dim_loop = QColor("#9A3412" if is_dark else "#FDBA74")
        col_dim_cond = QColor("#15803D" if is_dark else "#86EFAC")
        col_dim_jmp = QColor("#1D4ED8" if is_dark else "#93C5FD")

        sel_row = self._view.currentIndex().row() if self._view.currentIndex().isValid() else None
        rip_row = model.addr_to_row.get(model.rip_addr) if model.rip_addr is not None else None
        focus_rows = {r for r in (sel_row, rip_row) if r is not None}
        has_active = any((a.src_row in focus_rows or a.dst_row in focus_rows) for a in vis_arcs)

        vis_arcs.sort(key=lambda a: (1 if (a.src_row in focus_rows or a.dst_row in focus_rows) else 0, -a.lane))

        def _row_y(r_idx: int) -> Tuple[float, bool]:
            if r_idx < top_row:
                return -8.0, False
            if r_idx > bot_row:
                return float(vp_h + 8), False
            y0 = self._view.rowViewportPosition(r_idx)
            rh = self._view.rowHeight(r_idx)
            return float(y0 + rh * 0.5), True

        right_x = float(self.GUTTER_WIDTH - 4)
        for arc in vis_arcs:
            sy, src_on = _row_y(arc.src_row)
            dy, dst_on = _row_y(arc.dst_row)
            is_active = (arc.src_row in focus_rows) or (arc.dst_row in focus_rows)

            if arc.is_loop:
                col = col_loop if (is_active or not has_active) else col_dim_loop
            elif arc.kind == "cond":
                col = col_cond if (is_active or not has_active) else col_dim_cond
            else:
                col = col_jmp if (is_active or not has_active) else col_dim_jmp

            pen = QPen(col, 2.2 if is_active else 1.2)
            if arc.kind == "cond" and not arc.is_loop and not is_active:
                pen.setStyle(Qt.PenStyle.DashLine)
            painter.setPen(pen)

            lane_x = max(5.0, right_x - 8.0 - arc.lane * 7.5)
            sy_adj = sy - 1.5 if (src_on and dst_on and abs(sy - dy) > 6) else sy
            dy_adj = dy + 1.5 if (src_on and dst_on and abs(sy - dy) > 6) else dy

            # Spezzata ortogonale: origine -> corsia -> destinazione
            painter.drawLine(QPointF(right_x - 2.0, sy_adj), QPointF(lane_x, sy_adj))
            painter.drawLine(QPointF(lane_x, sy_adj), QPointF(lane_x, dy_adj))
            painter.drawLine(QPointF(lane_x, dy_adj), QPointF(right_x - 1.0, dy_adj))

            if src_on:
                painter.setBrush(QBrush(col))
                r_dot = 2.6 if is_active else 1.8
                painter.drawEllipse(QPointF(right_x - 3.0, sy_adj), r_dot, r_dot)
                self._click_targets.append((sy_adj, arc.dst_row))

            if dst_on:
                # Punta freccia verso destra (verso l'istruzione target)
                arrow = QPolygonF([
                    QPointF(right_x + 1.0, dy_adj),
                    QPointF(right_x - 5.0, dy_adj - 3.2),
                    QPointF(right_x - 5.0, dy_adj + 3.2),
                ])
                painter.setBrush(QBrush(col))
                painter.drawPolygon(arrow)
                self._click_targets.append((dy_adj, arc.src_row))

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._click_targets:
            ey = float(event.position().y())
            best_row = None
            best_dist = 16.0
            for ty, target_row in self._click_targets:
                d = abs(ey - ty)
                if d < best_dist:
                    best_dist = d
                    best_row = target_row
            if best_row is not None and 0 <= best_row < len(self._view.disasm_model.rows):
                r = self._view.disasm_model.rows[best_row]
                a = r.get("addr_int")
                if a is not None:
                    self._view.jump_to_address(int(a), push_history=True)
                    event.accept()
                    return
        super().mousePressEvent(event)


class AsmSyntaxDelegate(QStyledItemDelegate):
    """Disegna ogni istruzione Assembly colorando mnemonico (mov/sub/test/cmp/call/jmp), registri e numeri hex."""

    def __init__(self, model: "DisasmTableModel", parent=None):
        super().__init__(parent)
        self._model = model

    def paint(self, painter: QPainter, option, index: QModelIndex) -> None:
        row = self._model.rows[index.row()]
        if row.get("kind") != "insn":
            super().paint(painter, option, index)
            return

        p = get_palette(self._model.theme_name)
        painter.save()
        # Sfondo (selezione o marker $rip/BP/Patch)
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(option.rect, QColor(p["tree_sel_bg"]))
        else:
            bg = self._model.data(index, Qt.ItemDataRole.BackgroundRole)
            if isinstance(bg, QBrush):
                painter.fillRect(option.rect, bg)

        code = str(row.get("code", "") or "")
        parts = code.split(None, 1)
        mnem = parts[0] if parts else ""
        ops = parts[1] if len(parts) > 1 else ""

        base_font = QFont(self._model._mono, self._model.font_size)
        bold_font = QFont(self._model._mono, self._model.font_size, QFont.Weight.Bold)
        fm = QFontMetrics(base_font)
        x = option.rect.left() + 6
        y = option.rect.top() + (option.rect.height() + fm.ascent() - fm.descent()) // 2

        # 1. Mnemonico colorato per categoria (mov, sub, test, cmp, call, jmp, push, pop...)
        ml = mnem.lower()
        cat = _MNEM_CAT.get(ml)
        if cat is None and (ml.startswith("j") or ml.startswith("loop") or ml.startswith("set")):
            cat = "control_flow"
        asm_cols = p.get("asm_colors", {})
        if ml == "nop":
            mcol = p["text_muted"]
        elif cat and cat in asm_cols:
            mcol = asm_cols[cat]
        else:
            mcol = p["text_main"]

        painter.setFont(bold_font)
        painter.setPen(QColor(mcol))
        mnem_pad = f"{mnem:<8s}" if ops else mnem
        painter.drawText(x, y, mnem_pad)
        x += QFontMetrics(bold_font).horizontalAdvance(mnem_pad)

        # 2. Operandi colorati token-per-token (registri, numeri hex, PTR)
        if ops:
            painter.setFont(base_font)
            pos = 0
            for m in _ASM_TOKEN_RE.finditer(ops):
                if m.start() > pos:
                    plain = ops[pos:m.start()]
                    painter.setPen(QColor(p["text_main"]))
                    painter.drawText(x, y, plain)
                    x += fm.horizontalAdvance(plain)
                tok = m.group(0)
                if m.group("hex") or m.group("num"):
                    painter.setPen(QColor(p["asm_num"]))
                elif m.group("reg"):
                    painter.setPen(QColor(p["asm_reg"]))
                else:
                    painter.setPen(QColor(p["text_muted"]))
                painter.drawText(x, y, tok)
                x += fm.horizontalAdvance(tok)
                pos = m.end()
            if pos < len(ops):
                tail = ops[pos:]
                painter.setPen(QColor(p["text_main"]))
                painter.drawText(x, y, tail)

        painter.restore()


class DisasmTableModel(QAbstractTableModel):
    """Modello virtuale zero-copia per le righe del disassembly (header funzioni + istruzioni)."""

    COLS = ("mark", "addr", "insn", "comment")

    def __init__(self, theme_name: str = "dark", font_size: int = 10, parent=None):
        super().__init__(parent)
        self.theme_name = theme_name
        self.font_size = font_size
        self.rows: List[Dict[str, Any]] = []
        self.addr_to_row: Dict[int, int] = {}
        self.jump_arcs: List[JumpArc] = []
        self.rip_addr: Optional[int] = None
        self.bp_addrs: Set[int] = set()
        self.patch_addrs: Set[int] = set()
        self.bookmark_addrs: Set[int] = set()
        self.comments_by_addr: Dict[int, str] = {}
        self._mono = get_mono_font_family()

    def set_theme(self, theme_name: str, font_size: int) -> None:
        self.theme_name = theme_name
        self.font_size = font_size
        if self.rows:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self.rows) - 1, 3))

    def set_rows(
        self,
        rows: List[Dict[str, Any]],
        bp_addrs: Optional[Set[int]] = None,
        patch_addrs: Optional[Set[int]] = None,
        comments: Optional[Dict[int, str]] = None,
        rip_addr: Optional[int] = None,
        bookmark_addrs: Optional[Set[int]] = None,
    ) -> None:
        self.beginResetModel()
        self.rows = rows
        self.addr_to_row = {}
        for idx, r in enumerate(rows):
            a = r.get("addr_int")
            if a is not None and r.get("kind") == "insn":
                self.addr_to_row[a] = idx
        if bp_addrs is not None:
            self.bp_addrs = set(bp_addrs)
        if patch_addrs is not None:
            self.patch_addrs = set(patch_addrs)
        if bookmark_addrs is not None:
            self.bookmark_addrs = set(bookmark_addrs)
        if comments is not None:
            self.comments_by_addr = dict(comments)
        self.rip_addr = rip_addr
        self.jump_arcs = compute_jump_arcs(self.rows, self.addr_to_row)
        self.endResetModel()

    def update_markers(
        self,
        rip_addr: Optional[int] = None,
        bp_addrs: Optional[Set[int]] = None,
        patch_addrs: Optional[Set[int]] = None,
        comments: Optional[Dict[int, str]] = None,
        bookmark_addrs: Optional[Set[int]] = None,
    ) -> None:
        if rip_addr is not None or self.rip_addr is not None:
            self.rip_addr = rip_addr
        if bp_addrs is not None:
            self.bp_addrs = set(bp_addrs)
        if patch_addrs is not None:
            self.patch_addrs = set(patch_addrs)
        if bookmark_addrs is not None:
            self.bookmark_addrs = set(bookmark_addrs)
        if comments is not None:
            self.comments_by_addr = dict(comments)
        if self.rows:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self.rows) - 1, 3))

    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else 4

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        col = index.column()
        p = get_palette(self.theme_name)
        is_hdr = row.get("kind") == "header"
        st_addr = row.get("static_addr")
        addr_int = row.get("addr_int")

        if role == Qt.ItemDataRole.FontRole:
            f = QFont(self._mono, self.font_size)
            if is_hdr or (addr_int is not None and addr_int == self.rip_addr):
                f.setBold(True)
            return f

        if role == Qt.ItemDataRole.DisplayRole:
            if is_hdr:
                if col == 1:
                    return row.get("addr_hex", "")
                if col == 2:
                    return f"; === {row.get('title', '')} ==="
                return ""
            if col == 0:
                marks = []
                if addr_int is not None and addr_int == self.rip_addr:
                    marks.append("▶")
                if st_addr in self.bp_addrs or addr_int in self.bp_addrs:
                    marks.append("●")
                if st_addr in self.patch_addrs:
                    marks.append("✎")
                if st_addr in self.bookmark_addrs or addr_int in self.bookmark_addrs:
                    marks.append("★")
                return "".join(marks)
            if col == 1:
                return row.get("addr_hex", "")
            if col == 2:
                return row.get("code", "")
            if col == 3:
                parts = []
                auto_c = row.get("auto_comment", "")
                if auto_c:
                    parts.append(auto_c)
                uc = self.comments_by_addr.get(st_addr, "") if st_addr is not None else ""
                if uc:
                    parts.append(f"; {uc}")
                return "  ".join(parts)

        if role == Qt.ItemDataRole.BackgroundRole:
            if is_hdr:
                return QBrush(QColor(p["func_bg"]))
            if addr_int is not None and addr_int == self.rip_addr:
                return QBrush(QColor(p["pc_bg"]))
            if st_addr in self.bp_addrs or addr_int in self.bp_addrs:
                return QBrush(QColor(p["bp_bg"]))
            if st_addr in self.patch_addrs:
                return QBrush(QColor(p["patch_bg"]))
            return None

        if role == Qt.ItemDataRole.ForegroundRole:
            if is_hdr:
                return QBrush(QColor(p["func_fg"]))
            if col == 0:
                if addr_int is not None and addr_int == self.rip_addr:
                    return QBrush(QColor(p["success_fg"]))
                if st_addr in self.bp_addrs or addr_int in self.bp_addrs:
                    return QBrush(QColor("#EF4444"))
                if st_addr in self.patch_addrs:
                    return QBrush(QColor(p["patch_fg"]))
                if st_addr in self.bookmark_addrs or addr_int in self.bookmark_addrs:
                    return QBrush(QColor("#F59E0B"))
                return QBrush(QColor(p["text_muted"]))
            if col == 1:
                return QBrush(QColor(p["asm_addr"]))
            if col == 2:
                mnem = row.get("mnemonic", "").lower()
                if mnem == "call":
                    return QBrush(QColor(p["accent_fg"]))
                if mnem.startswith("j") or mnem.startswith("loop"):
                    return QBrush(QColor(p["orange_fg"]))
                if mnem in ("ret", "retn", "hlt", "syscall", "int"):
                    return QBrush(QColor("#EF4444"))
                if mnem == "nop":
                    return QBrush(QColor(p["text_muted"]))
                return QBrush(QColor(p["text_main"]))
            if col == 3:
                return QBrush(QColor(p["asm_cmt"]))

        if role == Qt.ItemDataRole.TextAlignmentRole and col == 0:
            return int(Qt.AlignmentFlag.AlignCenter)

        return None


class DisasmQtView(QTableView):
    """Vista Disassembly Qt6 con navigazione rapida, cronologia e segnali puliti."""

    rowSelected = Signal(dict)
    rowDoubleClicked = Signal(dict)
    contextMenuRequested = Signal(dict, object)

    def __init__(self, theme_name: str = "dark", font_size: int = 10, parent: QWidget | None = None):
        super().__init__(parent)
        self.disasm_model = DisasmTableModel(theme_name, font_size, self)
        self.setModel(self.disasm_model)
        self.history: List[int] = []

        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setShowGrid(False)
        self.setAlternatingRowColors(False)
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(20)
        self.horizontalHeader().setVisible(False)
        self.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.setColumnWidth(0, 36)
        self.setColumnWidth(2, 360)
        self.setItemDelegateForColumn(2, AsmSyntaxDelegate(self.disasm_model, self))
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

        # Gutter sinistro per le frecce di salto (VERO/FALSO/Loop/JMP)
        self._jump_gutter = _JumpGutterWidget(self)
        self.setViewportMargins(_JumpGutterWidget.GUTTER_WIDTH, 0, 0, 0)
        self.verticalScrollBar().valueChanged.connect(lambda _v: self._jump_gutter.update())
        self.disasm_model.modelReset.connect(self._jump_gutter.update)
        self.disasm_model.dataChanged.connect(lambda *_: self._jump_gutter.update())

        self.selectionModel().currentRowChanged.connect(self._on_row_changed)
        self.doubleClicked.connect(self._on_double_click)
        self.customContextMenuRequested.connect(self._on_ctx_menu)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        cr = self.contentsRect()
        self._jump_gutter.setGeometry(
            QRect(cr.left(), cr.top(), _JumpGutterWidget.GUTTER_WIDTH, cr.height())
        )
        self._jump_gutter.update()

    def set_theme(self, theme_name: str, font_size: int) -> None:
        self.disasm_model.set_theme(theme_name, font_size)
        self.verticalHeader().setDefaultSectionSize(max(18, font_size + 10))
        self._jump_gutter.update()

    def current_row_dict(self) -> Optional[Dict[str, Any]]:
        idx = self.currentIndex()
        if idx.isValid() and 0 <= idx.row() < len(self.disasm_model.rows):
            return self.disasm_model.rows[idx.row()]
        return None

    def jump_to_address(self, addr: int, push_history: bool = True) -> bool:
        row_idx = self.disasm_model.addr_to_row.get(addr)
        if row_idx is None:
            # Cerca la riga header o istruzione più vicina
            for i, r in enumerate(self.disasm_model.rows):
                if r.get("addr_int") == addr or r.get("static_addr") == addr:
                    row_idx = i
                    break
        if row_idx is None:
            return False
        if push_history:
            cur = self.current_row_dict()
            if cur and cur.get("addr_int") is not None and cur.get("addr_int") != addr:
                self.history.append(int(cur["addr_int"]))
                if len(self.history) > 100:
                    self.history.pop(0)
        idx = self.disasm_model.index(row_idx, 0)
        self.setCurrentIndex(idx)
        self.scrollTo(idx, QAbstractItemView.ScrollHint.PositionAtCenter)
        return True

    def navigate_back(self) -> bool:
        while self.history:
            prev = self.history.pop()
            if self.jump_to_address(prev, push_history=False):
                return True
        return False

    def find_text(self, query: str) -> bool:
        q = (query or "").strip().lower()
        if not q or not self.disasm_model.rows:
            return False
        start = (self.currentIndex().row() + 1) if self.currentIndex().isValid() else 0
        n = len(self.disasm_model.rows)
        for offset in range(n):
            i = (start + offset) % n
            r = self.disasm_model.rows[i]
            hay = f"{r.get('addr_hex', '')} {r.get('code', '')} {r.get('title', '')} {r.get('auto_comment', '')}".lower()
            if q in hay:
                idx = self.disasm_model.index(i, 0)
                self.setCurrentIndex(idx)
                self.scrollTo(idx, QAbstractItemView.ScrollHint.PositionAtCenter)
                return True
        return False

    def _on_row_changed(self, current: QModelIndex, _prev: QModelIndex) -> None:
        self._jump_gutter.update()
        if current.isValid() and 0 <= current.row() < len(self.disasm_model.rows):
            self.rowSelected.emit(self.disasm_model.rows[current.row()])

    def _on_double_click(self, index: QModelIndex) -> None:
        if index.isValid() and 0 <= index.row() < len(self.disasm_model.rows):
            self.rowDoubleClicked.emit(self.disasm_model.rows[index.row()])

    def _on_ctx_menu(self, pos) -> None:
        idx = self.indexAt(pos)
        if idx.isValid():
            self.setCurrentIndex(idx)
            self.contextMenuRequested.emit(self.disasm_model.rows[idx.row()], self.viewport().mapToGlobal(pos))
