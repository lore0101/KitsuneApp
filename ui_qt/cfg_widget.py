"""Control Flow Graph (CFG) Qt6 hardware-accelerated su QGraphicsView / QGraphicsScene.

Riutilizza al 100% `static_engine.cfg_engine.FunctionCfg` e `CfgBuilder`:
- Zoom fluido con rotella mouse, Pan con drag, Fit to View, Centra su $rip
- Basic Block nitidi con header colorato, istruzioni ASM / ASM+C / C e highlight live $rip
- Frecce ortogonali: Verde (VERO), Rosso (FALSO), Blu (JMP) + etichetta LOOP sui back-edge
"""

from __future__ import annotations

import html
import math
import re
from typing import Dict, List, Optional

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsPathItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsTextItem,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from static_engine.cfg_engine import FunctionCfg
from other_tools.theme_palette import get_mono_font_family, get_palette
from ui_qt.disasm_widget import _ASM_TOKEN_RE, _MNEM_CAT


_C_TOKEN_RE = re.compile(
    r"(?P<cmt>//[^\n]*)"
    r'|(?P<str>"(?:\\.|[^"\\])*")'
    r"|(?P<kw>\b(?:if|else|while|for|do|switch|case|default|break|continue|return|goto|struct|union|enum|typedef|sizeof|const|static|extern|volatile|NULL|true|false)\b)"
    r"|(?P<type>\b(?:void|char|short|int|long|float|double|unsigned|signed|bool|size_t|uint\d+_t|int\d+_t|undefined\d*|byte|ushort|uint|ulong|ulonglong|longlong)\b)"
    r"|(?P<num>\b(?:0x[0-9a-fA-F]+|\d+)\b)"
)


def format_asm_line_html(
    display_addr: str,
    code: str,
    theme_name: str = "dark",
    is_rip: bool = False,
    is_patched: bool = False,
) -> str:
    """Colora una riga Assembly con la stessa palette della vista Disassembly standard."""
    p = get_palette(theme_name)
    prefix = f"<span style='color:{p['success_fg']};font-weight:700;'>▶ </span>" if is_rip else "&nbsp;&nbsp;"
    addr_col = p["success_fg"] if is_rip else p["asm_addr"]
    addr_html = f"<span style='color:{addr_col};'>{html.escape(display_addr)}</span>&nbsp;&nbsp;"

    trimmed = (code or "")[:44]
    parts = trimmed.split(None, 1)
    mnem = parts[0] if parts else ""
    ops = parts[1] if len(parts) > 1 else ""

    ml = mnem.lower()
    cat = _MNEM_CAT.get(ml)
    if cat is None and (ml.startswith("j") or ml.startswith("loop") or ml.startswith("set")):
        cat = "control_flow"
    asm_cols = p.get("asm_colors", {})
    if is_patched:
        mcol = p["patch_fg"]
    elif ml == "nop":
        mcol = p["text_muted"]
    elif cat and cat in asm_cols:
        mcol = asm_cols[cat]
    else:
        mcol = p["text_main"]

    mnem_pad = html.escape(f"{mnem:<8s}" if ops else mnem).replace(" ", "&nbsp;")
    out_parts = [prefix, addr_html, f"<span style='color:{mcol};font-weight:700;'>{mnem_pad}</span>"]

    if ops:
        pos = 0
        for m in _ASM_TOKEN_RE.finditer(ops):
            if m.start() > pos:
                plain = html.escape(ops[pos:m.start()]).replace(" ", "&nbsp;")
                out_parts.append(f"<span style='color:{p['text_main']};'>{plain}</span>")
            tok = html.escape(m.group(0)).replace(" ", "&nbsp;")
            if m.group("hex") or m.group("num"):
                tcol = p["asm_num"]
            elif m.group("reg"):
                tcol = p["asm_reg"]
            else:
                tcol = p["text_muted"]
            out_parts.append(f"<span style='color:{tcol};'>{tok}</span>")
            pos = m.end()
        if pos < len(ops):
            tail = html.escape(ops[pos:]).replace(" ", "&nbsp;")
            out_parts.append(f"<span style='color:{p['text_main']};'>{tail}</span>")

    return "".join(out_parts)


def format_c_line_html(text: str, theme_name: str = "dark", as_comment: bool = False) -> str:
    """Colora una riga C nel CFG con la stessa palette di CSyntaxHighlighter (Ghidra)."""
    p = get_palette(theme_name)
    raw = (text or "")[:58]
    if as_comment:
        esc = html.escape(f"// {raw[:54]}").replace(" ", "&nbsp;")
        return f"<span style='color:{p['c_cmt']};font-style:italic;'>{esc}</span>"

    out_parts: List[str] = []
    pos = 0
    for m in _C_TOKEN_RE.finditer(raw):
        if m.start() > pos:
            plain = html.escape(raw[pos:m.start()]).replace(" ", "&nbsp;")
            out_parts.append(f"<span style='color:{p['text_main']};'>{plain}</span>")
        tok = html.escape(m.group(0)).replace(" ", "&nbsp;")
        if m.group("cmt"):
            out_parts.append(f"<span style='color:{p['c_cmt']};'>{tok}</span>")
        elif m.group("str"):
            out_parts.append(f"<span style='color:{p['c_str']};'>{tok}</span>")
        elif m.group("kw"):
            out_parts.append(f"<span style='color:{p['c_kw']};font-weight:700;'>{tok}</span>")
        elif m.group("type"):
            out_parts.append(f"<span style='color:{p['c_type']};'>{tok}</span>")
        else:
            out_parts.append(f"<span style='color:{p['c_num']};'>{tok}</span>")
        pos = m.end()
    if pos < len(raw):
        tail = html.escape(raw[pos:]).replace(" ", "&nbsp;")
        out_parts.append(f"<span style='color:{p['text_main']};'>{tail}</span>")
    return "".join(out_parts)


class _CfgGraphicsView(QGraphicsView):
    def __init__(self, scene: QGraphicsScene, parent=None):
        super().__init__(scene, parent)
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setViewportUpdateMode(QGraphicsView.ViewportUpdateMode.SmartViewportUpdate)

    def wheelEvent(self, event) -> None:
        factor = 1.15 if event.angleDelta().y() > 0 else 1.0 / 1.15
        self.scale(factor, factor)


class _ClickableBadgeItem(QGraphicsRectItem):
    """Badge cliccabile VERO / FALSO / LOOP su un arco del CFG: cliccando centra il blocco target."""

    def __init__(self, rect: QRectF, target_addr: int, on_click, parent=None):
        super().__init__(rect, parent)
        self._target_addr = target_addr
        self._on_click = on_click
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._on_click:
            self._on_click(self._target_addr)
            event.accept()
            return
        super().mousePressEvent(event)


class _ClickableBlockItem(QGraphicsRectItem):
    """Basic Block cliccabile: doppio click salta al Disassembly sull'indirizzo del blocco."""

    def __init__(self, rect: QRectF, start_addr: int, on_dbl_click, parent=None):
        super().__init__(rect, parent)
        self._start_addr = start_addr
        self._on_dbl_click = on_dbl_click
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mouseDoubleClickEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._on_dbl_click:
            self._on_dbl_click(self._start_addr)
            event.accept()
            return
        super().mouseDoubleClickEvent(event)


class _ClickableLineItem(QGraphicsRectItem):
    """Singola riga ASM/C selezionabile dentro un Basic Block del CFG (click seleziona, doppio click salta al testo)."""

    def __init__(
        self,
        rect: QRectF,
        static_addr: int,
        on_select,
        on_dbl_click,
        base_bg: Optional[QColor] = None,
        sel_bg: Optional[QColor] = None,
        accent_col: Optional[QColor] = None,
        parent=None,
    ):
        super().__init__(rect, parent)
        self.static_addr = static_addr
        self._on_select = on_select
        self._on_dbl_click = on_dbl_click
        self._base_bg = base_bg
        self._sel_bg = sel_bg or QColor("#2563EB")
        self._accent_col = accent_col or QColor("#38BDF8")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.set_selected(False)

    def set_selected(self, selected: bool) -> None:
        if selected:
            self.setBrush(QBrush(self._sel_bg))
            self.setPen(QPen(self._accent_col, 1.0))
        else:
            if self._base_bg is not None:
                self.setBrush(QBrush(self._base_bg))
            else:
                self.setBrush(QBrush(Qt.BrushStyle.NoBrush))
            self.setPen(QPen(Qt.PenStyle.NoPen))

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._on_select:
            self._on_select(self.static_addr)
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._on_dbl_click:
            self._on_dbl_click(self.static_addr)
            event.accept()
            return
        super().mouseDoubleClickEvent(event)


class CfgQtWidget(QWidget):
    """Pannello CFG interattivo Qt6 con toolbar (ASM / ASM+C / C, Fit, $rip, Ghidra) e syntax highlighting."""

    requestGhidra = Signal()
    blockClicked = Signal(int)
    lineSelected = Signal(int)

    def __init__(self, tr, theme_name: str = "dark", font_size: int = 10, parent: QWidget | None = None):
        super().__init__(parent)
        self.tr = tr
        self.theme_name = theme_name
        self.font_size = font_size
        self.current_cfg: Optional[FunctionCfg] = None
        self.current_rip: Optional[int] = None
        self.selected_addr: Optional[int] = None
        self.content_mode = "asm"
        self._mono = get_mono_font_family()

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        tbar = QFrame()
        tbar.setObjectName("ElevatedBar")
        tb = QHBoxLayout(tbar)
        tb.setContentsMargins(8, 4, 8, 4)
        tb.setSpacing(6)

        self.lbl_title = QLabel("🕸 CFG")
        self.lbl_title.setStyleSheet("font-weight: 700;")
        tb.addWidget(self.lbl_title)

        self.btn_mode_asm = QPushButton("ASM")
        self.btn_mode_asm_c = QPushButton("ASM + C")
        self.btn_mode_c = QPushButton("C")
        for btn, mode in ((self.btn_mode_asm, "asm"), (self.btn_mode_asm_c, "asm_c"), (self.btn_mode_c, "c")):
            btn.clicked.connect(lambda _=False, m=mode: self._set_mode(m))
            tb.addWidget(btn)

        self.btn_fit = QPushButton(self.tr.t("cfg_btn_fit"))
        self.btn_fit.clicked.connect(self.fit_to_view)
        tb.addWidget(self.btn_fit)

        self.btn_rip = QPushButton("🎯 $rip")
        self.btn_rip.clicked.connect(self.center_on_rip)
        tb.addWidget(self.btn_rip)

        self.btn_ghidra = QPushButton(self.tr.t("cfg_btn_ghidra"))
        self.btn_ghidra.setObjectName("AccentBtn")
        self.btn_ghidra.clicked.connect(self.requestGhidra.emit)
        tb.addWidget(self.btn_ghidra)

        tb.addStretch()
        self.lbl_leg_true = QLabel(f"● {self.tr.t('cfg_edge_true')}")
        self.lbl_leg_true.setStyleSheet("color: #22C55E; font-weight: 700;")
        self.lbl_leg_false = QLabel(f"● {self.tr.t('cfg_edge_false')}")
        self.lbl_leg_false.setStyleSheet("color: #EF4444; font-weight: 700;")
        self.lbl_leg_jmp = QLabel(f"● {self.tr.t('cfg_edge_jmp')}")
        self.lbl_leg_jmp.setStyleSheet("color: #3B82F6; font-weight: 700;")
        tb.addWidget(self.lbl_leg_true)
        tb.addWidget(self.lbl_leg_false)
        tb.addWidget(self.lbl_leg_jmp)
        lay.addWidget(tbar)

        self.scene = QGraphicsScene(self)
        self.view = _CfgGraphicsView(self.scene, self)
        lay.addWidget(self.view, 1)

        self._rip_rect: Optional[QRectF] = None
        self._block_rects: dict[int, QRectF] = {}
        self._addr_to_line_items: Dict[int, List[_ClickableLineItem]] = {}
        self._selected_items: List[_ClickableLineItem] = []
        self._refresh_mode_styles()

    def _refresh_mode_styles(self) -> None:
        for btn, mode in ((self.btn_mode_asm, "asm"), (self.btn_mode_asm_c, "asm_c"), (self.btn_mode_c, "c")):
            btn.setObjectName("AccentBtn" if self.content_mode == mode else "")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def _set_mode(self, mode: str) -> None:
        self.content_mode = mode
        self._refresh_mode_styles()
        if self.current_cfg is not None:
            self.set_cfg(self.current_cfg, self.current_rip)

    def center_on_block(self, block_addr: int) -> None:
        rect = self._block_rects.get(block_addr)
        if rect is not None:
            self.view.centerOn(rect.center())

    def apply_language(self, tr) -> None:
        self.tr = tr
        self.btn_fit.setText(self.tr.t("cfg_btn_fit"))
        self.btn_ghidra.setText(self.tr.t("cfg_btn_ghidra"))
        self.lbl_leg_true.setText(f"● {self.tr.t('cfg_edge_true')}")
        self.lbl_leg_false.setText(f"● {self.tr.t('cfg_edge_false')}")
        self.lbl_leg_jmp.setText(f"● {self.tr.t('cfg_edge_jmp')}")

    def set_theme(self, theme_name: str, font_size: int) -> None:
        self.theme_name = theme_name
        self.font_size = font_size
        if self.current_cfg is not None:
            self.set_cfg(self.current_cfg, self.current_rip)

    def set_cfg(self, cfg: Optional[FunctionCfg], rip_addr: Optional[int] = None, preserve_view: bool = False) -> None:
        self.current_cfg = cfg
        self.current_rip = rip_addr
        self.scene.clear()
        self._rip_rect = None
        self._block_rects.clear()
        self._addr_to_line_items.clear()
        self._selected_items.clear()
        p = get_palette(self.theme_name)
        is_dark = self.theme_name == "dark"
        self.scene.setBackgroundBrush(QBrush(QColor(p["bg_app"])))

        if cfg is None:
            self.selected_addr = None
            self.lbl_title.setText("🕸 CFG")
            txt = self.scene.addSimpleText(self.tr.t("cfg_empty_hint"))
            txt.setBrush(QBrush(QColor(p["text_muted"])))
            return

        self.lbl_title.setText(f"🕸 {cfg.func_name}  ({len(cfg.blocks)} BB • {len(cfg.edges)} edges)")

        # 1. Archi (dietro ai blocchi) + Badge cliccabili VERO / FALSO / ↺ LOOP
        edge_colors = {
            "true": QColor("#22C55E" if is_dark else "#16A34A"),
            "false": QColor("#EF4444" if is_dark else "#DC2626"),
            "jmp": QColor("#3B82F6" if is_dark else "#2563EB"),
        }
        edge_badge_bg = {
            "true": QColor("#052E16" if is_dark else "#DCFCE7"),
            "false": QColor("#450A0A" if is_dark else "#FEE2E2"),
            "jmp": QColor("#172554" if is_dark else "#DBEAFE"),
        }
        lbl_true = self.tr.t("cfg_edge_true")
        lbl_false = self.tr.t("cfg_edge_false")
        lbl_loop = self.tr.t("cfg_loop_lbl")
        badge_font = QFont("Sans", 8, QFont.Weight.Bold)

        for edge in cfg.edges:
            if len(edge.points) < 2:
                continue
            col = edge_colors.get(edge.kind, QColor("#3B82F6"))
            pen = QPen(col, 2.0)
            if edge.is_back_edge:
                pen.setStyle(Qt.PenStyle.DashLine)
            path = QPainterPath(QPointF(edge.points[0][0], edge.points[0][1]))
            for px, py in edge.points[1:]:
                path.lineTo(px, py)
            item = QGraphicsPathItem(path)
            item.setPen(pen)
            item.setZValue(1)
            self.scene.addItem(item)

            # Punta freccia
            x1, y1 = edge.points[-2]
            x2, y2 = edge.points[-1]
            ang = math.atan2(y2 - y1, x2 - x1)
            sz = 8.0
            p1 = QPointF(x2, y2)
            p2 = QPointF(x2 - sz * math.cos(ang - 0.45), y2 - sz * math.sin(ang - 0.45))
            p3 = QPointF(x2 - sz * math.cos(ang + 0.45), y2 - sz * math.sin(ang + 0.45))
            arrow = self.scene.addPolygon(QPolygonF([p1, p2, p3]), QPen(col), QBrush(col))
            arrow.setZValue(2)

            # Badge VERO / FALSO / ↺ LOOP cliccabile
            b_pos = edge.label_pos
            if b_pos is not None:
                b_txt = lbl_true if edge.kind == "true" else (lbl_false if edge.kind == "false" else "JMP")
                if edge.is_back_edge:
                    b_txt = f"↺ {b_txt}"
                lt = QGraphicsSimpleTextItem(b_txt)
                lt.setFont(badge_font)
                lt.setBrush(QBrush(col))
                br = lt.boundingRect()
                bx = b_pos[0] - br.width() * 0.5
                by = b_pos[1] - br.height() * 0.5
                pill_rect = QRectF(bx - 5, by - 2, br.width() + 10, br.height() + 4)
                pill = _ClickableBadgeItem(pill_rect, edge.dst_addr, self.center_on_block)
                pill.setBrush(QBrush(edge_badge_bg.get(edge.kind, QColor(p["bg_elevated"]))))
                pill.setPen(QPen(col, 1.1))
                pill.setZValue(3)
                self.scene.addItem(pill)
                lt.setPos(bx, by)
                lt.setZValue(4)
                self.scene.addItem(lt)
            elif edge.is_back_edge and len(edge.points) >= 4:
                mx = edge.points[2][0]
                my = (edge.points[2][1] + edge.points[3][1]) * 0.5
                lt = QGraphicsSimpleTextItem(f"↺ {lbl_loop}")
                lt.setFont(badge_font)
                lt.setBrush(QBrush(col))
                br = lt.boundingRect()
                pill_rect = QRectF(mx - br.width() * 0.5 - 4, my - br.height() * 0.5 - 2, br.width() + 8, br.height() + 4)
                pill = _ClickableBadgeItem(pill_rect, edge.dst_addr, self.center_on_block)
                pill.setBrush(QBrush(edge_badge_bg.get(edge.kind, QColor(p["bg_elevated"]))))
                pill.setPen(QPen(col, 1.0))
                pill.setZValue(3)
                self.scene.addItem(pill)
                lt.setPos(mx - br.width() * 0.5, my - br.height() * 0.5)
                lt.setZValue(4)
                self.scene.addItem(lt)

        # 2. Basic Blocks (cliccabili + modalità ASM / ASM+C / C)
        code_font = QFont(self._mono, max(8, self.font_size - 1))
        hdr_font = QFont(self._mono, max(8, self.font_size - 1), QFont.Weight.Bold)
        c_font = QFont(self._mono, max(7, self.font_size - 2))
        c_font.setItalic(True)
        rip_blk = cfg.find_block_for_addr(rip_addr) if rip_addr is not None else None

        for blk in cfg.blocks.values():
            is_rip = rip_blk is not None and blk.start_addr == rip_blk.start_addr
            extra_c_h = (len(blk.c_lines) * 14 + 6) if (self.content_mode == "asm_c" and blk.c_lines) else 0
            rect = QRectF(blk.x, blk.y, blk.width, blk.height + extra_c_h)
            self._block_rects[blk.start_addr] = rect
            if is_rip:
                self._rip_rect = rect
            border_col = QColor(p["success_fg"]) if is_rip else (QColor(p["accent"]) if blk.is_entry else QColor(p["border_strong"]))
            box = _ClickableBlockItem(rect, blk.start_addr, lambda a: self.blockClicked.emit(a))
            box.setBrush(QBrush(QColor(p["pc_bg"] if is_rip else p["bg_surface"])))
            box.setPen(QPen(border_col, 2.4 if is_rip else 1.2))
            box.setZValue(5)
            self.scene.addItem(box)

            # Header del blocco
            hdr_rect = QGraphicsRectItem(QRectF(blk.x, blk.y, blk.width, 22))
            hdr_rect.setBrush(QBrush(QColor(p["bg_elevated"])))
            hdr_rect.setPen(QPen(Qt.PenStyle.NoPen))
            hdr_rect.setZValue(6)
            self.scene.addItem(hdr_rect)

            htxt = QGraphicsSimpleTextItem(blk.title)
            htxt.setFont(hdr_font)
            htxt.setBrush(QBrush(QColor(p["success_fg"] if is_rip else p["accent_fg"])))
            htxt.setPos(blk.x + 8, blk.y + 3)
            htxt.setZValue(7)
            self.scene.addItem(htxt)

            # Righe ASM / ASM + C / C (colorate esattamente come la vista standard e selezionabili riga per riga!)
            y_cur = blk.y + 26
            sel_bg_col = QColor(p["tree_sel_bg"])
            accent_col = QColor(p["accent"])
            rip_line_bg = QColor(p["pc_bg"])

            def _add_rich_line(
                y_pos: float,
                row_h: float,
                html_txt: str,
                font_obj: QFont,
                addrs: List[int],
                is_rip_row: bool = False,
            ) -> None:
                primary_a = addrs[0] if addrs else blk.start_addr
                row_rect = QRectF(blk.x + 2, y_pos - 1, max(20.0, blk.width - 4), row_h)
                lbox = _ClickableLineItem(
                    row_rect,
                    primary_a,
                    on_select=lambda a: (self.select_address(a, center=False), self.lineSelected.emit(a)),
                    on_dbl_click=lambda a: self.blockClicked.emit(a),
                    base_bg=rip_line_bg if is_rip_row else None,
                    sel_bg=sel_bg_col,
                    accent_col=accent_col,
                )
                lbox.setZValue(6.5)
                self.scene.addItem(lbox)
                for a_k in (addrs or [blk.start_addr]):
                    self._addr_to_line_items.setdefault(int(a_k), []).append(lbox)

                ti = QGraphicsTextItem()
                ti.document().setDocumentMargin(0)
                ti.setFont(font_obj)
                ti.setHtml(html_txt)
                ti.setPos(blk.x + 6, y_pos)
                ti.setZValue(7)
                ti.setAcceptedMouseButtons(Qt.MouseButton.NoButton)
                self.scene.addItem(ti)

            if self.content_mode == "c" and blk.c_lines:
                for cl in blk.c_lines:
                    c_addrs = list(cl.addrs) if cl.addrs else [blk.start_addr]
                    is_cl_rip = rip_addr is not None and rip_addr in c_addrs
                    _add_rich_line(
                        y_cur,
                        16,
                        format_c_line_html(cl.text, self.theme_name, as_comment=False),
                        code_font,
                        c_addrs,
                        is_rip_row=is_cl_rip,
                    )
                    y_cur += 16
            else:
                if self.content_mode == "asm_c" and blk.c_lines:
                    for cl in blk.c_lines:
                        c_addrs = list(cl.addrs) if cl.addrs else [blk.start_addr]
                        _add_rich_line(
                            y_cur,
                            14,
                            format_c_line_html(cl.text, self.theme_name, as_comment=True),
                            c_font,
                            c_addrs,
                            is_rip_row=False,
                        )
                        y_cur += 14
                    y_cur += 4
                for ins in blk.asm_lines:
                    is_line_rip = rip_addr is not None and ins.static_addr == rip_addr
                    _add_rich_line(
                        y_cur,
                        16,
                        format_asm_line_html(
                            ins.display_addr,
                            ins.text,
                            theme_name=self.theme_name,
                            is_rip=is_line_rip,
                            is_patched=ins.is_patched,
                        ),
                        code_font,
                        [ins.static_addr],
                        is_rip_row=is_line_rip,
                    )
                    y_cur += 16

        self.scene.setSceneRect(self.scene.itemsBoundingRect().adjusted(-60, -60, 60, 60))
        if self.selected_addr is not None:
            self.select_address(self.selected_addr, center=False)
        if not preserve_view:
            self.fit_to_view()

    def select_address(self, static_addr: Optional[int], center: bool = False) -> bool:
        """Evidenzia istantaneamente la riga esatta nel CFG (senza ricreare la scena né resettare lo zoom)."""
        for old_it in self._selected_items:
            try:
                old_it.set_selected(False)
            except RuntimeError:
                pass
        self._selected_items.clear()
        self.selected_addr = int(static_addr) if static_addr is not None else None
        if self.selected_addr is None or self.current_cfg is None:
            return False

        items = self._addr_to_line_items.get(self.selected_addr)
        if not items:
            # Fallback: trova il blocco che contiene l'indirizzo e seleziona la riga più vicina dentro quel blocco
            blk = self.current_cfg.find_block_for_addr(self.selected_addr)
            if blk is not None:
                cand_addrs = [a for a in blk.insn_addrs if a in self._addr_to_line_items]
                if cand_addrs:
                    nearest = min(cand_addrs, key=lambda a: abs(a - self.selected_addr))
                    items = self._addr_to_line_items.get(nearest)
                elif blk.start_addr in self._addr_to_line_items:
                    items = self._addr_to_line_items.get(blk.start_addr)
        if not items:
            return False

        for it in items:
            try:
                it.set_selected(True)
                self._selected_items.append(it)
            except RuntimeError:
                pass
        if center and self._selected_items:
            try:
                self.view.ensureVisible(self._selected_items[0].rect().adjusted(-50, -50, 50, 50))
            except RuntimeError:
                pass
        return bool(self._selected_items)

    def fit_to_view(self) -> None:
        if not self.scene.items():
            return
        self.view.fitInView(self.scene.sceneRect(), Qt.AspectRatioMode.KeepAspectRatio)

    def center_on_rip(self) -> None:
        if self._rip_rect is not None:
            self.view.centerOn(self._rip_rect.center())
