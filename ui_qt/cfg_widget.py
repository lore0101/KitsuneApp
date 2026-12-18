"""Control Flow Graph (CFG) Qt6 hardware-accelerated su QGraphicsView / QGraphicsScene.

Riutilizza al 100% `static_engine.cfg_engine.FunctionCfg` e `CfgBuilder`:
- Zoom fluido con rotella mouse, Pan con drag, Fit to View, Centra su $rip
- Basic Block nitidi con header colorato, istruzioni ASM / ASM+C / C e highlight live $rip
- Frecce ortogonali: Verde (VERO), Rosso (FALSO), Blu (JMP) + etichetta LOOP sui back-edge
"""

from __future__ import annotations

import math
from typing import Optional

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsPathItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from static_engine.cfg_engine import FunctionCfg
from other_tools.theme_palette import get_mono_font_family, get_palette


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


class CfgQtWidget(QWidget):
    """Pannello CFG interattivo Qt6 con toolbar (ASM / ASM+C / C, Fit, $rip, Ghidra)."""

    requestGhidra = Signal()
    blockClicked = Signal(int)

    def __init__(self, tr, theme_name: str = "dark", font_size: int = 10, parent: QWidget | None = None):
        super().__init__(parent)
        self.tr = tr
        self.theme_name = theme_name
        self.font_size = font_size
        self.current_cfg: Optional[FunctionCfg] = None
        self.current_rip: Optional[int] = None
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

    def set_cfg(self, cfg: Optional[FunctionCfg], rip_addr: Optional[int] = None) -> None:
        self.current_cfg = cfg
        self.current_rip = rip_addr
        self.scene.clear()
        self._rip_rect = None
        self._block_rects.clear()
        p = get_palette(self.theme_name)
        is_dark = self.theme_name == "dark"
        self.scene.setBackgroundBrush(QBrush(QColor(p["bg_app"])))

        if cfg is None:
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

            # Righe ASM / ASM + C / C
            y_cur = blk.y + 26
            if self.content_mode == "c" and blk.c_lines:
                for cl in blk.c_lines:
                    ti = QGraphicsSimpleTextItem(cl.text[:58])
                    ti.setFont(code_font)
                    ti.setBrush(QBrush(QColor(p["text_main"])))
                    ti.setPos(blk.x + 8, y_cur)
                    ti.setZValue(7)
                    self.scene.addItem(ti)
                    y_cur += 16
            else:
                if self.content_mode == "asm_c" and blk.c_lines:
                    for cl in blk.c_lines:
                        ci = QGraphicsSimpleTextItem(f"// {cl.text[:54]}")
                        ci.setFont(c_font)
                        ci.setBrush(QBrush(QColor(p["c_cmt"])))
                        ci.setPos(blk.x + 8, y_cur)
                        ci.setZValue(7)
                        self.scene.addItem(ci)
                        y_cur += 14
                    y_cur += 4
                for ins in blk.asm_lines:
                    is_line_rip = rip_addr is not None and ins.static_addr == rip_addr
                    prefix = "▶ " if is_line_rip else "  "
                    ti = QGraphicsSimpleTextItem(f"{prefix}{ins.display_addr}  {ins.text[:44]}")
                    ti.setFont(code_font)
                    col_fg = p["success_fg"] if is_line_rip else (p["patch_fg"] if ins.is_patched else p["text_main"])
                    ti.setBrush(QBrush(QColor(col_fg)))
                    ti.setPos(blk.x + 6, y_cur)
                    ti.setZValue(7)
                    self.scene.addItem(ti)
                    y_cur += 16

        self.scene.setSceneRect(self.scene.itemsBoundingRect().adjusted(-60, -60, 60, 60))
        self.fit_to_view()

    def fit_to_view(self) -> None:
        if not self.scene.items():
            return
        self.view.fitInView(self.scene.sceneRect(), Qt.AspectRatioMode.KeepAspectRatio)

    def center_on_rip(self) -> None:
        if self._rip_rect is not None:
            self.view.centerOn(self._rip_rect.center())
