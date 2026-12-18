"""Tema QSS Qt6 fedele al 100% all'identità visiva di Kitsune (Dark & Light) + Emblema vettoriale & Splash."""

from __future__ import annotations

from PySide6.QtCore import QPointF, Qt, QTimer
from PySide6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPen, QPolygonF
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QProgressBar, QVBoxLayout, QWidget

from other_tools.theme_palette import get_mono_font_family, get_palette


def build_kitsune_qss(theme_name: str = "dark", font_size: int = 10) -> str:
    p = get_palette(theme_name)
    mono = get_mono_font_family()
    return f"""
    QMainWindow, QWidget {{
        background-color: {p['bg_app']};
        color: {p['text_main']};
        font-family: "Inter", "Segoe UI", "Noto Sans", sans-serif;
        font-size: {max(9, font_size - 1)}pt;
    }}
    QFrame#HeaderBar, QFrame#FooterBar {{
        background-color: {p['bg_header']};
        border-bottom: 1px solid {p['border']};
    }}
    QFrame#FooterBar {{
        border-bottom: none;
        border-top: 1px solid {p['border']};
    }}
    QFrame#SurfacePanel {{
        background-color: {p['bg_surface']};
        border: 1px solid {p['border']};
        border-radius: 6px;
    }}
    QFrame#ElevatedBar {{
        background-color: {p['bg_elevated']};
        border-bottom: 1px solid {p['border']};
    }}
    QLabel {{
        background-color: transparent;
        color: {p['text_main']};
    }}
    QLabel#MutedLabel {{
        color: {p['text_muted']};
    }}
    QLabel#BrandTitle {{
        color: {p['text_main']};
        font-weight: 800;
        font-size: 11pt;
        letter-spacing: 1px;
    }}
    QPushButton {{
        background-color: {p['bg_elevated']};
        color: {p['text_main']};
        border: 1px solid {p['border_strong']};
        border-radius: 5px;
        padding: 4px 10px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        background-color: {p['btn_active']};
        border-color: {p['accent']};
    }}
    QPushButton:pressed {{
        background-color: {p['btn_pressed']};
    }}
    QPushButton:disabled {{
        color: {p['text_muted']};
        background-color: {p['bg_surface']};
        border-color: {p['border']};
    }}
    QPushButton#AccentBtn {{
        background-color: {p['accent']};
        color: #FFFFFF;
        border: 1px solid {p['accent']};
    }}
    QPushButton#AccentBtn:hover {{
        background-color: {p['accent_hover']};
    }}
    QPushButton#StaticSoulActive {{
        background-color: {p['accent']};
        color: #FFFFFF;
        border: 1px solid {p['accent']};
        font-weight: 700;
    }}
    QPushButton#DynamicSoulActive {{
        background-color: {p['orange']};
        color: #FFFFFF;
        border: 1px solid {p['orange']};
        font-weight: 700;
    }}
    QPushButton#DangerBtn {{
        background-color: {p['bp_bg']};
        color: #EF4444;
        border: 1px solid #EF4444;
    }}
    QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox {{
        background-color: {p['bg_surface']};
        color: {p['text_main']};
        border: 1px solid {p['border_strong']};
        border-radius: 4px;
        padding: 3px 6px;
        selection-background-color: {p['sel_bg']};
    }}
    QPlainTextEdit#CodeView, QTextEdit#CodeView {{
        background-color: {p['bg_console']};
        font-family: "{mono}", monospace;
        font-size: {font_size}pt;
    }}
    QComboBox {{
        background-color: {p['bg_surface']};
        color: {p['text_main']};
        border: 1px solid {p['border_strong']};
        border-radius: 4px;
        padding: 3px 8px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p['bg_elevated']};
        color: {p['text_main']};
        selection-background-color: {p['accent']};
        selection-color: #FFFFFF;
    }}
    QTabWidget::pane {{
        border: 1px solid {p['border']};
        background-color: {p['bg_surface']};
        border-radius: 4px;
    }}
    QTabBar::tab {{
        background-color: {p['bg_header']};
        color: {p['text_muted']};
        border: 1px solid {p['border']};
        border-bottom: none;
        padding: 5px 10px;
        margin-right: 2px;
        border-top-left-radius: 5px;
        border-top-right-radius: 5px;
        font-weight: 600;
    }}
    QTabBar::tab:selected {{
        background-color: {p['bg_surface']};
        color: {p['text_main']};
        border-top: 2px solid {p['accent']};
    }}
    QTabBar::tab:hover:!selected {{
        color: {p['text_main']};
        background-color: {p['bg_elevated']};
    }}
    QTreeWidget, QTableWidget, QTableView {{
        background-color: {p['bg_surface']};
        alternate-background-color: {p['bg_app']};
        color: {p['text_main']};
        gridline-color: {p['border']};
        border: 1px solid {p['border']};
        selection-background-color: {p['tree_sel_bg']};
        selection-color: {p['tree_sel_fg']};
        font-family: "{mono}", monospace;
        font-size: {max(8, font_size - 1)}pt;
    }}
    QHeaderView::section {{
        background-color: {p['bg_header']};
        color: {p['text_muted']};
        border: none;
        border-right: 1px solid {p['border']};
        border-bottom: 1px solid {p['border']};
        padding: 4px 6px;
        font-weight: 700;
    }}
    QSplitter::handle {{
        background-color: {p['border']};
    }}
    QSplitter::handle:horizontal {{
        width: 6px;
        margin: 0px 1px;
    }}
    QSplitter::handle:vertical {{
        height: 6px;
        margin: 1px 0px;
    }}
    QSplitter::handle:hover {{
        background-color: {p['accent']};
    }}
    QScrollBar:vertical {{
        background: {p['bg_app']};
        width: 10px;
        margin: 0px;
    }}
    QScrollBar::handle:vertical {{
        background: {p['border_strong']};
        border-radius: 4px;
        min-height: 24px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: {p['accent']};
    }}
    QScrollBar:horizontal {{
        background: {p['bg_app']};
        height: 10px;
    }}
    QScrollBar::handle:horizontal {{
        background: {p['border_strong']};
        border-radius: 4px;
        min-width: 24px;
    }}
    QMenu {{
        background-color: {p['bg_elevated']};
        color: {p['text_main']};
        border: 1px solid {p['border_strong']};
        padding: 4px;
    }}
    QMenu::item {{
        padding: 5px 18px;
        border-radius: 4px;
    }}
    QMenu::item:selected {{
        background-color: {p['accent']};
        color: #FFFFFF;
    }}
    QProgressBar {{
        background-color: {p['bg_surface']};
        border: 1px solid {p['border']};
        border-radius: 4px;
        text-align: center;
        height: 12px;
    }}
    QProgressBar::chunk {{
        background-color: {p['accent']};
        border-radius: 3px;
    }}
    QCheckBox {{
        color: {p['text_main']};
        spacing: 6px;
    }}
    """


class KitsuneEmblemWidget(QWidget):
    """Emblema vettoriale geometrico della volpe Kitsune (doppia anima Blu Statica / Arancione Dinamica)."""

    def __init__(self, size: int = 30, theme_name: str = "dark", parent: QWidget | None = None):
        super().__init__(parent)
        self.theme_name = theme_name
        self.setFixedSize(size, size)

    def set_theme(self, theme_name: str) -> None:
        self.theme_name = theme_name
        self.update()

    def paintEvent(self, _event) -> None:
        p = get_palette(self.theme_name)
        is_dark = self.theme_name == "dark"
        w, h = self.width(), self.height()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        cx, cy = w / 2.0, h / 2.0
        scale = min(w, h) / 96.0
        ear_inner = p["bg_header"]
        left_main = p["accent"]
        left_ear = "#1D4ED8" if is_dark else "#1E40AF"
        right_main = p["orange"]
        right_ear = "#C2410C"
        eye_col = "#FFFFFF" if is_dark else "#0F172A"
        nose_col = "#F8FAFC" if is_dark else "#0F172A"
        cheek_col = "#E2E8F0" if is_dark else "#F8FAFC"

        def _poly(*coords: float, fill: str) -> None:
            pts = [QPointF(cx + (coords[i] - 60.0) * scale, cy + (coords[i + 1] - 55.0) * scale) for i in range(0, len(coords), 2)]
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(fill))
            painter.drawPolygon(QPolygonF(pts))

        # Orecchie esterne & interne (identiche a ui/theme.py::draw_kitsune_emblem)
        _poly(24, 52, 18, 12, 50, 32, fill=left_ear)
        _poly(96, 52, 102, 12, 70, 32, fill=right_ear)
        _poly(28, 44, 24, 21, 44, 34, fill=ear_inner)
        _poly(92, 44, 96, 21, 76, 34, fill=ear_inner)
        # Viso geometrico diviso a metà (Blu Statico / Arancione Dinamico)
        _poly(60, 26, 24, 48, 16, 66, 60, 96, fill=left_main)
        _poly(60, 26, 96, 48, 104, 66, 60, 96, fill=right_main)
        # Guance inferiori
        _poly(60, 96, 28, 72, 46, 76, fill=cheek_col)
        _poly(60, 96, 92, 72, 74, 76, fill=cheek_col)
        # Occhi affilati Kitsune
        _poly(34, 57, 50, 61, 45, 65, fill=eye_col)
        _poly(86, 57, 70, 61, 75, 65, fill=eye_col)
        # Naso a diamante
        _poly(60, 88, 55, 93, 60, 98, 65, 93, fill=nose_col)
        painter.end()


class DualSoulBar(QWidget):
    """Linea brand sottile in cima all'header: metà Blu (Statica) e metà Arancione (Dinamica)."""

    def __init__(self, theme_name: str = "dark", parent: QWidget | None = None):
        super().__init__(parent)
        self.theme_name = theme_name
        self.setFixedHeight(3)

    def set_theme(self, theme_name: str) -> None:
        self.theme_name = theme_name
        self.update()

    def paintEvent(self, _event) -> None:
        p = get_palette(self.theme_name)
        painter = QPainter(self)
        grad = QLinearGradient(0, 0, self.width(), 0)
        grad.setColorAt(0.0, QColor(p["accent"]))
        grad.setColorAt(0.49, QColor(p["accent"]))
        grad.setColorAt(0.51, QColor(p["orange"]))
        grad.setColorAt(1.0, QColor(p["orange"]))
        painter.fillRect(self.rect(), grad)
        painter.end()


class KitsuneQtSplash(QFrame):
    """Splash screen Qt6 compatto e veloce con emblema Kitsune."""

    def __init__(self, theme_name: str = "dark", hint_text: str = ""):
        super().__init__(None, Qt.WindowType.SplashScreen | Qt.WindowType.FramelessWindowHint)
        p = get_palette(theme_name)
        self.setFixedSize(460, 220)
        self.setStyleSheet(
            f"QFrame {{ background-color: {p['bg_header']}; border: 2px solid {p['accent']}; border-radius: 10px; }}"
        )
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 20, 24, 16)
        lay.setSpacing(8)

        top = QHBoxLayout()
        top.addStretch()
        top.addWidget(KitsuneEmblemWidget(size=54, theme_name=theme_name))
        top.addStretch()
        lay.addLayout(top)

        title = QLabel("KITSUNE")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet(f"color: {p['text_main']}; font-size: 20pt; font-weight: 800; letter-spacing: 3px; border: none;")
        lay.addWidget(title)

        sub = QLabel("STATIC ELF / PE  •  DYNAMIC GDB  •  QT6 WORKBENCH")
        sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sub.setStyleSheet(f"color: {p['accent']}; font-size: 8.5pt; font-weight: 700; border: none;")
        lay.addWidget(sub)

        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(35)
        self.bar.setTextVisible(False)
        lay.addWidget(self.bar)

        lbl_hint = QLabel(hint_text or "Qt6 (PySide6)")
        lbl_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl_hint.setStyleSheet(f"color: {p['text_muted']}; font-size: 8pt; border: none;")
        lay.addWidget(lbl_hint)

    def advance(self, val: int) -> None:
        self.bar.setValue(val)
