"""Dialoghi essenziali modulari Qt6 per Kitsune:
- MissingLibsQtDialog: popup automatico librerie .so mancanti (CTF libc / ld.so)
- GlobalSearchQtDialog (Ctrl+Shift+F): ricerca unificata (Funzioni, ASM, Stringhe, Import, Commenti, Dati, Bookmark)
- BookmarksQtDialog (Ctrl+B / Ctrl+D): gestione segnalibri rapidi con note
- EvalCalcQtDialog (Ctrl+E): calcolatrice RE (Hex/Dec/Bin/ASCII/XOR/ROL/ROR/BSWAP) + Eval live GDB
"""

from __future__ import annotations

import ast
import operator
import re
import struct
from typing import Any, Callable, Dict, List, Optional, Tuple

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QPlainTextEdit,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from other_tools.theme_palette import get_mono_font_family


# =============================================================================
# VALUTATORE SICURO ESPRESSIONI REVERSE ENGINEERING (AST)
# =============================================================================

def _rol32(val: int, n: int) -> int:
    n &= 31
    v = val & 0xFFFFFFFF
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _ror32(val: int, n: int) -> int:
    n &= 31
    v = val & 0xFFFFFFFF
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF


def _rol64(val: int, n: int) -> int:
    n &= 63
    v = val & 0xFFFFFFFFFFFFFFFF
    return ((v << n) | (v >> (64 - n))) & 0xFFFFFFFFFFFFFFFF


def _ror64(val: int, n: int) -> int:
    n &= 63
    v = val & 0xFFFFFFFFFFFFFFFF
    return ((v >> n) | (v << (64 - n))) & 0xFFFFFFFFFFFFFFFF


def _bswap16(v: int) -> int:
    return int.from_bytes((v & 0xFFFF).to_bytes(2, "big"), "little")


def _bswap32(v: int) -> int:
    return int.from_bytes((v & 0xFFFFFFFF).to_bytes(4, "big"), "little")


def _bswap64(v: int) -> int:
    return int.from_bytes((v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big"), "little")


def _i32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def _i64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - 0x10000000000000000 if v >= 0x8000000000000000 else v


_SAFE_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Div: operator.floordiv,
    ast.Mod: operator.mod,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.Pow: operator.pow,
}

_SAFE_UNOPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Invert: operator.invert,
}

_SAFE_FUNCS: Dict[str, Callable[..., Any]] = {
    "rol32": _rol32,
    "ror32": _ror32,
    "rol64": _rol64,
    "ror64": _ror64,
    "bswap16": _bswap16,
    "bswap32": _bswap32,
    "bswap64": _bswap64,
    "u32": lambda x: int(x) & 0xFFFFFFFF,
    "u64": lambda x: int(x) & 0xFFFFFFFFFFFFFFFF,
    "i32": _i32,
    "i64": _i64,
    "abs": abs,
    "ord": ord,
    "len": len,
}


def safe_eval_re_expression(expr: str, regs: Optional[Dict[str, int]] = None) -> int:
    """Valuta in modo sicuro un'espressione aritmetica/bitwise RE (supporta $rax, 0x.., XOR, ROL/ROR, BSWAP)."""
    raw = (expr or "").strip()
    if not raw:
        raise ValueError("Espressione vuota")

    # Sostituisce $reg con reg (es. $rax -> rax) per il parser Python AST
    cleaned = re.sub(r"\$([a-zA-Z_][a-zA-Z0-9_]*)", r"\1", raw)
    reg_env: Dict[str, int] = {}
    if regs:
        for k, v in regs.items():
            try:
                reg_env[k.lower().lstrip("$")] = int(v, 16) if isinstance(v, str) else int(v)
            except (ValueError, TypeError):
                pass

    tree = ast.parse(cleaned, mode="eval")

    def _eval(node: ast.AST) -> Any:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (int, str)):
                return node.value
            raise ValueError(f"Costante non supportata: {node.value!r}")
        if isinstance(node, ast.Name):
            key = node.id.lower()
            if key in reg_env:
                return reg_env[key]
            raise ValueError(f"Simbolo/registro sconosciuto: {node.id}")
        if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BINOPS:
            lv, rv = int(_eval(node.left)), int(_eval(node.right))
            if isinstance(node.op, ast.Pow) and abs(rv) > 128:
                raise ValueError("Esponente troppo grande")
            return _SAFE_BINOPS[type(node.op)](lv, rv)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_UNOPS:
            return _SAFE_UNOPS[type(node.op)](int(_eval(node.operand)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            fn = _SAFE_FUNCS.get(node.func.id.lower())
            if fn is None:
                raise ValueError(f"Funzione non consentita: {node.func.id}")
            args = [_eval(a) for a in node.args]
            return fn(*args)
        raise ValueError("Costrutto non supportato nell'espressione")

    res = _eval(tree)
    if isinstance(res, str):
        if len(res) == 1:
            return ord(res)
        return int.from_bytes(res.encode("latin-1", errors="replace")[:8], "little")
    return int(res)


# =============================================================================
# 1. POPUP AUTOMATICO LIBRERIE MANCANTI (.so)
# =============================================================================

class MissingLibsQtDialog(QDialog):
    """Popup automatico quando un binario ELF richiede librerie condivise (.so) non trovate sul sistema."""

    def __init__(self, parent: QWidget, tr, binary_name: str, missing_libs: List[str]):
        super().__init__(parent)
        self.tr = tr
        self.selected_paths: List[str] = []
        self.setWindowTitle(f"⚠ Librerie mancanti — {binary_name}")
        self.resize(580, 340)

        lay = QVBoxLayout(self)
        intro = QLabel(
            f"Il binario <b>{binary_name}</b> richiede le seguenti librerie condivise (.so) non trovate nel sistema.\n"
            "Puoi selezionare i file .so locali (es. libc.so.6 / ld-linux da una CTF) oppure continuare in sola analisi statica."
        )
        intro.setWordWrap(True)
        lay.addWidget(intro)

        self.lst_missing = QListWidget()
        for lib in missing_libs:
            self.lst_missing.addItem(f"✖  {lib}")
        self.lst_missing.setMaximumHeight(110)
        lay.addWidget(self.lst_missing)

        self.lst_picked = QListWidget()
        self.lst_picked.setMaximumHeight(95)
        lay.addWidget(QLabel("Librerie / cartelle selezionate:"))
        lay.addWidget(self.lst_picked)

        pick_row = QHBoxLayout()
        b_files = QPushButton("➕ Seleziona file .so...")
        b_files.setObjectName("AccentBtn")
        b_files.clicked.connect(self._pick_files)
        b_dir = QPushButton("📁 Aggiungi cartella librerie...")
        b_dir.clicked.connect(self._pick_dir)
        pick_row.addWidget(b_files)
        pick_row.addWidget(b_dir)
        pick_row.addStretch()
        lay.addLayout(pick_row)

        brow = QHBoxLayout()
        brow.addStretch()
        b_skip = QPushButton("Continua senza (Solo Statica)")
        b_skip.clicked.connect(self.reject)
        b_ok = QPushButton("✔ Carica librerie e avvia")
        b_ok.setObjectName("AccentBtn")
        b_ok.clicked.connect(self.accept)
        brow.addWidget(b_skip)
        brow.addWidget(b_ok)
        lay.addLayout(brow)

    def _pick_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(
            self, "Seleziona librerie .so", "", "Shared Libraries (*.so *.so.*);;All Files (*)"
        )
        for fp in files:
            if fp not in self.selected_paths:
                self.selected_paths.append(fp)
                self.lst_picked.addItem(f"✔  {fp}")

    def _pick_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Seleziona cartella contenente le librerie .so")
        if d and d not in self.selected_paths:
            self.selected_paths.append(d)
            self.lst_picked.addItem(f"📁  {d}")


# =============================================================================
# 2. RICERCA GLOBALE UNIFICATA (Ctrl+Shift+F)
# =============================================================================

class GlobalSearchQtDialog(QDialog):
    """Ricerca globale istantanea su Funzioni, Istruzioni ASM, Stringhe, Import, Commenti, Dati e Bookmark."""

    def __init__(
        self,
        parent: QWidget,
        tr,
        entries: List[Tuple[str, str, int, str]],  # (category, name_or_ctx, addr_int, preview)
        on_jump_disasm: Callable[[int], None],
        on_jump_hex: Callable[[int], None],
    ):
        super().__init__(parent)
        self.tr = tr
        self.entries = entries
        self.on_jump_disasm = on_jump_disasm
        self.on_jump_hex = on_jump_hex

        self.setWindowTitle("🔍 Ricerca Globale Unificata (Ctrl+Shift+F)")
        self.resize(860, 520)
        lay = QVBoxLayout(self)

        top = QHBoxLayout()
        self.query_ed = QLineEdit()
        self.query_ed.setPlaceholderText("Cerca ovunque: nome funzione, stringa, istruzione ASM, commento, 0x401..., bookmark...")
        self.query_ed.textChanged.connect(self._render)
        self.cat_cb = QComboBox()
        for c in ("Tutte", "Funzione", "ASM", "Stringa", "Import", "Commento", "Dato", "Bookmark"):
            self.cat_cb.addItem(c)
        self.cat_cb.currentIndexChanged.connect(self._render)
        top.addWidget(self.query_ed, 1)
        top.addWidget(self.cat_cb)
        lay.addLayout(top)

        self.lbl_count = QLabel("")
        self.lbl_count.setObjectName("MutedLabel")
        lay.addWidget(self.lbl_count)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Tipo", "Indirizzo", "Contesto / Nome", "Dettaglio"])
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.setColumnWidth(0, 95)
        self.tree.setColumnWidth(1, 115)
        self.tree.setColumnWidth(2, 200)
        self.tree.itemDoubleClicked.connect(self._jump_selected)
        lay.addWidget(self.tree, 1)

        brow = QHBoxLayout()
        b_asm = QPushButton("↗ Vai in Disassembly")
        b_asm.setObjectName("AccentBtn")
        b_asm.clicked.connect(lambda: self._jump_selected(force_hex=False))
        b_hex = QPushButton("🔎 Vai in Hex Dump")
        b_hex.clicked.connect(lambda: self._jump_selected(force_hex=True))
        brow.addWidget(b_asm)
        brow.addWidget(b_hex)
        brow.addStretch()
        b_cl = QPushButton("Chiudi")
        b_cl.clicked.connect(self.accept)
        brow.addWidget(b_cl)
        lay.addLayout(brow)

        self._render()
        self.query_ed.setFocus()

    def _render(self) -> None:
        self.tree.clear()
        q = self.query_ed.text().strip().lower()
        cat_flt = self.cat_cb.currentText()
        shown = 0
        limit = 350
        for cat, ctx, addr, preview in self.entries:
            if cat_flt != "Tutte" and cat != cat_flt:
                continue
            addr_h = f"0x{addr:x}"
            if q and q not in f"{cat} {addr_h} {ctx} {preview}".lower():
                continue
            it = QTreeWidgetItem(self.tree, [cat, addr_h, ctx, preview])
            it.setData(0, Qt.ItemDataRole.UserRole, (cat, addr))
            shown += 1
            if shown >= limit:
                break
        suffix = f" (mostrati primi {limit})" if shown >= limit else ""
        self.lbl_count.setText(f"Risultati: {shown}{suffix}")

    def _jump_selected(self, *_args, force_hex: bool = False) -> None:
        it = self.tree.currentItem()
        if not it:
            return
        data = it.data(0, Qt.ItemDataRole.UserRole)
        if not data:
            return
        cat, addr = data
        if force_hex or cat in ("Stringa", "Dato"):
            self.on_jump_hex(int(addr))
        else:
            self.on_jump_disasm(int(addr))
        self.accept()


# =============================================================================
# 3. SEGNALIBRI RAPIDI (Ctrl+B / Ctrl+D)
# =============================================================================

class BookmarksQtDialog(QDialog):
    """Gestione segnalibri rapidi (Bookmarks) persistenti con note e salto immediato."""

    def __init__(
        self,
        parent: QWidget,
        tr,
        project_db,
        current_addr: Optional[int],
        on_jump: Callable[[int], None],
        on_changed: Callable[[], None],
    ):
        super().__init__(parent)
        self.tr = tr
        self.project_db = project_db
        self.current_addr = current_addr
        self.on_jump = on_jump
        self.on_changed = on_changed

        self.setWindowTitle("★ Segnalibri (Bookmarks)")
        self.resize(640, 420)
        lay = QVBoxLayout(self)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Indirizzo", "Nota"])
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.setColumnWidth(0, 140)
        self.tree.itemDoubleClicked.connect(self._jump_sel)
        lay.addWidget(self.tree, 1)

        brow = QHBoxLayout()
        b_add = QPushButton("★ Aggiungi qui")
        b_add.setObjectName("AccentBtn")
        b_add.clicked.connect(self._add_here)
        b_edit = QPushButton("✏ Modifica nota")
        b_edit.clicked.connect(self._edit_sel)
        b_del = QPushButton("🗑 Elimina")
        b_del.clicked.connect(self._del_sel)
        b_go = QPushButton("↗ Vai")
        b_go.clicked.connect(self._jump_sel)
        for b in (b_add, b_edit, b_del, b_go):
            brow.addWidget(b)
        brow.addStretch()
        b_cl = QPushButton("Chiudi")
        b_cl.clicked.connect(self.accept)
        brow.addWidget(b_cl)
        lay.addLayout(brow)

        self._render()

    def _render(self) -> None:
        self.tree.clear()
        for addr, note in sorted(self.project_db.bookmarks.items()):
            it = QTreeWidgetItem(self.tree, [f"0x{addr:x}", note])
            it.setData(0, Qt.ItemDataRole.UserRole, addr)

    def _add_here(self) -> None:
        default_a = f"0x{self.current_addr:x}" if self.current_addr is not None else "0x"
        addr_s, ok = QInputDialog.getText(self, "Nuovo Segnalibro", "Indirizzo (hex):", text=default_a)
        if not ok or not addr_s.strip():
            return
        try:
            addr = int(addr_s.strip(), 16)
        except ValueError:
            return
        note, ok2 = QInputDialog.getText(
            self, "Nota Segnalibro", f"Nota per 0x{addr:x}:", text=self.project_db.get_bookmark(addr)
        )
        if ok2:
            self.project_db.set_bookmark(addr, note)
            self._render()
            self.on_changed()

    def _edit_sel(self) -> None:
        it = self.tree.currentItem()
        if not it:
            return
        addr = int(it.data(0, Qt.ItemDataRole.UserRole))
        note, ok = QInputDialog.getText(self, "Modifica Segnalibro", f"Nota per 0x{addr:x}:", text=it.text(1))
        if ok:
            self.project_db.set_bookmark(addr, note)
            self._render()
            self.on_changed()

    def _del_sel(self) -> None:
        it = self.tree.currentItem()
        if not it:
            return
        addr = int(it.data(0, Qt.ItemDataRole.UserRole))
        self.project_db.remove_bookmark(addr)
        self._render()
        self.on_changed()

    def _jump_sel(self, *_args) -> None:
        it = self.tree.currentItem()
        if not it:
            return
        addr = int(it.data(0, Qt.ItemDataRole.UserRole))
        self.on_jump(addr)
        self.accept()


# =============================================================================
# 4. CALCOLATRICE RE & VALUTATORE ESPRESSIONI LIVE (Ctrl+E)
# =============================================================================

class EvalCalcQtDialog(QDialog):
    """Calcolatrice Reverse Engineering (Hex/Dec/Bin/ASCII/LE/Bitwise) + Valutazione Live GDB."""

    def __init__(
        self,
        parent: QWidget,
        tr,
        regs: Optional[Dict[str, Any]] = None,
        on_gdb_eval: Optional[Callable[[str], None]] = None,
    ):
        super().__init__(parent)
        self.tr = tr
        self.regs = regs or {}
        self.on_gdb_eval = on_gdb_eval

        self.setWindowTitle("🧮 Calcolatrice RE & Valutatore Espressioni (Ctrl+E)")
        self.resize(620, 390)
        lay = QVBoxLayout(self)

        top = QHBoxLayout()
        self.expr_ed = QLineEdit()
        self.expr_ed.setFont(QFont(get_mono_font_family(), 11))
        self.expr_ed.setPlaceholderText("Es: 0x401000 + 0x20 | (0x5a ^ 0x33) << 1 | rol32(0x12345678, 8) | $rax + 8")
        self.expr_ed.textChanged.connect(self._recalc)
        top.addWidget(self.expr_ed, 1)
        if on_gdb_eval is not None:
            b_gdb = QPushButton("⚡ Eval GDB")
            b_gdb.setObjectName("AccentBtn")
            b_gdb.clicked.connect(self._run_gdb_eval)
            top.addWidget(b_gdb)
        lay.addLayout(top)

        hint = QLabel("Funzioni: rol32, ror32, rol64, ror64, bswap16/32/64, u32, u64, i32, i64, ord('A') • Registri live: $rax, $rdi, $rbp...")
        hint.setObjectName("MutedLabel")
        hint.setWordWrap(True)
        lay.addWidget(hint)

        form = QFormLayout()
        mono = QFont(get_mono_font_family(), 10)
        self.out_hex = QLineEdit()
        self.out_udec = QLineEdit()
        self.out_sdec = QLineEdit()
        self.out_bin = QLineEdit()
        self.out_ascii = QLineEdit()
        self.out_le = QLineEdit()
        for fld in (self.out_hex, self.out_udec, self.out_sdec, self.out_bin, self.out_ascii, self.out_le):
            fld.setReadOnly(True)
            fld.setFont(mono)
        form.addRow("Hex:", self.out_hex)
        form.addRow("Unsigned Dec:", self.out_udec)
        form.addRow("Signed (64/32):", self.out_sdec)
        form.addRow("Binary:", self.out_bin)
        form.addRow("ASCII (LE):", self.out_ascii)
        form.addRow("Bytes (LE):", self.out_le)
        lay.addLayout(form)

        self.lbl_err = QLabel("")
        self.lbl_err.setStyleSheet("color: #EF4444;")
        lay.addWidget(self.lbl_err)

        brow = QHBoxLayout()
        brow.addStretch()
        b_cl = QPushButton("Chiudi")
        b_cl.clicked.connect(self.accept)
        brow.addWidget(b_cl)
        lay.addLayout(brow)
        self.expr_ed.setFocus()

    def _recalc(self) -> None:
        expr = self.expr_ed.text().strip()
        if not expr:
            for fld in (self.out_hex, self.out_udec, self.out_sdec, self.out_bin, self.out_ascii, self.out_le):
                fld.clear()
            self.lbl_err.clear()
            return
        try:
            val = safe_eval_re_expression(expr, self.regs)
        except Exception as exc:
            self.lbl_err.setText(f"⚠ {exc}")
            return
        self.lbl_err.clear()
        u64 = val & 0xFFFFFFFFFFFFFFFF
        self.out_hex.setText(f"0x{u64:x}   (32-bit: 0x{val & 0xFFFFFFFF:08x})")
        self.out_udec.setText(str(u64))
        self.out_sdec.setText(f"i64={_i64(val)}   |   i32={_i32(val)}")
        nbits = 8 if u64 <= 0xFF else (16 if u64 <= 0xFFFF else (32 if u64 <= 0xFFFFFFFF else 64))
        b_str = format(u64, f"0{nbits}b")
        grouped = " ".join(b_str[i:i + 4] for i in range(0, len(b_str), 4))
        self.out_bin.setText(grouped)
        raw_le = u64.to_bytes(max(1, (u64.bit_length() + 7) // 8), "little")
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in raw_le)
        self.out_ascii.setText(f'"{asc}"')
        self.out_le.setText(" ".join(f"{b:02x}" for b in raw_le))

    def _run_gdb_eval(self) -> None:
        expr = self.expr_ed.text().strip()
        if expr and self.on_gdb_eval:
            self.on_gdb_eval(expr)
