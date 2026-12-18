"""Finestra Principale Qt6 (PySide6) di Kitsune Reverse Engineering Workbench.

Mantiene intatta al 100% l'identità estetica di Kitsune (tema scuro/chiaro, doppia anima
Blu Statica / Arancione Dinamica, emblema volpe) sfruttando il motore grafico nativo Qt6,
con riorganizzazione pulita dei pannelli:
- `📦 Unpacker` integrato in `🛡 Info ELF` accanto a `Sezioni & Entropia`
- `📦 Variabili Globali Usate` in `🔤 Simboli & Dati` accanto a Stringhe e Import
- `🌐 Rete` in una scheda dedicata e separata nel dock inferiore
"""

from __future__ import annotations

import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Set

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QKeySequence, QShortcut, QTextCursor, QTextFormat
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from errors import (
    build_lib_search_dirs,
    classify_binary_load_error,
    classify_gdb_error_line,
    detect_missing_libraries,
    get_error_info,
    inspect_elf_dependencies_static,
)
from gdb_backend import GdbController, GdbMIParser
from ghidra_backend import GhidraDecompiler, GhidraProfileManager
from other_tools import (
    ConfigManager,
    GefEngine,
    MemScanEngine,
    NEXT_SCAN_MODES,
    NetworkGlobalsAnalyzer,
    ProtonRunner,
    SCAN_TYPES,
    SnapshotManager,
    Translator,
    UnpackerEngine,
)
from static_engine import (
    AddressMapper,
    CfgBuilder,
    CppDemangler,
    HexInspector,
    ProjectDB,
    StaticAnalyzer,
    StructManager,
    XrefEngine,
)
from ghidra_backend.decompiler import GhidraDecompiler as GhidraMixin
from other_tools.theme_palette import get_palette
from other_tools.tools_core import PYTHON_CONSOLE_SNIPPETS, build_data_inspector_report, execute_kitsune_script
from ui_qt.cfg_widget import CfgQtWidget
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
from ui_qt.disasm_widget import DisasmQtView, evaluate_x86_branch
from ui_qt.essential_dialogs import (
    BookmarksQtDialog,
    EvalCalcQtDialog,
    GlobalSearchQtDialog,
    MissingLibsQtDialog,
)
from ui_qt.theme_qss import DualSoulBar, KitsuneEmblemWidget, KitsuneQtSplash, build_kitsune_qss
from ui_qt.analysis_controller import AnalysisControllerMixin
from ui_qt.gdb_controller import GdbControllerMixin
from ui_qt.ghidra_controller import GhidraControllerMixin
from ui_qt.tools_panels import CSyntaxHighlighter, CpuFlagsQtBar, EntropyChartQtWidget, HexEditorQtWidget


class KitsuneQtWindow(QMainWindow, AnalysisControllerMixin, GhidraControllerMixin, GdbControllerMixin):
    """Workbench Qt6 completo collegato al 100% a tutti i motori backend di Kitsune."""

    binaryLoaded = Signal(int, str, object, object)    # (gen, path, result_dict, err_str)
    ghidraFinished = Signal(int, str, object, object)  # (gen, bin_path, result_data, err_str)

    M_RIP = "===GUI_RIP==="
    M_REGS = "===GUI_REGS==="
    M_STACK = "===GUI_STACK==="
    M_DUMP = "===GUI_DUMP==="
    M_BPS = "===GUI_BPS==="
    M_BT = "===GUI_BT==="
    M_VMMAP = "===GUI_VMMAP==="
    M_END = "===GUI_END==="
    STRUCT_MARKER_START = "===GUI_STRUCT_JSON==="
    STRUCT_MARKER_END = "===GUI_STRUCT_END==="
    DATA_INSPECT_MARKER_START = "===GUI_DATA_INSPECT_JSON==="
    DATA_INSPECT_MARKER_END = "===GUI_DATA_INSPECT_END==="

    def __init__(self, initial_binary: Optional[str] = None):
        super().__init__()
        self.app_dir = Path(__file__).resolve().parent.parent
        self.config = ConfigManager(self.app_dir)
        self.theme_name: str = self.config.get("theme", "dark")
        self.font_size: int = int(self.config.get("font_size", 10))
        self.tr = Translator(self.config.get("language", "it"))

        # Marker crittografici univoci per sessione (impediscono marker-spoofing da binari malevoli!)
        self._session_nonce: str = secrets.token_hex(8)
        n = self._session_nonce
        self.M_RIP = f"===GUI_RIP_{n}==="
        self.M_REGS = f"===GUI_REGS_{n}==="
        self.M_STACK = f"===GUI_STACK_{n}==="
        self.M_DUMP = f"===GUI_DUMP_{n}==="
        self.M_BPS = f"===GUI_BPS_{n}==="
        self.M_BT = f"===GUI_BT_{n}==="
        self.M_VMMAP = f"===GUI_VMMAP_{n}==="
        self.M_END = f"===GUI_END_{n}==="
        self.STRUCT_MARKER_START = f"===GUI_STRUCT_JSON_{n}==="
        self.STRUCT_MARKER_END = f"===GUI_STRUCT_END_{n}==="
        self.DATA_INSPECT_MARKER_START = f"===GUI_DATA_INSPECT_JSON_{n}==="
        self.DATA_INSPECT_MARKER_END = f"===GUI_DATA_INSPECT_END_{n}==="
        self.GEF_MARKER_START = f"===GUI_GEF_JSON_{n}==="
        self.GEF_MARKER_END = f"===GUI_GEF_END_{n}==="
        self.REBUILD_MARKER_START = f"===GUI_REBUILD_JSON_{n}==="
        self.REBUILD_MARKER_END = f"===GUI_REBUILD_END_{n}==="

        # Motori backend condivisi (zero duplicazione, code limitate anti-flood/anti-OOM!)
        self.gdb_queue: queue.Queue = queue.Queue(maxsize=8192)
        self.prog_io_queue: queue.Queue = queue.Queue(maxsize=4096)
        self.gdb = GdbController(self.gdb_queue, self.prog_io_queue)
        self.addr_mapper: AddressMapper = AddressMapper()
        self.static_prog = None
        self.xref_engine: Optional[XrefEngine] = None
        self.project_db = ProjectDB(self.config.conf_dir, self.addr_mapper)
        self.mem_scanner = MemScanEngine()
        self.struct_mgr = StructManager(self.config.conf_dir)
        self.snapshot_mgr = SnapshotManager()
        self.ghidra_profiles = GhidraProfileManager(self.config.conf_dir)

        # Stato sessione
        self.binary_path: Optional[str] = None
        self.binary_name: str = ""
        self.view_mode: str = "static"
        self.studio_subview: str = "disasm"
        self.current_rip: Optional[int] = None
        self.inferior_busy: bool = False
        self.program_running: bool = False
        self.custom_lib_dirs: List[str] = []
        self.c_functions: Dict[str, Dict[str, Any]] = {}
        self._active_c_func_name: Optional[str] = None
        self._active_cfg_func_addr: Optional[int] = None
        self._c_block_to_ghidra_line: List[int] = []
        self._ghidra_line_to_c_blocks: Dict[int, List[int]] = {}
        self._c_var_renames: Dict[str, Dict[str, str]] = {}  # func_name -> {orig_tok: new_name}
        self._syncing_c_disasm: bool = False
        self._last_packer_report = None
        self._ng_globals_cache = []
        self._ng_net_report = None
        self._active_data_inspector = None
        self._capture_mode: Optional[str] = None
        self._capture_sec: Optional[str] = None
        self._json_buf: List[str] = []
        self._state_buf: Dict[str, List[str]] = {k: [] for k in ("rip", "regs", "stack", "dump", "bps", "bt", "vmmap")}
        self._last_regs: Dict[str, str] = {}
        self._last_eflags: int = 0
        self._bp_addrs: Set[int] = set()
        self._var_access_events: List[Dict[str, Any]] = []
        self._pending_wp_hit: Optional[Dict[str, str]] = None
        self._last_wp_log_item = None
        self._pending_rebuild_out_path: Optional[str] = None
        self._pending_struct_name: Optional[str] = None
        self._load_gen: int = 0
        self._ghidra_gen: int = 0

        self.setWindowTitle("Kitsune — Reverse Engineering Workbench (Qt6)")
        self.resize(1540, 920)

        self._build_ui()
        self._bind_shortcuts()
        self.apply_theme_live()
        self.apply_language_live()

        self.binaryLoaded.connect(self._on_binary_loaded)
        self.ghidraFinished.connect(self._on_ghidra_finished)

        # Timer 30ms per leggere GDB & PTY senza bloccare mai la GUI
        self._poll_timer = QTimer(self)
        self._poll_timer.timeout.connect(self._poll_queues)
        self._poll_timer.start(30)

        if initial_binary and os.path.isfile(initial_binary):
            QTimer.singleShot(80, lambda: self.load_binary_async(initial_binary))

    # =========================================================================
    # COSTRUZIONE INTERFACCIA QT6 (ESTETICA KITSUNE + NUOVO LAYOUT PULITO)
    # =========================================================================
    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        main_lay = QVBoxLayout(root)
        main_lay.setContentsMargins(0, 0, 0, 0)
        main_lay.setSpacing(0)

        # Menu bar compatta (Progetto .kitsune, Ricerca Globale, Segnalibri, Calcolatrice, Undo/Redo Patch)
        mb = self.menuBar()
        m_file = mb.addMenu("File")
        m_file.addAction("📂 Apri Binario...", self._action_open_binary)
        m_file.addSeparator()
        m_file.addAction("📦 Esporta Progetto (.kitsune)...", self._action_export_project)
        m_file.addAction("📥 Importa Progetto (.kitsune)...", self._action_import_project)
        m_file.addSeparator()
        m_file.addAction("⚙ Impostazioni...", self._action_open_settings)

        m_tools = mb.addMenu("Strumenti")
        m_tools.addAction("🔍 Ricerca Globale Unificata\tCtrl+Shift+F", self._action_global_search)
        m_tools.addAction("★ Aggiungi / Modifica Segnalibro\tCtrl+D", self._action_toggle_bookmark)
        m_tools.addAction("★ Gestione Segnalibri\tCtrl+B", self._action_open_bookmarks)
        m_tools.addAction("🧮 Calcolatrice RE & Eval GDB\tCtrl+E", self._action_open_eval_calc)
        m_tools.addSeparator()
        m_tools.addAction("↶ Annulla Patch (Undo)\tCtrl+Z", self._action_patch_undo)
        m_tools.addAction("↷ Ripristina Patch (Redo)\tCtrl+Y", self._action_patch_redo)

        # 1. Linea Dual-Soul + Header comandi
        self.soul_bar = DualSoulBar(self.theme_name)
        main_lay.addWidget(self.soul_bar)

        header = QFrame()
        header.setObjectName("HeaderBar")
        hl = QHBoxLayout(header)
        hl.setContentsMargins(10, 6, 10, 6)
        hl.setSpacing(6)

        self.emblem = KitsuneEmblemWidget(size=28, theme_name=self.theme_name)
        hl.addWidget(self.emblem)
        lbl_brand = QLabel("KITSUNE")
        lbl_brand.setObjectName("BrandTitle")
        hl.addWidget(lbl_brand)

        self.btn_open = QPushButton()
        self.btn_open.setObjectName("AccentBtn")
        self.btn_open.clicked.connect(self._action_open_binary)
        hl.addWidget(self.btn_open)

        self.btn_mode_static = QPushButton()
        self.btn_mode_static.clicked.connect(lambda: self._set_view_mode("static"))
        self.btn_mode_dynamic = QPushButton()
        self.btn_mode_dynamic.clicked.connect(lambda: self._set_view_mode("dynamic"))
        hl.addWidget(self.btn_mode_static)
        hl.addWidget(self.btn_mode_dynamic)

        self.btn_restart = QPushButton()
        self.btn_restart.clicked.connect(self._gdb_restart)
        self.btn_continue = QPushButton()
        self.btn_continue.clicked.connect(self._gdb_continue)
        self.btn_pause = QPushButton()
        self.btn_pause.clicked.connect(self._gdb_pause)
        self.btn_nexti = QPushButton()
        self.btn_nexti.clicked.connect(lambda: self._gdb_step("ni"))
        self.btn_stepi = QPushButton()
        self.btn_stepi.clicked.connect(lambda: self._gdb_step("si"))
        for b in (self.btn_restart, self.btn_continue, self.btn_pause, self.btn_nexti, self.btn_stepi):
            hl.addWidget(b)

        self.lbl_args = QLabel()
        self.lbl_args.setObjectName("MutedLabel")
        self.args_ed = QLineEdit()
        self.args_ed.setMaximumWidth(130)
        hl.addWidget(self.lbl_args)
        hl.addWidget(self.args_ed)

        hl.addStretch()
        self.lbl_bin_badge = QLabel()
        self.lbl_bin_badge.setObjectName("MutedLabel")
        hl.addWidget(self.lbl_bin_badge)

        self.btn_settings = QPushButton()
        self.btn_settings.clicked.connect(self._action_open_settings)
        self.btn_fullscreen = QPushButton("⛶ F11")
        self.btn_fullscreen.clicked.connect(self._toggle_fullscreen)
        hl.addWidget(self.btn_settings)
        hl.addWidget(self.btn_fullscreen)
        main_lay.addWidget(header)

        # 2. Area centrale: Splitter verticale (Top Studio+Inspector / Bottom Dock)
        v_split = QSplitter(Qt.Orientation.Vertical)
        v_split.setHandleWidth(6)
        v_split.setChildrenCollapsible(False)
        main_lay.addWidget(v_split, 1)

        h_split = QSplitter(Qt.Orientation.Horizontal)
        h_split.setHandleWidth(6)
        h_split.setChildrenCollapsible(False)
        v_split.addWidget(h_split)
        self.v_split = v_split
        self.h_split = h_split

        # --- 2A. Sidebar Sinistra: Tab separate Funzioni | Dati | Segnalibri ---
        side = QFrame()
        side.setObjectName("SurfacePanel")
        side.setMinimumWidth(140)
        side.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Expanding)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(6, 6, 6, 6)
        sl.setSpacing(4)
        shdr = QHBoxLayout()
        self.lbl_funcs_hdr = QLabel()
        self.lbl_funcs_hdr.setStyleSheet("font-weight: 800;")
        self.lbl_func_count = QLabel("0")
        self.lbl_func_count.setObjectName("MutedLabel")
        shdr.addWidget(self.lbl_funcs_hdr)
        shdr.addStretch()
        shdr.addWidget(self.lbl_func_count)
        sl.addLayout(shdr)

        self.func_filter_ed = QLineEdit()
        self.func_filter_ed.setPlaceholderText("🔍 Filter...")
        self.func_filter_ed.textChanged.connect(self._render_sidebar_tree)
        self.func_filter_ed.textChanged.connect(self._render_bookmarks_panel)
        sl.addWidget(self.func_filter_ed)

        self.side_tabs = QTabWidget()
        self.side_tabs.setUsesScrollButtons(True)
        self.side_tabs.setElideMode(Qt.TextElideMode.ElideRight)
        self.func_tree = QTreeWidget()
        self.func_tree.setHeaderLabels(["Funzione", "Indirizzo", "Xref"])
        self.func_tree.setAlternatingRowColors(True)
        self.func_tree.setRootIsDecorated(False)
        self.func_tree.setColumnWidth(0, 155)
        self.func_tree.setColumnWidth(1, 88)
        self.func_tree.setColumnWidth(2, 38)
        self.func_tree.itemClicked.connect(self._on_sidebar_clicked)
        self.func_tree.itemDoubleClicked.connect(self._on_sidebar_double_clicked)
        self.func_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.func_tree.customContextMenuRequested.connect(self._on_sidebar_ctx)
        self.side_tabs.addTab(self.func_tree, "ƒ Funzioni")

        self.data_tree = QTreeWidget()
        self.data_tree.setHeaderLabels(["Dato / Var", "Indirizzo", "Sec"])
        self.data_tree.setAlternatingRowColors(True)
        self.data_tree.setRootIsDecorated(False)
        self.data_tree.setColumnWidth(0, 145)
        self.data_tree.setColumnWidth(1, 88)
        self.data_tree.setColumnWidth(2, 55)
        self.data_tree.itemDoubleClicked.connect(self._on_sidebar_double_clicked)
        self.data_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.data_tree.customContextMenuRequested.connect(self._on_data_sidebar_ctx)
        self.side_tabs.addTab(self.data_tree, "📦 Dati")

        # 3a scheda Sidebar dedicata: ★ Segnalibri (sempre visibile e sempre aggiornata!)
        bm_w = QWidget()
        bm_l = QVBoxLayout(bm_w)
        bm_l.setContentsMargins(2, 4, 2, 2)
        bm_l.setSpacing(4)
        bm_bar = QHBoxLayout()
        bm_bar.setSpacing(3)
        b_bm_add = QPushButton("★ + Qui")
        b_bm_add.setObjectName("AccentBtn")
        b_bm_add.clicked.connect(self._action_toggle_bookmark)
        b_bm_ed = QPushButton("✏")
        b_bm_ed.setFixedWidth(28)
        b_bm_ed.setToolTip("Modifica nota segnalibro")
        b_bm_ed.clicked.connect(self._bm_panel_edit)
        b_bm_del = QPushButton("🗑")
        b_bm_del.setFixedWidth(28)
        b_bm_del.setToolTip("Elimina segnalibro selezionato")
        b_bm_del.clicked.connect(self._bm_panel_delete)
        bm_bar.addWidget(b_bm_add, 1)
        bm_bar.addWidget(b_bm_ed)
        bm_bar.addWidget(b_bm_del)
        bm_l.addLayout(bm_bar)

        self.bm_tree = QTreeWidget()
        self.bm_tree.setHeaderLabels(["Indirizzo", "Nota"])
        self.bm_tree.setAlternatingRowColors(True)
        self.bm_tree.setRootIsDecorated(False)
        self.bm_tree.setColumnWidth(0, 92)
        self.bm_tree.itemClicked.connect(self._on_bm_panel_jump)
        self.bm_tree.itemDoubleClicked.connect(self._on_bm_panel_jump)
        self.bm_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.bm_tree.customContextMenuRequested.connect(self._on_bm_panel_ctx)
        bm_l.addWidget(self.bm_tree, 1)
        self.tab_bookmarks_side = bm_w
        self.side_tabs.addTab(bm_w, "★ Segnalibri")

        sl.addWidget(self.side_tabs, 1)
        h_split.addWidget(side)

        # --- 2B. Studio Centrale: Disassembly <-> CFG ---
        studio = QFrame()
        studio.setObjectName("SurfacePanel")
        studio.setMinimumWidth(240)
        studio.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Expanding)
        stl = QVBoxLayout(studio)
        stl.setContentsMargins(0, 0, 0, 0)
        stl.setSpacing(0)

        nav = QFrame()
        nav.setObjectName("ElevatedBar")
        nav.setMinimumWidth(0)
        nav.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        nl = QHBoxLayout(nav)
        nl.setContentsMargins(8, 4, 8, 4)
        nl.setSpacing(5)
        self.btn_sub_disasm = QPushButton()
        self.btn_sub_disasm.clicked.connect(lambda: self._set_studio_subview("disasm"))
        self.btn_sub_cfg = QPushButton()
        self.btn_sub_cfg.clicked.connect(lambda: self._set_studio_subview("cfg"))
        self.btn_nav_back = QPushButton()
        self.btn_nav_back.clicked.connect(lambda: self.disasm_view.navigate_back())
        self.search_ed = QLineEdit()
        self.search_ed.setMaximumWidth(170)
        self.search_ed.returnPressed.connect(lambda: self.disasm_view.find_text(self.search_ed.text()))
        self.btn_find = QPushButton()
        self.btn_find.clicked.connect(lambda: self.disasm_view.find_text(self.search_ed.text()))
        self.btn_global_search = QPushButton("🔍 Ovunque")
        self.btn_global_search.setToolTip("Ricerca Globale Unificata (Ctrl+Shift+F)")
        self.btn_global_search.clicked.connect(self._action_global_search)
        self.btn_goto = QPushButton()
        self.btn_goto.clicked.connect(self._action_goto_addr)
        self.btn_eval_calc = QPushButton("🧮 Calc")
        self.btn_eval_calc.setToolTip("Calcolatrice RE & Valutatore Live GDB (Ctrl+E)")
        self.btn_eval_calc.clicked.connect(self._action_open_eval_calc)
        b_fp = QPushButton("A+")
        b_fp.setFixedWidth(32)
        b_fp.clicked.connect(lambda: self._bump_font(1))
        b_fm = QPushButton("A-")
        b_fm.setFixedWidth(32)
        b_fm.clicked.connect(lambda: self._bump_font(-1))

        for w in (
            self.btn_sub_disasm,
            self.btn_sub_cfg,
            self.btn_nav_back,
            self.search_ed,
            self.btn_find,
            self.btn_global_search,
            self.btn_goto,
            self.btn_eval_calc,
            b_fp,
            b_fm,
        ):
            nl.addWidget(w)
        nl.addStretch()
        stl.addWidget(nav)

        # Barra azioni rapide
        qbar = QFrame()
        qbar.setObjectName("ElevatedBar")
        qbar.setMinimumWidth(0)
        qbar.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        ql = QHBoxLayout(qbar)
        ql.setContentsMargins(8, 3, 8, 3)
        ql.setSpacing(4)
        self.btn_qa_bp = QPushButton()
        self.btn_qa_bp.clicked.connect(self._action_toggle_bp_current)
        self.btn_qa_ren = QPushButton()
        self.btn_qa_ren.clicked.connect(self._action_rename_current)
        self.btn_qa_cmt = QPushButton()
        self.btn_qa_cmt.clicked.connect(self._action_comment_current)
        self.btn_qa_xref = QPushButton()
        self.btn_qa_xref.clicked.connect(self._action_xrefs_current)
        self.btn_qa_patch = QPushButton()
        self.btn_qa_patch.clicked.connect(self._action_patch_current)
        self.btn_qa_nop = QPushButton()
        self.btn_qa_nop.clicked.connect(self._action_nop_current)
        self.btn_qa_bm = QPushButton("★ Segnalibro")
        self.btn_qa_bm.setToolTip("Aggiungi/Modifica Segnalibro (Ctrl+D)")
        self.btn_qa_bm.clicked.connect(self._action_toggle_bookmark)
        self.btn_qa_undo = QPushButton("↶ Undo")
        self.btn_qa_undo.setToolTip("Annulla ultima patch (Ctrl+Z)")
        self.btn_qa_undo.clicked.connect(self._action_patch_undo)
        self.btn_qa_redo = QPushButton("↷ Redo")
        self.btn_qa_redo.setToolTip("Ripristina patch annullata (Ctrl+Y)")
        self.btn_qa_redo.clicked.connect(self._action_patch_redo)
        for b in (
            self.btn_qa_bp,
            self.btn_qa_ren,
            self.btn_qa_cmt,
            self.btn_qa_xref,
            self.btn_qa_patch,
            self.btn_qa_nop,
            self.btn_qa_bm,
            self.btn_qa_undo,
            self.btn_qa_redo,
        ):
            ql.addWidget(b)
        ql.addStretch()
        stl.addWidget(qbar)

        # Barra Flusso Salti (VERO / FALSO / JMP / CALL + valutazione live EFLAGS + pulsanti rapidi)
        bbar = QFrame()
        bbar.setObjectName("ElevatedBar")
        bbar.setMinimumWidth(0)
        bbar.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        bl = QHBoxLayout(bbar)
        bl.setContentsMargins(8, 2, 8, 2)
        bl.setSpacing(6)
        self.lbl_branch_info = QLabel("▸ —")
        self.lbl_branch_info.setTextFormat(Qt.TextFormat.RichText)
        self._branch_true_target: Optional[int] = None
        self._branch_false_target: Optional[int] = None
        self.btn_go_true = QPushButton("↗ VERO")
        self.btn_go_true.setVisible(False)
        self.btn_go_true.setStyleSheet("color: #22C55E; font-weight: 700; padding: 1px 8px;")
        self.btn_go_true.clicked.connect(lambda: self._jump_branch_target(self._branch_true_target))
        self.btn_go_false = QPushButton("↓ FALSO")
        self.btn_go_false.setVisible(False)
        self.btn_go_false.setStyleSheet("color: #EF4444; font-weight: 700; padding: 1px 8px;")
        self.btn_go_false.clicked.connect(lambda: self._jump_branch_target(self._branch_false_target))
        bl.addWidget(self.lbl_branch_info, 1)
        bl.addWidget(self.btn_go_true)
        bl.addWidget(self.btn_go_false)
        stl.addWidget(bbar)

        self.studio_stack = QStackedWidget()
        self.disasm_view = DisasmQtView(self.theme_name, self.font_size)
        self.disasm_view.rowSelected.connect(self._on_disasm_row_selected)
        self.disasm_view.rowDoubleClicked.connect(self._on_disasm_double_click)
        self.disasm_view.contextMenuRequested.connect(self._on_disasm_ctx)
        self.cfg_view = CfgQtWidget(self.tr, self.theme_name, self.font_size)
        self.cfg_view.requestGhidra.connect(self._start_ghidra_decompile)
        self.cfg_view.blockClicked.connect(self._on_cfg_block_clicked)
        self.cfg_view.lineSelected.connect(self._on_cfg_line_selected)
        self.studio_stack.addWidget(self.disasm_view)
        self.studio_stack.addWidget(self.cfg_view)
        stl.addWidget(self.studio_stack, 1)
        h_split.addWidget(studio)

        # --- 2C. Inspector Destro ---
        self.right_tabs = QTabWidget()
        self.right_tabs.setUsesScrollButtons(True)
        self.right_tabs.setMinimumWidth(180)
        self.right_tabs.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Expanding)
        self._build_cpu_stack_tab()
        self._build_ghidra_tab()
        self._build_hex_tab()
        self._build_elf_info_tab()   # Include 📦 Unpacker accanto a Sezioni & Entropia!
        self._build_var_watch_tab()
        self._build_structs_tab()
        h_split.addWidget(self.right_tabs)
        h_split.setStretchFactor(0, 1)
        h_split.setStretchFactor(1, 3)
        h_split.setStretchFactor(2, 2)
        h_split.setSizes([250, 740, 520])

        # --- 3. Bottom Dock ---
        self.bottom_tabs = QTabWidget()
        self.bottom_tabs.setUsesScrollButtons(True)
        self.bottom_tabs.setMinimumHeight(110)
        self._build_prog_io_tab()
        self._build_gdb_console_tab()
        self._build_breakpoints_tab()
        self._build_symbols_data_tab()  # Include Stringhe | Import | 📦 Variabili Globali Usate!
        self._build_bt_vmmap_tab()
        self._build_patch_mgr_tab()
        self._build_ram_scanner_tab()
        self._build_py_console_tab()
        self._build_gef_tab()
        self._build_network_tab()       # Scheda dedicata e separata 🌐 Rete!
        v_split.addWidget(self.bottom_tabs)
        v_split.setSizes([610, 250])

        # 4. Footer status bar
        footer = QFrame()
        footer.setObjectName("FooterBar")
        fl = QHBoxLayout(footer)
        fl.setContentsMargins(10, 4, 10, 4)
        self.lbl_rip = QLabel()
        self.lbl_rip.setStyleSheet("font-weight: 700;")
        self.lbl_status = QLabel()
        self.lbl_status.setObjectName("MutedLabel")
        self.lbl_footer_leg = QLabel()
        self.lbl_footer_leg.setObjectName("MutedLabel")
        fl.addWidget(self.lbl_rip)
        fl.addWidget(QLabel("  |  "))
        fl.addWidget(self.lbl_status, 1)
        fl.addWidget(self.lbl_footer_leg)
        main_lay.addWidget(footer)

    # --- Inspector Tabs ---
    def _build_cpu_stack_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        lay.setSpacing(4)

        top = QHBoxLayout()
        self.btn_take_snap = QPushButton()
        self.btn_take_snap.clicked.connect(self._take_snapshot)
        self.btn_diff_snap = QPushButton()
        self.btn_diff_snap.clicked.connect(self._show_snapshot_diff)
        top.addWidget(self.btn_take_snap)
        top.addWidget(self.btn_diff_snap)
        top.addStretch()
        lay.addLayout(top)

        self.flags_bar = CpuFlagsQtBar(self.theme_name)
        self.flags_bar.flagToggled.connect(self._on_toggle_flag)
        lay.addWidget(self.flags_bar)

        sp = QSplitter(Qt.Orientation.Vertical)
        self.reg_tree = QTreeWidget()
        self.reg_tree.setHeaderLabels(["Reg", "Hex", "Info"])
        self.reg_tree.setColumnWidth(0, 62)
        self.reg_tree.setColumnWidth(1, 145)
        self.reg_tree.itemDoubleClicked.connect(self._on_edit_reg)
        self.reg_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.reg_tree.customContextMenuRequested.connect(self._on_reg_ctx_menu)
        sp.addWidget(self.reg_tree)

        self.stack_text = QPlainTextEdit()
        self.stack_text.setObjectName("CodeView")
        self.stack_text.setReadOnly(True)
        sp.addWidget(self.stack_text)
        sp.setSizes([280, 140])
        lay.addWidget(sp, 1)
        self.tab_cpu = w
        self.right_tabs.addTab(w, "CPU")

    def _build_ghidra_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        bar = QHBoxLayout()
        self.btn_decompile = QPushButton()
        self.btn_decompile.setObjectName("AccentBtn")
        self.btn_decompile.clicked.connect(lambda: self._start_ghidra_decompile(force_refresh=False))
        self.ghidra_prof_cb = QComboBox()
        for pr in self.ghidra_profiles.list_profiles():
            self.ghidra_prof_cb.addItem(pr.name, pr.profile_id)
        self.btn_ghidra_profiles = QPushButton()
        self.btn_ghidra_profiles.clicked.connect(self._open_ghidra_profiles_dialog)
        self.btn_reset_vars = QPushButton("↺ Reset Var")
        self.btn_reset_vars.clicked.connect(self._action_reset_all_variables)
        bar.addWidget(self.btn_decompile)
        bar.addWidget(self.ghidra_prof_cb, 1)
        bar.addWidget(self.btn_ghidra_profiles)
        bar.addWidget(self.btn_reset_vars)
        lay.addLayout(bar)

        sp = QSplitter(Qt.Orientation.Horizontal)
        self.c_func_tree = QTreeWidget()
        self.c_func_tree.setHeaderLabels(["Funzione", "Indirizzo"])
        self.c_func_tree.setRootIsDecorated(False)
        self.c_func_tree.itemClicked.connect(self._on_c_func_selected)
        sp.addWidget(self.c_func_tree)

        self.c_editor = QPlainTextEdit()
        self.c_editor.setObjectName("CodeView")
        self.c_editor.setReadOnly(True)
        # NoWrap garantisce corrispondenza 1:1 tra righe visive a schermo e righe Ghidra (nessuno spezzettamento!)
        self.c_editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.c_editor.cursorPositionChanged.connect(self._on_c_cursor_moved)
        self.c_editor.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.c_editor.customContextMenuRequested.connect(self._on_c_editor_ctx_menu)
        self.c_highlighter = CSyntaxHighlighter(self.c_editor.document(), self.theme_name)
        sp.addWidget(self.c_editor)
        sp.setSizes([150, 350])
        lay.addWidget(sp, 1)
        self.tab_c = w
        self.right_tabs.addTab(w, "C")

    def _build_hex_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        lay.setSpacing(4)
        self._hex_cur_addr: int = 0
        self._hex_page_size: int = 1024

        bar = QHBoxLayout()
        self.lbl_hex_addr = QLabel()
        self.hex_addr_ed = QLineEdit()
        self.hex_addr_ed.returnPressed.connect(self._inspect_hex_from_bar)
        self.btn_hex_go = QPushButton()
        self.btn_hex_go.clicked.connect(self._inspect_hex_from_bar)
        b_m1k = QPushButton("◀◀ -1KB")
        b_m1k.clicked.connect(lambda: self._step_hex_page(-1024))
        b_m256 = QPushButton("◀ -256")
        b_m256.clicked.connect(lambda: self._step_hex_page(-256))
        b_p256 = QPushButton("▶ +256")
        b_p256.clicked.connect(lambda: self._step_hex_page(256))
        b_p1k = QPushButton("▶▶ +1KB")
        b_p1k.clicked.connect(lambda: self._step_hex_page(1024))
        self.btn_hex_write = QPushButton("✏ Modifica Byte")
        self.btn_hex_write.setObjectName("AccentBtn")
        self.btn_hex_write.clicked.connect(self._action_hex_write_bytes)
        self.chk_hex_skip_unmapped = QCheckBox("⏭ Salta unmapped")
        self.chk_hex_skip_unmapped.setChecked(True)
        self.lbl_hex_src = QLabel()
        self.lbl_hex_src.setObjectName("MutedLabel")
        for widget in (
            self.lbl_hex_addr, self.hex_addr_ed, self.btn_hex_go,
            b_m1k, b_m256, b_p256, b_p1k, self.btn_hex_write, self.chk_hex_skip_unmapped, self.lbl_hex_src,
        ):
            bar.addWidget(widget)
        lay.addLayout(bar)

        sbar = QHBoxLayout()
        self.hex_search_ed = QLineEdit()
        self.hex_search_ed.setPlaceholderText("Hex (es. 55 48 ?? e5) / ASCII...")
        self.hex_search_ed.returnPressed.connect(self._action_hex_search)
        self.hex_search_mode = QComboBox()
        self.hex_search_mode.addItem("Hex AOB", "hex")
        self.hex_search_mode.addItem("ASCII", "ascii")
        self.btn_hex_search = QPushButton("🔍")
        self.btn_hex_search.clicked.connect(self._action_hex_search)
        sbar.addWidget(self.hex_search_ed, 1)
        sbar.addWidget(self.hex_search_mode)
        sbar.addWidget(self.btn_hex_search)
        lay.addLayout(sbar)

        self.hex_view = HexEditorQtWidget(self.theme_name, self.font_size)
        self.hex_view.contextMenuRequested.connect(self._on_hex_table_ctx_menu)
        self.hex_view.cellDoubleClicked.connect(
            lambda a, txt, fmt: self._action_hex_write_bytes(init_addr=hex(a), init_val=txt, init_fmt=fmt)
        )
        lay.addWidget(self.hex_view, 1)
        self.tab_hex = w
        self.right_tabs.addTab(w, "Hex")

    def _build_elf_info_tab(self) -> None:
        """Info ELF con 4 sotto-schede: Checksec | Sezioni & Entropia | 📦 Unpacker | Librerie & Simboli."""
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        self.elf_nb = QTabWidget()
        lay.addWidget(self.elf_nb, 1)

        # 1. Checksec & Hash
        self.elf_sec_tree = QTreeWidget()
        self.elf_sec_tree.setHeaderLabels(["Prop", "Val"])
        self.elf_sec_tree.setColumnWidth(0, 150)
        self.elf_nb.addTab(self.elf_sec_tree, "Checksec")

        # 2. Sezioni & Entropia (Grafico a barre Qt6)
        self.entropy_chart = EntropyChartQtWidget(self.theme_name)
        self.elf_nb.addTab(self.entropy_chart, "Entropia")

        # 3. 📦 Unpacker (posizionato proprio accanto a Sezioni & Entropia!)
        unp = QWidget()
        ul = QVBoxLayout(unp)
        ul.setContentsMargins(4, 4, 4, 4)
        ubar = QHBoxLayout()
        self.btn_unp_analyze = QPushButton()
        self.btn_unp_analyze.setObjectName("AccentBtn")
        self.btn_unp_analyze.clicked.connect(self._refresh_unpacker_report)
        self.btn_unp_upx = QPushButton()
        self.btn_unp_upx.clicked.connect(self._action_unpack_upx)
        self.btn_unp_oep = QPushButton()
        self.btn_unp_oep.clicked.connect(self._action_oep_bps)
        self.btn_unp_rebuild = QPushButton()
        self.btn_unp_rebuild.setObjectName("AccentBtn")
        self.btn_unp_rebuild.clicked.connect(self._action_rebuild_unpacked)
        for b in (self.btn_unp_analyze, self.btn_unp_upx, self.btn_unp_oep, self.btn_unp_rebuild):
            ubar.addWidget(b)
        ubar.addStretch()
        ul.addLayout(ubar)

        self.lbl_unp_verdict = QLabel()
        self.lbl_unp_verdict.setStyleSheet("font-weight: 700;")
        self.lbl_unp_hint = QLabel()
        self.lbl_unp_hint.setObjectName("MutedLabel")
        self.lbl_unp_hint.setWordWrap(True)
        ul.addWidget(self.lbl_unp_verdict)
        ul.addWidget(self.lbl_unp_hint)

        self.unpack_tree = QTreeWidget()
        self.unpack_tree.setHeaderLabels(["Sec", "Addr", "Size", "Perms", "Ent", "State"])
        ul.addWidget(self.unpack_tree, 1)
        self.tab_unpacker = unp
        self.elf_nb.addTab(unp, "Unpacker")

        # 4. Librerie & Simboli
        libw = QWidget()
        ll = QVBoxLayout(libw)
        ll.setContentsMargins(4, 4, 4, 4)
        lbar = QHBoxLayout()
        self.btn_add_libs = QPushButton()
        self.btn_add_libs.clicked.connect(self._action_add_libs)
        lbar.addWidget(self.btn_add_libs)
        lbar.addStretch()
        ll.addLayout(lbar)
        self.elf_sym_tree = QTreeWidget()
        self.elf_sym_tree.setHeaderLabels(["Kind", "Sym", "Details"])
        ll.addWidget(self.elf_sym_tree, 1)
        self.tab_libs = libw
        self.elf_nb.addTab(libw, "Libs")

        self.tab_elf = w
        self.right_tabs.addTab(w, "ELF")

    def _build_var_watch_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        bar = QHBoxLayout()
        self.btn_vw_add = QPushButton()
        self.btn_vw_add.setObjectName("AccentBtn")
        self.btn_vw_add.clicked.connect(lambda: self._open_watchpoint_dialog(""))
        self.btn_vw_stop = QPushButton()
        self.btn_vw_stop.clicked.connect(self._clear_all_watchpoints)
        self.btn_vw_clear = QPushButton()
        self.btn_vw_clear.clicked.connect(self._clear_var_events)
        for b in (self.btn_vw_add, self.btn_vw_stop, self.btn_vw_clear):
            bar.addWidget(b)
        bar.addStretch()
        lay.addLayout(bar)

        self.var_log_tree = QTreeWidget()
        self.var_log_tree.setHeaderLabels(["#", "Var", "Value", "RIP"])
        self.var_log_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.var_log_tree.customContextMenuRequested.connect(self._on_var_log_ctx_menu)
        lay.addWidget(self.var_log_tree, 1)
        self.tab_var_watch = w
        self.right_tabs.addTab(w, "Watch")

    def _build_structs_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        b1 = QHBoxLayout()
        self.lbl_st_sel = QLabel()
        self.struct_cb = QComboBox()
        b_new = QPushButton("+")
        b_new.setFixedWidth(28)
        b_new.clicked.connect(self._struct_new)
        b_ed = QPushButton("✏")
        b_ed.setFixedWidth(28)
        b_ed.clicked.connect(self._struct_edit)
        b_del = QPushButton("✕")
        b_del.setFixedWidth(28)
        b_del.clicked.connect(self._struct_delete)
        b1.addWidget(self.lbl_st_sel)
        b1.addWidget(self.struct_cb, 1)
        for b in (b_new, b_ed, b_del):
            b1.addWidget(b)
        lay.addLayout(b1)

        b2 = QHBoxLayout()
        self.lbl_st_addr = QLabel()
        self.struct_addr_ed = QLineEdit("$rdi")
        self.btn_st_go = QPushButton()
        self.btn_st_go.clicked.connect(self._inspect_struct)
        b2.addWidget(self.lbl_st_addr)
        b2.addWidget(self.struct_addr_ed, 1)
        b2.addWidget(self.btn_st_go)
        lay.addLayout(b2)

        self.struct_tree = QTreeWidget()
        self.struct_tree.setHeaderLabels(["+Off", "Addr", "Field", "Type", "Value", "Hex"])
        lay.addWidget(self.struct_tree, 1)
        self._reload_struct_combo()
        self.tab_structs = w
        self.right_tabs.addTab(w, "Structs")

    # --- Bottom Dock Tabs ---
    def _build_prog_io_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        self.prog_io_view = QPlainTextEdit()
        self.prog_io_view.setObjectName("CodeView")
        self.prog_io_view.setReadOnly(True)
        self.prog_io_view.setMaximumBlockCount(10000)
        lay.addWidget(self.prog_io_view, 1)
        bar = QHBoxLayout()
        self.prog_stdin_ed = QLineEdit()
        self.prog_stdin_ed.returnPressed.connect(self._send_prog_stdin)
        self.btn_send_stdin = QPushButton()
        self.btn_send_stdin.clicked.connect(self._send_prog_stdin)
        bar.addWidget(self.prog_stdin_ed, 1)
        bar.addWidget(self.btn_send_stdin)
        lay.addLayout(bar)
        self.tab_prog_io = w
        self.bottom_tabs.addTab(w, "IO")

    def _build_gdb_console_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        self.gdb_console = QPlainTextEdit()
        self.gdb_console.setObjectName("CodeView")
        self.gdb_console.setReadOnly(True)
        self.gdb_console.setMaximumBlockCount(10000)
        lay.addWidget(self.gdb_console, 1)
        bar = QHBoxLayout()
        self.gdb_cmd_ed = QLineEdit()
        self.gdb_cmd_ed.returnPressed.connect(self._send_gdb_cmd)
        self.btn_send_gdb = QPushButton()
        self.btn_send_gdb.clicked.connect(self._send_gdb_cmd)
        bar.addWidget(self.gdb_cmd_ed, 1)
        bar.addWidget(self.btn_send_gdb)
        lay.addLayout(bar)
        self.tab_gdb = w
        self.bottom_tabs.addTab(w, "GDB")

    def _build_breakpoints_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        bar = QHBoxLayout()
        self.btn_bp_add_wp = QPushButton()
        self.btn_bp_add_wp.clicked.connect(lambda: self._open_watchpoint_dialog(""))
        self.btn_bp_del = QPushButton()
        self.btn_bp_del.clicked.connect(self._delete_selected_bp)
        bar.addWidget(self.btn_bp_add_wp)
        bar.addWidget(self.btn_bp_del)
        bar.addStretch()
        lay.addLayout(bar)
        self.bp_tree = QTreeWidget()
        self.bp_tree.setHeaderLabels(["#", "Kind", "State", "Addr", "What"])
        lay.addWidget(self.bp_tree, 1)
        self.tab_bp = w
        self.bottom_tabs.addTab(w, "BP")

    def _build_symbols_data_tab(self) -> None:
        """Simboli & Dati: Stringhe | Import (PLT/GOT) | 📦 Variabili Globali Usate (separata da Rete!)."""
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        self.sym_nb = QTabWidget()
        lay.addWidget(self.sym_nb, 1)

        # 1. Stringhe
        sw = QWidget()
        sl = QVBoxLayout(sw)
        sl.setContentsMargins(4, 4, 4, 4)
        self.str_filter_ed = QLineEdit()
        self.str_filter_ed.textChanged.connect(self._render_strings_table)
        sl.addWidget(self.str_filter_ed)
        self.str_tree = QTreeWidget()
        self.str_tree.setHeaderLabels(["Addr", "Sec", "Xref", "String"])
        self.str_tree.itemDoubleClicked.connect(self._on_str_double_click)
        self.str_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.str_tree.customContextMenuRequested.connect(self._on_str_ctx_menu)
        sl.addWidget(self.str_tree, 1)
        self.tab_str_sub = sw
        self.sym_nb.addTab(sw, "Strings")

        # 2. Import PLT/GOT
        iw = QWidget()
        il = QVBoxLayout(iw)
        il.setContentsMargins(4, 4, 4, 4)
        self.imp_filter_ed = QLineEdit()
        self.imp_filter_ed.textChanged.connect(self._render_imports_table)
        il.addWidget(self.imp_filter_ed)
        self.imp_tree = QTreeWidget()
        self.imp_tree.setHeaderLabels(["Func", "PLT", "GOT", "Xref"])
        self.imp_tree.itemDoubleClicked.connect(self._on_imp_double_click)
        self.imp_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.imp_tree.customContextMenuRequested.connect(self._on_imp_ctx_menu)
        il.addWidget(self.imp_tree, 1)
        self.tab_imp_sub = iw
        self.sym_nb.addTab(iw, "Imports")

        # 3. 📦 Variabili Globali Usate (separata da Rete!)
        gw = QWidget()
        gl = QVBoxLayout(gw)
        gl.setContentsMargins(4, 4, 4, 4)
        gbar = QHBoxLayout()
        self.btn_glob_refresh = QPushButton()
        self.btn_glob_refresh.setObjectName("AccentBtn")
        self.btn_glob_refresh.clicked.connect(self._refresh_globals_and_network)
        self.glob_filter_ed = QLineEdit()
        self.glob_filter_ed.textChanged.connect(self._render_globals_table)
        self.lbl_glob_status = QLabel()
        self.lbl_glob_status.setObjectName("MutedLabel")
        gbar.addWidget(self.btn_glob_refresh)
        gbar.addWidget(self.glob_filter_ed)
        gbar.addWidget(self.lbl_glob_status, 1)
        gl.addLayout(gbar)
        self.glob_tree = QTreeWidget()
        self.glob_tree.setHeaderLabels(["Var", "Addr", "Sec", "Ops", "Refs", "Callers"])
        self.glob_tree.itemDoubleClicked.connect(self._on_glob_double_click)
        gl.addWidget(self.glob_tree, 1)
        self.tab_glob_sub = gw
        self.sym_nb.addTab(gw, "Globals")

        self.tab_symbols = w
        self.bottom_tabs.addTab(w, "Symbols")

    def _build_bt_vmmap_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        sp = QSplitter(Qt.Orientation.Horizontal)
        self.bt_tree = QTreeWidget()
        self.bt_tree.setHeaderLabels(["#", "Addr", "Func"])
        sp.addWidget(self.bt_tree)
        self.vmmap_tree = QTreeWidget()
        self.vmmap_tree.setHeaderLabels(["Start", "End", "Size", "Perms", "Obj"])
        sp.addWidget(self.vmmap_tree)
        lay.addWidget(sp, 1)
        self.tab_bt = w
        self.bottom_tabs.addTab(w, "BT")

    def _build_patch_mgr_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        bar = QHBoxLayout()
        self.btn_patch_toggle = QPushButton()
        self.btn_patch_toggle.clicked.connect(self._action_toggle_selected_patch)
        self.btn_patch_del = QPushButton()
        self.btn_patch_del.clicked.connect(self._action_delete_selected_patch)
        self.btn_patch_export = QPushButton()
        self.btn_patch_export.setObjectName("AccentBtn")
        self.btn_patch_export.clicked.connect(self._action_export_patched)
        self.btn_patch_undo = QPushButton("↶ Undo")
        self.btn_patch_undo.clicked.connect(self._action_patch_undo)
        self.btn_patch_redo = QPushButton("↷ Redo")
        self.btn_patch_redo.clicked.connect(self._action_patch_redo)
        self.btn_patch_reset = QPushButton()
        self.btn_patch_reset.clicked.connect(self._action_reset_patches)
        for b in (
            self.btn_patch_toggle,
            self.btn_patch_del,
            self.btn_patch_undo,
            self.btn_patch_redo,
            self.btn_patch_export,
            self.btn_patch_reset,
        ):
            bar.addWidget(b)
        bar.addStretch()
        lay.addLayout(bar)
        self.patch_tree = QTreeWidget()
        self.patch_tree.setHeaderLabels(["State", "Addr", "Note", "Diff"])
        self.patch_tree.setRootIsDecorated(False)
        self.patch_tree.setAlternatingRowColors(True)
        self.patch_tree.itemDoubleClicked.connect(lambda _it, _c: self._action_toggle_selected_patch())
        self.patch_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.patch_tree.customContextMenuRequested.connect(self._on_patch_ctx_menu)
        sc_del = QShortcut(QKeySequence(Qt.Key.Key_Delete), self.patch_tree)
        sc_del.setContext(Qt.ShortcutContext.WidgetShortcut)
        sc_del.activated.connect(self._action_delete_selected_patch)
        lay.addWidget(self.patch_tree, 1)
        self.tab_patches = w
        self.bottom_tabs.addTab(w, "Patches")

    def _build_ram_scanner_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        bar = QHBoxLayout()
        self.lbl_sc_val = QLabel()
        self.scan_val_ed = QLineEdit("100")
        self.scan_val_ed.setMaximumWidth(140)
        self.scan_val_ed.returnPressed.connect(self._run_first_scan)
        self.scan_type_cb = QComboBox()
        for k in SCAN_TYPES:
            self.scan_type_cb.addItem(k, k)
        self.btn_sc_first = QPushButton()
        self.btn_sc_first.setObjectName("AccentBtn")
        self.btn_sc_first.clicked.connect(self._run_first_scan)
        self.btn_sc_unk = QPushButton()
        self.btn_sc_unk.clicked.connect(self._run_unknown_scan)
        self.scan_mode_cb = QComboBox()
        for m in NEXT_SCAN_MODES:
            self.scan_mode_cb.addItem(m, m)
        self.btn_sc_next = QPushButton()
        self.btn_sc_next.clicked.connect(self._run_next_scan)
        self.btn_sc_reset = QPushButton()
        self.btn_sc_reset.clicked.connect(self._reset_scan)
        self.chk_sc_all_ram = QCheckBox()
        self.chk_sc_all_ram.setChecked(True)
        for widget in (
            self.lbl_sc_val, self.scan_val_ed, self.scan_type_cb,
            self.btn_sc_first, self.btn_sc_unk, self.scan_mode_cb,
            self.btn_sc_next, self.btn_sc_reset, self.chk_sc_all_ram,
        ):
            bar.addWidget(widget)
        bar.addStretch()
        lay.addLayout(bar)

        prow = QHBoxLayout()
        self.lbl_sc_status = QLabel()
        self.lbl_sc_status.setObjectName("MutedLabel")
        self.scan_prog = QProgressBar()
        self.scan_prog.setFixedWidth(150)
        self.scan_prog.setRange(0, 100)
        self.scan_prog.setValue(0)
        prow.addWidget(self.lbl_sc_status, 1)
        prow.addWidget(self.scan_prog)
        lay.addLayout(prow)

        self.scan_tree = QTreeWidget()
        self.scan_tree.setHeaderLabels(["Addr", "Val", "Prev", "Type", "Region"])
        self.scan_tree.itemDoubleClicked.connect(self._on_scan_hit_dbl)
        lay.addWidget(self.scan_tree, 1)
        self.tab_scan = w
        self.bottom_tabs.addTab(w, "Scan")

    def _build_py_console_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        bar = QHBoxLayout()
        self.lbl_py_snip = QLabel()
        self.py_snip_cb = QComboBox()
        for k in PYTHON_CONSOLE_SNIPPETS:
            self.py_snip_cb.addItem(k)
        self.btn_py_load = QPushButton()
        self.btn_py_load.clicked.connect(self._py_load_snippet)
        self.btn_py_run = QPushButton()
        self.btn_py_run.setObjectName("AccentBtn")
        self.btn_py_run.clicked.connect(self._py_run_script)
        self.btn_py_clear = QPushButton()
        self.btn_py_clear.clicked.connect(lambda: self.py_output.clear())
        for widget in (self.lbl_py_snip, self.py_snip_cb, self.btn_py_load, self.btn_py_run, self.btn_py_clear):
            bar.addWidget(widget)
        bar.addStretch()
        lay.addLayout(bar)

        sp = QSplitter(Qt.Orientation.Horizontal)
        self.py_editor = QPlainTextEdit()
        self.py_editor.setObjectName("CodeView")
        self.py_editor.setPlainText(PYTHON_CONSOLE_SNIPPETS["Lista Funzioni (Demangled)"])
        self.py_output = QPlainTextEdit()
        self.py_output.setObjectName("CodeView")
        self.py_output.setReadOnly(True)
        sp.addWidget(self.py_editor)
        sp.addWidget(self.py_output)
        lay.addWidget(sp, 1)
        self.tab_py = w
        self.bottom_tabs.addTab(w, "Python")

    def _build_gef_tab(self) -> None:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        bar = QHBoxLayout()
        self.gef_tele_ed = QLineEdit("$rsp")
        self.gef_tele_ed.setMaximumWidth(100)
        self.btn_gef_tele = QPushButton()
        self.btn_gef_tele.setObjectName("AccentBtn")
        self.btn_gef_tele.clicked.connect(self._gef_telescope)
        self.btn_gef_canary = QPushButton()
        self.btn_gef_canary.clicked.connect(
            lambda: self._gef_send(
                GefEngine.build_gdb_canary_command(
                    marker_start=self.GEF_MARKER_START,
                    marker_end=self.GEF_MARKER_END,
                )
            )
        )
        self.btn_gef_got = QPushButton()
        self.btn_gef_got.clicked.connect(self._gef_got)
        self.btn_gef_heap = QPushButton()
        self.btn_gef_heap.clicked.connect(
            lambda: self._gef_send(
                GefEngine.build_gdb_heap_command(
                    marker_start=self.GEF_MARKER_START,
                    marker_end=self.GEF_MARKER_END,
                )
            )
        )
        self.btn_gef_ptrace = QPushButton()
        self.btn_gef_ptrace.clicked.connect(self._gef_bypass_ptrace)

        self.gef_in_ed = QLineEdit("128")
        self.gef_in_ed.setMaximumWidth(130)
        self.btn_gef_create = QPushButton()
        self.btn_gef_create.clicked.connect(self._gef_pattern_create)
        self.btn_gef_offset = QPushButton()
        self.btn_gef_offset.clicked.connect(self._gef_pattern_offset)
        self.btn_gef_sys = QPushButton()
        self.btn_gef_sys.clicked.connect(self._gef_syscall)
        self.btn_gef_dec = QPushButton()
        self.btn_gef_dec.clicked.connect(self._gef_decode)
        for widget in (
            self.gef_tele_ed, self.btn_gef_tele, self.btn_gef_canary, self.btn_gef_got,
            self.btn_gef_heap, self.btn_gef_ptrace, self.gef_in_ed, self.btn_gef_create,
            self.btn_gef_offset, self.btn_gef_sys, self.btn_gef_dec,
        ):
            bar.addWidget(widget)
        bar.addStretch()
        lay.addLayout(bar)

        self.gef_output = QPlainTextEdit()
        self.gef_output.setObjectName("CodeView")
        self.gef_output.setReadOnly(True)
        lay.addWidget(self.gef_output, 1)
        self.tab_gef = w
        self.bottom_tabs.addTab(w, "GEF")

    def _build_network_tab(self) -> None:
        """Scheda dedicata e indipendente 🌐 Rete (separata dalle Variabili Globali!)."""
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 4, 4, 4)
        bar = QHBoxLayout()
        self.btn_net_refresh = QPushButton()
        self.btn_net_refresh.setObjectName("AccentBtn")
        self.btn_net_refresh.clicked.connect(self._refresh_globals_and_network)
        self.btn_net_bp = QPushButton()
        self.btn_net_bp.clicked.connect(self._action_net_breakpoints)
        self.lbl_net_status = QLabel()
        self.lbl_net_status.setObjectName("MutedLabel")
        bar.addWidget(self.btn_net_refresh)
        bar.addWidget(self.btn_net_bp)
        bar.addWidget(self.lbl_net_status, 1)
        lay.addLayout(bar)

        self.net_tree = QTreeWidget()
        self.net_tree.setHeaderLabels(["Op", "Src", "Indicator", "Addr", "Callers", "Detail"])
        self.net_tree.setColumnWidth(0, 140)
        self.net_tree.setColumnWidth(1, 68)
        self.net_tree.setColumnWidth(2, 220)
        self.net_tree.itemDoubleClicked.connect(self._on_net_double_click)
        lay.addWidget(self.net_tree, 1)
        self.tab_network = w
        self.bottom_tabs.addTab(w, "Network")

    def _bind_shortcuts(self) -> None:
        for seq, fn in (
            ("F2", self._action_toggle_bp_current),
            ("F6", self._gdb_pause),
            ("F7", lambda: self._gdb_step("si")),
            ("F8", lambda: self._gdb_step("ni")),
            ("F9", self._gdb_continue),
            ("F11", self._toggle_fullscreen),
            ("Ctrl+G", self._action_goto_addr),
            ("Space", self._toggle_studio_subview),
            ("Backspace", lambda: self.disasm_view.navigate_back()),
            ("N", self._action_rename_current),
            ("L", self._action_rename_current),
            (";", self._action_comment_current),
            ("X", self._action_xrefs_current),
            ("Ctrl+Shift+F", self._action_global_search),
            ("Ctrl+D", self._action_toggle_bookmark),
            ("Ctrl+B", self._action_open_bookmarks),
            ("Ctrl+E", self._action_open_eval_calc),
            ("Ctrl+Z", self._action_patch_undo),
            ("Ctrl+Y", self._action_patch_redo),
        ):
            sc = QShortcut(QKeySequence(seq), self)
            sc.activated.connect(fn)

    # =========================================================================
    # TEMA & LINGUA LIVE (TUTTI I 20 LOCALES/*.JSON)
    # =========================================================================
    def apply_theme_live(self) -> None:
        self.setStyleSheet(build_kitsune_qss(self.theme_name, self.font_size))
        self.soul_bar.set_theme(self.theme_name)
        self.emblem.set_theme(self.theme_name)
        self.disasm_view.set_theme(self.theme_name, self.font_size)
        self.cfg_view.set_theme(self.theme_name, self.font_size)
        self.hex_view.set_theme(self.theme_name, self.font_size)
        self.entropy_chart.set_theme(self.theme_name)
        self.c_highlighter.set_theme(self.theme_name)
        self._update_mode_buttons()

    def apply_language_live(self) -> None:
        t = self.tr.t
        self.btn_open.setText(t("btn_open"))
        self.btn_mode_static.setText(t("mode_static"))
        self.btn_mode_dynamic.setText(t("mode_dynamic"))
        self.btn_restart.setText(t("btn_restart"))
        self.btn_continue.setText(t("btn_continue"))
        self.btn_pause.setText(t("btn_pause"))
        self.btn_nexti.setText(t("btn_nexti"))
        self.btn_stepi.setText(t("btn_stepi"))
        self.lbl_args.setText(t("lbl_args"))
        self.btn_settings.setText(t("btn_settings"))

        self.lbl_funcs_hdr.setText(t("lbl_funcs_hdr"))
        self.func_tree.setHeaderLabels([t("col_func"), t("col_addr"), t("col_xref")])
        if hasattr(self, "side_tabs"):
            self.side_tabs.setTabText(0, f"ƒ {t('col_func')}")
            self.side_tabs.setTabText(1, f"📦 {t('ng_col_var')}")
            self.data_tree.setHeaderLabels([t("ng_col_var"), t("col_addr"), t("col_sec")])
        if hasattr(self, "btn_hex_write"):
            self.btn_hex_write.setText(t("mp_title"))

        self.btn_sub_disasm.setText(t("btn_view_disasm"))
        self.btn_sub_cfg.setText(t("btn_view_cfg"))
        self.btn_nav_back.setText(t("btn_back"))
        self.btn_find.setText(f"🔍 {t('btn_find')}")
        self.btn_goto.setText(f"{t('btn_goto')} [Ctrl+G]")

        self.btn_qa_bp.setText(t("qa_bp"))
        self.btn_qa_ren.setText(t("qa_rename"))
        self.btn_qa_cmt.setText(t("qa_comment"))
        self.btn_qa_xref.setText(t("qa_xrefs"))
        self.btn_qa_patch.setText(t("qa_patch"))
        self.btn_qa_nop.setText(t("qa_nop"))

        # Right Inspector tabs
        self.right_tabs.setTabText(0, f"🎛 {t('tab_cpu_stack')}")
        self.right_tabs.setTabText(1, f"🧬 {t('tab_c_code')}")
        self.right_tabs.setTabText(2, f"🔢 {t('tab_dump')}")
        self.right_tabs.setTabText(3, f"🛡 {t('tab_elf_info')}")
        self.right_tabs.setTabText(4, f"👁 {t('tab_var_watch')}")
        self.right_tabs.setTabText(5, f"🧱 {t('tab_structs')}")

        self.elf_nb.setTabText(0, t("subtab_checksec"))
        self.elf_nb.setTabText(1, t("subtab_sections"))
        self.elf_nb.setTabText(2, f"📦 {t('tab_unpacker')}")
        self.elf_nb.setTabText(3, t("subtab_libs"))

        self.btn_take_snap.setText(t("btn_snapshot"))
        self.btn_diff_snap.setText(t("btn_snap_diff"))
        self.reg_tree.setHeaderLabels(["Reg", t("col_val_hex"), t("col_reg_info")])
        self.btn_decompile.setText(t("btn_decompile"))
        if hasattr(self, "btn_ghidra_profiles"):
            self.btn_ghidra_profiles.setText(t("btn_ghidra_profiles"))
        if hasattr(self, "btn_reset_vars"):
            self.btn_reset_vars.setText(f"↺ {t('btn_save_reset')}")
        self.lbl_hex_addr.setText(t("lbl_addr_reg"))
        self.btn_hex_go.setText(t("btn_inspect"))
        self.btn_unp_analyze.setText(t("unp_btn_analyze"))
        self.btn_unp_upx.setText(t("unp_btn_upx"))
        self.btn_unp_oep.setText(t("unp_btn_oep"))
        self.btn_unp_rebuild.setText(t("unp_btn_rebuild"))
        self.unpack_tree.setHeaderLabels([t("col_sec"), t("col_addr"), t("col_size"), t("col_perms"), t("unp_col_ent"), t("col_state")])
        self.btn_add_libs.setText(t("btn_add_libs"))
        self.elf_sec_tree.setHeaderLabels([t("col_prop"), t("col_val")])
        self.elf_sym_tree.setHeaderLabels([t("col_kind"), t("col_sym"), t("col_details")])

        self.btn_vw_add.setText(t("btn_add_wp"))
        self.btn_vw_stop.setText(t("btn_stop_wp"))
        self.btn_vw_clear.setText(t("btn_clear"))
        self.lbl_st_sel.setText(t("st_lbl_struct"))
        self.lbl_st_addr.setText(t("st_lbl_addr"))
        self.btn_st_go.setText(t("st_btn_inspect"))
        self.struct_tree.setHeaderLabels([t("st_col_off"), t("col_addr"), t("st_col_field"), t("st_col_type"), t("st_col_val"), t("st_col_raw")])

        # Bottom Dock tabs
        self.bottom_tabs.setTabText(0, f"🖥 {t('tab_prog_io')}")
        self.bottom_tabs.setTabText(1, f">_ {t('tab_gdb_console')}")
        self.bottom_tabs.setTabText(2, f"🔴 {t('tab_bp')}")
        self.bottom_tabs.setTabText(3, f"🔤 {t('tab_strings')} & {t('subtab_globals_used').replace('📦 ', '')}")
        self.bottom_tabs.setTabText(4, f"📚 {t('tab_bt_map')}")
        self.bottom_tabs.setTabText(5, f"🩹 {t('tab_patch_mgr')}")
        self.bottom_tabs.setTabText(6, f"🔍 {t('tab_mem_scan')}")
        self.bottom_tabs.setTabText(7, f"🐍 {t('tab_py_console')}")
        self.bottom_tabs.setTabText(8, f"⚡ {t('tab_gef')}")
        self.bottom_tabs.setTabText(9, t("subtab_network"))

        self.sym_nb.setTabText(0, t("subtab_rodata"))
        self.sym_nb.setTabText(1, t("subtab_plt"))
        self.sym_nb.setTabText(2, t("subtab_globals_used"))

        self.btn_send_stdin.setText(t("btn_send"))
        self.btn_send_gdb.setText(t("btn_send"))
        self.btn_bp_add_wp.setText(t("btn_add_wp"))
        self.btn_bp_del.setText(t("btn_delete"))
        self.btn_glob_refresh.setText(t("ng_btn_refresh"))
        self.glob_tree.setHeaderLabels([t("ng_col_var"), t("col_addr"), t("col_sec"), t("ng_col_ops"), t("ng_col_refs"), t("ng_col_callers")])
        self.btn_patch_toggle.setText(t("btn_save_toggle"))
        self.btn_patch_del.setText(t("btn_save_del"))
        self.btn_patch_export.setText(t("btn_save_export"))
        self.btn_patch_reset.setText(t("btn_save_reset"))
        self.patch_tree.setHeaderLabels([t("col_state_toggle"), t("col_addr"), t("col_patch_note"), t("col_patch_diff")])

        self.lbl_sc_val.setText(t("sc_lbl_val"))
        self.btn_sc_first.setText(t("sc_btn_first"))
        self.btn_sc_unk.setText(t("sc_btn_unk"))
        self.btn_sc_next.setText(t("sc_btn_next"))
        self.btn_sc_reset.setText(t("sc_btn_reset"))
        self.chk_sc_all_ram.setText(t("sc_chk_all_ram"))
        self.scan_tree.setHeaderLabels([t("col_addr"), t("sc_col_val"), t("sc_col_prev"), t("st_col_type"), t("sc_col_region")])

        self.lbl_py_snip.setText(t("py_lbl_snip"))
        self.btn_py_load.setText(t("py_btn_load"))
        self.btn_py_run.setText(t("py_btn_run"))
        self.btn_py_clear.setText(t("py_btn_clear"))

        self.btn_gef_tele.setText(t("gef_btn_tele"))
        self.btn_gef_canary.setText(t("gef_btn_canary"))
        self.btn_gef_got.setText(t("gef_btn_got"))
        self.btn_gef_heap.setText(t("gef_btn_heap"))
        self.btn_gef_ptrace.setText(t("gef_btn_ptrace"))
        self.btn_gef_create.setText(t("gef_btn_create"))
        self.btn_gef_offset.setText(t("gef_btn_offset"))
        self.btn_gef_sys.setText(t("gef_btn_syscall"))
        self.btn_gef_dec.setText(t("gef_btn_decode"))
        if not self.gef_output.toPlainText().strip():
            self.gef_output.setPlainText(t("gef_welcome"))

        self.btn_net_refresh.setText(t("ng_btn_refresh"))
        self.btn_net_bp.setText(t("ng_btn_net_bp"))
        self.net_tree.setHeaderLabels([t("ng_col_cat"), t("ng_col_src"), t("ng_col_ind"), t("col_addr"), t("ng_col_callers"), t("ng_col_det")])

        self.cfg_view.apply_language(self.tr)
        self.lbl_footer_leg.setText(t("footer_legend"))
        if not self.binary_path:
            self.lbl_rip.setText(t("gdb_inactive"))
            self.lbl_status.setText(t("msg_next_default"))
            self.lbl_unp_verdict.setText(t("unp_status_idle"))
            self.lbl_sc_status.setText(t("sc_status_ready"))
            self.lbl_glob_status.setText(t("ng_glob_idle"))
            self.lbl_net_status.setText(t("ng_net_idle"))
        else:
            self._render_globals_table()
            self._render_network_table()

    def _update_mode_buttons(self) -> None:
        self.btn_mode_static.setObjectName("StaticSoulActive" if self.view_mode == "static" else "")
        self.btn_mode_dynamic.setObjectName("DynamicSoulActive" if self.view_mode == "dynamic" else "")
        for b in (self.btn_mode_static, self.btn_mode_dynamic):
            b.style().unpolish(b)
            b.style().polish(b)

    def _set_view_mode(self, mode: str) -> None:
        self.view_mode = mode
        self._update_mode_buttons()

    def _set_studio_subview(self, sub: str) -> None:
        self.studio_subview = sub
        self.studio_stack.setCurrentIndex(0 if sub == "disasm" else 1)
        if sub == "cfg":
            self._refresh_cfg_for_current()

    def _toggle_studio_subview(self) -> None:
        self._set_studio_subview("cfg" if self.studio_subview == "disasm" else "disasm")

    def _toggle_fullscreen(self) -> None:
        if self.isFullScreen():
            self.showNormal()
        else:
            self.showFullScreen()

    def _bump_font(self, delta: int) -> None:
        self.font_size = max(8, min(18, self.font_size + delta))
        self.apply_theme_live()

    # =========================================================================
    # CARICAMENTO BINARIO ASINCRONO (ELF / PE) + AVVIO GDB
    # =========================================================================
    def _action_open_binary(self) -> None:
        start_dir = str(self.config.get("last_bin_dir", str(self.app_dir / "examples")))
        fp, _ = QFileDialog.getOpenFileName(self, self.tr.t("btn_open"), start_dir)
        if fp:
            self.config.set("last_bin_dir", str(Path(fp).parent))
            self.load_binary_async(fp)

    def load_binary_async(self, path: str) -> None:
        pre = classify_binary_load_error(path)
        if pre:
            code, det = pre
            info = get_error_info(code, lang=self.tr.lang)
            QMessageBox.warning(self, info.title, f"{info.description}\n\n{det}\n\n{info.recovery_hint}")
            return

        self.lbl_status.setText(self.tr.t("msg_loading_bin", name=Path(path).name))
        abs_path = os.path.abspath(path)
        lib_dirs_snap = list(self.custom_lib_dirs)
        self._load_gen += 1
        gen = self._load_gen

        def _worker():
            try:
                mapper = AddressMapper()
                mapper.load_binary(abs_path)
                prog = StaticAnalyzer.build_static_program(abs_path, mapper)
                xrefs = XrefEngine()
                xrefs.build(prog)
                elf_info = StaticAnalyzer.analyze_elf_details(abs_path)
                ldd_libs: List[tuple[str, str, str]] = []
                if mapper.binary_format == "elf":
                    dep_info = inspect_elf_dependencies_static(abs_path, extra_lib_dirs=lib_dirs_snap)
                    interp = str(dep_info.get("interpreter") or "")
                    if dep_info.get("suspicious_interp"):
                        elf_info["suspicious_interp"] = interp
                        ldd_libs.append(("⚠ PT_INTERP SOSPETTO", interp, "Interpreter non standard (possibile malware!)"))
                    elif interp:
                        ldd_libs.append(("PT_INTERP (static)", interp, "OK"))
                    for lib_nm, lib_res in dep_info.get("resolved", []):
                        ldd_libs.append(("DT_NEEDED (static)", lib_nm, lib_res))
                elf_info["ldd_libs"] = ldd_libs
                self.binaryLoaded.emit(gen, abs_path, {"mapper": mapper, "prog": prog, "xrefs": xrefs, "elf_info": elf_info}, None)
            except Exception as exc:
                self.binaryLoaded.emit(gen, abs_path, None, str(exc))

        threading.Thread(target=_worker, daemon=True, name="Qt-BinLoader").start()

    def _reset_session_ui_for_new_binary(self) -> None:
        """Azzera la sessione GDB precedente e tutti i pannelli dinamici/Ghidra prima di caricare un nuovo binario."""
        self.gdb.stop_session()
        self.program_running = False
        self.inferior_busy = False
        self.current_rip = None
        self._ghidra_gen += 1
        self.btn_decompile.setEnabled(True)

        self.c_functions.clear()
        self._c_var_renames.clear()
        self._active_c_func_name = None
        self._active_cfg_func_addr = None
        self._c_block_to_ghidra_line.clear()
        self._ghidra_line_to_c_blocks.clear()
        self.cfg_view.set_cfg(None, None)
        self.c_func_tree.clear()
        self.c_editor.clear()

        self.mem_scanner.reset()
        self.scan_tree.clear()
        self._set_scan_busy(False)

        self._var_access_events.clear()
        self.var_log_tree.clear()
        self._pending_wp_hit = None
        self._last_wp_log_item = None
        self._active_data_inspector = None
        self._pending_rebuild_out_path = None
        self._pending_struct_name = None

        self.reg_tree.clear()
        self.bp_tree.clear()
        self.bt_tree.clear()
        self.vmmap_tree.clear()
        self.stack_text.clear()
        self._last_regs.clear()
        self._last_eflags = 0
        self.flags_bar.update_eflags(0)
        self.lbl_rip.setText(self.tr.t("gdb_inactive"))

    def _on_binary_loaded(self, gen: int, path: str, res: Optional[Dict[str, Any]], err: Optional[str]) -> None:
        if gen != self._load_gen:
            return
        if err or not res:
            QMessageBox.critical(self, "Error", err or "Unknown error")
            return
        self._reset_session_ui_for_new_binary()

        self.binary_path = path
        self.binary_name = Path(path).name
        self.addr_mapper = res["mapper"]
        self.static_prog = res["prog"]
        self.xref_engine = res["xrefs"]
        self.project_db.load_for_binary(self.binary_name, mapper=self.addr_mapper, static_prog=self.static_prog)
        self._bp_addrs = set(self.project_db.breakpoints_static)

        fmt = "PE64" if self.addr_mapper.binary_format == "pe" else ("PIE" if self.addr_mapper.is_pie else "No-PIE")
        self.lbl_bin_badge.setText(f"📦 {self.binary_name} • {fmt}")
        self.setWindowTitle(f"Kitsune Qt6 — {self.binary_name}")

        self._populate_disasm_static()
        self._render_sidebar_tree()
        self._render_bookmarks_panel()
        self._render_strings_table()
        self._render_imports_table()
        self._populate_elf_info(res.get("elf_info") or {})
        self._refresh_unpacker_report()
        self._refresh_globals_and_network()
        self._render_patches_table()

        # Auto-carica cache Ghidra SHA-256 se già presente su disco (< 2ms!)
        cur_prof = self.ghidra_profiles.get(self.ghidra_prof_cb.currentData() or "clean_ctf")
        cached_c = GhidraDecompiler.load_cached(path, self.config.conf_dir, profile_id=cur_prof.profile_id)
        if cached_c:
            self._on_ghidra_finished(self._ghidra_gen, path, cached_c, None)

        main_fn = next((f for f in self.static_prog.sorted_functions if f.orig_name == "main"), None)
        tgt = main_fn.start_addr if main_fn else (self.addr_mapper.entry_static or 0)
        if tgt:
            self.disasm_view.jump_to_address(tgt, push_history=False)
            self._inspect_hex_addr(tgt)
            self._refresh_cfg_for_addr(tgt, force=True)

        # Modalità Statica Sicura di default: NON esegue mai il binario all'apertura (protezione anti-malware!)
        elf_info = res.get("elf_info") or {}
        if elf_info.get("suspicious_interp"):
            susp = str(elf_info["suspicious_interp"])
            self._log_gdb(f"[⚠ SICUREZZA] PT_INTERP non standard rilevato: {susp} — NON eseguito!\n")
            self.lbl_status.setText(f"⚠ PT_INTERP sospetto ({susp}) — Modalità Statica Sicura")
        elif self.addr_mapper.binary_format == "elf":
            self.lbl_status.setText(f"🛡 Modalità Statica Sicura: {self.binary_name} — premi ▶ Avvia per eseguire in GDB")
        else:
            self.lbl_status.setText(f"🛡 PE Static Ready: {self.binary_name}")

    def _populate_disasm_static(self) -> None:
        if not self.static_prog:
            return
        rows: List[Dict[str, Any]] = []
        for fn in self.static_prog.sorted_functions:
            disp_fn = self.project_db.display_func_name(fn.orig_name, fn.start_addr)
            rows.append({
                "kind": "header",
                "addr_int": fn.start_addr,
                "static_addr": fn.start_addr,
                "addr_hex": fn.start_hex,
                "title": f"{disp_fn} ({fn.section} | {len(fn.insn_addrs)} insn)",
            })
            insn_list = fn.insn_addrs
            for i_pos, a in enumerate(insn_list):
                ins = self.static_prog.insns_by_addr.get(a)
                if not ins:
                    continue
                p_ent = self.project_db.get_patch_at(ins.addr)
                if p_ent and p_ent.enabled and p_ent.label:
                    disp_code = self.project_db.format_static_insn(ins, override_code=p_ent.label)
                    disp_mnem = p_ent.label.split()[0].lower()
                else:
                    disp_code = self.project_db.format_static_insn(ins)
                    disp_mnem = ins.mnemonic
                nxt_addr = insn_list[i_pos + 1] if (i_pos + 1) < len(insn_list) else (ins.addr + max(1, ins.size))
                bkind = getattr(ins, "branch_kind", "seq") or "seq"
                auto_cmt = getattr(ins, "comment", "") or ""
                if bkind == "cond" and ins.target_addr is not None:
                    br_hint = f"VERO→0x{ins.target_addr:x} | FALSO→0x{nxt_addr:x}"
                    auto_cmt = f"{br_hint}  {auto_cmt}".strip()
                elif bkind == "uncond" and ins.target_addr is not None:
                    br_hint = f"JMP→0x{ins.target_addr:x}"
                    auto_cmt = f"{br_hint}  {auto_cmt}".strip()
                rows.append({
                    "kind": "insn",
                    "addr_int": ins.addr,
                    "static_addr": ins.addr,
                    "func_addr": fn.start_addr,
                    "addr_hex": ins.addr_hex,
                    "mnemonic": disp_mnem,
                    "code": disp_code,
                    "size": ins.size,
                    "branch_kind": bkind,
                    "target_addr": ins.target_addr,
                    "next_addr": nxt_addr,
                    "auto_comment": auto_cmt,
                })
        patch_addrs = {p.static_addr for p in self.project_db.patches if p.enabled}
        self.disasm_view.disasm_model.set_rows(
            rows,
            bp_addrs=self._bp_addrs,
            patch_addrs=patch_addrs,
            comments=self.project_db.comments_by_addr,
            rip_addr=self.current_rip,
            bookmark_addrs=set(self.project_db.bookmarks.keys()),
        )
        self.lbl_status.setText(self.tr.t("msg_view_ready", mode=self.tr.t("mode_static"), count=len(self.static_prog.insns_by_addr)))

    def _render_sidebar_tree(self) -> None:
        self.func_tree.clear()
        self.data_tree.clear()
        if not self.static_prog:
            return
        flt = self.func_filter_ed.text().strip().lower()
        n_fn = 0
        for fn in self.static_prog.sorted_functions:
            disp = self.project_db.display_func_name(fn.orig_name, fn.start_addr)
            if flt and flt not in disp.lower() and flt not in fn.start_hex.lower():
                continue
            xr = len(self.xref_engine.get_xrefs_to(fn.start_addr)) if self.xref_engine else 0
            it = QTreeWidgetItem(self.func_tree, [f"ƒ {disp}", fn.start_hex, str(xr) if xr else ""])
            it.setData(0, Qt.ItemDataRole.UserRole, ("func", fn.start_addr))
            n_fn += 1

        n_dt = 0
        for ds in sorted(self.static_prog.data_symbols_by_addr.values(), key=lambda d: d.addr):
            disp = self.project_db.display_data_name(ds.orig_name, ds.addr)
            if flt and flt not in disp.lower() and flt not in f"0x{ds.addr:x}":
                continue
            prefix = "⚡ " if ds.is_func_ptr else "📦 "
            it = QTreeWidgetItem(self.data_tree, [prefix + disp, f"0x{ds.addr:x}", ds.section])
            it.setData(0, Qt.ItemDataRole.UserRole, ("data", ds.addr))
            n_dt += 1

        self.lbl_func_count.setText(f"{n_fn} {self.tr.t('unit_funcs')} • {n_dt} data")

    def _on_data_sidebar_ctx(self, pos) -> None:
        item = self.data_tree.itemAt(pos)
        if not item:
            return
        meta = item.data(0, Qt.ItemDataRole.UserRole)
        if not meta:
            return
        _kind, addr = meta
        t = self.tr.t
        menu = QMenu(self)
        menu.addAction(t("ctx_data_details"), lambda: self.open_data_inspector(addr))
        menu.addAction(t("ctx_who_touches"), lambda: self.open_who_touches_for_addr(addr))
        menu.addAction(t("ctx_data_rename"), lambda: self._rename_data(addr))
        menu.addAction(t("ctx_wp_add"), lambda: self._open_watchpoint_dialog(f"*{hex(self.addr_mapper.static_to_runtime(addr))}"))
        menu.addAction(t("ctx_data_hex"), lambda: self._inspect_hex_addr(addr))
        menu.exec(self.data_tree.viewport().mapToGlobal(pos))

    def _on_sidebar_clicked(self, item: QTreeWidgetItem, _col: int) -> None:
        meta = item.data(0, Qt.ItemDataRole.UserRole)
        if not meta:
            return
        kind, addr = meta
        if kind == "func":
            self.disasm_view.jump_to_address(addr)
            self._refresh_cfg_for_addr(addr, force=True)

    def _on_sidebar_double_clicked(self, item: QTreeWidgetItem, _col: int) -> None:
        meta = item.data(0, Qt.ItemDataRole.UserRole)
        if not meta:
            return
        kind, addr = meta
        if kind == "data":
            self.open_data_inspector(addr)
        elif kind == "func":
            self.disasm_view.jump_to_address(addr)

    def _on_sidebar_ctx(self, pos) -> None:
        item = self.func_tree.itemAt(pos)
        if not item:
            return
        meta = item.data(0, Qt.ItemDataRole.UserRole)
        if not meta or meta[0] == "hdr":
            return
        kind, addr = meta
        menu = QMenu(self)
        t = self.tr.t
        if kind == "data":
            menu.addAction(t("ctx_data_details"), lambda: self.open_data_inspector(addr))
            menu.addAction(t("ctx_data_rename"), lambda: self._rename_data(addr))
            menu.addAction(t("ctx_wp_add"), lambda: self._open_watchpoint_dialog(f"*{hex(self.addr_mapper.static_to_runtime(addr))}"))
            menu.addAction(t("ctx_data_hex"), lambda: self._inspect_hex_addr(addr))
        else:
            menu.addAction(t("ctx_func_rename"), lambda: self._rename_func(addr))
            menu.addAction(t("ctx_func_cfg"), lambda: (self._set_studio_subview("cfg"), self._refresh_cfg_for_addr(addr)))
            menu.addAction(t("ctx_func_bp"), lambda: self._toggle_bp_at(addr))
        menu.exec(self.func_tree.viewport().mapToGlobal(pos))


    def closeEvent(self, event) -> None:
        self._poll_timer.stop()
        self.gdb.stop_session()
        super().closeEvent(event)


def launch_qt_app(initial_binary: Optional[str] = None) -> int:
    import sys

    app = QApplication.instance() or QApplication(sys.argv)
    win = KitsuneQtWindow(initial_binary=initial_binary)
    splash = KitsuneQtSplash(theme_name=win.theme_name, hint_text=win.tr.t("splash_hint"))
    splash.show()
    app.processEvents()
    splash.advance(100)
    win.show()
    splash.close()
    return app.exec()
