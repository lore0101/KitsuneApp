#!/usr/bin/env python3
import queue
import sys
import tkinter as tk
from pathlib import Path
from gdb_backend import GdbController
from ghidra_backend import GhidraDecompiler, GhidraProfileManager
from other_tools import ConfigManager, MemScanEngine, SnapshotManager, Translator
from static_engine import AddressMapper, ProjectDB, StructManager, XrefEngine
from ui import GdbMixin, GhidraMixin, KitsuneSplash, LayoutMixin, PatchMixin, ToolsMixin, XrefsMixin
from ui.theme import apply_modern_style


class KitsuneApp(LayoutMixin, GdbMixin, PatchMixin, GhidraMixin, XrefsMixin, ToolsMixin):
    M_INIT_FILES = "===GUI_INIT_FILES==="
    M_INIT_MAP = "===GUI_INIT_MAP==="
    M_INIT_RIP = "===GUI_INIT_RIP==="
    M_INIT_END = "===GUI_INIT_END==="

    M_PROC_DISAS = "===GUI_PROC_DISAS==="
    M_PROC_END = "===GUI_PROC_END==="

    M_RIP = "===GUI_RIP==="
    M_DISAS = "===GUI_DISAS==="
    M_REGS = "===GUI_REGS==="
    M_STRS = "===GUI_STRS==="
    M_STACK = "===GUI_STACK==="
    M_DUMP = "===GUI_DUMP==="
    M_BPS = "===GUI_BPS==="
    M_BT = "===GUI_BT==="
    M_VMMAP = "===GUI_VMMAP==="
    M_END = "===GUI_END==="

    MAX_FULL_TEXT_BYTES = 65536

    def __init__(self, root: tk.Tk, initial_binary: str | None = None):
        self.root = root
        self.root.title("Kitsune — Hybrid Reverse Engineering Workbench")
        self.root.geometry("1480x900")
        self.root.minsize(1180, 720)

        # Configurazione, mapper indirizzi e database progetto (simboli, commenti, patch)
        self.config = ConfigManager()
        self.addr_mapper = AddressMapper()
        self.project_db = ProjectDB(self.config.conf_dir, self.addr_mapper)
        self.struct_mgr = StructManager(self.config.conf_dir)
        self.struct_mgr.load()
        self.mem_scanner = MemScanEngine()
        self.xref_engine = XrefEngine()
        self.symbols = self.project_db
        self.view_mode = "static"
        self.studio_subview = "disasm"  # "disasm" | "cfg"
        self.static_prog = None
        self.static_raw_items = []
        self.static_raw_funcs = []
        self.dyn_raw_items = []
        self.dyn_raw_funcs = []
        self.proc_raw_items = []
        self.proc_raw_funcs = []
        self.proc_line_to_header = {}
        self.selected_header = None
        self.persistent_patches: list = []
        self.ram_only_patches: dict = {}
        self.tr = Translator(self.config.get("language", "it"))
        self.theme_name = self.config.get("theme", "dark")
        self.static_font_size = int(self.config.get("font_size", 10))
        self.is_fullscreen = bool(self.config.get("start_fullscreen", False))
        self.palette = apply_modern_style(self.root, self.theme_name, self.static_font_size)

        self.gdb_queue = queue.Queue()
        self.prog_io_queue = queue.Queue()
        self.gdb = GdbController(self.gdb_queue, self.prog_io_queue)
        self.loading_binary = False
        self.decompiling = False

        # Metadati processo in RAM
        self.binary_path = ""
        self.binary_name = ""
        self.is_pie = False
        self.pie_base = 0
        self.static_entry_int = None
        self.runtime_entry_int = None
        self.exec_sections = []
        self.fetching_proc_map = False
        self.program_running = False
        self.inferior_busy = False

        # Stato 1-a-1
        self.current_runtime_rip = None
        self.current_arrow_line = None
        self.active_bp_addrs = set()

        self.proc_line_to_item = {}
        self.proc_addr_to_line = {}
        self.selected_item = None
        self.all_strings_cache = []
        self.func_map = {}
        self.last_search_pos = "1.0"
        self._pending_dump_patch = ("$rsp", [])

        # Cache Ghidra C + Profili di configurazione decompilatore
        self.ghidra_headless_path = self.config.get("ghidra_path") or GhidraDecompiler.find_analyze_headless()
        self.ghidra_profiles = GhidraProfileManager(self.config.conf_dir)
        self.ghidra_profiles.load()
        saved_gprof = self.config.get("ghidra_profile", "clean_ctf")
        self.ghidra_profile_var = tk.StringVar(value=self.ghidra_profiles.get(saved_gprof).name)
        self.c_functions = []
        self.active_c_func = None

        # Buffer parser GDB
        self.capture_mode = None
        self.current_section = None
        self._json_frame_buf: list[str] = []
        self.init_buf = {"files": [], "map": [], "rip": []}
        self.proc_disas_buf = []
        self.state_buf = {"rip": [], "disas": [], "regs": [], "strs": [],"stack": [], "dump": [], "bps": [], "bt": [], "vmmap": [],}

        # Variabili UI
        self.args_var = tk.StringVar()
        self.manual_cmd_var = tk.StringVar()
        self.prog_stdin_var = tk.StringVar()
        self.dump_addr_var = tk.StringVar(value="$rsp")
        self.hex_search_var = tk.StringVar()
        self.dump_inspector_var = tk.StringVar(value="Data Inspector: seleziona 1-8 byte nel dump")
        self._last_offline_dump_addr: int | None = None
        self._hex_search_hits: list[tuple[int, str, str]] = []
        self._hex_search_query: str = ""
        self._hex_search_idx: int = -1
        self.search_var = tk.StringVar()
        self.string_filter_var = tk.StringVar()
        self.str_only_xref_var = tk.BooleanVar(value=False)
        self.str_count_var = tk.StringVar(value="0 str.")
        self.imp_filter_var = tk.StringVar()
        self.imp_count_var = tk.StringVar(value="0 imp.")
        self.elf_sym_filter_var = tk.StringVar()
        self.elf_symbols_cache = []
        self.func_select_var = tk.StringVar()
        self.func_filter_var = tk.StringVar()
        self.func_count_var = tk.StringVar(value="0 funz.")
        self.follow_rip_var = tk.BooleanVar(value=True)
        self.var_auto_focus_var = tk.BooleanVar(value=True)
        self.var_alert_var = tk.StringVar(
            value="In attesa di accessi ai Watchpoint… (crea un Watchpoint e premi F9)"
        )
        self.var_access_summary: dict[tuple[str, str], dict] = {}
        self.var_access_events: list[dict] = []
        self.snapshot_mgr = SnapshotManager()
        self.snap_status_var = tk.StringVar(value="Nessuno snapshot")
        self._last_regs_map: dict[str, str] = {}
        self._last_eflags_int: int | None = None
        self.sidebar_visible = True
        self.pending_bp_static: set[int] = set()
        self.active_bp_static: set[int] = set()
        self.bp_num_by_static: dict[int, str] = {}
        self.bp_num_by_runtime: dict[str, str] = {}
        self._managed_gdb_bp_nums: set[str] = set()
        self._pending_run_until_static: int | None = None
        self._capture_started_at: float = 0.0
        self._proc_fetch_started_at: float = 0.0
        self.last_termination_signal: str = ""
        self._last_paused_signal: str = ""

        self.entry_var = tk.StringVar(value="Entry: N/D")
        self.rip_var = tk.StringVar(value="RIP: Fermo")
        self.next_action_var = tk.StringVar(value=self.tr.t("msg_next_default"))
        self.branch_info_var = tk.StringVar(value=self.tr.t("msg_branch_default"))
        self.status_var = tk.StringVar(
            value="Kitsune Pronto  |  F2: Breakpoint  |  N: Rinomina  |  ;: Commento  |  X: Xrefs  |  F7/F8/F9: Step/Run  |  Ctrl+F/G: Cerca/Vai"
        )
        self.legend_labels = []

        self._build_ui()
        self._build_menus()
        self._bind_shortcuts()
        self._apply_theme_live()
        self._apply_language_live()

        if self.is_fullscreen:
            self.root.attributes("-fullscreen", True)

        self._poll_queues()

        if initial_binary and Path(initial_binary).is_file():
            self._start_async_load(initial_binary)

    def _to_runtime_hex(self, rel_hex: str | None) -> str:
        if not rel_hex:
            return "N/D"
        return self.addr_mapper.static_hex_to_runtime_hex(rel_hex)

    def on_close(self):
        self.gdb.stop_session()
        self.root.destroy()


if __name__ == "__main__":
    arg_bin = sys.argv[1] if len(sys.argv) > 1 else None
    root = tk.Tk()
    root.withdraw()

    app = KitsuneApp(root, arg_bin)
    root.protocol("WM_DELETE_WINDOW", app.on_close)

    def _show_main():
        root.deiconify()
        root.lift()
        root.focus_force()

    KitsuneSplash(
        root,
        theme_name=app.theme_name,
        ghidra_cfg_path=app.ghidra_headless_path,
        on_finish=_show_main,
    )
    root.mainloop()