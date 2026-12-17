import tkinter as tk
from tkinter import scrolledtext, ttk

from gdb_backend.commands_catalog import CommandsDialog
from other_tools.config_manager import SettingsDialog
from ui.cfg_view import CfgCanvasView
from ui.panels import CpuFlagsBar
from ui.theme import (
    ASM_COLOR_SCHEME,
    apply_modern_style,
    configure_asm_tags,
    configure_c_tags,
    draw_kitsune_emblem,
    get_mono_font_family,
)
from ui.virtual_disasm import VirtualDisasmView


class LayoutMixin:
    def _build_ui(self):
        p = self.palette

        # Striscia superiore iconica bicolore da 2px (Blu Statico | Arancione Dinamico)
        self.top_brand_line = tk.Canvas(self.root, height=2, bg=p["bg_header"], highlightthickness=0)
        self.top_brand_line.pack(fill="x")
        self.top_brand_line.bind("<Configure>", self._redraw_top_brand_line)

        # ==================================================================
        # 1. COMMAND HEADER BAR (3 Zone Chiare: Target | Modalità & Debug | Utility)
        # ==================================================================
        self.header_bar = tk.Frame(self.root, bg=p["bg_header"], padx=12, pady=7)
        self.header_bar.pack(fill="x")

        # --- ZONA A (Sinistra): Brand Kitsune + Apertura Binario + Pill Target ---
        zone_left = tk.Frame(self.header_bar, bg=p["bg_header"])
        zone_left.pack(side="left")

        self.brand_canvas = tk.Canvas(zone_left, width=34, height=30, bg=p["bg_header"], highlightthickness=0)
        self.brand_canvas.pack(side="left", padx=(0, 6))

        brand_txt_box = tk.Frame(zone_left, bg=p["bg_header"])
        brand_txt_box.pack(side="left", padx=(0, 12))
        self.lbl_brand_title = tk.Label(
            brand_txt_box,
            text="KITSUNE",
            font=("Sans", 11, "bold"),
            bg=p["bg_header"],
            fg=p["text_main"],
        )
        self.lbl_brand_title.pack(anchor="w")

        self.btn_open = ttk.Button(
            zone_left,
            text="📂 Apri ELF",
            style="Accent.TButton",
            command=self._on_open_dialog,
        )
        self.btn_open.pack(side="left", padx=(0, 8))

        self.lbl_entry = tk.Label(
            zone_left,
            textvariable=self.entry_var,
            font=("Monospace", 8, "bold"),
            padx=10,
            pady=5,
            highlightthickness=1,
        )
        self.lbl_entry.pack(side="left", padx=(0, 10))

        # --- ZONA B (Centro): Selettore Segmentato Doppia Anima + Controlli GDB ---
        zone_mid = tk.Frame(self.header_bar, bg=p["bg_header"])
        zone_mid.pack(side="left", padx=4)

        self.mode_seg_wrap = tk.Frame(zone_mid, highlightthickness=1, padx=1, pady=1)
        self.mode_seg_wrap.pack(side="left", padx=(0, 12))

        self.btn_mode_static = tk.Button(
            self.mode_seg_wrap,
            text="📘 Statica ELF",
            font=("Sans", 9, "bold"),
            padx=11,
            pady=4,
            bd=0,
            relief="flat",
            highlightthickness=0,
            cursor="hand2",
            command=lambda: self._set_view_mode("static"),
        )
        self.btn_mode_static.pack(side="left")

        self.btn_mode_dynamic = tk.Button(
            self.mode_seg_wrap,
            text="⚡ Dinamica GDB",
            font=("Sans", 9, "bold"),
            padx=11,
            pady=4,
            bd=0,
            relief="flat",
            highlightthickness=0,
            cursor="hand2",
            command=lambda: self._set_view_mode("dynamic"),
        )
        self.btn_mode_dynamic.pack(side="left")
        # Alias retrocompatibile
        self.btn_mode_switch = self.btn_mode_dynamic

        # Deck di esecuzione GDB
        self.btn_restart = ttk.Button(zone_mid, text="↺ Riavvia", command=self._init_to_entry_point)
        self.btn_restart.pack(side="left", padx=(0, 4))

        self.btn_continue = ttk.Button(
            zone_mid,
            text="▶ Continua [F9]",
            style="Orange.TButton",
            command=self._cmd_continue,
        )
        self.btn_continue.pack(side="left", padx=2)

        self.btn_pause = ttk.Button(
            zone_mid,
            text="⏸ Pausa [F6]",
            style="Chip.TButton",
            command=self._cmd_pause,
        )
        self.btn_pause.pack(side="left", padx=2)

        self.btn_nexti = ttk.Button(zone_mid, text="⤵ Over [F8]", command=self._cmd_nexti)
        self.btn_nexti.pack(side="left", padx=2)

        self.btn_stepi = ttk.Button(zone_mid, text="↓ Into [F7]", command=self._cmd_stepi)
        self.btn_stepi.pack(side="left", padx=(2, 6))

        self.lbl_args = ttk.Label(zone_mid, text="Args:", style="ToolbarMuted.TLabel")
        self.lbl_args.pack(side="left", padx=(0, 3))
        self.ent_args = ttk.Entry(zone_mid, textvariable=self.args_var, width=8)
        self.ent_args.pack(side="left", padx=(0, 6))

        self.lbl_rip = tk.Label(
            zone_mid,
            textvariable=self.rip_var,
            font=("Monospace", 8, "bold"),
            padx=10,
            pady=5,
            highlightthickness=1,
            cursor="hand2",
        )
        self.lbl_rip.pack(side="left")
        self.lbl_rip.bind("<Button-1>", lambda _e: self._ctx_go_rip())

        # --- ZONA C (Destra): Utility Globali ---
        zone_right = tk.Frame(self.header_bar, bg=p["bg_header"])
        zone_right.pack(side="right")

        self.btn_fullscreen = ttk.Button(zone_right, text="⛶ F11", style="Chip.TButton", command=self._toggle_fullscreen)
        self.btn_fullscreen.pack(side="right", padx=(4, 0))
        self.btn_settings = ttk.Button(zone_right, text="⚙ Impostazioni", style="Chip.TButton", command=self._open_settings)
        self.btn_settings.pack(side="right", padx=4)
        self.btn_commands = ttk.Button(
            zone_right,
            text="⌨ Comandi GDB",
            style="Chip.TButton",
            command=lambda: CommandsDialog(
                self.root,
                self._insert_gdb_command_from_catalog,
                theme_name=self.theme_name,
                tr=self.tr,
            ),
        )
        self.btn_commands.pack(side="right", padx=4)

        self.header_sep = tk.Frame(self.root, height=1, bg=p["border"])
        self.header_sep.pack(fill="x")

        # ==================================================================
        # 2. WORKSPACE PRINCIPALE A 2 ASSI (Upper Studio + Full-Width Bottom Dock)
        # ==================================================================
        self.outer_vpaned = ttk.PanedWindow(self.root, orient="vertical")
        self.outer_vpaned.pack(fill="both", expand=True, padx=8, pady=6)

        self.upper_hpaned = ttk.PanedWindow(self.outer_vpaned, orient="horizontal")
        self.outer_vpaned.add(self.upper_hpaned, weight=7)

        # ------------------------------------------------------------------
        # PANNELLO SINISTRO/CENTRALE: STUDIO DISASSEMBLY & FUNZIONI
        # ------------------------------------------------------------------
        self.f_static = tk.Frame(self.upper_hpaned, bg=p["bg_surface"], highlightthickness=1)
        self.upper_hpaned.add(self.f_static, weight=6)

        # Intestazione pulita dello Studio Codice (con indicatore cromatico Blu/Arancione)
        self.studio_hdr = tk.Frame(self.f_static, bg=p["bg_header"], padx=10, pady=6)
        self.studio_hdr.pack(fill="x")

        self.studio_dot = tk.Label(self.studio_hdr, text="●", font=("Sans", 10, "bold"), bg=p["bg_header"])
        self.studio_dot.pack(side="left", padx=(0, 6))
        self.lbl_studio_title = tk.Label(
            self.studio_hdr,
            text="STUDIO DISASSEMBLY  •  STATICA ELF COMPLETA",
            font=("Sans", 9, "bold"),
            bg=p["bg_header"],
        )
        self.lbl_studio_title.pack(side="left")
        self.lbl_studio_hint = tk.Label(
            self.studio_hdr,
            text="Doppio click su call/jmp = entra  •  Backspace = indietro  •  Click destro = menu",
            font=("Sans", 8),
            bg=p["bg_header"],
        )
        self.lbl_studio_hint.pack(side="right")

        # Barra di Navigazione & Ricerca Codice
        nav_bar = ttk.Frame(self.f_static, style="Surface.TFrame", padding=(8, 6, 8, 6))
        nav_bar.pack(fill="x")

        self.btn_toggle_sidebar = ttk.Button(nav_bar, text="☰ Funzioni", style="Chip.TButton", command=self._toggle_func_sidebar)
        self.btn_toggle_sidebar.pack(side="left", padx=(0, 4))

        # Switcher rapido Studio: Disassembly Listing <-> Grafo CFG [Spazio]
        self.studio_view_seg = tk.Frame(
            nav_bar,
            bg=p["bg_elevated"],
            highlightthickness=1,
            highlightbackground=p["border_strong"],
        )
        self.studio_view_seg.pack(side="left", padx=(0, 6))
        self.btn_studio_disasm = tk.Button(
            self.studio_view_seg,
            text="📄 Disassembly",
            font=("Sans", 8, "bold"),
            bd=0,
            relief="flat",
            padx=8,
            pady=3,
            cursor="hand2",
            highlightthickness=0,
            command=lambda: self._set_studio_subview("disasm"),
        )
        self.btn_studio_disasm.pack(side="left")
        self.btn_studio_cfg = tk.Button(
            self.studio_view_seg,
            text="🕸 Grafo CFG",
            font=("Sans", 8, "bold"),
            bd=0,
            relief="flat",
            padx=8,
            pady=3,
            cursor="hand2",
            highlightthickness=0,
            command=lambda: self._set_studio_subview("cfg"),
        )
        self.btn_studio_cfg.pack(side="left")

        self.btn_nav_back = ttk.Button(
            nav_bar,
            text="← Indietro",
            style="Chip.TButton",
            command=self._studio_navigate_back,
        )
        self.btn_nav_back.pack(side="left", padx=(0, 8))

        self.lbl_func = ttk.Label(nav_bar, text="Salta a:", style="SurfaceMuted.TLabel")
        self.lbl_func.pack(side="left", padx=(0, 4))
        self.func_combo = ttk.Combobox(nav_bar, textvariable=self.func_select_var, state="readonly", width=18)
        self.func_combo.pack(side="left", padx=(0, 8))
        self.func_combo.bind("<<ComboboxSelected>>", self._on_func_selected)

        self.search_entry = ttk.Entry(nav_bar, textvariable=self.search_var, width=15)
        self.search_entry.pack(side="left", padx=(0, 4))
        self.search_entry.bind("<Return>", lambda _: self._search_next())
        self.btn_find = ttk.Button(nav_bar, text="🔍 Trova", style="Chip.TButton", command=self._search_next)
        self.btn_find.pack(side="left", padx=(0, 4))
        self.btn_goto = ttk.Button(nav_bar, text="Vai a [Ctrl+G]", style="Chip.TButton", command=self._goto_address_dialog)
        self.btn_goto.pack(side="left", padx=(0, 4))

        ttk.Button(nav_bar, text="A+", width=3, style="Chip.TButton", command=lambda: self._zoom_map(1)).pack(side="right", padx=(2, 0))
        ttk.Button(nav_bar, text="A-", width=3, style="Chip.TButton", command=lambda: self._zoom_map(-1)).pack(side="right", padx=(2, 0))

        self.nav_sep = tk.Frame(self.f_static, height=1, bg=p["border"])
        self.nav_sep.pack(fill="x")

        # Contenitore centrale dello Studio (ospita Welcome Screen oppure Split Sidebar + Disassembly)
        self.studio_body = tk.Frame(self.f_static, bg=p["bg_surface"])
        self.studio_body.pack(fill="both", expand=True)

        # --- A) Split Operativo: Sidebar Funzioni + Disassemblato Virtualizzato ---
        self.code_split = ttk.PanedWindow(self.studio_body, orient="horizontal")

        self.func_sidebar_frame = ttk.Frame(self.code_split, style="Surface.TFrame", padding=(6, 6, 4, 6))
        self.code_split.add(self.func_sidebar_frame, weight=1)

        f_hdr_row = ttk.Frame(self.func_sidebar_frame, style="Surface.TFrame", padding=(0, 0, 0, 4))
        f_hdr_row.pack(fill="x")
        self.lbl_funcs_hdr = ttk.Label(f_hdr_row, text="FUNZIONI", style="SurfaceMuted.TLabel", font=("Sans", 8, "bold"))
        self.lbl_funcs_hdr.pack(side="left")
        ttk.Label(f_hdr_row, textvariable=self.func_count_var, style="Surface.TLabel", font=("Monospace", 8, "bold")).pack(side="right")

        f_filter_bar = ttk.Frame(self.func_sidebar_frame, style="Surface.TFrame", padding=(0, 0, 0, 5))
        f_filter_bar.pack(fill="x")
        self.func_filter_entry = ttk.Entry(f_filter_bar, textvariable=self.func_filter_var, width=14)
        self.func_filter_entry.pack(side="left", fill="x", expand=True)
        self.func_filter_var.trace_add("write", lambda *_: self._render_func_sidebar())

        f_tree_wrap = ttk.Frame(self.func_sidebar_frame, style="Surface.TFrame")
        f_tree_wrap.pack(fill="both", expand=True)
        self.func_tree = ttk.Treeview(
            f_tree_wrap,
            columns=("name", "addr", "xrefs"),
            show="headings",
            selectmode="browse",
        )
        self.func_tree.heading("name", text="Funzione")
        self.func_tree.heading("addr", text="Indirizzo")
        self.func_tree.heading("xrefs", text="Xref")
        self.func_tree.column("name", width=138, anchor="w")
        self.func_tree.column("addr", width=82, anchor="w")
        self.func_tree.column("xrefs", width=42, anchor="center")
        f_tree_scroll = ttk.Scrollbar(f_tree_wrap, orient="vertical", command=self.func_tree.yview)
        self.func_tree.configure(yscrollcommand=f_tree_scroll.set)
        self.func_tree.pack(side="left", fill="both", expand=True)
        f_tree_scroll.pack(side="right", fill="y")
        self.func_tree.bind("<<TreeviewSelect>>", self._on_func_sidebar_select)
        self.func_tree.bind("<Button-3>", self._on_func_sidebar_right_click)
        self.func_tree.bind("<Double-1>", lambda _e: self._ctx_inspect_sidebar_data() if self._get_selected_sidebar_data()[0] is not None else None)

        self.code_view_stack = tk.Frame(self.code_split, bg=p["bg_surface"])
        self.code_split.add(self.code_view_stack, weight=4)

        self.disasm_view = VirtualDisasmView(
            self.code_view_stack,
            font_size=self.static_font_size,
            theme_name=self.theme_name,
            on_select_row=self._on_disasm_row_selected,
            on_right_click_row=self._on_disasm_row_right_click,
            on_double_click_row=self._on_disasm_row_double_click,
            on_zoom=self._zoom_map,
        )
        self.disasm_view.text.configure(bd=0, relief="flat", highlightthickness=0, padx=6, pady=4)
        self.disasm_view.pack(fill="both", expand=True)
        self.static_text = self.disasm_view.text

        self.cfg_view = CfgCanvasView(
            self.code_view_stack,
            font_size=self.static_font_size,
            theme_name=self.theme_name,
            tr=self.tr,
            on_select_insn=self._on_cfg_insn_selected,
            on_right_click_insn=self._on_cfg_insn_right_click,
            on_navigate_func=self._on_cfg_navigate_func,
            on_jump_to_listing=self._on_cfg_jump_to_listing,
            on_request_ghidra=self._start_ghidra_decompile,
        )
        self._update_studio_subview_style()

        # --- B) Welcome / Onboarding View (mostrata a primo impatto prima di aprire un file) ---
        self._build_welcome_overlay()

        # --- Barra Azioni Rapide (Scorciatoie cliccabili) + Legenda Sintassi ---
        self.quick_sep = tk.Frame(self.f_static, height=1, bg=p["border"])
        self.quick_sep.pack(fill="x")

        self.quick_bar = ttk.Frame(self.f_static, style="Surface.TFrame", padding=(8, 5))
        self.quick_bar.pack(fill="x")

        self.quick_action_btns: list[tuple[str, ttk.Button]] = []
        for q_key, q_lbl, q_cmd in (
            ("qa_bp", "● Breakpoint [F2]", self._shortcut_toggle_bp),
            ("qa_rename", "🏷 Rinomina [N]", self._shortcut_rename),
            ("qa_comment", "💬 Commento [;]", self._shortcut_comment),
            ("qa_xrefs", "🔗 XREFs [X]", self._shortcut_xrefs),
            ("qa_patch", "🔧 Patch ASM", self._ctx_patch_instruction),
            ("qa_nop", "⊘ NOP", self._ctx_nop_instruction),
        ):
            b = ttk.Button(self.quick_bar, text=q_lbl, style="Chip.TButton", command=q_cmd)
            b.pack(side="left", padx=(0, 4))
            self.quick_action_btns.append((q_key, b))

        legend_box = ttk.Frame(self.quick_bar, style="Surface.TFrame")
        legend_box.pack(side="right")
        for key, spec in ASM_COLOR_SCHEME.items():
            lbl = tk.Label(legend_box, text=f"● {spec['label']}", font=("Sans", 8, "bold"))
            lbl.pack(side="left", padx=(6, 0))
            self.legend_labels.append((key, lbl))

        # --- Guida Contestuale Esecuzione & Bivi (compatta, integrata in basso allo Studio) ---
        self.ctx_guide_wrap = tk.Frame(self.f_static, highlightthickness=0)
        self.ctx_guide_wrap.pack(fill="x")
        self.ctx_guide_stripe = tk.Frame(self.ctx_guide_wrap, width=4)
        self.ctx_guide_stripe.pack(side="left", fill="y")
        ctx_guide_inner = tk.Frame(self.ctx_guide_wrap)
        ctx_guide_inner.pack(side="left", fill="x", expand=True)
        self.ctx_guide_inner = ctx_guide_inner

        self.lbl_next_action = tk.Label(
            ctx_guide_inner,
            textvariable=self.next_action_var,
            font=("Monospace", 8, "bold"),
            padx=10,
            pady=3,
            anchor="w",
        )
        self.lbl_next_action.pack(fill="x")
        self.lbl_branch_info = tk.Label(
            ctx_guide_inner,
            textvariable=self.branch_info_var,
            font=("Monospace", 8),
            padx=10,
            pady=2,
            anchor="w",
        )
        self.lbl_branch_info.pack(fill="x")

        # ------------------------------------------------------------------
        # PANNELLO DESTRO: ISPETTORE LIVE (CPU & Stack | Codice C | Hex Dump | Info ELF)
        # ------------------------------------------------------------------
        self.inspector_card = tk.Frame(self.upper_hpaned, bg=p["bg_surface"], highlightthickness=1)
        self.upper_hpaned.add(self.inspector_card, weight=4)

        self.top_right_nb = ttk.Notebook(self.inspector_card)
        self.top_right_nb.pack(fill="both", expand=True)

        # Scheda 1: CPU, Flag & Stack Live ($rsp) insieme a colpo d'occhio!
        self.tab_regs_frame = ttk.Frame(self.top_right_nb, style="Surface.TFrame", padding=6)
        self.top_right_nb.add(self.tab_regs_frame, text="🎛 CPU & Stack")

        self.flags_bar = CpuFlagsBar(self.tab_regs_frame, self._on_toggle_cpu_flag, theme_name=self.theme_name)
        self.flags_bar.pack(fill="x", pady=(0, 6))

        cpu_vsplit = ttk.PanedWindow(self.tab_regs_frame, orient="vertical")
        cpu_vsplit.pack(fill="both", expand=True)

        reg_box = ttk.Frame(cpu_vsplit, style="Surface.TFrame")
        cpu_vsplit.add(reg_box, weight=3)

        snap_bar = ttk.Frame(reg_box, style="Surface.TFrame", padding=(0, 0, 0, 4))
        snap_bar.pack(fill="x")
        self.btn_take_snap = ttk.Button(
            snap_bar, text="📸 Snapshot", style="Chip.TButton", command=self._take_state_snapshot
        )
        self.btn_take_snap.pack(side="left", padx=(0, 4))
        self.btn_diff_snap = ttk.Button(
            snap_bar, text="🔀 Diff Stato", style="Chip.TButton", command=self._open_snapshot_diff_dialog
        )
        self.btn_diff_snap.pack(side="left", padx=(0, 4))
        self.btn_clear_snap = ttk.Button(
            snap_bar, text="✕", width=2, style="Chip.TButton", command=self._clear_state_snapshot
        )
        self.btn_clear_snap.pack(side="left", padx=(0, 6))
        ttk.Label(
            snap_bar,
            textvariable=self.snap_status_var,
            style="SurfaceMuted.TLabel",
            font=("Monospace", 8),
        ).pack(side="right")

        reg_tree_wrap = ttk.Frame(reg_box, style="Surface.TFrame")
        reg_tree_wrap.pack(fill="both", expand=True)
        self.reg_tree = ttk.Treeview(reg_tree_wrap, columns=("reg", "hex", "info"), show="headings", height=9)
        self.reg_tree.heading("reg", text="Reg")
        self.reg_tree.heading("hex", text="Valore Hex")
        self.reg_tree.heading("info", text="Decimale / Stringa Puntata")
        self.reg_tree.column("reg", width=56, anchor="center")
        self.reg_tree.column("hex", width=135, anchor="w")
        self.reg_tree.column("info", width=195, anchor="w")
        reg_vs = ttk.Scrollbar(reg_tree_wrap, orient="vertical", command=self.reg_tree.yview)
        self.reg_tree.configure(yscrollcommand=reg_vs.set)
        self.reg_tree.pack(side="left", fill="both", expand=True)
        reg_vs.pack(side="right", fill="y")
        self.reg_tree.bind("<Double-1>", self._on_edit_register)
        self.reg_tree.bind("<Button-3>", self._on_reg_right_click)

        self.lbl_hint_regs = ttk.Label(
            reg_box,
            text="Doppio click = modifica registro  •  Click destro = apri in Hex Dump",
            style="SurfaceMuted.TLabel",
            font=("Sans", 8),
        )
        self.lbl_hint_regs.pack(anchor="w", pady=(3, 2))

        st_box = ttk.Frame(cpu_vsplit, style="Surface.TFrame", padding=(0, 4, 0, 0))
        cpu_vsplit.add(st_box, weight=2)
        st_hdr = ttk.Frame(st_box, style="Surface.TFrame", padding=(0, 0, 0, 3))
        st_hdr.pack(fill="x")
        self.lbl_stack_hdr = ttk.Label(st_hdr, text="STACK LIVE ($rsp)", style="SurfaceMuted.TLabel", font=("Sans", 8, "bold"))
        self.lbl_stack_hdr.pack(side="left")
        self.btn_open_rsp_dump = ttk.Button(
            st_hdr,
            text="Apri $rsp in Hex Dump ↗",
            style="Chip.TButton",
            command=lambda: self._quick_inspect_dump("$rsp"),
        )
        self.btn_open_rsp_dump.pack(side="right")
        self.stack_text = scrolledtext.ScrolledText(
            st_box,
            wrap="none",
            height=5,
            font=("Monospace", 9),
            bd=0,
            highlightthickness=1,
            state="disabled",
        )
        self.stack_text.pack(fill="both", expand=True)

        # Scheda 2: Decompilatore C (Ghidra)
        self.tab_c_frame = ttk.Frame(self.top_right_nb, style="Surface.TFrame", padding=6)
        self.top_right_nb.add(self.tab_c_frame, text="🧬 Codice C")

        c_bar = ttk.Frame(self.tab_c_frame, style="Surface.TFrame", padding=(0, 0, 0, 6))
        c_bar.pack(fill="x")
        self.btn_decompile = ttk.Button(
            c_bar,
            text="⚙ Decompila (Ghidra)",
            style="Accent.TButton",
            command=self._start_ghidra_decompile,
        )
        self.btn_decompile.pack(side="left", padx=(0, 4))
        self.ghidra_profile_combo = ttk.Combobox(
            c_bar,
            textvariable=self.ghidra_profile_var,
            values=[pr.name for pr in self.ghidra_profiles.list_profiles()],
            state="readonly",
            width=22,
        )
        self.ghidra_profile_combo.pack(side="left", padx=(0, 4))
        self.ghidra_profile_combo.bind("<<ComboboxSelected>>", self._on_ghidra_profile_changed)
        self.btn_ghidra_profiles = ttk.Button(
            c_bar,
            text="⚙ Profili",
            style="Chip.TButton",
            command=self._open_ghidra_profiles_dialog,
        )
        self.btn_ghidra_profiles.pack(side="left", padx=(0, 4))
        self.btn_ghidra_path = ttk.Button(c_bar, text="Percorso…", style="Chip.TButton", command=self._pick_ghidra_dir)
        self.btn_ghidra_path.pack(side="left", padx=(0, 6))
        self.c_count_var = tk.StringVar(value="0 funzioni")
        ttk.Label(c_bar, textvariable=self.c_count_var, style="SurfaceMuted.TLabel", font=("Monospace", 8, "bold")).pack(side="right")

        c_split = ttk.PanedWindow(self.tab_c_frame, orient="horizontal")
        c_split.pack(fill="both", expand=True)

        c_list_frame = ttk.Frame(c_split, style="Surface.TFrame")
        c_split.add(c_list_frame, weight=1)
        self.c_func_tree = ttk.Treeview(c_list_frame, columns=("name", "addr"), show="headings", height=10)
        self.c_func_tree.heading("name", text="Funzione")
        self.c_func_tree.heading("addr", text="Indirizzo")
        self.c_func_tree.column("name", width=110)
        self.c_func_tree.column("addr", width=95)
        self.c_func_tree.pack(fill="both", expand=True)
        self.c_func_tree.bind("<<TreeviewSelect>>", self._on_c_func_tree_select)
        self.c_func_tree.bind("<Button-3>", self._on_c_func_right_click)

        c_code_frame = ttk.Frame(c_split, style="Surface.TFrame")
        c_split.add(c_code_frame, weight=3)
        self.c_text = scrolledtext.ScrolledText(
            c_code_frame,
            wrap="none",
            font=(get_mono_font_family(), self.static_font_size),
            bd=0,
            highlightthickness=1,
            state="disabled",
            padx=6,
            pady=4,
        )
        self.c_text.pack(fill="both", expand=True)
        self.c_text.bind("<Button-3>", self._on_c_code_right_click)
        self._set_c_placeholder()

        # Scheda 3: Hex Editor Ibrido (ELF Offline + RAM Live GDB)
        self.tab_dump_frame = ttk.Frame(self.top_right_nb, style="Surface.TFrame", padding=6)
        self.top_right_nb.add(self.tab_dump_frame, text="🔢 Hex Editor")

        dump_bar = ttk.Frame(self.tab_dump_frame, style="Surface.TFrame", padding=(0, 0, 0, 4))
        dump_bar.pack(fill="x")
        self.lbl_dump_addr = ttk.Label(dump_bar, text="Indirizzo / Reg:", style="SurfaceMuted.TLabel")
        self.lbl_dump_addr.pack(side="left", padx=(0, 4))
        d_ent = ttk.Entry(dump_bar, textvariable=self.dump_addr_var, width=14)
        d_ent.pack(side="left", padx=(0, 4))
        d_ent.bind("<Return>", lambda _: self._inspect_hex_dump())
        self.btn_inspect = ttk.Button(dump_bar, text="Ispeziona", style="Chip.TButton", command=self._inspect_hex_dump)
        self.btn_inspect.pack(side="left", padx=(0, 4))
        self.btn_dump_prev = ttk.Button(
            dump_bar, text="◀ -256", style="Chip.TButton", command=lambda: self._page_hex_dump(-256)
        )
        self.btn_dump_prev.pack(side="left", padx=1)
        self.btn_dump_next = ttk.Button(
            dump_bar, text="▶ +256", style="Chip.TButton", command=lambda: self._page_hex_dump(256)
        )
        self.btn_dump_next.pack(side="left", padx=(1, 6))

        self.lbl_dump_source = tk.Label(
            dump_bar,
            text="📘 ELF Offline",
            font=("Sans", 8, "bold"),
            bg=p["accent_soft"],
            fg=p["accent_fg"],
            padx=7,
            pady=2,
            highlightthickness=1,
            highlightbackground=p["accent"],
        )
        self.lbl_dump_source.pack(side="right")

        dump_bar2 = ttk.Frame(self.tab_dump_frame, style="Surface.TFrame", padding=(0, 0, 0, 5))
        dump_bar2.pack(fill="x")
        for preset_sec in (".rodata", ".data", ".text", "entry"):
            ttk.Button(
                dump_bar2,
                text=preset_sec,
                style="Chip.TButton",
                command=lambda s=preset_sec: self._quick_inspect_dump(s),
            ).pack(side="left", padx=1)
        ttk.Label(dump_bar2, text="|", style="SurfaceMuted.TLabel").pack(side="left", padx=3)
        for preset_reg in ("$rsp", "$rbp", "$rdi", "$rip"):
            ttk.Button(
                dump_bar2,
                text=preset_reg,
                style="Chip.TButton",
                command=lambda r=preset_reg: self._quick_inspect_dump(r),
            ).pack(side="left", padx=1)

        self.btn_hex_search = ttk.Button(
            dump_bar2, text="🔍 AOB", style="Chip.TButton", command=self._search_hex_pattern
        )
        self.btn_hex_search.pack(side="right", padx=(2, 0))
        self.hex_search_entry = ttk.Entry(dump_bar2, textvariable=self.hex_search_var, width=14)
        self.hex_search_entry.pack(side="right", padx=(4, 2))
        self.hex_search_entry.bind("<Return>", lambda _: self._search_hex_pattern())

        self.dump_text = scrolledtext.ScrolledText(
            self.tab_dump_frame,
            wrap="none",
            font=("Monospace", 8),
            bd=0,
            highlightthickness=1,
            state="disabled",
            padx=6,
            pady=4,
        )
        self.dump_text.pack(fill="both", expand=True)
        self.dump_text.bind("<ButtonRelease-1>", self._on_dump_selection_changed)
        self.dump_text.bind("<Button-3>", self._on_dump_right_click)

        self.lbl_dump_inspector = tk.Label(
            self.tab_dump_frame,
            textvariable=self.dump_inspector_var,
            font=("Monospace", 8),
            bg=p["bg_header"],
            fg=p["accent_fg"],
            anchor="w",
            padx=6,
            pady=3,
        )
        self.lbl_dump_inspector.pack(fill="x", pady=(3, 0))

        self.lbl_hint_dump = ttk.Label(
            self.tab_dump_frame,
            text="Seleziona byte Hex/ASCII + Click destro per modificare (RAM o ELF offline) o creare Watchpoint",
            style="SurfaceMuted.TLabel",
            font=("Sans", 8),
        )
        self.lbl_hint_dump.pack(anchor="w", pady=(2, 0))

        # Scheda 4: Info ELF & Checksec
        self.tab_elf_frame = ttk.Frame(self.top_right_nb, style="Surface.TFrame", padding=4)
        self.top_right_nb.add(self.tab_elf_frame, text="🛡 Info ELF")

        self.elf_nb = ttk.Notebook(self.tab_elf_frame)
        self.elf_nb.pack(fill="both", expand=True)

        self.elf_sec_tab = ttk.Frame(self.elf_nb, style="Surface.TFrame", padding=4)
        self.elf_nb.add(self.elf_sec_tab, text="Checksec & Hash")
        self.elf_sec_tree = ttk.Treeview(self.elf_sec_tab, columns=("prop", "val"), show="headings", height=10)
        self.elf_sec_tree.heading("prop", text="Proprietà")
        self.elf_sec_tree.heading("val", text="Valore / Stato")
        self.elf_sec_tree.column("prop", width=130)
        self.elf_sec_tree.column("val", width=260)
        self.elf_sec_tree.pack(fill="both", expand=True)

        self.elf_sect_tab = ttk.Frame(self.elf_nb, style="Surface.TFrame", padding=4)
        self.elf_nb.add(self.elf_sect_tab, text="Sezioni & Entropia")
        self._elf_entropy_data: list[tuple[str, float, str]] = []
        self.lbl_entropy_summary = tk.Label(
            self.elf_sect_tab,
            text="Grafico Entropia Shannon (0.0 – 8.0)  •  🟢 < 6.5 Normale  •  🟠 6.5–7.2 Alta  •  🔴 ≥ 7.2 Packed",
            bg=p["bg_surface"],
            fg=p["text_muted"],
            font=(get_mono_font_family(), 8),
            anchor="w",
            padx=4,
            pady=2,
        )
        self.lbl_entropy_summary.pack(fill="x")
        self.elf_entropy_canvas = tk.Canvas(
            self.elf_sect_tab,
            bg=p["bg_console"],
            highlightthickness=1,
            highlightbackground=p["border"],
        )
        self.elf_entropy_canvas.pack(fill="both", expand=True)
        self.elf_entropy_canvas.bind("<Configure>", lambda _e: self._draw_entropy_chart())

        self.elf_imp_tab = ttk.Frame(self.elf_nb, style="Surface.TFrame", padding=4)
        self.elf_nb.add(self.elf_imp_tab, text="Librerie & Simboli")
        imp_bar = ttk.Frame(self.elf_imp_tab, style="Surface.TFrame", padding=(0, 0, 0, 4))
        imp_bar.pack(fill="x")
        self.lbl_elf_sym_filter = ttk.Label(imp_bar, text="Filtra:", style="SurfaceMuted.TLabel")
        self.lbl_elf_sym_filter.pack(side="left", padx=(0, 4))
        ttk.Entry(imp_bar, textvariable=self.elf_sym_filter_var).pack(side="left", fill="x", expand=True)
        self.elf_sym_filter_var.trace_add("write", lambda *_: self._render_elf_symbols_table())
        ttk.Button(
            imp_bar,
            text="📚 Librerie (.so)…",
            style="Chip.TButton",
            command=self.open_custom_libs_dialog,
        ).pack(side="right", padx=(6, 0))

        self.elf_sym_tree = ttk.Treeview(self.elf_imp_tab, columns=("kind", "name", "info"), show="headings", height=9)
        self.elf_sym_tree.heading("kind", text="Tipo")
        self.elf_sym_tree.heading("name", text="Simbolo / Libreria")
        self.elf_sym_tree.heading("info", text="Dettagli")
        self.elf_sym_tree.column("kind", width=68, anchor="center")
        self.elf_sym_tree.column("name", width=185)
        self.elf_sym_tree.column("info", width=140)
        self.elf_sym_tree.pack(fill="both", expand=True)

        # Scheda 5: Monitor Dedicato "Accessi Variabili" (Chi tocca, Quante volte, Cambio Valore)
        self.tab_var_watch_frame = ttk.Frame(self.top_right_nb, style="Surface.TFrame", padding=6)
        self.top_right_nb.add(self.tab_var_watch_frame, text="👁 Accessi Var")

        self.var_alert_frame = tk.Frame(
            self.tab_var_watch_frame,
            bg=p["bg_header"],
            highlightthickness=1,
            highlightbackground=p["border"],
            padx=8,
            pady=5,
        )
        self.var_alert_frame.pack(fill="x", pady=(0, 6))
        self.lbl_var_alert = tk.Label(
            self.var_alert_frame,
            textvariable=self.var_alert_var,
            font=("Sans", 8, "bold"),
            bg=p["bg_header"],
            fg=p["text_muted"],
            anchor="w",
            justify="left",
        )
        self.lbl_var_alert.pack(fill="x")

        vw_bar = ttk.Frame(self.tab_var_watch_frame, style="Surface.TFrame", padding=(0, 0, 0, 5))
        vw_bar.pack(fill="x")
        self.btn_vw_add = ttk.Button(
            vw_bar, text="+ 👁 Watchpoint", style="Accent.TButton", command=self._open_watchpoint_dialog
        )
        self.btn_vw_add.pack(side="left", padx=(0, 4))
        self.btn_vw_jump = ttk.Button(
            vw_bar, text="↗ Vai", style="Chip.TButton", command=self._vw_jump_selected
        )
        self.btn_vw_jump.pack(side="left", padx=2)
        self.btn_vw_bp = ttk.Button(
            vw_bar, text="● BP", style="Chip.TButton", command=self._vw_bp_selected
        )
        self.btn_vw_bp.pack(side="left", padx=2)
        self.btn_vw_nop = ttk.Button(
            vw_bar, text="⊘ NOP", style="Chip.TButton", command=self._vw_nop_selected
        )
        self.btn_vw_nop.pack(side="left", padx=2)
        self.btn_vw_stop_wp = ttk.Button(
            vw_bar, text="🛑 Ferma WP", style="Chip.TButton", command=self._clear_all_watchpoints
        )
        self.btn_vw_stop_wp.pack(side="left", padx=2)
        self.btn_vw_clear = ttk.Button(
            vw_bar, text="🧹 Pulisci", style="Chip.TButton", command=self._clear_var_access_tab
        )
        self.btn_vw_clear.pack(side="right", padx=(4, 0))
        self.chk_var_autofocus = ttk.Checkbutton(
            vw_bar,
            text="Auto-apri",
            style="Surface.TCheckbutton",
            variable=self.var_auto_focus_var,
        )
        self.chk_var_autofocus.pack(side="right", padx=4)

        vw_split = ttk.PanedWindow(self.tab_var_watch_frame, orient="vertical")
        vw_split.pack(fill="both", expand=True)

        vw_top = ttk.Frame(vw_split, style="Surface.TFrame")
        vw_split.add(vw_top, weight=3)
        self.lbl_vw_summary_hdr = ttk.Label(
            vw_top,
            text="CHI TOCCA LA VARIABILE & QUANTE VOLTE (Doppio click = salta all'istruzione)",
            style="SurfaceMuted.TLabel",
            font=("Sans", 8, "bold"),
        )
        self.lbl_vw_summary_hdr.pack(anchor="w", pady=(0, 3))

        vw_sum_wrap = ttk.Frame(vw_top, style="Surface.TFrame")
        vw_sum_wrap.pack(fill="both", expand=True)
        self.var_summary_tree = ttk.Treeview(
            vw_sum_wrap,
            columns=("hits", "kind", "var", "change", "func", "addr", "asm"),
            show="headings",
            height=6,
        )
        for col, title, w, anc in (
            ("hits", "Hit", 42, "center"),
            ("kind", "Tipo", 76, "center"),
            ("var", "Variabile", 110, "w"),
            ("change", "Valore", 95, "w"),
            ("func", "Funzione", 95, "w"),
            ("addr", "Indirizzo", 92, "w"),
            ("asm", "Istruzione", 180, "w"),
        ):
            self.var_summary_tree.heading(col, text=title)
            self.var_summary_tree.column(col, width=w, anchor=anc)
        vws_vs = ttk.Scrollbar(vw_sum_wrap, orient="vertical", command=self.var_summary_tree.yview)
        self.var_summary_tree.configure(yscrollcommand=vws_vs.set)
        self.var_summary_tree.pack(side="left", fill="both", expand=True)
        vws_vs.pack(side="right", fill="y")
        self.var_summary_tree.bind("<Double-1>", lambda _e: self._vw_jump_selected())
        self.var_summary_tree.bind("<Button-3>", self._on_vw_right_click)

        vw_bot = ttk.Frame(vw_split, style="Surface.TFrame", padding=(0, 4, 0, 0))
        vw_split.add(vw_bot, weight=2)
        self.lbl_vw_log_hdr = ttk.Label(
            vw_bot,
            text="CRONOLOGIA MODIFICHE / ACCESSI",
            style="SurfaceMuted.TLabel",
            font=("Sans", 8, "bold"),
        )
        self.lbl_vw_log_hdr.pack(anchor="w", pady=(0, 3))

        vw_log_wrap = ttk.Frame(vw_bot, style="Surface.TFrame")
        vw_log_wrap.pack(fill="both", expand=True)
        self.var_log_tree = ttk.Treeview(
            vw_log_wrap,
            columns=("seq", "kind", "var", "change", "func", "addr"),
            show="headings",
            height=4,
        )
        for col, title, w, anc in (
            ("seq", "#", 38, "center"),
            ("kind", "Tipo", 76, "center"),
            ("var", "Variabile", 115, "w"),
            ("change", "Cambio Valore", 115, "w"),
            ("func", "Funzione", 105, "w"),
            ("addr", "Indirizzo", 95, "w"),
        ):
            self.var_log_tree.heading(col, text=title)
            self.var_log_tree.column(col, width=w, anchor=anc)
        vwl_vs = ttk.Scrollbar(vw_log_wrap, orient="vertical", command=self.var_log_tree.yview)
        self.var_log_tree.configure(yscrollcommand=vwl_vs.set)
        self.var_log_tree.pack(side="left", fill="both", expand=True)
        vwl_vs.pack(side="right", fill="y")
        self.var_log_tree.bind("<Double-1>", lambda _e: self._vw_jump_from_log())

        # Tab 6: Editor & Ispettore Struct C personalizzate
        self._build_structs_tab()

        # ==================================================================
        # 3. DOCK INFERIORE A LARGHEZZA PIENA (Terminale, GDB, Stringhe/PLT, Patch, BP, Stack)
        # ==================================================================
        self.dock_card = tk.Frame(self.outer_vpaned, bg=p["bg_surface"], highlightthickness=1)
        self.outer_vpaned.add(self.dock_card, weight=3)

        self.right_nb = ttk.Notebook(self.dock_card)
        self.right_nb.pack(fill="both", expand=True)
        self.io_nb = self.right_nb

        # Dock 1: Terminale Programma (STDIN / STDOUT)
        self.tab_prog_io_frame = ttk.Frame(self.right_nb, style="Surface.TFrame", padding=6)
        self.right_nb.add(self.tab_prog_io_frame, text="🖥 Terminale Programma")

        self.prog_io_text = scrolledtext.ScrolledText(
            self.tab_prog_io_frame,
            height=7,
            wrap="word",
            font=("Monospace", 9),
            bg="#080C14",
            fg="#E2E8F0",
            bd=0,
            highlightthickness=1,
            state="disabled",
            padx=8,
            pady=6,
        )
        self.prog_io_text.pack(fill="both", expand=True)

        stdin_bar = ttk.Frame(self.tab_prog_io_frame, style="Surface.TFrame", padding=(0, 5, 0, 0))
        stdin_bar.pack(fill="x")
        ttk.Label(
            stdin_bar,
            text="STDIN ❯",
            style="Surface.TLabel",
            font=("Monospace", 9, "bold"),
        ).pack(side="left", padx=(0, 6))
        stdin_ent = ttk.Entry(stdin_bar, textvariable=self.prog_stdin_var)
        stdin_ent.pack(side="left", fill="x", expand=True, padx=(0, 6))
        stdin_ent.bind("<Return>", lambda _: self._send_program_stdin())
        self.btn_send_stdin = ttk.Button(
            stdin_bar,
            text="Invia al Programma",
            style="Accent.TButton",
            command=self._send_program_stdin,
        )
        self.btn_send_stdin.pack(side="right")

        # Dock 2: Console GDB Raw
        self.tab_gdb_frame = ttk.Frame(self.right_nb, style="Surface.TFrame", padding=6)
        self.right_nb.add(self.tab_gdb_frame, text=">_ Console GDB")

        self.console_text = scrolledtext.ScrolledText(
            self.tab_gdb_frame,
            height=7,
            wrap="word",
            font=("Monospace", 9),
            bd=0,
            highlightthickness=1,
            state="disabled",
            padx=8,
            pady=6,
        )
        self.console_text.pack(fill="both", expand=True)

        cmd_bar = ttk.Frame(self.tab_gdb_frame, style="Surface.TFrame", padding=(0, 5, 0, 0))
        cmd_bar.pack(fill="x")
        ttk.Label(cmd_bar, text="(gdb) ❯", style="Surface.TLabel", font=("Monospace", 9, "bold")).pack(side="left", padx=(0, 6))
        cmd_ent = ttk.Entry(cmd_bar, textvariable=self.manual_cmd_var)
        cmd_ent.pack(side="left", fill="x", expand=True, padx=(0, 6))
        cmd_ent.bind("<Return>", lambda _: self._send_manual_cmd())
        self.btn_send_gdb = ttk.Button(cmd_bar, text="Esegui", style="Orange.TButton", command=self._send_manual_cmd)
        self.btn_send_gdb.pack(side="right")

        # Dock 3: Stringhe (.rodata) & Import (PLT/GOT) con spazio orizzontale pieno!
        self.tab_str_frame = ttk.Frame(self.right_nb, style="Surface.TFrame", padding=4)
        self.right_nb.add(self.tab_str_frame, text="🔤 Stringhe & Import PLT")

        self.str_imp_nb = ttk.Notebook(self.tab_str_frame)
        self.str_imp_nb.pack(fill="both", expand=True)

        self.str_sub_tab = ttk.Frame(self.str_imp_nb, style="Surface.TFrame", padding=4)
        self.str_imp_nb.add(self.str_sub_tab, text="Stringhe (.rodata / .data)")

        sf_bar = ttk.Frame(self.str_sub_tab, style="Surface.TFrame", padding=(0, 0, 0, 4))
        sf_bar.pack(fill="x")
        self.lbl_str_filter = ttk.Label(sf_bar, text="🔍 Filtra stringhe:", style="SurfaceMuted.TLabel")
        self.lbl_str_filter.pack(side="left", padx=(0, 6))
        ttk.Entry(sf_bar, textvariable=self.string_filter_var).pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.string_filter_var.trace_add("write", lambda *_: self._render_strings_table())
        self.chk_only_xref = ttk.Checkbutton(
            sf_bar,
            text="Mostra solo referenziate (Xref > 0)",
            style="Surface.TCheckbutton",
            variable=self.str_only_xref_var,
            command=self._render_strings_table,
        )
        self.chk_only_xref.pack(side="left", padx=(0, 8))
        ttk.Label(sf_bar, textvariable=self.str_count_var, style="Surface.TLabel", font=("Monospace", 8, "bold")).pack(side="right")

        str_wrap = ttk.Frame(self.str_sub_tab, style="Surface.TFrame")
        str_wrap.pack(fill="both", expand=True)
        self.str_tree = ttk.Treeview(str_wrap, columns=("addr", "xrefs", "sec", "val"), show="headings", height=5)
        self.str_tree.heading("addr", text="Indirizzo ELF")
        self.str_tree.heading("xrefs", text="XREFs")
        self.str_tree.heading("sec", text="Sezione")
        self.str_tree.heading("val", text="Contenuto Stringa (Doppio click = salta al codice chiamante)")
        self.str_tree.column("addr", width=110, anchor="w")
        self.str_tree.column("xrefs", width=65, anchor="center")
        self.str_tree.column("sec", width=90, anchor="w")
        self.str_tree.column("val", width=520, anchor="w")
        str_vs = ttk.Scrollbar(str_wrap, orient="vertical", command=self.str_tree.yview)
        self.str_tree.configure(yscrollcommand=str_vs.set)
        self.str_tree.pack(side="left", fill="both", expand=True)
        str_vs.pack(side="right", fill="y")
        self.str_tree.bind("<Double-1>", self._on_str_double_click)
        self.str_tree.bind("<Button-3>", self._on_str_right_click)

        self.imp_sub_tab = ttk.Frame(self.str_imp_nb, style="Surface.TFrame", padding=4)
        self.str_imp_nb.add(self.imp_sub_tab, text="Funzioni Importate (PLT / GOT)")

        if_bar = ttk.Frame(self.imp_sub_tab, style="Surface.TFrame", padding=(0, 0, 0, 4))
        if_bar.pack(fill="x")
        self.lbl_imp_filter = ttk.Label(if_bar, text="🔍 Filtra import:", style="SurfaceMuted.TLabel")
        self.lbl_imp_filter.pack(side="left", padx=(0, 6))
        ttk.Entry(if_bar, textvariable=self.imp_filter_var).pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.imp_filter_var.trace_add("write", lambda *_: self._render_imports_table())
        ttk.Label(if_bar, textvariable=self.imp_count_var, style="Surface.TLabel", font=("Monospace", 8, "bold")).pack(side="right")

        imp_wrap = ttk.Frame(self.imp_sub_tab, style="Surface.TFrame")
        imp_wrap.pack(fill="both", expand=True)
        self.imp_tree = ttk.Treeview(imp_wrap, columns=("name", "xrefs", "plt", "got"), show="headings", height=5)
        self.imp_tree.heading("name", text="Funzione Importata (Doppio click = mostra chiamanti)")
        self.imp_tree.heading("xrefs", text="XREFs")
        self.imp_tree.heading("plt", text="Stub PLT")
        self.imp_tree.heading("got", text="Slot GOT")
        self.imp_tree.column("name", width=260, anchor="w")
        self.imp_tree.column("xrefs", width=70, anchor="center")
        self.imp_tree.column("plt", width=130, anchor="w")
        self.imp_tree.column("got", width=130, anchor="w")
        imp_vs = ttk.Scrollbar(imp_wrap, orient="vertical", command=self.imp_tree.yview)
        self.imp_tree.configure(yscrollcommand=imp_vs.set)
        self.imp_tree.pack(side="left", fill="both", expand=True)
        imp_vs.pack(side="right", fill="y")
        self.imp_tree.bind("<Double-1>", self._on_imp_double_click)
        self.imp_tree.bind("<Button-3>", self._on_imp_right_click)

        # Dock 4: Patch Manager Potenziato (ON/OFF Live + Diff + Export ELF)
        self.tab_saves_frame = ttk.Frame(self.right_nb, style="Surface.TFrame", padding=6)
        self.right_nb.add(self.tab_saves_frame, text="🩹 Patch Manager")

        saves_wrap = ttk.Frame(self.tab_saves_frame, style="Surface.TFrame")
        saves_wrap.pack(fill="both", expand=True)
        self.saves_tree = ttk.Treeview(
            saves_wrap,
            columns=("state", "addr", "label", "diff"),
            show="headings",
            height=5,
        )
        self.saves_tree.heading("state", text="Stato (Click = Toggle)")
        self.saves_tree.heading("addr", text="Indirizzo")
        self.saves_tree.heading("label", text="Istruzione / Nota Patch")
        self.saves_tree.heading("diff", text="Diff Byte (Originale → Modificato)")
        self.saves_tree.column("state", width=130, anchor="center")
        self.saves_tree.column("addr", width=130, anchor="w")
        self.saves_tree.column("label", width=260, anchor="w")
        self.saves_tree.column("diff", width=260, anchor="w")
        saves_vs = ttk.Scrollbar(saves_wrap, orient="vertical", command=self.saves_tree.yview)
        self.saves_tree.configure(yscrollcommand=saves_vs.set)
        self.saves_tree.pack(side="left", fill="both", expand=True)
        saves_vs.pack(side="right", fill="y")
        self.saves_tree.bind("<ButtonRelease-1>", self._on_saves_click_toggle_col)
        self.saves_tree.bind("<Double-1>", self._on_save_double_click)
        self.saves_tree.bind("<space>", lambda _e: self._toggle_selected_patches())

        saves_btns = ttk.Frame(self.tab_saves_frame, style="Surface.TFrame", padding=(0, 6, 0, 0))
        saves_btns.pack(fill="x")
        self.btn_save_toggle = ttk.Button(saves_btns, text="⏯ Attiva / Disattiva (ON/OFF)", command=self._toggle_selected_patches)
        self.btn_save_toggle.pack(side="left", padx=(0, 6))
        self.btn_save_del = ttk.Button(saves_btns, text="✕ Rimuovi & Ripristina RAM", command=self._delete_selected_patch)
        self.btn_save_del.pack(side="left", padx=(0, 6))
        self.btn_save_export = ttk.Button(
            saves_btns,
            text="💾 Esporta ELF Patchato",
            style="Accent.TButton",
            command=self._export_patched_elf,
        )
        self.btn_save_export.pack(side="left", padx=(0, 6))
        self.btn_save_reset = ttk.Button(saves_btns, text="↺ Reset Tutte", command=self._reset_all_patches)
        self.btn_save_reset.pack(side="right")

        # Dock 5: Gestione Breakpoint & Watchpoint (Offline + Live GDB)
        self.tab_bp_frame = ttk.Frame(self.right_nb, style="Surface.TFrame", padding=6)
        self.right_nb.add(self.tab_bp_frame, text="🔴 Breakpoint & Watchpoint")

        bp_wrap = ttk.Frame(self.tab_bp_frame, style="Surface.TFrame")
        bp_wrap.pack(fill="both", expand=True)
        self.bp_tree = ttk.Treeview(
            bp_wrap,
            columns=("num", "kind", "enb", "addr", "what"),
            show="headings",
            height=5,
        )
        for c, h, w in [
            ("num", "ID", 52),
            ("kind", "Tipo", 96),
            ("enb", "Stato", 92),
            ("addr", "Indirizzo / Expr", 155),
            ("what", "Funzione / Posizione / Nota", 360),
        ]:
            self.bp_tree.heading(c, text=h)
            self.bp_tree.column(c, width=w)
        bp_vs = ttk.Scrollbar(bp_wrap, orient="vertical", command=self.bp_tree.yview)
        self.bp_tree.configure(yscrollcommand=bp_vs.set)
        self.bp_tree.pack(side="left", fill="both", expand=True)
        bp_vs.pack(side="right", fill="y")
        self.bp_tree.bind("<Double-1>", self._on_bp_tree_double_click)

        bp_btns = ttk.Frame(self.tab_bp_frame, style="Surface.TFrame", padding=(0, 6, 0, 0))
        bp_btns.pack(fill="x")
        self.btn_add_wp = ttk.Button(
            bp_btns,
            text="+ 👁 Watchpoint",
            style="Accent.TButton",
            command=self._open_watchpoint_dialog,
        )
        self.btn_add_wp.pack(side="left", padx=(0, 6))
        self.btn_bp_en = ttk.Button(bp_btns, text="✓ Abilita", command=lambda: self._manage_bp("enable"))
        self.btn_bp_en.pack(side="left", padx=(0, 4))
        self.btn_bp_dis = ttk.Button(bp_btns, text="⏸ Disabilita", command=lambda: self._manage_bp("disable"))
        self.btn_bp_dis.pack(side="left", padx=4)
        self.btn_bp_del = ttk.Button(bp_btns, text="✕ Elimina Selezionato", command=lambda: self._manage_bp("delete"))
        self.btn_bp_del.pack(side="left", padx=4)
        self.lbl_hint_bp = ttk.Label(
            bp_btns,
            text="F2 = Breakpoint su codice  •  + Watchpoint = intercetta scrittura/lettura memoria (anche offline)",
            style="SurfaceMuted.TLabel",
            font=("Sans", 8),
        )
        self.lbl_hint_bp.pack(side="right")

        # Dock 6: Call Stack (bt) & Memory Map (vmmap)
        self.tab_bt_frame = ttk.Frame(self.right_nb, style="Surface.TFrame", padding=4)
        self.right_nb.add(self.tab_bt_frame, text="📚 Call Stack & Mappa RAM")

        self.bt_map_nb = ttk.Notebook(self.tab_bt_frame)
        self.bt_map_nb.pack(fill="both", expand=True)

        self.bt_sub_tab = ttk.Frame(self.bt_map_nb, style="Surface.TFrame", padding=4)
        self.bt_map_nb.add(self.bt_sub_tab, text="Call Stack (Backtrace)")
        self.bt_tree = ttk.Treeview(self.bt_sub_tab, columns=("frame", "addr", "func", "info"), show="headings", height=5)
        for col, title, w, anc in [
            ("frame", "Frame", 60, "center"),
            ("addr", "Indirizzo Ritorno", 155, "w"),
            ("func", "Funzione", 190, "w"),
            ("info", "Argomenti / Origine (Doppio click = salta)", 380, "w"),
        ]:
            self.bt_tree.heading(col, text=title)
            self.bt_tree.column(col, width=w, anchor=anc)
        self.bt_tree.pack(fill="both", expand=True)
        self.bt_tree.bind("<Double-1>", self._on_bt_double_click)

        self.vmmap_sub_tab = ttk.Frame(self.bt_map_nb, style="Surface.TFrame", padding=4)
        self.bt_map_nb.add(self.vmmap_sub_tab, text="Mappa Segmenti Memoria (vmmap)")
        self.vmmap_tree = ttk.Treeview(
            self.vmmap_sub_tab, columns=("start", "end", "size", "perms", "obj"), show="headings", height=5
        )
        for col, title, w, anc in [
            ("start", "Inizio", 145, "w"),
            ("end", "Fine", 145, "w"),
            ("size", "Dimensione", 100, "e"),
            ("perms", "Permessi", 80, "center"),
            ("obj", "File / Regione Mappata (Doppio click = apri in Hex Dump)", 340, "w"),
        ]:
            self.vmmap_tree.heading(col, text=title)
            self.vmmap_tree.column(col, width=w, anchor=anc)
        self.vmmap_tree.pack(fill="both", expand=True)
        self.vmmap_tree.bind("<Double-1>", self._on_vmmap_double_click)

        # Dock 7: Stream Live Compatto ($rip)
        self.tab_live_rip_frame = ttk.Frame(self.right_nb, style="Surface.TFrame", padding=6)
        self.right_nb.add(self.tab_live_rip_frame, text="⚡ Stream $rip")
        self.f_dyn = self.tab_live_rip_frame
        self.disas_text = scrolledtext.ScrolledText(
            self.tab_live_rip_frame,
            height=6,
            wrap="none",
            font=("Monospace", 9),
            bd=0,
            highlightthickness=1,
            state="disabled",
            padx=8,
            pady=4,
        )
        self.disas_text.pack(fill="both", expand=True)

        # Dock 8 & 9: Scanner di Memoria Live + Console Python integrata
        self._build_scanner_and_console_tabs()

        # ==================================================================
        # 4. STATUS FOOTER PIATTO MODERNO
        # ==================================================================
        self.footer_sep = tk.Frame(self.root, height=1, bg=p["border"])
        self.footer_sep.pack(fill="x", side="bottom")

        self.footer_bar = tk.Frame(self.root, bg=p["bg_header"], padx=12, pady=4)
        self.footer_bar.pack(fill="x", side="bottom")
        self.lbl_status = tk.Label(
            self.footer_bar,
            textvariable=self.status_var,
            font=("Sans", 8),
            bg=p["bg_header"],
            fg=p["text_muted"],
            anchor="w",
        )
        self.lbl_status.pack(side="left", fill="x", expand=True)
        self.lbl_footer_soul = tk.Label(
            self.footer_bar,
            text="● Blu = Statica ELF   ● Arancione = Dinamica GDB   ● Verde = $rip",
            font=("Sans", 8, "bold"),
            bg=p["bg_header"],
            fg=p["text_muted"],
        )
        self.lbl_footer_soul.pack(side="right")

        # Stato iniziale: mostra Onboarding finché non viene aperto un binario
        self._show_welcome_state(not bool(self.binary_path))
        self._refresh_control_states()

    # ------------------------------------------------------------------
    # Onboarding / Welcome Empty State (Chiarezza al primo sguardo)
    # ------------------------------------------------------------------
    def _build_welcome_overlay(self):
        p = self.palette
        self.welcome_frame = tk.Frame(self.studio_body, bg=p["bg_surface"])

        center = tk.Frame(self.welcome_frame, bg=p["bg_surface"], padx=28, pady=20)
        center.place(relx=0.5, rely=0.48, anchor="center")
        self._welcome_center = center

        self.welcome_logo = tk.Canvas(center, width=104, height=86, bg=p["bg_surface"], highlightthickness=0)
        self.welcome_logo.pack(pady=(0, 6))

        self.lbl_w_title = tk.Label(
            center,
            text="Kitsune Reverse Engineering Workbench",
            font=("Sans", 16, "bold"),
            bg=p["bg_surface"],
            fg=p["text_main"],
        )
        self.lbl_w_title.pack()

        self.lbl_w_sub = tk.Label(
            center,
            text="Apri un eseguibile ELF Linux x86-64 per esplorare l'intero disassemblato statico e controllarlo live con GDB.",
            font=("Sans", 9),
            bg=p["bg_surface"],
            fg=p["text_muted"],
        )
        self.lbl_w_sub.pack(pady=(3, 16))

        # Due Card affiancate che spiegano immediatamente la Doppia Anima di Kitsune
        cards_row = tk.Frame(center, bg=p["bg_surface"])
        cards_row.pack(pady=(0, 18))
        self._welcome_cards_row = cards_row

        self.w_card_static = tk.Frame(cards_row, bg=p["bg_elevated"], padx=16, pady=12, highlightthickness=1)
        self.w_card_static.pack(side="left", padx=8)
        self.w_lbl_st_hdr = tk.Label(
            self.w_card_static,
            text="📘 1. Anima Statica (ELF)",
            font=("Sans", 10, "bold"),
            bg=p["bg_elevated"],
            fg=p["accent_fg"],
             anchor="w",
        )
        self.w_lbl_st_hdr.pack(fill="x")
        self.w_lbl_st_body = tk.Label(
            self.w_card_static,
            text=(
                "• Disassemblato completo istantaneo\n"
                "• Rinomina funzioni, stack & label [N]\n"
                "• Commenti inline [;] e XREFs [X]\n"
                "• Navigatore Stringhe & Import PLT"
            ),
            justify="left",
            font=("Sans", 8),
            bg=p["bg_elevated"],
            fg=p["text_muted"],
        )
        self.w_lbl_st_body.pack(anchor="w", pady=(6, 0))

        self.w_card_dyn = tk.Frame(cards_row, bg=p["bg_elevated"], padx=16, pady=12, highlightthickness=1)
        self.w_card_dyn.pack(side="left", padx=8)
        self.w_lbl_dy_hdr = tk.Label(
            self.w_card_dyn,
            text="⚡ 2. Anima Dinamica (GDB)",
            font=("Sans", 10, "bold"),
            bg=p["bg_elevated"],
            fg=p["orange_fg"],
            anchor="w",
        )
        self.w_lbl_dy_hdr.pack(fill="x")
        self.w_lbl_dy_body = tk.Label(
            self.w_card_dyn,
            text=(
                "• Breakpoint [F2] anche pre-avvio (PIE)\n"
                "• Stepping live [F7 / F8 / F9] + Segui RIP\n"
                "• CPU Flags cliccabili, Stack & Hex Dump\n"
                "• Patch Assembly ON/OFF live + Export ELF"
            ),
            justify="left",
            font=("Sans", 8),
            bg=p["bg_elevated"],
            fg=p["text_muted"],
        )
        self.w_lbl_dy_body.pack(anchor="w", pady=(6, 0))

        self.btn_welcome_cta = ttk.Button(
            center,
            text="📂 Seleziona Eseguibile ELF da Analizzare…",
            style="Accent.TButton",
            command=self._on_open_dialog,
        )
        self.btn_welcome_cta.pack()

    def _show_welcome_state(self, show: bool):
        if show:
            self.code_split.pack_forget()
            self.welcome_frame.pack(fill="both", expand=True)
        else:
            self.welcome_frame.pack_forget()
            self.code_split.pack(fill="both", expand=True)

    def _redraw_top_brand_line(self, event=None):
        p = self.palette
        w = event.width if event else max(800, self.root.winfo_width())
        self.top_brand_line.delete("all")
        self.top_brand_line.create_rectangle(0, 0, w // 2, 2, fill=p["accent"], outline="")
        self.top_brand_line.create_rectangle(w // 2, 0, w, 2, fill=p["orange"], outline="")

    # ------------------------------------------------------------------
    # Feedback Visivo Stati, Badge Contatori e Navigazione Rapida
    # ------------------------------------------------------------------
    def _focus_hexdump_tab(self):
        if hasattr(self, "top_right_nb") and hasattr(self, "tab_dump_frame"):
            self.top_right_nb.select(self.tab_dump_frame)

    def _quick_inspect_dump(self, expr: str):
        self.dump_addr_var.set(expr)
        self._focus_hexdump_tab()
        self._inspect_hex_dump(expr)

    def _on_bp_tree_double_click(self, _e):
        sel = self.bp_tree.selection()
        if not sel:
            return
        vals = self.bp_tree.item(sel[0], "values")
        addr_col = str(vals[3]) if len(vals) >= 4 else ""
        if addr_col.startswith("0x"):
            if len(vals) >= 2 and "👁" in str(vals[1]):
                self._quick_inspect_dump(addr_col)
            else:
                self._jump_or_load_map_address(addr_col)

    def _insert_gdb_command_from_catalog(self, cmd_str: str):
        self.manual_cmd_var.set(cmd_str)
        if hasattr(self, "right_nb") and hasattr(self, "tab_gdb_frame"):
            self.right_nb.select(self.tab_gdb_frame)

    def _update_dock_badges(self):
        """Aggiorna i contatori live sulle schede Breakpoint e Patch Manager per feedback immediato."""
        if not hasattr(self, "right_nb"):
            return
        t = self.tr.t
        n_patches = len(self.project_db.patches) if hasattr(self, "project_db") else 0
        n_active_p = sum(1 for pt in self.project_db.patches if pt.enabled) if hasattr(self, "project_db") else 0
        pm_lbl = t("tab_patch_mgr")
        if n_patches:
            p_txt = f"🩹 {pm_lbl} ({n_active_p}/{n_patches})"
        else:
            p_txt = f"🩹 {pm_lbl}"

        n_wps = len(self.project_db.watchpoints) if hasattr(self, "project_db") else 0
        n_bps = (len(self.active_bp_addrs) or len(getattr(self, "pending_bp_static", ()))) + n_wps
        bp_txt = f"🔴 {t('tab_bp')} ({n_bps})" if n_bps else f"🔴 {t('tab_bp')}"

        try:
            self.right_nb.tab(self.tab_saves_frame, text=p_txt)
            self.right_nb.tab(self.tab_bp_frame, text=bp_txt)
        except Exception:
            pass

    def _refresh_control_states(self):
        """Rende immediatamente chiaro quali controlli sono attivi, in pausa o in attesa di un binario."""
        if not hasattr(self, "btn_continue"):
            return
        p = self.palette
        has_bin = bool(self.binary_path)
        exec_state = "normal" if has_bin else "disabled"

        for btn in (self.btn_restart, self.btn_continue, self.btn_pause, self.btn_nexti, self.btn_stepi):
            btn.config(state=exec_state)
        for _qk, qbtn in getattr(self, "quick_action_btns", ()):
            qbtn.config(state=exec_state)

        # Colore semantico del pill RIP e della guida contestuale
        if not has_bin:
            self.lbl_entry.config(bg=p["bg_elevated"], fg=p["text_muted"], highlightbackground=p["border"])
            self.lbl_rip.config(bg=p["bg_elevated"], fg=p["text_muted"], highlightbackground=p["border"])
            self.ctx_guide_stripe.config(bg=p["border_strong"])
        elif self.program_running and self.current_runtime_rip:
            self.lbl_entry.config(bg=p["bg_elevated"], fg=p["accent_fg"], highlightbackground=p["border_strong"])
            self.lbl_rip.config(bg=p["success_bg"], fg=p["success_fg"], highlightbackground=p["success_fg"])
            self.ctx_guide_stripe.config(bg=p["success_fg"])
        else:
            self.lbl_entry.config(bg=p["bg_elevated"], fg=p["accent_fg"], highlightbackground=p["border"])
            self.lbl_rip.config(bg=p["orange_soft"], fg=p["orange_fg"], highlightbackground=p["orange"])
            self.ctx_guide_stripe.config(bg=p["accent"] if self.view_mode == "static" else p["orange"])

        self._update_dock_badges()

    # ------------------------------------------------------------------
    # Impostazioni, Lingua Live & Tema Live
    # ------------------------------------------------------------------
    def _open_settings(self):
        SettingsDialog(self.root, self.config, on_save_callback=self._on_settings_saved)

    def _on_settings_saved(self):
        self.theme_name = self.config.get("theme", "dark")
        self.static_font_size = int(self.config.get("font_size", 10))
        self.tr.set_language(self.config.get("language", "it"))
        saved_ghidra = self.config.get("ghidra_path", "")
        if saved_ghidra:
            self.ghidra_headless_path = saved_ghidra
        self._apply_theme_live()
        self._apply_language_live()
        self._log_gdb(
            f"[CONF] Salvato in {self.config.conf_file} (Tema: {self.theme_name} | Lingua: {self.tr.lang})\n",
            "sys",
        )

    def _apply_language_live(self):
        t = self.tr.t
        # 1. Command Header & Selettore Doppia Anima
        self.btn_open.config(text=t("btn_open"))
        self.btn_mode_static.config(text=t("mode_static"))
        self.btn_mode_dynamic.config(text=t("mode_dynamic"))
        self.btn_restart.config(text=t("btn_restart"))
        self.btn_continue.config(text=t("btn_continue"))
        self.btn_nexti.config(text=t("btn_nexti"))
        self.btn_stepi.config(text=t("btn_stepi"))
        self.lbl_args.config(text=t("lbl_args"))
        self.btn_commands.config(text=t("btn_commands"))
        self.btn_settings.config(text=t("btn_settings"))
        self.btn_fullscreen.config(text="⛶ F11")

        # 2. Studio Disassembly, Barra Navigazione & Azioni Rapide
        self.lbl_studio_hint.config(text=t("studio_hint"))
        self.btn_toggle_sidebar.config(text=t("btn_funcs_toggle"))
        self.btn_nav_back.config(text=t("btn_back"))
        self.lbl_func.config(text=t("lbl_func"))
        self.btn_find.config(text=f"🔍 {t('btn_find')}")
        self.btn_goto.config(text=f"{t('btn_goto')} [Ctrl+G]")
        if hasattr(self, "chk_follow_rip"):
            self.chk_follow_rip.config(text=t("chk_follow_rip"))
        self.lbl_funcs_hdr.config(text=t("lbl_funcs_hdr"))

        for q_key, q_btn in getattr(self, "quick_action_btns", ()):
            q_btn.config(text=t(q_key))

        # 3. Welcome / Onboarding Screen
        self.lbl_w_title.config(text=t("welcome_title"))
        self.lbl_w_sub.config(text=t("welcome_sub"))
        self.w_lbl_st_hdr.config(text=t("welcome_static_hdr"))
        self.w_lbl_st_body.config(text=t("welcome_static_body"))
        self.w_lbl_dy_hdr.config(text=t("welcome_dyn_hdr"))
        self.w_lbl_dy_body.config(text=t("welcome_dyn_body"))
        self.btn_welcome_cta.config(text=t("welcome_cta"))

        # 4. Schede e Sotto-schede (Inspector & Bottom Dock)
        self.top_right_nb.tab(self.tab_regs_frame, text=f"🎛 {t('tab_cpu_stack')}")
        self.top_right_nb.tab(self.tab_c_frame, text=f"🧬 {t('tab_c_code')}")
        self.top_right_nb.tab(self.tab_dump_frame, text=f"🔢 {t('tab_dump')}")
        self.top_right_nb.tab(self.tab_elf_frame, text=f"🛡 {t('tab_elf_info')}")
        if hasattr(self, "tab_var_watch_frame"):
            n_ev = len(getattr(self, "var_access_events", ()))
            vw_base = t("tab_var_watch")
            self.top_right_nb.tab(
                self.tab_var_watch_frame,
                text=f"👁 {vw_base} ({n_ev})" if n_ev else f"👁 {vw_base}",
            )

        self.elf_nb.tab(self.elf_sec_tab, text=t("subtab_checksec"))
        self.elf_nb.tab(self.elf_sect_tab, text=t("subtab_sections"))
        self.elf_nb.tab(self.elf_imp_tab, text=t("subtab_libs"))

        self.right_nb.tab(self.tab_prog_io_frame, text=f"🖥 {t('tab_prog_io')}")
        self.right_nb.tab(self.tab_gdb_frame, text=f">_ {t('tab_gdb_console')}")
        self.right_nb.tab(self.tab_str_frame, text=f"🔤 {t('tab_strings')} & PLT")
        self.right_nb.tab(self.tab_bt_frame, text=f"📚 {t('tab_bt_map')}")
        self.right_nb.tab(self.tab_live_rip_frame, text=f"⚡ {t('tab_live_rip')}")
        self._apply_tools_language()
        self._update_dock_badges()

        self.str_imp_nb.tab(self.str_sub_tab, text=t("subtab_rodata"))
        self.str_imp_nb.tab(self.imp_sub_tab, text=t("subtab_plt"))
        self.bt_map_nb.tab(self.bt_sub_tab, text=t("subtab_bt"))
        self.bt_map_nb.tab(self.vmmap_sub_tab, text=t("subtab_vmmap"))

        # 5. Pulsanti, Etichette e Suggerimenti nei Pannelli
        self.btn_decompile.config(text=t("btn_decompile"))
        self.btn_ghidra_path.config(text=t("btn_ghidra_path"))
        self.btn_send_stdin.config(text=t("btn_send"))
        self.btn_send_gdb.config(text=t("btn_send"))
        self.btn_bp_en.config(text=f"✓ {t('btn_enable')}")
        self.btn_bp_dis.config(text=f"⏸ {t('btn_disable')}")
        self.btn_bp_del.config(text=f"✕ {t('btn_delete')}")
        self.lbl_dump_addr.config(text=t("lbl_addr_reg"))
        self.btn_inspect.config(text=t("btn_inspect"))
        self.lbl_str_filter.config(text=f"🔍 {t('lbl_filter')}")
        self.lbl_imp_filter.config(text=f"🔍 {t('lbl_filter')}")
        self.lbl_elf_sym_filter.config(text=t("lbl_filter"))
        self.chk_only_xref.config(text=t("chk_only_xref"))
        self.btn_save_toggle.config(text=t("btn_save_toggle"))
        self.btn_save_export.config(text=t("btn_save_export"))
        self.btn_save_del.config(text=t("btn_save_del"))
        self.btn_save_reset.config(text=t("btn_save_reset"))
        self.lbl_stack_hdr.config(text=t("lbl_stack_hdr"))
        self.btn_open_rsp_dump.config(text=t("btn_open_rsp_dump"))
        self.lbl_hint_regs.config(text=t("hint_regs"))
        self.lbl_hint_dump.config(text=t("hint_dump"))
        self.lbl_hint_bp.config(text=t("hint_bp"))
        self.lbl_footer_soul.config(text=t("footer_legend"))
        if hasattr(self.flags_bar, "set_hint_text"):
            self.flags_bar.set_hint_text(t("hint_flags"))

        # 6. Intestazioni di tutte le Tabelle (Treeview)
        self.func_tree.heading("name", text=t("col_func"))
        self.func_tree.heading("addr", text=t("col_addr"))
        self.func_tree.heading("xrefs", text=t("col_xref"))

        self.reg_tree.heading("info", text=t("col_reg_info"))
        self.c_func_tree.heading("name", text=t("col_func"))
        self.c_func_tree.heading("addr", text=t("col_addr"))

        self.elf_sec_tree.heading("prop", text=t("col_prop"))
        self.elf_sec_tree.heading("val", text=t("col_val"))
        self.elf_sym_tree.heading("kind", text=t("col_kind"))
        self.elf_sym_tree.heading("name", text=t("col_sym"))
        self.elf_sym_tree.heading("info", text=t("col_details"))

        self.str_tree.heading("addr", text=t("col_addr"))
        self.str_tree.heading("sec", text=t("col_sec"))
        self.str_tree.heading("val", text=t("col_str_text"))
        self.imp_tree.heading("name", text=t("col_imp_func"))

        self.saves_tree.heading("state", text=t("col_state_toggle"))
        self.saves_tree.heading("addr", text=t("col_addr"))
        self.saves_tree.heading("label", text=t("col_patch_note"))
        self.saves_tree.heading("diff", text=t("col_patch_diff"))

        self.bp_tree.heading("kind", text=t("col_kind"))
        self.bp_tree.heading("enb", text=t("col_state"))
        self.bp_tree.heading("addr", text=t("col_addr"))
        self.bp_tree.heading("what", text=t("col_bp_pos"))
        if hasattr(self, "btn_add_wp"):
            self.btn_add_wp.config(text=t("btn_add_wp"))

        self.bt_tree.heading("addr", text=t("col_bt_ret"))
        self.bt_tree.heading("func", text=t("col_func"))
        self.bt_tree.heading("info", text=t("col_bt_args"))
        self.vmmap_tree.heading("start", text=t("col_vm_start"))
        self.vmmap_tree.heading("end", text=t("col_vm_end"))
        self.vmmap_tree.heading("size", text=t("col_size"))
        self.vmmap_tree.heading("perms", text=t("col_perms"))
        self.vmmap_tree.heading("obj", text=t("col_vm_obj"))

        # 7. Tutti i Menu Contestuali
        ci = getattr(self, "ctx_idx", {})
        if "bp_here" in ci:
            self.ctx_menu.entryconfig(ci["bp_here"], label=f"{t('ctx_bp_here')} [F2]")
            self.ctx_menu.entryconfig(ci["bp_next"], label=t("ctx_bp_next"))
            if "wp_here" in ci:
                self.ctx_menu.entryconfig(ci["wp_here"], label=t("ctx_add_wp"))
            self.ctx_menu.entryconfig(ci["go_true"], label=t("ctx_go_true"))
            self.ctx_menu.entryconfig(ci["go_false"], label=t("ctx_go_false"))
            self.ctx_menu.entryconfig(
                ci["go_other_view"],
                label=t("ctx_go_dyn") if self.view_mode == "static" else t("ctx_go_stat"),
            )
            self.ctx_menu.entryconfig(ci["go_hexdump"], label=t("ctx_go_dump"))
            self.ctx_menu.entryconfig(ci["go_rip"], label=t("ctx_go_rip"))
            self.ctx_menu.entryconfig(ci["run_here"], label=t("ctx_run_here"))
            self.ctx_menu.entryconfig(ci["rename"], label=t("ctx_rename_any"))
            self.ctx_menu.entryconfig(ci["comment"], label=t("ctx_comment"))
            self.ctx_menu.entryconfig(ci["patch"], label=t("ctx_patch_asm"))
            self.ctx_menu.entryconfig(ci["nop"], label=t("ctx_nop"))
            self.ctx_menu.entryconfig(ci["xrefs"], label=t("ctx_xrefs"))
            if "who_touches" in ci:
                self.ctx_menu.entryconfig(ci["who_touches"], label=t("ctx_who_touches"))

        self.reg_menu.entryconfig(0, label=t("ctx_go_dump"))
        self.reg_menu.entryconfig(1, label=t("ctx_edit_reg"))
        self.reg_menu.entryconfig(2, label=t("ctx_add_wp"))
        self.reg_menu.entryconfig(3, label=t("ctx_who_touches"))
        self.dump_menu.entryconfig(0, label=t("ctx_edit_ram"))
        self.dump_menu.entryconfig(1, label=t("ctx_add_wp"))
        self.dump_menu.entryconfig(2, label=t("ctx_who_touches"))
        self.dump_menu.entryconfig(3, label=t("ctx_hl_code"))
        self.c_func_menu.entryconfig(0, label=t("ctx_rename_any"))
        self.c_func_menu.entryconfig(1, label=t("ctx_xrefs"))
        self.str_menu.entryconfig(0, label=t("ctx_xrefs"))
        self.str_menu.entryconfig(1, label=t("ctx_rename_str"))
        self.str_menu.entryconfig(2, label=t("ctx_go_dump"))
        self.imp_menu.entryconfig(0, label=t("ctx_xrefs"))
        self.imp_menu.entryconfig(1, label=t("ctx_jump_plt"))
        self.imp_menu.entryconfig(2, label=f"{t('ctx_bp_here')} [F2]")
        self.c_code_menu.entryconfig(0, label=t("ctx_who_touches"))
        self.c_code_menu.entryconfig(1, label=t("ctx_xrefs"))
        self.c_code_menu.entryconfig(2, label=t("ctx_add_wp"))
        self.c_code_menu.entryconfig(4, label=t("ctx_rename_any"))
        self.func_side_menu.entryconfig(0, label=t("ctx_rename_any"))
        self.func_side_menu.entryconfig(1, label=t("ctx_xrefs"))
        self.func_side_menu.entryconfig(2, label=t("ctx_open_cfg"))
        self.func_side_menu.entryconfig(4, label=f"{t('ctx_bp_here')} [F2]")
        self.func_side_menu.entryconfig(5, label=t("ctx_go_dyn"))
        self.func_side_menu.entryconfig(6, label=t("ctx_go_dump"))

        self.btn_studio_disasm.config(text=t("btn_view_disasm"))
        self.btn_studio_cfg.config(text=t("btn_view_cfg"))
        if hasattr(self, "cfg_view"):
            self.cfg_view.apply_language(self.tr)
        self._update_studio_subview_style()

        if not self.program_running and not self.binary_path:
            self.entry_var.set(t("no_binary"))
            self.rip_var.set(t("gdb_inactive"))
            self.next_action_var.set(t("msg_ready_idle"))
            self.branch_info_var.set(t("msg_tips_idle"))
            self.func_count_var.set(f"0 {t('unit_funcs')}")

        self._update_mode_switch_style()
        self._refresh_control_states()

    def _apply_theme_live(self):
        p = apply_modern_style(self.root, self.theme_name, self.static_font_size)
        self.palette = p

        # Header & Footer
        self.top_brand_line.config(bg=p["bg_header"])
        self._redraw_top_brand_line()
        for f in (self.header_bar, self.brand_canvas, self.footer_bar):
            f.config(bg=p["bg_header"])
        for child in self.header_bar.winfo_children():
            if isinstance(child, tk.Frame):
                child.config(bg=p["bg_header"])
                for sub in child.winfo_children():
                    if isinstance(sub, tk.Frame) and sub is not self.mode_seg_wrap:
                        sub.config(bg=p["bg_header"])

        self.lbl_brand_title.config(bg=p["bg_header"], fg=p["text_main"])
        self.brand_canvas.delete("all")
        draw_kitsune_emblem(self.brand_canvas, 17, 16, scale=0.28, theme_name=self.theme_name, bg_color=p["bg_header"])

        self.header_sep.config(bg=p["border"])
        self.nav_sep.config(bg=p["border"])
        self.quick_sep.config(bg=p["border"])
        self.footer_sep.config(bg=p["border"])
        self.lbl_status.config(bg=p["bg_header"], fg=p["text_muted"])
        self.lbl_footer_soul.config(bg=p["bg_header"], fg=p["text_muted"])

        # Cards principali con bordo hairline 1px
        for card in (self.f_static, self.inspector_card, self.dock_card):
            card.config(bg=p["bg_surface"], highlightbackground=p["border"], highlightcolor=p["border"])
        self.studio_body.config(bg=p["bg_surface"])
        self.studio_hdr.config(bg=p["bg_header"])
        self.lbl_studio_hint.config(bg=p["bg_header"], fg=p["text_muted"])

        # Guida contestuale in basso allo Studio Codice
        self.ctx_guide_wrap.config(bg=p["bg_banner_sec"])
        self.ctx_guide_inner.config(bg=p["bg_banner_sec"])
        self.lbl_next_action.config(bg=p["bg_banner_sec"], fg=p["text_main"])
        self.lbl_branch_info.config(bg=p["bg_banner_sec"], fg=p["text_muted"])

        # Onboarding / Welcome overlay
        self.welcome_frame.config(bg=p["bg_surface"])
        self._welcome_center.config(bg=p["bg_surface"])
        self._welcome_cards_row.config(bg=p["bg_surface"])
        self.welcome_logo.config(bg=p["bg_surface"])
        self.welcome_logo.delete("all")
        draw_kitsune_emblem(self.welcome_logo, 52, 45, scale=0.80, theme_name=self.theme_name, bg_color=p["bg_surface"])
        self.lbl_w_title.config(bg=p["bg_surface"], fg=p["text_main"])
        self.lbl_w_sub.config(bg=p["bg_surface"], fg=p["text_muted"])
        self.w_card_static.config(bg=p["bg_elevated"], highlightbackground=p["accent"])
        self.w_lbl_st_hdr.config(bg=p["bg_elevated"], fg=p["accent_fg"])
        self.w_lbl_st_body.config(bg=p["bg_elevated"], fg=p["text_muted"])
        self.w_card_dyn.config(bg=p["bg_elevated"], highlightbackground=p["orange"])
        self.w_lbl_dy_hdr.config(bg=p["bg_elevated"], fg=p["orange_fg"])
        self.w_lbl_dy_body.config(bg=p["bg_elevated"], fg=p["text_muted"])

        # Text widgets & terminali
        self.static_text.config(
            bg=p["bg_surface"],
            fg=p["text_main"],
            insertbackground=p["text_main"],
            selectbackground=p["accent"],
            selectforeground="#FFFFFF",
            font=(get_mono_font_family(), self.static_font_size),
        )
        for w in (self.disas_text, self.c_text, self.dump_text, self.stack_text):
            w.config(
                bg=p["bg_surface"],
                fg=p["text_main"],
                insertbackground=p["text_main"],
                highlightbackground=p["border"],
                highlightcolor=p["accent"],
                selectbackground=p["accent"],
                selectforeground="#FFFFFF",
            )
        self.prog_io_text.config(
            bg=p["bg_console"],
            fg="#E2E8F0",
            highlightbackground=p["border"],
            highlightcolor=p["accent"],
        )
        self.console_text.config(
            bg=p["bg_console"],
            fg="#E2E8F0",
            insertbackground="#E2E8F0",
            highlightbackground=p["border"],
            highlightcolor=p["orange"],
        )
        mono = get_mono_font_family()
        self.console_text.tag_configure("sys", foreground="#60A5FA", font=(mono, 9, "bold"))
        self.console_text.tag_configure("err", foreground="#FB923C", font=(mono, 9, "bold"))

        self.disasm_view.font_size = self.static_font_size
        self.disasm_view.theme_name = self.theme_name
        self.static_text.config(font=(mono, self.static_font_size))
        self.dump_text.config(font=(mono, 9))
        self.prog_io_text.config(font=(mono, 9))
        self.console_text.config(font=(mono, 9))
        self.disas_text.config(font=(mono, 9))
        self.c_text.config(font=(mono, self.static_font_size))
        configure_asm_tags(self.static_text, self.static_font_size, self.theme_name)
        configure_asm_tags(self.disas_text, 9, self.theme_name)
        configure_c_tags(self.c_text, self.static_font_size, self.theme_name)

        for w in (self.static_text, self.disas_text):
            w.tag_configure("hex_ref_hit", background=p["search_bg"], foreground=p["search_fg"])
            w.tag_raise("hex_ref_hit")

        for key, lbl in self.legend_labels:
            lbl.config(bg=p["bg_surface"], fg=p["asm_colors"][key])
        self.flags_bar.apply_theme(self.theme_name)

        self._update_mode_switch_style()
        self._update_studio_subview_style()
        if hasattr(self, "code_view_stack"):
            self.code_view_stack.config(bg=p["bg_surface"])
        if hasattr(self, "cfg_view"):
            self.cfg_view.apply_theme(self.theme_name, self.static_font_size)
        if hasattr(self, "lbl_dump_inspector"):
            self.lbl_dump_inspector.config(bg=p["bg_header"], fg=p["accent_fg"])
        if hasattr(self, "var_alert_frame") and not getattr(self, "var_access_events", ()):
            self.var_alert_frame.config(bg=p["bg_header"], highlightbackground=p["border"])
            self.lbl_var_alert.config(bg=p["bg_header"], fg=p["text_muted"])
        if hasattr(self, "_set_dump_source_badge"):
            self._set_dump_source_badge(bool(self.gdb.alive and self.program_running))
        self.dump_text.tag_configure("hex_patched", background=p["patch_bg"], foreground=p["patch_fg"])
        if hasattr(self, "reg_tree"):
            self.reg_tree.tag_configure("reg_changed", background=p["orange_soft"], foreground=p["orange_fg"])
        if hasattr(self, "func_tree"):
            self.func_tree.tag_configure("data_hdr", background=p["bg_elevated"], foreground=p["accent_fg"])
            self.func_tree.tag_configure("data_ptr", foreground=p["orange_fg"])
            self.func_tree.tag_configure("data_item", foreground=p["user_cmt_fg"])
        if hasattr(self, "elf_entropy_canvas"):
            self.lbl_entropy_summary.config(bg=p["bg_surface"], fg=p["text_muted"])
            self.elf_entropy_canvas.config(bg=p["bg_console"], highlightbackground=p["border"])
            self._draw_entropy_chart()
        self._apply_tools_theme(p)
        self._refresh_control_states()
        if self.disasm_view.rows:
            self.disasm_view.refresh_viewport()
        if not self.c_functions:
            self._set_c_placeholder()

    def _build_menus(self):
        self.ctx_menu = tk.Menu(self.root, tearoff=0)
        self.ctx_idx = {}

        def _add_ctx(key: str, label: str, cmd):
            self.ctx_menu.add_command(label=label, command=cmd)
            self.ctx_idx[key] = self.ctx_menu.index("end")

        _add_ctx("bp_here", "● Toggle Breakpoint qui [F2]", self._ctx_bp_here)
        _add_ctx("bp_next", "⏭ Piazza Breakpoint su Successiva (+1)", self._ctx_bp_next)
        _add_ctx("wp_here", "👁 Aggiungi Watchpoint su indirizzo", self._ctx_watchpoint_here)
        self.ctx_menu.add_separator()
        _add_ctx("go_true", "↗ Vai a Ramo VERO / Call", self._ctx_go_true)
        _add_ctx("go_false", "↓ Vai a Ramo FALSO (+1)", self._ctx_go_false)
        _add_ctx("go_other_view", "⚡ Vai a questo indirizzo in Vista Dinamica", self._ctx_jump_other_view)
        _add_ctx("go_hexdump", "🔍 Mostra questo indirizzo nell'Hex Dump", self._ctx_follow_insn_in_dump)
        self.ctx_menu.add_separator()
        _add_ctx("go_rip", "🎯 Torna alla freccia verde di GDB ($rip)", self._ctx_go_rip)
        _add_ctx("run_here", "▶ Corri fino a qui (BP + Continua)", self._ctx_run_here)
        self.ctx_menu.add_separator()
        _add_ctx("rename", "🏷 Rinomina Simbolo / Funzione / Variabile [N]", self._ctx_smart_rename)
        _add_ctx("comment", "💬 Aggiungi / Modifica Commento Inline [;]", self._ctx_edit_comment)
        self.ctx_menu.add_separator()
        _add_ctx("patch", "🔧 Modifica istruzione (Patch Assembly)", self._ctx_patch_instruction)
        _add_ctx("nop", "⊘ Sostituisci con NOP (0x90)", self._ctx_nop_instruction)
        self.ctx_menu.add_separator()
        _add_ctx("xrefs", "🔍 Trova Xrefs (riferimenti incrociati) [X]", self._ctx_xrefs_from_map)
        _add_ctx("who_touches", "🔎 Chi tocca questa variabile?", self._ctx_who_touches_from_code)

        self.reg_menu = tk.Menu(self.root, tearoff=0)
        self.reg_menu.add_command(label="🔍 Segui questo indirizzo nell'Hex Dump", command=self._ctx_follow_reg_in_dump)
        self.reg_menu.add_command(label="✏ Modifica valore registro", command=lambda: self._on_edit_register(None))
        self.reg_menu.add_command(label="👁 Aggiungi Watchpoint su indirizzo", command=self._ctx_watchpoint_from_reg)
        self.reg_menu.add_command(label="🔎 Chi tocca questa variabile?", command=self._ctx_who_touches_from_reg)

        self.dump_menu = tk.Menu(self.root, tearoff=0)
        self.dump_menu.add_command(label="✏ Modifica celle (RAM / ELF Offline)", command=self._ctx_edit_dump_cells)
        self.dump_menu.add_command(label="👁 Aggiungi Watchpoint su indirizzo", command=self._ctx_watchpoint_from_dump)
        self.dump_menu.add_command(label="🔎 Chi tocca questa variabile?", command=self._ctx_who_touches_from_dump)
        self.dump_menu.add_command(label="🎯 Evidenzia indirizzo nel codice", command=self._ctx_highlight_dump_in_code)

        self.c_func_menu = tk.Menu(self.root, tearoff=0)
        self.c_func_menu.add_command(label="✏ Rinomina funzione (Ghidra + GDB) [N]", command=self._ctx_rename_c_func)
        self.c_func_menu.add_command(label="🔍 Trova Xrefs a questa funzione [X]", command=self._ctx_xrefs_from_c_func)

        self.str_menu = tk.Menu(self.root, tearoff=0)
        self.str_menu.add_command(label="🔍 Trova Xrefs a questa stringa [X]", command=self._ctx_xrefs_from_string)
        self.str_menu.add_command(label="🏷 Rinomina etichetta indirizzo stringa [N]", command=self._ctx_rename_string_label)
        self.str_menu.add_command(label="🔍 Mostra stringa nell'Hex Dump", command=self._ctx_dump_string)

        self.imp_menu = tk.Menu(self.root, tearoff=0)
        self.imp_menu.add_command(label="🔍 Trova tutti i chiamanti (Xrefs) [X]", command=self._ctx_xrefs_from_import)
        self.imp_menu.add_command(label="↗ Vai allo stub PLT nel disassemblato", command=self._ctx_jump_import_plt)
        self.imp_menu.add_command(label="● Toggle Breakpoint su stub PLT [F2]", command=self._ctx_bp_import_plt)

        self.c_code_menu = tk.Menu(self.root, tearoff=0)
        self.c_code_menu.add_command(label="🔎 Chi tocca questa variabile?", command=self._ctx_c_symbol_who_touches)
        self.c_code_menu.add_command(label="🔍 Trova Xrefs a questo simbolo [X]", command=self._ctx_c_symbol_xrefs)
        self.c_code_menu.add_command(label="👁 Aggiungi Watchpoint su variabile", command=self._ctx_c_symbol_watchpoint)
        self.c_code_menu.add_separator()
        self.c_code_menu.add_command(label="✏ Rinomina simbolo / variabile (C + GDB) [N]", command=self._ctx_rename_c_symbol)

        self.func_side_menu = tk.Menu(self.root, tearoff=0)
        self.func_side_menu.add_command(label="✏ Rinomina funzione [N]", command=self._ctx_rename_sidebar_func)
        self.func_side_menu.add_command(label="🔍 Trova Xrefs a questa funzione [X]", command=self._ctx_xrefs_sidebar_func)
        self.func_side_menu.add_command(label="🕸 Apri Grafo CFG [Spazio]", command=self._ctx_open_sidebar_func_cfg)
        self.func_side_menu.add_separator()
        self.func_side_menu.add_command(label="● Toggle Breakpoint all'ingresso [F2]", command=self._ctx_bp_sidebar_func)
        self.func_side_menu.add_command(label="⚡ Vai a funzione in Vista Dinamica", command=self._ctx_sidebar_func_to_dynamic)
        self.func_side_menu.add_command(label="🔍 Mostra nell'Hex Dump", command=self._ctx_dump_sidebar_func)

    def _is_typing_focus(self) -> bool:
        w = self.root.focus_get()
        if w is None:
            return False
        if w.winfo_toplevel() is not self.root:
            return True
        if isinstance(w, (tk.Entry, ttk.Entry, ttk.Combobox, ttk.Spinbox)):
            return True
        if isinstance(w, tk.Text):
            try:
                return str(w.cget("state")) == "normal"
            except Exception:
                return False
        return False

    def _bind_shortcuts(self):
        self.root.bind("<F11>", lambda _: self._toggle_fullscreen())
        self.root.bind("<Escape>", lambda _: self._exit_fullscreen())
        self.root.bind("<F8>", lambda _: self._cmd_nexti())
        self.root.bind("<Shift-F8>", lambda _: self._cmd_finish())
        self.root.bind("<F7>", lambda _: self._cmd_stepi())
        self.root.bind("<F9>", lambda _: self._cmd_continue())
        self.root.bind("<F6>", lambda _: self._cmd_pause())
        self.root.bind("<F2>", lambda _: self._shortcut_toggle_bp())
        self.root.bind("<Control-f>", lambda _: self.search_entry.focus_set())
        self.root.bind("<Control-g>", lambda _: self._goto_address_dialog())
        # Shortcut stile IDA + Ghidra (N / L = Rinomina, G = Go To, X / Ctrl+Shift+F = XREFs, Alt+Left = Indietro)
        self.root.bind("<Key-n>", lambda _: None if self._is_typing_focus() else self._shortcut_rename())
        self.root.bind("<Key-N>", lambda _: None if self._is_typing_focus() else self._shortcut_rename())
        self.root.bind("<Key-l>", lambda _: None if self._is_typing_focus() else self._shortcut_rename())
        self.root.bind("<Key-L>", lambda _: None if self._is_typing_focus() else self._shortcut_rename())
        self.root.bind("<Key-g>", lambda _: None if self._is_typing_focus() else self._goto_address_dialog())
        self.root.bind("<Key-G>", lambda _: None if self._is_typing_focus() else self._goto_address_dialog())
        self.root.bind("<semicolon>", lambda _: None if self._is_typing_focus() else self._shortcut_comment())
        self.root.bind("<Key-x>", lambda _: None if self._is_typing_focus() else self._shortcut_xrefs())
        self.root.bind("<Key-X>", lambda _: None if self._is_typing_focus() else self._shortcut_xrefs())
        self.root.bind("<Control-Shift-F>", lambda _: self._shortcut_xrefs())
        self.root.bind("<Control-Shift-f>", lambda _: self._shortcut_xrefs())
        self.root.bind("<Alt-Left>", lambda _: self._studio_navigate_back())
        self.root.bind("<space>", self._on_space_shortcut)

    def _on_space_shortcut(self, _e):
        if self._is_typing_focus() or not self.binary_path:
            return None
        w = self.root.focus_get()
        if w is getattr(self, "saves_tree", None):
            return None
        if isinstance(w, (tk.Button, ttk.Button, ttk.Checkbutton, ttk.Radiobutton)):
            return None
        self._toggle_studio_subview()
        return "break"

    def _studio_navigate_back(self):
        if getattr(self, "studio_subview", "disasm") == "cfg" and hasattr(self, "cfg_view"):
            self.cfg_view.navigate_back()
        else:
            self.disasm_view.navigate_back()

    def _update_studio_subview_style(self):
        if not hasattr(self, "btn_studio_disasm"):
            return
        p = self.palette
        is_cfg = getattr(self, "studio_subview", "disasm") == "cfg"
        self.studio_view_seg.config(bg=p["bg_elevated"], highlightbackground=p["border_strong"])
        if not is_cfg:
            self.btn_studio_disasm.config(
                bg=p["accent"],
                fg="#FFFFFF",
                activebackground=p["accent_hover"],
                activeforeground="#FFFFFF",
            )
            self.btn_studio_cfg.config(
                bg=p["bg_elevated"],
                fg=p["text_muted"],
                activebackground=p["btn_active"],
                activeforeground=p["text_main"],
            )
        else:
            self.btn_studio_disasm.config(
                bg=p["bg_elevated"],
                fg=p["text_muted"],
                activebackground=p["btn_active"],
                activeforeground=p["text_main"],
            )
            self.btn_studio_cfg.config(
                bg=p["accent"],
                fg="#FFFFFF",
                activebackground=p["accent_hover"],
                activeforeground="#FFFFFF",
            )

    def _set_studio_subview(self, subview: str):
        if subview not in ("disasm", "cfg"):
            return
        prev = getattr(self, "studio_subview", "disasm")
        self.studio_subview = subview
        self._update_studio_subview_style()
        if subview == "cfg":
            self.disasm_view.pack_forget()
            self.cfg_view.pack(fill="both", expand=True)
            if hasattr(self, "_refresh_cfg_view"):
                target_fn = self._resolve_active_cfg_func_addr()
                self._refresh_cfg_view(
                    func_addr=target_fn,
                    preserve_camera=(prev == "cfg"),
                    push_history=False,
                )
            self.cfg_view.canvas.focus_set()
        else:
            self.cfg_view.pack_forget()
            self.disasm_view.pack(fill="both", expand=True)
            self.disasm_view.refresh_viewport()
            self.disasm_view.text.focus_set()

    def _toggle_studio_subview(self):
        nxt = "cfg" if getattr(self, "studio_subview", "disasm") == "disasm" else "disasm"
        self._set_studio_subview(nxt)

    def _toggle_fullscreen(self):
        self.is_fullscreen = not self.is_fullscreen
        self.root.attributes("-fullscreen", self.is_fullscreen)

    def _exit_fullscreen(self):
        if self.is_fullscreen:
            self.is_fullscreen = False
            self.root.attributes("-fullscreen", False)

    def _zoom_map(self, delta: int):
        new_size = max(7, min(20, self.static_font_size + delta))
        if new_size == self.static_font_size:
            return
        self.static_font_size = new_size
        self.config.set("font_size", new_size)
        mono = get_mono_font_family()
        self.static_text.config(font=(mono, self.static_font_size))
        self.disasm_view.font_size = self.static_font_size
        self.c_text.config(font=(mono, self.static_font_size))
        configure_asm_tags(self.static_text, self.static_font_size, self.theme_name)
        configure_c_tags(self.c_text, self.static_font_size, self.theme_name)
        self.disasm_view.refresh_viewport()
        if hasattr(self, "cfg_view"):
            self.cfg_view.apply_theme(self.theme_name, self.static_font_size)

    def _toggle_func_sidebar(self):
        if self.sidebar_visible:
            self.code_split.forget(self.func_sidebar_frame)
            self.sidebar_visible = False
        else:
            self.code_split.insert(0, self.func_sidebar_frame, weight=1)
            self.sidebar_visible = True

    def _render_strings_table(self):
        if not hasattr(self, "str_tree"):
            return
        flt = self.string_filter_var.get().strip().lower()
        only_xref = bool(self.str_only_xref_var.get())
        for iid in self.str_tree.get_children():
            self.str_tree.delete(iid)

        count = 0
        if self.static_prog and self.static_prog.strings_list:
            for idx, srec in enumerate(self.static_prog.strings_list):
                x_cnt = len(self.xref_engine.get_string_xrefs(srec))
                if only_xref and x_cnt == 0:
                    continue
                addr_disp = srec.addr_hex
                lbl = self.project_db.labels_by_addr.get(srec.vaddr) if srec.vaddr is not None else None
                val_disp = f"[{lbl}] {srec.value}" if lbl else srec.value
                if not flt or flt in val_disp.lower() or flt in addr_disp.lower() or flt in srec.section.lower():
                    self.str_tree.insert(
                        "",
                        "end",
                        iid=str(idx),
                        values=(addr_disp, str(x_cnt), srec.section, val_disp),
                    )
                    count += 1
                    if count >= 2500:
                        break
        else:
            for idx, (off, txt) in enumerate(self.all_strings_cache):
                if not flt or flt in txt.lower() or flt in off.lower():
                    self.str_tree.insert("", "end", iid=f"raw_{idx}", values=(off, "0", "-", txt))
                    count += 1
                    if count >= 2500:
                        break
        self.str_count_var.set(f"{count} str.")

    def _render_imports_table(self):
        if not hasattr(self, "imp_tree"):
            return
        flt = self.imp_filter_var.get().strip().lower()
        for iid in self.imp_tree.get_children():
            self.imp_tree.delete(iid)

        if not self.static_prog:
            self.imp_count_var.set("0 imp.")
            return

        rows_data = []
        for idx, irec in enumerate(self.static_prog.imports):
            x_cnt = len(self.xref_engine.get_import_xrefs(irec))
            dname = self.project_db.display_func_name(irec.name, irec.plt_addr)
            if not flt or flt in dname.lower() or flt in irec.name.lower() or flt in irec.plt_hex.lower() or flt in irec.got_hex.lower():
                rows_data.append((x_cnt, idx, dname, irec.plt_hex, irec.got_hex))

        rows_data.sort(key=lambda r: (-r[0], r[2].lower()))
        for x_cnt, idx, dname, plt_h, got_h in rows_data:
            self.imp_tree.insert("", "end", iid=str(idx), values=(dname, str(x_cnt), plt_h, got_h))
        self.imp_count_var.set(f"{len(rows_data)} imp.")

    def _populate_elf_info(self, elf_info: dict):
        import re as _re

        for iid in self.elf_sec_tree.get_children():
            self.elf_sec_tree.delete(iid)
        for prop, val in elf_info.get("security", []):
            self.elf_sec_tree.insert("", "end", values=(prop, val))

        chart_rows: list[tuple[str, float, str]] = []
        for sec in elf_info.get("sections", []):
            name = str(sec.get("name", ""))
            ent_raw = str(sec.get("entropy", "0"))
            m = _re.search(r"(\d+(?:\.\d+)?)", ent_raw)
            ent_val = float(m.group(1)) if m else 0.0
            if ent_val > 0.0 or name in (".text", ".rodata", ".data", ".bss", ".packed", "UPX0", "UPX1"):
                chart_rows.append((name, min(8.0, max(0.0, ent_val)), str(sec.get("size", ""))))
        self._elf_entropy_data = chart_rows
        if chart_rows:
            max_sec = max(chart_rows, key=lambda r: r[1])
            self.lbl_entropy_summary.config(
                text=f"Sezioni: {len(chart_rows)}  |  Picco: {max_sec[1]:.2f} ({max_sec[0]})  |  🟢 <6.5  🟠 ≥6.5  🔴 ≥7.2"
            )
        else:
            self.lbl_entropy_summary.config(text="Nessuna sezione con dati da visualizzare.")
        self._draw_entropy_chart()

        self.elf_symbols_cache = elf_info.get("symbols", [])
        self._render_elf_symbols_table()

    def _draw_entropy_chart(self):
        if not hasattr(self, "elf_entropy_canvas"):
            return
        cv = self.elf_entropy_canvas
        cv.delete("all")
        w = max(cv.winfo_width(), 320)
        h = max(cv.winfo_height(), 160)
        p = self.palette
        mono = get_mono_font_family()

        rows = getattr(self, "_elf_entropy_data", [])
        if not rows:
            cv.create_text(
                w // 2,
                h // 2,
                text="Carica un binario ELF/PE per visualizzare il grafico dell'entropia",
                fill=p["text_muted"],
                font=(mono, 9),
            )
            return

        if len(rows) > 18:
            rows = sorted(rows, key=lambda r: r[1], reverse=True)[:18]

        pad_l, pad_r, pad_t, pad_b = 38, 14, 18, 42
        plot_w = max(60, w - pad_l - pad_r)
        plot_h = max(60, h - pad_t - pad_b)

        def _y_for(val: float) -> float:
            return pad_t + plot_h * (1.0 - (val / 8.0))

        for tick in (0.0, 2.0, 4.0, 6.0, 8.0):
            y = _y_for(tick)
            cv.create_line(pad_l, y, pad_l + plot_w, y, fill=p["border"], dash=(2, 4))
            cv.create_text(pad_l - 6, y, text=f"{tick:.0f}", fill=p["text_muted"], anchor="e", font=(mono, 8))

        y_hi = _y_for(6.5)
        cv.create_line(pad_l, y_hi, pad_l + plot_w, y_hi, fill="#F59E0B", dash=(4, 3))
        y_pk = _y_for(7.2)
        cv.create_line(pad_l, y_pk, pad_l + plot_w, y_pk, fill="#EF4444", dash=(4, 3))

        n = len(rows)
        slot_w = plot_w / max(1, n)
        bar_w = max(8.0, min(38.0, slot_w * 0.64))
        y_zero = _y_for(0.0)

        for idx, (sname, ent, _sz) in enumerate(rows):
            cx = pad_l + (idx + 0.5) * slot_w
            x0 = cx - bar_w / 2
            x1 = cx + bar_w / 2
            y_top = _y_for(ent)
            color = "#EF4444" if ent >= 7.2 else ("#F59E0B" if ent >= 6.5 else "#10B981")
            cv.create_rectangle(x0, y_top, x1, y_zero, fill=color, outline="")
            cv.create_text(cx, max(10, y_top - 7), text=f"{ent:.2f}", fill=p["text_main"], font=(mono, 7, "bold"))
            short_n = sname[:8] + "…" if len(sname) > 9 else sname
            cv.create_text(cx, y_zero + 10, text=short_n, fill=p["text_muted"], font=(mono, 7), anchor="n")

    def _update_mode_switch_style(self):
        if not hasattr(self, "btn_mode_static"):
            return
        p = self.palette
        is_static = self.view_mode == "static"

        self.mode_seg_wrap.config(bg=p["bg_elevated"], highlightbackground=p["border_strong"])
        if is_static:
            self.btn_mode_static.config(
                bg=p["accent"],
                fg="#FFFFFF",
                activebackground=p["accent_hover"],
                activeforeground="#FFFFFF",
            )
            self.btn_mode_dynamic.config(
                bg=p["bg_elevated"],
                fg=p["text_muted"],
                activebackground=p["btn_active"],
                activeforeground=p["text_main"],
            )
            self.studio_dot.config(fg=p["accent"])
            self.lbl_studio_title.config(
                text=self.tr.t("studio_static_title"),
                fg=p["accent_fg"],
            )
        else:
            self.btn_mode_static.config(
                bg=p["bg_elevated"],
                fg=p["text_muted"],
                activebackground=p["btn_active"],
                activeforeground=p["text_main"],
            )
            self.btn_mode_dynamic.config(
                bg=p["orange"],
                fg="#FFFFFF",
                activebackground=p["orange_hover"],
                activeforeground="#FFFFFF",
            )
            self.studio_dot.config(fg=p["orange"])
            self.lbl_studio_title.config(
                text=self.tr.t("studio_dynamic_title"),
                fg=p["orange_fg"],
            )

    def _set_view_mode(self, mode: str):
        if mode not in ("static", "dynamic") or mode == self.view_mode:
            return
        self.view_mode = mode
        self._update_mode_switch_style()
        self._render_process_map()
        self._refresh_control_states()

    def _toggle_view_mode(self):
        target = "static" if self.view_mode == "dynamic" else "dynamic"
        self._set_view_mode(target)

    def _render_elf_symbols_table(self):
        if not hasattr(self, "elf_sym_tree"):
            return
        flt = self.elf_sym_filter_var.get().strip().lower()
        for iid in self.elf_sym_tree.get_children():
            self.elf_sym_tree.delete(iid)
        for kind, name, info in self.elf_symbols_cache:
            if not flt or flt in kind.lower() or flt in name.lower() or flt in info.lower():
                self.elf_sym_tree.insert("", "end", values=(kind, name, info))
