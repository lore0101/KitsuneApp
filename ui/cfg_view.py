from __future__ import annotations

import tkinter as tk
from tkinter import font as tkfont, ttk
from typing import TYPE_CHECKING

from static_engine.cfg_engine import CfgBlock, CfgBuilder, CfgEdge, CfgInsnLine, FunctionCfg
from ui.theme import ASM_COLOR_SCHEME, get_mono_font_family, get_palette

if TYPE_CHECKING:
    from static_engine.disassembler import StaticProgram
    from static_engine.project_db import ProjectDB


def _mnemonic_category(mnem: str) -> str | None:
    m = mnem.lower()
    for cat, info in ASM_COLOR_SCHEME.items():
        if m in info["mnemonics"]:
            return cat
    return None


class CfgCanvasView(ttk.Frame):
    """
    Vista Control Flow Graph (CFG) interattiva su Canvas vettoriale zoomabile e trascinabile:
    - Basic Blocks collegati da frecce Verdi (VERO), Rosse (FALSO) e Blu (JMP) + corsie di loop
    - Evidenziazione live del blocco e dell'istruzione esatta di $rip (con auto-follow opzionale)
    - Modalità contenuto ibrida: ASM | ASM + C (Ghidra) | C (Ghidra) con fallback statico istantaneo
    """

    MIN_ZOOM = 0.35
    MAX_ZOOM = 2.40

    def __init__(
        self,
        parent: tk.Widget,
        font_size: int = 10,
        theme_name: str = "dark",
        tr=None,
        on_select_insn=None,
        on_right_click_insn=None,
        on_navigate_func=None,
        on_jump_to_listing=None,
        on_request_ghidra=None,
    ) -> None:
        super().__init__(parent, style="Surface.TFrame")
        self.font_size = font_size
        self.theme_name = theme_name
        self.tr = tr
        self.on_select_insn = on_select_insn
        self.on_right_click_insn = on_right_click_insn
        self.on_navigate_func = on_navigate_func
        self.on_jump_to_listing = on_jump_to_listing
        self.on_request_ghidra = on_request_ghidra

        self.content_mode: str = "asm_c"  # "asm" | "asm_c" | "c"
        self.current_cfg: FunctionCfg | None = None
        self.current_func_addr: int | None = None
        self.func_history: list[int] = []

        # Camera (pan & zoom vettoriale)
        self.zoom: float = 1.0
        self.pan_x: float = 28.0
        self.pan_y: float = 24.0
        self._drag_start: tuple[int, int] | None = None
        self._drag_moved: bool = False
        self._needs_initial_fit: bool = True

        # Stato esecuzione live e selezione
        self.rip_static: int | None = None
        self.active_bp_static: set[int] = set()
        self.pending_bp_static: set[int] = set()
        self.selected_insn_addr: int | None = None
        self.selected_block_addr: int | None = None
        self._ghidra_busy: bool = False

        # Hit-testing rapido in coordinate mondo: (x0, y0, x1, y1, block_addr, insn_or_none)
        self._insn_hitboxes: list[tuple[float, float, float, float, int, CfgInsnLine]] = []
        self._edge_targets: list[tuple[float, float, int]] = []

        self._build_ui()
        self._bind_events()

    def _t(self, key: str, default: str) -> str:
        if self.tr is not None:
            val = self.tr.t(key)
            if val != key:
                return val
        return default

    def _build_ui(self) -> None:
        p = get_palette(self.theme_name)

        # Barra strumenti superiore del Grafo CFG
        self.toolbar = tk.Frame(self, bg=p["bg_header"], padx=8, pady=5)
        self.toolbar.pack(fill="x")

        # Badge funzione attiva + sorgente analisi (Static ELF vs Ghidra CFG + C)
        self.lbl_func_badge = tk.Label(
            self.toolbar,
            text="🕸 CFG",
            font=("Monospace", 9, "bold"),
            bg=p["bg_header"],
            fg=p["text_main"],
        )
        self.lbl_func_badge.pack(side="left", padx=(0, 8))

        self.lbl_source_badge = tk.Label(
            self.toolbar,
            text="⚡ Static CFG",
            font=("Sans", 8, "bold"),
            bg=p["accent_soft"],
            fg=p["accent_fg"],
            padx=7,
            pady=2,
            highlightthickness=1,
            highlightbackground=p["accent"],
        )
        self.lbl_source_badge.pack(side="left", padx=(0, 10))

        # Selettore segmentato contenuto blocchi: ASM | ASM + C | C (Ghidra)
        self.mode_wrap = tk.Frame(
            self.toolbar,
            bg=p["bg_elevated"],
            highlightthickness=1,
            highlightbackground=p["border_strong"],
        )
        self.mode_wrap.pack(side="left", padx=(0, 8))

        self.mode_btns: dict[str, tk.Button] = {}
        for m_key, m_lbl in (
            ("asm", "ASM"),
            ("asm_c", "ASM + C"),
            ("c", "C (Ghidra)"),
        ):
            btn = tk.Button(
                self.mode_wrap,
                text=m_lbl,
                font=("Sans", 8, "bold"),
                bd=0,
                relief="flat",
                padx=8,
                pady=2,
                cursor="hand2",
                highlightthickness=0,
                command=lambda mk=m_key: self.set_content_mode(mk),
            )
            btn.pack(side="left")
            self.mode_btns[m_key] = btn

        self.btn_ghidra = ttk.Button(
            self.toolbar,
            text=self._t("cfg_btn_ghidra", "⚙ Analizza C/CFG (Ghidra)"),
            style="Chip.TButton",
            command=self._on_ghidra_clicked,
        )
        self.btn_ghidra.pack(side="left", padx=(0, 8))

        # Controlli Camera a destra
        self.btn_zoom_in = ttk.Button(
            self.toolbar, text="+", width=2, style="Chip.TButton", command=lambda: self.zoom_by(1.18)
        )
        self.btn_zoom_in.pack(side="right", padx=(2, 0))

        self.lbl_zoom = tk.Label(
            self.toolbar,
            text="100%",
            font=("Monospace", 8, "bold"),
            bg=p["bg_header"],
            fg=p["text_muted"],
            width=5,
        )
        self.lbl_zoom.pack(side="right", padx=2)

        self.btn_zoom_out = ttk.Button(
            self.toolbar, text="−", width=2, style="Chip.TButton", command=lambda: self.zoom_by(1.0 / 1.18)
        )
        self.btn_zoom_out.pack(side="right", padx=(2, 0))

        self.btn_fit = ttk.Button(
            self.toolbar,
            text=self._t("cfg_btn_fit", "⊡ Adatta"),
            style="Chip.TButton",
            command=self.fit_to_view,
        )
        self.btn_fit.pack(side="right", padx=(6, 2))

        self.btn_center_rip = ttk.Button(
            self.toolbar,
            text="🎯 $rip",
            style="Chip.TButton",
            command=self.center_on_rip,
        )
        self.btn_center_rip.pack(side="right", padx=(4, 2))

        # Legenda sintetica frecce VERO / FALSO / JMP
        self.legend_frame = tk.Frame(self.toolbar, bg=p["bg_header"])
        self.legend_frame.pack(side="right", padx=(6, 8))
        self.lbl_leg_true = tk.Label(
            self.legend_frame, text="● VERO", font=("Sans", 8, "bold"), bg=p["bg_header"], fg="#22C55E"
        )
        self.lbl_leg_true.pack(side="left", padx=3)
        self.lbl_leg_false = tk.Label(
            self.legend_frame, text="● FALSO", font=("Sans", 8, "bold"), bg=p["bg_header"], fg="#EF4444"
        )
        self.lbl_leg_false.pack(side="left", padx=3)
        self.lbl_leg_jmp = tk.Label(
            self.legend_frame, text="● JMP", font=("Sans", 8, "bold"), bg=p["bg_header"], fg="#3B82F6"
        )
        self.lbl_leg_jmp.pack(side="left", padx=3)

        self.sep = tk.Frame(self, height=1, bg=p["border"])
        self.sep.pack(fill="x")

        # Canvas principale zoomabile e trascinabile
        self.canvas = tk.Canvas(
            self,
            bg=p["bg_app"],
            highlightthickness=0,
            bd=0,
            cursor="fleur",
        )
        self.canvas.pack(fill="both", expand=True)

        self._refresh_mode_buttons_style()

    def _bind_events(self) -> None:
        c = self.canvas
        c.bind("<ButtonPress-1>", self._on_left_press)
        c.bind("<B1-Motion>", self._on_drag_motion)
        c.bind("<ButtonRelease-1>", self._on_left_release)

        # Pan anche con tasto centrale del mouse
        c.bind("<ButtonPress-2>", self._on_mid_press)
        c.bind("<B2-Motion>", self._on_drag_motion)
        c.bind("<ButtonRelease-2>", self._on_mid_release)

        c.bind("<Double-Button-1>", self._on_double_click)
        c.bind("<Button-3>", self._on_right_click)

        # Zoom centrato sul cursore (Linux Button-4/5 + MouseWheel multipiattaforma)
        c.bind("<Button-4>", lambda e: self._on_wheel_zoom(e, 1.14))
        c.bind("<Button-5>", lambda e: self._on_wheel_zoom(e, 1.0 / 1.14))
        c.bind("<MouseWheel>", lambda e: self._on_wheel_zoom(e, 1.14 if e.delta > 0 else 1.0 / 1.14))

        c.bind("<BackSpace>", lambda _e: self.navigate_back())
        c.bind("<Alt-Left>", lambda _e: self.navigate_back())
        c.bind("<Key-f>", lambda _e: self.fit_to_view())
        c.bind("<Configure>", self._on_canvas_configure)

    def _on_canvas_configure(self, _e) -> None:
        if self._needs_initial_fit and self.current_cfg is not None:
            if self.canvas.winfo_width() > 60 and self.canvas.winfo_height() > 60:
                self._needs_initial_fit = False
                self.fit_to_view()

    def _on_ghidra_clicked(self) -> None:
        if self.on_request_ghidra:
            self.on_request_ghidra()

    def set_ghidra_busy(self, busy: bool) -> None:
        self._ghidra_busy = busy
        if busy:
            self.btn_ghidra.config(text=self._t("cfg_btn_ghidra_busy", "⏳ Ghidra..."), state="disabled")
        else:
            self.btn_ghidra.config(text=self._t("cfg_btn_ghidra", "⚙ Analizza C/CFG (Ghidra)"), state="normal")

    def apply_language(self, tr) -> None:
        self.tr = tr
        if not self._ghidra_busy:
            self.btn_ghidra.config(text=self._t("cfg_btn_ghidra", "⚙ Analizza C/CFG (Ghidra)"))
        else:
            self.btn_ghidra.config(text=self._t("cfg_btn_ghidra_busy", "⏳ Ghidra..."))
        self.btn_fit.config(text=self._t("cfg_btn_fit", "⊡ Adatta"))
        self.lbl_leg_true.config(text=f"● {self._t('cfg_edge_true', 'VERO')}")
        self.lbl_leg_false.config(text=f"● {self._t('cfg_edge_false', 'FALSO')}")
        self.lbl_leg_jmp.config(text=f"● {self._t('cfg_edge_jmp', 'JMP')}")
        self._update_badges()
        self.redraw()

    def apply_theme(self, theme_name: str, font_size: int) -> None:
        self.theme_name = theme_name
        self.font_size = font_size
        p = get_palette(theme_name)
        self.toolbar.config(bg=p["bg_header"])
        self.lbl_func_badge.config(bg=p["bg_header"], fg=p["text_main"])
        self.lbl_zoom.config(bg=p["bg_header"], fg=p["text_muted"])
        self.legend_frame.config(bg=p["bg_header"])
        is_dark = theme_name == "dark"
        self.lbl_leg_true.config(bg=p["bg_header"], fg="#22C55E" if is_dark else "#16A34A")
        self.lbl_leg_false.config(bg=p["bg_header"], fg="#EF4444" if is_dark else "#DC2626")
        self.lbl_leg_jmp.config(bg=p["bg_header"], fg="#3B82F6" if is_dark else "#2563EB")
        self.sep.config(bg=p["border"])
        self.canvas.config(bg=p["bg_app"])
        self._refresh_mode_buttons_style()
        self._update_badges()
        self.redraw()

    def _refresh_mode_buttons_style(self) -> None:
        p = get_palette(self.theme_name)
        self.mode_wrap.config(bg=p["bg_elevated"], highlightbackground=p["border_strong"])
        for mk, btn in self.mode_btns.items():
            if mk == self.content_mode:
                btn.config(
                    bg=p["accent"],
                    fg="#FFFFFF",
                    activebackground=p["accent_hover"],
                    activeforeground="#FFFFFF",
                )
            else:
                btn.config(
                    bg=p["bg_elevated"],
                    fg=p["text_muted"],
                    activebackground=p["btn_active"],
                    activeforeground=p["text_main"],
                )

    def _update_badges(self) -> None:
        p = get_palette(self.theme_name)
        if self.current_cfg is None:
            self.lbl_func_badge.config(text="🕸 CFG")
            self.lbl_source_badge.config(
                text=self._t("cfg_src_static", "⚡ Static CFG"),
                bg=p["accent_soft"],
                fg=p["accent_fg"],
                highlightbackground=p["accent"],
            )
            return

        n_blk = len(self.current_cfg.blocks)
        n_edg = len(self.current_cfg.edges)
        self.lbl_func_badge.config(
            text=f"🕸 {self.current_cfg.func_name}  ({n_blk} BB • {n_edg} archi)"
        )
        if self.current_cfg.source == "ghidra":
            self.lbl_source_badge.config(
                text=self._t("cfg_src_ghidra", "✦ Ghidra CFG + C"),
                bg=p["patch_bg"],
                fg=p["patch_fg"],
                highlightbackground=p["patch_fg"],
            )
        else:
            self.lbl_source_badge.config(
                text=self._t("cfg_src_static", "⚡ Static CFG"),
                bg=p["accent_soft"],
                fg=p["accent_fg"],
                highlightbackground=p["accent"],
            )

    # ------------------------------------------------------------------
    # Costruzione e Aggiornamento Grafo della Funzione Attiva
    # ------------------------------------------------------------------
    def set_content_mode(self, mode: str) -> None:
        if mode not in ("asm", "asm_c", "c") or mode == self.content_mode:
            return
        self.content_mode = mode
        self._refresh_mode_buttons_style()
        if hasattr(self, "_last_load_args") and self._last_load_args is not None:
            faddr, sprog, pdb, gfunc, pie_b, rpatches = self._last_load_args
            self.load_function(
                faddr,
                sprog,
                pdb,
                ghidra_func=gfunc,
                pie_base=pie_b,
                ram_patches=rpatches,
                preserve_camera=True,
                push_history=False,
            )

    def clear(self) -> None:
        self.current_cfg = None
        self.current_func_addr = None
        self.func_history.clear()
        self._last_load_args = None
        self._insn_hitboxes.clear()
        self._edge_targets.clear()
        self._update_badges()
        self.canvas.delete("all")

    def _measure_font_metrics(self) -> tuple[float, float]:
        try:
            f = tkfont.Font(family=get_mono_font_family(), size=self.font_size)
            cw = max(6.5, float(f.measure("0")))
            lh = max(15.0, float(f.metrics("linespace")) + 3.0)
            return cw, lh
        except Exception:
            return max(6.5, self.font_size * 0.76), max(16.0, self.font_size * 1.75)

    def load_function(
        self,
        func_addr: int,
        static_prog: StaticProgram,
        project_db: ProjectDB | None,
        ghidra_func: dict | None = None,
        pie_base: int = 0,
        ram_patches: dict | None = None,
        preserve_camera: bool = False,
        push_history: bool = True,
    ) -> FunctionCfg | None:
        if static_prog is None:
            return None

        fn_rec = static_prog.functions_by_addr.get(func_addr) or static_prog.find_function_containing(func_addr)
        if fn_rec is None:
            return None
        canon_faddr = fn_rec.start_addr

        if (
            push_history
            and self.current_func_addr is not None
            and self.current_func_addr != canon_faddr
        ):
            self.func_history.append(self.current_func_addr)
            if len(self.func_history) > 60:
                self.func_history.pop(0)

        same_func = (self.current_func_addr == canon_faddr)
        self.current_func_addr = canon_faddr
        self._last_load_args = (canon_faddr, static_prog, project_db, ghidra_func, pie_base, ram_patches)

        char_px, line_px = self._measure_font_metrics()
        self.current_cfg = CfgBuilder.build_for_function(
            func_addr=canon_faddr,
            static_prog=static_prog,
            project_db=project_db,
            ghidra_func=ghidra_func,
            mode=self.content_mode,
            pie_base=pie_base,
            ram_patches=ram_patches,
            char_px=char_px,
            line_px=line_px,
        )
        self._update_badges()

        if self.current_cfg is None:
            self.canvas.delete("all")
            return None

        if not (preserve_camera and same_func):
            cw = self.canvas.winfo_width()
            ch = self.canvas.winfo_height()
            if cw > 60 and ch > 60:
                self._needs_initial_fit = False
                self.fit_to_view()
                return self.current_cfg
            self._needs_initial_fit = True

        self.redraw()
        return self.current_cfg

    def update_execution_state(
        self,
        rip_static: int | None,
        active_bp_static: set[int],
        pending_bp_static: set[int],
        follow_rip: bool = False,
    ) -> None:
        self.rip_static = rip_static
        self.active_bp_static = set(active_bp_static)
        self.pending_bp_static = set(pending_bp_static)
        if self.current_cfg is None:
            return
        self.redraw()
        if follow_rip and rip_static is not None:
            blk = self.current_cfg.find_block_for_addr(rip_static)
            if blk is not None:
                self._ensure_block_visible(blk)

    def navigate_back(self) -> str:
        if not self.func_history:
            return "break"
        prev_faddr = self.func_history.pop()
        if self.on_navigate_func:
            self.on_navigate_func(prev_faddr, push_history=False)
        return "break"

    # ------------------------------------------------------------------
    # Controlli Camera: Fit, Zoom Centrato sul Cursore, Focus su $rip
    # ------------------------------------------------------------------
    def fit_to_view(self) -> None:
        if self.current_cfg is None or not self.current_cfg.blocks:
            return
        cw = max(240, self.canvas.winfo_width())
        ch = max(180, self.canvas.winfo_height())
        gw = max(120.0, self.current_cfg.width)
        gh = max(100.0, self.current_cfg.height)

        scale_x = (cw - 36.0) / gw
        scale_y = (ch - 36.0) / gh
        # Evita di rimpicciolire troppo funzioni molto lunghe: privilegia leggibilità o fit bilanciato
        fit_z = min(scale_x, scale_y, 1.15)
        self.zoom = max(self.MIN_ZOOM, min(self.MAX_ZOOM, fit_z))

        if self.zoom <= 0.48 and len(self.current_cfg.blocks) > 12:
            # Per grafi molto profondi, inquadra l'entry block a zoom leggibile (0.82x) centrato in larghezza
            self.zoom = min(1.0, max(0.72, scale_x))
            self.pan_x = (cw - gw * self.zoom) * 0.5
            self.pan_y = 20.0
        else:
            self.pan_x = (cw - gw * self.zoom) * 0.5
            self.pan_y = max(16.0, (ch - gh * self.zoom) * 0.5)

        self.lbl_zoom.config(text=f"{int(round(self.zoom * 100))}%")
        self.redraw()

    def zoom_by(self, factor: float, pivot_x: float | None = None, pivot_y: float | None = None) -> None:
        if self.current_cfg is None:
            return
        old_z = self.zoom
        new_z = max(self.MIN_ZOOM, min(self.MAX_ZOOM, old_z * factor))
        if abs(new_z - old_z) < 1e-4:
            return

        px = pivot_x if pivot_x is not None else self.canvas.winfo_width() * 0.5
        py = pivot_y if pivot_y is not None else self.canvas.winfo_height() * 0.5
        ratio = new_z / old_z
        self.pan_x = px - (px - self.pan_x) * ratio
        self.pan_y = py - (py - self.pan_y) * ratio
        self.zoom = new_z
        self.lbl_zoom.config(text=f"{int(round(self.zoom * 100))}%")
        self.redraw()

    def center_on_block(self, blk: CfgBlock, min_zoom: float | None = None) -> None:
        if min_zoom is not None and self.zoom < min_zoom:
            self.zoom = min_zoom
            self.lbl_zoom.config(text=f"{int(round(self.zoom * 100))}%")
        cw = max(240, self.canvas.winfo_width())
        ch = max(180, self.canvas.winfo_height())
        bcx = blk.x + blk.width * 0.5
        bcy = blk.y + blk.height * 0.5
        self.pan_x = cw * 0.5 - bcx * self.zoom
        self.pan_y = ch * 0.5 - bcy * self.zoom
        self.redraw()

    def _ensure_block_visible(self, blk: CfgBlock) -> None:
        cw = self.canvas.winfo_width()
        ch = self.canvas.winfo_height()
        if cw <= 40 or ch <= 40:
            return
        sx0 = blk.x * self.zoom + self.pan_x
        sy0 = blk.y * self.zoom + self.pan_y
        sx1 = (blk.x + blk.width) * self.zoom + self.pan_x
        sy1 = (blk.y + blk.height) * self.zoom + self.pan_y
        pad = 34.0
        if sx0 < pad or sy0 < pad or sx1 > (cw - pad) or sy1 > (ch - pad):
            self.center_on_block(blk)

    def center_on_rip(self) -> None:
        if self.current_cfg is None or self.rip_static is None:
            return
        blk = self.current_cfg.find_block_for_addr(self.rip_static)
        if blk is not None:
            self.center_on_block(blk, min_zoom=0.85)

    # ------------------------------------------------------------------
    # Rendering Vettoriale su Canvas (Griglia, Frecce VERO/FALSO/JMP, Basic Blocks)
    # ------------------------------------------------------------------
    def _w2s(self, wx: float, wy: float) -> tuple[float, float]:
        return wx * self.zoom + self.pan_x, wy * self.zoom + self.pan_y

    def _s2w(self, sx: float, sy: float) -> tuple[float, float]:
        z = self.zoom if self.zoom > 1e-6 else 1.0
        return (sx - self.pan_x) / z, (sy - self.pan_y) / z

    def redraw(self) -> None:
        c = self.canvas
        c.delete("all")
        self._insn_hitboxes.clear()
        self._edge_targets.clear()

        p = get_palette(self.theme_name)
        is_dark = self.theme_name == "dark"
        c.configure(bg=p["bg_app"])

        if self.current_cfg is None or not self.current_cfg.blocks:
            cw = max(320, c.winfo_width())
            ch = max(220, c.winfo_height())
            c.create_text(
                cw * 0.5,
                ch * 0.5,
                text=self._t("cfg_empty_hint", "Seleziona una funzione per visualizzare il Control Flow Graph"),
                font=("Sans", 10),
                fill=p["text_muted"],
            )
            return

        # 1. Griglia tecnica discreta sullo sfondo
        self._draw_background_grid(p, is_dark)

        # Colori semantici delle frecce richieste: Verde (VERO), Rosso (FALSO), Blu (JMP)
        edge_colors = {
            "true": "#22C55E" if is_dark else "#16A34A",
            "false": "#EF4444" if is_dark else "#DC2626",
            "jmp": "#3B82F6" if is_dark else "#2563EB",
        }
        edge_badge_bg = {
            "true": "#052E16" if is_dark else "#DCFCE7",
            "false": "#450A0A" if is_dark else "#FEE2E2",
            "jmp": "#172554" if is_dark else "#DBEAFE",
        }

        rip_blk = self.current_cfg.find_block_for_addr(self.rip_static)
        rip_blk_id = rip_blk.start_addr if rip_blk is not None else None

        # 2. Disegna tutte le frecce direzionate (sotto ai blocchi)
        z = self.zoom
        lbl_true = self._t("cfg_badge_true", "VERO")
        lbl_false = self._t("cfg_badge_false", "FALSO")

        for edge in self.current_cfg.edges:
            if len(edge.points) < 2:
                continue
            col = edge_colors.get(edge.kind, edge_colors["jmp"])
            is_hot = (
                rip_blk_id is not None and edge.src_addr == rip_blk_id
            ) or (
                self.selected_block_addr is not None
                and (edge.src_addr == self.selected_block_addr or edge.dst_addr == self.selected_block_addr)
            )
            line_w = max(1.4, (2.8 if is_hot else 1.85) * min(1.25, max(0.75, z)))
            dash_pat = (6, 4) if edge.is_back_edge else ()

            flat_pts: list[float] = []
            for wx, wy in edge.points:
                sx, sy = self._w2s(wx, wy)
                flat_pts.extend((sx, sy))

            c.create_line(
                *flat_pts,
                fill=col,
                width=line_w,
                dash=dash_pat,
                arrow=tk.LAST,
                arrowshape=(max(6, int(8 * z)), max(7, int(10 * z)), max(3, int(4 * z))),
                joinstyle=tk.MITER,
                tags=("world",),
            )

            # Badge VERO / FALSO (e icona loop ↺ sugli archi all'indietro)
            if edge.label_pos is not None and z >= 0.52:
                lx, ly = self._w2s(edge.label_pos[0], edge.label_pos[1])
                b_txt = lbl_true if edge.kind == "true" else lbl_false
                if edge.is_back_edge:
                    b_txt = f"↺ {b_txt}"
                bf_sz = max(7, min(11, int(round(8 * z))))
                tid = c.create_text(
                    lx,
                    ly,
                    text=b_txt,
                    font=("Sans", bf_sz, "bold"),
                    fill=col,
                    tags=("world",),
                )
                bbox = c.bbox(tid)
                if bbox:
                    bg_id = c.create_rectangle(
                        bbox[0] - 4,
                        bbox[1] - 1,
                        bbox[2] + 4,
                        bbox[3] + 1,
                        fill=edge_badge_bg.get(edge.kind, p["bg_elevated"]),
                        outline=col,
                        width=1,
                        tags=("world",),
                    )
                    c.tag_lower(bg_id, tid)
                self._edge_targets.append((edge.label_pos[0], edge.label_pos[1], edge.dst_addr))
            elif edge.is_back_edge and z >= 0.52 and len(edge.points) >= 4:
                mx = edge.points[2][0]
                my = (edge.points[2][1] + edge.points[3][1]) * 0.5
                sx, sy = self._w2s(mx, my)
                bf_sz = max(7, min(11, int(round(8 * z))))
                c.create_text(
                    sx,
                    sy,
                    text="↺ LOOP",
                    font=("Sans", bf_sz, "bold"),
                    fill=col,
                    tags=("world",),
                )
                self._edge_targets.append((mx, my, edge.dst_addr))

        # 3. Disegna le Card dei Basic Blocks
        _, base_line_px = self._measure_font_metrics()
        scaled_font_sz = max(6, min(22, int(round(self.font_size * z))))
        mono = get_mono_font_family()
        hdr_font = (mono, scaled_font_sz, "bold")
        code_font = (mono, scaled_font_sz)
        c_font = (mono, scaled_font_sz, "italic")
        mnem_font = (mono, scaled_font_sz, "bold")

        shadow_col = "#04070D" if is_dark else "#CBD5E1"
        rip_border_col = "#10B981" if is_dark else "#059669"
        rip_card_bg = "#082721" if is_dark else "#ECFDF5"
        rip_hdr_bg = "#064E3B" if is_dark else "#A7F3D0"

        for bid, blk in self.current_cfg.blocks.items():
            x0, y0 = self._w2s(blk.x, blk.y)
            x1, y1 = self._w2s(blk.x + blk.width, blk.y + blk.height)
            is_rip_blk = (bid == rip_blk_id)
            is_sel_blk = (bid == self.selected_block_addr)

            # Ombra card
            sh_off = max(2.0, 4.0 * z)
            c.create_rectangle(
                x0 + sh_off,
                y0 + sh_off,
                x1 + sh_off,
                y1 + sh_off,
                fill=shadow_col,
                outline="",
                tags=("world",),
            )

            # Sfondo e bordo del Basic Block
            if is_rip_blk:
                card_bg = rip_card_bg
                border_col = rip_border_col
                border_w = 2.8
            elif is_sel_blk:
                card_bg = p["bg_surface"]
                border_col = p["accent"]
                border_w = 2.2
            else:
                card_bg = p["bg_surface"]
                border_col = p["border_strong"]
                border_w = 1.2

            c.create_rectangle(
                x0,
                y0,
                x1,
                y1,
                fill=card_bg,
                outline=border_col,
                width=border_w,
                tags=("world",),
            )

            # Header del Basic Block
            hdr_h_world = base_line_px + 10.0
            hdr_y1 = y0 + hdr_h_world * z
            if is_rip_blk:
                hdr_bg = rip_hdr_bg
                hdr_fg = p["success_fg"]
            elif blk.is_entry:
                hdr_bg = p["accent_soft"]
                hdr_fg = p["accent_fg"]
            elif blk.is_exit:
                hdr_bg = p["orange_soft"]
                hdr_fg = p["orange_fg"]
            else:
                hdr_bg = p["bg_elevated"]
                hdr_fg = p["func_fg"]

            c.create_rectangle(
                x0 + 1,
                y0 + 1,
                x1 - 1,
                hdr_y1,
                fill=hdr_bg,
                outline="",
                tags=("world",),
            )
            c.create_line(x0, hdr_y1, x1, hdr_y1, fill=border_col, width=1, tags=("world",))

            if z >= 0.42:
                title_txt = f"▶ $rip  {blk.title}" if is_rip_blk else blk.title
                c.create_text(
                    x0 + 8.0 * z,
                    (y0 + hdr_y1) * 0.5,
                    text=title_txt,
                    anchor="w",
                    font=hdr_font,
                    fill=hdr_fg,
                    tags=("world",),
                )

            # A zoom molto ridotto (overview panoramica) mostra indicatori sintetici ultra-veloci
            if z < 0.48:
                has_bp_in_blk = any(
                    (a in self.active_bp_static or a in self.pending_bp_static)
                    for a in blk.insn_addrs
                )
                if has_bp_in_blk:
                    r_bp = max(3.0, 5.0 * z)
                    c.create_oval(
                        x1 - 14 * z - r_bp,
                        (y0 + hdr_y1) * 0.5 - r_bp,
                        x1 - 14 * z + r_bp,
                        (y0 + hdr_y1) * 0.5 + r_bp,
                        fill="#EF4444",
                        outline="",
                        tags=("world",),
                    )
                continue

            # Corpo del Basic Block: sezione C Ghidra e/o righe Assembly
            cur_wy = blk.y + hdr_h_world + 5.0
            pad_wx = 9.0
            mode = self.current_cfg.mode
            show_c = mode in ("asm_c", "c") and bool(blk.c_lines)
            show_asm = mode in ("asm", "asm_c") or (mode == "c" and not blk.c_lines)

            if show_c:
                c_col = "#38BDF8" if is_dark else "#0369A1"
                for cl in blk.c_lines:
                    ry0 = cur_wy * z + self.pan_y
                    ry1 = (cur_wy + base_line_px) * z + self.pan_y
                    is_c_rip = (self.rip_static is not None and self.rip_static in cl.addrs)
                    if is_c_rip:
                        c.create_rectangle(
                            x0 + 2,
                            ry0,
                            x1 - 2,
                            ry1,
                            fill=p["pc_bg"],
                            outline="",
                            tags=("world",),
                        )
                    prefix = "▶ // " if is_c_rip else "// "
                    c.create_text(
                        x0 + pad_wx * z,
                        (ry0 + ry1) * 0.5,
                        text=f"{prefix}{cl.text}",
                        anchor="w",
                        font=c_font,
                        fill=p["success_fg"] if is_c_rip else c_col,
                        tags=("world",),
                    )
                    cur_wy += base_line_px

                if show_asm:
                    sep_sy = (cur_wy + base_line_px * 0.16) * z + self.pan_y
                    c.create_line(
                        x0 + 6 * z,
                        sep_sy,
                        x1 - 6 * z,
                        sep_sy,
                        fill=p["border"],
                        dash=(3, 2),
                        tags=("world",),
                    )
                    cur_wy += base_line_px * 0.35

            if show_asm:
                addr_char_w = max(10, max((len(al.display_addr) for al in blk.asm_lines), default=8) + 2)
                mnem_offset_px = (pad_wx + addr_char_w * (self.font_size * 0.64)) * z
                ops_offset_px = mnem_offset_px + (8.2 * (self.font_size * 0.64)) * z

                for al in blk.asm_lines:
                    ry0_w = cur_wy
                    ry1_w = cur_wy + base_line_px
                    ry0 = ry0_w * z + self.pan_y
                    ry1 = ry1_w * z + self.pan_y
                    ymid = (ry0 + ry1) * 0.5

                    is_rip_row = (self.rip_static is not None and al.static_addr == self.rip_static)
                    is_act_bp = al.static_addr in self.active_bp_static
                    is_pend_bp = (not is_act_bp) and (al.static_addr in self.pending_bp_static)
                    is_sel_row = (self.selected_insn_addr == al.static_addr)

                    row_bg = ""
                    if is_rip_row:
                        row_bg = p["pc_bg"]
                    elif is_act_bp:
                        row_bg = p["bp_bg"]
                    elif is_pend_bp:
                        row_bg = p["bp_pending_bg"]
                    elif is_sel_row:
                        row_bg = p["sel_bg"]
                    elif al.is_patched and al.patch_enabled:
                        row_bg = p["patch_bg"]

                    if row_bg:
                        c.create_rectangle(
                            x0 + 2,
                            ry0,
                            x1 - 2,
                            ry1,
                            fill=row_bg,
                            outline="",
                            tags=("world",),
                        )

                    # Pallino Breakpoint o freccia $rip a sinistra dell'indirizzo
                    if is_act_bp or is_pend_bp:
                        r_dot = max(2.5, 3.6 * z)
                        c.create_oval(
                            x0 + 5.0 * z - r_dot,
                            ymid - r_dot,
                            x0 + 5.0 * z + r_dot,
                            ymid + r_dot,
                            fill="#EF4444" if is_act_bp else "#F59E0B",
                            outline="",
                            tags=("world",),
                        )

                    addr_txt = f"▶{al.display_addr}" if is_rip_row else f" {al.display_addr}"
                    c.create_text(
                        x0 + pad_wx * z,
                        ymid,
                        text=addr_txt,
                        anchor="w",
                        font=hdr_font if is_rip_row else code_font,
                        fill=p["success_fg"] if is_rip_row else p["asm_addr"],
                        tags=("world",),
                    )

                    # Separa mnemonico e operandi per colorazione sintattica nitida
                    parts = al.text.split(None, 1)
                    mnem_str = parts[0] if parts else al.mnemonic
                    ops_str = parts[1] if len(parts) > 1 else ""
                    if len(ops_str) > 58:
                        ops_str = ops_str[:55] + "..."

                    cat = _mnemonic_category(mnem_str)
                    mnem_col = p["asm_colors"].get(cat, p["text_main"]) if cat else p["text_main"]
                    c.create_text(
                        x0 + mnem_offset_px,
                        ymid,
                        text=mnem_str,
                        anchor="w",
                        font=mnem_font,
                        fill=mnem_col,
                        tags=("world",),
                    )
                    if ops_str:
                        ops_col = p["patch_fg"] if (al.is_patched and al.patch_enabled) else p["text_main"]
                        c.create_text(
                            x0 + ops_offset_px,
                            ymid,
                            text=ops_str,
                            anchor="w",
                            font=code_font,
                            fill=ops_col,
                            tags=("world",),
                        )

                    self._insn_hitboxes.append(
                        (blk.x, ry0_w, blk.x + blk.width, ry1_w, bid, al)
                    )
                    cur_wy += base_line_px

    def _draw_background_grid(self, p: dict, is_dark: bool) -> None:
        cw = self.canvas.winfo_width()
        ch = self.canvas.winfo_height()
        if cw <= 20 or ch <= 20:
            return
        grid_col = "#121A2B" if is_dark else "#E2E8F0"
        step = max(28.0, 48.0 * self.zoom)
        ox = self.pan_x % step
        oy = self.pan_y % step
        x = ox
        while x < cw:
            self.canvas.create_line(x, 0, x, ch, fill=grid_col, width=1, tags=("grid",))
            x += step
        y = oy
        while y < ch:
            self.canvas.create_line(0, y, cw, y, fill=grid_col, width=1, tags=("grid",))
            y += step

    # ------------------------------------------------------------------
    # Hit-Testing & Interazione Mouse (Pan, Click Istruzione, Doppio Click, Menu)
    # ------------------------------------------------------------------
    def _hit_test(self, sx: float, sy: float) -> tuple[CfgBlock | None, CfgInsnLine | None]:
        if self.current_cfg is None:
            return None, None
        wx, wy = self._s2w(sx, sy)
        for x0, y0, x1, y1, bid, al in self._insn_hitboxes:
            if x0 <= wx <= x1 and y0 <= wy <= y1:
                return self.current_cfg.blocks.get(bid), al
        for blk in self.current_cfg.blocks.values():
            if blk.x <= wx <= (blk.x + blk.width) and blk.y <= wy <= (blk.y + blk.height):
                first_insn = blk.asm_lines[0] if blk.asm_lines else None
                return blk, first_insn
        return None, None

    def _hit_test_edge_badge(self, sx: float, sy: float) -> int | None:
        wx, wy = self._s2w(sx, sy)
        tol = 22.0 / max(0.4, self.zoom)
        for ex, ey, dst_bid in self._edge_targets:
            if abs(wx - ex) <= tol and abs(wy - ey) <= tol:
                return dst_bid
        return None

    def _on_left_press(self, e) -> None:
        self.canvas.focus_set()
        self._drag_start = (e.x, e.y)
        self._drag_moved = False

    def _on_mid_press(self, e) -> None:
        self.canvas.focus_set()
        self._drag_start = (e.x, e.y)
        self._drag_moved = False

    def _on_drag_motion(self, e) -> None:
        if self._drag_start is None:
            return
        dx = e.x - self._drag_start[0]
        dy = e.y - self._drag_start[1]
        if not self._drag_moved and (abs(dx) + abs(dy) < 4):
            return
        self._drag_moved = True
        self._drag_start = (e.x, e.y)
        self.pan_x += dx
        self.pan_y += dy
        self.canvas.move("world", dx, dy)

    def _on_mid_release(self, _e) -> None:
        if self._drag_moved:
            self.redraw()
        self._drag_start = None
        self._drag_moved = False

    def _on_left_release(self, e) -> None:
        was_drag = self._drag_moved
        self._drag_start = None
        self._drag_moved = False
        if was_drag:
            self.redraw()
            return

        # Click su un badge VERO / FALSO / LOOP -> centra il blocco di destinazione
        dst_bid = self._hit_test_edge_badge(e.x, e.y)
        if dst_bid is not None and self.current_cfg and dst_bid in self.current_cfg.blocks:
            self.selected_block_addr = dst_bid
            self.center_on_block(self.current_cfg.blocks[dst_bid])
            return

        blk, insn = self._hit_test(e.x, e.y)
        if blk is None:
            return
        self.selected_block_addr = blk.start_addr
        if insn is not None:
            self.selected_insn_addr = insn.static_addr
            if self.on_select_insn:
                self.on_select_insn(insn.static_addr)
        self.redraw()

    def _on_double_click(self, e) -> str:
        if self.current_cfg is None:
            return "break"
        blk, insn = self._hit_test(e.x, e.y)
        if blk is None:
            return "break"

        if insn is not None and insn.target_addr is not None:
            # 1) Doppio click su salto interno alla funzione -> scorre al Basic Block target
            tgt_blk = self.current_cfg.find_block_for_addr(insn.target_addr)
            if tgt_blk is not None and insn.branch_kind in ("cond", "uncond"):
                self.selected_block_addr = tgt_blk.start_addr
                self.selected_insn_addr = tgt_blk.start_addr
                self.center_on_block(tgt_blk)
                return "break"
            # 2) Doppio click su CALL (o tail-jump esterno) -> apre il CFG della funzione chiamata!
            if self.on_navigate_func:
                self.on_navigate_func(insn.target_addr, push_history=True)
                return "break"

        # 3) Doppio click su istruzione ordinaria -> sincronizza e mostra nel Disassembly Listing
        target_addr = insn.static_addr if insn is not None else blk.start_addr
        if self.on_jump_to_listing:
            self.on_jump_to_listing(target_addr)
        return "break"

    def _on_right_click(self, e) -> str:
        self.canvas.focus_set()
        blk, insn = self._hit_test(e.x, e.y)
        if blk is None:
            return "break"
        self.selected_block_addr = blk.start_addr
        target_addr = insn.static_addr if insn is not None else blk.start_addr
        self.selected_insn_addr = target_addr
        if self.on_right_click_insn:
            self.on_right_click_insn(target_addr, e)
        self.redraw()
        return "break"

    def _on_wheel_zoom(self, e, factor: float) -> str:
        self.zoom_by(factor, pivot_x=float(e.x), pivot_y=float(e.y))
        return "break"
