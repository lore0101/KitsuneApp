from __future__ import annotations

import tkinter as tk
from dataclasses import dataclass
from tkinter import ttk

from ui.theme import get_mono_font_family, get_palette, highlight_asm_line


@dataclass(slots=True)
class DisasmRow:
    kind: str  # "blank" | "func_header" | "label" | "instruction"
    body_text: str
    static_addr: int | None = None
    display_addr: int | None = None
    func_addr: int | None = None
    orig_func_name: str = ""
    item_dict: dict | None = None
    patch_state: str = ""  # "" | "on" | "off"
    tooltip: str = ""


@dataclass(slots=True)
class JumpArc:
    src_row: int
    dst_row: int
    kind: str       # "cond" | "uncond"
    is_loop: bool   # True se salto all'indietro (dst_row < src_row)
    lane: int = 0


def compute_jump_arcs(
    rows: list[DisasmRow],
    static_addr_to_row: dict[int, int],
    display_addr_to_row: dict[int, int],
    max_lanes: int = 6,
    max_span_rows: int = 600,
) -> list[JumpArc]:
    """
    Estrae gli archi di salto intra-funzione (if/else e loop) e assegna corsie
    verticali non sovrapposte (i salti più corti occupano le corsie più interne).
    """
    by_func: dict[int | str, list[JumpArc]] = {}
    for idx, r in enumerate(rows):
        if r.kind != "instruction" or not r.item_dict:
            continue
        bkind = r.item_dict.get("branch_kind", "seq")
        if bkind not in ("cond", "uncond"):
            continue
        tgt_raw = r.item_dict.get("target_addr")
        if not tgt_raw:
            continue
        try:
            tgt_int = int(tgt_raw, 16) if isinstance(tgt_raw, str) else int(tgt_raw)
        except (ValueError, TypeError):
            continue

        dst_idx = display_addr_to_row.get(tgt_int)
        if dst_idx is None:
            dst_idx = static_addr_to_row.get(tgt_int)
        if dst_idx is None or dst_idx == idx:
            continue

        dst_r = rows[dst_idx]
        if r.func_addr is not None or dst_r.func_addr is not None:
            if r.func_addr != dst_r.func_addr:
                continue
            fkey: int | str = r.func_addr if r.func_addr is not None else "global"
        else:
            if r.orig_func_name and dst_r.orig_func_name and r.orig_func_name != dst_r.orig_func_name:
                continue
            fkey = r.orig_func_name or "global"

        span = abs(dst_idx - idx)
        if span > max_span_rows:
            continue

        arc = JumpArc(
            src_row=idx,
            dst_row=dst_idx,
            kind=bkind,
            is_loop=(dst_idx < idx),
        )
        by_func.setdefault(fkey, []).append(arc)

    all_arcs: list[JumpArc] = []
    for f_arcs in by_func.values():
        f_arcs.sort(key=lambda a: (abs(a.dst_row - a.src_row), min(a.src_row, a.dst_row)))
        lane_intervals: list[list[tuple[int, int]]] = [[] for _ in range(max_lanes)]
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


class VirtualDisasmView(ttk.Frame):
    """
    Vista Disassembly virtualizzata a finestra scorrevole (Sliding Window) per Tkinter.
    Mantiene l'intero binario indicizzato in RAM (anche 200k+ righe) ma renderizza nel
    widget tk.Text solo una finestra di WINDOW_SIZE righe sincronizzata con una Scrollbar
    globale, garantendo scroll, highlighting e salti in < 12 ms senza lag.
    """

    WINDOW_SIZE = 700
    EDGE_MARGIN = 130

    def __init__(
        self,
        parent: tk.Widget,
        font_size: int = 10,
        theme_name: str = "light",
        on_select_row=None,
        on_right_click_row=None,
        on_double_click_row=None,
        on_zoom=None,
    ) -> None:
        super().__init__(parent, style="Surface.TFrame")
        self.font_size = font_size
        self.theme_name = theme_name
        self.on_select_row = on_select_row
        self.on_right_click_row = on_right_click_row
        self.on_double_click_row = on_double_click_row
        self.on_zoom = on_zoom

        self.rows: list[DisasmRow] = []
        self.static_addr_to_row: dict[int, int] = {}
        self.display_addr_to_row: dict[int, int] = {}
        self.func_addr_to_row: dict[int, int] = {}

        self.win_start: int = 0
        self.win_end: int = 0
        self.selected_row_idx: int | None = None
        self.last_search_row: int = -1
        self.last_search_term: str = ""
        self.active_hex_ref: str | None = None
        self.nav_history: list[int] = []

        # Stato sincronizzato con GDB / ProjectDB (indirizzi statici e runtime)
        self.rip_static: int | None = None
        self.rip_runtime: int | None = None
        self.active_bp_static: set[int] = set()
        self.active_bp_runtime: set[int] = set()
        self.pending_bp_static: set[int] = set()

        # Frecce vettoriali dei salti a margine (loop / if-else)
        self.GUTTER_WIDTH = 60
        self.BUCKET_ROWS = 64
        self.jump_arcs: list[JumpArc] = []
        self._arc_buckets: dict[int, list[JumpArc]] = {}
        self._gutter_click_targets: list[tuple[float, float, int]] = []

        # Costruzione Gutter Frecce + tk.Text + Scrollbar verticale/orizzontale
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)

        self.arrow_canvas = tk.Canvas(
            self,
            width=self.GUTTER_WIDTH,
            highlightthickness=0,
            bd=0,
            cursor="hand2",
        )
        self.text = tk.Text(
            self,
            wrap="none",
            font=(get_mono_font_family(), self.font_size),
            bd=1,
            relief="solid",
            state="disabled",
            cursor="hand2",
            exportselection=True,
            undo=False,
        )
        self.vscroll = ttk.Scrollbar(self, orient="vertical", command=self._on_vscroll_command)
        self.hscroll = ttk.Scrollbar(self, orient="horizontal", command=self.text.xview)
        self.text.configure(xscrollcommand=self.hscroll.set, yscrollcommand=self._on_text_yscroll)

        self.arrow_canvas.grid(row=0, column=0, sticky="ns")
        self.text.grid(row=0, column=1, sticky="nsew")
        self.vscroll.grid(row=0, column=2, sticky="ns")
        self.hscroll.grid(row=1, column=0, columnspan=2, sticky="ew")

        # Tooltip flottante
        self._tip_win: tk.Toplevel | None = None
        self._tip_after_id: str | None = None
        self._tip_row_idx: int | None = None
        self._updating_scroll = False

        self._bind_events()

    def _bind_events(self) -> None:
        self.text.bind("<Button-1>", self._handle_left_click)
        self.text.bind("<Double-Button-1>", self._handle_double_click)
        self.text.bind("<Button-3>", self._handle_right_click)

        # Mouse wheel Linux (Button-4 / Button-5) + cross-platform MouseWheel
        self.text.bind("<Button-4>", self._handle_wheel_up)
        self.text.bind("<Button-5>", self._handle_wheel_down)
        self.text.bind("<MouseWheel>", self._handle_mousewheel)
        self.text.bind("<Control-Button-4>", lambda _e: self._trigger_zoom(1))
        self.text.bind("<Control-Button-5>", lambda _e: self._trigger_zoom(-1))

        # Navigazione tastiera sulla finestra virtuale
        self.text.bind("<Prior>", lambda _e: self._scroll_lines(-self._visible_line_count() + 2))
        self.text.bind("<Next>", lambda _e: self._scroll_lines(self._visible_line_count() - 2))
        self.text.bind("<Home>", lambda _e: self._jump_to_row_index(0, select=False))
        self.text.bind("<End>", lambda _e: self._jump_to_row_index(max(0, len(self.rows) - 1), select=False))
        self.text.bind("<Up>", lambda _e: self._move_selection(-1))
        self.text.bind("<Down>", lambda _e: self._move_selection(1))
        self.text.bind("<BackSpace>", lambda _e: self.navigate_back())
        self.text.bind("<Alt-Left>", lambda _e: self.navigate_back())

        # Tooltip hover
        self.text.bind("<Motion>", self._handle_motion)
        self.text.bind("<Leave>", lambda _e: self._hide_tooltip())

        # Interazione e ridisegno fluido sul Gutter delle frecce
        self.arrow_canvas.bind("<Button-1>", self._handle_gutter_click)
        self.arrow_canvas.bind("<Button-4>", self._handle_wheel_up)
        self.arrow_canvas.bind("<Button-5>", self._handle_wheel_down)
        self.arrow_canvas.bind("<MouseWheel>", self._handle_mousewheel)
        self.text.bind("<Configure>", lambda _e: self.after_idle(self._redraw_jump_arrows))

    def _trigger_zoom(self, delta: int) -> str:
        if self.on_zoom:
            self.on_zoom(delta)
        return "break"

    def _visible_line_count(self) -> int:
        try:
            top_idx = int(self.text.index("@0,0").split(".")[0])
            bot_idx = int(self.text.index(f"@0,{max(1, self.text.winfo_height() - 4)}").split(".")[0])
            return max(8, bot_idx - top_idx + 1)
        except Exception:
            return 28

    def _current_top_global_row(self) -> int:
        if not self.rows:
            return 0
        try:
            local_top = int(self.text.index("@0,0").split(".")[0])
            return min(len(self.rows) - 1, max(0, self.win_start + local_top - 1))
        except Exception:
            return self.win_start

    # ------------------------------------------------------------------
    # Popolamento dataset completo e rendering finestra virtuale
    # ------------------------------------------------------------------
    def set_rows(self, rows: list[DisasmRow], preserve_position: bool = False) -> None:
        prev_static_addr: int | None = None
        prev_top_row = self._current_top_global_row()
        if preserve_position and self.selected_row_idx is not None and 0 <= self.selected_row_idx < len(self.rows):
            prev_static_addr = self.rows[self.selected_row_idx].static_addr

        self.rows = rows
        self.static_addr_to_row.clear()
        self.display_addr_to_row.clear()
        self.func_addr_to_row.clear()

        for idx, r in enumerate(rows):
            if r.kind == "func_header" and r.func_addr is not None:
                self.func_addr_to_row.setdefault(r.func_addr, idx)
            elif r.kind == "instruction":
                if r.static_addr is not None:
                    self.static_addr_to_row.setdefault(r.static_addr, idx)
                if r.display_addr is not None:
                    self.display_addr_to_row.setdefault(r.display_addr, idx)

        if not rows:
            self.win_start = 0
            self.win_end = 0
            self.selected_row_idx = None
            self.jump_arcs.clear()
            self._arc_buckets.clear()
            self.text.config(state="normal")
            self.text.delete("1.0", "end")
            self.text.config(state="disabled")
            self.vscroll.set(0.0, 1.0)
            self._redraw_jump_arrows()
            return

        self._rebuild_jump_arcs()

        if preserve_position:
            if prev_static_addr is not None and prev_static_addr in self.static_addr_to_row:
                self.selected_row_idx = self.static_addr_to_row[prev_static_addr]
            elif self.selected_row_idx is not None:
                self.selected_row_idx = min(self.selected_row_idx, len(rows) - 1)
            target_top = min(prev_top_row, max(0, len(rows) - 1))
            new_start = max(0, min(target_top - self.WINDOW_SIZE // 3, max(0, len(rows) - self.WINDOW_SIZE)))
            self._render_window(new_start, preserve_top_global=target_top)
        else:
            self.selected_row_idx = None
            self.last_search_row = -1
            self.nav_history.clear()
            self._render_window(0, preserve_top_global=0)

    def update_execution_markers(
        self,
        rip_static: int | None,
        rip_runtime: int | None,
        active_bp_static: set[int],
        active_bp_runtime: set[int],
        pending_bp_static: set[int],
    ) -> None:
        self.rip_static = rip_static
        self.rip_runtime = rip_runtime
        self.active_bp_static = set(active_bp_static)
        self.active_bp_runtime = set(active_bp_runtime)
        self.pending_bp_static = set(pending_bp_static)
        if self.rows:
            self.refresh_viewport()

    def refresh_viewport(self) -> None:
        if not self.rows:
            return
        top_g = self._current_top_global_row()
        self._render_window(self.win_start, preserve_top_global=top_g)

    def _format_rendered_line(self, row: DisasmRow) -> tuple[str, bool, bool, bool]:
        """Ritorna (line_str, is_rip, is_active_bp, is_pending_bp)."""
        if row.kind != "instruction":
            return row.body_text, False, False, False

        is_rip = (
            (self.rip_static is not None and row.static_addr == self.rip_static)
            or (self.rip_runtime is not None and row.display_addr == self.rip_runtime)
        )
        is_act_bp = (
            (row.static_addr is not None and row.static_addr in self.active_bp_static)
            or (row.display_addr is not None and row.display_addr in self.active_bp_runtime)
        )
        is_pend_bp = (not is_act_bp) and (
            row.static_addr is not None and row.static_addr in self.pending_bp_static
        )

        if is_rip and (is_act_bp or is_pend_bp):
            prefix = "▸●"
        elif is_rip:
            prefix = "▸ "
        elif is_act_bp:
            prefix = "● "
        elif is_pend_bp:
            prefix = "○ "
        else:
            prefix = "  "

        return f"{prefix}{row.body_text}", is_rip, is_act_bp, is_pend_bp

    def _render_window(self, new_win_start: int, preserve_top_global: int | None = None) -> None:
        total = len(self.rows)
        if total == 0:
            return

        max_start = max(0, total - self.WINDOW_SIZE)
        self.win_start = max(0, min(new_win_start, max_start))
        self.win_end = min(total, self.win_start + self.WINDOW_SIZE)

        rendered_lines: list[str] = []
        row_flags: list[tuple[DisasmRow, str, bool, bool, bool]] = []
        for g_idx in range(self.win_start, self.win_end):
            row = self.rows[g_idx]
            txt, is_rip, is_act_bp, is_pend_bp = self._format_rendered_line(row)
            rendered_lines.append(txt)
            row_flags.append((row, txt, is_rip, is_act_bp, is_pend_bp))

        self._updating_scroll = True
        try:
            x_frac = self.text.xview()[0]
            self.text.config(state="normal")
            self.text.delete("1.0", "end")
            self.text.insert("1.0", "\n".join(rendered_lines))

            empty_set: set[str] = set()
            for local_ln, (row, txt, is_rip, is_act_bp, is_pend_bp) in enumerate(row_flags, start=1):
                if row.patch_state == "on":
                    self.text.tag_add("patched_line", f"{local_ln}.0", f"{local_ln}.end")
                if is_pend_bp:
                    self.text.tag_add("bp_pending", f"{local_ln}.0", f"{local_ln}.end")
                if is_act_bp:
                    self.text.tag_add("bp_line", f"{local_ln}.0", f"{local_ln}.end")
                if is_rip:
                    self.text.tag_add("current_pc", f"{local_ln}.0", f"{local_ln}.end")
                highlight_asm_line(self.text, local_ln, txt, empty_set, None)

            if self.selected_row_idx is not None and self.win_start <= self.selected_row_idx < self.win_end:
                sel_ln = self.selected_row_idx - self.win_start + 1
                self.text.tag_add("selected_inspect", f"{sel_ln}.0", f"{sel_ln}.end")

            if self.active_hex_ref:
                self._apply_hex_ref_in_window(self.active_hex_ref)

            if preserve_top_global is not None:
                local_top = max(1, min(self.win_end - self.win_start, preserve_top_global - self.win_start + 1))
                self.text.yview(f"{local_top}.0")
            self.text.xview_moveto(x_frac)
            self.text.config(state="disabled")
        finally:
            self._updating_scroll = False

        self._sync_global_scrollbar()
        self.after_idle(self._redraw_jump_arrows)

    # ------------------------------------------------------------------
    # Frecce Vettoriali dei Salti a Margine (Loop & If/Else)
    # ------------------------------------------------------------------
    def _rebuild_jump_arcs(self) -> None:
        self.jump_arcs = compute_jump_arcs(
            self.rows,
            self.static_addr_to_row,
            self.display_addr_to_row,
            max_lanes=6,
        )
        self._arc_buckets.clear()
        b_sz = self.BUCKET_ROWS
        for arc in self.jump_arcs:
            b_lo = min(arc.src_row, arc.dst_row) // b_sz
            b_hi = max(arc.src_row, arc.dst_row) // b_sz
            for b in range(b_lo, b_hi + 1):
                self._arc_buckets.setdefault(b, []).append(arc)

    def _redraw_jump_arrows(self) -> None:
        c = self.arrow_canvas
        p = get_palette(self.theme_name)
        bg_gutter = p["bg_header"]
        c.configure(bg=bg_gutter)
        c.delete("all")
        self._gutter_click_targets.clear()

        h = max(1, c.winfo_height() or self.text.winfo_height())
        w = self.GUTTER_WIDTH
        c.create_line(w - 1, 0, w - 1, h, fill=p["border"], width=1)

        if not self.rows or not self.jump_arcs:
            return

        try:
            top_local = int(self.text.index("@0,0").split(".")[0])
            bot_local = int(self.text.index(f"@0,{max(1, h - 2)}").split(".")[0])
        except Exception:
            return

        vis_top = max(0, self.win_start + top_local - 1)
        vis_bot = min(len(self.rows) - 1, self.win_start + bot_local)
        if vis_bot < vis_top:
            return

        # Raccogli in O(1) solo gli archi che attraversano la viewport visibile
        b_lo = vis_top // self.BUCKET_ROWS
        b_hi = vis_bot // self.BUCKET_ROWS
        seen_ids: set[int] = set()
        vis_arcs: list[JumpArc] = []
        for b in range(b_lo, b_hi + 1):
            for arc in self._arc_buckets.get(b, ()):
                aid = id(arc)
                if aid in seen_ids:
                    continue
                seen_ids.add(aid)
                lo = min(arc.src_row, arc.dst_row)
                hi = max(arc.src_row, arc.dst_row)
                if hi >= vis_top and lo <= vis_bot:
                    vis_arcs.append(arc)

        if not vis_arcs:
            return

        is_dark = self.theme_name == "dark"
        col_loop = "#FB923C" if is_dark else "#EA580C"      # Arancio Kitsune: Loop all'indietro
        col_cond = "#22C55E" if is_dark else "#16A34A"      # Verde Smeraldo: Salto condizionale if/else
        col_jmp = "#38BDF8" if is_dark else "#2563EB"       # Blu Cyber: JMP incondizionato
        col_dim_loop = "#9A3412" if is_dark else "#FDBA74"
        col_dim_cond = "#15803D" if is_dark else "#86EFAC"
        col_dim_jmp = "#1D4ED8" if is_dark else "#93C5FD"

        rip_row = None
        if self.rip_runtime is not None and self.rip_runtime in self.display_addr_to_row:
            rip_row = self.display_addr_to_row[self.rip_runtime]
        elif self.rip_static is not None and self.rip_static in self.static_addr_to_row:
            rip_row = self.static_addr_to_row[self.rip_static]

        focus_rows = {r for r in (self.selected_row_idx, rip_row) if r is not None}
        has_active_arc = any(
            (a.src_row in focus_rows or a.dst_row in focus_rows) for a in vis_arcs
        )

        # Disegna prima gli archi secondari e per ultimi quelli evidenziati (in primo piano)
        vis_arcs.sort(
            key=lambda a: (
                1 if (a.src_row in focus_rows or a.dst_row in focus_rows) else 0,
                -a.lane,
            )
        )

        def _row_y(g_row: int) -> tuple[float | None, bool]:
            if g_row < vis_top:
                return -6.0, False
            if g_row > vis_bot:
                return float(h + 6), False
            if not (self.win_start <= g_row < self.win_end):
                return None, False
            local_ln = g_row - self.win_start + 1
            info = self.text.dlineinfo(f"{local_ln}.0")
            if not info:
                return (-6.0 if g_row <= vis_top else float(h + 6)), False
            return float(info[1] + info[3] * 0.5), True

        right_x = float(w - 5)
        for arc in vis_arcs:
            sy, src_on = _row_y(arc.src_row)
            dy, dst_on = _row_y(arc.dst_row)
            if sy is None or dy is None:
                continue

            is_active = (arc.src_row in focus_rows) or (arc.dst_row in focus_rows)
            if arc.is_loop:
                color = col_loop if (is_active or not has_active_arc) else col_dim_loop
            elif arc.kind == "cond":
                color = col_cond if (is_active or not has_active_arc) else col_dim_cond
            else:
                color = col_jmp if (is_active or not has_active_arc) else col_dim_jmp

            line_w = 2.4 if is_active else 1.3
            dash_pat = (3, 2) if (arc.kind == "cond" and not arc.is_loop and not is_active) else ()
            lane_x = max(5.0, right_x - 9.0 - arc.lane * 8.0)

            sy_adj = sy - 2.0 if (src_on and dst_on and abs(sy - dy) > 6) else sy
            dy_adj = dy + 2.0 if (src_on and dst_on and abs(sy - dy) > 6) else dy

            pts = [right_x - 2.0, sy_adj, lane_x, sy_adj, lane_x, dy_adj, right_x, dy_adj]
            c.create_line(
                *pts,
                fill=color,
                width=line_w,
                dash=dash_pat,
                arrow=tk.LAST if dst_on else tk.NONE,
                arrowshape=(6, 7, 3),
                joinstyle=tk.MITER,
            )
            if src_on:
                r_dot = 2.5 if is_active else 1.8
                c.create_oval(
                    right_x - 3.0 - r_dot,
                    sy_adj - r_dot,
                    right_x - 3.0 + r_dot,
                    sy_adj + r_dot,
                    fill=color,
                    outline="",
                )
                self._gutter_click_targets.append((sy_adj, lane_x, arc.dst_row))
            if dst_on:
                self._gutter_click_targets.append((dy_adj, lane_x, arc.src_row))

    def _handle_gutter_click(self, e) -> str:
        """Cliccando sull'estremità di una freccia salta all'altro capo del salto."""
        if not self._gutter_click_targets:
            return "break"
        best_target = None
        best_dist = 18.0
        for ty, _lx, target_row in self._gutter_click_targets:
            d = abs(e.y - ty)
            if d < best_dist:
                best_dist = d
                best_target = target_row
        if best_target is not None:
            self._jump_to_row_index(best_target, select=True, push_history=True)
        return "break"

    # ------------------------------------------------------------------
    # Gestione Scrollbar Globale e Scorrimento Fluido
    # ------------------------------------------------------------------
    def _sync_global_scrollbar(self) -> None:
        total = len(self.rows)
        if total <= 0:
            self.vscroll.set(0.0, 1.0)
            return
        win_len = max(1, self.win_end - self.win_start)
        f0, f1 = self.text.yview()
        g_top = self.win_start + f0 * win_len
        g_bot = self.win_start + f1 * win_len
        self.vscroll.set(max(0.0, g_top / total), min(1.0, g_bot / total))

    def _on_text_yscroll(self, first: str, last: str) -> None:
        if self._updating_scroll or not self.rows:
            return
        total = len(self.rows)
        win_len = max(1, self.win_end - self.win_start)
        f0 = float(first)
        f1 = float(last)
        vis_top_local = int(f0 * win_len)
        vis_bot_local = int(f1 * win_len)

        # Shift automatico della finestra se ci si avvicina ai bordi durante drag/selezione
        if vis_top_local < self.EDGE_MARGIN and self.win_start > 0:
            top_g = self._current_top_global_row()
            new_s = max(0, top_g - self.WINDOW_SIZE // 2)
            if new_s != self.win_start:
                self.after_idle(lambda s=new_s, g=top_g: self._render_window(s, preserve_top_global=g))
        elif vis_bot_local > (win_len - self.EDGE_MARGIN) and self.win_end < total:
            top_g = self._current_top_global_row()
            new_s = min(max(0, total - self.WINDOW_SIZE), top_g - self.WINDOW_SIZE // 3)
            if new_s != self.win_start:
                self.after_idle(lambda s=new_s, g=top_g: self._render_window(s, preserve_top_global=g))

        self._sync_global_scrollbar()
        self._redraw_jump_arrows()

    def _on_vscroll_command(self, *args) -> None:
        if not self.rows:
            return
        total = len(self.rows)
        cmd = args[0]
        if cmd == "moveto":
            frac = max(0.0, min(1.0, float(args[1])))
            vis = self._visible_line_count()
            target_top = int(round(frac * max(0, total - vis)))
            self._scroll_to_global_top(target_top)
        elif cmd == "scroll":
            amt = int(args[1])
            unit = args[2]
            step = amt * (self._visible_line_count() - 2) if unit == "pages" else amt * 3
            self._scroll_lines(step)

    def _scroll_to_global_top(self, target_top: int) -> None:
        total = len(self.rows)
        if total == 0:
            return
        vis = self._visible_line_count()
        target_top = max(0, min(target_top, max(0, total - vis)))

        need_shift = (
            target_top < self.win_start + self.EDGE_MARGIN // 2
            and self.win_start > 0
        ) or (
            target_top + vis > self.win_end - self.EDGE_MARGIN // 2
            and self.win_end < total
        ) or not (self.win_start <= target_top < self.win_end)

        if need_shift:
            new_start = max(0, min(target_top - self.WINDOW_SIZE // 3, max(0, total - self.WINDOW_SIZE)))
            self._render_window(new_start, preserve_top_global=target_top)
        else:
            self._updating_scroll = True
            try:
                local_ln = max(1, target_top - self.win_start + 1)
                self.text.yview(f"{local_ln}.0")
            finally:
                self._updating_scroll = False
            self._sync_global_scrollbar()
            self._redraw_jump_arrows()

    def _scroll_lines(self, delta: int) -> str:
        if not self.rows:
            return "break"
        self._scroll_to_global_top(self._current_top_global_row() + delta)
        return "break"

    def _handle_wheel_up(self, e) -> str:
        if e.state & 0x4:  # Ctrl premuto
            return self._trigger_zoom(1)
        return self._scroll_lines(-4)

    def _handle_wheel_down(self, e) -> str:
        if e.state & 0x4:
            return self._trigger_zoom(-1)
        return self._scroll_lines(4)

    def _handle_mousewheel(self, e) -> str:
        delta = -4 if e.delta > 0 else 4
        return self._scroll_lines(delta)

    # ------------------------------------------------------------------
    # Selezione, Salti O(1), Cronologia e Ricerca Globale
    # ------------------------------------------------------------------
    def get_row_at_xy(self, x: int, y: int) -> tuple[int | None, DisasmRow | None]:
        if not self.rows:
            return None, None
        local_ln = int(self.text.index(f"@{x},{y}").split(".")[0])
        g_idx = self.win_start + local_ln - 1
        if 0 <= g_idx < len(self.rows):
            return g_idx, self.rows[g_idx]
        return None, None

    def get_selected_row(self) -> DisasmRow | None:
        if self.selected_row_idx is not None and 0 <= self.selected_row_idx < len(self.rows):
            return self.rows[self.selected_row_idx]
        return None

    def select_row_index(self, g_idx: int, scroll: bool = False, center: bool = False) -> DisasmRow | None:
        if not (0 <= g_idx < len(self.rows)):
            return None
        self.selected_row_idx = g_idx
        row = self.rows[g_idx]

        if scroll:
            vis = self._visible_line_count()
            if center:
                desired_top = max(0, g_idx - vis // 3)
                self._scroll_to_global_top(desired_top)
            else:
                cur_top = self._current_top_global_row()
                if g_idx < cur_top + 2:
                    self._scroll_to_global_top(max(0, g_idx - 2))
                elif g_idx >= cur_top + vis - 2:
                    self._scroll_to_global_top(max(0, g_idx - vis + 3))

        self.text.config(state="normal")
        self.text.tag_remove("selected_inspect", "1.0", "end")
        if self.win_start <= g_idx < self.win_end:
            local_ln = g_idx - self.win_start + 1
            self.text.tag_add("selected_inspect", f"{local_ln}.0", f"{local_ln}.end")
        self.text.config(state="disabled")
        self._redraw_jump_arrows()

        if self.on_select_row:
            self.on_select_row(row)
        return row

    def _jump_to_row_index(self, g_idx: int, select: bool = True, push_history: bool = False) -> DisasmRow | None:
        if not (0 <= g_idx < len(self.rows)):
            return None
        if push_history and self.selected_row_idx is not None and self.selected_row_idx != g_idx:
            self.nav_history.append(self.selected_row_idx)
            if len(self.nav_history) > 100:
                self.nav_history.pop(0)

        if select:
            return self.select_row_index(g_idx, scroll=True, center=True)
        self._scroll_to_global_top(g_idx)
        return self.rows[g_idx]

    def jump_to_address(
        self,
        addr: int | str,
        select: bool = True,
        push_history: bool = True,
    ) -> DisasmRow | None:
        if isinstance(addr, str):
            try:
                addr_int = int(addr.strip(), 16)
            except ValueError:
                return None
        else:
            addr_int = int(addr)

        g_idx = (
            self.display_addr_to_row.get(addr_int)
            if addr_int in self.display_addr_to_row
            else self.static_addr_to_row.get(addr_int)
        )
        if g_idx is None:
            g_idx = self.func_addr_to_row.get(addr_int)
        if g_idx is None:
            return None
        return self._jump_to_row_index(g_idx, select=select, push_history=push_history)

    def navigate_back(self) -> str:
        while self.nav_history:
            prev_idx = self.nav_history.pop()
            if 0 <= prev_idx < len(self.rows):
                self.select_row_index(prev_idx, scroll=True, center=True)
                break
        return "break"

    def _move_selection(self, step: int) -> str:
        if not self.rows:
            return "break"
        cur = self.selected_row_idx if self.selected_row_idx is not None else self._current_top_global_row()
        nxt = max(0, min(len(self.rows) - 1, cur + step))
        self.select_row_index(nxt, scroll=True, center=False)
        return "break"

    def search_next(self, term: str) -> DisasmRow | None:
        q = term.strip().lower()
        if not q or not self.rows:
            return None

        total = len(self.rows)
        if q != self.last_search_term:
            start_idx = self.selected_row_idx if self.selected_row_idx is not None else 0
            self.last_search_term = q
        else:
            start_idx = (self.last_search_row + 1) % total

        found_idx: int | None = None
        for offset in range(total):
            idx = (start_idx + offset) % total
            if q in self.rows[idx].body_text.lower():
                found_idx = idx
                break

        if found_idx is None:
            return None

        self.last_search_row = found_idx
        row = self.select_row_index(found_idx, scroll=True, center=True)

        # Evidenzia la sottostringa esatta nella riga visibile
        if self.win_start <= found_idx < self.win_end:
            local_ln = found_idx - self.win_start + 1
            self.text.config(state="normal")
            self.text.tag_remove("search_hit", "1.0", "end")
            pos = self.text.search(term, f"{local_ln}.0", stopindex=f"{local_ln}.end", nocase=True)
            if pos:
                self.text.tag_add("search_hit", pos, f"{pos}+{len(term)}c")
            self.text.config(state="disabled")
        return row

    def highlight_hex_reference(self, target_hex: str | None, jump_to_first: bool = False) -> None:
        self.active_hex_ref = hex(int(target_hex, 16)).lower() if target_hex else None
        if jump_to_first and self.active_hex_ref and self.rows:
            q = self.active_hex_ref
            for idx, r in enumerate(self.rows):
                if q in r.body_text.lower():
                    self.select_row_index(idx, scroll=True, center=True)
                    break

        if self.rows:
            self.text.config(state="normal")
            self.text.tag_remove("hex_ref_hit", "1.0", "end")
            if self.active_hex_ref:
                self._apply_hex_ref_in_window(self.active_hex_ref)
            self.text.config(state="disabled")

    def _apply_hex_ref_in_window(self, short_hex: str) -> None:
        idx = "1.0"
        while True:
            pos = self.text.search(short_hex, idx, stopindex="end", nocase=True)
            if not pos:
                break
            end_pos = f"{pos}+{len(short_hex)}c"
            self.text.tag_add("hex_ref_hit", pos, end_pos)
            idx = end_pos

    # ------------------------------------------------------------------
    # Mouse Handlers & Floating Tooltip
    # ------------------------------------------------------------------
    def _handle_left_click(self, e) -> None:
        self.text.focus_set()
        g_idx, row = self.get_row_at_xy(e.x, e.y)
        if g_idx is not None:
            self.select_row_index(g_idx, scroll=False)

    def _handle_double_click(self, e) -> str | None:
        g_idx, row = self.get_row_at_xy(e.x, e.y)
        if g_idx is None or row is None:
            return None
        if self.on_double_click_row:
            handled = self.on_double_click_row(row)
            if handled:
                return "break"
        return None

    def _handle_right_click(self, e) -> str:
        self.text.focus_set()
        g_idx, row = self.get_row_at_xy(e.x, e.y)
        if g_idx is not None and row is not None:
            self.select_row_index(g_idx, scroll=False)
            if self.on_right_click_row:
                self.on_right_click_row(row, e)
        return "break"

    def _handle_motion(self, e) -> None:
        g_idx, row = self.get_row_at_xy(e.x, e.y)
        tip_txt = row.tooltip if (row is not None and row.tooltip) else ""
        if not tip_txt:
            self._hide_tooltip()
            return
        if g_idx == self._tip_row_idx and self._tip_win is not None:
            return
        self._hide_tooltip()
        self._tip_row_idx = g_idx
        rx, ry = e.x_root + 14, e.y_root + 16
        self._tip_after_id = self.after(280, lambda t=tip_txt, x=rx, y=ry: self._show_tooltip(t, x, y))

    def _show_tooltip(self, text: str, x_root: int, y_root: int) -> None:
        self._tip_after_id = None
        p = get_palette(self.theme_name)
        tw = tk.Toplevel(self)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{x_root}+{y_root}")
        lbl = tk.Label(
            tw,
            text=text,
            justify="left",
            font=(get_mono_font_family(), max(8, self.font_size - 1)),
            bg=p["bg_header"],
            fg=p["text_main"],
            bd=1,
            relief="solid",
            padx=8,
            pady=5,
        )
        lbl.pack()
        self._tip_win = tw

    def _hide_tooltip(self) -> None:
        if self._tip_after_id is not None:
            try:
                self.after_cancel(self._tip_after_id)
            except Exception:
                pass
            self._tip_after_id = None
        self._tip_row_idx = None
        if self._tip_win is not None:
            try:
                self._tip_win.destroy()
            except Exception:
                pass
            self._tip_win = None
