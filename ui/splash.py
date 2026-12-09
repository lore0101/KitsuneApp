import shutil
import tkinter as tk

from ghidra_backend import GhidraDecompiler
from ui.theme import draw_kitsune_emblem, get_palette


class KitsuneSplash(tk.Toplevel):
    """Schermata di avvio iconica Kitsune Dark Tech con emblema geometrico centrato e diagnostica strumenti."""

    WIDTH = 760
    HEIGHT = 470

    def __init__(self, root: tk.Tk, theme_name: str, ghidra_cfg_path: str | None, on_finish):
        super().__init__(root)
        self.root = root
        self.on_finish = on_finish
        self.theme_name = theme_name or "dark"
        self._closed = False
        self._after_ids: list[str] = []

        p = get_palette(self.theme_name)
        self.p = p

        self.overrideredirect(True)
        self.attributes("-topmost", True)
        self.configure(bg=p["border_strong"])

        self.update_idletasks()
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        x = max(0, (sw - self.WIDTH) // 2)
        y = max(0, (sh - self.HEIGHT) // 2)
        self.geometry(f"{self.WIDTH}x{self.HEIGHT}+{x}+{y}")

        card = tk.Frame(self, bg=p["bg_app"])
        card.pack(fill="both", expand=True, padx=1, pady=1)

        # Striscia superiore bicolore iconica (Blu Statico + Arancione Dinamico)
        top_accent = tk.Canvas(card, height=4, bg=p["bg_app"], highlightthickness=0)
        top_accent.pack(fill="x")
        top_accent.create_rectangle(0, 0, self.WIDTH // 2, 4, fill=p["accent"], outline="")
        top_accent.create_rectangle(self.WIDTH // 2, 0, self.WIDTH, 4, fill=p["orange"], outline="")

        # Emblema Kitsune perfettamente centrato (90, 74)
        self.logo_canvas = tk.Canvas(
            card,
            width=180,
            height=148,
            bg=p["bg_app"],
            highlightthickness=0,
        )
        self.logo_canvas.pack(pady=(26, 4))
        draw_kitsune_emblem(self.logo_canvas, 90, 76, scale=1.35, theme_name=self.theme_name, bg_color=p["bg_app"])

        # Wordmark + Tagline chiara
        tk.Label(
            card,
            text="KITSUNE",
            font=("Sans", 26, "bold"),
            bg=p["bg_app"],
            fg=p["text_main"],
        ).pack()

        sub_row = tk.Frame(card, bg=p["bg_app"])
        sub_row.pack(pady=(2, 18))
        tk.Label(sub_row, text="STATIC ELF ANALYSIS", font=("Sans", 8, "bold"), bg=p["bg_app"], fg=p["accent_fg"]).pack(side="left")
        tk.Label(sub_row, text="  ✦  ", font=("Sans", 8), bg=p["bg_app"], fg=p["text_muted"]).pack(side="left")
        tk.Label(sub_row, text="DYNAMIC GDB WORKBENCH", font=("Sans", 8, "bold"), bg=p["bg_app"], fg=p["orange_fg"]).pack(side="left")

        # Card diagnostica dei 3 motori (comprensibile a colpo d'occhio)
        pills_row = tk.Frame(card, bg=p["bg_app"])
        pills_row.pack(pady=(0, 20))
        self.tool_badges: dict[str, tk.Label] = {}
        for key, title in (
            ("binutils", "○ Binutils ELF"),
            ("gdb", "○ GDB Debugger"),
            ("ghidra", "○ Ghidra C (Opz.)"),
        ):
            lbl = tk.Label(
                pills_row,
                text=title,
                font=("Monospace", 9, "bold"),
                bg=p["bg_surface"],
                fg=p["text_muted"],
                padx=14,
                pady=6,
                 highlightthickness=1,
                highlightbackground=p["border"],
            )
            lbl.pack(side="left", padx=6)
            self.tool_badges[key] = lbl

        # Barra di avanzamento sottile bicolore
        self.bar_width = 480
        self.bar_canvas = tk.Canvas(
            card,
            width=self.bar_width,
            height=6,
            bg=p["bg_surface"],
            highlightthickness=0,
        )
        self.bar_canvas.pack()
        self.bar_fill_left = self.bar_canvas.create_rectangle(0, 0, 0, 6, fill=p["accent"], outline="")
        self.bar_fill_right = self.bar_canvas.create_rectangle(0, 0, 0, 6, fill=p["orange"], outline="")

        self.status_var = tk.StringVar(value="Verifica ambiente Linux x86-64...")
        tk.Label(
            card,
            textvariable=self.status_var,
            font=("Monospace", 8),
            bg=p["bg_app"],
            fg=p["text_muted"],
        ).pack(pady=(10, 4))

        tk.Label(
            card,
            text="Premi Invio, Esc o clicca per entrare subito",
            font=("Sans", 8),
            bg=p["bg_app"],
            fg=p["text_muted"],
        ).pack(side="bottom", pady=(0, 14))

        for widget in (self, card, self.logo_canvas, self.bar_canvas):
            widget.bind("<Button-1>", lambda _e: self._finish())
        self.bind("<Escape>", lambda _e: self._finish())
        self.bind("<Return>", lambda _e: self._finish())

        self._steps = [
            (34, self._step_binutils),
            (68, self._step_gdb),
            (100, lambda: self._step_ghidra(ghidra_cfg_path)),
        ]
        self._run_step(0)

    def _set_badge(self, key: str, text: str, ok: bool, optional: bool = False) -> None:
        lbl = self.tool_badges.get(key)
        if not lbl:
            return
        if ok:
            lbl.config(text=f"● {text}", fg=self.p["success_fg"], highlightbackground=self.p["success_bg"])
        elif optional:
            lbl.config(text=f"◌ {text}", fg=self.p["text_muted"], highlightbackground=self.p["border"])
        else:
            lbl.config(text=f"▲ {text}", fg=self.p["orange_fg"], highlightbackground=self.p["orange"])

    def _step_binutils(self) -> str:
        ok = shutil.which("readelf") is not None and shutil.which("objdump") is not None
        self._set_badge("binutils", "Binutils ELF", ok)
        return "Motore Statico ELF (readelf + objdump) pronto" if ok else "Attenzione: installa binutils"

    def _step_gdb(self) -> str:
        ok = shutil.which("gdb") is not None
        self._set_badge("gdb", "GDB Live", ok)
        return "Debugger Dinamico GDB rilevato" if ok else "Attenzione: GDB non trovato nel PATH"

    def _step_ghidra(self, cfg_path: str | None) -> str:
        found = bool(cfg_path or GhidraDecompiler.find_analyze_headless())
        self._set_badge("ghidra", "Ghidra C" if found else "Ghidra (Opz.)", found, optional=True)
        return "Avvio Workbench Kitsune..."

    def _run_step(self, idx: int):
        if self._closed:
            return
        if idx >= len(self._steps):
            aid = self.after(260, self._finish)
            self._after_ids.append(aid)
            return

        pct, fn = self._steps[idx]
        self.status_var.set(fn())
        px = int(self.bar_width * pct / 100)
        mid = self.bar_width // 2
        self.bar_canvas.coords(self.bar_fill_left, 0, 0, min(px, mid), 6)
        if px > mid:
            self.bar_canvas.coords(self.bar_fill_right, mid, 0, px, 6)
        self.update_idletasks()

        aid = self.after(280, lambda: self._run_step(idx + 1))
        self._after_ids.append(aid)

    def _finish(self):
        if self._closed:
            return
        self._closed = True
        for aid in self._after_ids:
            try:
                self.after_cancel(aid)
            except Exception:
                pass
        try:
            self.destroy()
        except Exception:
            pass
        self.on_finish()
