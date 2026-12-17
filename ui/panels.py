import re
import tkinter as tk
from tkinter import messagebox, ttk

from ui.theme import get_palette

FLAG_SPECS = [
    ("ZF", 0x0040, "Zero Flag (Salto je/jz)"),
    ("SF", 0x0080, "Sign Flag (Segno negativo)"),
    ("CF", 0x0001, "Carry Flag (Riporto)"),
    ("OF", 0x0800, "Overflow Flag (Trabocco)"),
]


class CpuFlagsBar(ttk.Frame):
    """Mostra i 4 flag principali di EFLAGS come pill cliccabili per invertirli al volo."""

    def __init__(self, parent, on_toggle_flag, theme_name: str = "dark"):
        super().__init__(parent, style="Surface.TFrame", padding=(2, 2))
        self.on_toggle_flag = on_toggle_flag
        self.theme_name = theme_name
        self.last_eflags = None
        self.badges = {}

        self.lbl_title = ttk.Label(self, text="EFLAGS:", style="SurfaceMuted.TLabel", font=("Sans", 8, "bold"))
        self.lbl_title.pack(side="left", padx=(2, 6))

        for name, mask, _tip in FLAG_SPECS:
            lbl = tk.Label(
                self,
                text=f"{name} -",
                font=("Monospace", 8, "bold"),
                padx=9,
                pady=3,
                relief="flat",
                bd=0,
                highlightthickness=1,
                cursor="hand2",
            )
            lbl.pack(side="left", padx=3)
            lbl.bind("<Button-1>", lambda _e, n=name, m=mask: self.on_toggle_flag(n, m))
            self.badges[name] = (lbl, mask)

        self.lbl_hint = ttk.Label(self, text="Click = inverti flag", style="SurfaceMuted.TLabel", font=("Sans", 8))
        self.lbl_hint.pack(side="right", padx=4)
        self.apply_theme(theme_name)

    def apply_theme(self, theme_name: str):
        self.theme_name = theme_name
        self.update_from_eflags(self.last_eflags)

    def set_hint_text(self, text: str):
        self.lbl_hint.config(text=text)

    def update_from_eflags(self, eflags_int: int | None):
        self.last_eflags = eflags_int
        p = get_palette(self.theme_name)
        for name, (lbl, mask) in self.badges.items():
            if eflags_int is None:
                lbl.config(
                    text=f"{name} ·",
                    bg=p["flag_off_bg"],
                    fg=p["text_muted"],
                    highlightbackground=p["border"],
                )
            elif eflags_int & mask:
                lbl.config(
                    text=f"● {name} 1",
                    bg=p["flag_on_bg"],
                    fg=p["flag_on_fg"],
                    highlightbackground=p["success_fg"],
                )
            else:
                lbl.config(
                    text=f"○ {name} 0",
                    bg=p["flag_off_bg"],
                    fg=p["flag_off_fg"],
                    highlightbackground=p["border"],
                )


def format_hexdump_from_gdb(lines: list[str]) -> str:
    """Converte l'output di 'x/128bx <addr>' in un Hex Dump pulito a 16 byte per riga + ASCII."""
    raw_bytes = []
    start_addr = None

    for line in lines:
        if "Cannot access memory" in line:
            return line.strip()
        m = re.match(r"^\s*(0x[0-9a-fA-F]+)(?:<[^>]+>)?:\s+(.*)$", line)
        if not m:
            continue
        if start_addr is None:
            start_addr = int(m.group(1), 16)
        for b_str in re.findall(r"0x([0-9a-fA-F]{2})", m.group(2)):
            raw_bytes.append(int(b_str, 16))

    if start_addr is None or not raw_bytes:
        return "(Nessun dato leggibile a questo indirizzo)"

    rows = []
    for offset in range(0, len(raw_bytes), 16):
        chunk = raw_bytes[offset:offset + 16]
        addr_hex = f"{start_addr + offset:012x}"
        hex_left = " ".join(f"{b:02x}" for b in chunk[:8]).ljust(23)
        hex_right = " ".join(f"{b:02x}" for b in chunk[8:]).ljust(23)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        rows.append(f"0x{addr_hex}  |  {hex_left}  {hex_right}  |  {ascii_part}")

    return "\n".join(rows)


class MemoryPatchDialog(tk.Toplevel):
    """Finestra per modificare una o più celle selezionate in RAM (GDB) o offline (Patch ELF)."""

    def __init__(
        self,
        parent: tk.Tk,
        target_addr: str,
        selected_bytes: list[int] | None,
        on_apply,
        title_text: str = "Modifica Celle Memoria",
        default_persist: bool = False,
        live_ram_available: bool = True,
    ):
        super().__init__(parent)
        self.title(title_text)
        self.minsize(500, 265)
        self.resizable(True, True)
        self.configure(bg=parent.cget("bg"))
        self.transient(parent)
        self.lift()
        self.focus_force()
        self.on_apply = on_apply

        has_sel = bool(selected_bytes)
        self.addr_var = tk.StringVar(value=target_addr)
        self.mode_var = tk.StringVar(value="hex" if has_sel else "ascii")
        initial_val = " ".join(f"{b:02x}" for b in selected_bytes) if has_sel else ""
        self.val_var = tk.StringVar(value=initial_val)
        self.null_term_var = tk.BooleanVar(value=not has_sel)
        self.persist_var = tk.BooleanVar(value=bool(default_persist or not live_ram_available))

        frm = ttk.Frame(self, padding=12)
        frm.pack(fill="both", expand=True)

        if not live_ram_available:
            ttk.Label(
                frm,
                text="📘 Modalità Offline (senza GDB): la patch verrà salvata nel Patch Manager ed esportata nell'ELF.",
                style="SurfaceMuted.TLabel",
                font=("Sans", 8, "italic"),
            ).pack(anchor="w", pady=(0, 8))

        r1 = ttk.Frame(frm)
        r1.pack(fill="x", pady=(0, 8))
        ttk.Label(r1, text="Indirizzo:", width=12).pack(side="left")
        ttk.Entry(r1, textvariable=self.addr_var).pack(side="left", fill="x", expand=True)

        r2 = ttk.Frame(frm)
        r2.pack(fill="x", pady=(0, 8))
        ttk.Label(r2, text="Formato:", width=12).pack(side="left")
        ttk.Radiobutton(r2, text="Stringa ASCII", variable=self.mode_var, value="ascii").pack(side="left", padx=(0, 12))
        ttk.Radiobutton(r2, text="Byte Hex", variable=self.mode_var, value="hex").pack(side="left")

        r3 = ttk.Frame(frm)
        r3.pack(fill="x", pady=(0, 8))
        ttk.Label(r3, text="Valore:", width=12).pack(side="left")
        ent = ttk.Entry(r3, textvariable=self.val_var)
        ent.pack(side="left", fill="x", expand=True)
        ent.focus_set()
        ent.selection_range(0, "end")
        ent.bind("<Return>", lambda _: self._submit())

        ttk.Checkbutton(frm, text="Terminatore null (\\0) per stringa", variable=self.null_term_var).pack(anchor="w", pady=(0, 4))
        chk_p = ttk.Checkbutton(
            frm,
            text="Rendi modifica persistente (salva nel Patch Manager / Export ELF)",
            variable=self.persist_var,
        )
        chk_p.pack(anchor="w", pady=(0, 10))
        if not live_ram_available:
            chk_p.config(state="disabled")

        btns = ttk.Frame(frm)
        btns.pack(fill="x", side="bottom")
        ttk.Button(btns, text="Applica", style="Accent.TButton", command=self._submit).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Annulla", command=self.destroy).pack(side="right")

    def _submit(self):
        addr = self.addr_var.get().strip()
        val = self.val_var.get()
        if not addr:
            return

        raw_bytes = []
        if self.mode_var.get() == "ascii":
            raw_bytes = list(val.encode("utf-8"))
            if self.null_term_var.get():
                raw_bytes.append(0x00)
        else:
            cleaned = val.replace("0x", "").replace(",", " ").split()
            try:
                if len(cleaned) == 1 and len(cleaned[0]) > 2:
                    hex_str = cleaned[0]
                    raw_bytes = [int(hex_str[i:i + 2], 16) for i in range(0, len(hex_str), 2)]
                else:
                    raw_bytes = [int(x, 16) for x in cleaned]
            except ValueError:
                messagebox.showerror("Hex non valido", "Usa byte esadecimali validi (es. 48 65 6c 6c 6f).", parent=self)
                return

        if not raw_bytes:
            return
        self.on_apply(addr, raw_bytes, bool(self.persist_var.get()))
        self.destroy()


class WatchpointDialog(tk.Toplevel):
    """Finestra per creare un Hardware/Software Watchpoint (Scrittura / Lettura / Accesso), anche offline."""

    def __init__(
        self,
        parent: tk.Tk,
        initial_expr: str,
        on_create,
        live_ram_available: bool = True,
        title_text: str = "Aggiungi Watchpoint (Hardware / Memoria)",
    ):
        super().__init__(parent)
        self.title(title_text)
        self.minsize(500, 275)
        self.resizable(True, True)
        self.configure(bg=parent.cget("bg"))
        self.transient(parent)
        self.lift()
        self.focus_force()
        self.on_create = on_create

        self.expr_var = tk.StringVar(value=initial_expr)
        self.mode_var = tk.StringVar(value="access")
        self.size_var = tk.IntVar(value=4)
        self.note_var = tk.StringVar(value="")

        frm = ttk.Frame(self, padding=12)
        frm.pack(fill="both", expand=True)

        status_msg = (
            "⚡ GDB attivo: il Watchpoint verrà armato subito in hardware e salvato nel progetto."
            if live_ram_available
            else "📘 Modalità Offline: il Watchpoint verrà salvato come Pendente e armato automaticamente all'avvio di GDB."
        )
        ttk.Label(frm, text=status_msg, style="SurfaceMuted.TLabel", font=("Sans", 8, "italic")).pack(anchor="w", pady=(0, 8))

        r1 = ttk.Frame(frm)
        r1.pack(fill="x", pady=(0, 8))
        ttk.Label(r1, text="Indirizzo / Expr:", width=15).pack(side="left")
        ent_e = ttk.Entry(r1, textvariable=self.expr_var)
        ent_e.pack(side="left", fill="x", expand=True)
        ent_e.focus_set()
        ent_e.selection_range(0, "end")
        ent_e.bind("<Return>", lambda _: self._submit())

        r2 = ttk.Frame(frm)
        r2.pack(fill="x", pady=(0, 8))
        ttk.Label(r2, text="Intercetta:", width=15).pack(side="left")
        ttk.Radiobutton(r2, text="Scrittura (watch)", variable=self.mode_var, value="write").pack(side="left", padx=(0, 8))
        ttk.Radiobutton(r2, text="Lettura (rwatch)", variable=self.mode_var, value="read").pack(side="left", padx=(0, 8))
        ttk.Radiobutton(r2, text="Lettura/Scrittura (awatch)", variable=self.mode_var, value="access").pack(side="left")

        r3 = ttk.Frame(frm)
        r3.pack(fill="x", pady=(0, 8))
        ttk.Label(r3, text="Dimensione:", width=15).pack(side="left")
        for sz, lbl in ((1, "1 byte (u8)"), (2, "2 byte (u16)"), (4, "4 byte (u32)"), (8, "8 byte (u64/ptr)")):
            ttk.Radiobutton(r3, text=lbl, variable=self.size_var, value=sz).pack(side="left", padx=(0, 8))

        r4 = ttk.Frame(frm)
        r4.pack(fill="x", pady=(0, 12))
        ttk.Label(r4, text="Nota (opz.):", width=15).pack(side="left")
        ent_n = ttk.Entry(r4, textvariable=self.note_var)
        ent_n.pack(side="left", fill="x", expand=True)
        ent_n.bind("<Return>", lambda _: self._submit())

        btns = ttk.Frame(frm)
        btns.pack(fill="x", side="bottom")
        ttk.Button(btns, text="Crea Watchpoint", style="Accent.TButton", command=self._submit).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Annulla", command=self.destroy).pack(side="right")

    def _submit(self):
        expr = self.expr_var.get().strip()
        if not expr:
            messagebox.showwarning("Espressione mancante", "Inserisci un indirizzo hex (es. 0x404010) o un'espressione GDB.", parent=self)
            return
        self.on_create(expr, self.mode_var.get(), int(self.size_var.get()), self.note_var.get().strip())
        self.destroy()


class SnapshotDiffDialog(tk.Toplevel):
    """Finestra di confronto Snapshot (prima vs dopo): Registri CPU, Flag EFLAGS e Byte di Memoria."""

    def __init__(self, parent: tk.Tk, diff_obj, snapshots: list, on_recompute=None):
        super().__init__(parent)
        self.title("📸 Snapshot & Diff Stato (Registri / Flag / Memoria)")
        self.geometry("820x520")
        self.minsize(600, 380)
        self.configure(bg=parent.cget("bg"))
        self.transient(parent)
        self.lift()
        self.focus_force()

        self.snapshots = snapshots
        self.on_recompute = on_recompute
        self.snap_map = {s.label: s for s in snapshots}
        self.sel_var = tk.StringVar(value=diff_obj.baseline_label)

        frm = ttk.Frame(self, padding=10)
        frm.pack(fill="both", expand=True)

        top = ttk.Frame(frm)
        top.pack(fill="x", pady=(0, 8))
        ttk.Label(top, text="Baseline Snapshot:", font=("Sans", 9, "bold")).pack(side="left", padx=(0, 6))
        cb = ttk.Combobox(
            top,
            textvariable=self.sel_var,
            values=list(self.snap_map.keys()),
            state="readonly",
            width=36,
        )
        cb.pack(side="left", padx=(0, 8))
        cb.bind("<<ComboboxSelected>>", self._on_select_snap)

        self.lbl_summary = ttk.Label(top, text="", font=("Monospace", 8, "bold"))
        self.lbl_summary.pack(side="right")

        nb = ttk.Notebook(frm)
        nb.pack(fill="both", expand=True)

        # Tab 1: Registri & Flag modificati
        tab_r = ttk.Frame(nb, padding=6)
        nb.add(tab_r, text="🎛 Registri & Flag CPU")
        self.lbl_flags_diff = ttk.Label(tab_r, text="", font=("Monospace", 9, "bold"))
        self.lbl_flags_diff.pack(anchor="w", pady=(0, 6))

        r_wrap = ttk.Frame(tab_r)
        r_wrap.pack(fill="both", expand=True)
        self.reg_diff_tree = ttk.Treeview(
            r_wrap,
            columns=("reg", "old", "new", "delta"),
            show="headings",
        )
        for c, h, w, anc in (
            ("reg", "Registro", 90, "center"),
            ("old", "Prima (Snapshot)", 175, "w"),
            ("new", "Dopo (Attuale)", 175, "w"),
            ("delta", "Delta", 220, "w"),
        ):
            self.reg_diff_tree.heading(c, text=h)
            self.reg_diff_tree.column(c, width=w, anchor=anc)
        r_vs = ttk.Scrollbar(r_wrap, orient="vertical", command=self.reg_diff_tree.yview)
        self.reg_diff_tree.configure(yscrollcommand=r_vs.set)
        self.reg_diff_tree.pack(side="left", fill="both", expand=True)
        r_vs.pack(side="right", fill="y")

        # Tab 2: Memoria modificata
        tab_m = ttk.Frame(nb, padding=6)
        nb.add(tab_m, text="🔢 Memoria Modificata (Hex Dump)")
        m_wrap = ttk.Frame(tab_m)
        m_wrap.pack(fill="both", expand=True)
        self.mem_diff_tree = ttk.Treeview(
            m_wrap,
            columns=("addr", "old", "new", "ascii"),
            show="headings",
        )
        for c, h, w, anc in (
            ("addr", "Indirizzo", 160, "w"),
            ("old", "Byte Prima", 110, "center"),
            ("new", "Byte Dopo", 110, "center"),
            ("ascii", "ASCII", 140, "center"),
        ):
            self.mem_diff_tree.heading(c, text=h)
            self.mem_diff_tree.column(c, width=w, anchor=anc)
        m_vs = ttk.Scrollbar(m_wrap, orient="vertical", command=self.mem_diff_tree.yview)
        self.mem_diff_tree.configure(yscrollcommand=m_vs.set)
        self.mem_diff_tree.pack(side="left", fill="both", expand=True)
        m_vs.pack(side="right", fill="y")

        btns = ttk.Frame(frm, padding=(0, 8, 0, 0))
        btns.pack(fill="x")
        ttk.Button(btns, text="Chiudi [Esc]", command=self.destroy).pack(side="right")
        self.bind("<Escape>", lambda _e: self.destroy())
        self._populate(diff_obj)

    def _on_select_snap(self, _e):
        snap = self.snap_map.get(self.sel_var.get())
        if snap and self.on_recompute:
            self._populate(self.on_recompute(snap))

    def _populate(self, diff_obj):
        self.lbl_summary.config(
            text=(
                f"Registri cambiati: {len(diff_obj.changed_regs)}  •  "
                f"Flag cambiati: {len(diff_obj.changed_flags)}  •  "
                f"Byte memoria cambiati: {len(diff_obj.changed_mem)}"
            )
        )
        if diff_obj.changed_flags:
            f_txt = "  |  ".join(f"{fn}: {ob} → {nb}" for fn, ob, nb in diff_obj.changed_flags)
            self.lbl_flags_diff.config(text=f"⚡ Flag CPU modificati:  {f_txt}")
        else:
            self.lbl_flags_diff.config(text="Flag CPU (ZF / SF / CF / OF): nessuna variazione.")

        for i in self.reg_diff_tree.get_children():
            self.reg_diff_tree.delete(i)
        for rname, ov, nv, delta in diff_obj.changed_regs:
            self.reg_diff_tree.insert("", "end", values=(rname.upper(), ov, nv, delta))

        for i in self.mem_diff_tree.get_children():
            self.mem_diff_tree.delete(i)
        for addr_h, ob, nb, asc in diff_obj.changed_mem:
            self.mem_diff_tree.insert("", "end", values=(addr_h, ob, nb, asc))