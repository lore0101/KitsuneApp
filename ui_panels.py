import re
import tkinter as tk
from tkinter import messagebox, ttk

from theme import get_palette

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
    """Finestra per modificare una o più celle selezionate in RAM tramite GDB."""

    def __init__(
        self,
        parent: tk.Tk,
        target_addr: str,
        selected_bytes: list[int] | None,
        on_apply,
        title_text: str = "Modifica Celle Memoria",
    ):
        super().__init__(parent)
        self.title(title_text)
        self.minsize(480, 245)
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
        self.persist_var = tk.BooleanVar(value=False)

        frm = ttk.Frame(self, padding=12)
        frm.pack(fill="both", expand=True)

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
        ttk.Checkbutton(frm, text="Rendi modifica persistente (riapplica a ogni riavvio)", variable=self.persist_var).pack(anchor="w", pady=(0, 10))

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