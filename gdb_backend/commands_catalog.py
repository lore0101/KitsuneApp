from __future__ import annotations

try:
    import tkinter as tk
    from tkinter import ttk
except ImportError:
    tk = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]

_TkToplevel = tk.Toplevel if tk is not None else object

COMMANDS_REFERENCE = [
    ("CONTROLLO ESECUZIONE", [
        ("run [arg1 ...]", "r", "Avvia il programma dall'inizio."),
        ("continue", "c", "Riprende l'esecuzione fino al prossimo breakpoint."),
        ("nexti", "ni", "Esegue 1 istruzione assembly senza entrare nelle call."),
        ("stepi", "si", "Esegue 1 istruzione assembly entrando dentro le call."),
        ("finish", "fin", "Esegue fino al ritorno della funzione corrente."),
    ]),
    ("BREAKPOINT", [
        ("break *0x401136", "b *0x...", "Piazza un breakpoint all'indirizzo indicato."),
        ("info breakpoints", "i b", "Mostra tutti i breakpoint con il loro numero ID."),
        ("disable <id>", "dis <id>", "Disattiva temporaneamente il breakpoint."),
        ("enable <id>", "en <id>", "Riattiva un breakpoint disabilitato."),
        ("delete <id>", "d <id>", "Elimina il breakpoint (o tutti se senza ID)."),
    ]),
    ("REGISTRI, FLAG E MEMORIA", [
        ("info registers", "i r", "Stampa tutti i registri CPU."),
        ("set $rax = 0x1", "—", "Modifica un registro al volo."),
        ("set $eflags = $eflags ^ 0x40", "—", "Inverte lo Zero Flag (ZF)."),
        ("x/s $rdi", "—", "Legge come stringa ASCII l'indirizzo in RDI."),
        ("x/64bx $rsp", "—", "Mostra 64 byte grezzi dallo stack."),
    ]),
]


class CommandsDialog(_TkToplevel):
    def __init__(self, parent: tk.Tk, insert_callback=None, theme_name: str = "dark", tr=None):
        super().__init__(parent)
        from other_tools.theme_palette import get_palette
        p = get_palette(theme_name)
        t = tr.t if tr else (lambda k, **_kw: k)
        title_txt = t("dlg_cmds_title") if tr else "⌨ Catalogo Comandi GDB"
        hint_txt = t("dlg_cmds_hint") if tr else "Doppio click su una riga per inserirla subito nella Console GDB"
        self.title(f"{title_txt} — Kitsune")
        self.geometry("780x500")
        self.configure(bg=p["bg_app"])
        self.transient(parent)
        self.lift()
        self.focus_force()
        self.insert_callback = insert_callback

        hdr = tk.Frame(self, bg=p["bg_header"], padx=14, pady=10)
        hdr.pack(fill="x")
        tk.Label(
            hdr,
            text=title_txt,
            font=("Sans", 11, "bold"),
            bg=p["bg_header"],
            fg=p["orange_fg"],
        ).pack(side="left")
        tk.Label(
            hdr,
            text=hint_txt,
            font=("Sans", 8),
            bg=p["bg_header"],
            fg=p["text_muted"],
        ).pack(side="right")

        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)

        cols = ("cmd", "alias", "desc")
        self.tree = ttk.Treeview(body, columns=cols, show="tree headings")
        self.tree.heading("#0", text="Categoria")
        self.tree.heading("cmd", text="Comando")
        self.tree.heading("alias", text="Alias")
        self.tree.heading("desc", text="Descrizione")
        self.tree.column("#0", width=180)
        self.tree.column("cmd", width=200)
        self.tree.column("alias", width=70, anchor="center")
        self.tree.column("desc", width=290)
        self.tree.pack(fill="both", expand=True)

        for cat, items in COMMANDS_REFERENCE:
            cid = self.tree.insert("", "end", text=cat, open=True)
            for c, a, d in items:
                self.tree.insert(cid, "end", values=(c, a, d))

        self.tree.bind("<Double-1>", self._on_dbl)
        self.bind("<Escape>", lambda _e: self.destroy())

    def _on_dbl(self, _e):
        sel = self.tree.selection()
        if sel and self.insert_callback:
            vals = self.tree.item(sel[0], "values")
            if vals and vals[0]:
                self.insert_callback(vals[0])
                self.destroy()
