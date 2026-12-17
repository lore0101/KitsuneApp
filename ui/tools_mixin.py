"""UI Mixin per gli strumenti avanzati di Kitsune:
- Scanner di Memoria Live & Offline (stile Cheat Engine: First Scan / Next Scan)
- Editor & Ispettore di Struct C personalizzate (Live GDB + Offline)
- Console Python integrata / Scripting Mini-IDAPython
"""

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, scrolledtext, simpledialog, ttk
import traceback
from typing import Any, Dict, List, Optional, Tuple

from gdb_backend.mi_parser import GdbMIParser
from other_tools.gef_engine import GefEngine
from other_tools.mem_scanner import MemScanHit, NEXT_SCAN_MODES, SCAN_TYPES
from other_tools.unpacker_engine import UnpackerEngine
from static_engine.cpp_struct_engine import CppDemangler, StructDef
from static_engine.hex_engine import HexInspector
from ui.theme import get_mono_font_family, get_palette


PYTHON_CONSOLE_SNIPPETS: Dict[str, str] = {
    "Lista Funzioni (Demangled)": (
        "# Elenca le prime 30 funzioni del binario con nome demangled C++\n"
        "if not prog:\n"
        "    print('Nessun binario caricato.')\n"
        "else:\n"
        "    for fn in list(prog.functions_by_addr.values())[:30]:\n"
        "        dm = demangle(fn.orig_name)\n"
        "        print(f'{fn.start_hex:>12}  ({len(fn.insn_addrs):3d} insn)  {dm}')\n"
    ),
    "Top 20 Stringhe + XREFs": (
        "# Mostra le prime 20 stringhe con il numero di riferimenti statici\n"
        "if not prog:\n"
        "    print('Nessun binario caricato.')\n"
        "else:\n"
        "    for s in prog.strings_list[:20]:\n"
        "        refs = xrefs.get_xrefs_to(s.vaddr) if (xrefs and s.vaddr is not None) else []\n"
        "        print(f'{s.addr_hex}  [xrefs={len(refs):2d}]  {s.value[:60]!r}')\n"
    ),
    "Statistiche CFG Corrente": (
        "# Analizza i Basic Block e gli archi della funzione selezionata\n"
        "if not cfg:\n"
        "    print('Nessun CFG attivo. Apri una funzione prima.')\n"
        "else:\n"
        "    print(f'Funzione: {demangle(cfg.func_name)} | Blocchi: {len(cfg.blocks)} | Archi: {len(cfg.edges)}')\n"
        "    for blk in list(cfg.blocks.values())[:15]:\n"
        "        print(f'  BB 0x{blk.start_addr:x} -> 0x{blk.end_addr:x} ({len(blk.insn_addrs)} insn)')\n"
    ),
    "Cerca Pattern AOB (es. 55 48 89 e5)": (
        "# Cerca un pattern di byte con wildcard (??) nel binario caricato\n"
        "pattern = '55 48 89 e5'\n"
        "if not mapper:\n"
        "    print('Nessun binario caricato.')\n"
        "else:\n"
        "    hits = hex_eng.search_bytes(mapper, db, pattern, mode='hex', max_hits=20)\n"
        "    print(f'Trovati {len(hits)} match per {pattern!r}:')\n"
        "    for addr, sec, preview in hits:\n"
        "        print(f'  0x{addr:x}  [{sec}]  {preview}')\n"
    ),
    "Lista Struct Definite": (
        "# Stampa tutte le struct personalizzate salvate in Kitsune\n"
        "for st in structs.list_structs():\n"
        "    print(f'struct {st.name} (size={st.total_size} bytes):')\n"
        "    for f in st.fields:\n"
        "        print(f'  +0x{f.offset:02x}  {f.ftype:<8} {f.name}')\n"
    ),
}


def execute_kitsune_script(
    code: str,
    namespace: Dict[str, Any],
    timeout_sec: float = 5.0,
) -> Tuple[bool, str]:
    """Esegue uno snippet Python nel namespace Kitsune con timeout di sicurezza (evita freeze GUI su loop infiniti)."""
    import sys
    import time

    buf = io.StringIO()
    ok = True
    deadline = time.monotonic() + max(0.1, float(timeout_sec))
    prev_trace = sys.gettrace()

    def _deadline_trace(frame, event, arg):
        if time.monotonic() > deadline:
            raise TimeoutError(f"Timeout script superato ({timeout_sec:.1f}s) — possibile ciclo infinito.")
        return _deadline_trace

    try:
        with redirect_stdout(buf), redirect_stderr(buf):
            compiled = compile(code, "<kitsune-console>", "exec")
            sys.settrace(_deadline_trace)
            try:
                exec(compiled, namespace, namespace)
            finally:
                sys.settrace(prev_trace)
    except Exception:
        ok = False
        buf.write(traceback.format_exc())
    output = buf.getvalue()
    if not output.strip():
        output = "(eseguito senza output)\n" if ok else "(errore senza messaggio)\n"
    return ok, output


class StructEditorDialog(tk.Toplevel):
    """Finestra modale per creare o modificare una struct C personalizzata."""

    def __init__(self, parent: tk.Tk, existing: Optional[StructDef], on_save):
        super().__init__(parent)
        self.on_save = on_save
        self.title("🧱 Editor Struct C" + (f" — {existing.name}" if existing else " — Nuova Struct"))
        self.geometry("540x430")
        self.transient(parent)
        self.grab_set()

        p = get_palette()
        self.configure(bg=p["bg_app"])

        top = tk.Frame(self, bg=p["bg_app"])
        top.pack(fill=tk.X, padx=12, pady=(10, 6))
        tk.Label(top, text="Nome Struct:", bg=p["bg_app"], fg=p["text_main"], font=("Sans", 10, "bold")).pack(
            side=tk.LEFT
        )
        self.name_var = tk.StringVar(value=existing.name if existing else "Player")
        tk.Entry(
            top,
            textvariable=self.name_var,
            bg=p["bg_elevated"],
            fg=p["text_main"],
            insertbackground=p["text_main"],
            relief=tk.FLAT,
            font=("Monospace", 10, "bold"),
            width=26,
        ).pack(side=tk.LEFT, padx=(8, 0))

        hint = (
            "Un campo per riga:  <tipo> <nome>   oppure   <offset_hex> <tipo> <nome>\n"
            "Tipi: u8, i8, u16, i16, u32, i32, u64, i64, f32, f64, ptr, str16, str32, bytes8"
        )
        tk.Label(
            self,
            text=hint,
            justify=tk.LEFT,
            bg=p["bg_app"],
            fg=p["text_muted"],
            font=("Monospace", 8),
        ).pack(fill=tk.X, padx=12, pady=(0, 6))

        self.spec_text = scrolledtext.ScrolledText(
            self,
            bg=p["bg_surface"],
            fg=p["text_main"],
            insertbackground=p["text_main"],
            font=("Monospace", 10),
            relief=tk.FLAT,
            height=13,
        )
        self.spec_text.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 8))

        if existing:
            self.spec_text.insert("1.0", existing.to_spec_text())
        else:
            self.spec_text.insert(
                "1.0",
                "i32 hp\ni32 max_hp\nf32 pos_x\nf32 pos_y\nptr inventory\nstr16 name\n",
            )

        btns = tk.Frame(self, bg=p["bg_app"])
        btns.pack(fill=tk.X, padx=12, pady=(0, 10))
        ttk.Button(btns, text="Annulla", command=self.destroy).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(btns, text="💾 Salva Struct", style="Accent.TButton", command=self._save).pack(side=tk.RIGHT)

    def _save(self):
        name = self.name_var.get().strip()
        spec = self.spec_text.get("1.0", tk.END)
        try:
            self.on_save(name, spec)
            self.destroy()
        except Exception as exc:
            messagebox.showerror("Errore Struct", str(exc), parent=self)


class ToolsMixin:
    """Mixin UI per Scanner RAM, Editor Struct C e Console Python integrata."""

    STRUCT_MARKER_START = "===GUI_STRUCT_JSON==="
    STRUCT_MARKER_END = "===GUI_STRUCT_END==="

    # =====================================================================
    # 1. TAB STRUCTS (in self.top_right_nb)
    # =====================================================================
    def _build_structs_tab(self):
        p = get_palette(getattr(self, "theme_name", "dark"))
        self.tab_structs = ttk.Frame(self.top_right_nb)
        self.top_right_nb.add(self.tab_structs, text=f"🧱 {self.tr.t('tab_structs')}")

        bar1 = tk.Frame(self.tab_structs, bg=p["bg_elevated"], padx=6, pady=4)
        bar1.pack(fill=tk.X)
        self._structs_bar1 = bar1

        self.lbl_struct_sel = tk.Label(bar1, text="Struct:", bg=p["bg_elevated"], fg=p["text_muted"], font=("Sans", 8, "bold"))
        self.lbl_struct_sel.pack(side=tk.LEFT)
        self.struct_sel_var = tk.StringVar()
        self.struct_combo = ttk.Combobox(bar1, textvariable=self.struct_sel_var, state="readonly", width=16)
        self.struct_combo.pack(side=tk.LEFT, padx=(4, 4))
        self.struct_combo.bind("<<ComboboxSelected>>", lambda _e: self._inspect_selected_struct())

        ttk.Button(bar1, text="+", width=3, command=self._struct_new).pack(side=tk.LEFT, padx=1)
        ttk.Button(bar1, text="✏", width=3, command=self._struct_edit).pack(side=tk.LEFT, padx=1)
        ttk.Button(bar1, text="✕", width=3, command=self._struct_delete).pack(side=tk.LEFT, padx=1)

        bar2 = tk.Frame(self.tab_structs, bg=p["bg_elevated"], padx=6, pady=4)
        bar2.pack(fill=tk.X)
        self._structs_bar2 = bar2

        self.lbl_struct_addr = tk.Label(bar2, text="Indirizzo:", bg=p["bg_elevated"], fg=p["text_muted"], font=("Sans", 8, "bold"))
        self.lbl_struct_addr.pack(side=tk.LEFT)
        self.struct_addr_var = tk.StringVar(value="$rdi")
        self.struct_addr_entry = tk.Entry(
            bar2,
            textvariable=self.struct_addr_var,
            bg=p["bg_surface"],
            fg=p["text_main"],
            insertbackground=p["text_main"],
            relief=tk.FLAT,
            font=("Monospace", 9),
            width=16,
        )
        self.struct_addr_entry.pack(side=tk.LEFT, padx=(4, 6), fill=tk.X, expand=True)
        self.struct_addr_entry.bind("<Return>", lambda _e: self._inspect_selected_struct())
        ttk.Button(bar2, text="Ispeziona", command=self._inspect_selected_struct).pack(side=tk.LEFT)

        self.lbl_struct_status = tk.Label(
            self.tab_structs,
            text="Seleziona o crea una struct e indica un indirizzo (es. 0x404000 o $rdi).",
            bg=p["bg_app"],
            fg=p["text_muted"],
            anchor="w",
            padx=6,
            pady=2,
            font=("Monospace", 8),
        )
        self.lbl_struct_status.pack(fill=tk.X)

        tree_frame = tk.Frame(self.tab_structs, bg=p["bg_app"])
        tree_frame.pack(fill=tk.BOTH, expand=True)
        self._structs_tree_frame = tree_frame

        cols = ("offset", "addr", "name", "ftype", "value", "hex")
        self.struct_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="browse")
        self.struct_tree.heading("offset", text="+Off")
        self.struct_tree.heading("addr", text="Indirizzo")
        self.struct_tree.heading("name", text="Campo")
        self.struct_tree.heading("ftype", text="Tipo")
        self.struct_tree.heading("value", text="Valore")
        self.struct_tree.heading("hex", text="Raw Hex")
        self.struct_tree.column("offset", width=54, anchor="e")
        self.struct_tree.column("addr", width=110, anchor="w")
        self.struct_tree.column("name", width=95, anchor="w")
        self.struct_tree.column("ftype", width=58, anchor="center")
        self.struct_tree.column("value", width=120, anchor="w")
        self.struct_tree.column("hex", width=110, anchor="w")

        vsb = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.struct_tree.yview)
        self.struct_tree.configure(yscrollcommand=vsb.set)
        self.struct_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

        self.struct_ctx_menu = tk.Menu(self.root, tearoff=0)
        self.struct_ctx_menu.add_command(label="🔎 Chi tocca questo campo?", command=self._struct_ctx_who_touches)
        self.struct_ctx_menu.add_command(label="👁 Watchpoint su campo", command=self._struct_ctx_watchpoint)
        self.struct_ctx_menu.add_command(label="🔢 Apri in Hex Editor", command=self._struct_ctx_hex)

        self.struct_tree.bind("<Button-3>", self._on_struct_right_click)
        self.struct_tree.bind("<Double-1>", lambda _e: self._struct_ctx_hex())

        self._refresh_struct_combo()

    def _refresh_struct_combo(self, select_name: Optional[str] = None):
        names = [s.name for s in self.struct_mgr.list_structs()]
        self.struct_combo["values"] = names
        if select_name and select_name in names:
            self.struct_sel_var.set(select_name)
        elif names and self.struct_sel_var.get() not in names:
            self.struct_sel_var.set(names[0])
        elif not names:
            self.struct_sel_var.set("")

    def _struct_new(self):
        def _save(name: str, spec: str):
            st = self.struct_mgr.upsert_from_spec(name, spec)
            self._refresh_struct_combo(st.name)
            self._inspect_selected_struct()

        StructEditorDialog(self.root, None, _save)

    def _struct_edit(self):
        cur = self.struct_mgr.get(self.struct_sel_var.get())
        if not cur:
            self._struct_new()
            return

        def _save(name: str, spec: str):
            if name != cur.name:
                self.struct_mgr.delete(cur.name)
            st = self.struct_mgr.upsert_from_spec(name, spec)
            self._refresh_struct_combo(st.name)
            self._inspect_selected_struct()

        StructEditorDialog(self.root, cur, _save)

    def _struct_delete(self):
        name = self.struct_sel_var.get()
        if not name:
            return
        if messagebox.askyesno("Elimina Struct", f"Eliminare la struct '{name}'?"):
            self.struct_mgr.delete(name)
            self._refresh_struct_combo()
            self.struct_tree.delete(*self.struct_tree.get_children())
            self.lbl_struct_status.config(text=f"Struct '{name}' eliminata.")

    def _inspect_selected_struct(self):
        st = self.struct_mgr.get(self.struct_sel_var.get())
        if not st:
            self.lbl_struct_status.config(text="Nessuna struct selezionata. Premi '+' per crearne una.")
            return
        expr = self.struct_addr_var.get().strip()
        if not expr:
            self.lbl_struct_status.config(text="Inserisci un indirizzo (es. 0x404000 o $rdi).")
            return
        size = max(1, min(int(st.total_size), getattr(self.struct_mgr, "MAX_STRUCT_SIZE", 65536)))

        if self.gdb.alive:
            if getattr(self, "inferior_busy", False):
                from errors import format_error_report

                self.lbl_struct_status.config(
                    text="⚠ Processo in esecuzione: premi ⏸ Pausa o attendi un Breakpoint prima di leggere la struct live."
                )
                if hasattr(self, "_log_gdb"):
                    self._log_gdb(format_error_report("GDB_INFERIOR_BUSY") + "\n", "sys")
                return
            py_body = (
                "import gdb\n"
                f"addr = int(gdb.parse_and_eval({expr!r})) & 0xFFFFFFFFFFFFFFFF\n"
                f"raw = bytes(gdb.selected_inferior().read_memory(addr, {size}))\n"
                f"_out = {{'ok': True, 'struct': {st.name!r}, 'addr': addr, 'hex': raw.hex()}}\n"
            )
            self.gdb.send_python_json(self.STRUCT_MARKER_START, self.STRUCT_MARKER_END, py_body)
            self.lbl_struct_status.config(text=f"Lettura live struct '{st.name}' ({size}B) a {expr}...")
            return

        # Fallback offline (indirizzo numerico)
        try:
            addr = int(expr, 0)
        except ValueError:
            self.lbl_struct_status.config(text="Offline: inserisci un indirizzo esadecimale (es. 0x404000) o avvia GDB.")
            return
        if not self.addr_mapper:
            self.lbl_struct_status.config(text="Carica prima un binario.")
            return
        _, raw, _ = HexInspector.read_effective_bytes(self.addr_mapper, self.project_db, addr, size)
        if not raw:
            self.lbl_struct_status.config(text=f"Impossibile leggere {size}B a 0x{addr:x} (offline).")
            return
        self._render_decoded_struct(st, addr, raw, source="OFFLINE")

    def _on_struct_json_received(self, payload: Dict[str, Any]):
        if not payload or not payload.get("ok"):
            err = (payload or {}).get("error", "Errore lettura struct da GDB.")
            self.lbl_struct_status.config(text=f"Errore: {err}")
            return
        st = self.struct_mgr.get(str(payload.get("struct", "")))
        if not st:
            return
        addr = int(payload.get("addr", 0))
        try:
            raw = bytes.fromhex(str(payload.get("hex", "")))
        except ValueError:
            raw = b""
        self._render_decoded_struct(st, addr, raw, source="LIVE RAM")

    def _render_decoded_struct(self, st: StructDef, base_addr: int, raw: bytes, source: str):
        self.struct_tree.delete(*self.struct_tree.get_children())
        rows = self.struct_mgr.decode_bytes(st, raw, base_addr)
        for row in rows:
            self.struct_tree.insert(
                "",
                tk.END,
                values=(
                    row["offset"],
                    row["addr"],
                    row["name"],
                    row["ftype"],
                    row["value"],
                    row["hex"],
                ),
            )
        self.lbl_struct_status.config(
            text=f"[{source}] struct {st.name} @ 0x{base_addr:x} ({st.total_size} bytes, {len(rows)} campi)"
        )

    def _struct_selected_field(self) -> Optional[Tuple[str, str, int]]:
        sel = self.struct_tree.selection()
        if not sel:
            return None
        vals = self.struct_tree.item(sel[0], "values")
        if not vals or len(vals) < 4:
            return None
        addr_hex = str(vals[1])
        field_name = str(vals[2])
        ftype = str(vals[3])
        sz = 8 if ftype in ("u64", "i64", "f64", "ptr") else (1 if ftype in ("u8", "i8") else 4)
        return addr_hex, field_name, sz

    def _on_struct_right_click(self, e):
        iid = self.struct_tree.identify_row(e.y)
        if iid:
            self.struct_tree.selection_set(iid)
            self.struct_ctx_menu.tk_popup(e.x_root, e.y_root)

    def _struct_ctx_who_touches(self):
        info = self._struct_selected_field()
        if not info:
            return
        addr_hex, fname, sz = info
        try:
            s_addr = int(addr_hex, 16)
        except ValueError:
            s_addr = None
        self._open_variable_access_dialog(
            title_label=f"{self.struct_sel_var.get()}.{fname} ({addr_hex})",
            static_addr=s_addr,
            runtime_expr=addr_hex,
            size_bytes=sz,
        )

    def _struct_ctx_watchpoint(self):
        info = self._struct_selected_field()
        if not info:
            return
        addr_hex, _fname, sz = info
        self._open_watchpoint_dialog(initial_expr=f"*{addr_hex}", suggested_size=sz)

    def _struct_ctx_hex(self):
        info = self._struct_selected_field()
        if not info:
            return
        addr_hex, _fname, _sz = info
        if hasattr(self, "_focus_hexdump_tab"):
            self._focus_hexdump_tab()
        self._inspect_hex_dump(addr_hex)

    # =====================================================================
    # 2. TAB SCANNER RAM + CONSOLE PYTHON (in self.right_nb bottom dock)
    # =====================================================================
    def _build_scanner_and_console_tabs(self):
        p = get_palette(getattr(self, "theme_name", "dark"))

        # --- TAB SCANNER RAM ---
        self.tab_mem_scan = ttk.Frame(self.right_nb)
        self.right_nb.add(self.tab_mem_scan, text=f"🔍 {self.tr.t('tab_mem_scan')}")

        sbar = tk.Frame(self.tab_mem_scan, bg=p["bg_elevated"], padx=6, pady=4)
        sbar.pack(fill=tk.X)
        self._scan_bar = sbar

        self.lbl_scan_val = tk.Label(sbar, text="Valore:", bg=p["bg_elevated"], fg=p["text_muted"], font=("Sans", 8, "bold"))
        self.lbl_scan_val.pack(side=tk.LEFT)
        self.scan_val_var = tk.StringVar(value="100")
        self.scan_val_entry = tk.Entry(
            sbar,
            textvariable=self.scan_val_var,
            bg=p["bg_surface"],
            fg=p["text_main"],
            insertbackground=p["text_main"],
            relief=tk.FLAT,
            font=("Monospace", 9),
            width=14,
        )
        self.scan_val_entry.pack(side=tk.LEFT, padx=(4, 6))
        self.scan_val_entry.bind("<Return>", lambda _e: self._run_first_scan())

        self.scan_type_var = tk.StringVar(value="all")
        ttk.Combobox(
            sbar,
            textvariable=self.scan_type_var,
            values=list(SCAN_TYPES.keys()),
            state="readonly",
            width=7,
        ).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(sbar, text="🔍 First Scan", style="Accent.TButton", command=self._run_first_scan).pack(side=tk.LEFT, padx=2)
        ttk.Button(sbar, text="❓ Unknown", command=self._run_unknown_scan).pack(side=tk.LEFT, padx=2)

        self.scan_mode_var = tk.StringVar(value="exact")
        ttk.Combobox(
            sbar,
            textvariable=self.scan_mode_var,
            values=list(NEXT_SCAN_MODES),
            state="readonly",
            width=10,
        ).pack(side=tk.LEFT, padx=(8, 4))
        ttk.Button(sbar, text="⚡ Next Scan", command=self._run_next_scan).pack(side=tk.LEFT, padx=2)
        ttk.Button(sbar, text="↺ Reset", command=self._reset_mem_scan).pack(side=tk.LEFT, padx=2)
        self.scan_all_ram_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(sbar, text="Tutta la RAM (RO+RW)", variable=self.scan_all_ram_var).pack(side=tk.LEFT, padx=(8, 2))

        scan_prog_row = tk.Frame(self.tab_mem_scan, bg=p["bg_app"])
        scan_prog_row.pack(fill=tk.X)
        self._scan_prog_row = scan_prog_row
        self.lbl_scan_status = tk.Label(
            scan_prog_row,
            text="Pronto. Avvia GDB per scansione RAM completa (RO+RW) oppure usa First Scan offline sul binario.",
            bg=p["bg_app"],
            fg=p["text_muted"],
            anchor="w",
            padx=6,
            pady=2,
            font=("Monospace", 8),
        )
        self.lbl_scan_status.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.scan_progress = ttk.Progressbar(scan_prog_row, mode="indeterminate", length=140)
        self.scan_progress.pack(side=tk.RIGHT, padx=(4, 8), pady=2)

        stree_frame = tk.Frame(self.tab_mem_scan, bg=p["bg_app"])
        stree_frame.pack(fill=tk.BOTH, expand=True)
        self._scan_tree_frame = stree_frame

        scols = ("addr", "val", "prev", "vtype", "region")
        self.scan_tree = ttk.Treeview(stree_frame, columns=scols, show="headings", selectmode="browse")
        self.scan_tree.heading("addr", text="Indirizzo")
        self.scan_tree.heading("val", text="Valore Attuale")
        self.scan_tree.heading("prev", text="Precedente")
        self.scan_tree.heading("vtype", text="Tipo")
        self.scan_tree.heading("region", text="Regione")
        self.scan_tree.column("addr", width=125, anchor="w")
        self.scan_tree.column("val", width=110, anchor="e")
        self.scan_tree.column("prev", width=100, anchor="e")
        self.scan_tree.column("vtype", width=55, anchor="center")
        self.scan_tree.column("region", width=180, anchor="w")

        svsb = ttk.Scrollbar(stree_frame, orient=tk.VERTICAL, command=self.scan_tree.yview)
        self.scan_tree.configure(yscrollcommand=svsb.set)
        self.scan_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        svsb.pack(side=tk.RIGHT, fill=tk.Y)

        sact = tk.Frame(self.tab_mem_scan, bg=p["bg_elevated"], padx=6, pady=3)
        sact.pack(fill=tk.X)
        self._scan_act_bar = sact
        ttk.Button(sact, text="🔎 Chi tocca?", command=self._scan_ctx_who_touches).pack(side=tk.LEFT, padx=2)
        ttk.Button(sact, text="👁 Watchpoint", command=self._scan_ctx_watchpoint).pack(side=tk.LEFT, padx=2)
        ttk.Button(sact, text="🔢 Hex Editor", command=self._scan_ctx_hex).pack(side=tk.LEFT, padx=2)
        ttk.Button(sact, text="✏ Modifica in RAM", command=self._scan_ctx_write_value).pack(side=tk.LEFT, padx=2)

        self.scan_ctx_menu = tk.Menu(self.root, tearoff=0)
        self.scan_ctx_menu.add_command(label="🔎 Chi tocca questa variabile?", command=self._scan_ctx_who_touches)
        self.scan_ctx_menu.add_command(label="👁 Aggiungi Watchpoint", command=self._scan_ctx_watchpoint)
        self.scan_ctx_menu.add_command(label="🔢 Apri in Hex Editor", command=self._scan_ctx_hex)
        self.scan_ctx_menu.add_command(label="✏ Modifica valore in RAM", command=self._scan_ctx_write_value)

        self.scan_tree.bind("<Button-3>", self._on_scan_right_click)
        self.scan_tree.bind("<Double-1>", lambda _e: self._scan_ctx_write_value())

        # --- TAB CONSOLE PYTHON (Mini-IDAPython) ---
        self.tab_py_console = ttk.Frame(self.right_nb)
        self.right_nb.add(self.tab_py_console, text=f"🐍 {self.tr.t('tab_py_console')}")

        cbar = tk.Frame(self.tab_py_console, bg=p["bg_elevated"], padx=6, pady=4)
        cbar.pack(fill=tk.X)
        self._py_bar = cbar

        self.lbl_py_snip = tk.Label(cbar, text="Snippet:", bg=p["bg_elevated"], fg=p["text_muted"], font=("Sans", 8, "bold"))
        self.lbl_py_snip.pack(side=tk.LEFT)
        self.py_snip_var = tk.StringVar(value=next(iter(PYTHON_CONSOLE_SNIPPETS)))
        ttk.Combobox(
            cbar,
            textvariable=self.py_snip_var,
            values=list(PYTHON_CONSOLE_SNIPPETS.keys()),
            state="readonly",
            width=28,
        ).pack(side=tk.LEFT, padx=(4, 4))
        ttk.Button(cbar, text="Carica", command=self._py_load_snippet).pack(side=tk.LEFT, padx=2)
        ttk.Button(cbar, text="▶ Esegui (Ctrl+Enter)", style="Accent.TButton", command=self._py_run_script).pack(
            side=tk.LEFT, padx=(8, 2)
        )
        ttk.Button(cbar, text="🧹 Pulisci", command=self._py_clear_output).pack(side=tk.LEFT, padx=2)

        pane = ttk.PanedWindow(self.tab_py_console, orient=tk.HORIZONTAL)
        pane.pack(fill=tk.BOTH, expand=True)

        self.py_editor = scrolledtext.ScrolledText(
            pane,
            bg=p["bg_surface"],
            fg=p["text_main"],
            insertbackground=p["text_main"],
            font=("Monospace", 9),
            relief=tk.FLAT,
            height=8,
            width=48,
        )
        self.py_editor.insert(
            "1.0",
            "# Mini-IDAPython — Oggetti disponibili:\n"
            "# app, prog, xrefs, mapper, db, hex_eng, cfg, gdb, demangle, structs, scan\n"
            + PYTHON_CONSOLE_SNIPPETS["Lista Funzioni (Demangled)"],
        )
        self.py_editor.bind("<Control-Return>", self._py_on_ctrl_enter)

        self.py_output = scrolledtext.ScrolledText(
            pane,
            bg=p["bg_console"],
            fg=p["text_main"],
            font=("Monospace", 9),
            relief=tk.FLAT,
            height=8,
            width=48,
            state=tk.DISABLED,
        )
        pane.add(self.py_editor, weight=1)
        pane.add(self.py_output, weight=1)

        self._py_namespace: Dict[str, Any] = {}

        # --- TAB UNPACKER & ENTROPIA (CTF / UPX / OEP RAM Dumper) ---
        self.tab_unpacker = ttk.Frame(self.right_nb)
        self.right_nb.add(self.tab_unpacker, text=f"📦 {self.tr.t('tab_unpacker')}")

        mono = get_mono_font_family()
        ubar = tk.Frame(self.tab_unpacker, bg=p["bg_elevated"], padx=6, pady=4)
        ubar.pack(fill=tk.X)
        self._unpack_bar = ubar

        ttk.Button(ubar, text="🔎 Analizza Packer", style="Accent.TButton", command=self._refresh_unpacker_report).pack(
            side=tk.LEFT, padx=2
        )
        ttk.Button(ubar, text="🔓 Unpack UPX", command=self._unpack_upx_action).pack(side=tk.LEFT, padx=2)
        ttk.Button(ubar, text="🎯 Break OEP (mprotect/mmap)", command=self._unpack_set_oep_bps).pack(
            side=tk.LEFT, padx=2
        )

        self.lbl_dump_addr_u = tk.Label(ubar, text="Dump Addr:", bg=p["bg_elevated"], fg=p["text_muted"], font=("Sans", 8, "bold"))
        self.lbl_dump_addr_u.pack(side=tk.LEFT, padx=(10, 2))
        self.unpack_dump_addr_var = tk.StringVar(value="$rip")
        self.unpack_dump_addr_ent = tk.Entry(
            ubar,
            textvariable=self.unpack_dump_addr_var,
            bg=p["bg_surface"],
            fg=p["text_main"],
            insertbackground=p["text_main"],
            relief=tk.FLAT,
            font=(mono, 9),
            width=12,
        )
        self.unpack_dump_addr_ent.pack(side=tk.LEFT, padx=2)

        self.lbl_dump_sz_u = tk.Label(ubar, text="Size:", bg=p["bg_elevated"], fg=p["text_muted"], font=("Sans", 8, "bold"))
        self.lbl_dump_sz_u.pack(side=tk.LEFT, padx=(4, 2))
        self.unpack_dump_sz_var = tk.StringVar(value="0x10000")
        self.unpack_dump_sz_ent = tk.Entry(
            ubar,
            textvariable=self.unpack_dump_sz_var,
            bg=p["bg_surface"],
            fg=p["text_main"],
            insertbackground=p["text_main"],
            relief=tk.FLAT,
            font=(mono, 9),
            width=9,
        )
        self.unpack_dump_sz_ent.pack(side=tk.LEFT, padx=2)
        ttk.Button(ubar, text="💾 Dumpa RAM", command=self._unpack_dump_ram_action).pack(side=tk.LEFT, padx=(4, 2))
        ttk.Button(ubar, text="🧩 Esporta Binario Unpacked", style="Accent.TButton", command=self._unpack_rebuild_binary_action).pack(
            side=tk.LEFT, padx=(4, 2)
        )

        self.lbl_unpack_verdict = tk.Label(
            self.tab_unpacker,
            text="Carica un binario per analizzare entropia e packer (UPX, PyInstaller, RWX, ecc.).",
            bg=p["bg_app"],
            fg=p["text_main"],
            anchor="w",
            padx=8,
            pady=3,
            font=(mono, 9, "bold"),
        )
        self.lbl_unpack_verdict.pack(fill=tk.X)

        self.lbl_unpack_hint = tk.Label(
            self.tab_unpacker,
            text="",
            bg=p["bg_app"],
            fg=p["text_muted"],
            anchor="w",
            padx=8,
            pady=1,
            font=("Sans", 8),
        )
        self.lbl_unpack_hint.pack(fill=tk.X)

        utree_frame = tk.Frame(self.tab_unpacker, bg=p["bg_app"])
        utree_frame.pack(fill=tk.BOTH, expand=True)
        self._unpack_tree_frame = utree_frame

        ucols = ("sec", "addr", "size", "flags", "entropy", "status")
        self.unpack_tree = ttk.Treeview(utree_frame, columns=ucols, show="headings", selectmode="browse")
        for col, title, w, anc in (
            ("sec", "Sezione", 120, "w"),
            ("addr", "Indirizzo", 120, "w"),
            ("size", "Dimensione", 95, "e"),
            ("flags", "Permessi", 75, "center"),
            ("entropy", "Entropia (0-8)", 105, "e"),
            ("status", "Stato", 115, "center"),
        ):
            self.unpack_tree.heading(col, text=title)
            self.unpack_tree.column(col, width=w, anchor=anc)
        uvsb = ttk.Scrollbar(utree_frame, orient=tk.VERTICAL, command=self.unpack_tree.yview)
        self.unpack_tree.configure(yscrollcommand=uvsb.set)
        self.unpack_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        uvsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.unpack_tree.bind("<Double-1>", self._on_unpack_sec_double_click)

        # --- TAB GEF TOOLKIT (ispirata a bata24/gef) ---
        self.tab_gef = ttk.Frame(self.right_nb)
        self.right_nb.add(self.tab_gef, text=f"⚡ {self.tr.t('tab_gef')}")

        gbar1 = tk.Frame(self.tab_gef, bg=p["bg_elevated"], padx=6, pady=4)
        gbar1.pack(fill=tk.X)
        self._gef_bar1 = gbar1

        self.lbl_gef_tele = tk.Label(gbar1, text="Telescope:", bg=p["bg_elevated"], fg=p["text_muted"], font=("Sans", 8, "bold"))
        self.lbl_gef_tele.pack(side=tk.LEFT)
        self.gef_tele_var = tk.StringVar(value="$rsp")
        self.gef_tele_ent = tk.Entry(
            gbar1,
            textvariable=self.gef_tele_var,
            bg=p["bg_surface"],
            fg=p["text_main"],
            insertbackground=p["text_main"],
            relief=tk.FLAT,
            font=(mono, 9),
            width=12,
        )
        self.gef_tele_ent.pack(side=tk.LEFT, padx=(4, 4))
        self.gef_tele_ent.bind("<Return>", lambda _e: self._gef_run_telescope())
        ttk.Button(gbar1, text="🔭 Telescope", style="Accent.TButton", command=self._gef_run_telescope).pack(side=tk.LEFT, padx=2)
        ttk.Button(gbar1, text="🐤 Canary", command=self._gef_run_canary).pack(side=tk.LEFT, padx=2)
        ttk.Button(gbar1, text="📋 GOT Live", command=self._gef_run_got).pack(side=tk.LEFT, padx=2)
        ttk.Button(gbar1, text="📦 Heap", command=self._gef_run_heap).pack(side=tk.LEFT, padx=2)
        ttk.Button(gbar1, text="🛡 Bypass ptrace", command=self._gef_bypass_ptrace).pack(side=tk.LEFT, padx=2)

        self.lbl_gef_pat = tk.Label(gbar1, text="Input:", bg=p["bg_elevated"], fg=p["text_muted"], font=("Sans", 8, "bold"))
        self.lbl_gef_pat.pack(side=tk.LEFT, padx=(8, 2))
        self.gef_query_var = tk.StringVar(value="128")
        self.gef_query_ent = tk.Entry(
            gbar1,
            textvariable=self.gef_query_var,
            bg=p["bg_surface"],
            fg=p["text_main"],
            insertbackground=p["text_main"],
            relief=tk.FLAT,
            font=(mono, 9),
            width=14,
        )
        self.gef_query_ent.pack(side=tk.LEFT, padx=2)
        ttk.Button(gbar1, text="🧬 Crea", command=self._gef_pattern_create).pack(side=tk.LEFT, padx=1)
        ttk.Button(gbar1, text="🎯 Offset", command=self._gef_pattern_offset).pack(side=tk.LEFT, padx=1)
        ttk.Button(gbar1, text="🔎 Syscall", command=self._gef_syscall_search).pack(side=tk.LEFT, padx=1)
        ttk.Button(gbar1, text="🔓 Decode", command=self._gef_smart_decode).pack(side=tk.LEFT, padx=1)

        self.gef_output = scrolledtext.ScrolledText(
            self.tab_gef,
            bg=p["bg_console"],
            fg=p["text_main"],
            font=(mono, 9),
            relief=tk.FLAT,
            height=9,
            state=tk.DISABLED,
        )
        self.gef_output.pack(fill=tk.BOTH, expand=True)
        self._gef_write_output(
            "⚡ GEF Toolkit (ispirato a bata24/gef) pronto.\n"
            "• Live GDB: Telescope ($rsp/$rdi/0x...), Stack Canary (fs:0x28), GOT Live, Heap Chunks.\n"
            "• Offline CTF: Pattern Create (es. 128), Pattern Offset (es. 0x41306141), Syscall Search (es. execve o 59)."
        )

    # --- Azioni Scanner RAM ---
    def _pe_extra_scan_regions(self) -> List[Tuple[int, int, str]]:
        """Restituisce le sezioni scrivibili/dati del PE mappate a runtime (per Wine/Windows GDB remoto)."""
        if not self.addr_mapper or getattr(self.addr_mapper, "binary_format", "") != "pe":
            return []
        regs: List[Tuple[int, int, str]] = []
        for s in self.addr_mapper.sections:
            if s.size <= 0 or s.is_exec:
                continue
            rt_start = self.addr_mapper.static_to_runtime(s.vaddr)
            rt_end = rt_start + min(s.size, 4 * 1024 * 1024)
            regs.append((rt_start, rt_end, f"PE:{s.name}"))
        return regs

    def _scan_set_busy(self, busy: bool):
        if not hasattr(self, "scan_progress"):
            return
        if busy:
            self.scan_progress.config(mode="indeterminate")
            self.scan_progress.start(12)
        else:
            self.scan_progress.stop()
            self.scan_progress.config(mode="determinate", maximum=100, value=100)

    def _run_unknown_scan(self):
        vtype = self.scan_type_var.get().strip()
        if self.gdb.alive and not getattr(self, "inferior_busy", False):
            self._scan_set_busy(True)
            cmd = self.mem_scanner.build_gdb_unknown_scan_command(
                vtype, extra_regions=self._pe_extra_scan_regions()
            )
            self.gdb.send_raw(cmd)
            self.lbl_scan_status.config(text="⏳ Acquisizione snapshot RAM per Unknown Scan in corso...")
            return
        if not self.addr_mapper:
            self.lbl_scan_status.config(text="Carica un binario o avvia GDB prima di fare Unknown Scan.")
            return
        self._scan_set_busy(True)
        tot = self.mem_scanner.unknown_scan_offline(self.addr_mapper, self.project_db, vtype)
        self._scan_set_busy(False)
        self.scan_tree.delete(*self.scan_tree.get_children())
        self.lbl_scan_status.config(
            text=f"✅ [OFFLINE] Unknown Scan pronto ({tot // 1024} KB). Ora usa Next Scan (changed/decreased/increased)!"
        )

    def _run_first_scan(self):
        val_str = self.scan_val_var.get().strip()
        vtype = self.scan_type_var.get().strip()
        try:
            self.mem_scanner.encode_value(val_str, vtype)
        except Exception as exc:
            messagebox.showerror("Valore non valido", str(exc))
            return

        if self.gdb.alive and not getattr(self, "inferior_busy", False):
            self._scan_set_busy(True)
            inc_ro = bool(getattr(self, "scan_all_ram_var", None) and self.scan_all_ram_var.get())
            cmd = self.mem_scanner.build_gdb_first_scan_command(
                val_str, vtype, max_hits=500, extra_regions=self._pe_extra_scan_regions(), include_readonly=inc_ro
            )
            self.gdb.send_raw(cmd)
            scope = "Tutta la RAM (RO+RW)" if inc_ro else "RAM scrivibile (RW)"
            self.lbl_scan_status.config(text=f"⏳ First Scan live in corso [{scope}] per {val_str} ({vtype})...")
            return

        if not self.addr_mapper:
            self.lbl_scan_status.config(text="Carica un binario o avvia GDB prima di scansionare.")
            return
        self._scan_set_busy(True)
        hits = self.mem_scanner.scan_offline(self.addr_mapper, self.project_db, val_str, vtype, is_next=False)
        self._scan_set_busy(False)
        self._render_scan_hits(hits)
        self.lbl_scan_status.config(text=f"✅ [OFFLINE] First Scan completato: {len(hits)} risultati.")

    def _run_next_scan(self):
        if not self.mem_scanner.hits and not self.mem_scanner.unknown_active:
            self.lbl_scan_status.config(text="Esegui prima un First Scan o un Unknown Scan.")
            return
        mode = self.scan_mode_var.get().strip()
        val_str = self.scan_val_var.get().strip()
        vtype = self.scan_type_var.get().strip()
        if mode == "exact":
            try:
                self.mem_scanner.encode_value(val_str, vtype)
            except Exception as exc:
                messagebox.showerror("Valore non valido", str(exc))
                return

        if self.gdb.alive and not getattr(self, "inferior_busy", False):
            self._scan_set_busy(True)
            if self.mem_scanner.unknown_active:
                cmd = self.mem_scanner.build_gdb_unknown_next_command(mode, val_str, vtype, max_hits=500)
                self.gdb.send_raw(cmd)
                self.lbl_scan_status.config(text=f"⏳ Unknown → Next Scan ({mode}) live in corso...")
            else:
                cmd = self.mem_scanner.build_gdb_next_scan_command(mode, val_str, vtype)
                self.gdb.send_raw(cmd)
                self.lbl_scan_status.config(text=f"⏳ Next Scan ({mode}) live in corso su {len(self.mem_scanner.hits)} indirizzi...")
            return

        self._scan_set_busy(True)
        if self.mem_scanner.unknown_active:
            hits = self.mem_scanner.unknown_next_offline(self.addr_mapper, self.project_db, mode, val_str, vtype)
            self._scan_set_busy(False)
            self._render_scan_hits(hits)
            self.lbl_scan_status.config(text=f"✅ [OFFLINE] Unknown → Next Scan ({mode}): {len(hits)} risultati.")
            return

        hits = self.mem_scanner.scan_offline(
            self.addr_mapper, self.project_db, val_str, vtype, mode=mode, is_next=True
        )
        self._scan_set_busy(False)
        self._render_scan_hits(hits)
        self.lbl_scan_status.config(text=f"✅ [OFFLINE] Next Scan ({mode}): {len(hits)} risultati rimasti.")

    def _reset_mem_scan(self):
        self.mem_scanner.reset()
        self.scan_tree.delete(*self.scan_tree.get_children())
        if hasattr(self, "scan_progress"):
            self.scan_progress.stop()
            self.scan_progress.config(mode="determinate", value=0)
        self.lbl_scan_status.config(text="Scanner resettato.")

    def _on_scan_json_received(self, payload: Dict[str, Any]):
        self._scan_set_busy(False)
        ok, msg, hits = self.mem_scanner.apply_gdb_scan_payload(payload)
        self._render_scan_hits(hits)
        self.lbl_scan_status.config(text=f"✅ {msg}" if ok else f"❌ Errore Scanner: {msg}")

    def _render_scan_hits(self, hits: List[MemScanHit]):
        self.scan_tree.delete(*self.scan_tree.get_children())
        for hit in hits[:500]:
            self.scan_tree.insert(
                "",
                tk.END,
                values=(hit.addr_hex, hit.value_str, hit.prev_value_str, hit.vtype, hit.region),
            )

    def _scan_selected_hit(self) -> Optional[MemScanHit]:
        sel = self.scan_tree.selection()
        if not sel:
            return None
        vals = self.scan_tree.item(sel[0], "values")
        if not vals:
            return None
        addr_hex = str(vals[0])
        vtype = str(vals[3]) if len(vals) > 3 else ""
        for h in self.mem_scanner.hits:
            if h.addr_hex == addr_hex and (not vtype or h.vtype == vtype):
                return h
        return None

    def _on_scan_right_click(self, e):
        iid = self.scan_tree.identify_row(e.y)
        if iid:
            self.scan_tree.selection_set(iid)
            self.scan_ctx_menu.tk_popup(e.x_root, e.y_root)

    def _scan_ctx_who_touches(self):
        hit = self._scan_selected_hit()
        if not hit:
            return
        sz = max(1, len(bytes.fromhex(hit.raw_hex))) if hit.raw_hex else 4
        st_addr = hit.address
        if self.addr_mapper is not None:
            norm_st, _ = self.addr_mapper.normalize_address(hit.address)
            if norm_st is not None:
                st_addr = norm_st
        self._open_variable_access_dialog(
            title_label=f"RAM {hit.addr_hex} ({hit.vtype}={hit.value_str})",
            static_addr=st_addr,
            runtime_expr=hit.addr_hex,
            size_bytes=sz,
        )

    def _scan_ctx_watchpoint(self):
        hit = self._scan_selected_hit()
        if not hit:
            return
        sz = max(1, len(bytes.fromhex(hit.raw_hex))) if hit.raw_hex else 4
        self._open_watchpoint_dialog(initial_expr=f"*{hit.addr_hex}", suggested_size=sz)

    def _scan_ctx_hex(self):
        hit = self._scan_selected_hit()
        if not hit:
            return
        if hasattr(self, "_focus_hexdump_tab"):
            self._focus_hexdump_tab()
        self._inspect_hex_dump(hit.addr_hex)

    def _scan_ctx_write_value(self):
        hit = self._scan_selected_hit()
        if not hit:
            return
        new_val = simpledialog.askstring(
            "✏ Modifica Valore",
            f"Nuovo valore ({hit.vtype}) per {hit.addr_hex}:",
            initialvalue=hit.value_str,
            parent=self.root,
        )
        if new_val is None:
            return
        try:
            raw = self.mem_scanner.encode_value(new_val, hit.vtype)
        except Exception as exc:
            messagebox.showerror("Valore non valido", str(exc))
            return
        self._apply_memory_patch(hit.addr_hex, list(raw), persist=False)
        hit.prev_value_str = hit.value_str
        hit.value_str = self.mem_scanner.decode_value(raw, hit.vtype)
        hit.raw_hex = raw.hex()
        self._render_scan_hits(self.mem_scanner.hits)
        self.lbl_scan_status.config(text=f"Scritto {hit.value_str} ({raw.hex()}) a {hit.addr_hex}.")

    # --- Azioni Console Python ---
    def _py_load_snippet(self):
        code = PYTHON_CONSOLE_SNIPPETS.get(self.py_snip_var.get(), "")
        if code:
            self.py_editor.delete("1.0", tk.END)
            self.py_editor.insert("1.0", code)

    def _py_on_ctrl_enter(self, _e):
        self._py_run_script()
        return "break"

    def _py_clear_output(self):
        self.py_output.config(state=tk.NORMAL)
        self.py_output.delete("1.0", tk.END)
        self.py_output.config(state=tk.DISABLED)

    def _py_run_script(self):
        code = self.py_editor.get("1.0", tk.END)
        self._py_namespace.update(
            {
                "app": self,
                "prog": self.static_prog,
                "xrefs": self.xref_engine,
                "mapper": self.addr_mapper,
                "db": self.project_db,
                "hex_eng": HexInspector,
                "cfg": getattr(self, "current_cfg", None),
                "gdb": self.gdb,
                "demangle": CppDemangler.demangle,
                "structs": self.struct_mgr,
                "scan": self.mem_scanner,
            }
        )
        ok, out = execute_kitsune_script(code, self._py_namespace)
        if not ok:
            from errors import classify_python_script_error, format_error_report

            ecode, edetail = classify_python_script_error(out)
            out = f"{out.rstrip()}\n\n{format_error_report(ecode, edetail)}\n"
        self.py_output.config(state=tk.NORMAL)
        self.py_output.insert(tk.END, f"{'─' * 40}\n{out}\n")
        self.py_output.see(tk.END)
        self.py_output.config(state=tk.DISABLED)

    # --- Azioni Unpacker & Entropia ---
    def _refresh_unpacker_report(self):
        if not hasattr(self, "unpack_tree") or not self.binary_path:
            return
        rep = UnpackerEngine.analyze_binary(self.binary_path, self.addr_mapper)
        self._last_packer_report = rep
        self.lbl_unpack_verdict.config(text=rep.verdict)
        self.lbl_unpack_hint.config(text=rep.hint)
        self.unpack_tree.delete(*self.unpack_tree.get_children())
        for sec in rep.sections:
            self.unpack_tree.insert(
                "",
                tk.END,
                values=(
                    sec.name,
                    sec.addr_hex,
                    f"{sec.size} B",
                    sec.flags or "-",
                    f"{sec.entropy:.3f}",
                    sec.status,
                ),
            )
        if rep.is_packed and hasattr(self, "_log_gdb"):
            self._log_gdb(f"[UNPACKER] {rep.verdict} — {rep.hint}\n", "sys")

    def _on_unpack_sec_double_click(self, _e):
        sel = self.unpack_tree.selection()
        if not sel:
            return
        vals = self.unpack_tree.item(sel[0], "values")
        if vals and len(vals) >= 3:
            self.unpack_dump_addr_var.set(str(vals[1]))
            sz_str = str(vals[2]).replace(" B", "").strip()
            if sz_str.isdigit() and int(sz_str) > 0:
                self.unpack_dump_sz_var.set(hex(int(sz_str)))

    def _unpack_upx_action(self):
        if not self.binary_path:
            messagebox.showinfo("Unpacker UPX", "Carica prima un binario.")
            return
        ok, msg, out_path = UnpackerEngine.unpack_upx(self.binary_path)
        if not ok:
            messagebox.showerror("Unpacker UPX", msg)
            return
        if out_path and messagebox.askyesno(
            "Unpack UPX Riuscito!",
            f"{msg}\n\nVuoi caricare subito il binario decompresso in Kitsune?",
        ):
            self._start_async_load(out_path)

    def _unpack_set_oep_bps(self):
        if not self.gdb.alive:
            messagebox.showinfo("Break OEP", "Avvia prima il programma in GDB (o carica un binario eseguibile).")
            return
        is_pe = bool(self.addr_mapper and self.addr_mapper.binary_format == "pe")
        cmds = UnpackerEngine.build_gdb_oep_breakpoints_commands(is_pe=is_pe)
        for c in cmds:
            self.gdb.send_raw(c)
        target_lbl = "VirtualAlloc / VirtualProtect" if is_pe else "mprotect / mmap"
        self.lbl_unpack_hint.config(
            text=f"🎯 Breakpoint OEP piazzati su {target_lbl}! Premi F9 per fermarti quando il payload viene decriptato."
        )
        self._log_gdb(f"[UNPACKER] Breakpoint OEP piazzati su {target_lbl}.\n", "sys")

    def _unpack_dump_ram_action(self):
        if not self.gdb.alive or getattr(self, "inferior_busy", False):
            messagebox.showinfo("Dumpa RAM", "Metti in pausa o ferma il processo in GDB prima di dumpare la RAM.")
            return
        expr = self.unpack_dump_addr_var.get().strip() or "$rip"
        try:
            sz = int(self.unpack_dump_sz_var.get().strip(), 0)
            if sz <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Dimensione non valida", "Inserisci una dimensione valida (es. 0x10000 o 65536).")
            return
        from tkinter import filedialog

        default_name = f"{Path(self.binary_path).stem if self.binary_path else 'ram'}_dump.bin"
        out_path = filedialog.asksaveasfilename(
            title="Salva Dump RAM Unpacked",
            initialfile=default_name,
            defaultextension=".bin",
            parent=self.root,
        )
        if not out_path:
            return
        cmd = UnpackerEngine.build_gdb_dump_memory_command(expr, sz, out_path)
        self.gdb.send_raw(cmd)
        self.lbl_unpack_hint.config(text=f"Dump di {sz} byte da {expr} in corso verso {out_path}...")

    def _on_unpack_dump_json_received(self, payload: Dict[str, Any]):
        if not payload or not payload.get("ok"):
            err = (payload or {}).get("error", "Errore dump RAM.")
            self.lbl_unpack_hint.config(text=f"Errore dump: {err}")
            messagebox.showerror("Dumpa RAM", str(err))
            return
        out_p = str(payload.get("path", ""))
        sz = int(payload.get("size", 0))
        addr = int(payload.get("addr", 0))
        msg = f"✅ Dump completato: {sz} byte da 0x{addr:x} salvati in {out_p}"
        self.lbl_unpack_hint.config(text=msg)
        self._log_gdb(f"[UNPACKER] {msg}\n", "sys")

    def _unpack_rebuild_binary_action(self):
        """Esporta un binario ELF/PE completo sostituendo le sezioni packed/alta-entropia con i byte decriptati in RAM."""
        if not self.binary_path:
            messagebox.showinfo("Esporta Binario Unpacked", "Carica prima un binario.")
            return
        rep = getattr(self, "_last_packer_report", None) or UnpackerEngine.analyze_binary(
            self.binary_path, self.addr_mapper
        )
        # Se è UPX standard e `upx` è installato, proponi prima l'unpack statico 1-click
        if any("UPX" in p for p in rep.detected_packers) and rep.upx_available and not self.gdb.alive:
            self._unpack_upx_action()
            return

        if not self.gdb.alive or getattr(self, "inferior_busy", False):
            messagebox.showinfo(
                "Esporta Binario Unpacked",
                "Per ricostruire un binario da packer generico / alta entropia:\n"
                "1. Avvia il binario in GDB e ferma il processo dopo la decriptazione (usa '🎯 Break OEP' + F9).\n"
                "2. Premi '🧩 Esporta Binario Unpacked': Kitsune leggerà tutte le sezioni decriptate dalla RAM e scriverà il nuovo ELF/PE eseguibile.",
            )
            return

        # Se l'utente ha selezionato una specifica sezione nella tabella, può esportare quella o tutte le sezioni packed
        sel = self.unpack_tree.selection()
        sel_sec_name = None
        if sel:
            vals = self.unpack_tree.item(sel[0], "values")
            if vals:
                sel_sec_name = str(vals[0])

        regions = UnpackerEngine.select_packed_sections(rep, self.addr_mapper, only_section_name=None)
        if not regions and sel_sec_name:
            regions = UnpackerEngine.select_packed_sections(rep, self.addr_mapper, only_section_name=sel_sec_name)
        if not regions:
            # Fallback: prendi tutte le sezioni eseguibili (.text)
            for sec in getattr(self.addr_mapper, "sections", []) or []:
                if sec.is_exec and sec.size > 0 and sec.file_offset >= 0:
                    regions.append(
                        (sec.name, self.addr_mapper.static_to_runtime(sec.vaddr), sec.file_offset, min(sec.size, 8 * 1024 * 1024))
                    )
        if not regions:
            messagebox.showwarning("Esporta Binario Unpacked", "Nessuna sezione valida trovata da ricostruire.")
            return

        from tkinter import filedialog

        src = Path(self.binary_path)
        default_name = f"{src.stem}_unpacked{src.suffix}"
        out_path = filedialog.asksaveasfilename(
            title="Salva Binario ELF/PE Unpacked Completo",
            initialdir=str(src.parent),
            initialfile=default_name,
            parent=self.root,
        )
        if not out_path:
            return
        cmd = UnpackerEngine.build_gdb_rebuild_read_command(regions, out_path)
        self.gdb.send_raw(cmd)
        sec_names = ", ".join(r[0] for r in regions)
        self.lbl_unpack_hint.config(text=f"Lettura RAM di {len(regions)} sezioni ({sec_names}) per ricostruzione binario...")

    def _on_unpack_rebuild_json_received(self, payload: Dict[str, Any]):
        if not payload or not payload.get("ok"):
            err = (payload or {}).get("error", "Errore lettura RAM per ricostruzione.")
            self.lbl_unpack_hint.config(text=f"Errore ricostruzione: {err}")
            messagebox.showerror("Esporta Binario Unpacked", str(err))
            return
        out_path = str(payload.get("out_path", ""))
        section_dumps: List[Tuple[str, int, bytes]] = []
        for item in payload.get("dumps", []):
            h = item.get("hex")
            if h:
                try:
                    section_dumps.append((str(item.get("name", "sec")), int(item.get("file_offset", -1)), bytes.fromhex(h)))
                except ValueError:
                    continue
        ok, msg, _tot = UnpackerEngine.rebuild_unpacked_binary(self.binary_path, out_path, section_dumps)
        if not ok:
            self.lbl_unpack_hint.config(text=msg)
            messagebox.showerror("Esporta Binario Unpacked", msg)
            return
        self.lbl_unpack_hint.config(text=f"✅ {msg.splitlines()[0]}")
        self._log_gdb(f"[UNPACKER] {msg}\n", "sys")
        if messagebox.askyesno(
            "Binario Unpacked Ricostruito!",
            f"{msg}\n\nVuoi caricare subito il nuovo binario decriptato in Kitsune?",
        ):
            self._start_async_load(out_path)

    # --- Azioni GEF Toolkit (bata24/gef) ---
    def _gef_write_output(self, text: str):
        if not hasattr(self, "gef_output"):
            return
        self.gef_output.config(state=tk.NORMAL)
        self.gef_output.delete("1.0", tk.END)
        self.gef_output.insert("1.0", text + "\n")
        self.gef_output.config(state=tk.DISABLED)

    def _gef_run_telescope(self):
        if not self.gdb.alive or getattr(self, "inferior_busy", False):
            self._gef_write_output("Avvia o metti in pausa il processo in GDB prima di eseguire Telescope.")
            return
        expr = self.gef_tele_var.get().strip() or "$rsp"
        self.gdb.send_raw(GefEngine.build_gdb_telescope_command(expr, count=14, depth=4))

    def _gef_run_canary(self):
        if not self.gdb.alive or getattr(self, "inferior_busy", False):
            self._gef_write_output("Avvia o metti in pausa il processo in GDB per leggere lo Stack Canary live.")
            return
        self.gdb.send_raw(GefEngine.build_gdb_canary_command())

    def _gef_run_got(self):
        if not self.gdb.alive or getattr(self, "inferior_busy", False):
            self._gef_write_output("Avvia o metti in pausa il processo in GDB per ispezionare la GOT live.")
            return
        entries = []
        if self.static_prog and self.static_prog.imports_by_got:
            for gaddr, imp in sorted(self.static_prog.imports_by_got.items()):
                rt_g = self.addr_mapper.static_to_runtime(gaddr) if self.addr_mapper else gaddr
                entries.append((imp.name, rt_g))
        self.gdb.send_raw(GefEngine.build_gdb_got_command(entries))

    def _gef_run_heap(self):
        if not self.gdb.alive or getattr(self, "inferior_busy", False):
            self._gef_write_output("Avvia o metti in pausa il processo in GDB per ispezionare l'Heap.")
            return
        self.gdb.send_raw(GefEngine.build_gdb_heap_command())

    def _gef_bypass_ptrace(self):
        if not self.gdb.alive:
            self._gef_write_output("Avvia prima GDB (carica un binario ELF) per armare il bypass anti-debug ptrace.")
            return
        for cmd in GefEngine.build_gdb_bypass_ptrace_commands():
            self.gdb.send_raw(cmd)
        self._gef_write_output(
            "🛡 Bypass Anti-Debug ptrace ARMATO in GDB!\n"
            "Ogni chiamata `ptrace(...)` (sia libc sia syscall diretta) riceverà automaticamente `$rax = 0`.\n"
            "Ora premi F9 (Continua) per superare il controllo anti-debug."
        )
        self._log_gdb("[GEF] Bypass anti-debug ptrace armato (catch syscall ptrace -> $rax=0).\n", "sys")

    def _gef_smart_decode(self):
        q = self.gef_query_var.get().strip()
        self._gef_write_output(GefEngine.smart_decode(q))

    def _gef_pattern_create(self):
        raw_q = self.gef_query_var.get().strip() or "128"
        try:
            n = int(raw_q, 0)
        except ValueError:
            n = 128
        pat = GefEngine.pattern_create(n)
        self._gef_write_output(f"🧬 Cyclic Pattern ({len(pat)} bytes):\n{pat}")

    def _gef_pattern_offset(self):
        q = self.gef_query_var.get().strip()
        off = GefEngine.pattern_offset(q)
        if off is None:
            self._gef_write_output(f"🎯 Pattern Offset: '{q}' non trovato nel pattern ciclico.")
        else:
            self._gef_write_output(f"🎯 Pattern Offset per '{q}' = {off} bytes (0x{off:x})")

    def _gef_syscall_search(self):
        q = self.gef_query_var.get().strip()
        if q.isdigit() and int(q) > 400:
            q = ""
        rows = GefEngine.search_syscalls_x64(q)
        if not rows:
            self._gef_write_output(f"🔎 Nessuna syscall x86-64 trovata per '{q}'.")
            return
        lines = [f"🔎 Linux x86-64 Syscalls ({len(rows)} risultati per {q or '*'}):"]
        for num, name, sig in rows:
            lines.append(f"  rax={num:<3d} (0x{num:02x})  {name:<18} {sig}")
        self._gef_write_output("\n".join(lines))

    def _on_gef_json_received(self, payload: Dict[str, Any]):
        if not payload or not payload.get("ok"):
            err = (payload or {}).get("error", "Errore comando GEF.")
            self._gef_write_output(f"Errore GEF: {err}")
            return
        title = str(payload.get("title", "⚡ GEF"))
        lines = payload.get("lines", [])
        self._gef_write_output(f"{title}\n{'─' * 56}\n" + "\n".join(str(x) for x in lines))

    # --- Tema & Lingua Live ---
    def _apply_tools_theme(self, p: dict):
        for frm in ("_structs_bar1", "_structs_bar2", "_scan_bar", "_scan_act_bar", "_py_bar", "_unpack_bar", "_gef_bar1"):
            w = getattr(self, frm, None)
            if w:
                w.config(bg=p["bg_elevated"])
        for frm in ("_structs_tree_frame", "_scan_tree_frame", "_unpack_tree_frame", "_scan_prog_row"):
            w = getattr(self, frm, None)
            if w:
                w.config(bg=p["bg_app"])
        for lbl in (
            "lbl_struct_sel", "lbl_struct_addr", "lbl_scan_val", "lbl_py_snip",
            "lbl_dump_addr_u", "lbl_dump_sz_u", "lbl_gef_tele", "lbl_gef_pat",
        ):
            w = getattr(self, lbl, None)
            if w:
                w.config(bg=p["bg_elevated"], fg=p["text_muted"])
        for lbl in ("lbl_struct_status", "lbl_scan_status", "lbl_unpack_hint"):
            w = getattr(self, lbl, None)
            if w:
                w.config(bg=p["bg_app"], fg=p["text_muted"])
        if hasattr(self, "lbl_unpack_verdict"):
            self.lbl_unpack_verdict.config(bg=p["bg_app"], fg=p["text_main"])
        for ent in (
            "struct_addr_entry", "scan_val_entry", "unpack_dump_addr_ent",
            "unpack_dump_sz_ent", "gef_tele_ent", "gef_query_ent",
        ):
            w = getattr(self, ent, None)
            if w:
                w.config(bg=p["bg_surface"], fg=p["text_main"], insertbackground=p["text_main"])
        if hasattr(self, "py_editor"):
            self.py_editor.config(bg=p["bg_surface"], fg=p["text_main"], insertbackground=p["text_main"])
        if hasattr(self, "py_output"):
            self.py_output.config(bg=p["bg_console"], fg=p["text_main"])
        if hasattr(self, "gef_output"):
            self.gef_output.config(bg=p["bg_console"], fg=p["text_main"])

    def _apply_tools_language(self):
        if hasattr(self, "tab_structs") and hasattr(self, "top_right_nb"):
            self.top_right_nb.tab(self.tab_structs, text=f"🧱 {self.tr.t('tab_structs')}")
        if hasattr(self, "tab_mem_scan") and hasattr(self, "right_nb"):
            self.right_nb.tab(self.tab_mem_scan, text=f"🔍 {self.tr.t('tab_mem_scan')}")
        if hasattr(self, "tab_py_console") and hasattr(self, "right_nb"):
            self.right_nb.tab(self.tab_py_console, text=f"🐍 {self.tr.t('tab_py_console')}")
        if hasattr(self, "tab_unpacker") and hasattr(self, "right_nb"):
            self.right_nb.tab(self.tab_unpacker, text=f"📦 {self.tr.t('tab_unpacker')}")
        if hasattr(self, "tab_gef") and hasattr(self, "right_nb"):
            self.right_nb.tab(self.tab_gef, text=f"⚡ {self.tr.t('tab_gef')}")

    # =====================================================================
    # 3. FINESTRA ISPETTORE COMPLETO VARIABILE / DATO GLOBALE
    # =====================================================================
    DATA_INSPECT_MARKER_START = "===GUI_DATA_INSPECT_JSON==="
    DATA_INSPECT_MARKER_END = "===GUI_DATA_INSPECT_END==="

    def open_data_inspector_dialog(self, st_addr: int):
        """Apre la finestra completa con valore attuale (Live/Offline), cosa fa/non fa e tutti gli accessi."""
        ds = self.static_prog.data_symbols_by_addr.get(st_addr) if self.static_prog else None
        orig_name = ds.orig_name if ds else f"DAT_{st_addr:x}"
        disp_name = self.project_db.display_data_name(orig_name, st_addr)
        sec_obj = self.addr_mapper.section_at_vaddr(st_addr) if self.addr_mapper else None
        section = ds.section if ds else (sec_obj.name if sec_obj else "(sconosciuta)")
        kind = ds.kind if ds else "DATA"
        size = ds.size if ds else 0
        is_fp = bool(ds.is_func_ptr) if ds else False
        rt_addr = self.addr_mapper.static_to_runtime(st_addr) if self.addr_mapper else st_addr

        accesses = self.xref_engine.find_global_var_accesses(st_addr, size_bytes=max(size, 8)) if self.xref_engine else []

        raw_bytes = b""
        source_lbl = "OFFLINE (ELF/PE)"
        if self.addr_mapper:
            _, eff_bytes, _ = HexInspector.read_effective_bytes(self.addr_mapper, self.project_db, st_addr, 64)
            if eff_bytes:
                raw_bytes = eff_bytes

        report = build_data_inspector_report(
            raw_bytes=raw_bytes,
            static_addr=st_addr,
            runtime_addr=rt_addr,
            name=disp_name,
            orig_name=orig_name,
            section=section,
            kind=kind,
            size=size,
            is_func_ptr=is_fp,
            accesses=accesses,
            prog=self.static_prog,
            project_db=self.project_db,
            source_label=source_lbl,
        )

        dlg = DataInspectorDialog(
            parent=self.root,
            report=report,
            theme_name=getattr(self, "theme_name", "dark"),
            on_jump=lambda addr_hex: self._jump_or_load_map_address(addr_hex),
            on_rename=lambda: self._data_inspector_rename(st_addr, dlg),
            on_who_touches=lambda: self._open_variable_access_dialog(
                title_label=f"{disp_name} ({hex(st_addr)})",
                static_addr=st_addr,
                runtime_expr=hex(rt_addr),
                size_bytes=8 if is_fp else (size if size in (1, 2, 4, 8) else 4),
            ),
            on_watchpoint=lambda: self._open_watchpoint_dialog(
                initial_expr=f"*{hex(rt_addr)}",
                suggested_size=8 if is_fp else 4,
            ),
            on_hex=lambda: (
                self._focus_hexdump_tab(),
                self._inspect_hex_dump(hex(rt_addr if self.gdb.alive else st_addr)),
            ),
            on_refresh=lambda: self._request_live_data_inspect(st_addr, rt_addr),
            on_follow_ptr=self._follow_pointer_in_inspector,
        )
        self._active_data_inspector = (st_addr, dlg)

        # Se GDB è attivo e fermo, aggiorna automaticamente con i byte REALI dalla RAM live!
        if self.gdb.alive and not getattr(self, "inferior_busy", False):
            self._request_live_data_inspect(st_addr, rt_addr)

    def _follow_pointer_in_inspector(self, ptr_addr: int):
        """Segue un puntatore (es. 0x5555... o 0x7fff...) aprendo l'ispezione live anche fuori dalla sezione originale."""
        st_a, _ = self.addr_mapper.normalize_address(ptr_addr) if self.addr_mapper else (None, ptr_addr)
        target_st = st_a if (st_a is not None and self.addr_mapper.section_at_vaddr(st_a) is not None) else ptr_addr
        self.open_data_inspector_dialog(target_st)
        if self.gdb.alive and not getattr(self, "inferior_busy", False):
            self._request_live_data_inspect(target_st, ptr_addr)

    def _data_inspector_rename(self, st_addr: int, dlg):
        ds = self.static_prog.data_symbols_by_addr.get(st_addr) if self.static_prog else None
        orig = ds.orig_name if ds else f"DAT_{st_addr:x}"
        cur_disp = self.project_db.display_data_name(orig, st_addr)
        new_name = simpledialog.askstring(
            "Rinomina Dato / Variabile Globale [N]",
            f"Nuovo nome per '{cur_disp}' ({hex(st_addr)}):",
            initialvalue=cur_disp,
            parent=dlg,
        )
        if new_name is not None:
            self.project_db.set_label(st_addr, new_name)
            self._refresh_views_after_rename()
            if dlg.winfo_exists():
                dlg.destroy()
            self.open_data_inspector_dialog(st_addr)

    def _request_live_data_inspect(self, st_addr: int, rt_addr: int):
        if not self.gdb.alive or getattr(self, "inferior_busy", False):
            return
        py_body = (
            "import gdb\n"
            f"raw = bytes(gdb.selected_inferior().read_memory({rt_addr}, 64))\n"
            f"_out = {{'ok': True, 'st_addr': {st_addr}, 'rt_addr': {rt_addr}, 'hex': raw.hex()}}\n"
        )
        self.gdb.send_python_json(self.DATA_INSPECT_MARKER_START, self.DATA_INSPECT_MARKER_END, py_body)

    def _on_data_inspect_json_received(self, payload: Dict[str, Any]):
        active = getattr(self, "_active_data_inspector", None)
        if not active or not payload or not payload.get("ok"):
            return
        st_addr, dlg = active
        if int(payload.get("st_addr", -1)) != st_addr or not dlg.winfo_exists():
            return
        try:
            raw_bytes = bytes.fromhex(str(payload.get("hex", "")))
        except ValueError:
            return
        rt_addr = int(payload.get("rt_addr", st_addr))
        ds = self.static_prog.data_symbols_by_addr.get(st_addr) if self.static_prog else None
        orig_name = ds.orig_name if ds else f"DAT_{st_addr:x}"
        disp_name = self.project_db.display_data_name(orig_name, st_addr)
        section = ds.section if ds else "(RAM)"
        kind = ds.kind if ds else "DATA"
        size = ds.size if ds else 0
        is_fp = bool(ds.is_func_ptr) if ds else False
        accesses = self.xref_engine.find_global_var_accesses(st_addr, size_bytes=max(size, 8)) if self.xref_engine else []

        report = build_data_inspector_report(
            raw_bytes=raw_bytes,
            static_addr=st_addr,
            runtime_addr=rt_addr,
            name=disp_name,
            orig_name=orig_name,
            section=section,
            kind=kind,
            size=size,
            is_func_ptr=is_fp,
            accesses=accesses,
            prog=self.static_prog,
            project_db=self.project_db,
            source_label="⚡ RAM LIVE (GDB)",
        )
        dlg.update_report(report)


def build_data_inspector_report(
    raw_bytes: bytes,
    static_addr: int,
    runtime_addr: int,
    name: str,
    orig_name: str,
    section: str,
    kind: str,
    size: int,
    is_func_ptr: bool,
    accesses: List[Any],
    prog=None,
    project_db=None,
    source_label: str = "OFFLINE (ELF/PE)",
) -> Dict[str, Any]:
    """Costruisce il report completo su una variabile globale/dato (decodifica multi-tipo + cosa fa / non fa)."""
    import struct as _st

    decoded: List[Tuple[str, str, str]] = []
    if not raw_bytes:
        decoded.append(("Raw", "(non mappato su disco / .bss non inizializzata)", "Avvia GDB per leggere il valore in RAM"))
    else:
        hex_line = " ".join(f"{b:02x}" for b in raw_bytes[:16])
        decoded.append(("Raw Hex (16B)", hex_line, f"{len(raw_bytes)} byte letti"))
        if len(raw_bytes) >= 1:
            u8 = raw_bytes[0]
            i8 = _st.unpack_from("<b", raw_bytes, 0)[0]
            ch = chr(u8) if 32 <= u8 <= 126 else "."
            decoded.append(("int8 / uint8", f"{i8} / {u8} (0x{u8:02x})", f"ASCII: '{ch}'"))
        if len(raw_bytes) >= 2:
            i16, u16 = _st.unpack_from("<h", raw_bytes, 0)[0], _st.unpack_from("<H", raw_bytes, 0)[0]
            decoded.append(("int16 / uint16", f"{i16} / {u16}", f"0x{u16:04x}"))
        if len(raw_bytes) >= 4:
            i32, u32 = _st.unpack_from("<i", raw_bytes, 0)[0], _st.unpack_from("<I", raw_bytes, 0)[0]
            f32 = _st.unpack_from("<f", raw_bytes, 0)[0]
            decoded.append(("int32 / uint32", f"{i32} / {u32}", f"0x{u32:08x}"))
            decoded.append(("float (f32)", f"{f32:.6g}", "IEEE-754 32-bit"))
        if len(raw_bytes) >= 8:
            i64, u64 = _st.unpack_from("<q", raw_bytes, 0)[0], _st.unpack_from("<Q", raw_bytes, 0)[0]
            f64 = _st.unpack_from("<d", raw_bytes, 0)[0]
            decoded.append(("int64 / uint64", f"{i64} / {u64}", f"0x{u64:016x}"))
            decoded.append(("double (f64)", f"{f64:.8g}", "IEEE-754 64-bit"))

            # Scansione di TUTTI i qword (fino a 64B) per rilevare nodi di albero/lista, vtable, struct o hash
            def _resolve_ptr(val: int) -> Tuple[bool, str, str]:
                """Ritorna (is_valid_ptr, kind, note)."""
                if val == 0:
                    return False, "null", "Indirizzo nullo (NULL)"
                if prog is not None:
                    if val in prog.functions_by_addr:
                        fn = prog.functions_by_addr[val]
                        fn_disp = project_db.display_func_name(fn.orig_name, fn.start_addr) if project_db else fn.orig_name
                        return True, "func", f"⚡ Punta alla funzione: {fn_disp}"
                    if val in prog.strings_by_vaddr:
                        s_val = prog.strings_by_vaddr[val].value[:50]
                        return True, "str", f'🔤 Punta alla stringa: "{s_val}"'
                    if val in prog.data_symbols_by_addr:
                        ds2 = prog.data_symbols_by_addr[val]
                        d_disp = project_db.display_data_name(ds2.orig_name, ds2.addr) if project_db else ds2.orig_name
                        return True, "data", f"📦 Punta al dato: {d_disp}"
                # Euristica indirizzo RAM valido (stesso segmento PIE/heap/stack vicino a runtime_addr o static_addr)
                if 0x10000 <= val <= 0x00007FFFFFFFFFFF:
                    if (runtime_addr and abs(val - runtime_addr) < 0x4000000) or (
                        static_addr and abs(val - static_addr) < 0x4000000
                    ):
                        return True, "near", "🔗 Puntatore interno (stessa area RAM/dati — doppio click per seguire)"
                return False, "scalar", "Valore numerico / non puntatore"

            is_p0, _k0, ptr0_note = _resolve_ptr(u64)
            decoded.append(("Pointer (64-bit)", f"0x{u64:x}", ptr0_note))

            found_ptrs: List[Tuple[int, int, str, str]] = []  # (offset, addr, kind, note)
            if is_p0:
                found_ptrs.append((0, u64, _k0, ptr0_note))
            for off in range(8, len(raw_bytes) - 7, 8):
                qv = _st.unpack_from("<Q", raw_bytes, off)[0]
                ok_p, pk, pnote = _resolve_ptr(qv)
                if ok_p:
                    found_ptrs.append((off, qv, pk, pnote))
                    decoded.append((f"Pointer (+0x{off:02x})", f"0x{qv:x}", pnote))

            # Classificazione automatica della struttura dati
            ptr_kinds = [pk for _, _, pk, _ in found_ptrs]
            nul_pos = raw_bytes.find(b"\x00")
            s_pref = raw_bytes[:nul_pos] if nul_pos != -1 else raw_bytes[:32]
            is_ascii_str = len(s_pref) >= 4 and all(32 <= b <= 126 for b in s_pref)

            sec_low = (section or "").lower()
            if kind == "GOT" or sec_low.startswith((".got", ".idata")):
                struct_guess = f"📋 Tabella GOT / IAT ({section or 'GOT'} — puntatore a funzione esterna)"
            elif len(found_ptrs) >= 3 and all(pk == "func" for pk in ptr_kinds[:3]):
                struct_guess = f"⚡ VTable / Tabella Funzioni ({len(found_ptrs)} puntatori a codice)"
            elif len(found_ptrs) >= 3 and all(pk == "str" for pk in ptr_kinds[:3]):
                struct_guess = f"🔤 Array di Stringhe (`char *[]`, {len(found_ptrs)} puntatori)"
            elif len(found_ptrs) >= 2 and any(pk in ("data", "near") for pk in ptr_kinds):
                offs_s = ", ".join(f"+0x{o:02x}" for o, _, _, _ in found_ptrs[:4])
                struct_guess = f"🌳 Possibile Nodo Albero / Lista Collegata ({len(found_ptrs)} puntatori a {offs_s} — doppio click per navigare!)"
            elif len(found_ptrs) == 1:
                o0, _, _, n0 = found_ptrs[0]
                struct_guess = f"🧱 Struct con Puntatore a +0x{o0:02x} ({n0})"
            elif is_ascii_str:
                struct_guess = f'🔤 Buffer Stringa ASCII ("{s_pref.decode("ascii", errors="replace")[:32]}")'
            else:
                # Distingue un vero hash/chiave da uno scalare/array di interi
                uniq = len(set(raw_bytes[:32]))
                if len(raw_bytes) >= 16 and uniq >= 14:
                    struct_guess = f"🔐 Possibile Hash / Chiave / Dati Cifrati ({uniq} byte distinti nei primi 32B)"
                else:
                    struct_guess = "🔢 Scalare / Contatore / Array Numerico"
            decoded.insert(0, ("🧩 Struttura Rilevata", struct_guess, "Euristica su 64B + riferimenti"))

        nul = raw_bytes.find(b"\x00")
        s_slice = raw_bytes[:nul] if nul != -1 else raw_bytes
        printable = "".join(chr(b) if 32 <= b <= 126 else "." for b in s_slice[:32])
        decoded.append(("ASCII / Stringa", f'"{printable}"', f"{len(s_slice)} byte fino a \\0"))

    # Analisi semantica: cosa fa e cosa NON fa
    counts = {"READ": 0, "WRITE": 0, "MODIFY": 0, "COMPARE": 0, "ADDR": 0}
    funcs_touching: List[str] = []
    access_rows: List[Tuple[str, str, str, str, str]] = []
    for rec in accesses:
        k = getattr(rec, "access_kind", "READ")
        counts[k] = counts.get(k, 0) + 1
        fn_addr = getattr(rec, "func_addr", None)
        fn_obj = prog.functions_by_addr.get(fn_addr) if (prog is not None and fn_addr is not None) else None
        fn_name = fn_obj.orig_name if fn_obj is not None else (hex(fn_addr) if fn_addr is not None else "?")
        if project_db is not None and fn_addr is not None:
            fn_name = project_db.display_func_name(fn_name, fn_addr)
        if fn_name not in funcs_touching:
            funcs_touching.append(fn_name)
        ins_obj = prog.insns_by_addr.get(rec.insn_addr) if prog is not None else None
        insn_txt = ins_obj.code if ins_obj is not None else ""
        access_rows.append((
            getattr(rec, "badge", k),
            fn_name,
            hex(rec.insn_addr),
            insn_txt,
            getattr(rec, "detail", ""),
        ))

    does_lines: List[str] = []
    does_not_lines: List[str] = []

    if is_func_ptr:
        does_lines.append("• Viene chiamata indirettamente come PUNTATORE A FUNZIONE (call/jmp [addr]).")
    else:
        does_not_lines.append("• NON viene chiamata direttamente come puntatore a funzione.")

    if counts["WRITE"] or counts["MODIFY"]:
        does_lines.append(
            f"• Viene SCRITTA/MODIFICATA in {counts['WRITE'] + counts['MODIFY']} punti "
            f"({counts['WRITE']} scritture, {counts['MODIFY']} modifiche in-place)."
        )
    else:
        does_not_lines.append("• NON viene mai scritta direttamente dal codice statico (costante, .rodata o scritta solo tramite puntatore/runtime).")

    if counts["READ"]:
        does_lines.append(f"• Viene LETTA in {counts['READ']} punti.")
    else:
        does_not_lines.append("• NON ha letture dirette rilevate nel disassembly statico.")

    if counts["COMPARE"]:
        does_lines.append(f"• Viene usata in {counts['COMPARE']} CONFRONTI/CONDIZIONI (cmp/test — possibile flag, contatore o check).")
    else:
        does_not_lines.append("• NON è usata direttamente in istruzioni cmp/test.")

    if counts["ADDR"]:
        does_lines.append(f"• Il suo indirizzo viene passato come puntatore (`lea`) in {counts['ADDR']} punti (es. argomento di funzione come printf/scanf).")

    if funcs_touching:
        does_lines.append(f"• Funzioni coinvolte ({len(funcs_touching)}): {', '.join(funcs_touching[:8])}" + ("…" if len(funcs_touching) > 8 else ""))
    else:
        does_not_lines.append("• Nessun riferimento statico diretto trovato nel codice.")

    return {
        "name": name,
        "orig_name": orig_name,
        "static_addr": static_addr,
        "runtime_addr": runtime_addr,
        "section": section,
        "kind": kind,
        "size": size,
        "is_func_ptr": is_func_ptr,
        "source_label": source_label,
        "decoded": decoded,
        "does": does_lines,
        "does_not": does_not_lines,
        "access_rows": access_rows,
    }


class DataInspectorDialog(tk.Toplevel):
    """Finestra dettagliata per ispezionare contenuto, tipo, puntatori e comportamento di una variabile globale."""

    def __init__(
        self,
        parent: tk.Tk,
        report: Dict[str, Any],
        theme_name: str,
        on_jump,
        on_rename,
        on_who_touches,
        on_watchpoint,
        on_hex,
        on_refresh,
        on_follow_ptr=None,
    ):
        super().__init__(parent)
        self.on_jump = on_jump
        self.on_follow_ptr = on_follow_ptr
        self.title(f"📋 Dettagli Variabile — {report['name']} ({hex(report['static_addr'])})")
        self.geometry("820x660")
        self.transient(parent)

        p = get_palette(theme_name)
        self.configure(bg=p["bg_app"])

        # 1. Header metadati
        hdr = tk.Frame(self, bg=p["bg_header"], padx=12, pady=8)
        hdr.pack(fill=tk.X)
        self.lbl_title = tk.Label(hdr, text="", bg=p["bg_header"], fg=p["text_main"], font=("Sans", 11, "bold"), anchor="w")
        self.lbl_title.pack(fill=tk.X)
        self.lbl_meta = tk.Label(hdr, text="", bg=p["bg_header"], fg=p["accent_fg"], font=("Monospace", 9), anchor="w")
        self.lbl_meta.pack(fill=tk.X, pady=(2, 0))

        # 2. Box Cosa fa / Cosa NON fa
        beh_frame = tk.Frame(self, bg=p["bg_surface"], padx=10, pady=8)
        beh_frame.pack(fill=tk.X, padx=10, pady=(8, 6))
        tk.Label(
            beh_frame,
            text="🧠 Analisi Comportamento (Cosa fa / Cosa NON fa)",
            bg=p["bg_surface"],
            fg=p["orange_fg"],
            font=("Sans", 9, "bold"),
            anchor="w",
        ).pack(fill=tk.X)
        self.beh_text = scrolledtext.ScrolledText(
            beh_frame,
            bg=p["bg_console"],
            fg=p["text_main"],
            font=("Monospace", 9),
            relief=tk.FLAT,
            height=7,
            state=tk.DISABLED,
        )
        self.beh_text.pack(fill=tk.X, pady=(4, 0))

        # 3. Contenuto attuale decodificato in tutti i tipi
        val_frame = tk.Frame(self, bg=p["bg_app"], padx=10)
        val_frame.pack(fill=tk.BOTH, expand=True, pady=(2, 6))
        self.lbl_val_hdr = tk.Label(
            val_frame,
            text="📦 Contenuto Attuale",
            bg=p["bg_app"],
            fg=p["text_main"],
            font=("Sans", 9, "bold"),
            anchor="w",
        )
        self.lbl_val_hdr.pack(fill=tk.X, pady=(0, 3))

        self.val_tree = ttk.Treeview(val_frame, columns=("type", "val", "note"), show="headings", height=8)
        self.val_tree.heading("type", text="Tipo")
        self.val_tree.heading("val", text="Valore Attuale")
        self.val_tree.heading("note", text="Dettaglio / Risoluzione")
        self.val_tree.column("type", width=130, anchor="w")
        self.val_tree.column("val", width=260, anchor="w")
        self.val_tree.column("note", width=360, anchor="w")
        self.val_tree.pack(fill=tk.BOTH, expand=True)
        self.val_tree.bind("<Double-1>", self._on_val_double_click)

        # 4. Accessi statici (doppio click = salta al codice)
        acc_frame = tk.Frame(self, bg=p["bg_app"], padx=10)
        acc_frame.pack(fill=tk.BOTH, expand=True, pady=(2, 6))
        tk.Label(
            acc_frame,
            text="🔎 Istruzioni che toccano questa variabile (doppio click = vai al codice)",
            bg=p["bg_app"],
            fg=p["text_main"],
            font=("Sans", 9, "bold"),
            anchor="w",
        ).pack(fill=tk.X, pady=(0, 3))

        self.acc_tree = ttk.Treeview(acc_frame, columns=("kind", "func", "addr", "insn", "desc"), show="headings", height=7)
        for col, title, w in (
            ("kind", "Tipo", 75),
            ("func", "Funzione", 140),
            ("addr", "Indirizzo", 105),
            ("insn", "Istruzione", 230),
            ("desc", "Descrizione", 220),
        ):
            self.acc_tree.heading(col, text=title)
            self.acc_tree.column(col, width=w, anchor="w")
        self.acc_tree.pack(fill=tk.BOTH, expand=True)
        self.acc_tree.bind("<Double-1>", self._on_acc_double_click)

        # 5. Pulsanti azione
        btns = tk.Frame(self, bg=p["bg_header"], padx=10, pady=8)
        btns.pack(fill=tk.X)
        ttk.Button(btns, text="🔄 Aggiorna RAM", command=on_refresh).pack(side=tk.LEFT, padx=2)
        ttk.Button(btns, text="🏷 Rinomina", command=on_rename).pack(side=tk.LEFT, padx=2)
        ttk.Button(btns, text="🔎 Chi tocca (Live)", command=on_who_touches).pack(side=tk.LEFT, padx=2)
        ttk.Button(btns, text="👁 Watchpoint", command=on_watchpoint).pack(side=tk.LEFT, padx=2)
        ttk.Button(btns, text="🔢 Hex Editor", command=on_hex).pack(side=tk.LEFT, padx=2)
        ttk.Button(btns, text="Chiudi", command=self.destroy).pack(side=tk.RIGHT)

        self.update_report(report)

    def _on_val_double_click(self, _e):
        if not self.on_follow_ptr:
            return
        sel = self.val_tree.selection()
        if not sel:
            return
        vals = self.val_tree.item(sel[0], "values")
        if vals and len(vals) >= 2 and "Pointer" in str(vals[0]):
            try:
                ptr = int(str(vals[1]).strip(), 16)
                if ptr >= 0x1000:
                    self.on_follow_ptr(ptr)
            except ValueError:
                pass

    def _on_acc_double_click(self, _e):
        sel = self.acc_tree.selection()
        if not sel:
            return
        vals = self.acc_tree.item(sel[0], "values")
        if vals and len(vals) >= 3 and self.on_jump:
            self.on_jump(str(vals[2]))

    def update_report(self, report: Dict[str, Any]):
        icon = "⚡" if report["is_func_ptr"] else "📦"
        self.lbl_title.config(text=f"{icon} {report['name']}   [{report['kind']}]   •   Sorgente: {report['source_label']}")
        sz_txt = f"{report['size']}B" if report["size"] else "auto"
        self.lbl_meta.config(
            text=(
                f"Originale: {report['orig_name']}  |  Statico: {hex(report['static_addr'])}  |  "
                f"Runtime: {hex(report['runtime_addr'])}  |  Sezione: {report['section']}  |  Size: {sz_txt}"
            )
        )
        self.lbl_val_hdr.config(text=f"📦 Contenuto Attuale — {report['source_label']}")

        self.beh_text.config(state=tk.NORMAL)
        self.beh_text.delete("1.0", tk.END)
        self.beh_text.insert(tk.END, "✅ COSA FA:\n")
        for ln in report["does"] or ["• Nessuna operazione rilevata."]:
            self.beh_text.insert(tk.END, f"  {ln}\n")
        self.beh_text.insert(tk.END, "\n⛔ COSA NON FA:\n")
        for ln in report["does_not"] or ["• Tutto attivo (letta, scritta e usata in confronti)."]:
            self.beh_text.insert(tk.END, f"  {ln}\n")
        self.beh_text.config(state=tk.DISABLED)

        self.val_tree.delete(*self.val_tree.get_children())
        for t_lbl, v_lbl, n_lbl in report["decoded"]:
            self.val_tree.insert("", tk.END, values=(t_lbl, v_lbl, n_lbl))

        self.acc_tree.delete(*self.acc_tree.get_children())
        for row in report["access_rows"]:
            self.acc_tree.insert("", tk.END, values=row)
