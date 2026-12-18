import os
import re
import shutil
import subprocess
import tempfile
try:
    import tkinter as tk
    from tkinter import messagebox, ttk
except ImportError:
    tk = None  # type: ignore[assignment]
    messagebox = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]

_TkToplevel = tk.Toplevel if tk is not None else object


class AsmPatcher:
    """Assembla una singola istruzione x86-64 (sintassi Intel) estraendo solo la sezione .text (zero padding)."""

    MAX_X86_64_INSN_BYTES = 15

    # Opcode x86-64 per salti condizionali corti (rel8, 2 byte).
    # I corrispondenti salti lunghi (rel32, 6 byte) sono 0x0F seguito da (opcode + 0x10).
    JCC_SHORT_OPCODES = {
        "jo": 0x70,
        "jno": 0x71,
        "jb": 0x72, "jc": 0x72, "jnae": 0x72,
        "jae": 0x73, "jnb": 0x73, "jnc": 0x73,
        "je": 0x74, "jz": 0x74,
        "jne": 0x75, "jnz": 0x75,
        "jbe": 0x76, "jna": 0x76,
        "ja": 0x77, "jnbe": 0x77,
        "js": 0x78,
        "jns": 0x79,
        "jp": 0x7A, "jpe": 0x7A,
        "jnp": 0x7B, "jpo": 0x7B,
        "jl": 0x7C, "jnge": 0x7C,
        "jge": 0x7D, "jnl": 0x7D,
        "jle": 0x7E, "jng": 0x7E,
        "jg": 0x7F, "jnle": 0x7F,
    }

    @staticmethod
    def check_tools() -> tuple[bool, str]:
        for tool in ("as", "objcopy"):
            if shutil.which(tool) is None:
                return False, f"Manca '{tool}'. Installa con: sudo dnf install binutils"
        return True, "OK"

    @classmethod
    def _assemble_direct_branch(
        cls,
        clean_insn: str,
        addr_int: int,
        orig_size: int | None = None,
    ) -> list[int] | None:
        """Codifica direttamente jcc/jmp/call verso indirizzi assoluti scegliendo rel8 (2 byte) o rel32."""
        if not addr_int:
            return None

        # Rimuove eventuali suffissi simbolici `<main+0x10>` o commenti `# ...` copiati dal disassembly
        stripped = re.sub(r"\s*(?:<[^>]+>|#.*|;.*)$", "", clean_insn).strip()
        m = re.match(r"^([a-zA-Z]+)\s+(?:(?:short|near)\s+)?(?:0x)?([0-9a-fA-F]+)$", stripped)
        if not m:
            return None

        mnem = m.group(1).lower()
        if mnem not in cls.JCC_SHORT_OPCODES and mnem not in ("jmp", "call"):
            return None
        target = int(m.group(2), 16)

        if mnem in cls.JCC_SHORT_OPCODES:
            short_op = cls.JCC_SHORT_OPCODES[mnem]
            rel8 = target - (addr_int + 2)
            rel32 = target - (addr_int + 6)
            if orig_size != 6 and -128 <= rel8 <= 127:
                return [short_op] + list(rel8.to_bytes(1, "little", signed=True))
            if -(1 << 31) <= rel32 <= (1 << 31) - 1:
                return [0x0F, short_op + 0x10] + list(rel32.to_bytes(4, "little", signed=True))
            return None

        if mnem == "jmp":
            rel8 = target - (addr_int + 2)
            rel32 = target - (addr_int + 5)
            if orig_size != 5 and -128 <= rel8 <= 127:
                return [0xEB] + list(rel8.to_bytes(1, "little", signed=True))
            if -(1 << 31) <= rel32 <= (1 << 31) - 1:
                return [0xE9] + list(rel32.to_bytes(4, "little", signed=True))
            return None

        if mnem == "call":
            rel32 = target - (addr_int + 5)
            if -(1 << 31) <= rel32 <= (1 << 31) - 1:
                return [0xE8] + list(rel32.to_bytes(4, "little", signed=True))
            return None

        return None

    @classmethod
    def assemble(
        cls,
        instruction: str,
        addr_int: int = 0,
        orig_size: int | None = None,
    ) -> tuple[bool, list[int] | str]:
        clean_insn = instruction.strip()
        if not clean_insn:
            return False, "Inserisci un'istruzione Assembly valida."
        if len(clean_insn) > 256 or any(ch in clean_insn for ch in ("\n", "\r", "\x00")):
            return False, "Istruzione non valida: consentita una sola riga Assembly (max 256 caratteri)."
        if re.search(r"(?:^|;)\s*\.", clean_insn):
            return False, "Direttive assembler (.incbin, .fill, .section, ecc.) non consentite per sicurezza."

        # Gestione esatta di salti condizionali, jmp e call (evita che GNU 'as' forzi 6 byte su salti corti da 2 byte)
        direct = cls._assemble_direct_branch(clean_insn, addr_int, orig_size)
        if direct is not None:
            return True, direct

        ok, msg = cls.check_tools()
        if not ok:
            return False, msg

        try:
            with tempfile.TemporaryDirectory(prefix="asm_patch_") as tmp_dir:
                src_path = os.path.join(tmp_dir, "patch.s")
                obj_path = os.path.join(tmp_dir, "patch.o")
                elf_path = os.path.join(tmp_dir, "patch.elf")
                bin_path = os.path.join(tmp_dir, "patch.bin")

                asm_source = (
                    ".intel_syntax noprefix\n"
                    ".text\n"
                    ".globl _start\n"
                    "_start:\n"
                    f"    {clean_insn}\n"
                )
                with open(src_path, "w", encoding="utf-8") as f:
                    f.write(asm_source)

                proc_as = subprocess.run(
                    ["as", "--64", "--fatal-warnings", "-o", obj_path, src_path],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc_as.returncode != 0:
                    err = "\n".join(proc_as.stderr.splitlines()[:4])
                    return False, f"Errore sintassi Assembly:\n{err}"

                # Linka in ELF (NON --oformat=binary!) per risolvere eventuali salti/call senza aggiungere zeri.
                # Se il linking fallisce (simbolo inesistente o salto fuori range ±2GB), blocca subito invece di emettere E9 00 00 00 00!
                target_for_objcopy = obj_path
                if shutil.which("ld"):
                    link_base = addr_int if addr_int else 0x400000
                    proc_ld = subprocess.run(
                        ["ld", "-Ttext", hex(link_base), "-e", "_start", "-o", elf_path, obj_path],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    if proc_ld.returncode != 0 or not os.path.isfile(elf_path):
                        err = "\n".join(proc_ld.stderr.splitlines()[:4]) or "Rilocazione non risolta o fuori range."
                        return False, f"Errore risoluzione indirizzo/simbolo:\n{err}"
                    target_for_objcopy = elf_path

                # Estrae SOLO i byte puri di .text
                proc_oc = subprocess.run(
                    ["objcopy", "-O", "binary", "-j", ".text", target_for_objcopy, bin_path],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc_oc.returncode != 0 or not os.path.isfile(bin_path):
                    return False, f"Errore estrazione byte:\n{proc_oc.stderr}"

                with open(bin_path, "rb") as f:
                    raw = list(f.read())

                if not raw:
                    return False, "Nessun byte generato dall'istruzione."
                if len(raw) > cls.MAX_X86_64_INSN_BYTES:
                    return False, f"Blocco sicurezza: generati {len(raw)} byte (max 15 per una singola istruzione)."
                return True, raw
        except subprocess.TimeoutExpired:
            return False, "Timeout assemblaggio istruzione (10s)."


class InstructionPatchDialog(_TkToplevel):
    """Finestra per modificare un'istruzione Assembly in RAM (es. and -> or, je -> jne, mov, nop)."""

    def __init__(
        self,
        parent: tk.Tk,
        addr_hex: str,
        orig_code: str,
        orig_size: int | None,
        on_apply,
        default_persist: bool = False,
        live_ram_available: bool = True,
        symbol_resolver=None,
        tr=None,
    ):
        super().__init__(parent)
        self.tr = tr
        mode_tag = "RAM + ELF" if live_ram_available else "Static ELF"
        title_str = (
            tr.t("dlg_patch_title", mode=mode_tag, addr=addr_hex)
            if tr
            else f"Patch Istruzione ({mode_tag}) — {addr_hex}"
        )
        self.title(title_str)
        self.minsize(560, 290)
        self.resizable(True, True)
        self.configure(bg=parent.cget("bg"))
        self.transient(parent)
        self.lift()
        self.focus_force()

        self.pad_nop_var = tk.BooleanVar(value=True)
        self.persist_var = tk.BooleanVar(value=bool(default_persist or not live_ram_available))
        self.live_ram_available = live_ram_available
        self.symbol_resolver = symbol_resolver
        self.addr_hex = addr_hex
        self.addr_int = int(addr_hex, 16)
        self.orig_size = orig_size if (orig_size and 0 < orig_size <= 15) else None
        self.on_apply = on_apply

        clean_orig = orig_code.split("  ;", 1)[0].split("#", 1)[0].strip()
        clean_orig = re.sub(r"\s*\[PATCH[^\]]*\]\s*$", "", clean_orig).strip()
        clean_orig = re.sub(r"\s+<[^>]+>$", "", clean_orig).strip()
        # Normalizza target esadecimali nudi di objdump (es. 'je 40127b' -> 'je 0x40127b')
        m_br = re.match(r"^([a-zA-Z]+)\s+([0-9a-fA-F]+)$", clean_orig)
        if m_br and m_br.group(1).lower() in (*AsmPatcher.JCC_SHORT_OPCODES.keys(), "jmp", "call"):
            clean_orig = f"{m_br.group(1)} 0x{m_br.group(2)}"

        self.insn_var = tk.StringVar(value=clean_orig)
        self.preview_var = tk.StringVar(value="Premi 'Anteprima Byte' o 'Applica Patch'.")

        self._build_ui(clean_orig)

    def _build_ui(self, clean_orig: str):
        t = self.tr.t if self.tr else None
        frm = ttk.Frame(self, padding=14)
        frm.pack(fill="both", expand=True)

        size_txt = f"{self.orig_size} byte" if self.orig_size else "N/D"
        ttk.Label(
            frm,
            text=f"{self.addr_hex}   |   Orig ({size_txt}): {clean_orig}",
            font=("Monospace", 9, "bold"),
        ).pack(anchor="w", pady=(0, 8))

        row_in = ttk.Frame(frm)
        row_in.pack(fill="x", pady=(0, 8))
        ttk.Label(row_in, text=(t("dlg_patch_new") if t else "Nuova istruzione:"), width=16).pack(side="left")
        ent = ttk.Entry(row_in, textvariable=self.insn_var, font=("Monospace", 10))
        ent.pack(side="left", fill="x", expand=True)
        ent.focus_set()
        ent.selection_range(0, "end")
        ent.bind("<Return>", lambda _: self._apply())

        quick = ttk.Frame(frm)
        quick.pack(fill="x", pady=(0, 8))
        ttk.Label(quick, text=(t("dlg_patch_quick") if t else "Rapidi:"), width=16).pack(side="left")
        ttk.Button(quick, text="and ↔ or", command=lambda: self._swap_mnemonic({"and": "or", "or": "and"})).pack(side="left", padx=(0, 4))
        ttk.Button(quick, text="add ↔ sub", command=lambda: self._swap_mnemonic({"add": "sub", "sub": "add"})).pack(side="left", padx=(0, 4))
        ttk.Button(
            quick,
            text=(t("dlg_patch_inv") if t else "Inverti salto"),
            command=lambda: self._swap_mnemonic({
                "je": "jne", "jne": "je", "jz": "jnz", "jnz": "jz",
                "jg": "jle", "jle": "jg", "jl": "jge", "jge": "jl",
                "ja": "jbe", "jbe": "ja", "jb": "jae", "jae": "jb",
                "js": "jns", "jns": "js",
            }),
        ).pack(side="left", padx=(0, 4))
        ttk.Button(quick, text="NOP", command=lambda: self.insn_var.set("nop")).pack(side="left")

        ttk.Checkbutton(
            frm,
            text=(t("dlg_patch_pad") if t else "Riempi con NOP (0x90) se la nuova istruzione è più corta dell'originale"),
            variable=self.pad_nop_var,
        ).pack(anchor="w", pady=(0, 6))

        chk_persist = ttk.Checkbutton(
            frm,
            text=(t("dlg_patch_persist") if t else "Salva nel Patch Manager persistente (riapplica a ogni avvio ed esportazione ELF)"),
            variable=self.persist_var,
        )
        chk_persist.pack(anchor="w", pady=(0, 6))
        if not self.live_ram_available:
            chk_persist.config(state="disabled")

        ttk.Label(frm, textvariable=self.preview_var, font=("Monospace", 8)).pack(anchor="w", pady=(0, 10))

        btns = ttk.Frame(frm)
        btns.pack(fill="x", side="bottom")
        ttk.Button(btns, text=(t("dlg_patch_preview") if t else "Anteprima Byte"), command=self._preview).pack(side="left")
        apply_lbl = t("dlg_patch_apply") if t else ("Applica Patch" if self.live_ram_available else "Salva Patch Statica")
        cancel_lbl = t("btn_cancel") if t else "Annulla"
        ttk.Button(btns, text=apply_lbl, style="Accent.TButton", command=self._apply).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text=cancel_lbl, command=self.destroy).pack(side="right")

    def _swap_mnemonic(self, mapping: dict[str, str]):
        parts = self.insn_var.get().strip().split(None, 1)
        if not parts:
            return
        mnem = parts[0].lower()
        if mnem in mapping:
            rest = f" {parts[1]}" if len(parts) > 1 else ""
            self.insn_var.set(f"{mapping[mnem]}{rest}")
            self._preview()

    def _resolve_symbols_in_insn(self, text: str) -> str:
        clean = re.sub(r"/\*.*?\*/", "", text).strip()
        if not self.symbol_resolver:
            return clean
        parts = clean.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in (*AsmPatcher.JCC_SHORT_OPCODES.keys(), "jmp", "call"):
            op = parts[1].strip()
            if not op.startswith("0x") and not re.fullmatch(r"[0-9a-fA-F]+", op):
                resolved = self.symbol_resolver(op)
                if resolved is not None:
                    return f"{parts[0]} {hex(resolved)}"
        return clean

    def _assemble_with_padding(self) -> list[int] | None:
        resolved_insn = self._resolve_symbols_in_insn(self.insn_var.get())
        ok, res = AsmPatcher.assemble(resolved_insn, self.addr_int, self.orig_size)
        if not ok:
            messagebox.showerror("Errore Assemblaggio", res, parent=self)
            return None

        raw_bytes = list(res)
        if self.orig_size and len(raw_bytes) < self.orig_size and self.pad_nop_var.get():
            raw_bytes.extend([0x90] * (self.orig_size - len(raw_bytes)))
        return raw_bytes

    def _preview(self):
        resolved_insn = self._resolve_symbols_in_insn(self.insn_var.get())
        ok, res = AsmPatcher.assemble(resolved_insn, self.addr_int, self.orig_size)
        if not ok:
            self.preview_var.set(f"Errore: {res.splitlines()[-1]}")
            return
        raw = list(res)
        hex_str = " ".join(f"{b:02x}" for b in raw)
        if self.orig_size and len(raw) > self.orig_size:
            self.preview_var.set(f"⚠ {len(raw)} byte (originale {self.orig_size} byte — sovrascrive la successiva!): {hex_str}")
        elif self.orig_size and len(raw) < self.orig_size and self.pad_nop_var.get():
            pad = self.orig_size - len(raw)
            self.preview_var.set(f"OK: {len(raw)} byte + {pad} NOP -> {hex_str}" + " 90" * pad)
        else:
            self.preview_var.set(f"OK ({len(raw)} byte): {hex_str}")

    def _apply(self):
        raw_bytes = self._assemble_with_padding()
        if not raw_bytes:
            return

        if self.orig_size and len(raw_bytes) > self.orig_size:
            proceed = messagebox.askyesno(
                "Istruzione più lunga",
                f"La nuova istruzione occupa {len(raw_bytes)} byte, mentre l'originale ne occupava {self.orig_size}.\n"
                "Sovrascriverà parte dell'istruzione successiva.\n\nVuoi applicare comunque la patch?",
                parent=self,
            )
            if not proceed:
                return

        self.on_apply(self.addr_hex, raw_bytes, self.insn_var.get().strip(), bool(self.persist_var.get()))
        self.destroy()