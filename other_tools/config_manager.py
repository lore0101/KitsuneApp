from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError:
    tk = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    messagebox = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]

_TkToplevel = tk.Toplevel if tk is not None else object

from ghidra_backend.decompiler import GhidraDecompiler
from .i18n import LANGUAGES, Translator
from .proton_engine import ProtonRunner

DEFAULT_CONFIG = {
    "theme": "dark",           # "dark" (default Kitsune) | "light"
    "language": "it",          # Una delle 20 lingue in i18n.LANGUAGES
    "ghidra_path": "",
    "proton_path": "",
    "last_binary_dir": "",
    "font_size": 10,
    "start_fullscreen": False,
    "auto_decompile": False,
    "ghidra_timeout": 120,
}


class ConfigManager:
    """Gestisce il salvataggio e il caricamento di conf/settings.json."""

    def __init__(self, base_dir: Path | None = None):
        root_dir = Path(base_dir) if base_dir else Path(__file__).resolve().parent.parent
        self.conf_dir = root_dir / "conf"
        self.conf_file = self.conf_dir / "settings.json"
        self.data = dict(DEFAULT_CONFIG)
        self.load()

    def load(self) -> dict:
        self.conf_dir.mkdir(parents=True, exist_ok=True)
        if not self.conf_file.is_file():
            detected = GhidraDecompiler.find_analyze_headless()
            if detected:
                self.data["ghidra_path"] = detected
            self.save()
            return self.data

        try:
            with open(self.conf_file, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                self.data = {**DEFAULT_CONFIG, **loaded}
        except json.JSONDecodeError:
            try:
                shutil.copy2(self.conf_file, self.conf_file.with_suffix(".json.corrupt.bak"))
            except OSError:
                pass
            self.data = dict(DEFAULT_CONFIG)
        except Exception:
            self.data = dict(DEFAULT_CONFIG)

        if not self.data.get("ghidra_path"):
            detected = GhidraDecompiler.find_analyze_headless()
            if detected:
                self.data["ghidra_path"] = detected
        if not self.data.get("proton_path"):
            rt = ProtonRunner.find_runtime()
            if rt is not None:
                self.data["proton_path"] = rt.root_dir
        return self.data

    def save(self):
        self.conf_dir.mkdir(parents=True, exist_ok=True)
        tmp_file = self.conf_file.with_suffix(".json.tmp")
        payload = json.dumps(self.data, indent=2, ensure_ascii=False)
        tmp_file.write_text(payload, encoding="utf-8")
        os.replace(tmp_file, self.conf_file)

    def get(self, key: str, default=None):
        return self.data.get(key, default)

    def set(self, key: str, value, auto_save: bool = True):
        self.data[key] = value
        if auto_save:
            self.save()


class SettingsDialog(_TkToplevel):
    """Finestra grafica per modificare tema, lingua (20 lingue), percorsi e opzioni."""

    def __init__(self, parent: tk.Tk, config_mgr: ConfigManager, on_save_callback):
        super().__init__(parent)
        self.config_mgr = config_mgr
        self.on_save_callback = on_save_callback
        self.tr = Translator(config_mgr.get("language", "it"))

        self.title(self.tr.t("set_title"))
        self.minsize(620, 500)
        self.resizable(True, True)
        self.configure(bg=parent.cget("bg"))
        self.transient(parent)
        self.lift()
        self.focus_force()
        
        self.theme_var = tk.StringVar(value=config_mgr.get("theme", "dark"))
        self.ghidra_var = tk.StringVar(value=config_mgr.get("ghidra_path", ""))
        self.proton_var = tk.StringVar(value=config_mgr.get("proton_path", ""))
        self.bin_dir_var = tk.StringVar(value=config_mgr.get("last_binary_dir", ""))
        self.font_size_var = tk.IntVar(value=int(config_mgr.get("font_size", 10)))
        self.fullscreen_var = tk.BooleanVar(value=bool(config_mgr.get("start_fullscreen", False)))
        self.auto_decomp_var = tk.BooleanVar(value=bool(config_mgr.get("auto_decompile", False)))
        self.timeout_var = tk.IntVar(value=int(config_mgr.get("ghidra_timeout", 120)))

        # Mappa "Italiano (it)" <-> "it"
        self.lang_display_to_code = {f"{name} ({code})": code for code, name in LANGUAGES.items()}
        cur_code = config_mgr.get("language", "it")
        cur_display = f"{LANGUAGES.get(cur_code, 'Italiano')} ({cur_code})"
        self.lang_var = tk.StringVar(value=cur_display)

        self._build_ui()

    def _build_ui(self):
        t = self.tr.t
        container = ttk.Frame(self, padding=14)
        container.pack(fill="both", expand=True)

        # 1. Aspetto, Tema & Lingua
        sec_ui = ttk.LabelFrame(container, text=t("set_sec_ui"), padding=10)
        sec_ui.pack(fill="x", pady=(0, 10))

        row_theme = ttk.Frame(sec_ui)
        row_theme.pack(fill="x", pady=(0, 6))
        ttk.Label(row_theme, text=t("set_theme")).pack(side="left", padx=(0, 12))
        ttk.Radiobutton(row_theme, text=t("set_light"), variable=self.theme_var, value="light").pack(side="left", padx=(0, 14))
        ttk.Radiobutton(row_theme, text=t("set_dark"), variable=self.theme_var, value="dark").pack(side="left")

        row_lang = ttk.Frame(sec_ui)
        row_lang.pack(fill="x", pady=(0, 6))
        ttk.Label(row_lang, text=t("set_lang")).pack(side="left", padx=(0, 10))
        lang_combo = ttk.Combobox(
            row_lang,
            textvariable=self.lang_var,
            values=list(self.lang_display_to_code.keys()),
            state="readonly",
            width=26,
        )
        lang_combo.pack(side="left")

        row_font = ttk.Frame(sec_ui)
        row_font.pack(fill="x")
        ttk.Label(row_font, text=t("set_font")).pack(side="left", padx=(0, 8))
        ttk.Spinbox(row_font, from_=7, to=20, textvariable=self.font_size_var, width=5).pack(side="left", padx=(0, 20))
        ttk.Checkbutton(row_font, text=t("set_fullscreen"), variable=self.fullscreen_var).pack(side="left")

        # 2. Percorsi
        sec_paths = ttk.LabelFrame(container, text=t("set_sec_paths"), padding=10)
        sec_paths.pack(fill="x", pady=(0, 10))

        row_g = ttk.Frame(sec_paths)
        row_g.pack(fill="x", pady=(0, 6))
        ttk.Label(row_g, text="Ghidra:", width=16).pack(side="left")
        ttk.Entry(row_g, textvariable=self.ghidra_var).pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(row_g, text=t("set_browse"), command=self._browse_ghidra).pack(side="right")

        row_p = ttk.Frame(sec_paths)
        row_p.pack(fill="x", pady=(0, 6))
        ttk.Label(row_p, text="Proton / Wine:", width=16).pack(side="left")
        detected_rts = [rt.root_dir for rt in ProtonRunner.list_runtimes(self.proton_var.get() or None)]
        ttk.Combobox(row_p, textvariable=self.proton_var, values=detected_rts).pack(
            side="left", fill="x", expand=True, padx=(0, 6)
        )
        ttk.Button(row_p, text=t("set_browse"), command=self._browse_proton).pack(side="right")

        row_b = ttk.Frame(sec_paths)
        row_b.pack(fill="x")
        ttk.Label(row_b, text=t("set_bin_dir"), width=16).pack(side="left")
        ttk.Entry(row_b, textvariable=self.bin_dir_var).pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(row_b, text=t("set_browse"), command=self._browse_bin_dir).pack(side="right")

        # 3. Comportamento Ghidra
        sec_beh = ttk.LabelFrame(container, text=t("set_sec_beh"), padding=10)
        sec_beh.pack(fill="x", pady=(0, 10))

        ttk.Checkbutton(sec_beh, text=t("set_auto_decomp"), variable=self.auto_decomp_var).pack(anchor="w")

        row_to = ttk.Frame(sec_beh)
        row_to.pack(fill="x", pady=(6, 0))
        ttk.Label(row_to, text=t("set_timeout")).pack(side="left", padx=(0, 8))
        ttk.Spinbox(row_to, from_=30, to=600, increment=10, textvariable=self.timeout_var, width=6).pack(side="left")

        ttk.Label(container, text=f"{self.config_mgr.conf_file}", font=("Monospace", 8)).pack(anchor="w", pady=(0, 8))

        btn_bar = ttk.Frame(container)
        btn_bar.pack(fill="x", side="bottom")
        ttk.Button(btn_bar, text=t("btn_save"), style="Accent.TButton", command=self._save).pack(side="right", padx=(6, 0))
        ttk.Button(btn_bar, text=t("btn_cancel"), command=self.destroy).pack(side="right")

    def _browse_ghidra(self):
        folder = filedialog.askdirectory(title="Ghidra (es. ghidra_11.x_PUBLIC)", parent=self)
        if not folder:
            return
        found = GhidraDecompiler.find_analyze_headless(folder)
        if found:
            self.ghidra_var.set(found)
        else:
            messagebox.showwarning("Ghidra", "support/analyzeHeadless not found.", parent=self)

    def _browse_proton(self):
        folder = filedialog.askdirectory(title="Cartella Proton (es. Proton - Experimental / GE-Proton) o Wine", parent=self)
        if not folder:
            return
        rt = ProtonRunner.find_runtime(folder)
        if rt is not None:
            self.proton_var.set(rt.root_dir)
        else:
            messagebox.showwarning(
                "Proton / Wine",
                "winedbg non trovato in questa cartella (atteso files/bin/winedbg o bin/winedbg).",
                parent=self,
            )

    def _browse_bin_dir(self):
        folder = filedialog.askdirectory(parent=self)
        if folder:
            self.bin_dir_var.set(folder)

    def _save(self):
        self.config_mgr.data["theme"] = self.theme_var.get()
        self.config_mgr.data["language"] = self.lang_display_to_code.get(self.lang_var.get(), "en")
        self.config_mgr.data["ghidra_path"] = self.ghidra_var.get().strip()
        self.config_mgr.data["proton_path"] = self.proton_var.get().strip()
        self.config_mgr.data["last_binary_dir"] = self.bin_dir_var.get().strip()
        self.config_mgr.data["font_size"] = max(7, min(20, int(self.font_size_var.get())))
        self.config_mgr.data["start_fullscreen"] = bool(self.fullscreen_var.get())
        self.config_mgr.data["auto_decompile"] = bool(self.auto_decomp_var.get())
        self.config_mgr.data["ghidra_timeout"] = max(30, min(600, int(self.timeout_var.get())))
        self.config_mgr.save()

        if self.on_save_callback:
            self.on_save_callback()
        self.destroy()