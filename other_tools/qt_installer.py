"""Rilevamento OS e installer guidato Qt 6 (PySide6) all'avvio di Kitsune.

Se PySide6 (Qt 6) non è installato, blocca l'avvio dell'interfaccia Tkinter
mostrando un popup chiaro che:
- consiglia fortemente di passare all'interfaccia Qt 6 (dockable, HiDPI, 13"/27"),
- rileva automaticamente il sistema operativo / package manager (Fedora dnf,
  Debian/Ubuntu apt, Arch pacman, openSUSE zypper, oppure pip),
- avvisa esplicitamente che l'installazione di sistema richiede privilegi di root
  (usando `pkexec` su desktop Linux con flag non interattivo `-y` / `--noconfirm`),
- mostra il comando manuale copiabile in 1 click per chi preferisce installarlo da terminale.
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
from typing import List, Optional


@dataclass(frozen=True)
class QtInstallPlan:
    distro_label: str
    pkg_manager: str
    cmd: List[str]
    manual_cmd: str
    pip_cmd: str
    needs_root: bool


def is_qt6_available() -> bool:
    """Verifica rapidamente se PySide6 (Qt 6) è installato e importabile."""
    if importlib.util.find_spec("PySide6") is None:
        return False
    try:
        import PySide6.QtWidgets  # noqa: F401
        return True
    except Exception:
        return False


def _read_os_release() -> dict[str, str]:
    info: dict[str, str] = {}
    p = Path("/etc/os-release")
    if not p.is_file():
        return info
    try:
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            info[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return info


def detect_os_qt6_plan(
    os_release: Optional[dict[str, str]] = None,
    which_fn=shutil.which,
    platform_str: Optional[str] = None,
) -> QtInstallPlan:
    """Rileva il sistema operativo/distro e costruisce il comando non interattivo (-y) per installare Qt 6."""
    plat = platform_str if platform_str is not None else sys.platform
    pip_cmd = f"{sys.executable} -m pip install PySide6"

    if plat.startswith("linux"):
        rel = os_release if os_release is not None else _read_os_release()
        pretty = rel.get("PRETTY_NAME") or rel.get("NAME") or "Linux"
        id_all = f"{rel.get('ID', '')} {rel.get('ID_LIKE', '')}".lower()

        if "fedora" in id_all or "rhel" in id_all or "centos" in id_all or "rocky" in id_all or "alma" in id_all or which_fn("dnf"):
            if which_fn("dnf"):
                return QtInstallPlan(
                    distro_label=f"{pretty} (dnf)",
                    pkg_manager="dnf",
                    cmd=["dnf", "install", "-y", "python3-pyside6"],
                    manual_cmd="sudo dnf install -y python3-pyside6",
                    pip_cmd=pip_cmd,
                    needs_root=True,
                )

        if "debian" in id_all or "ubuntu" in id_all or "mint" in id_all or "kali" in id_all or which_fn("apt-get"):
            if which_fn("apt-get"):
                return QtInstallPlan(
                    distro_label=f"{pretty} (apt)",
                    pkg_manager="apt-get",
                    cmd=[
                        "sh",
                        "-c",
                        "DEBIAN_FRONTEND=noninteractive apt-get update && "
                        "DEBIAN_FRONTEND=noninteractive apt-get install -y "
                        "python3-pyside6.qtwidgets python3-pyside6.qtgui python3-pyside6.qtcore",
                    ],
                    manual_cmd=(
                        "sudo apt-get update && sudo apt-get install -y "
                        "python3-pyside6.qtwidgets python3-pyside6.qtgui python3-pyside6.qtcore"
                    ),
                    pip_cmd=pip_cmd,
                    needs_root=True,
                )

        if "arch" in id_all or "manjaro" in id_all or "endeavour" in id_all or which_fn("pacman"):
            if which_fn("pacman"):
                return QtInstallPlan(
                    distro_label=f"{pretty} (pacman)",
                    pkg_manager="pacman",
                    cmd=["pacman", "-S", "--needed", "--noconfirm", "pyside6"],
                    manual_cmd="sudo pacman -S --needed --noconfirm pyside6",
                    pip_cmd=pip_cmd,
                    needs_root=True,
                )

        if "suse" in id_all or which_fn("zypper"):
            if which_fn("zypper"):
                return QtInstallPlan(
                    distro_label=f"{pretty} (zypper)",
                    pkg_manager="zypper",
                    cmd=["zypper", "--non-interactive", "install", "python3-pyside6"],
                    manual_cmd="sudo zypper --non-interactive install python3-pyside6",
                    pip_cmd=pip_cmd,
                    needs_root=True,
                )

    # Fallback universale (Windows, macOS o distro Linux senza pacchetto noto)
    os_lbl = "Windows" if plat.startswith("win") else ("macOS" if plat == "darwin" else "Python (pip)")
    return QtInstallPlan(
        distro_label=f"{os_lbl} (pip)",
        pkg_manager="pip",
        cmd=[sys.executable, "-m", "pip", "install", "PySide6"],
        manual_cmd=pip_cmd,
        pip_cmd=pip_cmd,
        needs_root=False,
    )


def build_elevated_command(plan: QtInstallPlan, which_fn=shutil.which) -> tuple[Optional[List[str]], str]:
    """Costruisce il comando eseguibile via subprocess, elevando con `pkexec` se serve root."""
    if not plan.needs_root:
        return list(plan.cmd), ""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return list(plan.cmd), ""
    pkexec = which_fn("pkexec")
    if pkexec:
        return [pkexec] + list(plan.cmd), ""
    return None, (
        "pkexec non disponibile per richiedere i privilegi di root graficamente.\n"
        f"Esegui manualmente nel terminale:\n  {plan.manual_cmd}"
    )


def _prompt_qt6_cli(plan: QtInstallPlan, is_it: bool) -> str:
    """Fallback testuale pulito quando tkinter o il display grafico non sono disponibili."""
    print()
    if is_it:
        print("🦊 Kitsune richiede Qt 6 (PySide6) — interfaccia grafica principale.")
        print(f"   Sistema rilevato : {plan.distro_label}")
        if plan.needs_root:
            print("   Nota privilegi   : l'installazione di sistema richiede privilegi di root (sudo/pkexec).")
        print(f"   Comando manuale  : {plan.manual_cmd}")
    else:
        print("🦊 Kitsune requires Qt 6 (PySide6) — primary graphical interface.")
        print(f"   Detected system  : {plan.distro_label}")
        if plan.needs_root:
            print("   Root notice      : system installation requires root privileges (sudo/pkexec).")
        print(f"   Manual command   : {plan.manual_cmd}")

    if not sys.stdin or not sys.stdin.isatty():
        return "exit"

    prompt = "Installare Qt 6 (PySide6) ora? [s/N]: " if is_it else "Install Qt 6 (PySide6) now? [y/N]: "
    try:
        ans = input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return "exit"
    if ans not in ("s", "si", "sì", "y", "yes"):
        return "exit"

    cmd = list(plan.cmd)
    if plan.needs_root and os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if not sudo:
            print(f"[!] sudo non trovato. Esegui manualmente: {plan.manual_cmd}")
            return "exit"
        cmd = [sudo] + cmd

    try:
        proc = subprocess.run(cmd)
        if proc.returncode == 0 and is_qt6_available():
            print("✅ Qt 6 (PySide6) installato con successo!" if is_it else "✅ Qt 6 (PySide6) installed successfully!")
            return "installed"
        print(f"❌ Installazione terminata con codice {proc.returncode}. Comando manuale: {plan.manual_cmd}")
    except Exception as exc:
        print(f"❌ Errore installazione Qt 6: {exc}")
    return "exit"


def prompt_qt6_install_if_missing(config=None, lang: str = "it", force_show: bool = False) -> str:
    """Mostra il popup bloccante di raccomandazione e installazione Qt 6 prima di avviare l'app.

    Ritorna:
      - "installed"   : Qt 6 è stato installato con successo (rilancia/apri subito in Qt 6!)
      - "exit"        : l'utente ha chiuso/annullato l'avvio
    """
    if not force_show and is_qt6_available():
        return "installed"

    plan = detect_os_qt6_plan()
    is_it = (lang or "it").lower().startswith("it")

    try:
        import tkinter as tk
        from tkinter import scrolledtext, ttk
        win = tk.Tk()
    except Exception:
        return _prompt_qt6_cli(plan, is_it)

    from other_tools.theme_palette import get_palette

    theme_name = config.get("theme", "dark") if config is not None else "dark"
    p = get_palette(theme_name)

    result = {"action": "exit"}
    installing = {"active": False}

    win.title("🦊 Kitsune — Consigliato Qt 6 (PySide6)" if is_it else "🦊 Kitsune — Qt 6 (PySide6) Recommended")
    win.geometry("680x500")
    win.minsize(600, 440)
    win.configure(bg=p["bg_app"])

    # Centra la finestra sullo schermo
    win.update_idletasks()
    sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
    win.geometry(f"680x500+{(sw - 680) // 2}+{(sh - 500) // 2}")

    # Header
    hdr = tk.Frame(win, bg=p["bg_header"], padx=16, pady=12)
    hdr.pack(fill=tk.X)
    tk.Label(
        hdr,
        text=(
            "🦊 Ti consigliamo vivamente di utilizzare Kitsune in Qt 6 (PySide6)!"
            if is_it
            else "🦊 We strongly recommend running Kitsune with Qt 6 (PySide6)!"
        ),
        bg=p["bg_header"],
        fg=p["orange_fg"],
        font=("Sans", 11, "bold"),
        anchor="w",
        wraplength=640,
        justify="left",
    ).pack(fill=tk.X)
    tk.Label(
        hdr,
        text=(
            "L'interfaccia Qt 6 offre pannelli dockable (perfetta sia su 13\" sia su 27\"/4K), "
            "grafo CFG fluido, HiDPI nativo e prestazioni superiori. Vuoi installarla ora?"
            if is_it
            else "The Qt 6 UI offers dockable panels (ideal on both 13\" and 27\"/4K monitors), "
            "smooth CFG rendering, native HiDPI, and faster performance. Install it now?"
        ),
        bg=p["bg_header"],
        fg=p["text_main"],
        font=("Sans", 9),
        anchor="w",
        wraplength=640,
        justify="left",
    ).pack(fill=tk.X, pady=(4, 0))

    body = tk.Frame(win, bg=p["bg_app"], padx=16, pady=10)
    body.pack(fill=tk.BOTH, expand=True)

    # Info OS + avviso root
    tk.Label(
        body,
        text=(
            f"🖥 Sistema rilevato: {plan.distro_label}"
            if is_it
            else f"🖥 Detected system: {plan.distro_label}"
        ),
        bg=p["bg_app"],
        fg=p["accent_fg"],
        font=("Sans", 9, "bold"),
        anchor="w",
    ).pack(fill=tk.X)

    if plan.needs_root:
        tk.Label(
            body,
            text=(
                "🔐 Nota privilegi Root: per installare automaticamente Qt 6 a livello di sistema ho bisogno "
                "dei privilegi di root (ti verrà chiesta la password di amministratore). "
                "In alternativa puoi installarlo manualmente copiando il comando qui sotto."
                if is_it
                else "🔐 Root privileges notice: automatic system installation requires root privileges "
                "(you will be prompted for your administrator password). "
                "Alternatively, copy and run the manual command below."
            ),
            bg=p["bg_surface"],
            fg=p["orange_fg"],
            font=("Sans", 8, "bold"),
            anchor="w",
            justify="left",
            wraplength=630,
            padx=10,
            pady=6,
        ).pack(fill=tk.X, pady=(6, 8))

    # Box comando manuale + copia
    tk.Label(
        body,
        text="Comando manuale:" if is_it else "Manual command:",
        bg=p["bg_app"],
        fg=p["text_muted"],
        font=("Sans", 8, "bold"),
        anchor="w",
    ).pack(fill=tk.X)

    cmd_row = tk.Frame(body, bg=p["bg_app"])
    cmd_row.pack(fill=tk.X, pady=(2, 8))
    cmd_var = tk.StringVar(value=plan.manual_cmd)
    cmd_ent = tk.Entry(
        cmd_row,
        textvariable=cmd_var,
        bg=p["bg_console"],
        fg=p["text_main"],
        readonlybackground=p["bg_console"],
        font=("Monospace", 9),
        relief=tk.FLAT,
        state="readonly",
    )
    cmd_ent.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=4, padx=(0, 6))

    status_var = tk.StringVar(
        value=(
            f"Alternativa senza root (virtualenv/pip): {plan.pip_cmd}"
            if is_it
            else f"Non-root alternative (virtualenv/pip): {plan.pip_cmd}"
        )
    )

    def _copy_cmd():
        win.clipboard_clear()
        win.clipboard_append(plan.manual_cmd)
        status_var.set("✅ Comando copiato negli appunti!" if is_it else "✅ Command copied to clipboard!")

    ttk.Button(cmd_row, text="📋 Copia" if is_it else "📋 Copy", command=_copy_cmd).pack(side=tk.RIGHT)

    tk.Label(
        body,
        textvariable=status_var,
        bg=p["bg_app"],
        fg=p["text_muted"],
        font=("Monospace", 8),
        anchor="w",
        wraplength=635,
        justify="left",
    ).pack(fill=tk.X, pady=(0, 6))

    prog = ttk.Progressbar(body, mode="indeterminate")
    prog.pack(fill=tk.X, pady=(0, 6))

    log_box = scrolledtext.ScrolledText(
        body,
        bg=p["bg_console"],
        fg=p["text_main"],
        font=("Monospace", 8),
        height=7,
        relief=tk.FLAT,
        state=tk.DISABLED,
    )
    log_box.pack(fill=tk.BOTH, expand=True)

    def _append_log(txt: str):
        log_box.config(state=tk.NORMAL)
        log_box.insert(tk.END, txt)
        log_box.see(tk.END)
        log_box.config(state=tk.DISABLED)

    btns = tk.Frame(win, bg=p["bg_header"], padx=16, pady=10)
    btns.pack(fill=tk.X)

    btn_install = ttk.Button(
        btns,
        text=(
            "⚡ Installa Qt 6 ora (Root)" if (is_it and plan.needs_root)
            else ("⚡ Installa Qt 6 ora" if is_it else ("⚡ Install Qt 6 now (Root)" if plan.needs_root else "⚡ Install Qt 6 now"))
        ),
        style="Accent.TButton",
    )
    btn_install.pack(side=tk.LEFT, padx=(0, 8))

    def _finish(act: str):
        if installing["active"]:
            return
        result["action"] = act
        win.destroy()

    btn_exit = ttk.Button(
        btns,
        text="Esci" if is_it else "Exit",
        command=lambda: _finish("exit"),
    )
    btn_exit.pack(side=tk.RIGHT)

    def _run_install():
        if installing["active"]:
            return
        exec_cmd, err_msg = build_elevated_command(plan)
        if exec_cmd is None:
            _append_log(f"[INFO] {err_msg}\n")
            status_var.set("⚠ Usa il comando manuale qui sopra nel terminale." if is_it else "⚠ Please run the manual command above in a terminal.")
            return

        installing["active"] = True
        btn_install.config(state="disabled")
        btn_exit.config(state="disabled")
        prog.start(12)
        status_var.set("⏳ Installazione di Qt 6 in corso… (attendi il completamento)" if is_it else "⏳ Installing Qt 6… (please wait)")
        _append_log(f"$ {' '.join(exec_cmd)}\n")

        def _worker():
            rc = -1
            try:
                proc = subprocess.Popen(
                    exec_cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    errors="replace",
                )
                assert proc.stdout is not None
                for line in proc.stdout:
                    win.after(0, _append_log, line)
                rc = proc.wait()
            except Exception as exc:
                win.after(0, _append_log, f"\n[ERRORE] {exc}\n")
                rc = -1

            def _done():
                installing["active"] = False
                prog.stop()
                btn_exit.config(state="normal")
                if rc == 0 and is_qt6_available():
                    status_var.set("✅ Qt 6 installato! Avvio interfaccia Qt 6…" if is_it else "✅ Qt 6 installed! Launching Qt 6 UI…")
                    _append_log("\n✅ Installazione completata con successo!\n" if is_it else "\n✅ Installation completed successfully!\n")
                    result["action"] = "installed"
                    win.after(700, win.destroy)
                else:
                    btn_install.config(state="normal")
                    status_var.set(
                        f"❌ Installazione non riuscita (exit={rc}). Puoi usare il comando manuale sopra."
                        if is_it
                        else f"❌ Installation failed (exit={rc}). You can run the manual command above."
                    )

            win.after(0, _done)

        threading.Thread(target=_worker, daemon=True, name="Qt6-Installer").start()

    btn_install.config(command=_run_install)
    win.protocol("WM_DELETE_WINDOW", lambda: _finish("exit"))
    win.mainloop()
    return result["action"]
