"""Palette Dark/Light Tech condivise e selezione font monospace statico (zero dipendenze Tkinter)."""

from __future__ import annotations

import shutil
import subprocess

_MONO_FONT_CACHE: str | None = None
_PREFERRED_MONO_FONTS = (
    "Source Code Pro",
    "JetBrains Mono",
    "Fira Code",
    "Cascadia Code",
    "Liberation Mono",
    "Ubuntu Mono",
    "DejaVu Sans Mono",
    "Courier 10 Pitch",
)


def get_mono_font_family() -> str:
    """Seleziona un font monospace statico compatto disponibile sul sistema."""
    global _MONO_FONT_CACHE
    if _MONO_FONT_CACHE is not None:
        return _MONO_FONT_CACHE
    fc_list = shutil.which("fc-list")
    if fc_list:
        try:
            proc = subprocess.run([fc_list, ":family"], capture_output=True, text=True, timeout=2)
            if proc.returncode == 0 and proc.stdout:
                avail = {ln.strip() for ln in proc.stdout.splitlines() if ln.strip()}
                for fam in _PREFERRED_MONO_FONTS:
                    if any(fam in a for a in avail):
                        _MONO_FONT_CACHE = fam
                        return fam
        except Exception:
            pass
    _MONO_FONT_CACHE = "Source Code Pro"
    return _MONO_FONT_CACHE


PALETTES = {
    "dark": {
        "bg_app": "#0B0F19",
        "bg_header": "#0F1624",
        "bg_surface": "#131C2E",
        "bg_elevated": "#1A263D",
        "bg_console": "#080C14",
        "bg_banner_sec": "#11192A",
        "fg_banner_sec": "#CBD5E1",
        "border": "#23324D",
        "border_strong": "#33476B",
        "text_main": "#F1F5F9",
        "text_muted": "#8B9BB4",
        "accent": "#3B82F6",
        "accent_hover": "#2563EB",
        "accent_soft": "#172554",
        "accent_fg": "#93C5FD",
        "orange": "#F97316",
        "orange_hover": "#EA580C",
        "orange_soft": "#431407",
        "orange_fg": "#FDBA74",
        "success_bg": "#064E3B",
        "success_fg": "#6EE7B7",
        "pc_bg": "#064E3B",
        "bp_bg": "#4C1D24",
        "bp_pending_bg": "#45270A",
        "patch_bg": "#2E1065",
        "patch_fg": "#D8B4FE",
        "patch_off_fg": "#94A3B8",
        "user_cmt_fg": "#2DD4BF",
        "sym_fg": "#60A5FA",
        "sel_bg": "#1E3A5F",
        "search_bg": "#CA8A04",
        "search_fg": "#FFFFFF",
        "func_bg": "#162238",
        "func_fg": "#60A5FA",
        "tree_sel_bg": "#1D4ED8",
        "tree_sel_fg": "#FFFFFF",
        "btn_active": "#243452",
        "btn_pressed": "#2E4268",
        "asm_addr": "#64748B",
        "asm_reg": "#93C5FD",
        "asm_num": "#34D399",
        "asm_cmt": "#64748B",
        "asm_colors": {
            "stack_param": "#60A5FA",
            "data_move": "#2DD4BF",
            "alu_logic": "#F472B6",
            "compare": "#FBBF24",
            "control_flow": "#FB923C",
        },
        "c_kw": "#F472B6",
        "c_type": "#60A5FA",
        "c_str": "#FBBF24",
        "c_num": "#34D399",
        "c_cmt": "#64748B",
        "flag_on_bg": "#065F46",
        "flag_on_fg": "#A7F3D0",
        "flag_off_bg": "#1A263D",
        "flag_off_fg": "#64748B",
    },
    "light": {
        "bg_app": "#F1F5F9",
        "bg_header": "#E2E8F0",
        "bg_surface": "#FFFFFF",
        "bg_elevated": "#F8FAFC",
        "bg_console": "#0F172A",
        "bg_banner_sec": "#E2E8F0",
        "fg_banner_sec": "#1E293B",
        "border": "#CBD5E1",
        "border_strong": "#94A3B8",
        "text_main": "#0F172A",
        "text_muted": "#475569",
        "accent": "#2563EB",
        "accent_hover": "#1D4ED8",
        "accent_soft": "#DBEAFE",
        "accent_fg": "#1E40AF",
        "orange": "#EA580C",
        "orange_hover": "#C2410C",
        "orange_soft": "#FFEDD5",
        "orange_fg": "#9A3412",
        "success_bg": "#DCFCE7",
        "success_fg": "#166534",
        "pc_bg": "#BBF7D0",
        "bp_bg": "#FEE2E2",
        "bp_pending_bg": "#FFEDD5",
        "patch_bg": "#EDE9FE",
        "patch_fg": "#6D28D9",
        "patch_off_fg": "#64748B",
        "user_cmt_fg": "#0F766E",
        "sym_fg": "#1D4ED8",
        "sel_bg": "#DBEAFE",
        "search_bg": "#FDE68A",
        "search_fg": "#000000",
        "func_bg": "#EFF6FF",
        "func_fg": "#1D4ED8",
        "tree_sel_bg": "#2563EB",
        "tree_sel_fg": "#FFFFFF",
        "btn_active": "#E2E8F0",
        "btn_pressed": "#CBD5E1",
        "asm_addr": "#64748B",
        "asm_reg": "#1E3A8A",
        "asm_num": "#15803D",
        "asm_cmt": "#6B7280",
        "asm_colors": {
            "stack_param": "#2563EB",
            "data_move": "#0D9488",
            "alu_logic": "#9D174D",
            "compare": "#B45309",
            "control_flow": "#EA580C",
        },
        "c_kw": "#9D174D",
        "c_type": "#2563EB",
        "c_str": "#B45309",
        "c_num": "#15803D",
        "c_cmt": "#64748B",
        "flag_on_bg": "#DCFCE7",
        "flag_on_fg": "#166534",
        "flag_off_bg": "#E2E8F0",
        "flag_off_fg": "#475569",
    },
}


def get_palette(theme_name: str = "dark") -> dict:
    return PALETTES.get(theme_name, PALETTES["dark"])
