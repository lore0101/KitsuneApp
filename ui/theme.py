import re
from tkinter import font as tkfont, ttk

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
    "TkFixedFont",
)


def get_mono_font_family() -> str:
    """Seleziona un font monospace statico compatto (evita Variable Font come Noto Sans Mono che su Tk 9 allargano il tracking)."""
    global _MONO_FONT_CACHE
    if _MONO_FONT_CACHE is not None:
        return _MONO_FONT_CACHE
    try:
        avail = set(tkfont.families())
        for fam in _PREFERRED_MONO_FONTS:
            if fam in avail:
                _MONO_FONT_CACHE = fam
                return fam
    except Exception:
        pass
    return "Source Code Pro"

PALETTES = {
    "dark": {
        "bg_app": "#0B0F19",         # Deep Obsidian Canvas
        "bg_header": "#0F1624",      # Top Command Bar & Footer
        "bg_surface": "#131C2E",     # Code & Primary Panel Surface
        "bg_elevated": "#1A263D",    # Cards, Inputs, Secondary Buttons, Active Pills
        "bg_console": "#080C14",     # High-Contrast Terminal & GDB Console
        "bg_banner_sec": "#11192A",  # Contextual Inspector Strip
        "fg_banner_sec": "#CBD5E1",
        "border": "#23324D",         # Subtle 1px Structural Hairline
        "border_strong": "#33476B",
        "text_main": "#F1F5F9",
        "text_muted": "#8B9BB4",
        # Dual-Soul Kitsune Brand Colors: Cyber Blue (Static) + Fox Orange (Dynamic)
        "accent": "#3B82F6",
        "accent_hover": "#2563EB",
        "accent_soft": "#172554",
        "accent_fg": "#93C5FD",
        "orange": "#F97316",
        "orange_hover": "#EA580C",
        "orange_soft": "#431407",
        "orange_fg": "#FDBA74",
        # Execution & Semantic Highlights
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
        # Syntax Highlighting (Dark Tech High Readability)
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

ASM_COLOR_SCHEME = {
    "stack_param": {
        "label": "Stack",
        "mnemonics": {"push", "pop", "lea", "enter", "leave"},
    },
    "data_move": {
        "label": "Move",
        "mnemonics": {"mov", "movabs", "movzx", "movsx", "movsxd", "cmove", "cmovne", "xchg", "cdqe"},
    },
    "alu_logic": {
        "label": "ALU",
        "mnemonics": {
            "add", "sub", "imul", "mul", "idiv", "div", "inc", "dec", "neg",
            "xor", "and", "or", "not", "shl", "shr", "sar", "sal", "rol", "ror",
        },
    },
    "compare": {
        "label": "Compare",
        "mnemonics": {"cmp", "test"},
    },
    "control_flow": {
        "label": "Branch/Call",
        "mnemonics": {
            "call", "ret", "jmp", "je", "jne", "jz", "jnz", "jg", "jge",
            "jl", "jle", "ja", "jae", "jb", "jbe", "js", "jns", "syscall", "int",
        },
    },
}

REGISTER_PATTERN = re.compile(
    r"\b(r(?:ax|bx|cx|dx|si|di|bp|sp|ip|[89]|1[0-5])[dwb]?|e(?:ax|bx|cx|dx|si|di|bp|sp|ip)|[abcd][hlx]|[sd]il|[bs]pl)\b"
)
HEX_NUMBER_PATTERN = re.compile(r"\b0x[0-9a-fA-F]+\b|\b\d+\b")

C_KEYWORDS = re.compile(
    r"\b(if|else|while|for|do|switch|case|default|return|break|continue|goto|sizeof|struct|typedef|extern|static|const)\b"
)
C_TYPES = re.compile(
    r"\b(void|int|char|short|long|float|double|unsigned|signed|bool|size_t|uint\d+_t|int\d+_t|undefined\d*|byte|ulong|uint)\b"
)
C_STRINGS = re.compile(r'"(?:\\.|[^"\\])*"')
C_COMMENTS = re.compile(r"//.*?$|/\*.*?\*/", re.MULTILINE | re.DOTALL)


def get_palette(theme_name: str = "dark") -> dict:
    return PALETTES.get(theme_name, PALETTES["dark"])


def draw_kitsune_emblem(
    canvas,
    cx: float,
    cy: float,
    scale: float = 1.0,
    theme_name: str = "dark",
    bg_color: str | None = None,
) -> None:
    """
    Disegna l'emblema geometrico iconico di Kitsune centrato in (cx, cy):
      - Metà sinistra Blu Cyber = Anima Statica (ELF / Disassembly)
      - Metà destra Arancione = Anima Dinamica (GDB / Live RAM)
    """
    p = get_palette(theme_name)
    is_dark = theme_name == "dark"
    ear_inner = bg_color or p["bg_surface"]

    left_main = p["accent"]
    left_ear = "#1D4ED8" if is_dark else "#1E40AF"
    right_main = p["orange"]
    right_ear = "#C2410C"
    eye_col = "#FFFFFF" if is_dark else "#0F172A"
    nose_col = "#F8FAFC" if is_dark else "#0F172A"
    cheek_col = "#E2E8F0" if is_dark else "#F8FAFC"

    # Coordinate originali centrate su (60, 55)
    def _pt(x: float, y: float) -> tuple[float, float]:
        return (cx + (x - 60.0) * scale, cy + (y - 55.0) * scale)

    def _poly(*coords: float, fill: str) -> None:
        pts: list[float] = []
        for i in range(0, len(coords), 2):
            px, py = _pt(coords[i], coords[i + 1])
            pts.extend((px, py))
        canvas.create_polygon(*pts, fill=fill, outline="")

    # Orecchie esterne
    _poly(24, 52, 18, 12, 50, 32, fill=left_ear)
    _poly(96, 52, 102, 12, 70, 32, fill=right_ear)
    # Interno orecchie
    _poly(28, 44, 24, 21, 44, 34, fill=ear_inner)
    _poly(92, 44, 96, 21, 76, 34, fill=ear_inner)
    # Viso geometrico diviso a metà (Blu Statico / Arancione Dinamico)
    _poly(60, 26, 24, 48, 16, 66, 60, 96, fill=left_main)
    _poly(60, 26, 96, 48, 104, 66, 60, 96, fill=right_main)
    # Guance inferiori
    _poly(60, 96, 28, 72, 46, 76, fill=cheek_col)
    _poly(60, 96, 92, 72, 74, 76, fill=cheek_col)
    # Occhi affilati Kitsune
    _poly(34, 57, 50, 61, 45, 65, fill=eye_col)
    _poly(86, 57, 70, 61, 75, 65, fill=eye_col)
    # Naso a diamante
    _poly(60, 88, 55, 93, 60, 98, 65, 93, fill=nose_col)


def apply_modern_style(root, theme_name: str = "dark", font_size: int = 10) -> dict:
    p = get_palette(theme_name)
    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")

    tree_font_size = max(8, min(15, font_size if font_size <= 9 else font_size - 1))
    ui_font_size = 9
    mono = get_mono_font_family()
    line_px = tkfont.Font(family=mono, size=tree_font_size).metrics("linespace")
    calc_rowheight = max(26, line_px + 10)

    root.configure(bg=p["bg_app"])

    # Popups, Combobox e Menu contestuali armonizzati con la palette Kitsune
    root.option_add("*TCombobox*Listbox.background", p["bg_elevated"])
    root.option_add("*TCombobox*Listbox.foreground", p["text_main"])
    root.option_add("*TCombobox*Listbox.selectBackground", p["accent"])
    root.option_add("*TCombobox*Listbox.selectForeground", "#FFFFFF")
    root.option_add("*Menu.background", p["bg_elevated"])
    root.option_add("*Menu.foreground", p["text_main"])
    root.option_add("*Menu.activeBackground", p["accent"])
    root.option_add("*Menu.activeForeground", "#FFFFFF")
    root.option_add("*Menu.relief", "flat")
    root.option_add("*Menu.borderWidth", 1)

    style.configure(".", background=p["bg_app"], foreground=p["text_main"], font=("Sans", ui_font_size))
    style.configure("TFrame", background=p["bg_app"])
    style.configure("Toolbar.TFrame", background=p["bg_header"])
    style.configure("Header.TFrame", background=p["bg_header"])
    style.configure("Surface.TFrame", background=p["bg_surface"])
    style.configure("Elevated.TFrame", background=p["bg_elevated"])
    style.configure("Card.TFrame", background=p["bg_surface"], borderwidth=1, relief="solid")

    style.configure("TLabel", background=p["bg_app"], foreground=p["text_main"])
    style.configure("Muted.TLabel", background=p["bg_app"], foreground=p["text_muted"])
    style.configure("Surface.TLabel", background=p["bg_surface"], foreground=p["text_main"])
    style.configure("SurfaceMuted.TLabel", background=p["bg_surface"], foreground=p["text_muted"])
    style.configure("Elevated.TLabel", background=p["bg_elevated"], foreground=p["text_main"])
    style.configure("Toolbar.TLabel", background=p["bg_header"], foreground=p["text_main"])
    style.configure("ToolbarMuted.TLabel", background=p["bg_header"], foreground=p["text_muted"])

    style.configure("TSeparator", background=p["border"])
    style.configure("TPanedwindow", background=p["bg_app"])
    style.configure("Sash", sashthickness=5, gripcount=0, background=p["bg_app"])

    # Checkbutton & Radiobutton su vari sfondi
    for prefix, bg_col in (("", p["bg_app"]), ("Surface.", p["bg_surface"]), ("Toolbar.", p["bg_header"])):
        style.configure(
            f"{prefix}TCheckbutton",
            background=bg_col,
            foreground=p["text_main"],
            indicatorcolor=p["bg_elevated"],
            padding=(4, 2),
        )
        style.map(
            f"{prefix}TCheckbutton",
            background=[("active", bg_col)],
            foreground=[("active", p["text_main"]), ("disabled", p["text_muted"])],
            indicatorcolor=[("selected", p["accent"]), ("active", p["border_strong"])],
        )

    style.configure(
        "TRadiobutton",
        background=p["bg_app"],
        foreground=p["text_main"],
        indicatorcolor=p["bg_elevated"],
        padding=(4, 2),
    )
    style.map(
        "TRadiobutton",
        background=[("active", p["bg_app"])],
        foreground=[("active", p["text_main"])],
        indicatorcolor=[("selected", p["accent"]), ("active", p["border_strong"])],
    )

    # Campi di input moderni piatti
    style.configure(
        "TEntry",
        fieldbackground=p["bg_elevated"],
        foreground=p["text_main"],
        insertcolor=p["text_main"],
        bordercolor=p["border"],
        lightcolor=p["border"],
        darkcolor=p["border"],
        borderwidth=1,
        padding=(7, 4),
        selectbackground=p["accent"],
        selectforeground="#FFFFFF",
    )
    style.map(
        "TEntry",
        fieldbackground=[("focus", p["bg_elevated"]), ("readonly", p["bg_header"])],
        bordercolor=[("focus", p["accent"])],
        lightcolor=[("focus", p["accent"])],
        foreground=[("readonly", p["text_muted"])],
    )

    style.configure(
        "TSpinbox",
        fieldbackground=p["bg_elevated"],
        background=p["bg_header"],
        foreground=p["text_main"],
        arrowcolor=p["text_main"],
        insertcolor=p["text_main"],
        bordercolor=p["border"],
        lightcolor=p["border"],
        darkcolor=p["border"],
        padding=(6, 3),
        selectbackground=p["accent"],
        selectforeground="#FFFFFF",
    )

    style.configure(
        "TCombobox",
        fieldbackground=p["bg_elevated"],
        background=p["bg_elevated"],
        foreground=p["text_main"],
        arrowcolor=p["text_muted"],
        bordercolor=p["border"],
        lightcolor=p["border"],
        darkcolor=p["border"],
        padding=(6, 4),
        selectbackground=p["accent"],
        selectforeground="#FFFFFF",
    )
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", p["bg_elevated"]), ("focus", p["bg_elevated"])],
        foreground=[("readonly", p["text_main"])],
        bordercolor=[("focus", p["accent"])],
    )

    style.configure(
        "TLabelframe",
        background=p["bg_surface"],
        bordercolor=p["border"],
        lightcolor=p["border"],
        darkcolor=p["border"],
        relief="solid",
        borderwidth=1,
    )
    style.configure(
        "TLabelframe.Label",
        background=p["bg_surface"],
        foreground=p["accent_fg"],
        font=("Sans", 9, "bold"),
    )

    # Pulsante Standard / Ghost (pulito, bordato sottile)
    style.configure(
        "TButton",
        background=p["bg_elevated"],
        foreground=p["text_main"],
        bordercolor=p["border"],
        lightcolor=p["border"],
        darkcolor=p["border"],
        relief="flat",
        borderwidth=1,
        padding=(9, 5),
        font=("Sans", 9, "bold"),
    )
    style.map(
        "TButton",
        background=[("active", p["btn_active"]), ("pressed", p["btn_pressed"]), ("disabled", p["bg_header"])],
        foreground=[("disabled", p["text_muted"])],
        bordercolor=[("active", p["border_strong"]), ("disabled", p["border"])],
    )

    # Pulsante compatto per chip / quick-actions
    style.configure(
        "Chip.TButton",
        background=p["bg_elevated"],
        foreground=p["text_main"],
        bordercolor=p["border"],
        lightcolor=p["border"],
        darkcolor=p["border"],
        relief="flat",
        borderwidth=1,
        padding=(7, 3),
        font=("Sans", 8, "bold"),
    )
    style.map(
        "Chip.TButton",
        background=[("active", p["btn_active"]), ("pressed", p["btn_pressed"]), ("disabled", p["bg_header"])],
        foreground=[("disabled", p["text_muted"])],
    )

    # Pulsante Primario Blu Kitsune (Analisi Statica / Apertura / Conferma)
    style.configure(
        "Accent.TButton",
        background=p["accent"],
        foreground="#FFFFFF",
        bordercolor=p["accent"],
        lightcolor=p["accent"],
        darkcolor=p["accent"],
        relief="flat",
        borderwidth=1,
        padding=(11, 5),
        font=("Sans", 9, "bold"),
    )
    style.map(
        "Accent.TButton",
        background=[("active", p["accent_hover"]), ("pressed", p["accent_hover"]), ("disabled", p["bg_elevated"])],
        foreground=[("disabled", p["text_muted"])],
        bordercolor=[("disabled", p["border"])],
    )

    # Pulsante Dinamico Arancione Kitsune (Esecuzione GDB / Continua / Patch)
    style.configure(
        "Orange.TButton",
        background=p["orange"],
        foreground="#FFFFFF",
        bordercolor=p["orange"],
        lightcolor=p["orange"],
        darkcolor=p["orange"],
        relief="flat",
        borderwidth=1,
        padding=(11, 5),
        font=("Sans", 9, "bold"),
    )
    style.map(
        "Orange.TButton",
        background=[("active", p["orange_hover"]), ("pressed", p["orange_hover"]), ("disabled", p["bg_elevated"])],
        foreground=[("disabled", p["text_muted"])],
        bordercolor=[("disabled", p["border"])],
    )

    # Notebook moderni senza cornici 3D pesanti
    style.configure(
        "TNotebook",
        background=p["bg_header"],
        bordercolor=p["border"],
        lightcolor=p["border"],
        darkcolor=p["border"],
        borderwidth=0,
        tabmargins=(4, 4, 4, 0),
    )
    style.configure(
        "TNotebook.Tab",
        background=p["bg_header"],
        foreground=p["text_muted"],
        bordercolor=p["border"],
        lightcolor=p["bg_header"],
        darkcolor=p["bg_header"],
        padding=(13, 6),
        font=("Sans", 9, "bold"),
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", p["bg_surface"]), ("active", p["bg_elevated"])],
        foreground=[("selected", p["text_main"]), ("active", p["text_main"])],
    )

    # Scrollbar sottile e discreta
    style.configure(
        "TScrollbar",
        background=p["bg_elevated"],
        troughcolor=p["bg_surface"],
        bordercolor=p["bg_surface"],
        arrowcolor=p["text_muted"],
        relief="flat",
        width=11,
    )
    style.map("TScrollbar", background=[("active", p["border_strong"])])

    # Treeview pulita e ariosa
    style.configure(
        "Treeview",
        background=p["bg_surface"],
        fieldbackground=p["bg_surface"],
        foreground=p["text_main"],
        bordercolor=p["border"],
        lightcolor=p["border"],
        darkcolor=p["border"],
        borderwidth=0,
        rowheight=calc_rowheight,
        font=(mono, tree_font_size),
    )
    style.configure(
        "Treeview.Heading",
        background=p["bg_header"],
        foreground=p["text_muted"],
        bordercolor=p["border"],
        lightcolor=p["bg_header"],
        darkcolor=p["border"],
        relief="flat",
        font=("Sans", 8, "bold"),
        padding=(8, 6),
    )
    style.map(
        "Treeview.Heading",
        background=[("active", p["bg_elevated"])],
        foreground=[("active", p["text_main"])],
    )
    style.map(
        "Treeview",
        background=[("selected", p["tree_sel_bg"])],
        foreground=[("selected", p["tree_sel_fg"])],
    )
    return p


def configure_asm_tags(widget, font_size: int = 9, theme_name: str = "dark"):
    p = get_palette(theme_name)
    widget.configure(spacing1=1, spacing3=1)
    widget.tag_configure("current_pc", background=p["pc_bg"])
    widget.tag_configure("bp_line", background=p["bp_bg"])
    widget.tag_configure("bp_pending", background=p["bp_pending_bg"])
    widget.tag_configure("patched_line", background=p["patch_bg"])
    mono = get_mono_font_family()
    widget.tag_configure("patch_badge", foreground=p["patch_fg"], font=(mono, font_size, "bold"))
    widget.tag_configure("patch_off_badge", foreground=p["patch_off_fg"], font=(mono, font_size, "italic"))
    widget.tag_configure("selected_inspect", background=p["sel_bg"])
    widget.tag_configure("search_hit", background=p["search_bg"], foreground=p["search_fg"])
    widget.tag_configure(
        "func_header",
        foreground=p["func_fg"],
        background=p["func_bg"],
        font=(mono, font_size, "bold"),
        spacing1=4,
        spacing3=3,
    )
    widget.tag_configure("label_header", foreground=p["sym_fg"], font=(mono, font_size, "bold"))
    widget.tag_configure("asm_symbol", foreground=p["sym_fg"], font=(mono, font_size, "bold"))
    widget.tag_configure("asm_addr", foreground=p["asm_addr"])
    for key, color in p["asm_colors"].items():
        widget.tag_configure(key, foreground=color, font=(mono, font_size, "bold"))
    widget.tag_configure("asm_reg", foreground=p["asm_reg"], font=(mono, font_size, "bold"))
    widget.tag_configure("asm_num", foreground=p["asm_num"])
    widget.tag_configure("asm_comment", foreground=p["asm_cmt"], font=(mono, font_size, "italic"))
    widget.tag_configure("user_comment", foreground=p["user_cmt_fg"], font=(mono, font_size, "bold italic"))

    widget.tag_raise("patched_line")
    widget.tag_raise("bp_pending")
    widget.tag_raise("bp_line")
    widget.tag_raise("selected_inspect")
    widget.tag_raise("current_pc")


def highlight_asm_line(widget, line_num: int, line_text: str, active_bps: set, current_rip: str | None = None):
    stripped = line_text.lstrip()
    if stripped.startswith("; ==="):
        widget.tag_add("func_header", f"{line_num}.0", f"{line_num}.end")
        return
    if stripped.endswith(":") and not stripped.startswith(("0x", "=>", ">>>")):
        widget.tag_add("label_header", f"{line_num}.0", f"{line_num}.end")
        return

    if stripped.startswith("=>") or stripped.startswith(">>>"):
        widget.tag_add("current_pc", f"{line_num}.0", f"{line_num}.end")

    m_badge_on = re.search(r"\[PATCH(?: ON)?\]", line_text)
    if m_badge_on:
        widget.tag_add("patch_badge", f"{line_num}.{m_badge_on.start()}", f"{line_num}.{m_badge_on.end()}")
    m_badge_off = re.search(r"\[PATCH OFF[^\]]*\]", line_text)
    if m_badge_off:
        widget.tag_add("patch_off_badge", f"{line_num}.{m_badge_off.start()}", f"{line_num}.{m_badge_off.end()}")

    for m_var in re.finditer(r"/\*\s*[^*]+\s*\*/", line_text):
        widget.tag_add("asm_symbol", f"{line_num}.{m_var.start()}", f"{line_num}.{m_var.end()}")

    for m_sym_br in re.finditer(r"<[^>\n]+>", line_text):
        widget.tag_add("asm_symbol", f"{line_num}.{m_sym_br.start()}", f"{line_num}.{m_sym_br.end()}")

    user_cmt_idx = line_text.find("  ; ")
    comment_idx = line_text.find("#")
    cut_indices = [i for i in (comment_idx, user_cmt_idx) if i != -1]
    first_cmt = min(cut_indices) if cut_indices else -1

    code_part = line_text if first_cmt == -1 else line_text[:first_cmt]
    if comment_idx != -1:
        end_c = f"{line_num}.{user_cmt_idx}" if (user_cmt_idx != -1 and user_cmt_idx > comment_idx) else f"{line_num}.end"
        widget.tag_add("asm_comment", f"{line_num}.{comment_idx}", end_c)
    if user_cmt_idx != -1:
        widget.tag_add("user_comment", f"{line_num}.{user_cmt_idx}", f"{line_num}.end")

    m_addr = re.search(r"(0x[0-9a-fA-F]+)", code_part)
    if m_addr:
        try:
            addr_val = hex(int(m_addr.group(1), 16))
        except ValueError:
            addr_val = m_addr.group(1).lower()
        if addr_val in active_bps:
            widget.tag_add("bp_line", f"{line_num}.0", f"{line_num}.end")
        if current_rip and addr_val == current_rip:
            widget.tag_add("current_pc", f"{line_num}.0", f"{line_num}.end")
        widget.tag_add("asm_addr", f"{line_num}.{m_addr.start(1)}", f"{line_num}.{m_addr.end(1)}")
        instr_start = m_addr.end(1)
        colon_pos = code_part.find(":", instr_start)
        if colon_pos != -1:
            instr_start = colon_pos + 1
    else:
        instr_start = 0

    instr_segment = code_part[instr_start:]
    m_mnem = re.search(r"\b([a-zA-Z][a-zA-Z0-9]*)\b", instr_segment)
    if m_mnem:
        mnemonic = m_mnem.group(1).lower()
        s_col = instr_start + m_mnem.start(1)
        e_col = instr_start + m_mnem.end(1)
        for cat_key, spec in ASM_COLOR_SCHEME.items():
            if mnemonic in spec["mnemonics"]:
                widget.tag_add(cat_key, f"{line_num}.{s_col}", f"{line_num}.{e_col}")
                break

        op_offset = instr_start + m_mnem.end(1)
        op_str = code_part[op_offset:]
        for m_reg in REGISTER_PATTERN.finditer(op_str):
            widget.tag_add("asm_reg", f"{line_num}.{op_offset + m_reg.start()}", f"{line_num}.{op_offset + m_reg.end()}")
        for m_num in HEX_NUMBER_PATTERN.finditer(op_str):
            widget.tag_add("asm_num", f"{line_num}.{op_offset + m_num.start()}", f"{line_num}.{op_offset + m_num.end()}")


def configure_c_tags(widget, font_size: int = 9, theme_name: str = "dark"):
    p = get_palette(theme_name)
    widget.configure(spacing1=1, spacing3=1)
    mono = get_mono_font_family()
    widget.tag_configure("c_kw", foreground=p["c_kw"], font=(mono, font_size, "bold"))
    widget.tag_configure("c_type", foreground=p["c_type"], font=(mono, font_size, "bold"))
    widget.tag_configure("c_str", foreground=p["c_str"])
    widget.tag_configure("c_num", foreground=p["c_num"])
    widget.tag_configure("c_cmt", foreground=p["c_cmt"], font=(mono, font_size, "italic"))
    widget.tag_configure("current_c_line", background=p["pc_bg"])


def highlight_c_code(widget, code: str):
    for tag, pattern in (
        ("c_kw", C_KEYWORDS),
        ("c_type", C_TYPES),
        ("c_num", HEX_NUMBER_PATTERN),
        ("c_str", C_STRINGS),
        ("c_cmt", C_COMMENTS),
    ):
        for m in pattern.finditer(code):
            widget.tag_add(tag, f"1.0+{m.start()}c", f"1.0+{m.end()}c")
