#!/usr/bin/env python3
"""Kitsune — Hybrid Reverse Engineering Workbench (Qt 6 / PySide6 Entry Point)."""

import sys
from pathlib import Path

from other_tools.config_manager import ConfigManager
from other_tools.qt_installer import is_qt6_available, prompt_qt6_install_if_missing


def main() -> int:
    force_qt_installer = "--install-qt" in sys.argv
    pos_args = [a for a in sys.argv[1:] if not a.startswith("--")]
    arg_bin = pos_args[0] if pos_args else None

    if force_qt_installer or not is_qt6_available():
        cfg = ConfigManager()
        action = prompt_qt6_install_if_missing(
            cfg,
            lang=cfg.get("language", "it"),
            force_show=force_qt_installer,
        )
        if action != "installed":
            return 0

    from ui_qt import launch_qt_app

    return launch_qt_app(arg_bin)


if __name__ == "__main__":
    sys.exit(main())
