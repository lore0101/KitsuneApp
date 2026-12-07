from __future__ import annotations

import ast
import json
import queue
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from addr_mapper import AddressMapper
from asm_patcher import AsmPatcher
from config_manager import ConfigManager
from gdb_engine import GdbController
from i18n import LANGUAGES, TRANSLATIONS, Translator
from project_db import ProjectDB
from static_engine import StaticAnalyzer
from ui.gdb_mixin import GdbMixin
from xref_engine import XrefEngine


class KitsuneCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="kitsune_tests_")
        cls.tmp_path = Path(cls._tmp.name)
        src_c = ROOT_DIR / "examples" / "demo_crackme.c"

        cls.pie_stripped = cls.tmp_path / "demo_pie_stripped"
        cls.nopie_unstripped = cls.tmp_path / "demo_nopie"

        if shutil.which("gcc") and src_c.is_file():
            subprocess.run(
                ["gcc", "-O1", "-pie", "-fPIE", "-s", str(src_c), "-o", str(cls.pie_stripped)],
                check=True,
            )
            subprocess.run(
                ["gcc", "-O1", "-no-pie", "-fno-pie", str(src_c), "-o", str(cls.nopie_unstripped)],
                check=True,
            )
        else:
            shutil.copy("/usr/bin/ls", cls.pie_stripped)
            shutil.copy("/usr/bin/ls", cls.nopie_unstripped)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_address_mapper_pie_and_segments(self) -> None:
        m = AddressMapper()
        m.load_elf(str(self.pie_stripped))
        self.assertTrue(m.is_pie)
        self.assertIsNotNone(m.entry_static)
        self.assertGreater(len(m.segments), 0)

        m.set_pie_base(0x555555554000)
        entry = m.entry_static or 0
        rt = m.static_to_runtime(entry)
        self.assertEqual(rt, entry + 0x555555554000)
        self.assertEqual(m.runtime_to_static(rt), entry)
        # External shared library addresses must return None
        self.assertIsNone(m.runtime_to_static(0x7FFFF7DD5000))

    def test_static_disassembly_and_stripped_main_recovery(self) -> None:
        m = AddressMapper()
        m.load_elf(str(self.pie_stripped))
        prog = StaticAnalyzer.build_static_program(str(self.pie_stripped), m)
        self.assertGreater(len(prog.insns_by_addr), 30)
        fn_names = {f.orig_name for f in prog.sorted_functions}
        self.assertIn("main", fn_names)

    def test_xref_engine_code_strings_and_imports(self) -> None:
        for bin_path in (self.pie_stripped, self.nopie_unstripped):
            m = AddressMapper()
            m.load_elf(str(bin_path))
            prog = StaticAnalyzer.build_static_program(str(bin_path), m)
            xe = XrefEngine()
            xe.build(prog)
            self.assertGreater(len(xe.xrefs_to), 5)
            referenced_strings = [s for s in prog.strings_list if xe.get_string_xrefs(s)]
            self.assertGreater(len(referenced_strings), 0)

    def test_project_db_scoped_stack_vars_and_atomic_persistence(self) -> None:
        m = AddressMapper()
        m.load_elf(str(self.nopie_unstripped))
        prog = StaticAnalyzer.build_static_program(str(self.nopie_unstripped), m)
        conf_dir = self.tmp_path / "conf_scoped"
        conf_dir.mkdir(exist_ok=True)

        db = ProjectDB(conf_dir, m)
        db.load_for_binary("demo_nopie", mapper=m, static_prog=prog)

        main_fn = next(f for f in prog.sorted_functions if f.orig_name == "main")
        db.rename_function("main", "app_entry", func_static_addr=main_fn.start_addr)
        db.set_stack_var(main_fn.start_addr, "rbp-0x10", "token_buf")
        db.set_comment(main_fn.start_addr, "Entry point comment")

        # Reload into fresh instance
        db2 = ProjectDB(conf_dir, m)
        db2.load_for_binary("demo_nopie", mapper=m, static_prog=prog)
        self.assertEqual(db2.display_func_name("main", main_fn.start_addr), "app_entry")
        self.assertEqual(db2.get_stack_var(main_fn.start_addr, "rbp-0x10"), "token_buf")
        self.assertEqual(db2.get_comment(main_fn.start_addr), "Entry point comment")

    def test_corrupt_json_backup_and_legacy_patch_migration(self) -> None:
        m = AddressMapper()
        m.load_elf(str(self.pie_stripped))
        prog = StaticAnalyzer.build_static_program(str(self.pie_stripped), m)
        base_tmp = self.tmp_path / "corrupt_env"
        conf_dir = base_tmp / "conf"
        conf_dir.mkdir(parents=True, exist_ok=True)

        (conf_dir / "settings.json").write_text("{truncated", encoding="utf-8")
        cm = ConfigManager(base_dir=base_tmp)
        self.assertTrue((conf_dir / "settings.json.corrupt.bak").is_file())
        cm.set("font_size", 11)

        main_fn = next(f for f in prog.sorted_functions if f.orig_name == "main")
        ins0 = prog.insns_by_addr[main_fn.insn_addrs[0]]
        nop_hex = "90" * ins0.size
        (conf_dir / "patches_mig.json").write_text(
            json.dumps([[hex(ins0.addr), nop_hex, "nop_test", True]]),
            encoding="utf-8",
        )
        db = ProjectDB(conf_dir, m)
        db.load_for_binary("mig", mapper=m, static_prog=prog)
        self.assertEqual(len(db.patches), 1)
        self.assertEqual(db.patches[0].orig_hex, ins0.raw_bytes.hex())

        # Selective ELF export ON vs OFF
        out_on = self.tmp_path / "patched_on.elf"
        applied, _ = StaticAnalyzer.export_patched_elf(str(self.pie_stripped), str(out_on), db.patches)
        self.assertEqual(applied, 1)

        db.set_patch_enabled(0, False)
        out_off = self.tmp_path / "patched_off.elf"
        applied_off, _ = StaticAnalyzer.export_patched_elf(str(self.pie_stripped), str(out_off), db.patches)
        self.assertEqual(applied_off, 0)

    def test_asm_patcher_branch_and_nop_encoding(self) -> None:
        ok_short, b_short = AsmPatcher.assemble("jne 0x401020", addr_int=0x401010, orig_size=2)
        self.assertTrue(ok_short)
        self.assertEqual(bytes(b_short), b"\x75\x0e")

        ok_nop, b_nop = AsmPatcher.assemble("nop", addr_int=0x401000)
        self.assertTrue(ok_nop)
        self.assertEqual(bytes(b_nop), b"\x90")

    def test_elf_validation_and_gdb_eof_sentinel(self) -> None:
        self.assertFalse(GdbMixin._validate_elf_file(str(self.tmp_path / "nonexistent"))[0])
        self.assertFalse(GdbMixin._validate_elf_file(str(self.tmp_path))[0])

        fake_arm64 = self.tmp_path / "fake_arm64.elf"
        fake_arm64.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 3, 183) + b"\x00" * 48)
        self.assertFalse(GdbMixin._validate_elf_file(str(fake_arm64))[0])
        self.assertTrue(GdbMixin._validate_elf_file(str(self.pie_stripped))[0])

        if shutil.which("gdb"):
            gq, pq = queue.Queue(), queue.Queue()
            gdb = GdbController(gq, pq)
            ok, _ = gdb.start_session(str(self.pie_stripped))
            self.assertTrue(ok)
            gdb.proc.kill()
            eof_detected = False
            deadline = time.time() + 3.0
            while time.time() < deadline:
                try:
                    if GdbController.M_EOF_SENTINEL in gq.get(timeout=0.1):
                        eof_detected = True
                        break
                except queue.Empty:
                    pass
            gdb.stop_session()
            self.assertTrue(eof_detected)

    def test_all_20_languages_and_ui_widget_options(self) -> None:
        all_keys = set(TRANSLATIONS["en"].keys()) | set(TRANSLATIONS["it"].keys())
        kw = {
            "sig": "SIGSEGV", "rip": "0x1000", "addr": "0x1000", "code": "nop",
            "nxt": "0x1001", "tgt": "0x1020", "term": "main", "name": "bin",
            "mode": "Static", "count": 10, "target": "puts", "path": "/tmp/x",
        }
        for lang in LANGUAGES:
            tr = Translator(lang)
            for key in all_keys:
                val = tr.t(key, **kw)
                self.assertTrue(val and val != key, f"Missing translation {key} in {lang}")

        # Static AST audit ensuring no Tk-only kwargs are passed to Ttk widgets
        tk_only = {"bg", "fg", "padx", "pady", "bd", "highlightthickness", "highlightbackground"}
        for py_file in list(ROOT_DIR.glob("*.py")) + list((ROOT_DIR / "ui").glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "ttk"
                ):
                    kw_names = {k.arg for k in node.keywords if k.arg}
                    self.assertFalse(kw_names & tk_only, f"Invalid ttk kwargs in {py_file.name}:{node.lineno}")


if __name__ == "__main__":
    unittest.main()
