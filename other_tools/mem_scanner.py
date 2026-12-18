"""Motore Scanner di Memoria Live & Offline stile Cheat Engine per Kitsune.

Supporta:
- First Scan (ricerca valore tipizzato in RAM live via GDB Python o offline su ELF/PE)
- Next Scan (raffinamento sui risultati precedenti: exact, changed, unchanged, increased, decreased)
- Tipi: i32, u32, i64, u64, f32, f64, u8, ascii
- Framing JSON strutturato (===GUI_SCAN_JSON=== ... ===GUI_SCAN_END===)
"""

from dataclasses import dataclass
import json
import math
import secrets
import struct
from typing import Dict, List, Optional, Tuple

from gdb_backend.mi_parser import GdbMIParser
from static_engine.hex_engine import HexInspector


SCAN_TYPES: Dict[str, Tuple[Optional[str], int, str]] = {
    "all": (None, 0, "Tutti i tipi (Auto)"),
    "i32": ("<i", 4, "int32 (4B)"),
    "u32": ("<I", 4, "uint32 (4B)"),
    "i64": ("<q", 8, "int64 (8B)"),
    "u64": ("<Q", 8, "uint64 (8B)"),
    "f32": ("<f", 4, "float (4B)"),
    "f64": ("<d", 8, "double (8B)"),
    "u8": ("<B", 1, "byte (1B)"),
    "ascii": (None, 0, "ASCII string"),
}

NEXT_SCAN_MODES = ("exact", "changed", "unchanged", "increased", "decreased")


@dataclass
class MemScanHit:
    address: int
    value_str: str
    prev_value_str: str
    vtype: str
    raw_hex: str
    region: str = ""

    @property
    def addr_hex(self) -> str:
        return f"0x{self.address:x}"


class MemScanEngine:
    """Gestisce lo stato della sessione di scansione memoria (First Scan / Next Scan)."""

    MARKER_START = "===GUI_SCAN_JSON==="
    MARKER_END = "===GUI_SCAN_END==="

    def __init__(self):
        nonce = secrets.token_hex(8)
        self.MARKER_START = f"===GUI_SCAN_JSON_{nonce}==="
        self.MARKER_END = f"===GUI_SCAN_END_{nonce}==="
        self.hits: List[MemScanHit] = []
        self.last_vtype: str = "all"
        self.scan_count: int = 0
        self.unknown_active: bool = False
        self.unknown_snapshot: Dict[int, Tuple[bytes, str]] = {}

    def reset(self):
        self.hits = []
        self.scan_count = 0
        self.unknown_active = False
        self.unknown_snapshot = {}

    @staticmethod
    def encode_value(val_str: str, vtype: str) -> bytes:
        vtype = (vtype or "i32").strip().lower()
        if vtype == "all":
            pats = MemScanEngine.expand_all_patterns(val_str)
            if not pats:
                raise ValueError(f"Valore non valido per la scansione 'all': {val_str!r}")
            return pats[0][1]
        if vtype not in SCAN_TYPES:
            raise ValueError(f"Tipo non supportato: {vtype}")
        if vtype == "ascii":
            raw = val_str.encode("utf-8")
            if not raw:
                raise ValueError("Inserisci una stringa ASCII non vuota.")
            return raw

        fmt, _, _ = SCAN_TYPES[vtype]
        s = val_str.strip()
        if vtype in ("f32", "f64"):
            num = float(s)
            if not math.isfinite(num):
                raise ValueError(f"Valore float non finito ({val_str!r}) non supportato per la scansione.")
            try:
                return struct.pack(fmt, num)
            except (struct.error, OverflowError) as exc:
                raise ValueError(f"Valore {val_str!r} fuori range per '{vtype}': {exc}") from exc
        num_i = int(s, 0)
        try:
            return struct.pack(fmt, num_i)
        except (struct.error, OverflowError) as exc:
            raise ValueError(f"Valore {val_str!r} fuori range per '{vtype}': {exc}") from exc

    @staticmethod
    def expand_all_patterns(val_str: str) -> List[Tuple[str, bytes]]:
        """Espande un valore utente in tutti i tipi compatibili (i32/u32, i64/u64, f32, f64, u8, ascii)."""
        s = (val_str or "").strip()
        if not s:
            raise ValueError("Inserisci un valore da cercare.")

        patterns: List[Tuple[str, bytes]] = []
        seen_raw: set = set()

        def _try_add(vt: str):
            try:
                raw = MemScanEngine.encode_value(s, vt)
            except (ValueError, struct.error, OverflowError):
                return
            if raw not in seen_raw:
                seen_raw.add(raw)
                patterns.append((vt, raw))

        # Ordine di priorità: interi 32/64 bit, float/double, byte, poi stringa ASCII
        _try_add("i32")
        if not any(vt == "i32" for vt, _ in patterns):
            _try_add("u32")
        _try_add("i64")
        if not any(vt == "i64" for vt, _ in patterns):
            _try_add("u64")
        _try_add("f32")
        _try_add("f64")
        _try_add("u8")
        # Include ASCII se non è un singolo carattere numerico banale o se è testo puro
        if not patterns or len(s) >= 2:
            _try_add("ascii")

        if not patterns:
            raise ValueError(f"Impossibile codificare {val_str!r} in alcun tipo.")
        return patterns

    @staticmethod
    def decode_value(raw: bytes, vtype: str) -> str:
        vtype = (vtype or "i32").strip().lower()
        if vtype == "ascii":
            return raw.decode("utf-8", errors="replace")
        fmt, size, _ = SCAN_TYPES.get(vtype, ("<i", 4, ""))
        if not fmt or len(raw) < size:
            return raw.hex()
        val = struct.unpack(fmt, raw[:size])[0]
        if vtype in ("f32", "f64"):
            return f"{val:.6g}"
        return str(val)

    @staticmethod
    def numeric_value(raw: bytes, vtype: str) -> Optional[float]:
        vtype = (vtype or "i32").strip().lower()
        if vtype == "ascii":
            return None
        fmt, size, _ = SCAN_TYPES.get(vtype, ("<i", 4, ""))
        if not fmt or len(raw) < size:
            return None
        return float(struct.unpack(fmt, raw[:size])[0])

    @staticmethod
    def _matches_next(
        prev_raw: bytes,
        curr_raw: bytes,
        mode: str,
        vtype: str,
        target_bytes: Optional[bytes],
    ) -> bool:
        mode = (mode or "exact").strip().lower()
        if mode == "exact":
            if target_bytes is None:
                return False
            if vtype in ("f32", "f64"):
                t_num = MemScanEngine.numeric_value(target_bytes, vtype)
                c_num = MemScanEngine.numeric_value(curr_raw, vtype)
                if t_num is None or c_num is None:
                    return False
                tol = 1e-4 if vtype == "f32" else 1e-9
                return abs(c_num - t_num) <= tol
            return curr_raw == target_bytes
        if mode == "changed":
            return curr_raw != prev_raw
        if mode == "unchanged":
            return curr_raw == prev_raw
        if mode in ("increased", "decreased"):
            p_num = MemScanEngine.numeric_value(prev_raw, vtype)
            c_num = MemScanEngine.numeric_value(curr_raw, vtype)
            if p_num is None or c_num is None:
                return False
            return (c_num > p_num) if mode == "increased" else (c_num < p_num)
        return False

    def filter_hits(
        self,
        prev_hits: List[MemScanHit],
        addr_to_bytes: Dict[int, bytes],
        mode: str,
        val_str: str,
        vtype: str,
    ) -> List[MemScanHit]:
        """Applica un filtro Next Scan puro su un dizionario {addr: new_bytes} (supporta 'all' per-hit)."""
        is_all = (vtype or "").strip().lower() == "all"
        target_cache: Dict[str, Optional[bytes]] = {}
        if mode == "exact" and not is_all:
            target_cache[vtype] = self.encode_value(val_str, vtype)

        out: List[MemScanHit] = []
        for hit in prev_hits:
            eff_type = hit.vtype if is_all else vtype
            curr_raw = addr_to_bytes.get(hit.address)
            if curr_raw is None:
                continue
            try:
                prev_raw = bytes.fromhex(hit.raw_hex)
            except ValueError:
                prev_raw = b""

            target_bytes: Optional[bytes] = None
            if mode == "exact":
                if eff_type not in target_cache:
                    try:
                        target_cache[eff_type] = self.encode_value(val_str, eff_type)
                    except (ValueError, struct.error, OverflowError):
                        target_cache[eff_type] = None
                target_bytes = target_cache[eff_type]

            if self._matches_next(prev_raw, curr_raw, mode, eff_type, target_bytes):
                out.append(
                    MemScanHit(
                        address=hit.address,
                        value_str=self.decode_value(curr_raw, eff_type),
                        prev_value_str=hit.value_str,
                        vtype=eff_type,
                        raw_hex=curr_raw.hex(),
                        region=hit.region,
                    )
                )
        self.hits = out
        self.last_vtype = vtype
        self.scan_count += 1
        return out

    def scan_offline(
        self,
        addr_mapper,
        project_db,
        val_str: str,
        vtype: str,
        mode: str = "exact",
        is_next: bool = False,
        max_hits: int = 500,
    ) -> List[MemScanHit]:
        """Fallback offline: scansiona i segmenti mappati del binario su disco (+ patch pendenti)."""
        if addr_mapper is None:
            return []

        if is_next and self.hits:
            addr_to_bytes: Dict[int, bytes] = {}
            for hit in self.hits:
                sz = max(1, len(bytes.fromhex(hit.raw_hex))) if hit.raw_hex else 4
                _, data, _ = HexInspector.read_effective_bytes(addr_mapper, project_db, hit.address, sz)
                if data and len(data) == sz:
                    addr_to_bytes[hit.address] = data
            return self.filter_hits(self.hits, addr_to_bytes, mode, val_str, vtype)

        vtype_norm = (vtype or "i32").strip().lower()
        patterns = (
            self.expand_all_patterns(val_str)
            if vtype_norm == "all"
            else [(vtype_norm, self.encode_value(val_str, vtype_norm))]
        )
        hits: List[MemScanHit] = []
        seen = set()

        # Scansiona i segmenti/sezioni in addr_mapper
        segments = getattr(addr_mapper, "segments", []) or []
        for seg in segments:
            seg_size = min(getattr(seg, "filesz", 0), 4 * 1024 * 1024)
            if seg_size < 1:
                continue
            _, chunk, _ = HexInspector.read_effective_bytes(addr_mapper, project_db, seg.vaddr, seg_size)
            if not chunk:
                continue
            for pat_type, needle in patterns:
                nlen = len(needle)
                if seg_size < nlen:
                    continue
                start = 0
                while len(hits) < max_hits:
                    pos = chunk.find(needle, start)
                    if pos == -1:
                        break
                    addr = seg.vaddr + pos
                    key = (addr, pat_type)
                    if key not in seen:
                        seen.add(key)
                        raw = chunk[pos : pos + nlen]
                        val_disp = self.decode_value(raw, pat_type)
                        hits.append(
                            MemScanHit(
                                address=addr,
                                value_str=val_disp,
                                prev_value_str=val_disp,
                                vtype=pat_type,
                                raw_hex=raw.hex(),
                                region=f"file@0x{seg.vaddr:x}",
                            )
                        )
                    start = pos + 1

        self.hits = hits
        self.last_vtype = vtype_norm
        self.scan_count = 1
        return hits

    def build_gdb_first_scan_command(
        self,
        val_str: str,
        vtype: str,
        max_hits: int = 500,
        extra_regions: Optional[List[Tuple[int, int, str]]] = None,
        include_readonly: bool = True,
    ) -> str:
        """Costruisce comando GDB Python strutturato per First Scan in RAM live (supporta 'all', RO+RW e regioni PE)."""
        self.unknown_active = False
        vtype_norm = (vtype or "i32").strip().lower()
        patterns = (
            [(vt, raw.hex()) for vt, raw in self.expand_all_patterns(val_str)]
            if vtype_norm == "all"
            else [(vtype_norm, self.encode_value(val_str, vtype_norm).hex())]
        )
        patterns_json = json.dumps(patterns)
        extra_json = json.dumps(extra_regions or [])
        inc_ro = bool(include_readonly)
        py_body = f"""
import gdb, os, json
inf = gdb.selected_inferior()
pid = inf.pid
if not pid:
    _out = {{'ok': False, 'error': 'Nessun processo attivo in GDB.'}}
else:
    patterns = [(vt, bytes.fromhex(hx)) for vt, hx in json.loads({patterns_json!r})]
    extra_regs = [(int(a), int(b), str(n)) for a, b, n in json.loads({extra_json!r})]
    vtype = {vtype_norm!r}
    max_hits = {int(max_hits)}
    inc_ro = {inc_ro!r}
    regions = list(extra_regs)
    seen_rng = set((a, b) for a, b, _ in regions)
    maps_path = f'/proc/{{pid}}/maps'
    if not extra_regs and os.path.exists(maps_path):
        with open(maps_path, 'r', errors='ignore') as mf:
            for ln in mf:
                parts = ln.split()
                if len(parts) < 2:
                    continue
                perms = parts[1]
                if 'r' not in perms:
                    continue
                if not inc_ro and 'w' not in perms:
                    continue
                rng = parts[0].split('-')
                if len(rng) != 2:
                    continue
                s_addr, e_addr = int(rng[0], 16), int(rng[1], 16)
                name = parts[5] if len(parts) >= 6 else '[anon]'
                if name in ('[vvar]', '[vdso]', '[vsyscall]'):
                    continue
                if e_addr - s_addr > 32 * 1024 * 1024:
                    continue
                if (s_addr, e_addr) not in seen_rng:
                    seen_rng.add((s_addr, e_addr))
                    regions.append((s_addr, e_addr, name))
    else:
        for sp_reg in ('$rsp', '$esp'):
            try:
                sp = int(gdb.parse_and_eval(sp_reg)) & 0xFFFFFFFFFFFFFFFF
                if sp > 0:
                    s_a, e_a = max(0, sp - 32768), sp + 32768
                    if (s_a, e_a) not in seen_rng:
                        regions.append((s_a, e_a, '[stack]'))
                    break
            except Exception:
                continue
    found = []
    for s_addr, e_addr, rname in regions:
        if len(found) >= max_hits:
            break
        size = e_addr - s_addr
        try:
            mem = bytes(inf.read_memory(s_addr, size))
        except Exception:
            continue
        for pat_type, needle in patterns:
            if len(found) >= max_hits:
                break
            nlen = len(needle)
            pos = 0
            while len(found) < max_hits:
                idx = mem.find(needle, pos)
                if idx == -1:
                    break
                hit_addr = s_addr + idx
                raw = mem[idx:idx + nlen]
                found.append({{'addr': hit_addr, 'hex': raw.hex(), 'vtype': pat_type, 'region': rname}})
                pos = idx + 1
    _out = {{'ok': True, 'mode': 'first', 'vtype': vtype, 'hits': found, 'regions': len(regions)}}
"""
        return GdbMIParser.build_python_json_command(self.MARKER_START, self.MARKER_END, py_body)

    def build_gdb_unknown_scan_command(
        self,
        vtype: str,
        extra_regions: Optional[List[Tuple[int, int, str]]] = None,
        max_region_bytes: int = 2 * 1024 * 1024,
    ) -> str:
        """Cattura uno snapshot iniziale in RAM dentro GDB per 'Valore Sconosciuto' (Unknown initial value)."""
        vtype_norm = (vtype or "i32").strip().lower()
        extra_json = json.dumps(extra_regions or [])
        py_body = f"""
import gdb, os, json
inf = gdb.selected_inferior()
pid = inf.pid
if not pid:
    _out = {{'ok': False, 'error': 'Nessun processo attivo in GDB.'}}
else:
    extra_regs = [(int(a), int(b), str(n)) for a, b, n in json.loads({extra_json!r})]
    max_rb = {int(max_region_bytes)}
    regions = list(extra_regs)
    maps_path = f'/proc/{{pid}}/maps'
    if not extra_regs and os.path.exists(maps_path):
        with open(maps_path, 'r', errors='ignore') as mf:
            for ln in mf:
                parts = ln.split()
                if len(parts) < 2:
                    continue
                perms = parts[1]
                if 'r' not in perms or 'w' not in perms:
                    continue
                rng = parts[0].split('-')
                if len(rng) != 2:
                    continue
                s_addr, e_addr = int(rng[0], 16), int(rng[1], 16)
                name = parts[5] if len(parts) >= 6 else '[anon]'
                if name in ('[vvar]', '[vdso]', '[vsyscall]'):
                    continue
                if 0 < (e_addr - s_addr) <= max_rb:
                    regions.append((s_addr, e_addr, name))
    else:
        for sp_reg in ('$rsp', '$esp'):
            try:
                sp = int(gdb.parse_and_eval(sp_reg)) & 0xFFFFFFFFFFFFFFFF
                if sp > 0:
                    regions.append((max(0, sp - 32768), sp + 32768, '[stack]'))
                    break
            except Exception:
                continue
    snap = []
    tot_b = 0
    for s_addr, e_addr, rname in regions:
        sz = min(e_addr - s_addr, max_rb)
        if sz <= 0:
            continue
        try:
            mem = bytes(inf.read_memory(s_addr, sz))
            snap.append((s_addr, rname, mem))
            tot_b += len(mem)
        except Exception:
            continue
    globals()['_kitsune_unk_snap'] = snap
    _out = {{'ok': True, 'mode': 'unknown_init', 'vtype': {vtype_norm!r}, 'regions': len(snap), 'total_bytes': tot_b}}
"""
        return GdbMIParser.build_python_json_command(self.MARKER_START, self.MARKER_END, py_body)

    def build_gdb_unknown_next_command(
        self,
        mode: str,
        val_str: str,
        vtype: str,
        max_hits: int = 500,
    ) -> str:
        """Confronta la RAM live con lo snapshot '_kitsune_unk_snap' dentro GDB e restituisce solo gli indirizzi filtrati."""
        vtype_norm = (vtype or "i32").strip().lower()
        eff_types = ["i32", "f32"] if vtype_norm == "all" else [vtype_norm]
        type_specs = []
        for vt in eff_types:
            fmt, sz, _ = SCAN_TYPES.get(vt, ("<i", 4, ""))
            if fmt and sz > 0:
                type_specs.append((vt, fmt, sz))
        if not type_specs:
            type_specs = [("i32", "<i", 4)]
        specs_json = json.dumps(type_specs)
        py_body = f"""
import gdb, json, struct
inf = gdb.selected_inferior()
snap = globals().get('_kitsune_unk_snap')
if not inf.pid or not snap:
    _out = {{'ok': False, 'error': 'Nessuno snapshot Unknown Scan attivo in GDB.'}}
else:
    specs = json.loads({specs_json!r})
    flt = {mode!r}
    val_s = {val_str!r}
    max_hits = {int(max_hits)}
    found = []
    new_snap = []
    for s_addr, rname, old_mem in snap:
        try:
            cur_mem = bytes(inf.read_memory(s_addr, len(old_mem)))
        except Exception:
            continue
        new_snap.append((s_addr, rname, cur_mem))
        if len(found) >= max_hits:
            continue
        for vt, fmt, sz in specs:
            tgt = None
            if flt == 'exact':
                try:
                    tgt = float(val_s) if vt in ('f32', 'f64') else int(val_s, 0)
                except Exception:
                    continue
            n = len(old_mem) - sz + 1
            for off in range(0, n, sz):
                if len(found) >= max_hits:
                    break
                ob = old_mem[off:off + sz]
                cb = cur_mem[off:off + sz]
                if flt == 'changed' and ob == cb:
                    continue
                if flt == 'unchanged' and ob != cb:
                    continue
                if flt in ('increased', 'decreased', 'exact'):
                    ov = struct.unpack(fmt, ob)[0]
                    cv = struct.unpack(fmt, cb)[0]
                    if flt == 'increased' and not (cv > ov):
                        continue
                    if flt == 'decreased' and not (cv < ov):
                        continue
                    if flt == 'exact':
                        if vt in ('f32', 'f64'):
                            if abs(cv - tgt) > (1e-4 if vt == 'f32' else 1e-9):
                                continue
                        elif cv != tgt:
                            continue
                found.append({{'addr': s_addr + off, 'hex': cb.hex(), 'prev_hex': ob.hex(), 'vtype': vt, 'region': rname}})
    globals()['_kitsune_unk_snap'] = new_snap
    _out = {{'ok': True, 'mode': 'unknown_next', 'filter': flt, 'vtype': {vtype_norm!r}, 'hits': found}}
"""
        return GdbMIParser.build_python_json_command(self.MARKER_START, self.MARKER_END, py_body)

    def unknown_scan_offline(self, addr_mapper, project_db, vtype: str = "all") -> int:
        """Cattura uno snapshot offline dei segmenti del binario per Unknown Initial Value."""
        self.hits = []
        self.unknown_snapshot = {}
        self.last_vtype = (vtype or "all").strip().lower()
        self.unknown_active = True
        self.scan_count = 1
        if addr_mapper is None:
            return 0
        total = 0
        for seg in getattr(addr_mapper, "segments", []) or []:
            sz = min(getattr(seg, "filesz", 0), 2 * 1024 * 1024)
            if sz <= 0:
                continue
            _, chunk, _ = HexInspector.read_effective_bytes(addr_mapper, project_db, seg.vaddr, sz)
            if chunk:
                self.unknown_snapshot[seg.vaddr] = (chunk, f"file@0x{seg.vaddr:x}")
                total += len(chunk)
        return total

    def unknown_next_offline(
        self,
        addr_mapper,
        project_db,
        mode: str,
        val_str: str,
        vtype: str = "all",
        max_hits: int = 500,
    ) -> List[MemScanHit]:
        """Raffina uno snapshot Unknown offline rispetto allo stato attuale (es. dopo patch)."""
        if not self.unknown_snapshot or addr_mapper is None:
            return []
        vtype_norm = (vtype or self.last_vtype or "i32").strip().lower()
        eff_types = ["i32", "f32"] if vtype_norm == "all" else [vtype_norm]
        found: List[MemScanHit] = []
        for s_addr, (old_mem, rname) in self.unknown_snapshot.items():
            _, cur_mem, _ = HexInspector.read_effective_bytes(addr_mapper, project_db, s_addr, len(old_mem))
            if not cur_mem or len(cur_mem) != len(old_mem):
                continue
            for vt in eff_types:
                fmt, sz, _ = SCAN_TYPES.get(vt, ("<i", 4, ""))
                if not fmt or sz <= 0:
                    continue
                target_bytes = None
                if mode == "exact":
                    try:
                        target_bytes = self.encode_value(val_str, vt)
                    except Exception:
                        continue
                for off in range(0, len(old_mem) - sz + 1, sz):
                    if len(found) >= max_hits:
                        break
                    ob = old_mem[off : off + sz]
                    cb = cur_mem[off : off + sz]
                    if self._matches_next(ob, cb, mode, vt, target_bytes):
                        found.append(
                            MemScanHit(
                                address=s_addr + off,
                                value_str=self.decode_value(cb, vt),
                                prev_value_str=self.decode_value(ob, vt),
                                vtype=vt,
                                raw_hex=cb.hex(),
                                region=rname,
                            )
                        )
        self.hits = found
        self.unknown_active = False
        self.scan_count += 1
        return found

    def build_gdb_next_scan_command(self, mode: str, val_str: str, vtype: str) -> str:
        """Costruisce comando GDB Python strutturato per rileggere gli indirizzi correnti (Next Scan)."""
        addrs = [(h.address, max(1, len(bytes.fromhex(h.raw_hex))) if h.raw_hex else 4) for h in self.hits]
        addrs_json = json.dumps(addrs)
        py_body = f"""
import gdb, json
inf = gdb.selected_inferior()
if not inf.pid:
    _out = {{'ok': False, 'error': 'Nessun processo attivo in GDB.'}}
else:
    targets = json.loads({addrs_json!r})
    reads = {{}}
    for addr, sz in targets:
        try:
            reads[str(addr)] = bytes(inf.read_memory(addr, sz)).hex()
        except Exception:
            pass
    _out = {{'ok': True, 'mode': 'next', 'filter': {mode!r}, 'val': {val_str!r}, 'vtype': {vtype!r}, 'reads': reads}}
"""
        return GdbMIParser.build_python_json_command(self.MARKER_START, self.MARKER_END, py_body)

    def apply_gdb_scan_payload(self, payload: Dict) -> Tuple[bool, str, List[MemScanHit]]:
        """Applica il payload JSON ricevuto da GDB e aggiorna self.hits."""
        if not payload or not payload.get("ok"):
            err = (payload or {}).get("error", "Payload JSON scanner non valido.")
            return False, str(err), self.hits

        mode = payload.get("mode", "first")
        vtype = payload.get("vtype", self.last_vtype)

        if mode == "unknown_init":
            self.hits = []
            self.unknown_active = True
            self.last_vtype = vtype
            self.scan_count = 1
            n_reg = payload.get("regions", 0)
            tot_kb = int(payload.get("total_bytes", 0)) // 1024
            return (
                True,
                f"Unknown Scan pronto: snapshot di {tot_kb} KB ({n_reg} regioni). Modifica il valore nel programma e premi Next Scan (changed/decreased/increased)!",
                [],
            )

        if mode == "unknown_next":
            raw_hits = payload.get("hits", [])
            new_hits: List[MemScanHit] = []
            for item in raw_hits:
                addr = int(item.get("addr", 0))
                rhex = str(item.get("hex", ""))
                phex = str(item.get("prev_hex", rhex))
                hit_vtype = str(item.get("vtype") or vtype)
                try:
                    raw = bytes.fromhex(rhex)
                    praw = bytes.fromhex(phex)
                except ValueError:
                    raw = praw = b""
                new_hits.append(
                    MemScanHit(
                        address=addr,
                        value_str=self.decode_value(raw, hit_vtype),
                        prev_value_str=self.decode_value(praw, hit_vtype),
                        vtype=hit_vtype,
                        raw_hex=rhex,
                        region=str(item.get("region", "")),
                    )
                )
            self.hits = new_hits
            self.unknown_active = False
            self.last_vtype = vtype
            self.scan_count += 1
            flt = str(payload.get("filter", "changed"))
            return True, f"Unknown → Next Scan ({flt}): {len(new_hits)} indirizzi isolati!", new_hits

        if mode == "first":
            raw_hits = payload.get("hits", [])
            new_hits: List[MemScanHit] = []
            for item in raw_hits:
                addr = int(item.get("addr", 0))
                rhex = str(item.get("hex", ""))
                hit_vtype = str(item.get("vtype") or vtype)
                try:
                    raw = bytes.fromhex(rhex)
                except ValueError:
                    raw = b""
                val_disp = self.decode_value(raw, hit_vtype)
                new_hits.append(
                    MemScanHit(
                        address=addr,
                        value_str=val_disp,
                        prev_value_str=val_disp,
                        vtype=hit_vtype,
                        raw_hex=rhex,
                        region=str(item.get("region", "")),
                    )
                )
            self.hits = new_hits
            self.last_vtype = vtype
            self.scan_count = 1
            n_reg = payload.get("regions", 0)
            return True, f"First Scan completato: {len(new_hits)} risultati in {n_reg} regioni RAM.", new_hits

        # Next Scan
        reads_raw = payload.get("reads", {})
        addr_to_bytes: Dict[int, bytes] = {}
        for k, hval in reads_raw.items():
            try:
                addr_to_bytes[int(k)] = bytes.fromhex(str(hval))
            except ValueError:
                continue
        flt = str(payload.get("filter", "exact"))
        val_s = str(payload.get("val", ""))
        filtered = self.filter_hits(self.hits, addr_to_bytes, flt, val_s, vtype)
        return True, f"Next Scan ({flt}) completato: {len(filtered)} risultati rimasti.", filtered
